"""sbom-poison-diff: diff two SBOM snapshots for supply-chain poisoning signals.
Zero dependency. Consumes CycloneDX/SPDX-lite JSON (component list). Focuses on
signals that matter for poisoning, not a generic "what changed" dump.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Component:
    name: str
    version: str
    purl: str = ""
    publisher: str = ""
    license: str = ""
    hashes: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict) -> "Component":
        return cls(
            name=str(d.get("name") or d.get("component", {}).get("name") or "<unnamed>"),
            version=str(d.get("version") or d.get("component", {}).get("version") or "0"),
            purl=str(d.get("purl") or d.get("component", {}).get("purl") or ""),
            publisher=str(d.get("publisher") or d.get("supplier") or d.get("author") or ""),
            license=str(d.get("license") or d.get("licenses", "") or ""),
            hashes=dict(d.get("hashes") or {}),
        )

    @property
    def key(self) -> str:
        return self.purl.split("@")[0] if self.purl else self.name.lower()


@dataclass
class Signal:
    kind: str
    component: str
    detail: str
    severity: str

    def as_dict(self) -> dict:
        return {"kind": self.kind, "component": self.component,
                "detail": self.detail, "severity": self.severity}


@dataclass
class DiffReport:
    signals: list[Signal] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "signal_count": len(self.signals),
            "added": self.added, "removed": self.removed,
            "signals": [s.as_dict() for s in self.signals], "notes": self.notes,
        }


def load_components(doc: dict) -> list[Component]:
    raw = doc.get("components")
    if raw is None:
        spdx = doc.get("packages") or []
        return [Component.from_dict(
            {"name": p.get("name"), "version": p.get("versionInfo"),
             "purl": (p.get("externalRefs") or [{}])[0].get("referenceLocator", ""),
             "publisher": p.get("supplier") or p.get("originator") or "",
             "license": p.get("licenseConcluded") or "", "hashes": {}}
        ) for p in spdx]
    return [Component.from_dict(c) for c in raw]


def compare(before: list[Component], after: list[Component]) -> DiffReport:
    b = {c.key: c for c in before}
    a = {c.key: c for c in after}
    report = DiffReport()
    report.added = sorted(k for k in a if k not in b)
    report.removed = sorted(k for k in b if k not in a)

    for key in sorted(set(a) & set(b)):
        old, new = b[key], a[key]
        # version rollback: newer version string becomes "smaller" — heuristic.
        if old.version != new.version and _version_tuple(new.version) < _version_tuple(old.version):
            report.signals.append(Signal(
                "version_rollback", key,
                f"{old.version} -> {new.version}", "high"))
        # publisher changed = possible account takeover / maintainer swap
        if old.publisher and new.publisher and old.publisher != new.publisher:
            report.signals.append(Signal(
                "publisher_change", key, f"{old.publisher!r} -> {new.publisher!r}", "high"))
        # license change can signal a fork or relicense trap
        if old.license and new.license and old.license != new.license:
            signal = Signal("license_change", key, f"{old.license} -> {new.license}", "medium")
            report.signals.append(signal)
        # hash changed for the same version = same version, different bytes = red flag
        if old.version == new.version and old.hashes and new.hashes and old.hashes != new.hashes:
            report.signals.append(Signal(
                "hash_changed_same_version", key,
                f"v{new.version} hash changed from {list(old.hashes.values())[0][:12]} "
                f"to {list(new.hashes.values())[0][:12]}", "high"))

    for key in report.added:
        comp = next(c for c in after if c.key == key)
        if not comp.publisher:
            report.signals.append(Signal(
                "new_unattributed_component", key,
                f"new component v{comp.version} has no publisher/supplier", "low"))

    if not report.signals:
        report.notes.append("no poisoning signal matched; absence of signal is not proof of safety")
    return report


def _version_tuple(v: str) -> tuple[int, ...]:
    """Numeric-only token tuple, so comparisons never mix str and int (Python 3)."""
    import re
    return tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[.\-+]", v) if p)
