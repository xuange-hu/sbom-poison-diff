"""CLI: sbom-poison-diff diff --before OLD.json --after NEW.json [--format text|json]"""
from __future__ import annotations

import argparse
import json
import sys

from . import DiffReport, compare, load_components


def render_text(r: DiffReport) -> str:
    lines = [f"sbom-poison-diff: {len(r.signals)} signal(s), "
             f"{len(r.added)} added, {len(r.removed)} removed"]
    for s in r.signals:
        lines.append(f"  {s.severity:8} {s.kind:26} {s.component}: {s.detail}")
    for note in r.notes:
        lines.append(f"note: {note}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sbom-poison-diff")
    ap.add_argument("--before", required=True)
    ap.add_argument("--after", required=True)
    ap.add_argument("--format", choices=("text", "json"), default="text")
    args = ap.parse_args(argv)

    try:
        with open(args.before, encoding="utf-8") as fh:
            before = load_components(json.load(fh))
        with open(args.after, encoding="utf-8") as fh:
            after = load_components(json.load(fh))
    except (OSError, ValueError) as exc:
        print(f"sbom-poison-diff: error: {exc}", file=sys.stderr)
        return 2
    report = compare(before, after)

    if args.format == "json":
        print(json.dumps(report.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
