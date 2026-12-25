import json
import subprocess
import sys

from sbom_poison_diff import Component, compare, load_components


def sbom(components):
    return {"components": components}


def test_added_and_removed():
    before = load_components(sbom([{"name": "left-pad", "version": "1.3.0"}]))
    after = load_components(sbom([{"name": "event-stream", "version": "3.3.6"}]))
    r = compare(before, after)
    assert "left-pad" in r.removed and "event-stream" in r.added
    assert any(s.kind == "new_unattributed_component" for s in r.signals)


def test_publisher_change_is_high():
    before = load_components(sbom([{"name": "pkg", "version": "1.0", "publisher": "trusted-author"}]))
    after = load_components(sbom([{"name": "pkg", "version": "1.0", "publisher": "new-maintainer"}]))
    r = compare(before, after)
    sig = next(s for s in r.signals if s.kind == "publisher_change")
    assert sig.severity == "high" and "new-maintainer" in sig.detail


def test_same_version_hash_change_is_flagged():
    before = load_components(sbom([{"name": "pkg", "version": "1.0", "hashes": {"sha256": "aaa"}}]))
    after = load_components(sbom([{"name": "pkg", "version": "1.0", "hashes": {"sha256": "bbb"}}]))
    r = compare(before, after)
    assert any(s.kind == "hash_changed_same_version" for s in r.signals)


def test_version_rollback():
    before = load_components(sbom([{"name": "pkg", "version": "2.5.0"}]))
    after = load_components(sbom([{"name": "pkg", "version": "1.0.0"}]))
    r = compare(before, after)
    assert any(s.kind == "version_rollback" and s.severity == "high" for s in r.signals)


def test_identical_has_honest_note():
    comps = [{"name": "a", "version": "1.0"}]
    r = compare(load_components(sbom(comps)), load_components(sbom(comps)))
    assert r.signals == []
    assert any("not proof of safety" in n for n in r.notes)


def test_spdx_packages_shape():
    doc = {"packages": [{"name": "libx", "versionInfo": "2.1", "supplier": "acme"}]}
    comps = load_components(doc)
    assert comps and comps[0].name == "libx" and comps[0].version == "2.1"


def test_cli_formats_agree(tmp_path):
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    a.write_text(json.dumps(sbom([{"name": "pkg", "version": "1.0", "publisher": "old"}])), encoding="utf-8")
    b.write_text(json.dumps(sbom([{"name": "pkg", "version": "1.0", "publisher": "new"}])), encoding="utf-8")
    base = [sys.executable, "-m", "sbom_poison_diff", "--before", str(a), "--after", str(b)]
    txt = subprocess.run(base + ["--format", "text"], capture_output=True, text=True, encoding="utf-8")
    js = subprocess.run(base + ["--format", "json"], capture_output=True, text=True, encoding="utf-8")
    assert txt.returncode == js.returncode == 0
    data = json.loads(js.stdout)
    assert data["signal_count"] == txt.stdout.count("publisher_change")

def test_missing_or_invalid_input_exits_two(tmp_path):
    from sbom_poison_diff.__main__ import main
    assert main(['--before', str(tmp_path / 'missing-input'), '--after', str(tmp_path / 'missing-input')]) == 2
