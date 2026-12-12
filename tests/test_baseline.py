"""Baseline allowlisting (`.secretguard-baseline.json`)."""

import hashlib
import json

import pytest

from secret_guard.baseline import (
    BASELINE_FILENAME,
    BASELINE_VERSION,
    filter_findings,
    load_baseline,
    match_hash,
    write_baseline,
)
from secret_guard.models import Finding, OperationalError

GH_TOKEN = "ghp_" + "B" * 36  # nosecret


def make_finding(path="app.py", rule="github-classic-token", raw=GH_TOKEN, line=3):
    return Finding(
        file_path=path,
        line_number=line,
        rule_id=rule,
        severity="high",
        redacted_match="ghp_****",
        message="GitHub token",
        start_col=1,
        end_col=40,
        match_hash=match_hash(raw),
    )


def test_match_hash_is_sha256_of_raw():
    assert match_hash("abc") == hashlib.sha256(b"abc").hexdigest()


def test_match_hash_distinguishes_redaction_collisions():
    # Two secrets sharing first 4/last 4 characters redact identically
    # but must hash differently.
    a = match_hash("tok_" + "A" * 40)
    b = match_hash("tok_" + "B" * 40)
    assert a != b


def test_write_and_load_roundtrip(tmp_path):
    findings = [make_finding(line=2), make_finding(path="b.py"), make_finding(rule="aws-access-key-id")]
    path = tmp_path / BASELINE_FILENAME
    count = write_baseline(findings, path)
    assert count == 3

    data = json.loads(path.read_text())
    assert data["version"] == BASELINE_VERSION
    assert len(data["entries"]) == 3
    # No raw secrets ever stored.
    assert GH_TOKEN not in path.read_text()
    assert all("match_hash" in e and "line" not in e for e in data["entries"])

    loaded = load_baseline(path)
    assert loaded is not None
    for f in findings:
        assert loaded.suppresses(f)


def test_write_deduplicates_and_sorts(tmp_path):
    findings = [make_finding(path="z.py"), make_finding(path="a.py"), make_finding(path="z.py")]
    path = tmp_path / BASELINE_FILENAME
    assert write_baseline(findings, path) == 2
    entries = json.loads(path.read_text())["entries"]
    assert [e["file_path"] for e in entries] == ["a.py", "z.py"]
    # Deterministic: rewrites are byte-identical.
    first = path.read_text()
    write_baseline(findings, path)
    assert path.read_text() == first


def test_suppression_ignores_line_numbers(tmp_path):
    path = tmp_path / BASELINE_FILENAME
    write_baseline([make_finding(line=2)], path)
    loaded = load_baseline(path)
    # Same secret, same file, same rule — different line: still suppressed.
    assert loaded.suppresses(make_finding(line=99))
    # Different rule or file: not suppressed.
    assert not loaded.suppresses(make_finding(rule="aws-access-key-id"))
    assert not loaded.suppresses(make_finding(path="other.py"))


def test_forbidden_filename_uses_empty_hash(tmp_path):
    f = Finding(
        file_path=".env",
        line_number=1,
        rule_id="forbidden-filename",
        severity="critical",
        redacted_match=".env",
        message="Forbidden filename staged",
    )
    assert f.match_hash == ""
    path = tmp_path / BASELINE_FILENAME
    write_baseline([f], path)
    loaded = load_baseline(path)
    assert loaded.suppresses(f)


def test_load_missing_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert load_baseline() is None  # auto mode: absent baseline is fine
    with pytest.raises(OperationalError, match="not found"):
        load_baseline(tmp_path / "nope.json")


def test_load_bad_version_and_malformed(tmp_path):
    bad = tmp_path / "b.json"
    bad.write_text('{"version": 99, "entries": []}')
    with pytest.raises(OperationalError, match="version"):
        load_baseline(bad)

    malformed = tmp_path / "m.json"
    malformed.write_text('{"version": 1, "entries": [{"file_path": "x"}]}')
    with pytest.raises(OperationalError, match="[Mm]alformed"):
        load_baseline(malformed)

    not_json = tmp_path / "j.json"
    not_json.write_text("{nope")
    with pytest.raises(OperationalError, match="Cannot read"):
        load_baseline(not_json)


def test_filter_findings_counts_suppressed():
    baselined = make_finding()
    fresh = make_finding(path="new.py")
    from secret_guard.baseline import Baseline
    baseline = Baseline(entries={("app.py", "github-classic-token", match_hash(GH_TOKEN))})
    kept, suppressed = filter_findings([baselined, fresh], baseline)
    assert kept == [fresh]
    assert suppressed == 1
    # No baseline: everything kept.
    kept, suppressed = filter_findings([baselined, fresh], None)
    assert len(kept) == 2 and suppressed == 0
