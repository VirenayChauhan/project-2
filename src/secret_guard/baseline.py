"""Baseline allowlisting (`.secretguard-baseline.json`).

Teams adopting the scanner on an existing repository can acknowledge
legacy findings once instead of peppering files with `# nosecret`:

    secret-guard baseline        # snapshot current findings
    secret-guard scan            # baseline hits suppressed; new leaks block

Entries are keyed by ``(file_path, rule_id, match_hash)`` with **no line
numbers** (line shifts never break a baseline). `match_hash` is the
SHA-256 of the raw matched secret — never the redacted form, whose
4+4 masking would collide across distinct secrets — and raw secrets are
never stored. Forbidden-filename entries (which have no secret) use an
empty `match_hash`.

The file is only ever written by the manual `baseline` command, never by
`scan` (a hook must never be able to amnesty a staged secret). Entries
are stored sorted so baselines merge cleanly across branches.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from secret_guard.models import Finding, OperationalError

BASELINE_FILENAME = ".secretguard-baseline.json"
BASELINE_VERSION = 1


def match_hash(raw_secret: str) -> str:
    """Stable non-reversible fingerprint of a raw secret."""
    return hashlib.sha256(raw_secret.encode("utf-8", errors="replace")).hexdigest()


def finding_key(finding: Finding) -> tuple[str, str, str]:
    return (finding.file_path, finding.rule_id, finding.match_hash)


@dataclass
class Baseline:
    entries: set[tuple[str, str, str]]

    def suppresses(self, finding: Finding) -> bool:
        return finding_key(finding) in self.entries


def find_baseline(explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        if not explicit.exists():
            raise OperationalError(f"Baseline file not found: {explicit}")
        return explicit
    # Like config discovery: repo root, so subdirectory runs behave the same.
    from secret_guard.config import _repo_root
    candidate = _repo_root() / BASELINE_FILENAME
    return candidate if candidate.exists() else None


def load_baseline(explicit: Path | None = None) -> Baseline | None:
    """Load a baseline; None when no baseline file exists."""
    path = find_baseline(explicit)
    if path is None:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise OperationalError(f"Cannot read baseline {path}: {e}") from None
    if not isinstance(data, dict) or data.get("version") != BASELINE_VERSION:
        raise OperationalError(
            f"Unsupported baseline format in {path} (expected version {BASELINE_VERSION})."
        )
    entries: set[tuple[str, str, str]] = set()
    for entry in data.get("entries", []):
        if not isinstance(entry, dict) or not {"file_path", "rule_id", "match_hash"} <= entry.keys():
            raise OperationalError(f"Malformed baseline entry in {path}.")
        entries.add((str(entry["file_path"]), str(entry["rule_id"]), str(entry["match_hash"])))
    return Baseline(entries=entries)


def filter_findings(
    findings: list[Finding], baseline: Baseline | None,
) -> tuple[list[Finding], int]:
    """Split findings into (kept, suppressed_count) against a baseline."""
    if baseline is None:
        return findings, 0
    kept = [f for f in findings if not baseline.suppresses(f)]
    return kept, len(findings) - len(kept)


def write_baseline(findings: list[Finding], path: Path) -> int:
    """Snapshot findings into `path` (deterministic, sorted). Returns entry count."""
    keys = sorted({finding_key(f) for f in findings})
    doc = {
        "version": BASELINE_VERSION,
        "entries": [
            {"file_path": p, "rule_id": r, "match_hash": h} for p, r, h in keys
        ],
    }
    try:
        path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    except OSError as e:
        raise OperationalError(f"Cannot write baseline {path}: {e}") from None
    return len(keys)
