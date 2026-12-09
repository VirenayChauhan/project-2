"""Shared data models."""

from dataclasses import dataclass


class OperationalError(Exception):
    """Operational failure (bad repo, missing git, bad config).

    Maps to exit code 2 so CI can distinguish "scanner broken" from
    "secrets found" (exit 1) and "clean" (exit 0).
    """


@dataclass
class AddedLine:
    """A single added line extracted from a git diff."""

    file_path: str
    line_number: int
    content: str


@dataclass
class Finding:
    """A single secret finding.

    Carries SARIF-compatible fields (rule_id, severity, location, spans)
    so a future `--format sarif` output is cheap to add. `redacted_snippet`
    is the source line with every secret span masked — raw line content is
    never stored on a Finding and never printed.
    """

    file_path: str
    line_number: int
    rule_id: str
    severity: str  # "critical" | "high" | "medium" | "low"
    redacted_match: str
    message: str
    redacted_snippet: str = ""
    start_col: int | None = None
    end_col: int | None = None
