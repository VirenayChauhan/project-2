"""Output rendering: rich table, JSON, and SARIF v2.1.0.

`rich` is imported lazily so the pre-commit hook stays fast (importing
rich costs ~50-100ms). All user-controlled strings are rendered via
`Text` objects to prevent markup injection from hostile filenames.
Only redacted content is ever printed — for every output format.
"""

from __future__ import annotations

import json
import shlex
from urllib.parse import quote

from secret_guard import __version__
from secret_guard.models import SEVERITY_RANK, Finding, is_blocking
from secret_guard.term import safe

_SEVERITY_STYLES = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
}

# Live-verification status colors (Status column, only with --verify).
_STATUS_STYLES = {
    "active": "bold red",
    "revoked": "green",
    "unknown": "yellow",
    "unverifiable": "dim",
}

# SARIF: critical/high are errors, medium a warning, low a note.
_SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# GitHub code scanning `security-severity` scores (0.0-10.0).
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "3.0"}

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
GITHUB_SARIF_RESULT_CAP = 25_000  # GitHub rejects uploads above this


def render_findings(
    findings: list[Finding],
    *,
    mode_label: str = "staged changes",
    fail_on: str = "low",
    show_commit: bool = False,
    show_status: bool = False,
) -> None:
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    console = Console()
    if not findings:
        console.print(safe(f"[green]✓[/green] No secrets detected in {mode_label}."))
        return

    non_blocking = [f for f in findings if not is_blocking(f, fail_on)]
    table = Table(title=f"Potential secrets found ({len(findings)})", show_lines=False)
    # Column budgets keep every column readable at 80 terminals: caps
    # total content width and stops rich from collapsing any column to 0.
    if show_commit:
        table.add_column("Commit", min_width=8, max_width=12)
    table.add_column("File", style="cyan", min_width=8, max_width=24)
    table.add_column("Line", justify="right", min_width=4, max_width=6)
    table.add_column("Rule", min_width=12, max_width=24)
    table.add_column("Severity", min_width=8, max_width=9)
    if show_status:
        table.add_column("Status", min_width=7, max_width=12)
    table.add_column(
        "Redacted Match", no_wrap=True, min_width=10, max_width=24 if show_commit else (28 if show_status else 36),
    )
    if not show_commit:
        # History mode drops Snippet to keep columns readable at 80 cols.
        table.add_column("Snippet", style="dim", max_width=20 if show_status else 30)

    for finding in findings:
        severity = finding.severity
        if not is_blocking(finding, fail_on):
            severity += "*"
        row = []
        if show_commit:
            row.append(Text(finding.commit[:10] if finding.commit else ""))
        row.extend([
            Text(finding.file_path),
            str(finding.line_number),
            Text(finding.rule_id),
            Text(severity, style=_SEVERITY_STYLES.get(finding.severity, "")),
        ])
        if show_status:
            row.append(Text(finding.verification or "", style=_STATUS_STYLES.get(finding.verification or "", "")))
        row.append(Text(finding.redacted_match))
        if not show_commit:
            row.append(Text(finding.redacted_snippet))
        table.add_row(*row)

    console.print(table)
    if non_blocking:
        console.print(
            f"[yellow]*[/yellow] {len(non_blocking)} finding(s) below --fail-on "
            f"{fail_on} (non-blocking)."
        )
    console.print(
        safe(
            "[red]✗[/red] Remove the secret(s) above before committing, "
            "or add [bold]# nosecret[/bold] to the line if this is a false positive."
        )
    )


def summary_counts(findings: list[Finding], fail_on: str = "low") -> dict:
    counts = {"total": len(findings), "blocking": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.severity] += 1
        if is_blocking(f, fail_on):
            counts["blocking"] += 1
    return counts


def _finding_dict(f: Finding) -> dict:
    doc = {
        "file": f.file_path,
        "line": f.line_number,
        "start_column": f.start_col,
        "end_column": f.end_col,
        "rule_id": f.rule_id,
        "severity": f.severity,
        "redacted_match": f.redacted_match,
        "message": f.message,
        "commit": f.commit,
    }
    if f.verification is not None:
        doc["verification"] = f.verification
    return doc


def render_json(
    findings: list[Finding],
    *,
    fail_on: str = "low",
    commits_scanned: int | None = None,
    remediation: list[str] | None = None,
    baseline_suppressed: int | None = None,
) -> str:
    summary = summary_counts(findings, fail_on)
    if commits_scanned is not None:
        summary["commits_scanned"] = commits_scanned
    if baseline_suppressed is not None:
        summary["baseline_suppressed"] = baseline_suppressed
    doc: dict = {"summary": summary, "findings": [_finding_dict(f) for f in findings]}
    if remediation:
        doc["remediation"] = remediation
    return json.dumps(doc, indent=2)


def render_sarif(findings: list[Finding], *, fail_on: str = "low") -> str:
    rules_by_id: dict[str, dict] = {}
    for f in findings:
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.message},
                "defaultConfiguration": {"level": _SARIF_LEVELS[f.severity]},
                "properties": {
                    "security-severity": _SECURITY_SEVERITY[f.severity],
                    "tags": ["security"],
                },
            }

    results = []
    for f in findings:
        region: dict = {"startLine": max(f.line_number, 1)}
        if f.start_col is not None:
            region["startColumn"] = f.start_col
        if f.end_col is not None:
            region["endColumn"] = f.end_col
        if f.redacted_snippet:
            region["snippet"] = {"text": f.redacted_snippet}
        result: dict = {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVELS[f.severity],
            "message": {"text": f.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": quote(f.file_path, safe="/"),
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": region,
                }
            }],
        }
        props = {}
        if f.commit:
            props["commit"] = f.commit
        if f.verification is not None:
            props["verification"] = f.verification
        if not is_blocking(f, fail_on):
            props["belowFailOnThreshold"] = True
        if props:
            result["properties"] = props
        results.append(result)

    doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "secret-guard",
                    "version": __version__,
                    "informationUri": "https://github.com/VirenayChauhan/project-2",
                    "rules": list(rules_by_id.values()),
                }
            },
            "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///"}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)


def remediation_commands(findings: list[Finding]) -> list[str]:
    """Exact `git filter-repo` invocations to purge leaked paths from history.

    Path-based (never secret-based): the scanner only ever sees redacted
    values, so it cannot emit `--replace-text` patterns.
    """
    paths = sorted({f.file_path for f in findings})
    args = " ".join(f"--path {shlex.quote(p)}" for p in paths)
    return [f"git filter-repo --invert-paths {args}"]


def render_remediation(findings: list[Finding]) -> str:
    """Human-readable remediation block for history findings."""
    commits = sorted({f.commit for f in findings if f.commit})
    lines = [
        "── Remediation ──────────────────────────────────────────────",
        "Secrets were found in COMMIT HISTORY. Rewriting history does not",
        "un-leak them: rotate every exposed credential after purging.",
        "",
        "1. Install git-filter-repo:  pip install git-filter-repo",
        "2. Clone a FRESH copy (filter-repo rewrites the whole history):",
        "   git clone <repo-url> && cd <repo>",
        "3. Purge the affected paths from all history:",
        f"   {remediation_commands(findings)[0]}",
        "4. Force-push and re-clone mirrors/clones:",
        "   git push --force --all origin && git push --force --tags origin",
    ]
    if commits:
        shown = ", ".join(c[:12] for c in commits[:20])
        more = f" (+{len(commits) - 20} more)" if len(commits) > 20 else ""
        lines.append(f"Affected commits: {shown}{more}")
    return "\n".join(lines)
