"""Terminal reporting with rich.

`rich` is imported lazily so the pre-commit hook stays fast (importing
rich costs ~50-100ms). All user-controlled strings are rendered via
`Text` objects to prevent markup injection from hostile filenames.
Only redacted content is ever printed.
"""

from __future__ import annotations

from secret_guard.models import Finding

_SEVERITY_STYLES = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
}


def render_findings(findings: list[Finding], *, mode_label: str = "staged changes") -> None:
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    console = Console()
    if not findings:
        console.print(f"[green]✓[/green] No secrets detected in {mode_label}.")
        return

    table = Table(title=f"Potential secrets found ({len(findings)})", show_lines=False)
    table.add_column("File", style="cyan", min_width=10)
    table.add_column("Line", justify="right")
    table.add_column("Rule", min_width=12)
    table.add_column("Severity")
    table.add_column("Redacted Match", no_wrap=True)
    table.add_column("Snippet", style="dim", max_width=45)

    for finding in findings:
        table.add_row(
            Text(finding.file_path),
            str(finding.line_number),
            Text(finding.rule_id),
            Text(finding.severity, style=_SEVERITY_STYLES.get(finding.severity, "")),
            Text(finding.redacted_match),
            Text(finding.redacted_snippet),
        )

    console.print(table)
    console.print(
        "[red]✗[/red] Remove the secret(s) above before committing, "
        "or add [bold]# nosecret[/bold] to the line if this is a false positive."
    )
