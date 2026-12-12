"""Command-line interface (typer).

Commands:
  scan          Scan staged changes (default), all tracked changes, or a
                commit range. Exit 1 if secrets are found, 0 if clean,
                2 on operational errors.
  scan-history  Scan commit history and print purge/remediation commands.
  install       Install the git pre-commit hook.
  init          Create a default .secretguard.yml in the repo root.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path

import typer

from secret_guard import __version__
from secret_guard.config import load_config
from secret_guard.git_diff import (
    get_all_lines,
    get_all_paths,
    get_range_lines,
    get_range_paths,
    get_staged_lines,
    get_staged_paths,
)
from secret_guard.history import check_git_version, commit_paths, history_records, is_shallow
from secret_guard.models import OperationalError, is_blocking
from secret_guard.reporter import (
    GITHUB_SARIF_RESULT_CAP,
    render_findings,
    render_json,
    render_remediation,
    render_sarif,
    remediation_commands,
)
from secret_guard.scanner import scan_lines

app = typer.Typer(
    help="secret-guard — pre-commit secret & vulnerability scanner",
    # invoke_without_command lets the callback handle --version and the
    # no-args help case (Click would otherwise raise "Missing command"
    # during parsing, before the callback ever runs).
    invoke_without_command=True,
)

DEFAULT_CONFIG = """\
# secret-guard configuration
# Documentation: see README.md
#
# ignore: glob patterns for files to skip (in addition to the built-in
#         lockfile/binary skips). Forbidden filenames (.env, *.pem, ...)
#         are always flagged, even if listed here.
ignore:
  # - "*.min.js"
  # - "vendor/**"
#
# custom_rules: additional regex rules.
# custom_rules:
#   - id: internal-token
#     pattern: "INTERNAL_[A-Z0-9]{20,}"
#     severity: high
#     description: "Internal service token"
custom_rules: []
"""


@app.callback()
def _main(version: bool = typer.Option(False, "--version", is_eager=True, help="Show version and exit.")) -> None:
    if version:
        typer.echo(f"secret-guard {__version__}")
        raise typer.Exit()


def _validate_choice(value: str, allowed: tuple[str, ...], flag: str) -> str:
    if value not in allowed:
        raise OperationalError(
            f"Invalid value for {flag}: {value!r} (expected one of: {', '.join(allowed)})."
        )
    return value


def _emit(
    findings,
    *,
    fmt: str,
    fail_on: str,
    mode_label: str,
    show_commit: bool = False,
    commits_scanned: int | None = None,
    remediation: str | None = None,
    remediation_json: list[str] | None = None,
) -> None:
    if fmt == "table":
        render_findings(findings, mode_label=mode_label, fail_on=fail_on, show_commit=show_commit)
        if remediation:
            typer.echo("")
            typer.echo(remediation)
    elif fmt == "json":
        typer.echo(render_json(
            findings, fail_on=fail_on, commits_scanned=commits_scanned,
            remediation=remediation_json,
        ))
    else:  # sarif
        typer.echo(render_sarif(findings, fail_on=fail_on))
        if remediation:
            # SARIF has no place for prose; keep stdout pure, humans read CI logs.
            typer.echo(remediation, err=True)
        if len(findings) > GITHUB_SARIF_RESULT_CAP:
            typer.echo(
                f"Warning: {len(findings)} results exceed GitHub's "
                f"{GITHUB_SARIF_RESULT_CAP}-result SARIF upload limit; the upload will "
                "be rejected. Narrow the scan (e.g. lower --limit).",
                err=True,
            )
    raise typer.Exit(1 if any(is_blocking(f, fail_on) for f in findings) else 0)


@app.command()
def scan(
    staged: bool = typer.Option(True, "--staged/--no-staged", help="Scan staged changes (default)."),
    all_changes: bool = typer.Option(False, "--all", help="Scan all tracked changes vs HEAD (staged + unstaged)."),
    diff: str | None = typer.Option(None, "--diff", help="Scan a commit range, e.g. origin/main..HEAD (CI mode)."),
    config: Path | None = typer.Option(None, "--config", help="Path to a config file."),
    format: str = typer.Option("table", "--format", help="Output format: table, json, or sarif."),
    fail_on: str = typer.Option(
        "low", "--fail-on",
        help="Minimum severity that fails the scan: critical, high, medium, or low (default).",
    ),
) -> None:
    """Scan for secrets. Exit 1 if any are found, 0 if clean, 2 on error."""
    try:
        fmt = _validate_choice(format, ("table", "json", "sarif"), "--format")
        fail = _validate_choice(fail_on, ("critical", "high", "medium", "low"), "--fail-on")
        if diff is not None and all_changes:
            raise OperationalError("--all and --diff are mutually exclusive.")
        cfg = load_config(config)
        if diff is not None:
            lines = get_range_lines(diff)
            paths = get_range_paths(diff)
            mode_label = f"diff {diff}"
        elif all_changes:
            lines = get_all_lines()
            paths = get_all_paths()
            mode_label = "all tracked changes"
        else:
            if not staged:
                raise OperationalError(
                    "Nothing to scan: --no-staged requires --all or --diff."
                )
            lines = get_staged_lines()
            paths = get_staged_paths()
            mode_label = "staged changes"
        findings = scan_lines(lines, cfg, paths=paths)
    except OperationalError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(2) from None
    _emit(findings, fmt=fmt, fail_on=fail, mode_label=mode_label)


@app.command()
def scan_history(
    limit: int = typer.Option(100, "--limit", help="Number of commits to scan (first-parent history)."),
    config: Path | None = typer.Option(None, "--config", help="Path to a config file."),
    format: str = typer.Option("table", "--format", help="Output format: table, json, or sarif."),
    fail_on: str = typer.Option(
        "low", "--fail-on",
        help="Minimum severity that fails the scan: critical, high, medium, or low (default).",
    ),
) -> None:
    """Scan commit history for secrets and print purge/remediation commands.

    Scans the first-parent history of HEAD so merge commits are shown as
    their diff against the mainline (PR-merged secrets are caught exactly
    once). Exit 1 if blocking findings, 0 if clean, 2 on error.
    """
    try:
        fmt = _validate_choice(format, ("table", "json", "sarif"), "--format")
        fail = _validate_choice(fail_on, ("critical", "high", "medium", "low"), "--fail-on")
        check_git_version()
        if is_shallow():
            typer.echo(
                "Warning: shallow clone detected — history scan only covers the "
                "fetched commits (use 'fetch-depth: 0' in CI).",
                err=True,
            )
        cfg = load_config(config)
        records = history_records(limit)
        findings = []
        for sha, lines in records:
            findings.extend(scan_lines(lines, cfg, paths=commit_paths(sha), commit=sha))
    except OperationalError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(2) from None

    mode_label = f"commit history ({len(records)} commits)"
    _emit(
        findings,
        fmt=fmt,
        fail_on=fail,
        mode_label=mode_label,
        show_commit=True,
        commits_scanned=len(records),
        remediation=render_remediation(findings) if findings else None,
        remediation_json=remediation_commands(findings) if findings else None,
    )


def _git(*args: str) -> str:
    try:
        result = subprocess.run(["git", *args], capture_output=True, timeout=30)
    except FileNotFoundError:
        raise OperationalError("git executable not found on PATH. Install git and try again.") from None
    except subprocess.TimeoutExpired:
        raise OperationalError("git command timed out.") from None
    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        if "not a git repository" in stderr:
            raise OperationalError("Not inside a git repository. Run this from a git working tree.")
        raise OperationalError(f"git {' '.join(args)} failed: {stderr or 'unknown error'}")
    return result.stdout.decode("utf-8", errors="replace").strip()


def _hooks_dir() -> Path:
    # `git config --get` exits 1 when the key is unset — that is not an error.
    try:
        result = subprocess.run(
            ["git", "config", "--get", "core.hooksPath"],
            capture_output=True, timeout=30,
        )
    except FileNotFoundError:
        raise OperationalError("git executable not found on PATH. Install git and try again.") from None
    except subprocess.TimeoutExpired:
        raise OperationalError("git command timed out.") from None
    hooks_path = result.stdout.decode("utf-8", errors="replace").strip() if result.returncode == 0 else ""
    if hooks_path:
        path = Path(hooks_path)
        if not path.is_absolute():
            path = Path(_git("rev-parse", "--show-toplevel")) / path
        return path
    git_dir = Path(_git("rev-parse", "--git-dir"))
    if not git_dir.is_absolute():
        git_dir = Path(_git("rev-parse", "--show-toplevel")) / git_dir
    return git_dir / "hooks"


@app.command()
def install() -> None:
    """Install the git pre-commit hook (backs up any existing hook)."""
    try:
        hooks_dir = _hooks_dir()
    except OperationalError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(2) from None

    # Forward slashes are safe under Git for Windows' sh (MSYS), where
    # backslash paths inside shlex.quote can be mangled.
    python_path = sys.executable.replace("\\", "/")
    hook_content = (
        "#!/bin/sh\n"
        "# Installed by secret-guard — do not edit.\n"
        f"exec {shlex.quote(python_path)} -m secret_guard scan\n"
    )
    hook_path = hooks_dir / "pre-commit"

    if hook_path.exists():
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        if existing == hook_content:
            typer.echo(f"Hook already installed at {hook_path}")
            raise typer.Exit(0)
        backup_path = hooks_dir / "pre-commit.bak"
        backup_path.write_text(existing, encoding="utf-8")
        typer.echo(f"Backed up existing hook to {backup_path}")

    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path.write_text(hook_content, encoding="utf-8")
    try:
        os.chmod(hook_path, 0o755)
    except OSError:
        pass  # exec bit is meaningless on some platforms (e.g. Windows)
    typer.echo(f"Installed pre-commit hook at {hook_path}")


@app.command()
def init() -> None:
    """Create a default .secretguard.yml in the repository root."""
    try:
        root = Path(_git("rev-parse", "--show-toplevel"))
    except OperationalError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(2) from None
    config_path = root / ".secretguard.yml"
    if config_path.exists():
        typer.echo(f"Config already exists at {config_path}")
        raise typer.Exit(0)
    config_path.write_text(DEFAULT_CONFIG, encoding="utf-8")
    typer.echo(f"Created {config_path}")
