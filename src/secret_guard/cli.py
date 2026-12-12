"""Command-line interface (typer).

Commands:
  scan          Scan staged changes (default), all tracked changes, or a
                commit range. Exit 1 if secrets are found, 0 if clean,
                2 on operational errors.
  scan-history  Scan commit history and print purge/remediation commands.
  baseline      Snapshot current findings into .secretguard-baseline.json.
  menu          Interactive command matrix (requires a terminal).
  install       Install the git pre-commit hook.
  init          Create a default .secretguard.yml in the repo root.

Bare `secret-guard` with no arguments opens `menu` on a terminal and
prints `--help` in non-interactive/CI shells.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import typer

from secret_guard import __version__
from secret_guard.baseline import (
    BASELINE_FILENAME,
    filter_findings as filter_baseline,
    load_baseline,
    write_baseline,
)
from secret_guard.config import load_config
from secret_guard.context import (
    TEST_PATH_DEFAULTS,
    filter_comment_findings,
    filter_test_lines,
)
from secret_guard.git_diff import (
    get_all_lines,
    get_all_paths,
    get_range_lines,
    get_range_paths,
    get_staged_lines,
    get_staged_paths,
    new_side_text_getter,
)
from secret_guard.history import check_git_version, commit_paths, history_records, is_shallow
from secret_guard.hooks import (
    hook_status_lines,
    install_global,
    hooks_in_repo,
    render_local_hook,
    set_enabled,
    write_hook,
)
from secret_guard.models import OperationalError, is_blocking
from secret_guard.parallel import scan_lines_parallel
from secret_guard.reporter import (
    GITHUB_SARIF_RESULT_CAP,
    render_findings,
    render_json,
    render_remediation,
    render_sarif,
    remediation_commands,
)
from secret_guard.scanner import scan_lines
from secret_guard.term import harden_streams, safe
from secret_guard.verify import verify_findings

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
# ignore_tests: extra test-location globs for --ignore-tests (extends the
#               built-in tests/, __tests__/, spec/, *_test.*, *.test.*, ...).
ignore_tests:
  # - "fixtures/**"
#
# custom_rules: additional regex rules.
# custom_rules:
#   - id: internal-token
#     pattern: "INTERNAL_[A-Z0-9]{20,}"
#     severity: high
#     description: "Internal service token"
custom_rules: []
"""


def _stdout_isatty() -> bool:
    return sys.stdout.isatty()


@app.callback()
def _main(
    ctx: typer.Context,
    version: bool = typer.Option(False, "--version", is_eager=True, help="Show version and exit."),
) -> None:
    harden_streams()
    if version:
        typer.echo(f"secret-guard {__version__}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        if _stdout_isatty():
            from secret_guard.menu import run_menu
            raise typer.Exit(run_menu())
        typer.echo(ctx.get_help())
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
    show_status: bool = False,
    commits_scanned: int | None = None,
    baseline_suppressed: int | None = None,
    remediation: str | None = None,
    remediation_json: list[str] | None = None,
) -> None:
    if fmt == "table":
        render_findings(
            findings, mode_label=mode_label, fail_on=fail_on,
            show_commit=show_commit, show_status=show_status,
        )
        if baseline_suppressed:
            typer.echo(safe(
                f"(Baseline: {baseline_suppressed} known finding(s) suppressed — "
                f"run 'secret-guard baseline' to refresh.)"
            ))
        if remediation:
            typer.echo("")
            typer.echo(safe(remediation))
    elif fmt == "json":
        typer.echo(render_json(
            findings, fail_on=fail_on, commits_scanned=commits_scanned,
            remediation=remediation_json,
            baseline_suppressed=baseline_suppressed if baseline_suppressed is not None else None,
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
    all_changes: bool = typer.Option(False, "--all", help="Scan all tracked files (full working-tree content)."),
    diff: str | None = typer.Option(None, "--diff", help="Scan a commit range, e.g. origin/main..HEAD (CI mode)."),
    config: Path | None = typer.Option(None, "--config", help="Path to a config file."),
    format: str = typer.Option("table", "--format", help="Output format: table, json, or sarif."),
    fail_on: str = typer.Option(
        "low", "--fail-on",
        help="Minimum severity that fails the scan: critical, high, medium, or low (default).",
    ),
    ignore_comments: bool = typer.Option(
        False, "--ignore-comments",
        help="Suppress findings whose match sits inside a comment (string-aware).",
    ),
    ignore_tests: bool = typer.Option(
        False, "--ignore-tests",
        help="Suppress content findings in test locations (tests/, *_test.py, *.spec.*, ...). "
             "Forbidden filenames always keep firing.",
    ),
    verify: bool = typer.Option(
        False, "--verify",
        help="Live, read-only token verification (network; annotations only, never affects exit codes).",
    ),
    no_baseline: bool = typer.Option(
        False, "--no-baseline",
        help="Ignore .secretguard-baseline.json and report every finding.",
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
            text_getter = new_side_text_getter("rev", rev=diff.split("..")[-1] or "HEAD")
        elif all_changes:
            lines = get_all_lines()
            paths = get_all_paths()
            mode_label = "all tracked files"
            text_getter = new_side_text_getter("worktree")
        else:
            if not staged:
                raise OperationalError(
                    "Nothing to scan: --no-staged requires --all or --diff."
                )
            lines = get_staged_lines()
            paths = get_staged_paths()
            mode_label = "staged changes"
            text_getter = new_side_text_getter("index")
        if ignore_tests:
            # Content-only filter: forbidden filenames keep firing everywhere.
            # Config `ignore_tests:` globs extend the built-in defaults.
            lines = filter_test_lines(
                lines, tuple(TEST_PATH_DEFAULTS) + tuple(cfg.ignore_tests)
            )
        if all_changes:
            findings = scan_lines_parallel(lines, cfg, paths=paths)
        else:
            findings = scan_lines(lines, cfg, paths=paths)
        if ignore_comments:
            findings = filter_comment_findings(findings, text_getter)
        if verify:
            verify_findings(findings, text_getter)
        baseline = None if no_baseline else load_baseline()
        findings, suppressed = filter_baseline(findings, baseline)
    except OperationalError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(2) from None
    _emit(
        findings, fmt=fmt, fail_on=fail, mode_label=mode_label,
        show_status=verify, baseline_suppressed=suppressed,
    )


@app.command()
def scan_history(
    limit: int = typer.Option(100, "--limit", help="Number of commits to scan (first-parent history)."),
    config: Path | None = typer.Option(None, "--config", help="Path to a config file."),
    format: str = typer.Option("table", "--format", help="Output format: table, json, or sarif."),
    fail_on: str = typer.Option(
        "low", "--fail-on",
        help="Minimum severity that fails the scan: critical, high, medium, or low (default).",
    ),
    no_baseline: bool = typer.Option(
        False, "--no-baseline",
        help="Ignore .secretguard-baseline.json and report every finding.",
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
                safe(
                    "Warning: shallow clone detected — history scan only covers the "
                    "fetched commits (use 'fetch-depth: 0' in CI).",
                    sys.stderr,
                ),
                err=True,
            )
        cfg = load_config(config)
        records = history_records(limit)
        findings = []
        for sha, lines in records:
            findings.extend(scan_lines(lines, cfg, paths=commit_paths(sha), commit=sha))
        baseline = None if no_baseline else load_baseline()
        findings, suppressed = filter_baseline(findings, baseline)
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
        baseline_suppressed=suppressed,
        remediation=render_remediation(findings) if findings else None,
        remediation_json=remediation_commands(findings) if findings else None,
    )


@app.command()
def baseline(
    config: Path | None = typer.Option(None, "--config", help="Path to a config file."),
    output: Path = typer.Option(
        BASELINE_FILENAME, "--output",
        help="Where to write the baseline snapshot (default: .secretguard-baseline.json).",
    ),
) -> None:
    """Snapshot current findings into a baseline file.

    Scans ALL tracked files and writes one entry per finding, keyed by
    (file, rule, secret hash) — never raw secrets, never line numbers.
    Later `scan` runs suppress baselined findings and only block on NEW
    secrets. Re-running refreshes the snapshot (stale entries are pruned).
    The baseline is only ever written here, never by `scan`.
    """
    try:
        cfg = load_config(config)
        lines = get_all_lines()
        paths = get_all_paths()
        findings = scan_lines(lines, cfg, paths=paths)
        count = write_baseline(findings, output)
    except OperationalError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(2) from None
    typer.echo(f"Baseline written: {output} ({count} finding(s) recorded).")
    raise typer.Exit(0)


@app.command()
def menu() -> None:
    """Interactive command matrix — run scans, baselines, and setup tasks
    without memorizing CLI flags (requires a terminal).

    Toggle modifiers with C/T/V/B, pick an action, and the menu runs the
    resolved `secret-guard ...` command and exits with its code (0/1/2).
    """
    from secret_guard.menu import run_menu

    raise typer.Exit(run_menu())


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
            raise OperationalError("not inside a Git repository.")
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


# ---- GitHub repository connect / setup (v0.6.0) ----

def render_workflow(*, sarif: bool = False) -> str:
    """CI workflow for the target repository: PRs gate the diff, pushes
    audit history. `--sarif` uploads PR findings to GitHub Code Scanning."""
    scan_step = (
        "      - name: Scan the PR diff\n"
        "        if: github.event_name == 'pull_request'\n"
        "        run: secret-guard scan --diff \"origin/${{ github.base_ref }}..HEAD\""
    )
    upload_step = ""
    permissions = ""
    if sarif:
        scan_step += " --format sarif > results.sarif"
        upload_step = (
            "\n"
            "      - name: Upload SARIF to GitHub Code Scanning\n"
            "        if: github.event_name == 'pull_request'\n"
            "        uses: github/codeql-action/upload-sarif@v3\n"
            "        with:\n"
            "          sarif_file: results.sarif\n"
        )
        permissions = (
            "    permissions:\n"
            "      contents: read\n"
            "      security-events: write\n"
        )
    return (
        "# Generated by `secret-guard connect`.\n"
        "name: secret-guard\n"
        "\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
        "    branches: [main, master]\n"
        "\n"
        "jobs:\n"
        "  secret-guard:\n"
        "    runs-on: ubuntu-latest\n"
        f"{permissions}"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          fetch-depth: 0\n"
        "      - uses: actions/setup-python@v5\n"
        "        with:\n"
        "          python-version: \"3.12\"\n"
        "      - run: pip install py-secret-guard\n"
        f"{scan_step}\n"
        f"{upload_step}"
        "      - name: Scan history\n"
        "        if: github.event_name == 'push'\n"
        "        run: secret-guard scan-history --fail-on high\n"
    )


def _owner_repo_of(target: str) -> str | None:
    """Best-effort 'owner/repo' from a shorthand, HTTPS, or SSH URL."""
    value = target.strip().rstrip("/")
    if value.endswith(".git"):
        value = value[:-4]
    for prefix in ("https://github.com/", "http://github.com/", "git@github.com:"):
        if value.startswith(prefix):
            value = value[len(prefix):]
            break
    parts = value.split("/")
    if len(parts) == 2 and all(part and all(c.isalnum() or c in "._-" for c in part) for part in parts):
        return f"{parts[0]}/{parts[1]}"
    return None


def _repo_name(target: str) -> str:
    owner_repo = _owner_repo_of(target)
    return (owner_repo or target.rstrip("/")).rsplit("/", 1)[-1].removesuffix(".git")


def _pick_repo(repos, console=None) -> str | None:
    """Interactive picker; returns owner/repo/URL/path, or None on cancel."""
    from rich.console import Console
    from rich.table import Table
    from rich.text import Text

    if console is None:
        console = Console()
    table = Table(title=f"Your GitHub repositories ({len(repos)})")
    table.add_column("", min_width=3, max_width=4, no_wrap=True)
    table.add_column("Repository", min_width=20, max_width=40, no_wrap=True)
    table.add_column("Visibility", min_width=7, max_width=10, no_wrap=True)
    table.add_column("Default branch", min_width=4, max_width=15, no_wrap=True)
    for i, repo in enumerate(repos, start=1):
        table.add_row(
            Text(f"[{i}]", style="bold cyan"),
            Text(repo.name_with_owner),
            Text("private" if repo.private else "public",
                 style="yellow" if repo.private else "green"),
            Text(repo.default_branch),
        )
    table.add_row(Text("[M]", style="bold cyan"), Text("Enter custom path/URL"), Text(""), Text(""))
    table.add_row(Text("[0]", style="bold cyan"), Text("Cancel"), Text(""), Text(""))
    console.print(table)

    valid = {str(i) for i in range(1, len(repos) + 1)}
    while True:
        try:
            choice = input("Select repository: ").strip()
        except (EOFError, KeyboardInterrupt):
            return None
        if choice in ("0", ""):
            return None
        if choice.lower() == "m":
            try:
                custom = input("Repository path or URL: ").strip()
            except (EOFError, KeyboardInterrupt):
                return None
            return custom or None
        if choice in valid:
            return repos[int(choice) - 1].name_with_owner
        # Accept a repository name as well: "owner/name" or just "name".
        needle = choice.lower()
        exact = [r for r in repos if r.name_with_owner.lower() == needle]
        if len(exact) == 1:
            return exact[0].name_with_owner
        short = [
            r for r in repos
            if r.name_with_owner.split("/", 1)[-1].lower() == needle
        ]
        if len(short) == 1:
            return short[0].name_with_owner
        if len(short) > 1:
            console.print(
                "Ambiguous name. Use owner/name or the number.", style="red"
            )
            continue
        console.print("Invalid selection. Enter a number, a repo name, [M], or [0].", style="red")


def _default_clone_root() -> Path:
    """Fallback parent directory for clones when CWD is not writable."""
    return Path.home() / "Documents" / "GitHub"


def _dir_writable(path: Path) -> bool:
    """True when a file can be created in `path`.

    os.access() lies about ACLs on Windows, so probe by writing.
    """
    probe = path / f".secretguard-write-test-{os.getpid()}"
    try:
        probe.touch()
    except OSError:
        return False
    try:
        probe.unlink()
    except OSError:
        pass
    return True


def _resolve_or_clone(target: str) -> Path:
    """Resolve `target` to a local repository directory, cloning if needed."""
    from secret_guard import github_repos as ghr

    local = Path(target).expanduser()
    if local.is_dir():
        if (local / ".git").exists() or (local / ".git").is_file():
            return local.resolve()
        raise OperationalError(f"{target} is not a Git repository.")

    owner_repo = _owner_repo_of(target)
    if owner_repo is None:
        raise OperationalError(
            f"Cannot understand {target!r}: expected owner/repo, a Git URL, or a local path."
        )
    name = _repo_name(target)

    # Already cloned here? (the current directory is that repository)
    here = Path.cwd()
    if (here / ".git").exists() or (here / ".git").is_file():
        remote = ghr.run_process(["git", "remote", "get-url", "origin"], cwd=str(here))
        if remote.returncode == 0 and owner_repo in (remote.stdout or ""):
            return here

    if (here / name).is_dir():
        return (here / name).resolve()

    # Clone into the current directory when writable; otherwise fall back
    # silently to the default clone root (e.g. C:\Windows\System32, the
    # classic PowerShell starting directory, is not writable).
    if _dir_writable(here):
        dest_parent = here
    else:
        dest_parent = _default_clone_root()
        try:
            dest_parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise OperationalError(
                f"cannot create clone directory {dest_parent}: {exc.strerror or exc}"
            ) from None
    dest = dest_parent / name
    if dest.is_dir():
        if dest_parent != here:
            typer.echo(f"Current directory is not writable; using existing {dest}.")
        return dest.resolve()
    if dest_parent != here:
        typer.echo(f"Current directory is not writable; cloning into {dest}.")

    gh = ghr.find_gh()
    if gh and ghr.gh_authenticated(gh):
        result = ghr.run_process(
            [gh, "repo", "clone", owner_repo], timeout=600, cwd=str(dest_parent),
        )
    else:
        result = ghr.run_process(
            ["git", "clone", f"https://github.com/{owner_repo}.git"], timeout=600,
            cwd=str(dest_parent),
        )
    if result.returncode != 0:
        lines = (result.stderr or result.stdout or "").strip().splitlines()
        first = next((line.strip() for line in lines if line.strip()), "")
        raise OperationalError(f"clone of {owner_repo} failed: {first or 'unknown error'}")
    if not dest.is_dir():
        raise OperationalError(f"clone of {owner_repo} did not produce {dest}")
    return dest.resolve()


def _connect_interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _run_connect(
    repo: str | None,
    *,
    no_hook: bool = False,
    no_push: bool = False,
    yes: bool = False,
    sarif: bool = False,
) -> int:
    from secret_guard import github_repos as ghr

    interactive = _connect_interactive()
    if repo is None and not interactive:
        sys.stderr.write(
            "Error: interactive repository picker requires a terminal (TTY); "
            "pass a repo path/URL directly (secret-guard connect owner/repo).\n"
        )
        return 2
    try:
        target = repo
        if target is None:
            repos = ghr.fetch_repos(interactive=True)
            if not repos:
                raise OperationalError("No GitHub repositories found for this account.")
            target = _pick_repo(repos)
            if target is None:
                typer.echo("Cancelled.")
                return 0

        repo_dir = _resolve_or_clone(target)
        typer.echo(f"Setting up secret-guard in {repo_dir}")
        os.chdir(repo_dir)

        config_path = Path(".secretguard.yml")
        if config_path.exists():
            typer.echo(f"Config already exists at {config_path}")
        else:
            config_path.write_text(DEFAULT_CONFIG, encoding="utf-8")
            typer.echo(f"Created {config_path}")

        if not no_hook:
            hook_path = _hooks_dir() / "pre-commit"
            status, backup_message = write_hook(hook_path, render_local_hook())
            if backup_message:
                typer.echo(backup_message)
            if status == "unchanged":
                typer.echo(f"Hook already installed at {hook_path}")
            else:
                typer.echo(f"Installed pre-commit hook at {hook_path}")

        workflow_path = Path(".github/workflows/secret-guard.yml")
        if workflow_path.exists():
            typer.echo(f"Workflow already exists at {workflow_path}")
        else:
            workflow_path.parent.mkdir(parents=True, exist_ok=True)
            workflow_path.write_text(render_workflow(sarif=sarif), encoding="utf-8")
            typer.echo(f"Created {workflow_path}")

        do_push = yes
        if not do_push and not no_push and interactive:
            do_push = ghr.ask_yes_no(
                "Commit and push .github/workflows/secret-guard.yml to GitHub now?", default=False,
            )
        if do_push:
            steps = (
                ["git", "add", ".github/workflows/secret-guard.yml"],
                ["git", "commit", "-m", "Add secret-guard CI workflow"],
                ["git", "push"],
            )
            for args in steps:
                result = ghr.run_process(args, timeout=300)
                if result.returncode != 0:
                    detail = (result.stderr or result.stdout or "").strip()
                    raise OperationalError(f"push to GitHub failed: {detail or ' '.join(args)}")
            typer.echo("Pushed .github/workflows/secret-guard.yml to GitHub.")
    except OperationalError as e:
        typer.echo(f"Error: {e}", err=True)
        return 2
    except (KeyboardInterrupt, EOFError):
        typer.echo("")
        return 0
    return 0


@app.command()
def connect(
    repo: str | None = typer.Argument(
        None,
        help="owner/repo, a Git URL, or a local path. Omit to pick from your GitHub repositories.",
    ),
    no_hook: bool = typer.Option(False, "--no-hook", help="Skip pre-commit hook installation."),
    no_push: bool = typer.Option(False, "--no-push", help="Never commit/push the CI workflow."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Assume yes for the push prompt."),
    sarif: bool = typer.Option(False, "--sarif", help="Workflow uploads SARIF to GitHub Code Scanning."),
) -> None:
    """Connect a GitHub repository: clone it if needed, then set up
    .secretguard.yml, the pre-commit hook, and a secret-guard CI workflow.

    With no REPO on a terminal, an interactive picker lists your GitHub
    repositories (guiding `gh` install/login when needed). Exit 0 on
    success/cancel, 2 on error.
    """
    raise typer.Exit(_run_connect(repo, no_hook=no_hook, no_push=no_push, yes=yes, sarif=sarif))


@app.command("setup-github")
def setup_github(
    repo: str | None = typer.Argument(
        None,
        help="owner/repo, a Git URL, or a local path. Omit to pick from your GitHub repositories.",
    ),
    no_hook: bool = typer.Option(False, "--no-hook", help="Skip pre-commit hook installation."),
    no_push: bool = typer.Option(False, "--no-push", help="Never commit/push the CI workflow."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Assume yes for the push prompt."),
    sarif: bool = typer.Option(False, "--sarif", help="Workflow uploads SARIF to GitHub Code Scanning."),
) -> None:
    """Alias for `secret-guard connect`."""
    raise typer.Exit(_run_connect(repo, no_hook=no_hook, no_push=no_push, yes=yes, sarif=sarif))


@app.command()
def install(
    global_: bool = typer.Option(
        False, "--global",
        help="Install for every repository (~/.git-hooks + global core.hooksPath).",
    ),
    force: bool = typer.Option(
        False, "--force",
        help="Replace a conflicting global core.hooksPath (use with --global).",
    ),
) -> None:
    """Install the git pre-commit hook (backs up any existing hook)."""
    if global_:
        try:
            messages = install_global(force=force)
        except OperationalError as e:
            typer.echo(f"Error: {e}", err=True)
            raise typer.Exit(2) from None
        for message in messages:
            typer.echo(message)
        raise typer.Exit(0)

    try:
        hooks_dir = _hooks_dir()
    except OperationalError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(2) from None

    hook_path = hooks_dir / "pre-commit"
    status, backup_message = write_hook(hook_path, render_local_hook())
    if backup_message:
        typer.echo(backup_message)
    if status == "unchanged":
        typer.echo(f"Hook already installed at {hook_path}")
        raise typer.Exit(0)
    typer.echo(f"Installed pre-commit hook at {hook_path}")


@app.command()
def hook(
    action: str = typer.Argument(..., help="What to do: on, off, or status."),
    global_: bool = typer.Option(
        False, "--global", help="Use global config (default outside a repository).",
    ),
    local_: bool = typer.Option(
        False, "--local", help="Force repository-local config (default inside a repository).",
    ),
) -> None:
    """Toggle or inspect the hook guard (`secretguard.enabled`).

    `off` makes installed hooks exit silently in scope, `on` re-enables
    them, and `status` reports local and global install/guard state.
    Local config overrides global, so one repository can opt out of a
    global install. Exit 0 on success, 2 on error.
    """
    try:
        act = _validate_choice(action, ("on", "off", "status"), "action")
        if global_ and local_:
            raise OperationalError("--global and --local are mutually exclusive.")
        in_repo = hooks_in_repo()
        if act == "status":
            for line in hook_status_lines(in_repo):
                typer.echo(line)
            raise typer.Exit(0)
        if global_:
            scope = "global"
        elif local_:
            scope = "local"
        else:
            scope = "local" if in_repo else "global"
        if scope == "local" and not in_repo:
            raise OperationalError("--local requires a Git repository.")
        set_enabled(act == "on", scope=scope)
    except OperationalError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(2) from None
    typer.echo(f"secret-guard hook: {'ON' if act == 'on' else 'OFF'} ({scope})")
    raise typer.Exit(0)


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
