"""Interactive Command Matrix (`secret-guard menu`).

A numbered menu over the everyday secret-guard workflows so nobody has
to memorize CLI flags. Toggle modifiers ([C]/[T]/[V]/[B]) rewrite the
command that runs, and the exact resolved `secret-guard ...` line is
printed before execution so users learn the CLI syntax naturally. The
grid returns after every action (exit with the LAST action's exit code,
0 clean, 1 findings, 2 error), and [R] picks which local repository
the actions run against so the menu works from any directory.

Design notes:
- `rich` is imported lazily inside functions, exactly like `reporter.py`,
  so `secret-guard scan` (the pre-commit hook path) never pays for it.
- The grid uses fixed column budgets (39 + 2 + 34) with `no_wrap` so it
  fits 80-column terminals (Windows PowerShell included) without rich's
  width-collapse or truncation. The longest command ([4]) breaks at an
  argument boundary — never soft-wrapped.
- Cell text is built with `rich.text.Text` — the bracketed `[1]` keys
  must not be parsed as rich markup.
- `getchar` (single keystroke: termios on POSIX, msvcrt on Windows) and
  `run_command` are module-level seams so tests can script input and
  capture dispatch without a real TTY or subprocess.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from secret_guard.term import accent_console, ask, say


def getchar() -> str:
    """Read one keystroke without waiting for Enter (cross-platform).

    POSIX uses cbreak mode (ISIG stays on, so Ctrl+C still raises
    KeyboardInterrupt); Windows uses `msvcrt.getwch`. Returns "" on EOF.
    """
    if os.name == "nt":  # pragma: no cover - exercised on Windows
        import msvcrt

        return msvcrt.getwch()
    import termios
    import tty

    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        return sys.stdin.read(1)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def _stdin_isatty() -> bool:
    return sys.stdin.isatty()


# key -> (description, CLI args, display string). The display keeps the
# exact `secret-guard ...` equivalent; only [4] (the longest) carries an
# explicit line break at an argument boundary to fit 80 columns.
ACTIONS: dict[str, tuple[str, list[str] | None, str]] = {
    "1": ("Scan Staged Changes", ["scan"], "secret-guard scan"),
    "2": ("Scan Staged + Live Verify", ["scan", "--verify"], "secret-guard scan --verify"),
    "3": ("Audit All Tracked Files", ["scan", "--all"], "secret-guard scan --all"),
    "4": (
        "Audit All (Ignore Comments & Tests)",
        ["scan", "--all", "--ignore-comments", "--ignore-tests"],
        "secret-guard scan --all\n  --ignore-comments --ignore-tests",
    ),
    "5": ("Scan Commit History (Last 100)", ["scan-history"], "secret-guard scan-history"),
    "6": ("Create / Refresh Baseline", ["baseline"], "secret-guard baseline"),
    "7": ("Install Pre-Commit Hook", ["install"], "secret-guard install"),
    "8": ("Initialize .secretguard.yml", ["init"], "secret-guard init"),
    "9": ("Connect GitHub Repo (Picker)", ["connect"], "secret-guard connect"),
    "0": ("Exit", None, ""),
}

# toggle key -> (label, flag, default_on). `Use Baseline` is inverted:
# ON means the baseline is applied (no flag); OFF appends --no-baseline.
TOGGLES: dict[str, tuple[str, str, bool]] = {
    "c": ("Ignore Comments", "--ignore-comments", False),
    "t": ("Ignore Tests", "--ignore-tests", False),
    "v": ("Live Verify", "--verify", False),
    "b": ("Use Baseline", "--no-baseline", True),
}

# Which modifier flags each command accepts (v0.3.0 CLI surface).
SUPPORTED_FLAGS: dict[str, frozenset[str]] = {
    "scan": frozenset({"--ignore-comments", "--ignore-tests", "--verify", "--no-baseline"}),
    "scan-history": frozenset({"--no-baseline"}),
    "baseline": frozenset(),
    "install": frozenset(),
    "init": frozenset(),
}


def default_toggles() -> dict[str, bool]:
    return {key: on for key, (_label, _flag, on) in TOGGLES.items()}


def read_global_hook_state() -> str:
    """Live [G] state: 'missing' | 'on' | 'off' (see secret_guard.hooks)."""
    from secret_guard.hooks import global_hook_state

    return global_hook_state()


GLOBAL_HOOK_FLIP: dict[str, list[str]] = {
    "missing": ["install", "--global"],
    "on": ["hook", "off", "--global"],
    "off": ["hook", "on", "--global"],
}


def global_hook_flip_command(state: str) -> list[str]:
    return list(GLOBAL_HOOK_FLIP[state])


def action_base(action_key: str) -> list[str] | None:
    """Base CLI args for an action under current system state.

    [7] installs globally when no global hook is active yet, and the
    repository-local hook otherwise — the row shows the exact command
    that will run, so the choice is always visible.
    """
    entry = ACTIONS.get(action_key)
    if entry is None or entry[1] is None:
        return None
    if action_key == "7":
        if read_global_hook_state() == "missing":
            return ["install", "--global"]
        return ["install"]
    return list(entry[1])


def resolve_args(
    action_key: str, toggles: dict[str, bool], *, base: list[str] | None = None,
) -> list[str] | None:
    """Build the CLI args for `action_key` under the given toggle state.

    Toggle flags are appended only when the underlying command supports
    them and the flag is not already part of the action's base command.
    `Use Baseline` OFF appends `--no-baseline`.
    """
    if base is None:
        entry = ACTIONS.get(action_key)
        if entry is None or entry[1] is None:
            return None
        base = entry[1]
    args = list(base)
    command = args[0]
    supported = SUPPORTED_FLAGS.get(command, frozenset())
    for key, (_label, flag, _on) in TOGGLES.items():
        wanted = toggles.get(key, TOGGLES[key][2])
        is_baseline_toggle = key == "b"
        enabled = (not wanted) if is_baseline_toggle else wanted
        if enabled and flag in supported and flag not in args:
            args.append(flag)
    return args


def format_command(args: list[str]) -> str:
    return "secret-guard " + " ".join(args)


def run_command(args: list[str], cwd: str | None = None) -> int:
    """Execute one CLI action and return its exit code.

    Runs the real CLI as a child process (`python -m secret_guard`, the
    same entry point the pre-commit hook uses) with stdio inherited, so
    colors and output stream through untouched. ``cwd`` selects the
    repository the action runs against (the [R] working repo).
    """
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "secret_guard", *args], cwd=cwd,
        )
        return int(completed.returncode)
    except OSError:
        sys.stderr.write("Error: failed to run secret-guard.\n")
        return 2


def _find_repo_root(path: Path) -> Path | None:
    """Nearest Git repository root at or above ``path`` (None outside)."""
    for candidate in (path, *path.parents):
        if (candidate / ".git").exists() or (candidate / ".git").is_file():
            return candidate
    return None


def repo_display_name(path: Path) -> str:
    """owner/repo from the origin remote, falling back to the folder name."""
    result = subprocess.run(
        ["git", "remote", "get-url", "origin"],
        cwd=str(path), capture_output=True, text=True,
    )
    if result.returncode == 0:
        from secret_guard.cli import _owner_repo_of

        owner_repo = _owner_repo_of((result.stdout or "").strip())
        if owner_repo:
            return owner_repo
    return path.name


def discover_repos() -> list[tuple[str, Path]]:
    """Local clones under the default clone root (fast, offline)."""
    from secret_guard.cli import _default_clone_root

    root = _default_clone_root()
    found: list[tuple[str, Path]] = []
    if root.is_dir():
        for child in sorted(root.iterdir()):
            if child.is_dir() and (
                (child / ".git").exists() or (child / ".git").is_file()
            ):
                found.append((repo_display_name(child), child))
    return found


def _repo_choices() -> list[tuple[str, Path]]:
    """Working-repo candidates: current folder first, then local clones."""
    choices: list[tuple[str, Path]] = []
    seen: set[Path] = set()
    root = _find_repo_root(Path.cwd())
    if root is not None:
        choices.append(("current folder", root))
        seen.add(root.resolve())
    for name, path in discover_repos():
        if path.resolve() not in seen:
            choices.append((name, path))
            seen.add(path.resolve())
    return choices


def _pick_working_repo(console, choices) -> tuple[str, Path] | None:
    """Numbered picker over local repositories; None on cancel/EOF."""
    if not choices:
        console.print(
            "No repositories found here - run [9] connect first.", style="yellow"
        )
        return None
    for i, (name, path) in enumerate(choices, start=1):
        console.print(f"  [{i}] {name}  ({path})")
    while True:
        try:
            choice = ask("Select repository: ").strip()
        except (EOFError, KeyboardInterrupt):
            return None
        if choice in ("0", ""):
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(choices):
            return choices[int(choice) - 1]
        needle = choice.lower()
        matches = [
            c for c in choices
            if c[0].lower() == needle or c[0].split("/")[-1].lower() == needle
        ]
        if len(matches) == 1:
            return matches[0]
        console.print("Invalid selection. Enter a number or [0].", style="red")


def render_menu(
    console,
    toggles: dict[str, bool],
    workname: str | None = None,
    outside_repo: bool = False,
) -> None:
    """Draw the Command Matrix panel (grid + toggles + prompt hint)."""
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    grid = Table.grid(padding=(0, 2))
    grid.add_column(width=39, no_wrap=True)
    grid.add_column(width=34, no_wrap=True)
    for key, (description, _args, display) in ACTIONS.items():
        label = Text()
        label.append(f"[{key}] ", style="bold cyan")
        label.append(description)
        if key == "7":  # local vs global hook setup depends on system state
            base = action_base(key)
            display = format_command(base) if base else display
        grid.add_row(label, Text(display))
    for row in (1, 2):  # spacer rows keep the grid from feeling cramped
        grid.add_row(Text(""), Text(""))

    toggle_grid = Table.grid(padding=(0, 2))
    toggle_grid.add_column(width=24, no_wrap=True)
    toggle_grid.add_column(width=21, no_wrap=True)
    toggle_rows = (("c", "t"), ("v", "b"))
    for left, right in toggle_rows:
        cells = []
        for key in (left, right):
            label, _flag, _on = TOGGLES[key]
            cell = Text()
            cell.append(f"[{key.upper()}] ", style="bold")
            cell.append(f"{label}: ")
            state = toggles.get(key, TOGGLES[key][2])
            cell.append("ON" if state else "OFF", style="green" if state else "dim")
            cells.append(cell)
        toggle_grid.add_row(*cells)

    panel = Panel(
        grid,
        title="secret-guard Command Matrix",
        border_style="cyan",
        padding=(1, 1),
    )
    console.print(panel)
    console.print(toggle_grid)

    state = read_global_hook_state()
    g_line = Text()
    g_line.append("[G] ", style="bold")
    g_line.append("Global Hook: ")
    if state == "missing":
        g_line.append("Not Installed", style="yellow")
    elif state == "on":
        g_line.append("ON", style="green")
    else:
        g_line.append("OFF", style="dim")
    console.print(g_line)

    r_line = Text()
    r_line.append("[R] ", style="bold")
    r_line.append("Working repo: ")
    r_line.append(workname or "current folder", style="green" if workname else "dim")
    console.print(r_line)
    if outside_repo:
        console.print(
            Text(
                "Not inside a Git repository - press [R] to pick one.",
                style="yellow",
            )
        )

    console.print(Text("Toggles apply to [1]-[5]; [B] OFF adds --no-baseline; [G] flips the global hook.", style="dim"))
    prompt = Text()
    prompt.append("Select ", style="bold")
    prompt.append("[0-9]", style="bold cyan")
    prompt.append(" (or ", style="bold")
    prompt.append("C/T/V/B", style="bold")
    prompt.append(" to toggle, R to pick a repo): ", style="bold")
    console.print(prompt, end="")


def run_menu(console=None) -> int:
    """Run the interactive matrix. Returns the process exit code.

    After each action the grid returns, so several tasks can run in one
    session. The menu exits with the LAST action's exit code (default 0
    before any action runs) via [0], ESC, Ctrl+C, or EOF.
    """
    if not _stdin_isatty():
        say("Error: interactive menu requires a terminal (TTY).", err=True)
        return 2

    if console is None:
        console = accent_console()
    toggles = default_toggles()
    last_code = 0
    outside = _find_repo_root(Path.cwd()) is None
    workname: str | None = None
    workdir: Path | None = None
    if outside:
        picked = _pick_working_repo(console, _repo_choices())
        if picked is not None:
            workname, workdir = picked
    try:
        while True:
            render_menu(
                console, toggles, workname=workname,
                outside_repo=outside and workdir is None,
            )
            key = getchar()
            if key in ("\x03", "\x04", "\x1b", ""):  # Ctrl+C / Ctrl+D / ESC / EOF
                console.print("")
                console.print("Goodbye.")
                return last_code
            if key in ("\r", "\n"):
                console.print("")
                continue
            lowered = key.lower()
            if lowered == "g":
                args = global_hook_flip_command(read_global_hook_state())
                console.print("")
                console.print(f"$ {format_command(args)}", style="bold yellow")
                code = run_command(args)
                if code != 0:
                    console.print(f"Global hook update failed (exit {code}).", style="red")
                console.print("")
                continue
            if lowered == "r":
                picked = _pick_working_repo(console, _repo_choices())
                if picked is not None:
                    workname, workdir = picked
                console.print("")
                continue
            if lowered in TOGGLES:
                toggles[lowered] = not toggles[lowered]
                console.print("")
                continue
            if key in ACTIONS:
                console.print("")
                args = resolve_args(key, toggles, base=action_base(key))
                if args is None:  # [0] Exit
                    return last_code
                console.print(f"$ {format_command(args)}", style="bold yellow")
                if workdir is not None and key in "12345678":
                    last_code = run_command(args, cwd=str(workdir))
                else:
                    last_code = run_command(args)
                console.print("")
                continue
            shown = repr(key) if key.isprintable() else "control key"
            console.print("")
            console.print(f"Invalid choice: {shown}. Enter 0-9, or C/T/V/B to toggle.", style="red")
    except (KeyboardInterrupt, EOFError):
        console.print("")
        console.print("Goodbye.")
        return last_code
