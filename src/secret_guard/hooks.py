"""Git hook installation and toggling (local + global).

The global hook lives in `~/.git-hooks/pre-commit` with
`git config --global core.hooksPath` pointed at it. The generated script:

1. exits 0 immediately when `secretguard.enabled` is `false` (local
   config overrides global, so `hook off` in one repo can silence a
   global install),
2. chains the repository's own `.git/hooks/pre-commit` first (via
   `git rev-parse --git-dir`, which never resolves to the hooksPath
   itself, so there is no recursion), so pre-existing repo hooks keep
   working even though `core.hooksPath` bypasses them,
3. runs `sys.executable -m secret_guard scan`.

Every generated script is marked with `HOOK_MARKER` so `hook status`
can tell our hooks apart from unrelated ones, and any foreign
`pre-commit` is backed up to `pre-commit.bak` before being replaced.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path

from secret_guard.models import OperationalError

HOOK_MARKER = "# Installed by secret-guard"
GLOBAL_HOOKS_DIRNAME = ".git-hooks"


def global_hooks_dir() -> Path:
    return Path.home() / GLOBAL_HOOKS_DIRNAME


def _run_git(*args: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["git", *args], capture_output=True, timeout=30)
    except FileNotFoundError:
        raise OperationalError("git executable not found on PATH. Install git and try again.") from None
    except subprocess.TimeoutExpired:
        raise OperationalError("git command timed out.") from None


def _python_path() -> str:
    # Forward slashes are safe under Git for Windows' sh (MSYS), where
    # backslash paths inside shlex.quote can be mangled.
    return sys.executable.replace("\\", "/")


def render_local_hook() -> str:
    """Pre-commit script for a single repository (or a custom hooksPath)."""
    return (
        "#!/bin/sh\n"
        f"{HOOK_MARKER} — do not edit.\n"
        '# Exit silently when secret-guard is disabled for this scope.\n'
        'if [ "$(git config --bool secretguard.enabled 2>/dev/null)" = "false" ]; then\n'
        "    exit 0\n"
        "fi\n"
        f"exec {shlex.quote(_python_path())} -m secret_guard scan\n"
    )


def render_global_hook() -> str:
    """Pre-commit script for `core.hooksPath` global installs."""
    return (
        "#!/bin/sh\n"
        f"{HOOK_MARKER} (global) — do not edit.\n"
        '# Exit silently when secret-guard is disabled (local overrides global).\n'
        'if [ "$(git config --bool secretguard.enabled 2>/dev/null)" = "false" ]; then\n'
        "    exit 0\n"
        "fi\n"
        '# Run the repository\'s own hook first so existing hooks keep working.\n'
        'repo_hook="$(git rev-parse --git-dir 2>/dev/null)/hooks/pre-commit"\n'
        'if [ -f "$repo_hook" ]; then\n'
        '    if [ -x "$repo_hook" ]; then\n'
        '        "$repo_hook" "$@" || exit $?\n'
        "    else\n"
        '        sh "$repo_hook" "$@" || exit $?\n'
        "    fi\n"
        "fi\n"
        f"exec {shlex.quote(_python_path())} -m secret_guard scan\n"
    )


def is_our_hook(path: Path) -> bool:
    try:
        return HOOK_MARKER in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def hooks_in_repo() -> bool:
    result = _run_git("rev-parse", "--is-inside-work-tree")
    return result.returncode == 0 and result.stdout.decode("utf-8", "replace").strip() == "true"


def write_hook(path: Path, content: str) -> tuple[str, str | None]:
    """Write a hook script. Returns (status, backup_message): status is
    "unchanged" when the identical script was already present, else
    "written"; backup_message is set when a foreign hook was preserved
    as `pre-commit.bak`."""
    backup_message = None
    if path.exists():
        existing = path.read_text(encoding="utf-8", errors="replace")
        if existing == content:
            return "unchanged", None
        backup = path.with_name(path.name + ".bak")
        backup.write_text(existing, encoding="utf-8")
        backup_message = f"Backed up existing hook to {backup}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    try:
        os.chmod(path, 0o755)
    except OSError:
        pass  # exec bit is meaningless on some platforms (e.g. Windows)
    return "written", backup_message


# ---- git config plumbing ----

def config_value(key: str, *, scope: str | None = None) -> str | None:
    args = ["config"]
    if scope:
        args.append(f"--{scope}")
    args += ["--get", key]
    result = _run_git(*args)
    if result.returncode != 0:
        return None
    value = result.stdout.decode("utf-8", errors="replace").strip()
    return value or None


def set_config(key: str, value: str, *, scope: str) -> None:
    result = _run_git("config", f"--{scope}", key, value)
    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise OperationalError(f"git config failed: {stderr or 'unknown error'}")


def set_enabled(value: bool, *, scope: str) -> None:
    set_config("secretguard.enabled", "true" if value else "false", scope=scope)


def read_enabled(*, scope: str | None = None) -> bool:
    """Effective enabled state; unset counts as enabled (the default)."""
    raw = config_value("secretguard.enabled", scope=scope)
    return raw is None or raw.strip().lower() not in ("false", "no", "off", "0")


def global_hooks_path() -> str | None:
    return config_value("core.hooksPath", scope="global")


def global_hooks_active() -> bool:
    """True when the global hook file exists and core.hooksPath points at it."""
    hook = global_hooks_dir() / "pre-commit"
    if not is_our_hook(hook):
        return False
    current = global_hooks_path()
    if current is None:
        return False
    return Path(os.path.expanduser(current)) == global_hooks_dir()


def global_hook_state() -> str:
    """'missing' | 'on' | 'off' — for the menu's [G] display."""
    if not global_hooks_active():
        return "missing"
    return "on" if read_enabled(scope="global") else "off"


# ---- install --global ----

def install_global(force: bool = False) -> list[str]:
    """Install and activate the global hook. Returns user-facing messages.

    If `core.hooksPath` already points at a custom directory, abort with
    OperationalError unless `force` — taking over would break the hooks
    that directory is serving. Hook files themselves are never overwritten
    without a `pre-commit.bak` backup.
    """
    hooks_dir = global_hooks_dir()
    current = global_hooks_path()
    messages: list[str] = []
    if current is not None:
        current_expanded = Path(os.path.expanduser(current))
        if current_expanded != hooks_dir:
            if not force:
                raise OperationalError(
                    f"core.hooksPath is already set to '{current}'.\n"
                    f"Pass --force to point it at '{hooks_dir}' "
                    "(existing hooks there are backed up, not deleted)."
                )
            messages.append(
                f"Replacing global core.hooksPath ('{current}' -> '{hooks_dir}')."
            )

    hook_path = hooks_dir / "pre-commit"
    _status, backup_message = write_hook(hook_path, render_global_hook())
    if backup_message:
        messages.append(backup_message)
    set_config("core.hooksPath", hooks_dir.as_posix(), scope="global")
    set_enabled(True, scope="global")
    messages.append(f"Installed global pre-commit hook at {hook_path}")
    messages.append(f"core.hooksPath (global) -> {hooks_dir}")
    messages.append("Global guard is ON (toggle: secret-guard hook on|off --global).")
    return messages


# ---- status ----

def hook_status_lines(in_repo: bool) -> list[str]:
    """One line per scope: installed? + guard ON/OFF."""
    lines = []

    # Local scope: raw repo hook path (git-dir/hooks), not hooksPath.
    if not in_repo:
        lines.append("local:  not in a Git repository")
    else:
        result = _run_git("rev-parse", "--git-dir")
        git_dir = Path(result.stdout.decode("utf-8", errors="replace").strip() or ".git")
        if not git_dir.is_absolute():
            toplevel = _run_git("rev-parse", "--show-toplevel")
            root = Path(toplevel.stdout.decode("utf-8", errors="replace").strip() or ".")
            git_dir = root / git_dir
        hook = git_dir / "hooks" / "pre-commit"
        if is_our_hook(hook):
            install_word = "hook installed"
        elif hook.exists():
            install_word = "hook not installed (a different pre-commit hook is in place)"
        else:
            install_word = "hook not installed"
        guard = "ON" if read_enabled() else "OFF"  # effective: local overrides global
        lines.append(f"local:  {install_word}, guard {guard}")

    # Global scope.
    hook = global_hooks_dir() / "pre-commit"
    if is_our_hook(hook):
        install_word = "hook installed"
        if not global_hooks_active():
            current = global_hooks_path() or "(unset)"
            install_word += f", inactive (core.hooksPath: {current})"
    else:
        install_word = "hook not installed"
    guard = "ON" if read_enabled(scope="global") else "OFF"
    lines.append(f"global: {install_word}, guard {guard}")
    return lines
