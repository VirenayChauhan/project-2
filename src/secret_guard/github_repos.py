"""Zero-dependency GitHub repository listing with guided `gh` setup.

Used by `secret-guard connect` so nobody has to type repository URLs or
set up the GitHub CLI by hand:

1. If `gh` is installed and authenticated, list repos with
   `gh repo list --limit 30 --json nameWithOwner,url,defaultBranchRef,isPrivate`.
2. Else if `GITHUB_TOKEN`/`GH_TOKEN` is set, fall back to the stdlib
   `urllib` GitHub API (`GET https://api.github.com/user/repos`) with a
   `User-Agent` header.
3. Else, on an interactive TTY, offer to install `gh` (native package
   manager per platform) and to `gh auth login --web --git-protocol https`,
   then list via `gh`.
4. Non-interactive without credentials: a clear single-line error that
   tells the user how to authenticate or to pass a repo path/URL directly.

All external processes go through the `run_process` seam so tests are
100% offline; all prompts go through `ask_yes_no`.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

from secret_guard.term import ask

from secret_guard import __version__
from secret_guard.models import OperationalError

USER_AGENT = f"py-secret-guard/{__version__}"
TOKEN_ENV_VARS = ("GITHUB_TOKEN", "GH_TOKEN")
REPO_LIST_LIMIT = 30

NO_AUTH_MESSAGE = (
    "cannot list GitHub repositories without authentication: "
    "install GitHub CLI and run 'gh auth login', set GITHUB_TOKEN, "
    "or pass a repo path/URL directly (secret-guard connect owner/repo)."
)


@dataclass
class Repo:
    name_with_owner: str  # "owner/repo"
    url: str              # https://github.com/owner/repo
    default_branch: str
    private: bool


# ---- process / prompt seams (mocked in tests) ----

def run_process(args: list[str], *, capture: bool = True, timeout: float | None = 60,
                cwd: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=capture, timeout=timeout, cwd=cwd, text=True)


def ask_yes_no(prompt: str, default: bool) -> bool:
    """Ask a [Y/n] / [y/N] question on the terminal. EOF -> default."""
    suffix = "[Y/n] " if default else "[y/N] "
    try:
        answer = ask(f"{suffix}{prompt} ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return default
    if not answer:
        return default
    return answer in ("y", "yes")


# ---- gh discovery ----

def find_gh() -> str | None:
    """Locate the gh executable, including Windows' default install dir
    (a freshly installed gh is often absent from this process's PATH)."""
    found = shutil.which("gh")
    if found:
        return found
    if sys.platform == "win32":
        for env in ("PROGRAMFILES", "PROGRAMFILES(X86)"):
            base = os.environ.get(env)
            if base:
                candidate = os.path.join(base, "GitHub CLI", "gh.exe")
                if os.path.exists(candidate):
                    return candidate
    return None


def gh_authenticated(gh: str) -> bool:
    try:
        result = run_process([gh, "auth", "status"], timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def _token() -> str | None:
    for name in TOKEN_ENV_VARS:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return None


def platform_install_command() -> str | None:
    """Native gh installer command for this platform (None if unknown)."""
    if sys.platform == "win32":
        return "winget install --id GitHub.cli -e --accept-source-agreements --accept-package-agreements"
    if sys.platform == "darwin":
        return "brew install gh"
    if shutil.which("dnf"):
        return "sudo dnf install gh"
    return "sudo apt install gh"


# ---- guided setup ----

def ensure_gh(interactive: bool) -> str:
    """Return a path to an authenticated gh, guiding install/login on a
    TTY. Raises OperationalError when that is not possible."""
    gh = find_gh()
    if gh and gh_authenticated(gh):
        return gh

    if _token():
        raise OperationalError(NO_AUTH_MESSAGE)  # urllib fallback handles this caller-side

    if not interactive:
        raise OperationalError(NO_AUTH_MESSAGE)

    if gh is None:
        command = platform_install_command()
        if command is None:
            raise OperationalError(NO_AUTH_MESSAGE)
        print(f"The GitHub CLI installer for this system is: {command}")
        if not ask_yes_no("GitHub CLI (gh) is not installed. Install it now?", default=True):
            raise OperationalError(NO_AUTH_MESSAGE)
        try:
            run_process(shlex.split(command), capture=False, timeout=900)
        except (OSError, subprocess.TimeoutExpired):
            raise OperationalError(f"failed to run the installer: {command}") from None
        gh = find_gh()  # re-check; may live outside this process's PATH
        if gh is None:
            raise OperationalError(
                "GitHub CLI installer finished but 'gh' is not on PATH yet. "
                "Open a new terminal and re-run, or pass a repo path/URL directly."
            )

    if not gh_authenticated(gh):
        if not ask_yes_no("You are not logged into GitHub CLI. Log in via browser now?", default=True):
            raise OperationalError(NO_AUTH_MESSAGE)
        try:
            # Interactive on purpose: the browser login flow needs the TTY.
            result = run_process([gh, "auth", "login", "--web", "--git-protocol", "https"],
                                 capture=False, timeout=600)
        except (OSError, subprocess.TimeoutExpired):
            raise OperationalError("GitHub CLI login failed.") from None
        if result.returncode != 0 or not gh_authenticated(gh):
            raise OperationalError("GitHub CLI login did not complete. Run 'gh auth login' and retry.")
    return gh


# ---- repository listing ----

def _repo_from_gh_json(entry: dict) -> Repo:
    branch = entry.get("defaultBranchRef") or {}
    return Repo(
        name_with_owner=entry.get("nameWithOwner", ""),
        url=entry.get("url", ""),
        default_branch=branch.get("name") or "main",
        private=bool(entry.get("isPrivate")),
    )


def _fetch_via_gh(gh: str) -> list[Repo]:
    result = run_process(
        [gh, "repo", "list", "--limit", str(REPO_LIST_LIMIT),
         "--json", "nameWithOwner,url,defaultBranchRef,isPrivate"],
        timeout=60,
    )
    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        raise OperationalError(f"'gh repo list' failed: {stderr or 'unknown error'}")
    try:
        entries = json.loads(result.stdout or "[]")
    except json.JSONDecodeError:
        raise OperationalError("'gh repo list' returned unreadable JSON.") from None
    return [_repo_from_gh_json(e) for e in entries]


def _fetch_via_api(token: str) -> list[Repo]:
    request = urllib.request.Request(
        f"https://api.github.com/user/repos?per_page={REPO_LIST_LIMIT}&sort=updated",
        headers={"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT,
                 "Accept": "application/vnd.github+json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            entries = json.loads(response.read() or b"[]")
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError,
            json.JSONDecodeError) as e:
        raise OperationalError(f"GitHub API request failed: {e}") from None
    return [
        Repo(
            name_with_owner=e.get("full_name", ""),
            url=e.get("html_url", ""),
            default_branch=e.get("default_branch") or "main",
            private=bool(e.get("private")),
        )
        for e in entries
    ]


def fetch_repos(*, interactive: bool) -> list[Repo]:
    """The authenticated user's repositories (most recent first)."""
    gh = find_gh()
    if gh and gh_authenticated(gh):
        return _fetch_via_gh(gh)
    token = _token()
    if token:
        return _fetch_via_api(token)
    if interactive:
        gh = ensure_gh(interactive=True)
        return _fetch_via_gh(gh)
    raise OperationalError(NO_AUTH_MESSAGE)
