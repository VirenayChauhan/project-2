"""GitHub repo fetching + guided gh install/login — 100% offline tests."""

import json
import subprocess

import pytest

from secret_guard import github_repos as ghr
from secret_guard.models import OperationalError


class FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


@pytest.fixture
def recorder(monkeypatch):
    calls = []
    replies = []

    def fake_run_process(args, *, capture=True, timeout=None, cwd=None):
        calls.append(list(args))
        if replies:
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply
        return FakeProc()

    monkeypatch.setattr(ghr, "run_process", fake_run_process)
    return calls, replies


# ---- find_gh ----

def test_find_gh_which(monkeypatch):
    monkeypatch.setattr(ghr.shutil, "which", lambda name: "/usr/bin/gh")
    assert ghr.find_gh() == "/usr/bin/gh"


def test_find_gh_windows_standard_path(monkeypatch, tmp_path):
    monkeypatch.setattr(ghr.shutil, "which", lambda name: None)
    monkeypatch.setattr(ghr.sys, "platform", "win32")
    fake_bin = tmp_path / "GitHub CLI"
    fake_bin.mkdir()
    fake_exe = fake_bin / "gh.exe"
    fake_exe.write_text("")
    monkeypatch.setenv("PROGRAMFILES", str(tmp_path))
    assert ghr.find_gh() == str(fake_exe)


def test_find_gh_missing(monkeypatch):
    monkeypatch.setattr(ghr.shutil, "which", lambda name: None)
    assert ghr.find_gh() is None


# ---- gh_authenticated ----

def test_gh_authenticated(recorder):
    calls, replies = recorder
    replies.append(FakeProc(0))
    assert ghr.gh_authenticated("/usr/bin/gh") is True
    replies.append(FakeProc(1))
    assert ghr.gh_authenticated("/usr/bin/gh") is False
    replies.append(OSError())  # process could not run at all
    assert ghr.gh_authenticated("/usr/bin/gh") is False


# ---- platform install commands ----

def test_platform_install_command(monkeypatch):
    monkeypatch.setattr(ghr.sys, "platform", "win32")
    assert ghr.platform_install_command().startswith("winget install --id GitHub.cli")
    monkeypatch.setattr(ghr.sys, "platform", "darwin")
    assert ghr.platform_install_command() == "brew install gh"
    monkeypatch.setattr(ghr.sys, "platform", "linux")
    monkeypatch.setattr(ghr.shutil, "which", lambda name: "/usr/bin/dnf" if name == "dnf" else None)
    assert ghr.platform_install_command() == "sudo dnf install gh"
    monkeypatch.setattr(ghr.shutil, "which", lambda name: None)
    assert ghr.platform_install_command() == "sudo apt install gh"


# ---- ensure_gh (guided install + login) ----

def test_ensure_gh_installs_then_logs_in(monkeypatch, recorder):
    calls, replies = recorder
    answers = iter([True, True])
    monkeypatch.setattr(ghr, "ask_yes_no", lambda prompt, default: next(answers))
    # Not installed until the installer runs; not logged in until login runs.
    found = {"first": True}

    def find_gh():
        if found["first"]:
            found["first"] = False
            return None
        return "/opt/gh"

    monkeypatch.setattr(ghr, "find_gh", find_gh)
    monkeypatch.setattr(ghr, "gh_authenticated", lambda gh: any("login" in c for c in calls))
    monkeypatch.setattr(ghr, "_token", lambda: None)

    result = ghr.ensure_gh(interactive=True)
    assert result == "/opt/gh"
    assert any(c[0] in ("sudo", "brew", "winget") for c in calls)  # installer ran
    assert ["/opt/gh", "auth", "login", "--web", "--git-protocol", "https"] in calls


def test_ensure_gh_decline_install(monkeypatch, recorder):
    monkeypatch.setattr(ghr, "find_gh", lambda: None)
    monkeypatch.setattr(ghr, "_token", lambda: None)
    monkeypatch.setattr(ghr, "ask_yes_no", lambda prompt, default: False)
    with pytest.raises(OperationalError):
        ghr.ensure_gh(interactive=True)


def test_ensure_gh_decline_login(monkeypatch, recorder):
    monkeypatch.setattr(ghr, "find_gh", lambda: "/usr/bin/gh")
    monkeypatch.setattr(ghr, "gh_authenticated", lambda gh: False)
    monkeypatch.setattr(ghr, "_token", lambda: None)
    monkeypatch.setattr(ghr, "ask_yes_no", lambda prompt, default: False)
    with pytest.raises(OperationalError):
        ghr.ensure_gh(interactive=True)


def test_ensure_gh_login_failure(monkeypatch, recorder):
    calls, replies = recorder
    replies.append(FakeProc(1))  # gh auth login exits non-zero
    monkeypatch.setattr(ghr, "find_gh", lambda: "/usr/bin/gh")
    monkeypatch.setattr(ghr, "gh_authenticated", lambda gh: False)
    monkeypatch.setattr(ghr, "_token", lambda: None)
    monkeypatch.setattr(ghr, "ask_yes_no", lambda prompt, default: True)
    with pytest.raises(OperationalError, match="login"):
        ghr.ensure_gh(interactive=True)


def test_ensure_gh_non_interactive(monkeypatch):
    monkeypatch.setattr(ghr, "find_gh", lambda: None)
    monkeypatch.setattr(ghr, "_token", lambda: None)
    with pytest.raises(OperationalError) as exc:
        ghr.ensure_gh(interactive=False)
    assert "gh auth login" in str(exc.value)


# ---- fetch_repos ----

GH_JSON = json.dumps([
    {"nameWithOwner": "octo/repo", "url": "https://github.com/octo/repo",
     "defaultBranchRef": {"name": "main"}, "isPrivate": True},
    {"nameWithOwner": "octo/tools", "url": "https://github.com/octo/tools",
     "defaultBranchRef": None, "isPrivate": False},
])


def test_fetch_repos_via_gh(monkeypatch, recorder):
    calls, replies = recorder
    replies.append(FakeProc(0, GH_JSON))
    monkeypatch.setattr(ghr, "find_gh", lambda: "/usr/bin/gh")
    monkeypatch.setattr(ghr, "gh_authenticated", lambda gh: True)
    repos = ghr.fetch_repos(interactive=False)
    assert [(r.name_with_owner, r.private, r.default_branch) for r in repos] == [
        ("octo/repo", True, "main"),
        ("octo/tools", False, "main"),  # null defaultBranchRef falls back to main
    ]
    assert "repo" in calls[0] and "list" in calls[0] and "--json" in calls[0]


def test_fetch_repos_gh_bad_json(monkeypatch, recorder):
    calls, replies = recorder
    replies.append(FakeProc(0, "not json"))
    monkeypatch.setattr(ghr, "find_gh", lambda: "/usr/bin/gh")
    monkeypatch.setattr(ghr, "gh_authenticated", lambda gh: True)
    with pytest.raises(OperationalError, match="JSON"):
        ghr.fetch_repos(interactive=False)


def test_fetch_repos_api_fallback_with_token(monkeypatch, recorder):
    seen = {}

    class FakeResponse:
        status = 200

        def read(self):
            return json.dumps([
                {"full_name": "octo/api-repo", "html_url": "https://github.com/octo/api-repo",
                 "default_branch": "trunk", "private": True},
            ]).encode()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout=None):
        seen["auth"] = request.get_header("Authorization")
        seen["ua"] = request.get_header("User-agent")
        return FakeResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    monkeypatch.setattr(ghr, "find_gh", lambda: None)
    monkeypatch.setenv("GITHUB_TOKEN", "tkn")  # nosecret
    repos = ghr.fetch_repos(interactive=False)
    assert [r.name_with_owner for r in repos] == ["octo/api-repo"]
    assert seen["auth"] == "Bearer tkn"
    assert seen["ua"] == ghr.USER_AGENT


def test_fetch_repos_api_error(monkeypatch):
    import urllib.error

    def fake_urlopen(request, timeout=None):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    monkeypatch.setattr(ghr, "find_gh", lambda: None)
    monkeypatch.setenv("GITHUB_TOKEN", "tkn")  # nosecret
    with pytest.raises(OperationalError, match="API"):
        ghr.fetch_repos(interactive=False)


def test_fetch_repos_no_credentials_non_interactive(monkeypatch):
    monkeypatch.setattr(ghr, "find_gh", lambda: None)
    monkeypatch.setattr(ghr, "_token", lambda: None)
    with pytest.raises(OperationalError) as exc:
        ghr.fetch_repos(interactive=False)
    message = str(exc.value)
    assert message == ghr.NO_AUTH_MESSAGE  # single clear message
    assert "gh auth login" in message and "GITHUB_TOKEN" in message


# ---- ask_yes_no ----

def test_ask_yes_no(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    assert ghr.ask_yes_no("Go?", default=False) is True
    monkeypatch.setattr("builtins.input", lambda prompt="": "")
    assert ghr.ask_yes_no("Go?", default=False) is False
    assert ghr.ask_yes_no("Go?", default=True) is True

    def eof(prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", eof)
    assert ghr.ask_yes_no("Go?", default=True) is True
