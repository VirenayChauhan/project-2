"""Global/local hook installation and toggling (v0.5.0).

Every test isolates HOME (hook directory) and GIT_CONFIG_GLOBAL (global
git config) so nothing touches the developer's real configuration.
"""

import os
import subprocess
import sys

import pytest
from typer.testing import CliRunner

from secret_guard.cli import app

runner = CliRunner()

AWS_KEY = "AKIA" + "1234567890ABCDEF"  # nosecret


def _combined_output(result):
    parts = [result.output]
    try:
        err = result.stderr
    except (ValueError, AttributeError):
        return result.output
    if err and err not in result.output:
        parts.append(err)
    return "\n".join(parts)


def _isolate(monkeypatch, base):
    home = base / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Path.home() on Windows
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / "gitconfig"))
    return home


@pytest.fixture
def hook_env(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    return _isolate(monkeypatch, git_repo)


@pytest.fixture
def hook_env_norepo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return _isolate(monkeypatch, tmp_path)


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def global_config(home, key):
    return git(home, "config", "--global", "--get", key) or None


# ---- install --global ----

def test_install_global(hook_env):
    home = hook_env
    result = runner.invoke(app, ["install", "--global"])
    assert result.exit_code == 0

    hook = home / ".git-hooks" / "pre-commit"
    assert hook.exists()
    content = hook.read_text(encoding="utf-8")
    assert content.startswith("#!/bin/sh")
    assert sys.executable.replace("\\", "/") in content  # forward slashes
    assert "-m secret_guard scan" in content
    # Script structure: disable check first, chain next, scan last.
    assert content.index("secretguard.enabled") < content.index("repo_hook")
    assert content.index("repo_hook") < content.index("-m secret_guard scan")

    assert global_config(home, "core.hooksPath") == (home / ".git-hooks").as_posix()
    assert global_config(home, "secretguard.enabled") == "true"
    assert "Installed global pre-commit hook" in result.output
    if sys.platform != "win32":
        assert os.access(hook, os.X_OK)


def test_install_global_conflict_requires_force(hook_env):
    home = hook_env
    custom = home / "custom-hooks"
    custom.mkdir()
    git(home, "config", "--global", "core.hooksPath", str(custom))

    result = runner.invoke(app, ["install", "--global"])
    assert result.exit_code == 2
    out = _combined_output(result)
    assert "core.hooksPath is already set" in out
    assert "--force" in out
    assert global_config(home, "core.hooksPath") == str(custom)  # untouched
    assert not (home / ".git-hooks" / "pre-commit").exists()     # nothing partial

    result = runner.invoke(app, ["install", "--global", "--force"])
    assert result.exit_code == 0
    assert global_config(home, "core.hooksPath") == (home / ".git-hooks").as_posix()
    assert (home / ".git-hooks" / "pre-commit").exists()


def test_install_global_backs_up_foreign_hook(hook_env):
    home = hook_env
    hooks_dir = home / ".git-hooks"
    hooks_dir.mkdir()
    (hooks_dir / "pre-commit").write_text("#!/bin/sh\necho foreign\n", encoding="utf-8")

    result = runner.invoke(app, ["install", "--global"])
    assert result.exit_code == 0
    assert "Backed up existing hook" in result.output
    backup = hooks_dir / "pre-commit.bak"
    assert "foreign" in backup.read_text(encoding="utf-8")


def test_install_global_idempotent(hook_env):
    home = hook_env
    assert runner.invoke(app, ["install", "--global"]).exit_code == 0
    first = (home / ".git-hooks" / "pre-commit").read_text(encoding="utf-8")
    result = runner.invoke(app, ["install", "--global"])
    assert result.exit_code == 0
    assert (home / ".git-hooks" / "pre-commit").read_text(encoding="utf-8") == first
    assert not (home / ".git-hooks" / "pre-commit.bak").exists()


# ---- hook on / off / status ----

def test_hook_local_overrides_global(hook_env, git_repo):
    home = hook_env
    runner.invoke(app, ["install", "--global"])

    result = runner.invoke(app, ["hook", "off"])  # default: local inside a repo
    assert result.exit_code == 0
    assert "OFF (local)" in result.output
    assert git(git_repo, "config", "--local", "--bool", "secretguard.enabled") == "false"
    assert git(git_repo, "config", "--global", "--bool", "secretguard.enabled") == "true"  # global untouched

    result = runner.invoke(app, ["hook", "status"])
    out = _combined_output(result)
    assert "local:" in out and "guard OFF" in out
    assert "global:" in out and "guard ON" in out

    result = runner.invoke(app, ["hook", "on"])
    assert "ON (local)" in result.output
    assert git(git_repo, "config", "--local", "--bool", "secretguard.enabled") == "true"


def test_hook_global_scope(hook_env):
    home = hook_env
    result = runner.invoke(app, ["hook", "off", "--global"])
    assert result.exit_code == 0
    assert "OFF (global)" in result.output
    assert global_config(home, "secretguard.enabled") == "false"
    result = runner.invoke(app, ["hook", "on", "--global"])
    assert global_config(home, "secretguard.enabled") == "true"


def test_hook_outside_repo_defaults_global(hook_env_norepo):
    home = hook_env_norepo
    result = runner.invoke(app, ["hook", "off"])  # no repo -> global
    assert result.exit_code == 0
    assert "OFF (global)" in result.output
    assert global_config(home, "secretguard.enabled") == "false"


def test_hook_local_outside_repo_errors(hook_env_norepo):
    result = runner.invoke(app, ["hook", "off", "--local"])
    assert result.exit_code == 2
    assert "--local requires a Git repository" in _combined_output(result)


def test_hook_status_reports_install_state(hook_env):
    home = hook_env
    result = runner.invoke(app, ["hook", "status"])
    out = _combined_output(result)
    assert result.exit_code == 0
    assert "local:" in out and "hook not installed" in out and "guard ON" in out
    assert "global:" in out and "hook not installed" in out

    runner.invoke(app, ["install", "--global"])
    result = runner.invoke(app, ["hook", "status"])
    out = _combined_output(result)
    assert "global: hook installed" in out and "guard ON" in out


def test_hook_status_outside_repo(hook_env_norepo):
    result = runner.invoke(app, ["hook", "status"])
    out = _combined_output(result)
    assert result.exit_code == 0
    assert "local:" in out and "not in a Git repository" in out
    assert "global:" in out


def test_hook_invalid_action(hook_env):
    result = runner.invoke(app, ["hook", "maybe"])
    assert result.exit_code == 2
    assert "on, off, status" in _combined_output(result)


def test_hook_local_flag_outside_repo_conflicts_with_global(hook_env):
    result = runner.invoke(app, ["hook", "off", "--local", "--global"])
    assert result.exit_code == 2
    assert "mutually exclusive" in _combined_output(result)


# ---- the global script actually works (chain, disable, scan) ----

def _run_global_hook(home, repo):
    hook = home / ".git-hooks" / "pre-commit"
    return subprocess.run(["sh", str(hook)], cwd=repo, capture_output=True, text=True)


def test_global_hook_chains_repo_hook(hook_env, git_repo):
    home = hook_env
    runner.invoke(app, ["install", "--global"])

    repo_hook = git_repo / ".git" / "hooks" / "pre-commit"
    repo_hook.write_text("#!/bin/sh\necho ran > chain.marker\nexit 0\n", encoding="utf-8")

    (git_repo / "app.py").write_text(f'key = "{AWS_KEY}"\n', encoding="utf-8")
    git(git_repo, "add", "app.py")

    proc = _run_global_hook(home, git_repo)
    assert (git_repo / "chain.marker").exists()  # repo hook ran first
    assert proc.returncode == 1                 # then the scan blocked the secret


def test_global_hook_repo_hook_failure_blocks(hook_env, git_repo):
    home = hook_env
    runner.invoke(app, ["install", "--global"])
    repo_hook = git_repo / ".git" / "hooks" / "pre-commit"
    repo_hook.write_text("#!/bin/sh\nexit 7\n", encoding="utf-8")

    proc = _run_global_hook(home, git_repo)  # nothing staged: scan alone would exit 0
    assert proc.returncode == 7


def test_global_hook_disabled_exits_before_chaining(hook_env, git_repo):
    home = hook_env
    runner.invoke(app, ["install", "--global"])
    repo_hook = git_repo / ".git" / "hooks" / "pre-commit"
    repo_hook.write_text("#!/bin/sh\necho ran > chain.marker\nexit 9\n", encoding="utf-8")

    result = runner.invoke(app, ["hook", "off"])  # local override
    assert result.exit_code == 0

    proc = _run_global_hook(home, git_repo)
    assert proc.returncode == 0                    # silent pass
    assert not (git_repo / "chain.marker").exists()  # nothing ran at all


def test_global_hook_enabled_check_before_everything(hook_env, git_repo):
    home = hook_env
    runner.invoke(app, ["install", "--global"])
    content = (home / ".git-hooks" / "pre-commit").read_text(encoding="utf-8")
    lines = content.splitlines()
    if_line = 'if [ "$(git config --bool secretguard.enabled 2>/dev/null)" = "false" ]; then'
    assert if_line in lines
    i = lines.index(if_line)
    assert lines[i + 1].strip() == "exit 0"
    assert i < next(n for n, ln in enumerate(lines) if ln.startswith("repo_hook="))
