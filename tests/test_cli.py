import os
import subprocess
import sys

from typer.testing import CliRunner

from secret_guard.cli import app

runner = CliRunner()


def _combined_output(result):
    """Stdout + stderr across click versions (separate capture in 8.2+)."""
    parts = [result.output]
    try:
        parts.append(result.stderr)
    except (ValueError, AttributeError):
        pass
    return "\n".join(parts)

AWS_KEY = "AKIA" + "1234567890ABCDEF"  # nosecret


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def stage(cwd, name, content):
    (cwd / name).write_text(content, encoding="utf-8")
    git(cwd, "add", name)


def test_scan_clean(git_repo, monkeypatch):
    stage(git_repo, "app.py", "print('hello')\n")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 0
    assert "No secrets" in result.output


def test_scan_finds_secret(git_repo, monkeypatch):
    stage(git_repo, "app.py", f'key = "{AWS_KEY}"\n')
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 1
    assert "AKIA" in result.output
    assert AWS_KEY not in result.output


def test_scan_not_a_repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 2


def test_scan_all_includes_unstaged(git_repo, monkeypatch):
    stage(git_repo, "app.py", "print('hello')\n")
    git(git_repo, "commit", "-q", "-m", "init")
    (git_repo / "app.py").write_text(f'key = "{AWS_KEY}"\n', encoding="utf-8")  # unstaged
    monkeypatch.chdir(git_repo)
    assert runner.invoke(app, ["scan"]).exit_code == 0
    assert runner.invoke(app, ["scan", "--all"]).exit_code == 1


def test_scan_diff_range(git_repo, monkeypatch):
    stage(git_repo, "app.py", "print('hello')\n")
    git(git_repo, "commit", "-q", "-m", "init")
    stage(git_repo, "app.py", f'key = "{AWS_KEY}"\n')
    git(git_repo, "commit", "-q", "-m", "add key")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan", "--diff", "HEAD~1..HEAD"])
    assert result.exit_code == 1


def test_install(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["install"])
    assert result.exit_code == 0
    hook = git_repo / ".git" / "hooks" / "pre-commit"
    assert hook.exists()
    content = hook.read_text(encoding="utf-8")
    assert "-m secret_guard scan" in content
    assert sys.executable.replace("\\", "/") in content
    if sys.platform != "win32":
        assert os.access(hook, os.X_OK)
    # Idempotent.
    result2 = runner.invoke(app, ["install"])
    assert result2.exit_code == 0
    assert "already installed" in result2.output


def test_install_backs_up_existing_hook(git_repo, monkeypatch):
    hook = git_repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\necho existing\n", encoding="utf-8")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["install"])
    assert result.exit_code == 0
    backup = git_repo / ".git" / "hooks" / "pre-commit.bak"
    assert backup.exists()
    assert "echo existing" in backup.read_text(encoding="utf-8")


def test_init(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["init"])
    assert result.exit_code == 0
    config = git_repo / ".secretguard.yml"
    assert config.exists()
    # Second run is a no-op and preserves content.
    config.write_text("custom: true\n", encoding="utf-8")
    result2 = runner.invoke(app, ["init"])
    assert result2.exit_code == 0
    assert config.read_text(encoding="utf-8") == "custom: true\n"


def test_scan_empty_forbidden_file_flagged(git_repo, monkeypatch):
    # Bug fix: a staged empty .env has no added lines but must still be
    # flagged as a forbidden filename.
    (git_repo / ".env").touch()
    git(git_repo, "add", ".env")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 1
    assert "forbidden" in result.output.lower()


def test_scan_deletion_only_forbidden_file_flagged(git_repo, monkeypatch):
    stage(git_repo, ".env", "SECRET=1\n")
    git(git_repo, "commit", "-q", "-m", "init")
    (git_repo / ".env").write_text("", encoding="utf-8")  # truncation: deletion-only diff
    git(git_repo, "add", ".env")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 1
    assert "forbidden" in result.output.lower()


def test_scan_no_staged_alone_is_error(git_repo, monkeypatch):
    stage(git_repo, "app.py", "print('hello')\n")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan", "--no-staged"])
    assert result.exit_code == 2
    assert "--no-staged" in _combined_output(result)


def test_scan_all_with_diff_is_error(git_repo, monkeypatch):
    stage(git_repo, "app.py", "print('hello')\n")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan", "--all", "--diff", "HEAD"])
    assert result.exit_code == 2


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "secret-guard" in result.output
