import json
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
        err = result.stderr
    except (ValueError, AttributeError):
        return result.output
    if err and err not in result.output:
        parts.append(err)  # only if not already mixed into output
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


ENTROPY_TOKEN = "aB3dEf7hJkLmNpQrStUvWxYz0123456789+/AB"  # nosecret

WIN_SECRET = "key = \"" + "AKIA" + "1234567890ABCDEF" + "\""  # nosecret


def test_scan_outside_repo_clean_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 2
    combined = _combined_output(result)
    assert combined.strip() == "Error: not inside a Git repository."
    assert "usage:" not in combined
    assert "unknown option" not in combined


def test_scan_all_outside_repo_clean_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["scan", "--all"])
    assert result.exit_code == 2
    combined = _combined_output(result)
    assert combined.strip() == "Error: not inside a Git repository."
    assert "usage:" not in combined
    assert "unknown option" not in combined


def test_scan_utf16le_bom_file_secret(git_repo, monkeypatch):
    # PowerShell '>' redirection writes UTF-16LE with a BOM; git calls the
    # file binary and the text diff skips it entirely.
    (git_repo / "win.py").write_bytes(WIN_SECRET.encode("utf-16"))
    git(git_repo, "add", "win.py")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 1
    combined = _combined_output(result)
    assert "AKIA" in combined  # detected and redacted
    assert AWS_KEY not in combined


def test_scan_utf16le_modified_file_secret(git_repo, monkeypatch):
    stage(git_repo, "win.py", "old line\n")
    git(git_repo, "commit", "-q", "-m", "init")
    (git_repo / "win.py").write_bytes(("old line\n" + WIN_SECRET + "\n").encode("utf-16"))
    git(git_repo, "add", "win.py")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 1
    assert AWS_KEY not in _combined_output(result)


def test_scan_all_utf16le_bom_file_secret(git_repo, monkeypatch):
    (git_repo / "win.py").write_bytes(WIN_SECRET.encode("utf-16"))
    git(git_repo, "add", "win.py")
    git(git_repo, "commit", "-q", "-m", "add win")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan", "--all"])
    assert result.exit_code == 1
    assert AWS_KEY not in _combined_output(result)


def test_scan_all_finds_committed_secret(git_repo, monkeypatch):
    # --all audits every tracked file, not just changes vs HEAD.
    stage(git_repo, "app.py", f'key = "{AWS_KEY}"\n')
    git(git_repo, "commit", "-q", "-m", "leak")
    monkeypatch.chdir(git_repo)
    assert runner.invoke(app, ["scan"]).exit_code == 0  # nothing staged
    assert runner.invoke(app, ["scan", "--all"]).exit_code == 1


def test_scan_all_true_binary_still_skipped(git_repo, monkeypatch):
    (git_repo / "img.png").write_bytes(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4)
    git(git_repo, "add", "img.png")
    monkeypatch.chdir(git_repo)
    assert runner.invoke(app, ["scan", "--all"]).exit_code == 0


def test_scan_format_json(git_repo, monkeypatch):
    stage(git_repo, "app.py", f'key = "{AWS_KEY}"\n')
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan", "--format", "json"])
    assert result.exit_code == 1
    doc = json.loads(result.output)  # stdout must be pure JSON (no ANSI, no prose)
    assert "\x1b" not in result.output
    assert AWS_KEY not in result.output
    assert doc["summary"]["total"] == 1
    assert doc["summary"]["blocking"] == 1
    f = doc["findings"][0]
    assert f["rule_id"] == "aws-access-key-id"
    assert f["severity"] == "high"
    assert f["file"] == "app.py"
    assert f["line"] == 1
    assert f["redacted_match"] == "AKIA************CDEF"


def test_scan_format_json_clean(git_repo, monkeypatch):
    stage(git_repo, "app.py", "print('hello')\n")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan", "--format", "json"])
    assert result.exit_code == 0
    doc = json.loads(result.output)
    assert doc["summary"]["total"] == 0
    assert doc["findings"] == []


def test_scan_format_sarif(git_repo, monkeypatch):
    stage(git_repo, "app.py", f'key = "{AWS_KEY}"\n')
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan", "--format", "sarif"])
    assert result.exit_code == 1
    assert "\x1b" not in result.output
    assert AWS_KEY not in result.output
    doc = json.loads(result.output)
    assert doc["version"] == "2.1.0"
    assert doc["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "secret-guard"
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert "aws-access-key-id" in rules
    assert rules["aws-access-key-id"]["properties"]["security-severity"] == "8.0"
    res = run["results"][0]
    assert res["ruleId"] == "aws-access-key-id"
    assert res["level"] == "error"  # high -> error
    loc = res["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app.py"
    assert loc["region"]["startLine"] == 1
    assert loc["region"]["snippet"]["text"].startswith("key = ")


def test_scan_format_invalid(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    assert runner.invoke(app, ["scan", "--format", "xml"]).exit_code == 2
    assert runner.invoke(app, ["scan", "--fail-on", "urgent"]).exit_code == 2


def test_fail_on_threshold(git_repo, monkeypatch):
    stage(git_repo, "app.py", f'api_key = "{ENTROPY_TOKEN}"\n')  # entropy = medium
    monkeypatch.chdir(git_repo)
    assert runner.invoke(app, ["scan"]).exit_code == 1  # default --fail-on low
    assert runner.invoke(app, ["scan", "--fail-on", "high"]).exit_code == 0
    result = runner.invoke(app, ["scan", "--fail-on", "high", "--format", "json"])
    assert result.exit_code == 0
    doc = json.loads(result.output)
    assert doc["summary"]["total"] == 1  # still reported
    assert doc["summary"]["blocking"] == 0


def test_fail_on_still_blocks_at_threshold(git_repo, monkeypatch):
    stage(git_repo, "app.py", f'key = "{AWS_KEY}"\n')  # high
    monkeypatch.chdir(git_repo)
    assert runner.invoke(app, ["scan", "--fail-on", "high"]).exit_code == 1
    assert runner.invoke(app, ["scan", "--fail-on", "critical"]).exit_code == 0


def _setup_history_leak(git_repo):
    stage(git_repo, "app.py", f'key = "{AWS_KEY}"\n')
    git(git_repo, "commit", "-q", "-m", "leak")
    stage(git_repo, "app.py", "print('clean')\n")
    git(git_repo, "commit", "-q", "-m", "clean")


def test_scan_history_finds_old_secret(git_repo, monkeypatch):
    _setup_history_leak(git_repo)
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan-history"])
    assert result.exit_code == 1
    assert "AKIA************CDEF" in result.output  # redacted match column
    assert AWS_KEY not in _combined_output(result)
    assert "git filter-repo" in result.output  # remediation block (table -> stdout)


def test_scan_history_limit(git_repo, monkeypatch):
    _setup_history_leak(git_repo)
    monkeypatch.chdir(git_repo)
    # Only the newest (clean) commit is scanned.
    result = runner.invoke(app, ["scan-history", "--limit", "1"])
    assert result.exit_code == 0


def test_scan_history_json(git_repo, monkeypatch):
    _setup_history_leak(git_repo)
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan-history", "--format", "json"])
    assert result.exit_code == 1
    doc = json.loads(result.output)
    assert doc["summary"]["commits_scanned"] == 2
    assert doc["findings"][0]["commit"]
    assert any("git filter-repo" in cmd for cmd in doc["remediation"])


def test_scan_history_empty_repo(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan-history"])
    assert result.exit_code == 0  # empty history is clean, not an error


def test_scan_history_empty_forbidden_file(git_repo, monkeypatch):
    (git_repo / ".env").touch()
    git(git_repo, "add", ".env")
    git(git_repo, "commit", "-q", "-m", "add empty .env")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan-history"])
    assert result.exit_code == 1
    assert "forbidden" in result.output.lower()


def test_scan_history_merge_scanned_once(git_repo, monkeypatch):
    stage(git_repo, "app.py", "print('base')\n")
    git(git_repo, "commit", "-q", "-m", "base")
    git(git_repo, "checkout", "-q", "-b", "feature")
    stage(git_repo, "app.py", f'key = "{AWS_KEY}"\n')
    git(git_repo, "commit", "-q", "-m", "add secret")
    git(git_repo, "checkout", "-q", "-")
    git(git_repo, "merge", "-q", "--no-ff", "-m", "Merge PR", "feature")
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["scan-history", "--format", "json"])
    assert result.exit_code == 1
    doc = json.loads(result.output)
    aws = [f for f in doc["findings"] if f["rule_id"] == "aws-access-key-id"]
    assert len(aws) == 1  # exactly once, attributed to the merge commit
    assert aws[0]["commit"]
