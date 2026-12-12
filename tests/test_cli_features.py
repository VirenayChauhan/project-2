"""v0.3.0 CLI features: --ignore-comments/--ignore-tests, --verify, baseline."""

import json
import subprocess

from typer.testing import CliRunner

from secret_guard.cli import app

runner = CliRunner()

AWS_KEY = "AKIA" + "1234567890ABCDEF"  # nosecret
GH_TOKEN = "ghp_" + "E" * 36  # nosecret


def _combined_output(result):
    parts = [result.output]
    try:
        err = result.stderr
    except (ValueError, AttributeError):
        return result.output
    if err and err not in result.output:
        parts.append(err)
    return "\n".join(parts)


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def stage(cwd, name, content):
    (cwd / name).write_text(content, encoding="utf-8")
    git(cwd, "add", name)


def scan_json(*args):
    result = runner.invoke(app, ["scan", "--format", "json", *args])
    return result, json.loads(result.output)


# ---- --ignore-comments ----

def test_ignore_comments_suppresses_comment_secrets_only(git_repo, monkeypatch):
    stage(git_repo, "app.py",
          f'# token = "{AWS_KEY}"\nkey = "{GH_TOKEN}"  # trailing note\n')
    monkeypatch.chdir(git_repo)
    result, doc = scan_json("--ignore-comments")
    assert result.exit_code == 1  # the real secret still blocks
    assert [f["line"] for f in doc["findings"]] == [2]

    result, doc = scan_json()  # without the flag both are reported
    assert sorted(f["line"] for f in doc["findings"]) == [1, 2]


def test_ignore_comments_string_aware(git_repo, monkeypatch):
    # A URL inside a string must not start a `//` comment.
    stage(git_repo, "app.js",
          f'const url = "https://example.com/x"; const k = "{GH_TOKEN}";\n')
    monkeypatch.chdir(git_repo)
    result, doc = scan_json("--ignore-comments")
    assert result.exit_code == 1
    assert [f["rule_id"] for f in doc["findings"]] == ["github-classic-token"]


# ---- --ignore-tests ----

def test_ignore_tests_suppresses_content_not_filenames(git_repo, monkeypatch):
    (git_repo / "tests").mkdir()
    stage(git_repo, "app.py", f'key = "{GH_TOKEN}"\n')
    stage(git_repo, "tests/test_app.py", f'key = "{GH_TOKEN}"\n')
    stage(git_repo, "tests/.env", "x=1\n")  # forbidden filename inside tests/
    monkeypatch.chdir(git_repo)
    result, doc = scan_json("--ignore-tests")
    files = sorted(f["file"] for f in doc["findings"])
    assert files == ["app.py", "tests/.env"]  # test content gone, .env name still fires
    assert any(f["rule_id"] == "forbidden-filename" for f in doc["findings"])
    assert result.exit_code == 1


def test_ignore_tests_config_extends_defaults(git_repo, monkeypatch):
    (git_repo / "fixtures").mkdir()
    stage(git_repo, "fixtures/key.py", f'key = "{GH_TOKEN}"\n')
    stage(git_repo, "app.py", f'key = "{GH_TOKEN}"\n')
    stage(git_repo, ".secretguard.yml", "ignore_tests:\n  - 'fixtures/**'\n")
    monkeypatch.chdir(git_repo)
    result, doc = scan_json("--ignore-tests")
    assert [f["file"] for f in doc["findings"]] == ["app.py"]


# ---- baseline ----

def test_baseline_workflow(git_repo, monkeypatch):
    stage(git_repo, "legacy.py", f'old = "{AWS_KEY}"\n')
    monkeypatch.chdir(git_repo)

    result = runner.invoke(app, ["baseline"])
    assert result.exit_code == 0
    baseline_file = git_repo / ".secretguard-baseline.json"
    assert baseline_file.exists()
    assert AWS_KEY not in baseline_file.read_text()  # never raw secrets

    result, doc = scan_json()  # legacy finding suppressed
    assert result.exit_code == 0
    assert doc["summary"]["total"] == 0
    assert doc["summary"]["baseline_suppressed"] == 1

    # A NEW secret still blocks, and the baseline does not cover it.
    stage(git_repo, "new.py", f'new = "{GH_TOKEN}"\n')
    result, doc = scan_json()
    assert result.exit_code == 1
    assert [f["file"] for f in doc["findings"]] == ["new.py"]
    assert doc["summary"]["baseline_suppressed"] == 1


def test_baseline_no_baseline_flag(git_repo, monkeypatch):
    stage(git_repo, "legacy.py", f'old = "{AWS_KEY}"\n')
    monkeypatch.chdir(git_repo)
    runner.invoke(app, ["baseline"])
    result, doc = scan_json("--no-baseline")
    assert result.exit_code == 1
    assert doc["summary"]["total"] == 1
    assert doc["summary"]["baseline_suppressed"] == 0


def test_baseline_refresh_prunes_stale(git_repo, monkeypatch):
    stage(git_repo, "legacy.py", f'old = "{AWS_KEY}"\n')
    monkeypatch.chdir(git_repo)
    runner.invoke(app, ["baseline"])
    (git_repo / "legacy.py").unlink()
    git(git_repo, "add", "-A")
    result = runner.invoke(app, ["baseline"])
    assert result.exit_code == 0
    doc = json.loads((git_repo / ".secretguard-baseline.json").read_text())
    assert doc["entries"] == []  # stale entry pruned


def test_baseline_applies_to_scan_history(git_repo, monkeypatch):
    stage(git_repo, "legacy.py", f'old = "{AWS_KEY}"\n')
    git(git_repo, "commit", "-m", "add legacy secret")
    monkeypatch.chdir(git_repo)
    runner.invoke(app, ["baseline"])
    result = runner.invoke(app, ["scan-history", "--format", "json"])
    doc = json.loads(result.output)
    assert result.exit_code == 0
    assert doc["summary"]["total"] == 0
    assert doc["summary"]["baseline_suppressed"] == 1
    # --no-baseline sees it again
    result = runner.invoke(app, ["scan-history", "--format", "json", "--no-baseline"])
    doc = json.loads(result.output)
    assert doc["summary"]["total"] == 1


# ---- --verify ----

class FakeResponse:
    def __init__(self, status=200, body=b""):
        self.status = status
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_verify_annotates_and_never_changes_exit_code(git_repo, monkeypatch):
    stage(git_repo, "app.py", f'key = "{GH_TOKEN}"\n')
    monkeypatch.chdir(git_repo)
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda request, timeout=None: FakeResponse(401, b""),
    )
    result, doc = scan_json("--verify")
    assert result.exit_code == 1  # revoked keys are still findings
    assert doc["findings"][0]["verification"] == "revoked"

    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda request, timeout=None: FakeResponse(200, b"{}"),
    )
    result, doc = scan_json("--verify")
    assert result.exit_code == 1  # active keys block
    assert doc["findings"][0]["verification"] == "active"


def test_verify_sarif_and_table_output(git_repo, monkeypatch):
    stage(git_repo, "app.py", f'key = "{GH_TOKEN}"\n')
    monkeypatch.chdir(git_repo)
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda request, timeout=None: FakeResponse(200, b"{}"),
    )
    result = runner.invoke(app, ["scan", "--verify", "--format", "sarif"])
    doc = json.loads(result.output)
    assert doc["runs"][0]["results"][0]["properties"]["verification"] == "active"

    result = runner.invoke(app, ["scan", "--verify"])
    assert "Status" in result.output
    assert "active" in result.output


def test_verify_absent_without_flag(git_repo, monkeypatch):
    stage(git_repo, "app.py", f'key = "{GH_TOKEN}"\n')
    monkeypatch.chdir(git_repo)
    result, doc = scan_json()
    assert "verification" not in doc["findings"][0]
    result = runner.invoke(app, ["scan"])
    assert "Status" not in result.output
