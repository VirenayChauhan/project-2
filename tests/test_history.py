import subprocess

import pytest

from secret_guard.history import commit_paths, history_records, parse_history_log
from secret_guard.models import OperationalError

SHA_A = "a" * 40
SHA_B = "b" * 40

LOG = (
    "\x1e" + SHA_A + "\n"
    "diff --git a/app.py b/app.py\n"
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -1,0 +2,1 @@\n"
    "+one\n"
    "\x1e" + SHA_B + "\n"
    "diff --git a/x.txt b/x.txt\n"
    "--- /dev/null\n"
    "+++ b/x.txt\n"
    "@@ -0,0 +1,1 @@\n"
    "+two\n"
)


def test_parse_history_log_records():
    records = parse_history_log(LOG)
    assert [sha for sha, _ in records] == [SHA_A, SHA_B]
    assert [(l.file_path, l.content) for l in records[0][1]] == [("app.py", "one")]
    assert [(l.file_path, l.content) for l in records[1][1]] == [("x.txt", "two")]


def test_parse_history_log_empty():
    assert parse_history_log("") == []


def test_record_separator_inside_content_is_not_a_boundary():
    # A diff body line always starts with +, -, space, or backslash, so a
    # line starting with the record separator can only be a real marker —
    # but an *added* line may legally *contain* one (spoof attempt).
    text = (
        "\x1e" + SHA_A + "\n"
        "diff --git a/f b/f\n"
        "--- a/f\n"
        "+++ b/f\n"
        "@@ -1 +1 @@\n"
        "-x\n"
        "+\x1e" + SHA_B + "\n"
    )
    records = parse_history_log(text)
    assert len(records) == 1
    assert [l.content for l in records[0][1]] == ["\x1e" + SHA_B]


def test_commit_message_style_lines_cannot_fool_parser():
    # With --format=\x1e%H there are no commit-message lines at all; any
    # stray "commit <sha>" / "+++ b/..." text is simply not a marker.
    text = (
        "\x1e" + SHA_A + "\n"
        "commit " + SHA_B + "\n"
        "+++ b/evil\n"
        "@@ -1 +1 @@\n"
        "+forged\n"
        "diff --git a/real b/real\n"
        "--- /dev/null\n"
        "+++ b/real\n"
        "@@ -0,0 +1,1 @@\n"
        "+actual\n"
    )
    records = parse_history_log(text)
    assert len(records) == 1
    assert [l.content for l in records[0][1]] == ["actual"]


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def stage_commit(cwd, name, content, message):
    (cwd / name).write_text(content, encoding="utf-8")
    git(cwd, "add", name)
    git(cwd, "commit", "-q", "-m", message)


def test_history_records_and_limit(git_repo, monkeypatch):
    stage_commit(git_repo, "a.txt", "one\n", "first")
    stage_commit(git_repo, "b.txt", "two\n", "second")
    monkeypatch.chdir(git_repo)
    records = history_records(10)
    assert len(records) == 2
    assert len(history_records(1)) == 1  # newest commit only
    # Root commit resolves its base via the empty tree.
    root_sha = records[-1][0]
    assert commit_paths(root_sha) == ["a.txt"]


def test_commit_paths_include_empty_files(git_repo, monkeypatch):
    (git_repo / ".env").touch()
    git(git_repo, "add", ".env")
    git(git_repo, "commit", "-q", "-m", "add empty .env")
    monkeypatch.chdir(git_repo)
    sha = history_records(10)[0][0]
    assert commit_paths(sha) == [".env"]


def test_invalid_limit_rejected():
    with pytest.raises(OperationalError):
        history_records(0)
