import subprocess

import pytest

from secret_guard.git_diff import (
    _added_lines_between,
    _binary_paths,
    _decode_bom,
    get_range_paths,
    get_staged_lines,
    get_staged_paths,
    parse_diff,
)
from secret_guard.models import OperationalError

NEW_FILE_DIFF = """\
diff --git a/new.txt b/new.txt
new file mode 100644
index 0000000..3b18e51
--- /dev/null
+++ b/new.txt
@@ -0,0 +1,3 @@
+line one
+line two
+line three
"""

MODIFIED_DIFF = """\
diff --git a/app.py b/app.py
index 1234567..89abcde 100644
--- a/app.py
+++ b/app.py
@@ -1,3 +1,3 @@
 import os
-old_line
+new_line
 import sys
"""

PURE_DELETION_DIFF = """\
diff --git a/app.py b/app.py
index 1234567..89abcde 100644
--- a/app.py
+++ b/app.py
@@ -5,2 +4,0 @@
-gone
-also gone
"""

DELETED_FILE_DIFF = """\
diff --git a/gone.txt b/gone.txt
deleted file mode 100644
index 3b18e51..0000000
--- a/gone.txt
+++ /dev/null
@@ -1,2 +0,0 @@
-bye
-cruel world
"""

RENAME_DIFF = """\
diff --git a/old.txt b/new.txt
similarity index 100%
rename from old.txt
rename to new.txt
"""

MULTI_HUNK_DIFF = """\
diff --git a/app.py b/app.py
index 1234567..89abcde 100644
--- a/app.py
+++ b/app.py
@@ -1,2 +1,2 @@
 context
+added_a
@@ -10,2 +10,3 @@
 context
+added_b
+added_c
"""

PLUS_CONTENT_DIFF = """\
diff --git a/notes.txt b/notes.txt
index 1234567..89abcde 100644
--- a/notes.txt
+++ b/notes.txt
@@ -1,0 +2,1 @@
+++ not a header
"""

NO_NEWLINE_DIFF = """\
diff --git a/app.py b/app.py
index 1234567..89abcde 100644
--- a/app.py
+++ b/app.py
@@ -1 +1 @@
-old
+new
\\ No newline at end of file
"""

BINARY_DIFF = """\
diff --git a/img.png b/img.png
index 1234567..89abcde 100644
Binary files a/img.png and b/img.png differ
"""

CRLF_DIFF = "diff --git a/win.txt b/win.txt\n--- a/win.txt\n+++ b/win.txt\n@@ -1 +1 @@\n-old\r\n+new line\r\n"

QUOTED_PATH_DIFF = 'diff --git "a/weird\\tname.txt" "b/weird\\tname.txt"\n--- "a/weird\\tname.txt"\n+++ "b/weird\\tname.txt"\n@@ -1 +1 @@\n-old\n+new\n'

MULTI_FILE_DIFF = NEW_FILE_DIFF + MODIFIED_DIFF


def test_new_file():
    lines = parse_diff(NEW_FILE_DIFF)
    assert [(l.file_path, l.line_number, l.content) for l in lines] == [
        ("new.txt", 1, "line one"),
        ("new.txt", 2, "line two"),
        ("new.txt", 3, "line three"),
    ]


def test_modified_file_tracks_line_numbers():
    lines = parse_diff(MODIFIED_DIFF)
    assert [(l.file_path, l.line_number, l.content) for l in lines] == [("app.py", 2, "new_line")]


def test_pure_deletion_yields_nothing():
    assert parse_diff(PURE_DELETION_DIFF) == []


def test_deleted_file_yields_nothing():
    assert parse_diff(DELETED_FILE_DIFF) == []


def test_rename_without_changes_yields_nothing():
    assert parse_diff(RENAME_DIFF) == []


def test_multi_hunk_line_numbers():
    lines = parse_diff(MULTI_HUNK_DIFF)
    assert [(l.line_number, l.content) for l in lines] == [(2, "added_a"), (11, "added_b"), (12, "added_c")]


def test_content_starting_with_plus():
    lines = parse_diff(PLUS_CONTENT_DIFF)
    assert [(l.line_number, l.content) for l in lines] == [(2, "++ not a header")]


def test_no_newline_marker_skipped():
    lines = parse_diff(NO_NEWLINE_DIFF)
    assert [(l.line_number, l.content) for l in lines] == [(1, "new")]


def test_binary_file_yields_nothing():
    assert parse_diff(BINARY_DIFF) == []


def test_crlf_content_stripped():
    lines = parse_diff(CRLF_DIFF)
    assert [(l.line_number, l.content) for l in lines] == [(1, "new line")]


def test_quoted_path_unescaped():
    lines = parse_diff(QUOTED_PATH_DIFF)
    assert lines[0].file_path == "weird\tname.txt"


def test_multi_file_diff():
    lines = parse_diff(MULTI_FILE_DIFF)
    assert [l.file_path for l in lines] == ["new.txt", "new.txt", "new.txt", "app.py"]


def test_empty_diff():
    assert parse_diff("") == []


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def stage(cwd, name, content):
    (cwd / name).parent.mkdir(parents=True, exist_ok=True)
    (cwd / name).write_text(content, encoding="utf-8")
    git(cwd, "add", name)


@pytest.mark.parametrize("config_key,config_value", [
    ("diff.noprefix", "true"),
    ("diff.mnemonicPrefix", "true"),
    ("diff.dstPrefix", "weird/"),
])
def test_forced_prefixes_beat_user_config(git_repo, monkeypatch, config_key, config_value):
    # Without --src-prefix=a/ --dst-prefix=b/, a top-level b/ directory
    # gets its "b/" stripped (noprefix) or misparsed (mnemonic prefixes).
    git(git_repo, "config", config_key, config_value)
    stage(git_repo, "b/app.py", "x = 1\n")
    monkeypatch.chdir(git_repo)
    lines = get_staged_lines()
    assert [l.file_path for l in lines] == ["b/app.py"]
    assert get_staged_paths() == ["b/app.py"]


def test_staged_paths_include_empty_files(git_repo, monkeypatch):
    (git_repo / ".env").touch()
    git(git_repo, "add", ".env")
    monkeypatch.chdir(git_repo)
    assert get_staged_lines() == []
    assert get_staged_paths() == [".env"]


def test_staged_paths_include_deletion_only_changes(git_repo, monkeypatch):
    stage(git_repo, ".env", "SECRET=1\n")
    git(git_repo, "commit", "-q", "-m", "init")
    (git_repo / ".env").write_text("", encoding="utf-8")
    git(git_repo, "add", ".env")
    monkeypatch.chdir(git_repo)
    assert get_staged_lines() == []
    assert get_staged_paths() == [".env"]


def test_renamed_away_forbidden_file_not_in_paths(git_repo, monkeypatch):
    stage(git_repo, ".env", "SECRET=1\n")
    stage(git_repo, "app.py", "x = 1\n")
    git(git_repo, "commit", "-q", "-m", "init")
    git(git_repo, "mv", ".env", "config.txt")
    monkeypatch.chdir(git_repo)
    assert get_staged_paths() == ["config.txt"]


def test_renamed_to_forbidden_file_in_paths(git_repo, monkeypatch):
    stage(git_repo, "config.txt", "SECRET=1\n")
    git(git_repo, "commit", "-q", "-m", "init")
    git(git_repo, "mv", "config.txt", ".env")
    monkeypatch.chdir(git_repo)
    assert get_staged_paths() == [".env"]


def test_invalid_range_rejected():
    with pytest.raises(OperationalError):
        get_range_paths("--cached")
    with pytest.raises(OperationalError):
        get_range_paths("")


def test_decode_bom_utf16():
    assert _decode_bom("hello".encode("utf-16")) == "hello"  # BOM + LE
    assert _decode_bom(b"\xfe\xff" + "hi".encode("utf-16-be")) == "hi"
    assert _decode_bom("key".encode("utf-16-le")) is None  # no BOM


def test_decode_bom_utf32():
    assert _decode_bom("hello".encode("utf-32")) == "hello"
    assert _decode_bom(b"\x00\x00\xfe\xff" + "hi".encode("utf-32-be")) == "hi"


def test_decode_bom_true_binary_is_none():
    assert _decode_bom(b"\x89PNG\r\n\x1a\n\x00\x00") is None
    assert _decode_bom(b"plain utf-8 text") is None


def test_binary_paths_from_diff_text():
    text = (
        "diff --git a/f.txt b/f.txt\n"
        "Binary files a/f.txt and b/f.txt differ\n"
        "diff --git a/gone.png b/gone.png\n"
        "Binary files a/gone.png and /dev/null differ\n"
    )
    # New-file side only; deleted binaries are excluded (nothing to scan).
    assert _binary_paths(text) == ["f.txt"]


def test_added_lines_between():
    added = _added_lines_between("a\nb\n", "a\nX\nb\nY\n", "f")
    assert [(l.line_number, l.content) for l in added] == [(2, "X"), (4, "Y")]


def test_added_lines_between_deletions_ignored():
    assert _added_lines_between("a\nb\nc\n", "a\nc\n", "f") == []
