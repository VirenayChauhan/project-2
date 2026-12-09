from secret_guard.git_diff import parse_diff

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
