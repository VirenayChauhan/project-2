"""Comment lexers and test-path filtering (--ignore-comments / --ignore-tests)."""

from secret_guard.context import (
    TEST_PATH_DEFAULTS,
    comment_columns,
    filter_comment_findings,
    filter_test_lines,
    is_test_path,
)
from secret_guard.models import AddedLine, Finding

GH_TOKEN = "ghp_" + "C" * 36  # nosecret


def make_finding(path="app.py", line=1, start_col=1, rule="github-classic-token"):
    return Finding(
        file_path=path,
        line_number=line,
        rule_id=rule,
        severity="high",
        redacted_match="ghp_****",
        message="GitHub token",
        start_col=start_col,
        end_col=start_col + 39,
        match_hash="x" * 64,
    )


# ---- Python (tokenize) ----

def test_python_comment_columns():
    text = (
        "x = 1  # trailing\n"
        "# full line\n"
        'y = "# not a comment"\n'
        '"""docstring # not a comment"""\n'
        "z = 2\n"
    )
    cols = comment_columns("app.py", text)
    assert cols == {1: 8, 2: 1}


def test_python_falls_back_on_token_error():
    text = "x = (1,\nvalue = 1  # comment\n"  # EOF in multi-line statement
    cols = comment_columns("app.py", text)  # must not raise
    assert cols.get(2) == text.splitlines()[1].index("#") + 1


# ---- C-style (string-aware) ----

def test_c_style_line_comments():
    text = (
        "// full line\n"
        'const url = "https://example.com"; // trailing\n'
        'const s = "// not a comment";\n'
    )
    cols = comment_columns("app.js", text)
    assert cols[1] == 1
    assert cols[2] == text.splitlines()[1].index("// trailing") + 1
    assert 3 not in cols  # string content is not a comment


def test_c_style_block_comments_and_continuation():
    text = (
        "a = 1; /* block\n"
        "   still block */ b = 2;\n"
        "c = 3;\n"
    )
    cols = comment_columns("app.go", text)
    assert cols[1] == 8
    assert cols[2] == 1  # continuation line is all comment
    assert 3 not in cols


def test_c_style_backtick_strings_go():
    text = 's := `https://x // not a comment` // real\n'
    cols = comment_columns("app.go", text)
    assert cols == {1: text.index("// real") + 1}


# ---- Hash-style (YAML/shell) ----

def test_hash_style_string_aware():
    text = (
        'url: "https://example.com"\n'
        "shell: echo hi  # trailing\n"
        "# full line\n"
    )
    cols = comment_columns("config.yml", text)
    assert 1 not in cols  # the URL's // and any # inside strings stay code
    assert cols[2] == text.splitlines()[1].index("#") + 1
    assert cols[3] == 1


def test_unknown_extension_never_suppresses():
    assert comment_columns("data.bin", "# whatever") == {}


# ---- Test paths ----

def test_is_test_path_defaults():
    for path in ("tests/test_a.py", "pkg/tests/test_a.py", "a/__tests__/b.js",
                 "x/y_test.go", "comp.test.tsx", "thing.spec.js"):
        assert is_test_path(path), path
    assert not is_test_path("src/app.py")
    assert not is_test_path("testing_utils.py")  # not `test_*.py`


def test_is_test_path_custom_patterns_extend():
    assert is_test_path("fixtures/key.py", ("fixtures/**",))
    assert not is_test_path("fixtures/key.py", TEST_PATH_DEFAULTS)


def test_filter_test_lines_keeps_paths_list_semantics():
    lines = [
        AddedLine(file_path="tests/t.py", line_number=1, content="x"),
        AddedLine(file_path="src/a.py", line_number=1, content="x"),
    ]
    kept = filter_test_lines(lines)
    assert [a.file_path for a in kept] == ["src/a.py"]


# ---- Finding-level comment suppression (span-aware) ----

def test_filter_comment_findings_span_aware():
    text = (
        f'# token = "{GH_TOKEN}"\n'          # line 1: whole match inside comment
        f'key = "{GH_TOKEN}"  # note\n'      # line 2: secret BEFORE trailing comment
    )

    def getter(path):
        return text

    in_comment = make_finding(line=1, start_col=12)
    in_code = make_finding(line=2, start_col=8)
    kept = filter_comment_findings([in_comment, in_code], getter)
    assert kept == [in_code]  # the trailing-comment line keeps its secret


def test_filter_comment_findings_keeps_filename_findings():
    f = Finding(
        file_path=".env", line_number=1, rule_id="forbidden-filename",
        severity="critical", redacted_match=".env", message="bad name",
    )
    assert filter_comment_findings([f], lambda p: "# comment\n") == [f]


def test_filter_comment_findings_block_comment_line():
    text = "/*\n" + f'"{GH_TOKEN}"\n' + "*/\n"

    def getter(path):
        return text

    finding = make_finding(path="app.js", line=2, start_col=2)
    assert filter_comment_findings([finding], getter) == []
