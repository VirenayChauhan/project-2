"""Optional context filtering: comments and test files.

`--ignore-comments` suppresses findings whose match **starts inside a
comment**. Suppression is finding-level and span-aware: a real secret on
a line that merely *ends* with a comment is never hidden. The lexers are
string-aware: `"https://example.com"` and `'# not a comment'` are not
treated as comments.

`--ignore-tests` skips content findings in conventional test locations.
Forbidden filenames always keep firing (they win over every filter; the
baseline is the escape hatch for legacy fixtures).
"""

from __future__ import annotations

import io
import tokenize
from fnmatch import fnmatch

# Default test-location globs: matched against the full path AND the
# basename. Configurable via `ignore_tests:` in .secretguard.yml.
TEST_PATH_DEFAULTS = (
    "tests/**", "test/**", "__tests__/**", "spec/**",
    "*_test.py", "test_*.py", "*_test.go", "*_test.rb",
    "*.test.*", "*.spec.*",
)

_C_STYLE_EXTS = frozenset({
    "js", "jsx", "ts", "tsx", "go", "java", "c", "cc", "cpp", "h", "hpp",
    "rs", "cs", "swift", "kt", "scala",
})
_HASH_STYLE_EXTS = frozenset({
    "yml", "yaml", "sh", "bash", "zsh", "rb", "toml", "ps1", "r", "pl",
})


def is_test_path(path: str, patterns: tuple[str, ...] | list[str] = TEST_PATH_DEFAULTS) -> bool:
    base = path.rsplit("/", 1)[-1]
    # Gitignore-like: a pattern may match the full path, the basename, or
    # any path suffix (so `__tests__/**` catches nested `a/__tests__/b.js`).
    suffixes = {path[i + 1:] for i, ch in enumerate(path) if ch == "/"}
    suffixes.add(path)
    return any(
        fnmatch(path, p) or fnmatch(base, p) or any(fnmatch(s, p) for s in suffixes)
        for p in patterns
    )


def comment_columns(path: str, text: str) -> dict[int, int]:
    """Map line number -> 1-based column where a comment starts on that line.

    Lines fully inside a block comment map to column 1 (everything on
    the line is comment). Lines without comments are absent.
    """
    ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    if ext == "py" or path.endswith(".pyw"):
        return _python_comment_columns(text)
    if ext in _C_STYLE_EXTS:
        return _lex_comment_columns(text, line_prefixes=("//",), block=("/*", "*/"))
    if ext in _HASH_STYLE_EXTS:
        return _lex_comment_columns(text, line_prefixes=("#",), block=None)
    return {}  # unknown extension: never suppress


def _python_comment_columns(text: str) -> dict[int, int]:
    try:
        columns: dict[int, int] = {}
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                columns.setdefault(tok.start[0], tok.start[1] + 1)
        return columns
    except (tokenize.TokenError, IndentationError, SyntaxError):
        # Incomplete/invalid source (mid-edit): fall back to `#` lexing.
        return _lex_comment_columns(text, line_prefixes=("#",), block=None)


def _lex_comment_columns(
    text: str,
    line_prefixes: tuple[str, ...],
    block: tuple[str, str] | None,
) -> dict[int, int]:
    """String-aware comment lexer shared by the non-Python languages."""
    columns: dict[int, int] = {}
    i, n = 0, len(text)
    line = 1
    line_start = 0  # index of the first char of the current line
    in_block = False

    def col(idx: int) -> int:
        return idx - line_start + 1

    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
            line_start = i
            continue
        if in_block:
            columns.setdefault(line, 1)  # whole line is comment
            if block and text.startswith(block[1], i):
                in_block = False
                i += len(block[1])
                continue
            i += 1
            continue
        if c in "\"'`":
            quote = c
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == "\n":
                    line += 1
                    line_start = i + 1
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if block and text.startswith(block[0], i):
            in_block = True
            columns.setdefault(line, col(i))
            i += len(block[0])
            continue
        prefix = next((p for p in line_prefixes if text.startswith(p, i)), None)
        if prefix is not None:
            columns.setdefault(line, col(i))
            while i < n and text[i] != "\n":
                i += 1
            continue
        i += 1
    return columns


def filter_test_lines(lines, test_patterns: tuple[str, ...] | list[str] = TEST_PATH_DEFAULTS) -> list:
    """Drop content lines from test locations (paths stay untouched)."""
    return [added for added in lines if not is_test_path(added.file_path, test_patterns)]


def filter_comment_findings(findings, text_getter) -> list:
    """Drop findings whose match starts inside a comment.

    `text_getter(path)` returns the scanned revision's full text (new
    side: index blob / range head / work tree / history commit).
    """
    cache: dict[str, dict[int, int]] = {}

    def columns_for(path: str) -> dict[int, int]:
        if path not in cache:
            cache[path] = comment_columns(path, text_getter(path) or "")
        return cache[path]

    kept = []
    for finding in findings:
        if finding.rule_id == "forbidden-filename":
            kept.append(finding)  # filename findings are not content
            continue
        start_col = columns_for(finding.file_path).get(finding.line_number)
        if start_col is not None and (
            finding.start_col is None or finding.start_col >= start_col
        ):
            continue  # match starts at/after the comment
        kept.append(finding)
    return kept
