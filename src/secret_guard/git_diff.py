"""Git diff extraction.

Runs a hardened `git diff` and parses it into a flat list of added lines
with exact (file_path, line_number, content) tuples. Only added (`+`)
lines are returned — deletions are ignored by design (removing a secret
is good and must never block a commit).

Hardening:
- `--no-ext-diff --no-textconv` so a malicious `.gitattributes` cannot
  turn the scanner into arbitrary code execution.
- Output decoded with `errors="replace"` so non-UTF-8 files can't crash us.
- A byte cap guards against pathological staged diffs.
"""

from __future__ import annotations

import codecs
import re
import subprocess

from secret_guard.models import AddedLine, OperationalError

MAX_DIFF_BYTES = 50 * 1024 * 1024  # 50 MB safety cap
GIT_TIMEOUT_SECONDS = 60

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _run_git(cmd: list[str]) -> bytes:
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=GIT_TIMEOUT_SECONDS)
    except FileNotFoundError:
        raise OperationalError("git executable not found on PATH. Install git and try again.") from None
    except subprocess.TimeoutExpired:
        raise OperationalError("git diff timed out.") from None
    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        if "not a git repository" in stderr:
            raise OperationalError("Not inside a git repository. Run this from a git working tree.")
        raise OperationalError(f"git diff failed: {stderr or 'unknown error'}")
    return result.stdout


def _run_git_diff(diff_args: list[str]) -> str:
    cmd = [
        "git", "diff",
        "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv",
        # Force a/ and b/ path prefixes so user git config (diff.noprefix,
        # diff.mnemonicPrefix, diff.srcPrefix) can't corrupt path parsing.
        "--src-prefix=a/", "--dst-prefix=b/",
        *diff_args,
    ]
    stdout = _run_git(cmd)
    if len(stdout) > MAX_DIFF_BYTES:
        raise OperationalError(
            f"Diff exceeds the {MAX_DIFF_BYTES // (1024 * 1024)}MB safety cap; scan aborted."
        )
    return stdout.decode("utf-8", errors="replace")


def _run_git_names(diff_args: list[str]) -> list[str]:
    """Every path touched by a diff, including files with no added lines.

    `--no-renames` gives exact target-state semantics: renaming away from
    a forbidden name is a deletion (excluded by --diff-filter=d), while
    renaming into one is an addition (included). `-z` output means paths
    with newlines or quotes arrive intact.
    """
    cmd = [
        "git", "diff",
        "--name-only", "-z", "--no-renames", "--diff-filter=d",
        "--no-color", "--no-ext-diff", "--no-textconv",
        *diff_args,
    ]
    stdout = _run_git(cmd)
    if len(stdout) > MAX_DIFF_BYTES:
        raise OperationalError(
            f"Diff exceeds the {MAX_DIFF_BYTES // (1024 * 1024)}MB safety cap; scan aborted."
        )
    out = stdout.decode("utf-8", errors="replace")
    return [p for p in out.split("\0") if p]


def _diff_lines(diff_args: list[str]) -> list[AddedLine]:
    return parse_diff(_run_git_diff(diff_args))


def get_staged_lines() -> list[AddedLine]:
    """Added lines in the index (`git diff --cached`)."""
    return _diff_lines(["--cached"])


def get_all_lines() -> list[AddedLine]:
    """Added lines across staged + unstaged tracked changes vs HEAD."""
    if _head_exists():
        return _diff_lines(["HEAD"])
    # No commits yet: everything tracked is staged by definition.
    return _diff_lines(["--cached"])


def _validate_range(range_str: str) -> str:
    if not range_str or range_str.startswith("-"):
        raise OperationalError(f"Invalid diff range: {range_str!r}")
    return range_str


def get_range_lines(range_str: str) -> list[AddedLine]:
    """Added lines in a commit range, e.g. `origin/main..HEAD` (CI mode)."""
    return _diff_lines([_validate_range(range_str)])


def get_staged_paths() -> list[str]:
    """All paths in the index diff (`git diff --cached`), added lines or not."""
    return _run_git_names(["--cached"])


def get_all_paths() -> list[str]:
    """All paths across staged + unstaged tracked changes vs HEAD."""
    if _head_exists():
        return _run_git_names(["HEAD"])
    return _run_git_names(["--cached"])


def get_range_paths(range_str: str) -> list[str]:
    """All paths touched by a commit range (CI mode)."""
    return _run_git_names([_validate_range(range_str)])


def _head_exists() -> bool:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--verify", "-q", "HEAD"],
            capture_output=True, timeout=GIT_TIMEOUT_SECONDS,
        )
    except FileNotFoundError:
        raise OperationalError("git executable not found on PATH. Install git and try again.") from None
    return result.returncode == 0


def _unquote_c(s: str) -> str:
    """Decode a git C-style quoted path (octal escapes of UTF-8 bytes)."""
    try:
        unescaped = codecs.decode(s.encode("utf-8"), "unicode_escape")
        return unescaped.encode("latin-1").decode("utf-8", errors="replace")
    except (UnicodeDecodeError, UnicodeEncodeError):
        return s


def _parse_new_path(raw: str) -> str | None:
    """Parse the path from a `+++ <path>` header. None means deleted file."""
    raw = raw.strip()
    if raw == "/dev/null":
        return None
    if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        raw = _unquote_c(raw[1:-1])
    if raw.startswith("b/"):
        raw = raw[2:]
    return raw


def parse_diff(diff_text: str) -> list[AddedLine]:
    """Parse unified diff output into added lines.

    State machine: headers (`diff --git`, `+++ b/...`) set the current
    file, `@@` hunk headers set the new-file line counter, and `+` lines
    inside a hunk are emitted. Deletions (`-`), `\\ No newline` markers,
    and all other headers are skipped. A content line starting with `++`
    is correctly treated as content because the `+` check runs first
    while inside a hunk.
    """
    added: list[AddedLine] = []
    current_file: str | None = None
    new_line_no = 0
    in_hunk = False
    header_seen = False

    for raw_line in diff_text.split("\n"):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line

        if in_hunk and line.startswith("+"):
            if current_file is not None:
                added.append(AddedLine(current_file, new_line_no, line[1:]))
            new_line_no += 1
            continue

        if in_hunk and line.startswith(" "):
            # Context line (never emitted with -U0, but count it anyway
            # so the parser stays correct for any unified diff).
            new_line_no += 1
            continue

        if line.startswith("diff --git "):
            current_file = None
            in_hunk = False
            header_seen = True
            continue

        # `+++` and `@@` are only meaningful inside a real diff block;
        # without a `diff --git` header (e.g. commit-message text in a
        # history stream) they must not set parser state.
        if not in_hunk and header_seen and line.startswith("+++ "):
            current_file = _parse_new_path(line[4:])
            continue

        hunk = _HUNK_RE.match(line) if header_seen else None
        if hunk:
            new_line_no = int(hunk.group(1))
            in_hunk = True
            continue

        # Deletions, "\ No newline" markers, and remaining headers: skip.
    return added
