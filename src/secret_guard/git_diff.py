"""Git diff extraction.

Runs a hardened `git diff` and parses it into a flat list of added lines
with exact (file_path, line_number, content) tuples. Only added (`+`)
lines are returned — deletions are ignored by design (removing a secret
is good and must never block a commit).

Hardening:
- `git rev-parse --is-inside-work-tree` is verified before any git
  command runs, so a non-repo yields one clean error line instead of
  git's usage/help dump.
- `--no-ext-diff --no-textconv` so a malicious `.gitattributes` cannot
  turn the scanner into arbitrary code execution.
- Output decoded with `errors="replace"` so non-UTF-8 files can't crash us.
- A byte cap guards against pathological staged diffs.

Windows note: UTF-16/UTF-32 BOM text (PowerShell `>` redirection output)
is classified as binary by git; those blobs are decoded and scanned like
any other text instead of silently skipped. NUL-byte blobs without a
UTF-16/32 BOM stay skipped as true binaries.
"""

from __future__ import annotations

import codecs
import difflib
import re
import subprocess
from pathlib import Path

from secret_guard.models import AddedLine, OperationalError

MAX_DIFF_BYTES = 50 * 1024 * 1024  # 50 MB safety cap
GIT_TIMEOUT_SECONDS = 60

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _ensure_work_tree() -> None:
    """Fail cleanly outside a git work tree.

    Without this, `git diff` falls back to --no-index mode outside a
    repo and `git diff --cached` dumps a 100-line usage error.
    """
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            capture_output=True, timeout=GIT_TIMEOUT_SECONDS,
        )
    except FileNotFoundError:
        raise OperationalError("git executable not found on PATH. Install git and try again.") from None
    except subprocess.TimeoutExpired:
        raise OperationalError("git command timed out.") from None
    if result.returncode != 0 or result.stdout.strip() != b"true":
        raise OperationalError("not inside a Git repository.")


def _run_git(cmd: list[str], label: str | None = None) -> bytes:
    _ensure_work_tree()
    label = label or " ".join(cmd[:2])
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=GIT_TIMEOUT_SECONDS)
    except FileNotFoundError:
        raise OperationalError("git executable not found on PATH. Install git and try again.") from None
    except subprocess.TimeoutExpired:
        raise OperationalError(f"{label} timed out.") from None
    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        if "not a git repository" in stderr:
            raise OperationalError("not inside a Git repository.")
        raise OperationalError(f"{label} failed: {stderr or 'unknown error'}")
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


def _decode_bom(data: bytes) -> str | None:
    """Decode a UTF-16/UTF-32 BOM-prefixed blob; None if not BOM text.

    Git classifies UTF-16/32 text as binary (NUL bytes), which would let
    PowerShell-created files bypass the scanner entirely. BOM-tagged
    text is decoded and scanned; NUL-byte blobs without such a BOM stay
    skipped as true binaries.
    """
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return None


def _added_lines_between(old_text: str, new_text: str, path: str) -> list[AddedLine]:
    """Lines added in `new_text` vs `old_text` (deletions never block)."""
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    added: list[AddedLine] = []
    matcher = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
    for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
        if tag in ("insert", "replace"):
            added.extend(AddedLine(path, j + 1, new_lines[j]) for j in range(j1, j2))
    return added


_BINARY_FILES_RE = re.compile(r"^Binary files (.+) and (.+) differ\r?$")


def _binary_paths(diff_text: str) -> list[str]:
    """Paths git flagged as binary (new-file side; deletions excluded)."""
    paths = []
    for line in diff_text.split("\n"):
        m = _BINARY_FILES_RE.match(line)
        if m:
            path = _parse_new_path(m.group(2))
            if path is not None:
                paths.append(path)
    return paths


def _blob(revspec: str) -> bytes | None:
    try:
        return _run_git(["git", "cat-file", "blob", revspec], label="git cat-file")
    except OperationalError:
        return None


def _repo_toplevel() -> Path:
    out = _run_git(["git", "rev-parse", "--show-toplevel"], label="git rev-parse")
    return Path(out.decode("utf-8", errors="replace").strip())


def _worktree_bytes(path: str) -> bytes | None:
    try:
        return (_repo_toplevel() / path).read_bytes()
    except OSError:
        return None


def _bom_supplement(diff_text: str, old_bytes, new_bytes) -> list[AddedLine]:
    """Scan BOM-tagged (git-"binary") files the text diff skipped."""
    added: list[AddedLine] = []
    for path in _binary_paths(diff_text):
        new_data = new_bytes(path)
        if not new_data:
            continue
        new_text = _decode_bom(new_data)
        if new_text is None:
            continue  # true binary (no UTF-16/32 BOM)
        old_data = old_bytes(path) or b""
        old_text = _decode_bom(old_data) or old_data.decode("utf-8", errors="replace")
        added.extend(_added_lines_between(old_text, new_text, path))
    return added


def _diff_lines(diff_args: list[str], old_bytes, new_bytes) -> list[AddedLine]:
    text = _run_git_diff(diff_args)
    lines = parse_diff(text)
    lines.extend(_bom_supplement(text, old_bytes, new_bytes))
    return lines


def get_staged_lines() -> list[AddedLine]:
    """Added lines in the index (`git diff --cached`), incl. BOM text files."""
    return _diff_lines(
        ["--cached"],
        old_bytes=lambda p: _blob(f"HEAD:{p}"),
        new_bytes=lambda p: _blob(f":{p}"),
    )


def _tracked_paths() -> list[str]:
    """All tracked paths (`git ls-files`), repo-root-relative."""
    stdout = _run_git(["git", "ls-files", "--full-name", "-z"], label="git ls-files")
    if len(stdout) > MAX_DIFF_BYTES:
        raise OperationalError(
            f"Diff exceeds the {MAX_DIFF_BYTES // (1024 * 1024)}MB safety cap; scan aborted."
        )
    return [p for p in stdout.decode("utf-8", errors="replace").split("\0") if p]


def get_all_lines() -> list[AddedLine]:
    """Full content of every tracked file (working tree) — `scan --all`.

    Whole-file audit mode: every line is scanned at its real line number.
    BOM-tagged UTF-16/32 text is decoded; lockfiles and true binaries
    (NUL-byte blobs without a UTF-16/32 BOM) are skipped.
    """
    # Lazy import keeps this module independent of the scanner package.
    from secret_guard.scanner import is_builtin_ignored

    root = _repo_toplevel()
    added: list[AddedLine] = []
    total = 0
    for path in _tracked_paths():
        if is_builtin_ignored(path):
            continue
        try:
            file = root / path
            if not file.is_file():
                continue  # submodules, broken symlinks
            data = file.read_bytes()
        except OSError:
            continue
        total += len(data)
        if total > MAX_DIFF_BYTES:
            raise OperationalError(
                f"Tracked files exceed the {MAX_DIFF_BYTES // (1024 * 1024)}MB safety cap; "
                "add ignore: patterns in .secretguard.yml to narrow the scan."
            )
        text = _decode_bom(data)
        if text is None:
            if b"\0" in data[:8000]:
                continue  # true binary
            text = data.decode("utf-8", errors="replace")
        added.extend(
            AddedLine(path, i + 1, line) for i, line in enumerate(text.splitlines())
        )
    return added


def _validate_range(range_str: str) -> str:
    if not range_str or range_str.startswith("-"):
        raise OperationalError(f"Invalid diff range: {range_str!r}")
    return range_str


def _split_range(range_str: str) -> tuple[str | None, str | None]:
    """(old_rev, new_rev) for a range; new_rev None means the work tree."""
    if "..." in range_str:
        old, new = range_str.split("...", 1)
    elif ".." in range_str:
        old, new = range_str.split("..", 1)
    else:
        old, new = range_str, ""
    return (old or None, new or None)


def get_range_lines(range_str: str) -> list[AddedLine]:
    """Added lines in a commit range, e.g. `origin/main..HEAD` (CI mode)."""
    old_rev, new_rev = _split_range(_validate_range(range_str))
    return _diff_lines(
        [range_str],
        old_bytes=(lambda p: _blob(f"{old_rev}:{p}")) if old_rev else (lambda p: None),
        new_bytes=(lambda p: _blob(f"{new_rev}:{p}")) if new_rev else _worktree_bytes,
    )


def get_staged_paths() -> list[str]:
    """All paths in the index diff (`git diff --cached`), added lines or not."""
    return _run_git_names(["--cached"])


def get_all_paths() -> list[str]:
    """All tracked paths (`git ls-files`) — the `scan --all` universe."""
    return _tracked_paths()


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


def new_side_text_getter(kind: str, rev: str | None = None):
    """Build a `text_getter(path) -> str | None` over the scanned revision's
    NEW-side content, so comment spans and verification spans line up with
    the finding line numbers:

      kind="index"    -- staged mode: the index blob `:{path}`
      kind="worktree" -- `--all` mode: current file content
      kind="rev"      -- `--diff` mode: `rev:path` (the range's head)

    Missing files map to None. Text is decoded BOM-aware, like the scanner.
    """
    cache: dict[str, str | None] = {}

    def get(path: str) -> str | None:
        if path not in cache:
            if kind == "worktree":
                raw = _worktree_bytes(path)
            elif kind == "index":
                raw = _blob(f":{path}")
            else:
                raw = _blob(f"{rev}:{path}") if rev else None
            if raw is None:
                cache[path] = None
            else:
                cache[path] = _decode_bom(raw) or raw.decode("utf-8", errors="replace")
        return cache[path]

    return get
