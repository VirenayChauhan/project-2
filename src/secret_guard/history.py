r"""Git history scanning for `scan-history`.

Design notes (locked v2 decisions):
- `git log --first-parent` renders every commit (including merges) as
  its diff against the first parent, so PR-merged secrets are scanned
  exactly once. `--diff-merges=first-parent` pins that behavior and
  `--root` includes the root commit's patch.
- `--format=%x1e%H` emits one machine-readable record marker per
  commit (record separator + SHA). A line starting with `\x1e` can
  never be part of a diff body (every diff line starts with `+`, `-`,
  ` `, or `\`), so commit messages cannot forge parser state.
- Per-commit path enumeration (`git diff <parent> <sha> --name-only`)
  keeps the empty-forbidden-file guarantee in history mode.
- Same hardening as `git diff`: `--no-ext-diff --no-textconv`,
  `errors="replace"`, byte cap.
"""

from __future__ import annotations

import re
import subprocess

from secret_guard.git_diff import (
    GIT_TIMEOUT_SECONDS,
    MAX_DIFF_BYTES,
    _head_exists,
    _run_git,
    parse_diff,
)
from secret_guard.models import AddedLine, OperationalError

RECORD_SEP = "\x1e"
GIT_MIN_VERSION = (2, 31)  # --diff-merges=first-parent

_RECORD_RE = re.compile(r"^\x1e([0-9a-fA-F]{4,64})\s*$")


def check_git_version() -> None:
    try:
        out = _run_git(["git", "--version"])
    except OperationalError:
        return  # the individual git calls will raise clearer errors
    m = re.search(rb"(\d+)\.(\d+)\.\d+", out)
    if m and (int(m.group(1)), int(m.group(2))) < GIT_MIN_VERSION:
        raise OperationalError(
            f"scan-history requires git >= {GIT_MIN_VERSION[0]}.{GIT_MIN_VERSION[1]} "
            f"(this is git {m.group(0).decode()})."
        )


def is_shallow() -> bool:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"],
            capture_output=True, timeout=GIT_TIMEOUT_SECONDS,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    return result.stdout.strip() == b"true"


def parse_history_log(text: str) -> list[tuple[str, list[AddedLine]]]:
    r"""Split `git log --format=\x1e%H -p` output into (sha, added_lines).

    Each record starts with a `\x1e` + SHA marker; the rest of the
    record is an ordinary unified diff parsed by `parse_diff`.
    """
    records: list[tuple[str, list[AddedLine]]] = []
    current_sha: str | None = None
    current_diff: list[str] = []

    def flush() -> None:
        if current_sha is not None:
            records.append((current_sha, parse_diff("\n".join(current_diff))))

    for line in text.split("\n"):
        if line.startswith(RECORD_SEP):
            flush()
            current_sha = line[1:].strip() or None
            current_diff = []
        elif current_sha is not None:
            current_diff.append(line)
    flush()
    return records


def history_records(limit: int) -> list[tuple[str, list[AddedLine]]]:
    """Scan the first-parent history of HEAD (newest first), up to `limit` commits."""
    if limit < 1:
        raise OperationalError(f"--limit must be >= 1 (got {limit}).")
    if not _head_exists():
        return []  # empty history: nothing to scan, not an error
    cmd = [
        "git", "log",
        "--first-parent", "--diff-merges=first-parent", "--root",
        f"--format={RECORD_SEP}%H",
        "-n", str(limit),
        "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv",
        "--src-prefix=a/", "--dst-prefix=b/",
        "-p", "HEAD",
    ]
    stdout = _run_git(cmd)
    if len(stdout) > MAX_DIFF_BYTES:
        raise OperationalError(
            f"History diff exceeds the {MAX_DIFF_BYTES // (1024 * 1024)}MB safety cap; "
            "lower --limit and try again."
        )
    return parse_history_log(stdout.decode("utf-8", errors="replace"))


def _empty_tree() -> str:
    result = subprocess.run(
        ["git", "mktree"], input=b"", capture_output=True, timeout=GIT_TIMEOUT_SECONDS,
    )
    if result.returncode != 0:
        raise OperationalError("git mktree failed; cannot resolve the empty tree.")
    return result.stdout.decode("ascii", errors="replace").strip()


def _parent_or_empty_tree(sha: str) -> str:
    result = subprocess.run(
        ["git", "rev-parse", "--verify", "-q", f"{sha}^1"],
        capture_output=True, timeout=GIT_TIMEOUT_SECONDS,
    )
    if result.returncode == 0:
        return result.stdout.decode("ascii", errors="replace").strip()
    return _empty_tree()


def commit_paths(sha: str) -> list[str]:
    """All paths touched by a commit (vs its first parent), added lines or not.

    `--no-renames` keeps target-state semantics: renaming away from a
    forbidden name is a deletion (excluded), renaming into one is an
    addition (included).
    """
    base = _parent_or_empty_tree(sha)
    cmd = [
        "git", "diff",
        "--name-only", "-z", "--no-renames", "--diff-filter=d",
        "--no-color", "--no-ext-diff", "--no-textconv",
        base, sha,
    ]
    stdout = _run_git(cmd)
    out = stdout.decode("utf-8", errors="replace")
    return [p for p in out.split("\0") if p]
