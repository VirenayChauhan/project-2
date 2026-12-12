"""Parallel file scanning for large-monorepo `scan --all`.

`re` is GIL-bound, so threads buy nothing here: scanning runs in a
`ProcessPoolExecutor` over file batches. The worker is a **module-level
function** holding only picklable arguments (`Config` is plain data), so
Windows `spawn` multiprocessing works. Falls back to serial scanning if
the pool fails for any reason (frozen interpreters, odd platforms) —
parallelism is an optimization, never a correctness dependency.
"""

from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor

from secret_guard.models import AddedLine, Finding

DEFAULT_THRESHOLD = 200  # files needed before parallelism pays off
DEFAULT_BATCH = 128      # files per pool task
MAX_WORKERS = 8


def _scan_batch(payload: tuple[list[AddedLine], object, str | None]) -> list[Finding]:
    """Module-level worker: (added_lines, config, commit) -> findings.

    A batch holds whole files, so each file's forbidden-filename check
    runs exactly once, inside its own batch.
    """
    from secret_guard.scanner import scan_lines

    lines, config, commit = payload
    return scan_lines(lines, config, paths=[], commit=commit)


def scan_lines_parallel(
    added: list[AddedLine],
    config,
    paths: list[str] | None = None,
    commit: str | None = None,
    *,
    threshold: int = DEFAULT_THRESHOLD,
    batch_size: int = DEFAULT_BATCH,
) -> list[Finding]:
    """Scan `added` in a process pool when the file count justifies it.

    Merged results are stable-sorted by (file order, line, column) so
    output is deterministic across runs and platforms.
    """
    from secret_guard.scanner import scan_lines

    by_file: dict[str, list[AddedLine]] = {}
    for line in added:
        by_file.setdefault(line.file_path, []).append(line)

    if len(by_file) < threshold:
        return scan_lines(added, config, paths=paths, commit=commit)

    batches: list[list[AddedLine]] = []
    current: list[AddedLine] = []
    current_files = 0
    for file_lines in by_file.values():
        current.extend(file_lines)
        current_files += 1
        if current_files >= batch_size:
            batches.append(current)
            current, current_files = [], 0
    if current:
        batches.append(current)

    try:
        with ProcessPoolExecutor(max_workers=min(len(batches), MAX_WORKERS)) as pool:
            results = list(pool.map(
                _scan_batch, [(batch, config, commit) for batch in batches]
            ))
    except Exception:
        return scan_lines(added, config, paths=paths, commit=commit)

    findings = [f for batch in results for f in batch]

    # Paths with no added lines (empty files, deletions) still need the
    # forbidden-filename check the serial path would give them.
    if paths is not None:
        leftovers = [p for p in paths if p not in by_file]
        if leftovers:
            findings.extend(scan_lines([], config, paths=leftovers, commit=commit))

    # Same ordering as the serial path so parallel and serial output match.
    findings.sort(key=lambda f: (f.file_path, f.line_number, f.rule_id))
    return findings
