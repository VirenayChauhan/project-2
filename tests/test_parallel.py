"""Parallel scanning (scan --all): correctness and fallbacks, never timing."""

import pytest

from secret_guard.config import Config
from secret_guard.models import AddedLine
from secret_guard.parallel import scan_lines_parallel
from secret_guard.scanner import scan_lines

AWS_KEY = "AKIA" + "1234567890ABCDEF"  # nosecret


def build_lines(n_files, secret_every=2):
    lines = []
    for i in range(n_files):
        content = f'key = "{AWS_KEY}"\n' if i % secret_every == 0 else "print('ok')\n"
        lines.append(AddedLine(file_path=f"pkg/f{i}.py", line_number=1, content=content))
    return lines


def finding_key(f):
    return (f.file_path, f.line_number, f.rule_id, f.start_col, f.end_col)


def test_parallel_matches_serial():
    config = Config()
    lines = build_lines(12)
    serial = scan_lines(lines, config, paths=[])
    parallel = scan_lines_parallel(lines, config, paths=[], threshold=1, batch_size=3)
    assert [finding_key(f) for f in parallel] == [finding_key(f) for f in serial]


def test_below_threshold_uses_serial_path():
    config = Config()
    lines = build_lines(3)
    serial = scan_lines(lines, config, paths=[])
    result = scan_lines_parallel(lines, config, paths=[], threshold=100)
    assert [finding_key(f) for f in result] == [finding_key(f) for f in serial]


def test_parallel_includes_filename_findings_for_empty_paths():
    config = Config()
    lines = build_lines(4)
    paths = [a.file_path for a in lines] + [".env"]
    result = scan_lines_parallel(lines, config, paths=paths, threshold=1, batch_size=2)
    names = [f.file_path for f in result if f.rule_id == "forbidden-filename"]
    assert names == [".env"]  # exactly once, even with no added lines


def test_pool_failure_falls_back_to_serial(monkeypatch):
    class Boom:
        def __init__(self, *a, **kw):
            raise RuntimeError("pool down")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr("secret_guard.parallel.ProcessPoolExecutor", Boom)
    config = Config()
    lines = build_lines(6)
    serial = scan_lines(lines, config, paths=[])
    result = scan_lines_parallel(lines, config, paths=[], threshold=1, batch_size=2)
    assert [finding_key(f) for f in result] == [finding_key(f) for f in serial]


def test_results_deterministic_order():
    config = Config()
    lines = build_lines(9)
    first = scan_lines_parallel(lines, config, paths=[], threshold=1, batch_size=2)
    second = scan_lines_parallel(lines, config, paths=[], threshold=1, batch_size=2)
    assert [finding_key(f) for f in first] == [finding_key(f) for f in second]
