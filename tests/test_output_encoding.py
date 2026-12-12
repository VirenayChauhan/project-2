"""Console-encoding safety (legacy Windows codepages) — 100% offline.

The pretty marks (✓, ✗, ─, —) are only emitted when the target stream's
encoding can represent them; otherwise the ASCII fallbacks (OK:, FAILED:, -)
are substituted, and stdout/stderr are hardened with errors="replace" so
residual unicode (e.g. file names) can never crash output either.
"""

import io
import subprocess
import types

from typer.testing import CliRunner

from secret_guard import term
from secret_guard.cli import app
from secret_guard.reporter import render_findings, render_remediation

runner = CliRunner()

FAKE_KEY = "AKIA" + "1234567890ABCDEF"  # nosecret


def _stream(encoding):
    return types.SimpleNamespace(encoding=encoding)


def test_safe_passes_through_when_stream_can_encode():
    text = "\u2713 clean \u2717 bad \u2500 line \u2014 dash"
    assert term.safe(text, _stream("utf-8")) == text


def test_safe_degrades_marks_under_cp1252():
    out = term.safe("\u2713 good \u2717 bad \u2500 line \u2014 dash", _stream("cp1252"))
    assert out == "OK: good FAILED: bad - line - dash"


def test_safe_em_dash_only_string_kept_on_cp1252():
    # cp1252 can encode the em dash alone, so that text stays unchanged.
    assert term.safe("suppressed \u2014 run", _stream("cp1252")) == "suppressed \u2014 run"
    # cp437 (OEM) cannot: it degrades.
    assert term.safe("suppressed \u2014 run", _stream("cp437")) == "suppressed - run"


def test_safe_degrades_when_encoding_unknown():
    assert term.safe("\u2713 x", _stream(None)) == "OK: x"


def test_safe_output_writes_to_real_cp1252_stream():
    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    stream.write(term.safe("No secrets \u2713 \u2717", stream))  # must not raise
    stream.flush()
    try:
        stream.write("\u2713")  # premise: the raw mark really is unencodable
    except UnicodeEncodeError:
        pass
    else:  # pragma: no cover
        raise AssertionError("cp1252 unexpectedly encoded \u2713")


def test_clean_scan_message_degrades(monkeypatch, capsys):
    monkeypatch.setattr(term, "_stream_encoding", lambda s: "cp1252")
    render_findings([])
    out = capsys.readouterr().out
    assert "OK: No secrets detected" in out
    assert "\u2713" not in out


def test_findings_output_degrades_end_to_end(git_repo, monkeypatch):
    (git_repo / "app.py").write_text(f'key = "{FAKE_KEY}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=git_repo, check=True, capture_output=True)
    monkeypatch.chdir(git_repo)
    monkeypatch.setattr(term, "_stream_encoding", lambda s: "cp1252")
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 1
    assert "FAILED: Remove the secret" in result.output
    assert "\u2717" not in result.output


def test_remediation_block_degrades():
    out = term.safe(render_remediation([]), _stream("cp1252"))
    assert out.startswith("-- Remediation ---")
    assert "\u2500" not in out


def test_harden_streams_sets_replace_errors(monkeypatch):
    calls = {}

    class Recorder:
        def __init__(self, name):
            self.name = name

        def reconfigure(self, **kwargs):
            calls[self.name] = kwargs

    monkeypatch.setattr(
        term, "sys",
        types.SimpleNamespace(stdout=Recorder("out"), stderr=Recorder("err")),
    )
    term.harden_streams()
    assert calls == {"out": {"errors": "replace"}, "err": {"errors": "replace"}}


def test_harden_streams_tolerates_streams_without_reconfigure(monkeypatch):
    class Bare:
        pass

    monkeypatch.setattr(
        term, "sys", types.SimpleNamespace(stdout=Bare(), stderr=Bare())
    )
    term.harden_streams()  # must not raise
