"""Accent styling: default-white text renders hot pink (#ff69b4).

Locked with the user: every default-white surface (menu grid, scan
output, prompts, messages) takes the accent; explicitly styled text
(green/red/yellow/dim/cyan) keeps its color; machine formats
(JSON/SARIF) never go through the styled printers. Offline.
"""

import io
import pty

from rich.console import Console

from secret_guard import term


def test_accent_is_hot_pink():
    assert term.ACCENT == "#ff69b4"


def test_accent_console_base_style():
    console = term.accent_console()
    assert console.style == "#ff69b4"


def test_say_emits_truecolor_pink_when_color_forced():
    buf = io.StringIO()
    term.say("hello", file=buf, color_system="truecolor", force_terminal=True)
    assert "38;2;255;105;180" in buf.getvalue()   # SGR for #ff69b4
    assert "hello" in buf.getvalue()


def test_say_is_markup_safe_and_never_wraps():
    buf = io.StringIO()
    long_line = "Error: " + "x" * 120
    term.say("[bold]literal[/bold] " + long_line, file=buf)
    out = buf.getvalue()
    assert out == "[bold]literal[/bold] " + long_line + "\n"   # plain, one line


def test_ask_prints_prompt_and_returns_line(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt="": "orbital-tracker")
    buf = io.StringIO()
    assert term.ask("Select repository: ", file=buf) == "orbital-tracker"
    assert buf.getvalue() == "Select repository: "   # prompt shown, no newline


def test_menu_console_carries_accent(monkeypatch):
    from secret_guard import menu

    made = []
    real = term.accent_console

    def spy(*args, **kwargs):
        console = real(*args, **kwargs)
        made.append(console)
        return console

    monkeypatch.setattr(menu, "accent_console", spy)
    monkeypatch.setattr(menu, "_stdin_isatty", lambda: True)
    monkeypatch.setattr(menu, "getchar", lambda: "0")
    assert menu.run_menu() == 0
    assert made and made[0].style == "#ff69b4"


def test_reporter_scan_output_carries_accent(monkeypatch):
    import secret_guard.reporter as reporter

    buf = io.StringIO()

    def forced(**kwargs):
        return Console(
            file=buf, width=80, style=term.ACCENT, soft_wrap=True,
            color_system="truecolor", force_terminal=True,
        )

    monkeypatch.setattr(reporter, "accent_console", forced)
    reporter.render_findings([])
    out = buf.getvalue()
    assert "38;2;255;105;180" in out
    assert "No secrets detected" in out


def test_accent_console_forces_truecolor_on_tty(monkeypatch):
    # Autodetection can classify a capable console as 16-color, which
    # downconverts #ff69b4 to a washed-out gray/red ("still white"). On a
    # real terminal the truecolor path must be forced instead.
    monkeypatch.setattr(term, "_isatty", lambda f: True)
    console = term.accent_console()
    assert "truecolor" in repr(console._color_system).lower()


def test_accent_console_keeps_pipes_plain():
    # Not a tty: no forced color system, output is byte-plain.
    buf = io.StringIO()
    term.say("Error: not inside a Git repository.", file=buf)
    assert buf.getvalue() == "Error: not inside a Git repository.\n"


def test_real_tty_renders_truecolor_pink_even_if_detection_is_16_color():
    # End-to-end on a genuine PTY with TERM=vt100 (16-color autodetection):
    # the accent must still arrive as byte-exact 24-bit pink, not a
    # downconverted palette color.
    import os
    import select
    import subprocess
    import sys

    if sys.platform == "win32":
        import unittest

        raise unittest.SkipTest("pty is POSIX-only")

    master, slave = pty.openpty()
    env = {k: v for k, v in os.environ.items() if k not in ("COLORTERM", "NO_COLOR")}
    env["TERM"] = "vt100"
    try:
        proc = subprocess.Popen(
            [sys.executable, "-c", "from secret_guard.term import say; say('probe')"],
            stdin=slave, stdout=slave, stderr=slave, env=env,
        )
    finally:
        os.close(slave)
    chunks = []
    try:
        while True:
            ready, _, _ = select.select([master], [], [], 5)
            if not ready:
                break
            try:
                data = os.read(master, 4096)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
        proc.wait(timeout=10)
    finally:
        os.close(master)
    assert proc.returncode == 0
    assert b"\x1b[38;2;255;105;180" in b"".join(chunks)
