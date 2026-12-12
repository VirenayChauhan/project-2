"""Accent styling: default-white text renders hot pink (#ff69b4).

Locked with the user: every default-white surface (menu grid, scan
output, prompts, messages) takes the accent; explicitly styled text
(green/red/yellow/dim/cyan) keeps its color; machine formats
(JSON/SARIF) never go through the styled printers. Offline.
"""

import io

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
