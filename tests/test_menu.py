"""Interactive Command Matrix (secret-guard menu)."""

import io
import subprocess

import pytest
from typer.testing import CliRunner

from secret_guard import menu
from secret_guard.cli import app

runner = CliRunner()

AWS_KEY = "AKIA" + "1234567890ABCDEF"  # nosecret


def _combined_output(result):
    parts = [result.output]
    try:
        err = result.stderr
    except (ValueError, AttributeError):
        return result.output
    if err and err not in result.output:
        parts.append(err)
    return "\n".join(parts)


def key_reader(keys):
    """Scripted getchar: sequence of keys, then EOFError (graceful)."""
    iterator = iter(keys)

    def getchar():
        try:
            return next(iterator)
        except StopIteration:
            raise EOFError

    return getchar


@pytest.fixture(autouse=True)
def fake_tty_stdin(monkeypatch):
    """Menu loop tests run as if attached to a terminal (non-TTY tests
    override this with their own monkeypatch)."""
    monkeypatch.setattr(menu, "_stdin_isatty", lambda: True)


def fake_console():
    from rich.console import Console

    return Console(file=io.StringIO(), width=80, color_system=None)


def buffer_of(console):
    return console.file.getvalue()


# ---- resolved command construction ----

def test_resolve_args_defaults():
    assert menu.resolve_args("1", menu.default_toggles()) == ["scan"]
    assert menu.resolve_args("2", menu.default_toggles()) == ["scan", "--verify"]
    assert menu.resolve_args("3", menu.default_toggles()) == ["scan", "--all"]
    assert menu.resolve_args("5", menu.default_toggles()) == ["scan-history"]
    assert menu.resolve_args("6", menu.default_toggles()) == ["baseline"]
    assert menu.resolve_args("0", menu.default_toggles()) is None
    assert menu.resolve_args("w", menu.default_toggles()) is None


def test_resolve_args_toggles():
    toggles = {"c": True, "t": True, "v": True, "b": True}
    assert menu.resolve_args("1", toggles) == [
        "scan", "--ignore-comments", "--ignore-tests", "--verify",
    ]
    # Use Baseline OFF appends --no-baseline.
    toggles = menu.default_toggles() | {"b": False}
    assert menu.resolve_args("1", toggles) == ["scan", "--no-baseline"]
    # No duplicate flags when the base action already has them.
    toggles = {"c": True, "t": True, "v": True, "b": False}
    assert menu.resolve_args("2", toggles) == [
        "scan", "--verify", "--ignore-comments", "--ignore-tests", "--no-baseline",
    ]
    assert menu.resolve_args("4", toggles) == [
        "scan", "--all", "--ignore-comments", "--ignore-tests", "--verify", "--no-baseline",
    ]


def test_resolve_args_unsupported_flags_not_appended():
    # scan-history accepts only --no-baseline; setup commands take none.
    toggles = {"c": True, "t": True, "v": True, "b": False}
    assert menu.resolve_args("5", toggles) == ["scan-history", "--no-baseline"]
    assert menu.resolve_args("6", toggles) == ["baseline"]
    assert menu.resolve_args("7", toggles) == ["install"]
    assert menu.resolve_args("8", toggles) == ["init"]


def test_format_command():
    assert menu.format_command(["scan", "--all"]) == "secret-guard scan --all"


# ---- dispatch and exit-code propagation ----

def test_valid_selection_dispatch_and_exit_code(monkeypatch):
    calls = []

    def fake_run(args):
        calls.append(args)
        return 1

    monkeypatch.setattr(menu, "getchar", key_reader(["3"]))
    monkeypatch.setattr(menu, "run_command", fake_run)
    console = fake_console()
    code = menu.run_menu(console)
    assert code == 1  # underlying exit code propagated
    assert calls == [["scan", "--all"]]
    assert "$ secret-guard scan --all" in buffer_of(console)  # resolved command echoed


def test_dispatch_with_toggles_updates_state(monkeypatch):
    calls = []
    monkeypatch.setattr(menu, "getchar", key_reader(["c", "t", "b", "1"]))
    monkeypatch.setattr(menu, "run_command", lambda args: calls.append(args) or 0)
    code = menu.run_menu(fake_console())
    assert code == 0
    assert calls == [["scan", "--ignore-comments", "--ignore-tests", "--no-baseline"]]


def test_dispatch_exit_action_returns_zero(monkeypatch):
    monkeypatch.setattr(menu, "getchar", key_reader(["0"]))
    monkeypatch.setattr(
        menu, "run_command", lambda args: (_ for _ in ()).throw(AssertionError("must not run")),
    )
    assert menu.run_menu(fake_console()) == 0


def test_toggle_render_shows_state_change(monkeypatch):
    monkeypatch.setattr(menu, "getchar", key_reader(["c", "0"]))
    console = fake_console()
    assert menu.run_menu(console) == 0
    out = buffer_of(console)
    assert "Ignore Comments: OFF" in out  # first render
    assert "Ignore Comments: ON" in out   # after toggling


# ---- invalid input ----

def test_invalid_choice_handling(monkeypatch):
    monkeypatch.setattr(menu, "getchar", key_reader(["z", "w", "\x1b[A", "0"]))
    monkeypatch.setattr(
        menu, "run_command", lambda args: (_ for _ in ()).throw(AssertionError("must not run")),
    )
    console = fake_console()
    assert menu.run_menu(console) == 0
    out = buffer_of(console)
    assert out.count("Invalid choice") == 3
    assert "Enter 0-9, or C/T/V/B to toggle" in out


# ---- Ctrl+C / EOF / control keys ----

def test_keyboard_interrupt_exits_cleanly(monkeypatch):
    def boom():
        raise KeyboardInterrupt

    monkeypatch.setattr(menu, "getchar", boom)
    console = fake_console()
    assert menu.run_menu(console) == 0
    assert "Goodbye." in buffer_of(console)


def test_eof_error_exits_cleanly(monkeypatch):
    def boom():
        raise EOFError

    monkeypatch.setattr(menu, "getchar", boom)
    assert menu.run_menu(fake_console()) == 0


def test_control_keys_exit_cleanly(monkeypatch):
    for key in ("\x03", "\x04", "\x1b", ""):  # Ctrl+C / Ctrl+D / ESC / EOF
        monkeypatch.setattr(menu, "getchar", key_reader([key]))
        assert menu.run_menu(fake_console()) == 0


def test_enter_rerenders_without_invalid_message(monkeypatch):
    monkeypatch.setattr(menu, "getchar", key_reader(["\r", "0"]))
    console = fake_console()
    assert menu.run_menu(console) == 0
    assert "Invalid choice" not in buffer_of(console)


# ---- non-TTY handling ----

def test_non_tty_menu_error_exit_2(monkeypatch, capsys):
    monkeypatch.setattr(menu, "_stdin_isatty", lambda: False)
    assert menu.run_menu(fake_console()) == 2
    captured = capsys.readouterr()
    assert captured.err.strip() == "Error: interactive menu requires a terminal (TTY)."


def test_cli_menu_non_tty_exit_2(monkeypatch):
    monkeypatch.setattr(menu, "_stdin_isatty", lambda: False)
    result = runner.invoke(app, ["menu"])
    assert result.exit_code == 2
    lines = [ln for ln in _combined_output(result).splitlines() if ln.strip()]
    assert lines == ["Error: interactive menu requires a terminal (TTY)."]


# ---- bare invocation: TTY vs non-TTY ----

def test_bare_invocation_non_tty_shows_help(monkeypatch):
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    out = _combined_output(result)
    assert "Usage" in out
    assert "menu" in out  # commands list includes menu


def test_bare_invocation_tty_launches_menu(monkeypatch):
    launched = []
    monkeypatch.setattr("secret_guard.cli._stdout_isatty", lambda: True)
    monkeypatch.setattr(menu, "run_menu", lambda: (launched.append(True) or 5))
    result = runner.invoke(app, [])
    assert launched == [True]
    assert result.exit_code == 5  # menu's exit code propagates


def test_version_flag_never_launches_menu(monkeypatch):
    monkeypatch.setattr(
        menu, "run_menu", lambda: (_ for _ in ()).throw(AssertionError("must not run")),
    )
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "secret-guard" in result.output


# ---- layout: 80-column fit, no truncation ----

def test_render_fits_80_columns_without_truncation():
    console = fake_console()
    menu.render_menu(console, menu.default_toggles())
    out = buffer_of(console)
    for line in out.splitlines():
        assert len(line) <= 80, f"line exceeds 80 cols: {line!r}"
    # Every action name and CLI equivalent survives intact.
    for key, (description, _args, display) in menu.ACTIONS.items():
        if key == "0":
            continue
        assert description in out, description
        for fragment in display.split("\n"):
            assert fragment.strip() in out, fragment
    assert "Ignore Comments: OFF" in out
    assert "Use Baseline: ON" in out


# ---- real dispatch through the subprocess seam ----

def test_run_command_real_integration(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    monkeypatch.setattr(menu, "_stdin_isatty", lambda: True)
    monkeypatch.setattr(menu, "getchar", key_reader(["8"]))  # init
    assert menu.run_menu(fake_console()) == 0
    assert (git_repo / ".secretguard.yml").exists()


def test_run_command_real_scan_exit_codes(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)  # empty repo: nothing staged
    monkeypatch.setattr(menu, "_stdin_isatty", lambda: True)
    monkeypatch.setattr(menu, "getchar", key_reader(["1"]))  # scan staged (clean)
    assert menu.run_menu(fake_console()) == 0

    # Stage a fake secret: the menu must propagate the scan's exit 1.
    (git_repo / "app.py").write_text(f'key = "{AWS_KEY}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=git_repo, check=True, capture_output=True)
    monkeypatch.setattr(menu, "getchar", key_reader(["1"]))
    assert menu.run_menu(fake_console()) == 1


# ---- [G] global hook switch and dynamic [7] (v0.5.0) ----

def test_menu_g_flips_global_hook(monkeypatch):
    for state, expected in (
        ("missing", ["install", "--global"]),
        ("on", ["hook", "off", "--global"]),
        ("off", ["hook", "on", "--global"]),
    ):
        calls = []
        monkeypatch.setattr(menu, "read_global_hook_state", lambda s=state: s)
        monkeypatch.setattr(menu, "getchar", key_reader(["g", "0"]))
        monkeypatch.setattr(menu, "run_command", lambda args: calls.append(args) or 0)
        assert menu.run_menu(fake_console()) == 0
        assert calls == [expected]


def test_menu_g_failure_shows_message_and_continues(monkeypatch):
    monkeypatch.setattr(menu, "read_global_hook_state", lambda: "on")
    monkeypatch.setattr(menu, "getchar", key_reader(["g", "0"]))
    monkeypatch.setattr(menu, "run_command", lambda args: 2)
    console = fake_console()
    assert menu.run_menu(console) == 0  # menu continues after a failed flip
    assert "Global hook update failed (exit 2)" in buffer_of(console)


def test_menu_action7_global_when_missing_local_when_installed(monkeypatch):
    for state, expected in (("missing", ["install", "--global"]), ("on", ["install"])):
        calls = []
        monkeypatch.setattr(menu, "read_global_hook_state", lambda s=state: s)
        monkeypatch.setattr(menu, "getchar", key_reader(["7"]))
        monkeypatch.setattr(menu, "run_command", lambda args: calls.append(args) or 0)
        assert menu.run_menu(fake_console()) == 0
        assert calls == [expected]


def test_menu_render_shows_global_hook_states(monkeypatch):
    for state, label in (
        ("missing", "Global Hook: Not Installed"),
        ("on", "Global Hook: ON"),
        ("off", "Global Hook: OFF"),
    ):
        monkeypatch.setattr(menu, "read_global_hook_state", lambda s=state: s)
        console = fake_console()
        menu.render_menu(console, menu.default_toggles())
        out = buffer_of(console)
        assert label in out
        for line in out.splitlines():
            assert len(line) <= 80
        # [7]'s displayed equivalent tracks the state.
        if state == "missing":
            assert "secret-guard install --global" in out
        else:
            assert "secret-guard install --global" not in out


def test_menu_action9_dispatches_connect(monkeypatch):
    calls = []
    monkeypatch.setattr(menu, "read_global_hook_state", lambda: "missing")
    monkeypatch.setattr(menu, "getchar", key_reader(["9"]))
    monkeypatch.setattr(menu, "run_command", lambda args: calls.append(args) or 0)
    assert menu.run_menu(fake_console()) == 0
    assert calls == [["connect"]]


# ---- looping grid (v0.7.0: the matrix returns after each action) ----

def test_menu_loops_back_after_action(monkeypatch):
    calls = []
    monkeypatch.setattr(menu, "getchar", key_reader(["1", "0"]))
    monkeypatch.setattr(menu, "run_command", lambda args: calls.append(args) or 0)
    console = fake_console()
    assert menu.run_menu(console) == 0
    assert calls == [["scan"]]
    out = buffer_of(console)
    # The grid was rendered again after the action, then [0] exited.
    assert out.count("Scan Staged Changes") >= 2
    assert "Goodbye." not in out


def test_menu_exit_code_is_last_actions(monkeypatch):
    codes = iter([2, 1])
    monkeypatch.setattr(menu, "getchar", key_reader(["3", "1", "0"]))
    monkeypatch.setattr(menu, "run_command", lambda args: next(codes))
    assert menu.run_menu(fake_console()) == 1  # LAST action's code, not the first


def test_menu_eof_returns_last_action_code(monkeypatch):
    monkeypatch.setattr(menu, "getchar", key_reader(["1"]))
    monkeypatch.setattr(menu, "run_command", lambda args: 1)
    assert menu.run_menu(fake_console()) == 1


# ---- [R] working repo (v0.8.0: actions run in a chosen repository) ----

def test_run_command_passes_cwd(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen.update(kw)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(menu.subprocess, "run", fake_run)
    assert menu.run_command(["scan"], cwd="/tmp/x") == 0
    assert seen.get("cwd") == "/tmp/x"


def test_find_repo_root_walks_up(tmp_path):
    (tmp_path / ".git").mkdir()
    inner = tmp_path / "a" / "b"
    inner.mkdir(parents=True)
    assert menu._find_repo_root(inner) == tmp_path
    assert menu._find_repo_root(tmp_path.parent / "nope-xyz") is None


def test_menu_r_selects_repo_and_actions_run_there(monkeypatch):
    from pathlib import Path

    calls = []
    monkeypatch.setattr(menu, "discover_repos", lambda: [("octo/alpha", Path("/repos/alpha"))])
    answers = iter(["2"])  # [1] is "current folder"; [2] is octo/alpha
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr(menu, "getchar", key_reader(["r", "1", "9", "0"]))
    monkeypatch.setattr(
        menu, "run_command",
        lambda args, cwd=None: calls.append((args, cwd)) or 0,
    )
    console = fake_console()
    assert menu.run_menu(console) == 0
    assert calls == [
        (["scan"], "/repos/alpha"),       # [1] runs in the working repo
        (["connect"], None),              # [9] keeps its own repo handling
    ]
    assert "Working repo: octo/alpha" in buffer_of(console)


def test_menu_auto_prompts_outside_repo(monkeypatch):
    from pathlib import Path

    calls = []
    monkeypatch.setattr(menu, "_find_repo_root", lambda p: None)
    monkeypatch.setattr(menu, "discover_repos", lambda: [("octo/alpha", Path("/repos/alpha"))])
    answers = iter(["1"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr(menu, "getchar", key_reader(["3", "0"]))
    monkeypatch.setattr(
        menu, "run_command",
        lambda args, cwd=None: calls.append((args, cwd)) or 0,
    )
    console = fake_console()
    assert menu.run_menu(console) == 0
    assert calls == [(["scan", "--all"], "/repos/alpha")]
    assert "Working repo: octo/alpha" in buffer_of(console)


def test_menu_auto_prompt_cancel_shows_hint(monkeypatch):
    monkeypatch.setattr(menu, "_find_repo_root", lambda p: None)
    monkeypatch.setattr(menu, "discover_repos", lambda: [])
    monkeypatch.setattr("builtins.input", lambda prompt="": "0")
    monkeypatch.setattr(menu, "getchar", key_reader(["0"]))
    console = fake_console()
    assert menu.run_menu(console) == 0
    out = buffer_of(console)
    assert "press [R] to pick one" in out


def test_menu_no_auto_prompt_inside_repo(monkeypatch):
    def no_input(prompt=""):
        raise AssertionError("picker must not open inside a repository")

    monkeypatch.setattr(menu, "_find_repo_root", lambda p: __import__("pathlib").Path("/repos/here"))
    monkeypatch.setattr("builtins.input", no_input)
    monkeypatch.setattr(menu, "getchar", key_reader(["0"]))
    assert menu.run_menu(fake_console()) == 0


def test_pick_working_repo_by_name(monkeypatch):
    from pathlib import Path

    import io

    from rich.console import Console

    choices = [
        ("octo/alpha", Path("/repos/alpha")),
        ("octo/beta", Path("/repos/beta")),
    ]
    answers = iter(["beta"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    console = Console(file=io.StringIO(), width=80, color_system=None)
    assert menu._pick_working_repo(console, choices) == ("octo/beta", Path("/repos/beta"))


def test_repo_display_name_uses_origin_remote(git_repo):
    assert menu.repo_display_name(git_repo) == git_repo.name
    import subprocess as sp

    sp.run(["git", "remote", "add", "origin", "https://github.com/octo/demo.git"],
           cwd=git_repo, check=True, capture_output=True)
    assert menu.repo_display_name(git_repo) == "octo/demo"


def test_render_menu_shows_working_repo_line():
    console = fake_console()
    menu.render_menu(console, menu.default_toggles(), workname="octo/alpha")
    out = buffer_of(console)
    assert "Working repo: octo/alpha" in out
    for line in out.splitlines():
        assert len(line) <= 80
