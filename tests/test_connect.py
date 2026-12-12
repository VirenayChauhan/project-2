"""`secret-guard connect` / `setup-github`: picker, setup, workflow, push.

All network/process interactions are mocked; git operations run against
temporary repositories or are recorded through the run_process seam.
"""

import pytest
from typer.testing import CliRunner

from secret_guard import github_repos as ghr
from secret_guard.cli import (
    _owner_repo_of,
    _pick_repo,
    _repo_name,
    app,
    render_workflow,
)

runner = CliRunner()


def _combined_output(result):
    parts = [result.output]
    try:
        err = result.stderr
    except (ValueError, AttributeError):
        return result.output
    if err and err not in result.output:
        parts.append(err)
    return "\n".join(parts)


def git(cwd, *args):
    import subprocess
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


# ---- workflow generation ----

def test_render_workflow_default():
    text = render_workflow()
    assert "name: secret-guard" in text
    assert "pip install py-secret-guard" in text
    assert 'secret-guard scan --diff "origin/${{ github.base_ref }}..HEAD"' in text
    assert "secret-guard scan-history --fail-on high" in text
    assert "pull_request:" in text and "push:" in text
    assert "upload-sarif" not in text
    assert "--format sarif" not in text


def test_render_workflow_sarif():
    text = render_workflow(sarif=True)
    assert "--format sarif > results.sarif" in text
    assert "github/codeql-action/upload-sarif@v3" in text
    assert "sarif_file: results.sarif" in text
    assert "security-events: write" in text


# ---- target parsing ----

def test_owner_repo_of():
    assert _owner_repo_of("octo/repo") == "octo/repo"
    assert _owner_repo_of("https://github.com/octo/repo") == "octo/repo"
    assert _owner_repo_of("https://github.com/octo/repo.git") == "octo/repo"
    assert _owner_repo_of("git@github.com:octo/repo.git") == "octo/repo"
    assert _owner_repo_of("not a repo") is None
    assert _owner_repo_of("a/b/c") is None


def test_repo_name():
    assert _repo_name("octo/repo") == "repo"
    assert _repo_name("https://github.com/octo/my-repo.git") == "my-repo"


# ---- picker ----

def make_repos():
    return [
        ghr.Repo("octo/alpha", "https://github.com/octo/alpha", "main", True),
        ghr.Repo("octo/beta", "https://github.com/octo/beta", "trunk", False),
    ]


def test_pick_repo_selects_number(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt="": "2")
    assert _pick_repo(make_repos()) == "octo/beta"


def test_pick_repo_cancel(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt="": "0")
    assert _pick_repo(make_repos()) is None


def test_pick_repo_custom_path(monkeypatch):
    answers = iter(["m", "./local/repo"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    assert _pick_repo(make_repos()) == "./local/repo"


def test_pick_repo_invalid_then_valid(monkeypatch):
    answers = iter(["zz", "1"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    assert _pick_repo(make_repos()) == "octo/alpha"


# ---- connect: local repository setup ----

def test_connect_local_repo_full_setup(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    (git_repo / "app.py").write_text("print('hi')\n", encoding="utf-8")
    git(git_repo, "add", "app.py")
    git(git_repo, "commit", "-m", "init")

    result = runner.invoke(app, ["connect", str(git_repo), "--no-push"])
    assert result.exit_code == 0
    out = _combined_output(result)
    assert "Created .secretguard.yml" in out
    assert "Installed pre-commit hook" in out
    assert "Created .github/workflows/secret-guard.yml" in out
    assert (git_repo / ".secretguard.yml").exists()
    workflow = (git_repo / ".github/workflows/secret-guard.yml").read_text(encoding="utf-8")
    assert "pip install py-secret-guard" in workflow
    assert "--format sarif" not in workflow


def test_connect_sarif_and_no_hook(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["connect", str(git_repo), "--no-push", "--sarif", "--no-hook"])
    assert result.exit_code == 0
    workflow = (git_repo / ".github/workflows/secret-guard.yml").read_text(encoding="utf-8")
    assert "upload-sarif@v3" in workflow
    assert not (git_repo / ".git" / "hooks" / "pre-commit").exists()
    assert "pre-commit" not in _combined_output(result)


def test_connect_existing_workflow_not_overwritten(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    target = git_repo / ".github" / "workflows"
    target.mkdir(parents=True)
    (target / "secret-guard.yml").write_text("name: custom\n", encoding="utf-8")
    result = runner.invoke(app, ["connect", str(git_repo), "--no-push"])
    assert result.exit_code == 0
    assert "Workflow already exists" in _combined_output(result)
    assert (target / "secret-guard.yml").read_text(encoding="utf-8") == "name: custom\n"


def test_connect_not_a_git_repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    plain = tmp_path / "plain"
    plain.mkdir()
    result = runner.invoke(app, ["connect", str(plain), "--no-push"])
    assert result.exit_code == 2
    assert "not a Git repository" in _combined_output(result)


# ---- connect: push prompt & execution ----

def test_connect_push_prompt_yes(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    monkeypatch.setattr("secret_guard.cli._connect_interactive", lambda: True)
    monkeypatch.setattr(ghr, "ask_yes_no", lambda prompt, default: "push" in prompt and True)
    calls = []

    def fake_run_process(args, *, capture=True, timeout=None, cwd=None):
        calls.append(list(args))
        return ghr.subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(ghr, "run_process", fake_run_process)
    result = runner.invoke(app, ["connect", str(git_repo)])
    assert result.exit_code == 0
    assert "Pushed .github/workflows/secret-guard.yml" in _combined_output(result)
    assert ["git", "add", ".github/workflows/secret-guard.yml"] in calls
    assert ["git", "commit", "-m", "Add secret-guard CI workflow"] in calls
    assert ["git", "push"] in calls


def test_connect_push_prompt_no_skips(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    monkeypatch.setattr("secret_guard.cli._connect_interactive", lambda: True)
    monkeypatch.setattr(ghr, "ask_yes_no", lambda prompt, default: False)
    calls = []
    monkeypatch.setattr(ghr, "run_process",
                        lambda args, **kw: calls.append(list(args)) or ghr.subprocess.CompletedProcess(args, 0, "", ""))
    result = runner.invoke(app, ["connect", str(git_repo)])
    assert result.exit_code == 0
    assert ["git", "push"] not in calls


def test_connect_yes_flag_skips_prompt(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    monkeypatch.setattr("secret_guard.cli._connect_interactive", lambda: True)

    def no_prompts(prompt, default):
        raise AssertionError("prompt must not be shown with --yes")

    monkeypatch.setattr(ghr, "ask_yes_no", no_prompts)
    calls = []
    monkeypatch.setattr(ghr, "run_process",
                        lambda args, **kw: calls.append(list(args)) or ghr.subprocess.CompletedProcess(args, 0, "", ""))
    result = runner.invoke(app, ["connect", str(git_repo), "--yes"])
    assert result.exit_code == 0
    assert ["git", "push"] in calls


def test_connect_push_failure_exits_2(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)

    def failing_run(args, *, capture=True, timeout=None, cwd=None):
        return ghr.subprocess.CompletedProcess(args, 1, "", "rejected")

    monkeypatch.setattr(ghr, "run_process", failing_run)
    result = runner.invoke(app, ["connect", str(git_repo), "--yes"])
    assert result.exit_code == 2
    assert "push to GitHub failed: rejected" in _combined_output(result)


# ---- connect: non-TTY picker guard & clone dispatch ----

def test_connect_picker_requires_tty(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["connect"])
    assert result.exit_code == 2
    out = _combined_output(result)
    assert "interactive repository picker requires a terminal (TTY)" in out
    assert "secret-guard connect owner/repo" in out


def test_connect_clones_owner_repo(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ghr, "find_gh", lambda: None)  # forces git clone path
    calls = []

    def fake_run_process(args, *, capture=True, timeout=None, cwd=None):
        calls.append(list(args))
        if args[:2] == ["git", "clone"]:
            demo = tmp_path / "demo"
            demo.mkdir()
            git(demo, "init", "-q")  # real repo: the setup needs working git
            (demo / "app.py").write_text("x = 1\n")
        return ghr.subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(ghr, "run_process", fake_run_process)
    result = runner.invoke(app, ["connect", "octo/demo", "--no-push"])
    assert result.exit_code == 0
    assert ["git", "clone", "https://github.com/octo/demo.git"] in calls
    assert (tmp_path / "demo" / ".secretguard.yml").exists()
    assert (tmp_path / "demo" / ".github" / "workflows" / "secret-guard.yml").exists()


def test_connect_alias_setup_github(git_repo, monkeypatch):
    monkeypatch.chdir(git_repo)
    result = runner.invoke(app, ["setup-github", str(git_repo), "--no-push"])
    assert result.exit_code == 0
    assert (git_repo / ".github" / "workflows" / "secret-guard.yml").exists()


def test_connect_picker_end_to_end(monkeypatch, git_repo, tmp_path):
    """Picker selection -> local path via [M] -> full setup."""
    monkeypatch.chdir(tmp_path)
    answers = iter(["m", str(git_repo)])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr("secret_guard.cli._connect_interactive", lambda: True)
    monkeypatch.setattr(ghr, "fetch_repos", lambda *, interactive: make_repos())
    monkeypatch.setattr(ghr, "ask_yes_no", lambda prompt, default: False)
    result = runner.invoke(app, ["connect"])
    assert result.exit_code == 0
    assert (git_repo / ".github" / "workflows" / "secret-guard.yml").exists()


def test_pick_repo_render_fits_80_columns(monkeypatch):
    import io

    from rich.console import Console

    monkeypatch.setattr("builtins.input", lambda prompt="": "0")
    console = Console(file=io.StringIO(), width=80, color_system=None)
    assert _pick_repo(make_repos(), console=console) is None
    out = console.file.getvalue()
    for line in out.splitlines():
        assert len(line) <= 80
    assert "Visibility" in out          # header not truncated
    assert "Default branch" in out
    assert "Enter custom path/URL" in out
    assert "octo/alpha" in out


# ---- clone relocation & error quality (v0.6.2) ----

def test_default_clone_root_is_documents_github():
    from pathlib import Path

    from secret_guard.cli import _default_clone_root

    assert _default_clone_root() == Path.home() / "Documents" / "GitHub"


def test_dir_writable_probe(tmp_path):
    from secret_guard.cli import _dir_writable

    assert _dir_writable(tmp_path) is True
    assert _dir_writable(tmp_path / "missing") is False


def test_clone_relocates_when_cwd_not_writable(monkeypatch, tmp_path):
    from pathlib import Path

    locked = tmp_path / "locked"
    locked.mkdir()
    monkeypatch.chdir(locked)
    root = tmp_path / "Documents" / "GitHub"
    monkeypatch.setattr("secret_guard.cli._dir_writable", lambda p: False)
    monkeypatch.setattr("secret_guard.cli._default_clone_root", lambda: root)
    monkeypatch.setattr(ghr, "find_gh", lambda: None)
    calls = []

    def fake_run_process(args, *, capture=True, timeout=None, cwd=None):
        calls.append((list(args), cwd))
        if args[:2] == ["git", "clone"]:
            demo = Path(cwd) / "demo"
            demo.mkdir(parents=True)
            git(demo, "init", "-q")
            (demo / "app.py").write_text("x = 1\n")
        return ghr.subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(ghr, "run_process", fake_run_process)
    result = runner.invoke(app, ["connect", "octo/demo", "--no-push"])
    assert result.exit_code == 0
    out = _combined_output(result)
    dest = root / "demo"
    assert "Current directory is not writable; cloning into" in out
    assert str(dest) in out
    assert (dest / ".secretguard.yml").exists()
    assert (dest / ".github" / "workflows" / "secret-guard.yml").exists()
    clone_args, clone_cwd = next(c for c in calls if c[0][:2] == ["git", "clone"])
    assert clone_args == ["git", "clone", "https://github.com/octo/demo.git"]
    assert clone_cwd == str(root)


def test_clone_relocate_uses_existing_clone(monkeypatch, tmp_path):
    locked = tmp_path / "locked"
    locked.mkdir()
    monkeypatch.chdir(locked)
    root = tmp_path / "Documents" / "GitHub"
    dest = root / "demo"
    dest.mkdir(parents=True)
    git(dest, "init", "-q")
    (dest / "app.py").write_text("x = 1\n")
    monkeypatch.setattr("secret_guard.cli._dir_writable", lambda p: False)
    monkeypatch.setattr("secret_guard.cli._default_clone_root", lambda: root)
    calls = []
    monkeypatch.setattr(
        ghr, "run_process",
        lambda args, **kw: calls.append(list(args))
        or ghr.subprocess.CompletedProcess(args, 0, "", ""),
    )
    result = runner.invoke(app, ["connect", "octo/demo", "--no-push"])
    assert result.exit_code == 0
    out = _combined_output(result)
    assert "Current directory is not writable; using existing" in out
    assert not any(c[:2] == ["git", "clone"] for c in calls)
    assert (dest / ".secretguard.yml").exists()


def test_clone_failure_is_single_line_error(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ghr, "find_gh", lambda: None)

    def failing_run(args, **kw):
        return ghr.subprocess.CompletedProcess(
            args, 128, "",
            "fatal: could not create work tree dir 'demo': Permission denied\n"
            "failed to run git: exit status 128\n",
        )

    monkeypatch.setattr(ghr, "run_process", failing_run)
    result = runner.invoke(app, ["connect", "octo/demo", "--no-push"])
    assert result.exit_code == 2
    out = _combined_output(result)
    assert out.count("Error:") == 1
    assert (
        "clone of octo/demo failed: fatal: could not create work tree dir 'demo':"
        " Permission denied"
    ) in out
    assert "failed to run git" not in out


def test_clone_root_creation_failure_clean_error(monkeypatch, tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("file\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("secret_guard.cli._dir_writable", lambda p: False)
    monkeypatch.setattr(
        "secret_guard.cli._default_clone_root", lambda: blocker / "GitHub"
    )
    result = runner.invoke(app, ["connect", "octo/demo", "--no-push"])
    assert result.exit_code == 2
    out = _combined_output(result)
    assert "cannot create clone directory" in out
    assert out.count("Error:") == 1


# ---- picker accepts repository names (v0.7.0) ----

def test_pick_repo_accepts_short_name(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt="": "alpha")
    assert _pick_repo(make_repos()) == "octo/alpha"


def test_pick_repo_accepts_owner_slash_name(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt="": "OCTO/BETA")
    assert _pick_repo(make_repos()) == "octo/beta"


def test_pick_repo_ambiguous_name_reprompts(monkeypatch):
    repos = make_repos() + [
        ghr.Repo("dev/alpha", "https://github.com/dev/alpha", "main", False),
    ]
    answers = iter(["alpha", "2"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    console_re = _pick_repo(repos)
    assert console_re == "octo/beta"
