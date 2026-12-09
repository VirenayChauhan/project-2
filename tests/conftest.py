import shutil
import subprocess

import pytest


@pytest.fixture
def git_repo(tmp_path):
    """A temporary git repository (skips if git is unavailable)."""
    if shutil.which("git") is None:
        pytest.skip("git executable not available")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    return tmp_path
