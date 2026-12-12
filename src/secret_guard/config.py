"""Configuration loading.

Config lives in `.secretguard.yml` at the repository root (falling back
to a legacy `.secretignore`). YAML schema:

    ignore:            # glob patterns for files to skip
      - "*.min.js"
    custom_rules:      # extra regex rules
      - id: internal-token
        pattern: "INTERNAL_[A-Z0-9]{20,}"
        severity: high
        description: "Internal service token"

A plain-text `.secretignore` (one glob per line, `#` comments) is also
accepted for backwards compatibility with the original spec.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from secret_guard.models import OperationalError

CONFIG_FILENAMES = (".secretguard.yml", ".secretignore")


@dataclass
class CustomRule:
    id: str
    pattern: str
    severity: str = "high"
    description: str = ""


@dataclass
class Config:
    ignore_patterns: list[str] = field(default_factory=list)
    custom_rules: list[CustomRule] = field(default_factory=list)
    # Extra test-location globs for --ignore-tests (merged with the
    # built-in defaults in secret_guard.context).
    ignore_tests: list[str] = field(default_factory=list)
    source: Path | None = None


def _repo_root() -> Path:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True, timeout=30,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return Path.cwd()
    if result.returncode == 0:
        return Path(result.stdout.decode("utf-8", errors="replace").strip())
    return Path.cwd()


def find_config(explicit: Path | None) -> Path | None:
    if explicit is not None:
        if not explicit.exists():
            raise OperationalError(f"Config file not found: {explicit}")
        return explicit
    root = _repo_root()
    for name in CONFIG_FILENAMES:
        candidate = root / name
        if candidate.exists():
            return candidate
    return None


def _parse_plain_text(text: str) -> list[str]:
    patterns = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    return patterns


def load_config(explicit: Path | None = None) -> Config:
    path = find_config(explicit)
    if path is None:
        return Config()
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise OperationalError(f"Cannot read config {path}: {e}") from None
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        if path.name == ".secretignore":
            # Plain-text fallback: one glob per line.
            return Config(ignore_patterns=_parse_plain_text(text), source=path)
        raise OperationalError(f"Invalid YAML in {path}: {e}") from None
    if data is None:
        return Config(source=path)
    if isinstance(data, str):
        return Config(ignore_patterns=_parse_plain_text(data), source=path)
    if isinstance(data, list):
        return Config(ignore_patterns=[str(x) for x in data], source=path)
    if not isinstance(data, dict):
        raise OperationalError(f"Unsupported config format in {path}")
    ignore = data.get("ignore", [])
    custom = data.get("custom_rules", [])
    if ignore is None:
        ignore = []
    if custom is None:
        custom = []
    if not isinstance(ignore, list):
        raise OperationalError(
            f"'ignore' in {path} must be a list of glob patterns "
            f'(e.g. ignore: ["*.log"]), not a {type(ignore).__name__}.'
        )
    if not all(isinstance(item, str) for item in ignore):
        raise OperationalError(f"Every 'ignore' entry in {path} must be a string.")
    if not isinstance(custom, list):
        raise OperationalError(
            f"'custom_rules' in {path} must be a list of rules, "
            f"not a {type(custom).__name__}."
        )
    rules: list[CustomRule] = []
    for entry in custom:
        if not isinstance(entry, dict) or "id" not in entry or "pattern" not in entry:
            raise OperationalError(
                f"Each custom rule in {path} must define 'id' and 'pattern'."
            )
        rules.append(CustomRule(
            id=str(entry["id"]),
            pattern=str(entry["pattern"]),
            severity=str(entry.get("severity", "high")),
            description=str(entry.get("description", "")),
        ))
    ignore_tests = data.get("ignore_tests", []) or []
    if not isinstance(ignore_tests, list):
        raise OperationalError(
            f"'ignore_tests' in {path} must be a list of glob patterns, "
            f"not a {type(ignore_tests).__name__}."
        )
    if not all(isinstance(item, str) for item in ignore_tests):
        raise OperationalError(f"Every 'ignore_tests' entry in {path} must be a string.")
    return Config(
        ignore_patterns=list(ignore),
        custom_rules=rules,
        ignore_tests=list(ignore_tests),
        source=path,
    )
