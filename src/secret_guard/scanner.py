"""Scan orchestration: filtering, suppression, and finding assembly.

Pipeline per scan:
  1. Forbidden-filename check, once per file (always wins over ignores;
     covers files with no added lines: empty new files, deletion-only
     changes, pure renames).
  2. Per added line: built-in + user ignore patterns (lockfiles,
     binaries, globs), then `# nosecret` inline suppression.
  3. Regex engine, then entropy engine on the remaining spans.
  4. Redacted snippet built from all matched spans (raw content never
     leaves this module).
"""

from __future__ import annotations

import fnmatch

from secret_guard.baseline import match_hash
from secret_guard.config import Config
from secret_guard.entropy import normalize, scan_line as scan_entropy_line
from secret_guard.models import AddedLine, Finding
from secret_guard.redaction import redact_match, redact_spans
from secret_guard.rules import EXAMPLE_ALLOWLIST, build_rules

NOSECRET_MARKERS = ("# nosecret", "// nosecret")
MAX_SNIPPET_LENGTH = 120

LOCKFILE_NAMES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Cargo.lock", "Gemfile.lock", "composer.lock", "Pipfile.lock",
    "go.sum", "flake.lock", "bun.lockb", "deno.lock", "uv.lock",
})

BINARY_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".mp3", ".mp4", ".wav", ".avi", ".mov", ".exe", ".dll", ".so",
    ".dylib", ".class", ".jar", ".wasm", ".ttf", ".otf", ".woff",
    ".woff2", ".db", ".sqlite", ".sqlite3", ".bin", ".dat",
})

FORBIDDEN_BASENAMES = frozenset({"id_rsa", "id_ed25519", "id_dsa", "id_ecdsa", "kubeconfig"})
FORBIDDEN_EXTENSIONS = (".pem", ".p12", ".pfx", ".key", ".jks", ".keystore")
# Dotfile names whose `.<suffix>` variants may be templates, not secrets
# (e.g. `.env.example`, `.npmrc.template`).
TEMPLATE_DOTFILES = (".env", ".npmrc", ".pypirc", ".netrc")
TEMPLATE_SUFFIXES = frozenset({"example", "sample", "template"})

_DOTFILE_REASONS = {
    ".env": "environment file",
    ".npmrc": "npm credential file",
    ".pypirc": "PyPI credential file",
    ".netrc": "netrc credential file",
}


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def forbidden_reason(path: str) -> str | None:
    """Why a filename is forbidden, or None if it is allowed."""
    base = _basename(path)
    lower = base.lower()
    if lower in FORBIDDEN_BASENAMES:
        kind = "kubeconfig file" if lower == "kubeconfig" else "private key file"
        return f"{kind} '{base}'"
    for name in TEMPLATE_DOTFILES:
        if lower == name:
            return f"{_DOTFILE_REASONS[name]} '{base}'"
        if lower.startswith(name + "."):
            suffix = lower[len(name) + 1:]
            if "." not in suffix and suffix in TEMPLATE_SUFFIXES:
                return None  # template, e.g. .env.example / .netrc.template
            return f"{_DOTFILE_REASONS[name]} '{base}'"
    if lower.endswith(FORBIDDEN_EXTENSIONS):
        return f"key/certificate file '{base}'"
    return None


def is_builtin_ignored(path: str) -> bool:
    lower = _basename(path).lower()
    if lower in LOCKFILE_NAMES:
        return True
    return lower.endswith(tuple(BINARY_EXTENSIONS))


def matches_ignore(path: str, patterns: list[str]) -> bool:
    base = _basename(path)
    for pattern in patterns:
        if pattern.endswith("/"):
            if path.startswith(pattern):
                return True
            continue
        if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(base, pattern):
            return True
    return False


def is_ignored(path: str, config: Config) -> bool:
    return is_builtin_ignored(path) or matches_ignore(path, config.ignore_patterns)


def _overlaps(span: tuple[int, int], spans: list[tuple[int, int]]) -> bool:
    start, end = span
    return any(not (end <= s or start >= e) for s, e in spans)


def scan_lines(
    lines: list[AddedLine],
    config: Config,
    paths: list[str] | None = None,
    commit: str | None = None,
) -> list[Finding]:
    """Scan added lines for secrets.

    `paths` lists every file touched by the scanned diff — including
    files that produced no added lines (empty new files, deletion-only
    changes, pure renames). Forbidden filenames are checked against it
    so they cannot hide behind a diff with no `+` lines. When omitted,
    the paths present in `lines` are used. `commit` is stamped onto
    every finding (used by scan-history).
    """
    rules = build_rules(config)
    findings: list[Finding] = []

    all_paths = list(paths) if paths is not None else []
    all_paths.extend(added.file_path for added in lines)
    for path in dict.fromkeys(all_paths):
        reason = forbidden_reason(path)
        if reason is not None:
            findings.append(Finding(
                file_path=path,
                line_number=1,
                rule_id="forbidden-filename",
                severity="critical",
                redacted_match=_basename(path),
                message=f"Forbidden filename staged: {reason}",
                commit=commit,
            ))

    for added in lines:
        path = added.file_path

        if is_ignored(path, config):
            continue

        content = added.content
        if any(marker in content for marker in NOSECRET_MARKERS):
            continue

        spans: list[tuple[int, int]] = []
        line_findings: list[Finding] = []
        normalized_content: str | None = None

        for rule in rules:
            if rule.context_keywords is not None:
                if normalized_content is None:
                    normalized_content = normalize(content)
                if not any(normalize(kw) in normalized_content for kw in rule.context_keywords):
                    continue
            for match in rule.pattern.finditer(content):
                matched = match.group(0)
                if matched in EXAMPLE_ALLOWLIST:
                    continue
                span = match.span()
                if _overlaps(span, spans):
                    continue
                spans.append(span)
                secret_span: tuple[int, int] | None = None
                if rule.redact_group is not None:
                    gs, ge = match.span(rule.redact_group)
                    secret_span = (gs - span[0], ge - span[0])
                line_findings.append(Finding(
                    file_path=path,
                    line_number=added.line_number,
                    rule_id=rule.id,
                    severity=rule.severity,
                    redacted_match=redact_match(matched, secret_span=secret_span),
                    message=rule.description,
                    start_col=span[0] + 1,
                    end_col=span[1],
                    commit=commit,
                    match_hash=match_hash(matched),
                ))

        for hit in scan_entropy_line(content, exclude_spans=spans):
            spans.append((hit.start, hit.end))
            line_findings.append(Finding(
                file_path=path,
                line_number=added.line_number,
                rule_id="high-entropy-token",
                severity="medium",
                redacted_match=redact_match(hit.token),
                message=f"High-entropy token (H={hit.entropy:.2f}) in suspicious context",
                start_col=hit.start + 1,
                end_col=hit.end,
                commit=commit,
                match_hash=match_hash(hit.token),
            ))

        if line_findings:
            snippet = redact_spans(content, spans)
            if len(snippet) > MAX_SNIPPET_LENGTH:
                snippet = snippet[: MAX_SNIPPET_LENGTH - 3] + "..."
            for finding in line_findings:
                finding.redacted_snippet = snippet
            findings.extend(line_findings)

    findings.sort(key=lambda f: (f.file_path, f.line_number, f.rule_id))
    return findings
