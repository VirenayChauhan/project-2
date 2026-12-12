"""Secret redaction helpers.

Secrets must never reach the terminal or CI logs in full. These helpers
mask the middle of a match (keeping a short prefix/suffix for context)
and can redact arbitrary spans inside a line for snippet display.
"""

from __future__ import annotations

import re

# scheme://user:password@rest — mask only the password portion.
_URI_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*://[^:/@\s]+:)([^@\s]+)(@.*)$", re.DOTALL)

# Azure storage connection strings — mask only the AccountKey value.
_AZURE_ACCOUNT_KEY_RE = re.compile(r"(AccountKey=)([^;\s]+)")


def redact_match(match: str, secret_span: tuple[int, int] | None = None) -> str:
    """Return a redacted version of a matched secret.

    When the rule declares which capture group holds the secret
    (``secret_span``, relative to ``match``), only that span is masked
    with ``****`` and the surrounding context stays visible.

    Database URIs keep scheme/user/host and mask only the password;
    Azure connection strings keep AccountName/EndpointSuffix and mask
    only AccountKey. Short matches (<= 8 chars) are fully masked;
    longer ones keep the first and last 4 characters, e.g.
    ``AKIA************MPLE``.
    """
    if secret_span is not None:
        start, end = secret_span
        return f"{match[:start]}****{match[end:]}"
    uri = _URI_RE.match(match)
    if uri:
        return f"{uri.group(1)}****{uri.group(3)}"
    if _AZURE_ACCOUNT_KEY_RE.search(match):
        return _AZURE_ACCOUNT_KEY_RE.sub(r"\1****", match, count=1)
    if len(match) <= 8:
        return "*" * len(match)
    return f"{match[:4]}{'*' * (len(match) - 8)}{match[-4:]}"


def redact_spans(line: str, spans: list[tuple[int, int]]) -> str:
    """Return ``line`` with every ``(start, end)`` span redacted."""
    if not spans:
        return line
    out: list[str] = []
    pos = 0
    for start, end in sorted(spans):
        if start < pos:
            continue  # overlapping span already handled
        out.append(line[pos:start])
        out.append(redact_match(line[start:end]))
        pos = end
    out.append(line[pos:])
    return "".join(out)
