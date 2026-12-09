"""Secret redaction helpers.

Secrets must never reach the terminal or CI logs in full. These helpers
mask the middle of a match (keeping a short prefix/suffix for context)
and can redact arbitrary spans inside a line for snippet display.
"""

from __future__ import annotations

import re

# scheme://user:password@rest — mask only the password portion.
_URI_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*://[^:/@\s]+:)([^@\s]+)(@.*)$", re.DOTALL)


def redact_match(match: str) -> str:
    """Return a redacted version of a matched secret.

    Database URIs keep scheme/user/host and mask only the password.
    Short matches (<= 8 chars) are fully masked; longer ones keep the
    first and last 4 characters, e.g. ``AKIA************MPLE``.
    """
    uri = _URI_RE.match(match)
    if uri:
        return f"{uri.group(1)}****{uri.group(3)}"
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
