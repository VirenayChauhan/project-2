"""Shannon entropy detection engine.

H(X) = -sum P(x_i) * log2(P(x_i)) computed over candidate tokens of
>= 20 characters. Hex strings flag above H > 3.0 (max 4.0 for hex),
base64/alphanumeric above H > 4.5 (max ~6.0). A token is only flagged
when the line carries suspicious context (api_key, secret, token,
password, auth, bearer, ...) — this is what keeps UUIDs, hashes, and
ordinary identifiers from becoming false positives. UUIDs, MD5s, and
40-char git SHAs are excluded outright.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable

# Charset-based tokenization: base64 uses +/= and URL-safe base64 uses
# -_, so whitespace splitting would break real tokens apart.
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,4096}")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")   # also covers dashless UUIDs
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")  # git object IDs

# Normalized (lowercase, no _/-) so api_key, api-key, apikey, ApiKey all match.
_CONTEXT_KEYWORDS = (
    "apikey", "secret", "token", "password", "passwd", "pwd", "auth",
    "bearer", "credential", "privatekey", "accesskey", "session",
    "cookie", "clientsecret", "encryptionkey",
)

HEX_THRESHOLD = 3.0
BASE64_THRESHOLD = 4.5


@dataclass(frozen=True)
class EntropyHit:
    start: int
    end: int
    token: str
    entropy: float


def shannon_entropy(s: str) -> float:
    """Shannon entropy of a string's character distribution, in bits."""
    if not s:
        return 0.0
    n = len(s)
    return -sum((count / n) * math.log2(count / n) for count in Counter(s).values())


def normalize(s: str) -> str:
    """Normalize for keyword matching: lowercase, `_`/`-` stripped."""
    return re.sub(r"[_-]", "", s.lower())


def has_suspicious_context(line: str) -> bool:
    normalized = normalize(line)
    return any(keyword in normalized for keyword in _CONTEXT_KEYWORDS)


def scan_line(line: str, exclude_spans: Iterable[tuple[int, int]] = ()) -> list[EntropyHit]:
    """Flag high-entropy tokens in a line that has suspicious context.

    Spans already matched by the regex engine are excluded so a token
    is never reported twice.
    """
    if not has_suspicious_context(line):
        return []
    excluded = list(exclude_spans)
    hits: list[EntropyHit] = []
    for match in _TOKEN_RE.finditer(line):
        token = match.group(0)
        start, end = match.span()
        if any(not (end <= s or start >= e) for s, e in excluded):
            continue
        if _UUID_RE.match(token) or _MD5_RE.match(token) or _SHA1_RE.match(token):
            continue
        entropy = shannon_entropy(token)
        threshold = HEX_THRESHOLD if _HEX_RE.match(token) else BASE64_THRESHOLD
        if entropy > threshold:
            hits.append(EntropyHit(start=start, end=end, token=token, entropy=entropy))
    return hits
