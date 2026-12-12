"""Console-encoding safety for output.

Windows consoles often use a legacy codepage (e.g. cp1252 "charmap") that
cannot encode the symbol characters used in the pretty output.  ``safe()``
substitutes ASCII fallbacks (``OK:`` / ``FAILED:`` / ``-``) when the target
stream cannot encode the text, and ``harden_streams()`` switches stdout and
stderr to ``errors="replace"`` so residual unicode (e.g. a secret finding in
a file name) can never crash output either.
"""

from __future__ import annotations

import sys

# Fallbacks are chosen to read naturally and to be pure ASCII, so a degraded
# string is guaranteed to encode on every codepage.
_FALLBACK = {
    "\u2713": "OK:",  # ✓ success mark
    "\u2717": "FAILED:",  # ✗ failure mark
    "\u2500": "-",  # ─ box-drawing divider
    "\u2014": "-",  # — em dash
    "\u2192": "->",  # → arrow
}


def _stream_encoding(stream) -> str | None:
    """Encoding of ``stream`` (test seam); None when unknown."""
    return getattr(stream, "encoding", None)


def safe(text: str, stream=None) -> str:
    """Return ``text`` unchanged when the stream can encode it.

    Otherwise substitute ASCII fallbacks for the known symbol characters.
    Machine formats (JSON/SARIF) must never pass through this function.
    """
    if stream is None:
        stream = sys.stdout
    encoding = _stream_encoding(stream)
    if encoding:
        try:
            text.encode(encoding)
            return text
        except (LookupError, UnicodeEncodeError):
            pass
    for char, fallback in _FALLBACK.items():
        text = text.replace(char, fallback)
    return text


def harden_streams() -> None:
    """Best-effort: make stdout/stderr unable to crash on unencodable text."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(errors="replace")
        except (LookupError, OSError, ValueError):
            pass
