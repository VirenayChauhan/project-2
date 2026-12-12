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

# Accent for all default-white console text (user-locked hot pink). Text
# with an explicit style (green/red/yellow/dim/cyan) keeps its color;
# machine formats (JSON/SARIF) never go through this module's printers.
ACCENT = "#ff69b4"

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


# ---- accent-colored output (lazy rich) ----

def _isatty(file) -> bool:
    try:
        return bool(file.isatty())
    except Exception:
        return False


def accent_console(err: bool = False, file=None, **kwargs):
    """Rich console whose default text renders in :data:`ACCENT`."""
    from rich.console import Console

    if file is None:
        file = sys.stderr if err else sys.stdout
    if "color_system" not in kwargs and _isatty(file):
        # Autodetection can classify a capable ANSI console as 16-color
        # ("windows"/"standard"), which downconverts #ff69b4 to a washed-out
        # gray/red. Real terminals get the forced truecolor path so the accent
        # is byte-exact; pipes and captures stay plain (non-tty auto detection
        # keeps them color-free).
        kwargs["color_system"] = "truecolor"
    return Console(file=file, style=ACCENT, **kwargs)


def say(text: str = "", *, err: bool = False, end: str = "\n", file=None, **kwargs) -> None:
    """Human-facing output in the accent color.

    Markup-safe (hostile ``[brackets]`` in file names print literally)
    and never wraps, so single-line error contracts hold byte-for-byte
    when color is disabled (tests, pipes).
    """
    from rich.text import Text

    accent_console(err=err, file=file, soft_wrap=True, **kwargs).print(
        Text(str(text)), end=end
    )


def ask(prompt: str, file=None, **kwargs) -> str:
    """Accent-colored line prompt; returns the entered text."""
    say(prompt, end="", file=file, **kwargs)
    return input("")
