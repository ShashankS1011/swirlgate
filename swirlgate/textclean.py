"""Text that came from the console, made safe for the places the root helper writes it: the audit log, the files
it keeps and, later, a terminal.

The console is a program, and a compromised one could send anything. A terminal runs the escape sequences it is
shown, so a string that is stored or printed later is cut down here, at the helper's door: printable characters
only (no control characters, no line breaks, none of the invisible text-direction marks), runs of white space as one
space, and a length limit."""
from __future__ import annotations


def clean(text: object, limit: int = 64) -> str:
    """`text` as one printable line of at most `limit` characters; anything that is not a string is empty."""
    if not isinstance(text, str):
        return ""
    words = "".join(ch if ch.isprintable() or ch.isspace() else "" for ch in text).split()
    return " ".join(words)[:limit].strip()
