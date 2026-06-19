from __future__ import annotations

import html
import re
import unicodedata
from urllib.parse import unquote_plus

_WHITESPACE = re.compile(r"\s+")


def normalize_for_detection(value: str, rounds: int = 3) -> str:
    """Normalize common encoding tricks without attempting to execute input."""
    current = unicodedata.normalize("NFKC", value)
    for _ in range(rounds):
        decoded = html.unescape(unquote_plus(current))
        if decoded == current:
            break
        current = decoded
    current = current.replace("\x00", "")
    current = "".join(
        char for char in current if char in "\t\r\n" or not unicodedata.category(char).startswith("C")
    )
    return _WHITESPACE.sub(" ", current).strip().lower()


def safe_excerpt(value: str, limit: int = 180) -> str:
    cleaned = value.replace("\r", "\\r").replace("\n", "\\n")
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[:limit]}..."

