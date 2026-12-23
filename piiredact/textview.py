"""A normalised *view* of a text, with offsets that map back to the original.

Detectors match shapes, and a shape is easy to break without changing what a
reader (or a model) sees: a non-breaking space inside an IBAN, a zero-width
space inside an e-mail, full-width digits, a decomposed accent. Rather than
teach every rule every variant, the rules run on a cleaned-up view and the
resulting spans are mapped back, so the text that is *not* personal stays
byte-identical.

Plain ASCII — the overwhelming majority of what an agent reads — takes a fast
path that allocates nothing.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_right
from functools import lru_cache
from typing import Dict, List

_INVISIBLE = (
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e"
    "\u2060-\u2064\u206a-\u206f\ufe00-\ufe0f\ufeff\U000e0000-\U000e007f"
)
_MARKS = "\u0300-\u036f"

#: Characters replaced one-for-one, so offsets do not move: exotic spaces and
#: hyphens, full-width forms, mathematical letters, non-Latin decimal digits.
_SWAP_RE = re.compile(
    "[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\u2010-\u2012\u2212\ufe63\ufe6b"
    "\uff01-\uff5e\U0001d400-\U0001d7ff\u0660-\u0669\u06f0-\u06f9\u0966-\u096f]"
)
_SHRINK_RE = re.compile(f"[^{_MARKS}{_INVISIBLE}][{_MARKS}]+|[{_INVISIBLE}]+", re.S)
_HYPHENS = "\u2010\u2011\u2012\u2212\ufe63"


@lru_cache(maxsize=2048)
def _swap(char: str) -> str:
    if char in _HYPHENS:
        return "-"
    if char.isdecimal():
        return str(unicodedata.decimal(char))
    folded = unicodedata.normalize("NFKC", char)
    return folded if len(folded) == 1 else char


class TextView:
    """``view.text`` is what detectors scan; ``view.original`` what is spliced."""

    __slots__ = ("original", "text", "_at", "_delta")

    def __init__(self, original: str) -> None:
        self.original = original
        self._at: List[int] = []
        self._delta: List[int] = []
        text = original
        if not text.isascii():
            text = _SWAP_RE.sub(lambda m: _swap(m.group()), text)
            if _SHRINK_RE.search(text):
                text = self._shrink(text)
        self.text = text

    def _shrink(self, text: str) -> str:
        """Drop invisible characters and compose accents, recording the shift."""
        pieces: List[str] = []
        cursor = size = 0
        for match in _SHRINK_RE.finditer(text):
            pieces.append(text[cursor:match.start()])
            size += match.start() - cursor
            chunk = match.group()
            kept = "" if not _is_cluster(chunk) else unicodedata.normalize("NFC", chunk)[0]
            pieces.append(kept)
            size += len(kept)
            cursor = match.end()
            self._at.append(size)
            self._delta.append(cursor - size)
        pieces.append(text[cursor:])
        return "".join(pieces)

    def start(self, offset: int) -> int:
        """Original offset of the view character at *offset*."""
        if not self._at:
            return offset
        index = bisect_right(self._at, offset) - 1
        return offset + (self._delta[index] if index >= 0 else 0)

    def end(self, offset: int) -> int:
        """Original offset just past the view character ending at *offset*."""
        if not self._at or offset == 0:
            return offset
        end = self.start(offset - 1) + 1
        while end < len(self.original) and "\u0300" <= self.original[end] <= "\u036f":
            end += 1
        return end


def _is_cluster(chunk: str) -> bool:
    return len(chunk) > 1 and "\u0300" <= chunk[-1] <= "\u036f"


class _FoldTable(Dict[int, str]):
    """Per-character case and accent folding that never changes the length."""

    def __missing__(self, codepoint: int) -> str:
        char = chr(codepoint)
        folded = unicodedata.normalize("NFKD", char)[0].lower()
        self[codepoint] = result = folded if len(folded) == 1 else char
        return result


_FOLD = _FoldTable()


def fold(text: str) -> str:
    """Lowercase and strip accents, keeping every offset where it was."""
    return text.lower() if text.isascii() else text.translate(_FOLD)
