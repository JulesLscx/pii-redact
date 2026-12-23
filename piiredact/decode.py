"""Values written in a form that hides them from the rules but not from a reader.

``jean%40example.fr``, ``jean&#64;example.fr``, ``jean [at] example [dot] fr``
and a base64 blob all say the same thing to a language model, and to whoever
receives them. This module produces the decoded text together with the position
of every piece in the original, so what gets masked, and later restored, is
exactly what was written.

Nothing here decides what is personal: the rules and the known values run on the
decoded text exactly as they do on the original.
"""

from __future__ import annotations

import base64
import binascii
import re
from bisect import bisect_right
from typing import Iterator, List, NamedTuple, Optional, Tuple

_AT = r"[\[({<][ ]?(?:at|arobase|@)[ ]?[\])}>]"
_DOT = r"[\[({<][ ]?(?:dot|point|\.)[ ]?[\])}>]"

_WRITTEN_RE = re.compile(
    rf"(?P<pct>(?:%[0-9a-f]{{2}})+)"
    rf"|(?P<ent>&(?:\#\d{{1,7}}|\#x[0-9a-f]{{1,6}}|[a-z]{{2,8}});)"
    rf"|(?P<esc>(?:\\u[0-9a-f]{{4}})+)"
    rf"|(?P<at>(?<=\w)[ ]?{_AT}[ ]?(?=\w))"
    rf"|(?P<dot>(?<=\w)[ ]?{_DOT}[ ]?(?=\w))"
    # In plain words, only when the whole address is spelled that way.
    rf"|(?P<said>(?<=\w)[ ](?:at|arobase)[ ][\w\-]{{1,63}}(?:[ ](?:dot|point)[ ][\w\-]{{1,63}}){{1,4}})"
    rf"|(?P<spaced>(?<!\S)(?:\S[ ]){{9,}}\S(?!\S))"
    rf"|(?P<bold>\*\*|</?(?:b|i|em|strong|wbr)>)",
    re.I,
)
#: Most texts have none of this, and a text that has none needs no decoding.
_MARKS = ("%", "&", "\\u", "\\U", "(", "[", "{", "<", "**")
_SPELLED_RE = re.compile(r"[ ](?:(?:\S[ ]){4}|at[ ]|arobase[ ])", re.I)
_SAID_RE = re.compile(r"[ ](?:(at|arobase)|dot|point)[ ]", re.I)

#: base64 (both alphabets) or hexadecimal, long enough to hold an address.
_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{16,}={0,2}")
_HEX_RE = re.compile(r"(?:[0-9a-f]{2})+", re.I)

_OPAQUE_RE = re.compile(r"[A-Za-z0-9+/_\-\r\n]{16,}={0,2}\s*")

#: ``%2540`` is ``@`` encoded twice; nobody legitimate goes further.
_MAX_DEPTH = 3
#: Enough of a blob to tell text from an image without decoding all of it.
_PEEK = 64


class Decoded(NamedTuple):
    """Decoded text, and where each replaced piece came from."""

    text: str
    #: ``(start, end)`` of each piece in ``text`` and in the original.
    pieces: Tuple[Tuple[int, int, int, int], ...]
    starts: Tuple[int, ...]

    def original(self, start: int, end: int) -> Tuple[int, int]:
        """Map a span back, widened to whole pieces: half of ``%40`` is no value."""
        return self._map(start, False), self._map(end - 1, True)

    def _map(self, offset: int, as_end: bool) -> int:
        index = bisect_right(self.starts, offset) - 1
        while index >= 0 and self.pieces[index][0] == self.pieces[index][1] == offset:
            index -= 1   # a deleted piece just before this character
        if index < 0:
            return offset + int(as_end)
        _, stop, origin, origin_end = self.pieces[index]
        if offset < stop:
            return origin_end if as_end else origin
        # Every deletion up to here sits before the character.
        last = bisect_right(self.starts, offset) - 1
        _, stop, _, origin_end = self.pieces[last]
        return offset - stop + origin_end + int(as_end)


def written_forms(text: str) -> Iterator[Tuple[Decoded, ...]]:
    """Yield the chain of decodings of *text*, one level deeper each time."""
    chain: Tuple[Decoded, ...] = ()
    current = text
    for _ in range(_MAX_DEPTH):
        decoded = _decode(current)
        if decoded is None:
            return
        chain = (*chain, decoded)
        yield chain
        current = decoded.text


def to_original(chain: Tuple[Decoded, ...], start: int, end: int) -> Tuple[int, int]:
    for decoded in reversed(chain):
        start, end = decoded.original(start, end)
    return start, end


def _decode(text: str) -> Optional[Decoded]:
    if not any(mark in text for mark in _MARKS) and _SPELLED_RE.search(text) is None:
        return None
    out: List[str] = []
    pieces: List[Tuple[int, int, int, int]] = []
    cursor = size = 0

    def put(new: str, start: int, end: int) -> None:
        nonlocal cursor, size
        out.append(text[cursor:start])
        size += start - cursor
        out.append(new)
        pieces.append((size, size + len(new), start, end))
        size += len(new)
        cursor = end

    for match in _WRITTEN_RE.finditer(text):
        kind, whole, at = match.lastgroup, match.group(), match.start()
        if kind == "said":
            for part in _SAID_RE.finditer(whole):
                put("@" if part.group(1) else ".", at + part.start(), at + part.end())
        elif kind == "spaced":
            for offset in range(1, len(whole), 2):
                put("", at + offset, at + offset + 1)
        elif kind == "pct":
            new = bytes.fromhex(whole.replace("%", "")).decode("utf-8", "replace")
            # Decoded control characters would split a value the rules could see.
            if new.isprintable():
                put(new, at, match.end())
        else:
            new = {"at": "@", "dot": ".", "bold": ""}.get(kind or "")
            if new is None:
                new = _entity(whole) if kind == "ent" else _unescape(whole)
            if new != whole:
                put(new, at, match.end())
    if not pieces:
        return None
    out.append(text[cursor:])
    return Decoded("".join(out), tuple(pieces), tuple(piece[0] for piece in pieces))


def _entity(entity: str) -> str:
    import html   # its table of 2,000 names is worth loading only when needed

    return html.unescape(entity)


def _unescape(escaped: str) -> str:
    units = bytes.fromhex(escaped.replace("\\u", "").replace("\\U", ""))
    return units.decode("utf-16-be", "replace")


def blobs(text: str) -> Iterator[Tuple[int, int, str]]:
    """Yield ``(start, end, decoded text)`` for encoded runs that hold text."""
    for match in _BLOB_RE.finditer(text):
        run = match.group()
        content = None
        if len(run) % 2 == 0 and _HEX_RE.fullmatch(run):
            content = _as_text(bytes.fromhex(run))
        elif _readable_start(run):
            content = _as_text(_unbase64(run))
        if content:
            yield match.start(), match.end(), content


def is_opaque(value: object) -> bool:
    """True for base64 that holds bytes, not text: an image, a sound, a PDF.

    A label such as ``image/png`` is not enough to leave a field unchecked;
    anybody can write a label.
    """
    if not isinstance(value, str):
        return False
    if value[:5] == "data:":
        value = value.partition(";base64,")[2]
    if _OPAQUE_RE.fullmatch(value) is None:
        return False
    return _as_text(_unbase64(re.sub(r"[\r\n]", "", value))) is None


def _unbase64(run: str) -> bytes:
    body = run.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        return b""


def _readable_start(run: str) -> bool:
    head = _unbase64(run[: min(len(run) // 4 * 4, _PEEK)].rstrip("="))
    return bool(head) and all(byte >= 32 or byte in b"\t\r\n" for byte in head)


def _as_text(raw: bytes) -> Optional[str]:
    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return content if content and all(c.isprintable() or c in "\t\r\n" for c in content) else None
