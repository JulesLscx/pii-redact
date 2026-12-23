"""Literal gazetteer — deterministic recall for values the rules can't shape.

A regex can describe an IBAN. It cannot describe "Amélie" without also
describing every other capitalised word. The gazetteer closes that gap without
reaching for a model: **once a value has been tokenised even once, every later
occurrence of it is matched, everywhere, until it is forgotten.**

That makes recall improve monotonically and deterministically:

* a name caught by the title rule (``Mme Amélie Roux``) is thereafter caught
  bare, unaccented, reversed (``ROUX Amelie``), joined (``amelie.roux``) or
  reduced to one of its parts (``Dear Amélie``);
* the user can seed values by hand (``piiredact vault add PERSON "Amélie"``)
  or via a terms file, which covers pseudonyms, code names and nicknames.

Lookup is a hash on the first word of each value, not a regex alternation: the
cost of a scan depends on the length of the text and not on how many values are
known, there is no cap past which values are silently dropped, and learning a
value adds one entry instead of recompiling everything.
"""

from __future__ import annotations

import re
import threading
from typing import Dict, FrozenSet, List, NamedTuple, Set, Tuple

from .textview import fold
from .types import ClaimSet, EntityType, Span

#: Literals shorter than this are ignored — a 2-letter "value" would carpet the
#: text with false positives and destroy the model's ability to read anything.
MIN_LITERAL_LEN = 3

_WORD_RE = re.compile(r"[^\W_]+")
#: What may separate two words of a known value and still be the same value.
_GAP_RE = re.compile(r"[\s.,_/'’\-]{1,4}")

#: Compared character for character: punctuation is part of the value.
_EXACT_TYPES = frozenset({EntityType.EMAIL, EntityType.URL, EntityType.AMOUNT})

#: Words that occur in names *and* in ordinary capitalised text. They are never
#: matched on their own as "part of a known name"; the full name still is.
AMBIGUOUS_PARTS: FrozenSet[str] = frozenset(
    """
    the and for van von der den del della des las los
    will mark grant may rose grace hope bill art chase frank april june august
    summer autumn faith joy dean page penny rich young long short best king
    prince bishop baker cook smart sharp stone wood woods field fields rivers
    lake hill banks west east north south day winter miles case cash price
    france paris london ireland jordan chelsea florence sydney georgia virginia
    blanc noir petit grand legrand leblanc lebrun roy roi mercier
    support team service services sales customer client office department
    group company account billing contact help desk info information manager
    build project test tests deploy release run lint install setup check node
    python docker ubuntu linux windows main new old user users admin default
    action actions workflow job step name first last full type value key file
    data error warning note notes title status update create delete read write
    monsieur madame mademoiselle maitre bonjour merci facture dossier compte
    services equipe agence direction centre
    """.split()
)


class _Entry(NamedTuple):
    entity_type: str
    words: Tuple[str, ...]
    #: Set for exact values: the folded literal and the offset of its first word.
    literal: str = ""
    lead: int = 0
    #: Only match when the text has a capital here (parts of a longer name).
    capitalised: bool = False


def _rank(entry: _Entry) -> Tuple[int, int, bool, str, Tuple[str, ...]]:
    """Longest first, then a total order so results never depend on history."""
    size = len(entry.literal) or sum(map(len, entry.words))
    return (-len(entry.words), -size, entry.capitalised, entry.entity_type, entry.words)


class LiteralMatcher:
    """First-word index over known values."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._heads: Dict[str, Tuple[_Entry, ...]] = {}
        self._parts: Set[str] = set()   # words belonging to a multi-word name
        self._size = 0

    # -- construction --------------------------------------------------------

    def clear(self) -> None:
        with self._lock:
            self._heads = {}
            self._parts = set()
            self._size = 0

    def add(self, entity_type: str, value: str) -> None:
        """Index one value."""
        literal = value.strip()
        if len(literal) < MIN_LITERAL_LEN:
            return
        folded = fold(literal)
        matches = list(_WORD_RE.finditer(folded))
        if not matches:
            return
        words = tuple(match.group() for match in matches)
        exact = (
            entity_type in _EXACT_TYPES
            or matches[0].start() > 0
            or matches[-1].end() < len(folded)
        )
        with self._lock:
            self._size += 1
            if exact:
                self._insert(_Entry(entity_type, words, folded, matches[0].start()))
                return
            self._insert(_Entry(entity_type, words))
            if entity_type != EntityType.PERSON or len(words) < 2:
                return
            if len(words) == 2:
                self._insert(_Entry(entity_type, (words[1], words[0])))
            for match in matches:
                word = match.group()
                if (
                    len(word) >= MIN_LITERAL_LEN
                    and word.isalpha()
                    and word not in AMBIGUOUS_PARTS
                    and literal[match.start()].isupper()
                ):
                    self._parts.add(word)
                    self._insert(_Entry(entity_type, (word,), capitalised=True))

    def _insert(self, entry: _Entry) -> None:
        current = self._heads.get(entry.words[0], ())
        if entry not in current:
            self._heads[entry.words[0]] = tuple(sorted((*current, entry), key=_rank))

    # -- matching ------------------------------------------------------------

    def spans(self, text: str, claimed: ClaimSet, wanted: FrozenSet[str]) -> List[Span]:
        """Return literal hits that do not intersect an already-claimed span."""
        heads = self._heads
        if not heads:
            return []
        folded = fold(text)
        if heads.keys().isdisjoint(_WORD_RE.findall(folded)):
            return []
        words = [(m.group(), m.start(), m.end()) for m in _WORD_RE.finditer(folded)]
        found: List[Span] = []
        for index, (word, start, _end) in enumerate(words):
            for entry in heads.get(word, ()):
                if entry.entity_type not in wanted:
                    continue
                span = self._match(entry, text, folded, words, index)
                if span is None or claimed.overlaps(*span):
                    continue
                found.append(
                    Span(span[0], span[1], entry.entity_type, text[span[0]:span[1]], "vault")
                )
                claimed.add(*span)
                break
        return found

    def _match(self, entry, text, folded, words, index):
        start = words[index][1]
        if entry.literal:
            start -= entry.lead
            end = start + len(entry.literal)
            if start < 0 or folded[start:end] != entry.literal:
                return None
            # Not \b: a value may legitimately start or end with punctuation.
            if entry.lead == 0 and start and folded[start - 1].isalnum():
                return None
            if folded[end - 1].isalnum() and folded[end:end + 1].isalnum():
                return None
            return start, end
        size = len(entry.words)
        if index + size > len(words):
            return None
        for offset in range(1, size):
            if words[index + offset][0] != entry.words[offset]:
                return None
            gap = folded[words[index + offset - 1][2]:words[index + offset][1]]
            if not _GAP_RE.fullmatch(gap):
                return None
        end = words[index + size - 1][2]
        if size == 1 and entry.entity_type == EntityType.PERSON:
            # "Roux" learnt from "Amélie Roux" is a name; "roux" is a colour.
            partial = entry.capitalised or entry.words[0] in self._parts
            if partial and not text[start].isupper():
                return None
        if entry.entity_type == EntityType.POSTAL:
            # Five digits inside "2024-DA-69007" are not a postal code.
            if text[max(0, start - 1):start] in ("-", "_") and start:
                return None
            if text[end:end + 1] in ("-", "_") and end < len(text):
                return None
        return start, end

    @property
    def size(self) -> int:
        return self._size


def parse_terms_file(raw: str) -> List[Tuple[str, str]]:
    """Parse a ``TYPE:value`` terms file into ``(entity_type, value)`` pairs.

    Blank lines and ``#`` comments are ignored. A line without a recognised
    type prefix is treated as a ``PERSON`` — the common case when a user dumps
    a list of family first names into the file.
    """
    pairs: List[Tuple[str, str]] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        entity_type, _, value = stripped.partition(":")
        entity_type = entity_type.strip().upper()
        value = value.strip()
        if not value:
            pairs.append((EntityType.PERSON, stripped))
            continue
        pairs.append((entity_type, value))
    return pairs
