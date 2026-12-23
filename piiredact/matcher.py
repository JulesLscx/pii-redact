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
_EXACT_TYPES = frozenset(
    {EntityType.EMAIL, EntityType.URL, EntityType.AMOUNT, EntityType.SECRET}
)

#: Ordinary words that are also somebody's name. Alone, they are taken for the
#: name when written with a capital in the middle of a sentence.
NAME_WORDS: FrozenSet[str] = frozenset(
    """
    will mark grant rose grace hope bill art chase frank summer autumn faith joy dean page
    penny rich young long short king prince bishop baker cook smart sharp stone wood woods
    field fields rivers lake hill banks west east north south day winter miles case cash price
    france paris london ireland jordan chelsea florence sydney georgia virginia
    blanc noir petit grand legrand leblanc lebrun roy roi mercier
    """.split()
)

#: Words that say nothing about anybody. A text can present one as a name
#: ("Patient: Return"), by accident or to make every later conversation
#: unreadable, so a name made only of these is masked where it stands and never
#: looked for elsewhere, unless the user registered it by hand.
ORDINARY_WORDS: FrozenSet[str] = frozenset(
    """
    the and for but not you your are was were has have had his her its our their this that these
    those with from into over under about after before again then than there here when where which
    while who whom what why how all any both each few more most other some such only own same too
    very can could would should shall might must may did does done being been they them she him
    one two three four five six seven eight nine ten first second third last next good better best
    bad great small large big little high low open closed full empty early late right left true
    false yes none null nil undefined
    january february march april june july august september october november december
    monday tuesday wednesday thursday friday saturday sunday today tomorrow yesterday
    support team service services sales customer customers client clients office department group
    company account accounts billing contact help desk info information manager order orders
    payment invoice email mail phone address message messages report reports project projects
    build test tests deploy release run lint install setup check node python java javascript
    typescript rust ruby swift perl bash shell docker linux ubuntu windows macos git github npm
    main new old user users admin root default guest host server servers database table tables
    action actions workflow job jobs step steps name names type types value values key keys file
    files folder path data error errors warning warnings note notes title status update create
    delete remove read write insert select add edit change copy move save load send get set put
    post patch find search replace sort filter list lists map array string number integer float
    boolean object class classes function functions method methods module modules package packages
    import export include require return returns def var let const static public private protected
    abstract final async await yield break continue pass raise throw throws try catch except
    finally else elif if switch loop repeat until assert print log logs debug trace test begin end
    start stop exit close call self super lambda global local extern struct enum union interface
    implements extends void int char bool byte long double auto register code line lines text word
    words page pages image images link links button menu form field index count total size length
    time date day days week weeks month months year years hour minute version branch commit merge
    push pull request response client session token cache config settings options option example
    sample unknown anonymous pending active inactive enabled disabled success failed failure
    work make made take took give given use used using see show shown need want know think look
    please thanks thank hello dear regards sincerely
    monsieur madame mademoiselle maitre bonjour merci facture factures dossier dossiers compte
    comptes services equipe agence direction centre les des une pour avec sans dans sur sous par
    que qui quoi dont mais donc car est sont ete etre avoir fait faire tout tous toute toutes plus
    moins tres bien mal oui non nom prenom adresse client fichier erreur retour nouveau nouvelle
    janvier fevrier mars avril mai juin juillet aout septembre octobre novembre decembre
    lundi mardi mercredi jeudi vendredi samedi dimanche van von der den del della des las los
    mr mrs ms miss mx dr prof pr sir dame lord lady rev hon capt sgt mme mmes mlle me
    """.split()
) - NAME_WORDS

#: Never matched on their own as "part of a known name"; the full name still is.
AMBIGUOUS_PARTS: FrozenSet[str] = NAME_WORDS | ORDINARY_WORDS

#: Types whose values are made of words, and can therefore be ordinary ones.
_WORD_TYPES = frozenset({EntityType.PERSON, EntityType.ORG, EntityType.LOC})

#: What precedes the first word of a sentence, a heading, a list item, a quote.
_SENTENCE_START_RE = re.compile(r"(?:^|[.!?:;\n>#*\-•\"'“«(\[|])[ \t]*$")


def worth_knowing(entity_type: str, literal: str) -> bool:
    """False for a value that is too ordinary to be looked for everywhere.

    ``password=admin`` is masked where it stands. Masking every later "admin"
    would garble the conversation and protect nothing.
    """
    if len(literal) < MIN_LITERAL_LEN:
        return False
    if entity_type == EntityType.BIRTHDATE:
        # Recent dates fill logs and invoices. Looking for one of them because a
        # text called it a birth date would garble everything of that day.
        return re.search(r"20[2-9]\d", literal) is None
    if entity_type != EntityType.SECRET:
        return True
    letters = sum(char.isalpha() for char in literal)
    return len(literal) >= 8 and 0 < letters < len(literal)


class _Entry(NamedTuple):
    entity_type: str
    words: Tuple[str, ...]
    #: Set for exact values: the folded literal and the offset of its first word.
    literal: str = ""
    lead: int = 0
    #: Only match when the text has a capital here (parts of a longer name).
    capitalised: bool = False
    #: Only match inside a sentence: a capital says nothing at the start of one.
    inside: bool = False


def _rank(entry: _Entry) -> Tuple[int, int, bool, str, Tuple[str, ...]]:
    """Longest first, then a total order so results never depend on history."""
    size = len(entry.literal) or sum(map(len, entry.words))
    return (-len(entry.words), -size, entry.capitalised, entry.entity_type, entry.words)


class LiteralMatcher:
    """Hash index over the word sequences of known values.

    ``_entries`` maps a whole sequence to its values, and ``_lengths`` says which
    sequence lengths exist for a first word. A thousand people who share a
    surname therefore cost one lookup, not a thousand comparisons.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: Dict[Tuple[str, ...], Tuple[_Entry, ...]] = {}
        self._lengths: Dict[str, Tuple[int, ...]] = {}   # longest first
        self._parts: Set[str] = set()   # words belonging to a multi-word name
        self._size = 0

    # -- construction --------------------------------------------------------

    def clear(self) -> None:
        with self._lock:
            self._entries = {}
            self._lengths = {}
            self._parts = set()
            self._size = 0

    def add(self, entity_type: str, value: str, taught: bool = False) -> None:
        """Index one value. *taught*: the user registered it, whatever it is."""
        literal = value.strip()
        if not worth_knowing(entity_type, literal):
            return
        folded = fold(literal)
        matches = list(_WORD_RE.finditer(folded))
        if not matches:
            return
        words = tuple(match.group() for match in matches)
        ordinary = entity_type in _WORD_TYPES and not taught
        if ordinary and ORDINARY_WORDS.issuperset(words):
            return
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
            if ordinary and len(words) == 1 and words[0] in NAME_WORDS:
                self._insert(_Entry(entity_type, words, capitalised=True, inside=True))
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
        current = self._entries.get(entry.words, ())
        if entry in current:
            return
        self._entries[entry.words] = tuple(sorted((*current, entry), key=_rank))
        lengths = self._lengths.get(entry.words[0], ())
        if len(entry.words) not in lengths:
            self._lengths[entry.words[0]] = tuple(
                sorted((*lengths, len(entry.words)), reverse=True)
            )

    # -- matching ------------------------------------------------------------

    def spans(self, text: str, claimed: ClaimSet, wanted: FrozenSet[str]) -> List[Span]:
        """Return literal hits that do not intersect an already-claimed span."""
        heads = self._lengths
        if not heads:
            return []
        folded = fold(text)
        if heads.keys().isdisjoint(_WORD_RE.findall(folded)):
            return []
        matches = [(m.group(), m.start(), m.end()) for m in _WORD_RE.finditer(folded)]
        words = [match[0] for match in matches]
        found: List[Span] = []
        for index, word in enumerate(words):
            for size in heads.get(word, ()):
                hit = self._first(
                    tuple(words[index:index + size]), text, folded, matches, index,
                    claimed, wanted,
                )
                if hit is not None:
                    found.append(hit)
                    claimed.add(hit.start, hit.end)
                    break
        return found

    def _first(self, key, text, folded, matches, index, claimed, wanted):
        for entry in self._entries.get(key, ()):
            if entry.entity_type not in wanted:
                continue
            span = self._match(entry, text, folded, matches, index)
            if span is not None and not claimed.overlaps(*span):
                start, end = span
                return Span(start, end, entry.entity_type, text[start:end], "vault")
        return None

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
        for offset in range(1, size):
            gap = folded[words[index + offset - 1][2]:words[index + offset][1]]
            if not _GAP_RE.fullmatch(gap):
                return None
        end = words[index + size - 1][2]
        if entry.inside and _SENTENCE_START_RE.search(text[max(0, start - 8):start]):
            return None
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
