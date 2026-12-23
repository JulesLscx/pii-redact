"""Personal data that a text announces — always active, in every language.

``From: Ingrid Solheim <…>``, "my name is …", a signature, a "date of birth"
column: the words around the value say what it is. Each rule asks for enough of
them that ``From: Paris`` or a table of package names stays as it was.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Tuple

from ..checks import Check
from ..matcher import ORDINARY_WORDS
from ..rules import Priority, Rule, compile_pattern
from ..textview import fold
from ..types import EntityType

LANG = "xx"

# -- names ---------------------------------------------------------------------

#: A letter, then the rest: ``K.``, ``Élodie``, ``O'Neil``, ``Jean-Paul``.
#: The capital is asked for even in rules that ignore case, or the name would run
#: on through the sentence.
_WORD = r"(?-i:(?![a-zß-öø-ÿ])[^\W\d_])(?:[\w'’\-]{1,30}|\.)?"
_PARTICLE = r"(?-i:(?:van|von|der|den|de|del|della|da|di|du|la|le|bin|al|el)[ ])"
_NAME = rf"{_WORD}(?:[ ]{_PARTICLE}{{0,2}}{_WORD}){{0,3}}"
#: ``Solheim, Ingrid``, where the comma cannot end a clause.
_ANY_NAME = rf"(?:{_WORD},[ ])?{_NAME}"
_TITLE = (
    r"(?-i:(?:(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof|Pr|Sir|Dame|Lord|Lady|Rev|Hon|Capt|Sgt"
    r"|Mmes?|Mlle|Me|Monsieur|Madame|Mademoiselle|Ma[îi]tre"
    r"|MR|MRS|MS|MISS|MX|DR|PROF|PR|SIR|DAME|LORD|LADY|REV|HON|CAPT|SGT"
    r"|MMES?|MLLE|ME|MONSIEUR|MADAME|MADEMOISELLE|MA[ÎI]TRE)\.?"
    r"|MM?\.)[ ]+)"
)
_LEADING_TITLE_RE = re.compile(rf"(?:{_TITLE}){{1,2}}")
_PARTICLES = frozenset("van von der den de del della da di du la le bin al el".split())
#: Capitalised where names are expected, and not anybody's.
_ROLES = frozenset(
    """
    developer engineer manager designer analyst consultant student teacher director officer
    developpeur developpeuse ingenieur ingenieure etudiant etudiante professeur directeur
    directrice senior junior lead head chief sales marketing happy sorry sure glad afraid
    new york visual studio
    """.split()
)


def is_name(value: str, least: int = 1) -> bool:
    """True for *least* to four capitalised words that are not all ordinary."""
    words = [word for word in re.split(r"[ ,]+", value) if word]
    names = [word for word in words if word.lower() not in _PARTICLES or word[0].isupper()]
    if not least <= len(names) <= 4 or not all(word[0].isupper() for word in names):
        return False
    if any(char.isdigit() or char == "_" for char in value):
        return False
    folded = {fold(word).strip(".") for word in names}
    return not folded & _ROLES and not folded <= ORDINARY_WORDS


def _name(least: int) -> Check:
    return lambda text, start, end: is_name(text[start:end], least)


#: Another line that only the head of a message has.
_MAIL_HEAD_RE = re.compile(r"^[ \t>]*(?:Subject|Sent|Objet|Envoy[ée])[ ]?:", re.I | re.M)
_ADDRESSEE_RE = re.compile(r"[ \t>]*(?:From|To|Cc|Bcc|Reply-To|De|[ÀA]|Cci)[ \t]*:", re.I)


def _addressee(text: str, start: int, end: int) -> bool:
    """A name on a From/To line, in something that has a subject too."""
    line = text.rfind("\n", 0, start) + 1
    near = text[max(0, start - 1000):end + 1000]
    return (
        _ADDRESSEE_RE.match(text, line, start) is not None
        and is_name(text[start:end], 2)
        and _MAIL_HEAD_RE.search(near) is not None
    )


# -- dates of birth and document numbers ----------------------------------------

_MONTH = (
    r"(?:jan(?:uary|vier)?|feb(?:ruary)?|f[ée]v(?:rier)?|mar(?:ch|s)?|apr(?:il)?|avr(?:il)?|may|mai|"
    r"june?|juin|july?|juillet|aug(?:ust)?|ao[ûu]t|sept?(?:ember|embre)?|oct(?:ober|obre)?|"
    r"nov(?:ember|embre)?|d[ée]c(?:ember|embre)?)\.?"
)
_DATE = (
    r"(?:\d{4}[\-/.]\d{1,2}[\-/.]\d{1,2}|\d{1,2}[\-/.]\d{1,2}[\-/.]\d{2,4}"
    rf"|\d{{1,2}}(?:st|nd|rd|th|er)?[ ]{_MONTH},?[ ]\d{{4}}|{_MONTH}[ ]\d{{1,2}}(?:st|nd|rd|th)?,?[ ]\d{{4}})"
)
_BIRTH = (
    r"date[ _\-]?of[ _\-]?birth|birth[ _\-]?(?:date|day)|d\.?o\.?b\.?|"
    r"date[ _\-]?de[ _\-]?naissance|date[ _\-]?naissance|anniversaire"
)
#: What stands between a label and its value: ``number: "``, ``n°``, ``_no=``.
_FILLER = (
    r"(?:[ _\-]?(?:number|num[ée]ro|num|nr|no|n[°ºo]|id|#)\.?)?[\"']?[ \t]{0,3}(?:[:=#]|is|est)?[ \t]{0,3}[\"']?"
)
#: Upper case and digits, in one piece or in groups of digits.
_NUMBER = r"((?-i:[A-Z0-9](?:(?:[.\-/]|[ ](?=\d))?[A-Z0-9]){5,19}))(?![\w])"
_DOCUMENT = (
    r"passe?port|driv(?:er['’]?s?|ing)[ _\-]?licen[cs]e|permis(?:[ ]de[ ]conduire)?|"
    r"(?:national|identity)[ _\-]?(?:identity[ ])?(?:card|id)|carte[ ](?:nationale[ ])?d['’]identit[ée]|"
    r"nhs|aadhaar|codice[ ]fiscale|steuer-?id|pesel|personnummer|"
    r"(?-i:CNI|DNI|NIE|CPF|BSN|SIN|CURP)"
)
_RECORD = r"medical[ _\-]?record|patient[ _\-]?(?:id|number|no)|(?-i:MRN|IPP)"


def _numbered(text: str, start: int, end: int) -> bool:
    """Enough digits for an identifier, and not a date ("valid until 2027-06-01")."""
    value = text[start:end]
    return sum(map(str.isdigit, value)) >= 5 and re.fullmatch(_DATE, value, re.I) is None


# -- tables ---------------------------------------------------------------------

_COLUMNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = tuple(
    (kind, re.compile(pattern, re.I)) for kind, pattern in (
        ("name", r"(?:full|first|last|middle|family|given|maiden|customer|patient|client|employee|contact|"
                 r"holder)[ _\-]?name|surname|patient|cardholder|employee|titulaire|locataire|"
                 r"pr[ée]noms?|nom[ _\-](?:de[ _\-]famille|complet)"),
        ("maybe", r"names?|noms?|client|customer|contact"),
        (EntityType.BIRTHDATE, _BIRTH),
        (EntityType.NATIONAL_ID, _DOCUMENT + r"|passport[ _\-]?(?:no|number)"),
    )
)
#: Columns that describe people: next to one, a "name" is a person's.
_ABOUT_PEOPLE_RE = re.compile(
    rf"e-?mails?(?:[ _]?address)?|courriel|phone(?:[ _]?number)?|mobile|t[ée]l(?:[ée]phone)?|adresse|"
    rf"age|[âa]ge|gender|sexe?|ssn|salary|salaire|{_BIRTH}|pr[ée]noms?|(?:first|last)[ _\-]?name|surname",
    re.I,
)
_DELIMITERS = "\t|;,"
_MAX_HEADER = 1000


def describes_people(labels: List[str]) -> bool:
    return any(_ABOUT_PEOPLE_RE.fullmatch(label) for label in labels)


def _column(label: str) -> Optional[str]:
    return next((kind for kind, pattern in _COLUMNS if pattern.fullmatch(label)), None)


def _cells(line: str, delimiter: str) -> List[Tuple[int, int]]:
    """Where each cell of *line* is, without its quotes and the space around it."""
    cells = []
    start, quoted = 0, False
    for index, char in enumerate(line + delimiter):
        if char == '"':
            quoted = not quoted
        elif char == delimiter and (not quoted or index == len(line)):
            left, right = start, index
            while left < right and line[left] in ' "\r':
                left += 1
            while right > left and line[right - 1] in ' "\r':
                right -= 1
            cells.append((left, right))
            start = index + 1
    return cells


@dataclass(frozen=True)
class ColumnRule(Rule):
    """Values of the columns that a CSV, TSV or Markdown header names."""

    def finditer(self, text: str) -> Iterator[Tuple[int, int, str]]:
        if "\n" not in text:
            return
        if self.labels:
            lowered = text.lower()
            if not any(label in lowered for label in self.labels):
                return
        columns: Dict[int, str] = {}
        width, delimiter, position = 0, "", 0
        for line in text.split("\n"):
            offset, position = position, position + len(line) + 1
            if columns:
                cells = _cells(line, delimiter)
                if len(cells) == width:
                    for index, kind in columns.items():
                        start, end = cells[index]
                        if kind in ("name", "maybe"):
                            leading = _LEADING_TITLE_RE.match(line, start, end)
                            if leading is not None:
                                start = leading.end()
                        if self._fits(line[start:end], kind):
                            yield offset + start, offset + end, line[start:end]
                    continue
                columns = {}
            if len(line) > _MAX_HEADER:
                continue
            delimiter = next((char for char in _DELIMITERS if char in line), "")
            if not delimiter:
                continue
            cells = _cells(line, delimiter)
            labels = [line[start:end] for start, end in cells]
            if sum(map(bool, labels)) < 2:
                continue   # a list with a comma at the end of each line
            width = len(cells)
            people = describes_people(labels)
            for index, label in enumerate(labels):
                kind = _column(label)
                if kind == "maybe" and not people:
                    continue
                if (EntityType.PERSON if kind in ("name", "maybe") else kind) == self.entity_type:
                    columns[index] = kind or ""

    @staticmethod
    def _fits(value: str, kind: str) -> bool:
        if kind == EntityType.BIRTHDATE:
            return re.fullmatch(_DATE, value, re.I) is not None
        if kind == EntityType.NATIONAL_ID:
            return 6 <= len(value) <= 24 and _numbered(value, 0, len(value))
        return is_name(value)


def _rule(kind: str, pattern: str, group: int = 1, flags: int = re.I, **options) -> Rule:
    priority = options.pop("priority", Priority.NAME)
    return Rule(kind, compile_pattern(pattern, flags), group=group, priority=priority, lang=LANG, **options)


_BIRTH_LABELS = ("birth", "dob", "d.o.b", "naissance", "anniversaire")

RULES: Tuple[Rule, ...] = (
    # -- names -------------------------------------------------------------------
    # ``Ingrid Solheim <is@…>``: anywhere, the address says it is somebody.
    _rule(
        EntityType.PERSON,
        rf"(?<![\w.'’\-])(?:{_TITLE}){{0,2}}({_ANY_NAME})[\"']?[ ]<(?!no-?reply|do-?not)(?:[\w.%+\-]+@[\w.\-]+|\[EMAIL_\d{{4,}}\])>",
        flags=0, needs=("<",), check=_name(1),
    ),
    _rule(
        EntityType.PERSON, rf"(?<![\w.'’\-])(?:{_TITLE}){{0,2}}({_NAME})(?=[ \t\r]*(?:[,;]|$))", flags=re.M,
        labels=("subject:", "subject :", "sent:", "sent :", "objet:", "objet :", "envoyé", "envoye"), check=_addressee,
    ),
    _rule(
        EntityType.PERSON,
        r"(?<!\w)(?:my[ ]name(?:[ ]is|['’]s)|je[ ]m['’]appelle|mon[ ]nom[ ]est|call[ ]me)[ ]+"
        rf"(?:{_TITLE}){{0,2}}({_NAME})(?!\w)",
        labels=("my name", "appelle", "mon nom", "call me"), check=_name(1),
    ),
    _rule(
        EntityType.PERSON,
        rf"(?<!\w)(?:i[ ]am|i['’]m|je[ ]suis)[ ]+(?:{_TITLE}){{0,2}}({_NAME})(?=[ ]*(?:[,.!\n(]|$|(?:from|and|et|de|du)[ ]))",
        labels=("i am", "i'm", "i’m", "je suis"), check=_name(2),
    ),
    _rule(
        EntityType.PERSON,
        rf"(?<!\w)(?:this[ ]is|ici)[ ]+(?:{_TITLE}){{0,2}}({_NAME})(?=,?[ ](?:from|calling|speaking|writing|here|à[ ]l))",
        labels=("this is", "ici"), check=_name(2),
    ),
    # A sign-off alone on its line, and a name alone on the next.
    _rule(
        EntityType.PERSON,
        r"^[ \t>]*(?:(?:(?:best|kind|warm|with[ ]kind)[ ])?regards|yours[ ](?:sincerely|faithfully|truly)|"
        r"sincerely(?:[ ]yours)?|all[ ]the[ ]best|cordialement|bien[ ](?:à[ ]vous|cordialement)|amicalement|"
        r"respectueusement|(?:best|cheers|thanks|many[ ]thanks|thank[ ]you|merci)(?=[,!]))"
        rf"[ ]?[,.!]?[ \t\r]*\n(?:[ \t>\r]*\n)?[ \t>\-]*(?:{_TITLE}){{0,2}}({_NAME})[ \t\r]*(?=\n|\Z)",
        flags=re.I | re.M,
        labels=("regards", "sincerely", "yours", "best", "cordialement", "bien à vous", "amicalement",
                "respectueusement", "cheers", "thank", "merci"),
        check=_name(1),
    ),
    ColumnRule(
        EntityType.PERSON, compile_pattern("name|nom"), priority=Priority.NAME, lang=LANG,
        labels=("name", "nom", "patient", "holder", "employee", "titulaire", "locataire", "client",
                "customer", "contact"),
    ),
    # -- dates of birth ------------------------------------------------------------
    _rule(
        EntityType.BIRTHDATE,
        rf"(?<![^\W_])(?:{_BIRTH})[\"']?[ \t]{{0,3}}(?:[:=|]|is|est)?(?:[ ]le)?[ \t]{{0,3}}[\"']?({_DATE})(?!\w)",
        labels=_BIRTH_LABELS, digits=4, priority=Priority.CONTACT,
    ),
    _rule(
        EntityType.BIRTHDATE, rf"(?<!\w)(?:born(?:[ ]on)?|n[ée]{{1,2}}(?:\(e\))?[ ]le)[ ]({_DATE})(?!\w)",
        labels=("born", "né", "nee le", "ne le"), digits=4, priority=Priority.CONTACT,
    ),
    ColumnRule(
        EntityType.BIRTHDATE, compile_pattern("birth"), priority=Priority.CONTACT, lang=LANG,
        labels=_BIRTH_LABELS,
    ),
    # -- documents -----------------------------------------------------------------
    _rule(
        EntityType.NATIONAL_ID, rf"(?<![^\W_])(?:{_DOCUMENT}){_FILLER}{_NUMBER}",
        labels=("passport", "passeport", "licen", "permis", "national", "identity", "identit", "nhs",
                "aadhaar", "codice", "steuer", "pesel", "personnummer", "cni", "dni", "nie", "cpf",
                "bsn", "sin", "curp"),
        digits=2, check=_numbered, priority=Priority.STRUCTURED - 1,
    ),
    _rule(
        EntityType.ACCOUNT, rf"(?<![^\W_])(?:{_RECORD}){_FILLER}{_NUMBER}",
        labels=("medical", "patient", "mrn", "ipp"), digits=5, check=_numbered,
        priority=Priority.STRUCTURED - 1,
    ),
    ColumnRule(
        EntityType.NATIONAL_ID, compile_pattern("passport"), priority=Priority.STRUCTURED - 1, lang=LANG,
        labels=("passport", "passeport", "licen", "permis", "national", "identit", "nhs"),
    ),
)
