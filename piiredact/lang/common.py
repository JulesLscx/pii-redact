"""Language-neutral rules — always active, whatever ``language`` is set to.

An email address, an IBAN and a card number have the same shape in every
locale, so keeping them here means a new language pack starts with the hardest
identifiers already covered and only has to describe what is genuinely local:
name conventions, address forms, national id schemes, date and money notation.
"""

from __future__ import annotations

import re
from typing import Tuple

from ..checks import (
    IBAN_LABEL,
    any_of,
    card_ok,
    checksum,
    iban_ok,
    ipv6_ok,
    labelled,
    not_a_diff_line,
)
from ..rules import Priority, Rule, compile_pattern
from ..types import EntityType

LANG = "xx"

def _printed_iban(text: str, start: int, end: int) -> bool:
    """Upper case, in groups, and mostly digits: an IBAN with a typo in it."""
    value = text[start:end]
    digits = sum(char.isdigit() for char in value)
    return value.isupper() and " " in value and digits >= 14


#: Record fields that can only hold a person, as written by programs. A plain
#: ``"name"`` is not one of them: in JSON it is mostly a package or a file.
PERSON_FIELDS = (
    r"(?:full|first|last|middle|family|given|maiden|birth|customer|patient|client|employee|"
    r"holder|contact)[_ \-]?name|surname|cardholder|beneficiary|patient|titulaire|"
    r"nom[_ \-]?(?:de[_ \-]?famille|complet|client)|pr[ée]nom|b[ée]n[ée]ficiaire"
)


RULES: Tuple[Rule, ...] = (
    Rule(
        EntityType.PERSON,
        compile_pattern(
            rf"(?<![^\W_])(?:{PERSON_FIELDS})[\"']?\s{{0,3}}[:=]\s{{0,3}}[\"']"
            r"((?-i:[^\W\d_a-z])[^\W\d_]*(?:[ '’.\-]{1,2}[^\W\d_]+){0,4})(?=[\"'])", re.I,
        ),
        labels=("name", "patient", "titulaire", "nom", "cardholder", "benef", "bénéf", "ficiaire"),
        group=1,
        priority=Priority.NAME,
        lang=LANG,
    ),
    # Credential-bearing URLs, before EMAIL: the userinfo part contains an '@'.
    # Only URLs *with* credentials are redacted — redacting every URL would
    # break the agent's ability to fetch documentation for no privacy gain.
    Rule(
        EntityType.URL,
        compile_pattern(
            r"(?<![\w+.\-])[a-z][a-z0-9+.\-]*://[^\s/@:]*:[^\s/@]+@[^\s<>\"')]+(?!\w)", re.I
        ),
        needs=("://",),
        priority=Priority.CONTACT,
        lang=LANG,
    ),
    Rule(
        EntityType.EMAIL,
        # ``git@host`` is the account every SSH remote uses, and ``noreply@`` is
        # nobody: masking them breaks clone URLs and protects no one. The lookbehind lists every
        # character of the local part, which keeps the scan linear.
        compile_pattern(
            r"(?<![\w.%+\-])(?!(?:git|no-?reply|do-?not-?reply)@)[\w.%+\-]+@[\w.\-]+\.[^\W\d_]{2,}(?!\w)"
        ),
        needs=("@",),
        priority=Priority.CONTACT,
        lang=LANG,
    ),
    # IBAN: the country-specific French form first (it is the longest and most
    # common in this project's own corpus), then the generic ISO 13616 shape.
    Rule(
        EntityType.IBAN,
        compile_pattern(
            r"(?<![A-Za-z0-9])(?:"
            r"FR\d{2}(?:[ \-]?[A-Z0-9]{4}){5}[ \-]?[A-Z0-9]{3}"
            r"|[A-Z]{2}\d{2}(?:[ \-]?[A-Z0-9]{4}){2,7}(?:[ \-]?[A-Z0-9]{1,4})?"
            r")(?!\w)",
            re.I,
        ),
        check=any_of(checksum(iban_ok), labelled(IBAN_LABEL), _printed_iban),
        digits=2,
        priority=Priority.STRUCTURED,
        lang=LANG,
    ),
    # BIC/SWIFT (ISO 9362) — same shape worldwide, and next to an IBAN it is
    # what routes the account. Anchored on its label rather than matched on
    # shape alone: eight to eleven uppercase alphanumerics also describes a
    # great many ordinary constants a coding agent reads all day.
    Rule(
        EntityType.ACCOUNT,
        compile_pattern(
            r"(?<!\w)(?:BIC|SWIFT)(?:[ \-]?(?:BIC|code))?\s*:?\s*"
            r"((?-i:[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?))(?!\w)",
            re.I,
        ),
        group=1,
        priority=Priority.STRUCTURED,
        lang=LANG,
    ),
    Rule(
        EntityType.CARD,
        compile_pattern(
            r"(?<!\d)(?<!\d[.\-/])(?:\d{4}(?:[ .\-/]|\r?\n)){3}\d{4}(?![.\-/]?\d)"
            r"|(?<!\d)(?<!\d[.\-/])3\d{3}[ \-]\d{6}[ \-]\d{4,5}(?![.\-/]?\d)"
            r"|(?<![\w.\-])\d{12,19}(?![\w\-]|\.\d)"
        ),
        digits=12,
        priority=Priority.STRUCTURED,
        lang=LANG,
        check=card_ok,
    ),
    # Any country, as long as the writer says it is a phone number: with an
    # international prefix, or with a label. The language packs know the
    # national formats that can be recognised without either.
    Rule(
        EntityType.PHONE,
        compile_pattern(
            r"(?<![\w+])(?:\+|00(?=[1-9]\d{0,2}[ .\-]))[1-9]\d{0,2}[ .\-]?"
            r"(?:\(\d{1,4}\)[ .\-]?)?\d(?:[ .\-/]?\d){6,12}(?!\w|,\d+ @@)"
        ),
        digits=8,
        priority=Priority.CONTACT + 1,
        lang=LANG,
        check=not_a_diff_line,
    ),
    Rule(
        EntityType.PHONE,
        compile_pattern(
            r"(?<!\w)(?:t[ée]l(?:[ée]phone)?|phone|mobile|cell|fax|portable|whatsapp)(?!\w)"
            r"[^\w+(\n]{0,4}(?:(?:number|no|num[ée]ro|is|est|at)[^\w+(\n]{1,3}){0,2}"
            r"(\(?\+?\d[\d ().\-/]{5,18}\d(?:[ ]?(?:x|ext\.?)[ ]?\d{1,6})?)(?!\w)",
            re.I,
        ),
        labels=("tel", "tél", "phone", "mobile", "cell", "fax", "portable", "whatsapp"),
        group=1,
        priority=Priority.CONTACT + 1,
        lang=LANG,
    ),
    # IPv4. Not in the default profile: a coding agent reads version numbers
    # and localhost addresses all day, and masking those hurts more than it
    # helps. Enable with `add_types = ["ip"]` when you handle server logs.
    Rule(
        EntityType.IP,
        compile_pattern(
            r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)(?![\w.])"
        ),
        digits=4,
        priority=Priority.QUASI,
        lang=LANG,
    ),
    Rule(
        EntityType.IP,
        compile_pattern(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])"),
        priority=Priority.QUASI,
        lang=LANG,
        check=ipv6_ok,
    ),
)
