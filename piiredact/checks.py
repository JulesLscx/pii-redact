"""Checksums and context tests that separate an identifier from a mere number.

Used where the shape alone is ambiguous: a bare run of 16 digits may be a card
or a database key, five digits may be a ZIP code or a row count. A value that is
*formatted* like the real thing (``4970 1234 5678 9012``) is masked even when
its checksum is wrong — a typo in a card number is still somebody's card.
"""

from __future__ import annotations

import re
from typing import Callable, Pattern

#: ``(text, start, end) -> keep this match?``
Check = Callable[[str, int, int], bool]

_CONTEXT = 48


def luhn(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2:
            value = value * 2 - 9 if value > 4 else value * 2
        total += value
    return total % 10 == 0


def iban_ok(value: str) -> bool:
    compact = re.sub(r"[^A-Za-z0-9]", "", value).upper()
    if not 15 <= len(compact) <= 34 or not compact.isascii():
        return False
    return int("".join(str(int(c, 36)) for c in compact[4:] + compact[:4])) % 97 == 1


def nir_ok(digits: str) -> bool:
    """French social security number: 13 characters and a two-digit key."""
    body = digits[:13].upper().replace("2A", "19").replace("2B", "18")
    return body.isdigit() and digits[13:].isdigit() and 97 - int(body) % 97 == int(digits[13:])


def siret_ok(digits: str) -> bool:
    """Checksum of a French company number — unless it reads as a timestamp.

    One ``20241231235959`` in ten passes the checksum by chance.
    """
    if re.fullmatch(
        r"(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:[01]\d|2[0-3])[0-5]\d[0-5]\d",
        digits,
    ):
        return False
    return luhn(digits)


def labelled(pattern: str) -> Check:
    """Keep a match when *pattern* occurs shortly before it on the same line."""
    regex: Pattern[str] = re.compile(pattern, re.I)

    def check(text: str, start: int, _end: int) -> bool:
        before = text[max(0, start - _CONTEXT):start].rsplit("\n", 1)[-1]
        return regex.search(before) is not None

    return check


def any_of(*checks: Check) -> Check:
    return lambda text, start, end: any(check(text, start, end) for check in checks)


def card_ok(text: str, start: int, end: int) -> bool:
    """Tell a card number from any other run of 12 to 19 digits."""
    value = text[start:end]
    digits = re.sub(r"\D", "", value)
    if labelled(CARD_LABEL)(text, start, end):
        return True
    if len(digits) == 16:
        # Typed in groups, a wrong digit is a typo in a real card. Four years in
        # a row (2023 2024 …) are grouped the same way, hence the first digit.
        typed = " " in value or "-" in value
        return luhn(digits) or (typed and "\n" not in value and digits[0] in "3456")
    issued = {15: ("34", "37"), 14: ("30", "36", "38", "39")}.get(
        len(digits), ("62", "50", "56", "57", "58", "63", "67")
    )
    return digits.startswith(issued) and luhn(digits)


def ipv6_ok(text: str, start: int, end: int) -> bool:
    from ipaddress import AddressValueError, IPv6Address

    try:
        address = IPv6Address(text[start:end])
    except AddressValueError:
        return False
    return not (address.is_loopback or address.is_unspecified)


def not_a_diff_line(text: str, start: int, end: int) -> bool:
    """``+1735689600`` at the start of a line is an added line, not a number."""
    return grouped(text, start, end) or (start > 0 and text[start - 1] != "\n")


def grouped(text: str, start: int, end: int) -> bool:
    """The writer separated the digits into groups, as people do for ids."""
    return any(char in " -./" for char in text[start:end])


def checksum(function: Callable[[str], bool]) -> Check:
    def check(text: str, start: int, end: int) -> bool:
        return function(re.sub(r"[^A-Za-z0-9]", "", text[start:end]))

    return check


#: Labels, in the languages the packs cover.
CARD_LABEL = r"\b(?:card|carte|cb|visa|mastercard|amex|pan|credit|debit)\b"
IBAN_LABEL = r"\biban\b"
NIR_LABEL = r"\b(?:nir|s[ée]cu(?:rit[ée])?|insee|vitale|ssn)\b"
SIRET_LABEL = r"\b(?:siret|siren|rcs)\b"
POSTAL_LABEL = r"\b(?:code\s+postal|postal\s+code|post\s?code|zip(?:\s?code)?|cp)\b\W*$"
