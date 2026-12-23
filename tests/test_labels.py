"""Personal data announced by the words around it (``piiredact.lang.labels``).

Other values and other wordings than ``benchmark/dataset-3.jsonl``.
"""

from __future__ import annotations

import dataclasses

import pytest

from piiredact import Redactor
from piiredact.lang.labels import is_name


@pytest.fixture
def red(settings):
    instance = Redactor(dataclasses.replace(settings, languages=("fr", "en")))
    yield instance
    instance.vault.close()


@pytest.mark.parametrize(("text", "values"), [
    ("Cc: Noor van der Berg <n@example.com>", ["Noor van der Berg"]),
    ("Noor Haddad <n@example.com>", ["Noor Haddad"]),
    ("From: Noor Haddad\r\nSubject: hello\r\n", ["Noor Haddad"]),
    ("À : Noor Haddad ; Luc Perrin\nObjet : visite", ["Noor Haddad", "Luc Perrin"]),
    ("MY NAME IS NOOR HADDAD", ["NOOR HADDAD"]),
    ("my name's Noor and I like tea", ["Noor"]),
    ("I am Noor O'Neil-Haddad.", ["Noor O'Neil-Haddad"]),
    ("With kind regards\n\n-- Noor Haddad", ["Noor Haddad"]),
    ("Bien à vous,\nLuc", ["Luc"]),
    ("D.O.B. 4/7/1962", ["4/7/1962"]),
    ("Born 4th July 1962", ["4th July 1962"]),
    ("née le 1er août 1962", ["1er août 1962"]),
    ("Driver's License #: H123-4567-8901", ["H123-4567-8901"]),
    ("MRN 5512078", ["5512078"]),
    ("Name,Age\nNoor Haddad,41\nLuc Perrin,38\n", ["Noor Haddad", "Luc Perrin"]),
    ('surname,passport\r\n"Haddad",YA1234567\r\n', ["Haddad", "YA1234567"]),
])
def test_announced_values_are_masked_and_come_back(red, text, values) -> None:
    result = red.redact(text)
    for value in values:
        assert value not in result.text
    assert red.restore(result.text) == text
    assert red.redact(result.text).text == result.text


@pytest.mark.parametrize("text", [
    "From: Berlin\nTo: Oslo", "I'm Sorry.", "This is London calling", "Thanks,\nThe Team",
    "Best,\n\n1. install\n2. run", "born in 1962", "Release date: 4/7/2025",
    "passport valid until 2031-05-04", "A single name\nand, a comma", "name;colour\nBlue Moon;blue",
    "Vec<String> <T>", "Kind regards to all the volunteers",
])
def test_ordinary_text_with_the_same_words_is_untouched(red, text) -> None:
    assert red.redact(text).text == text


def test_a_british_street_needs_its_postcode(red) -> None:
    for text in ("9 Larch Close, Leeds LS6 2AB", "12 Abbey Mews\nYork\nYO1 7PR"):
        assert red.redact(text).text.startswith("[ADDR_")
    for text in ("We have 3 Very Close calls", "Open 2 Green Park now", "Top 10 Best View counts"):
        assert red.redact(text).text == text


def test_a_plain_name_field_is_a_person_s_in_a_record_about_a_person(red) -> None:
    person, _ = red.redact_obj({"name": "Noor Haddad", "phone": "0688 872 49 99"})
    package, _ = red.redact_obj({"name": "React Native", "version": "1.2"})
    assert person["name"].startswith("[PERSON_") and package["name"] == "React Native"


def test_a_recent_birth_date_is_masked_but_not_hunted(red) -> None:
    assert "2026" not in red.redact("DOB: 2026-12-23").text
    assert red.redact("2026-12-23 server started").text == "2026-12-23 server started"
    red.redact("DOB: 1962-07-04")
    assert "1962" not in red.redact("the 1962-07-04 birth").text


def test_a_name_is_made_of_capitalised_words_that_say_little_else() -> None:
    assert is_name("Noor") and is_name("Noor van Berg") and is_name("Ingrid Rose")
    for value in ("noor", "Read File", "Senior Developer", "A1 Steel", "One Two Three Four Five"):
        assert not is_name(value), value


def test_titles_stay_outside_person_tokens_and_never_poison_the_vault(red) -> None:
    first = red.redact("From: Ms Maria Lopez <maria.lopez@example.com>", session="s1")
    assert first.text == "From: Ms [PERSON_0001] <[EMAIL_0001]>"
    assert red.redact("Did MARIA LOPEZ write again?", session="s1").text == "Did [PERSON_0001] write again?"

    for anchored, kept in (
        ("From: Mrs Solène Kervadec\r\nSubject: hello\r\n", "Mrs "),
        ("Patient: Mme Claire Petit", "Mme "),
        ("Best regards,\nProf Ingrid Solheim", "Prof "),
        ("name,email\nDr Noor Haddad,n@example.com\n", "Dr "),
    ):
        out = red.redact(anchored, session="s1")
        assert kept in out.text
        assert red.restore(out.text, session="s1") == anchored

    for harmless in ("Ms called about a project.", "Mme la directrice", "Prof is a short word."):
        assert red.redact(harmless, session="s2").text == harmless
