"""Names found in pieces are one person (``merge_names``)."""

from __future__ import annotations

import dataclasses
from types import SimpleNamespace

import pytest

from piiredact import Redactor, load_settings
from piiredact.types import ClaimSet, Span, merge_names


@pytest.fixture
def make(settings):
    made = []

    def build(**options):
        red = Redactor(dataclasses.replace(settings, **options))
        made.append(red)
        return red

    yield build
    for red in made:
        red.vault.close()


def model(*names, label="PERSON"):
    """A spaCy pipeline that recognises exactly *names*."""
    def nlp(text):
        ents = [SimpleNamespace(label_=label, start_char=at, end_char=at + len(name), text=name)
                for name in names if (at := text.find(name)) >= 0]
        return SimpleNamespace(ents=sorted(ents, key=lambda ent: ent.start_char))
    return nlp


def with_model(make, *names, **options):
    red = make(use_ner=True, budget_ms=60_000, **options)
    red.ner._nlp = model(*names)
    return red


def test_two_known_words_side_by_side_are_one_person(make) -> None:
    red = make()
    red.learn("PERSON", "Marie")
    red.learn("PERSON", "Dupont")
    result = red.redact("Is MARIE DUPONT eligible?")
    assert [span.text for span in result.spans] == ["MARIE DUPONT"]
    assert red.restore(result.text) == "Is MARIE DUPONT eligible?"
    # From then on it is the same person, however it is written.
    assert red.redact("Marie Dupont").text in result.text


def test_it_can_be_turned_off(make) -> None:
    red = make(merge_names=False)
    red.learn("PERSON", "Marie")
    red.learn("PERSON", "Dupont")
    assert [span.text for span in red.redact("Is MARIE DUPONT eligible?").spans] == ["MARIE", "DUPONT"]


@pytest.mark.parametrize("text", [
    "Marie, Dupont", "Marie. Dupont", "Marie\nDupont", "Marie\tDupont", "Marie  Dupont",
    "Marie and Dupont", "Marie / Dupont", "Marie; Dupont",
])
def test_what_separates_two_people(make, text) -> None:
    red = with_model(make, "Marie", "Dupont")
    assert [span.text for span in red.redact(text).spans] == ["Marie", "Dupont"]


@pytest.mark.parametrize(("text", "pieces"), [
    ("Marie Dupont", ["Marie", "Dupont"]), ("Marie-Dupont", ["Marie", "Dupont"]),
    ("J. Dupont", ["J.", "Dupont"]), ("Jean Paul Martin", ["Jean", "Paul", "Martin"]),
])
def test_what_holds_a_name_together(make, text, pieces) -> None:
    red = with_model(make, *pieces)
    result = red.redact(f"ask {text} now")
    assert len(result.spans) == 1 and red.restore(result.text).split("ask ")[1] == f"{text} now"


def test_a_non_breaking_space_holds_a_name_together_too(make) -> None:
    red = with_model(make, "Marie", "Dupont")
    assert len(red.redact("ask Marie\u00a0Dupont now").spans) == 1


def test_a_stop_inside_the_span_separates_unless_it_is_an_initial() -> None:
    def merged(first, second):
        text = f"{first} {second}"
        spans = [Span(0, len(first), "PERSON", first),
                 Span(len(first) + 1, len(text), "PERSON", second)]
        return len(merge_names(spans, text)) == 1
    assert merged("K.", "Boateng") and merged("Anna K.", "Boateng")
    assert not merged("Marie.", "Dupont") and not merged("Marie,", "Dupont")


def test_only_names_are_merged() -> None:
    spans = [Span(0, 5, "PERSON", "Marie"), Span(6, 11, "PLACE", "Paris")]
    assert merge_names(spans, "Marie Paris") == spans


@pytest.mark.parametrize("merge", [True, False])
def test_a_known_surname_does_not_leave_the_first_name_readable(make, merge) -> None:
    red = with_model(make, "Marie Dupont", merge_names=merge)
    red.learn("PERSON", "Dupont")
    result = red.redact("Is Marie Dupont eligible?")
    assert "Marie" not in result.text and "Dupont" not in result.text
    assert len(result.spans) == (1 if merge else 2)


def test_the_model_only_learns_whole_names(make) -> None:
    red = with_model(make, "Marie", "Dupont")
    red.redact("ask Marie Dupont")
    assert [value for _, _, value, _ in red.vault.entries_after(0)] == ["Marie Dupont"]


def test_a_token_is_never_swallowed(make) -> None:
    red = with_model(make, "Dupont")
    red.learn("PERSON", "Marie")
    text = red.redact("Marie").text + " Dupont"
    once = red.redact(text).text
    assert once.startswith(text.split()[0] + " [PERSON_") and red.redact(once).text == once


def test_the_free_parts_of_a_range() -> None:
    claims = ClaimSet()
    claims.add(2, 4)
    claims.add(6, 8)
    assert claims.free(0, 10) == [(0, 2), (4, 6), (8, 10)]
    assert claims.free(3, 7) == [(4, 6)] and claims.free(2, 4) == [] and claims.free(4, 6) == [(4, 6)]


def test_the_setting_is_read_from_the_file_and_the_environment(monkeypatch) -> None:
    assert load_settings(config={}, use_env=False).merge_names is True
    assert load_settings(config={"merge_names": False}, use_env=False).merge_names is False
    monkeypatch.setenv("PII_REDACT_MERGE_NAMES", "0")
    assert load_settings(config={}).merge_names is False
