"""What the model already answered to is sent again exactly as it was.

Providers sign their reasoning together with everything before it, and refuse
the conversation when an earlier message changed. Prompt caches miss too.
"""

from __future__ import annotations

import copy
import json
import sqlite3

import pytest

from piiredact import Redactor
from piiredact.payloads import redact_request

BARE = "Call with Cordelia Vashti went well."
FORM = "Patient: Cordelia Vashti"


def user(text):
    return {"role": "user", "content": text}


def model(text="ok"):
    return {"role": "assistant", "content": [
        {"type": "thinking", "thinking": "", "signature": "s1g"}, {"type": "text", "text": text}]}


def send(red, messages, session="s", **more):
    return redact_request(red, {"model": "m", "messages": copy.deepcopy(messages), **more}, session)[0]


def tool(text):
    return {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": text}]}


@pytest.mark.parametrize("wrap", [user, tool, lambda text: tool(json.dumps({"note": text}))])
def test_a_name_recognised_later_does_not_change_what_was_answered(redactor, wrap) -> None:
    talk = [wrap(BARE)]
    first = send(redactor, talk)["messages"]
    talk += [model(), user(FORM)]
    second = send(redactor, talk)["messages"]
    assert second[:1] == first and "Cordelia" not in json.dumps(second[2])
    talk += [model("noted"), user(BARE)]
    third = send(redactor, talk)["messages"]
    assert third[:3] == second
    assert "Cordelia" not in json.dumps(third[4])   # new text is masked, even the same words


def test_the_system_prompt_stays_the_same_too(redactor) -> None:
    system = "The office is run by Cordelia Vashti."
    talk = [user("hello")]
    first = send(redactor, talk, system=system)["system"]
    talk += [model(), user(FORM)]
    send(redactor, talk, system=system)
    talk += [model(), user("thanks")]
    assert send(redactor, talk, system=system)["system"] == first


def test_it_survives_a_restart(settings) -> None:
    red = Redactor(settings)
    talk = [user(BARE)]
    first = send(red, talk)["messages"]
    red.redact(FORM)
    red.vault.close()
    red = Redactor(settings)
    assert send(red, [*talk, model(), user("next")])["messages"][:1] == first
    red.vault.close()


def test_a_marker_that_moves_does_not_count_as_a_change(redactor) -> None:
    marked = {"role": "user", "content": [
        {"type": "text", "text": BARE, "cache_control": {"type": "ephemeral"}}]}
    send(redactor, [marked])
    redactor.redact(FORM)
    plain = {"role": "user", "content": [{"type": "text", "text": BARE}]}
    assert send(redactor, [plain, model(), user("next")])["messages"][0] == plain


def test_a_new_conversation_with_the_same_words_is_masked(redactor) -> None:
    send(redactor, [user(BARE)])
    redactor.redact(FORM)
    assert "Cordelia" not in json.dumps(send(redactor, [user(BARE)]))
    assert "Cordelia" not in json.dumps(send(redactor, [user("hi"), model(), user(BARE)], "other"))


def test_what_was_masked_stays_masked_and_can_be_restored(redactor) -> None:
    talk = [user("write to jean@example.fr")]
    first = send(redactor, talk)["messages"]
    again = send(redactor, [*talk, model(), user("next")], "s")["messages"]
    assert again[:1] == first and "jean@" not in json.dumps(again)
    assert redactor.restore("[EMAIL_0001]", "s") == "jean@example.fr"


def test_one_request_is_checked_with_all_it_reveals(redactor) -> None:
    sent = send(redactor, [user(BARE), user(FORM)])
    assert "Cordelia" not in json.dumps(sent)


def test_history_never_seen_before_is_masked(redactor) -> None:
    sent = send(redactor, [user("I am jean@example.fr"), model(), user("next")])
    assert "jean@" not in json.dumps(sent)


@pytest.mark.parametrize("request_of", [
    lambda one, more: {"input": [user(one)] + ([{"type": "reasoning", "id": "r"}, user(more)] if more else [])},
    lambda one, more: {"contents": [{"role": "user", "parts": [{"text": one}]}] + (
        [{"role": "model", "parts": [{"text": "ok"}]}, {"role": "user", "parts": [{"text": more}]}] if more else [])},
])
def test_the_other_providers_formats(redactor, request_of) -> None:
    key = next(iter(request_of(BARE, "")))
    first = redact_request(redactor, request_of(BARE, ""), "s")[0][key]
    redact_request(redactor, request_of(BARE, FORM), "s")
    assert redact_request(redactor, request_of(BARE, FORM), "s")[0][key][:1] == first


def test_nothing_readable_is_stored_about_what_was_sent(redactor) -> None:
    send(redactor, [user(BARE + " zebra")])
    rows = redactor.vault._conn.execute("SELECT * FROM pii_sent").fetchall()
    assert rows and all("zebra" not in str(tuple(row)) and "Cordelia" not in str(tuple(row)) for row in rows)


def test_a_memory_that_cannot_be_written_does_not_stop_the_request(redactor, monkeypatch) -> None:
    def broken(*_args):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(redactor.vault, "_write_sent", broken)
    talk = [user(BARE)]
    first = send(redactor, talk)["messages"]
    redactor.redact(FORM)
    assert send(redactor, [*talk, model(), user("next")])["messages"][:1] == first
