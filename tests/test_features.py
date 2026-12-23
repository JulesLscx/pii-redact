"""Credentials, encoded values, logs, foreign formats, on-screen restoration."""

from __future__ import annotations

import base64
import io
import json
import logging
import time
import urllib.parse

import pytest

from piiredact import Redactor, load_settings
from piiredact.adapters import claude_code
from piiredact.decode import blobs, written_forms
from piiredact.logfilter import RedactingFilter, filter_stream, install
from piiredact.redactor import WITHHELD

MAIL = "jean.dupont@example.fr"
KEY = "9aF3kLm2Qw8xZt7B"


@pytest.fixture
def red(tmp_path):
    instance = Redactor(load_settings(
        config={"vault": {"path": str(tmp_path / "v.db")}}, use_env=False))
    yield instance
    instance.vault.close()


# -- credentials --------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("PGPASSWORD=hunter2 psql", "hunter2"),
        ("passwd: 'hunter2'", "hunter2"),
        ("password=sunshine", "sunshine"),
        ("user: bob / pass: Qwerty99", "Qwerty99"),
        ('<add key="ApiKey" value="' + KEY + '" />', KEY),
        (f"x-api-key: {KEY}", KEY),
        (f"https://api.example.com/v1?api_key={KEY}&x=1", KEY),
        (f"//registry.example.org/:_authToken={KEY}", KEY),
        (f"Cookie: sessionid={KEY}", KEY),
        ("curl -u deploy:hunter2 https://ci.example.com", "hunter2"),
        ("Le code de vérification est 4821", "4821"),
        ("PIN code: 4921, CVV 123", "4921"),
        ("Son mot de passe est encore Azerty123 je crois", "Azerty123"),
        ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n", "b3BlbnNzaC1rZXk"),
        ("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nMIIabc\n"
         "-----END RSA PRIVATE KEY-----", "MIIabc"),
    ],
)
def test_credentials_are_masked_and_restored(red, text, secret) -> None:
    out = red.redact(text).text
    assert secret not in out and "[SECRET_" in out
    assert red.restore(out) == text


@pytest.mark.parametrize(
    "text",
    [
        "password: str = Field(...)", "def login(user, password): return check(password)",
        "token = tokens[i]", "keys = sorted(d)", "public_key = load_key(path)",
        "password=password", "token: ${TOKEN}", "The token is valid for 3600s",
        "The password is too short.", "basic understanding", "passes: 12 tests",
        "compass: 180", "monkey: banana1234", "sort_key=created_at_desc",
        "token_type=bearer&expires_in=3600", "tokenizer=AutoTokenizer.from_pretrained('x')",
        "integrity sha512-oGB+UxlgWcgQkgwo8GcEGwemoTFt3FIO9ababBmaGwXIoBKZ+GTy0pP185beGg7Llih==",
    ],
)
def test_code_about_credentials_stays_readable(red, text) -> None:
    assert red.redact(text).text == text


def test_a_weak_password_is_masked_but_not_hunted(red) -> None:
    assert "admin" not in red.redact("password=admin1").text
    assert red.redact("password='admin'").text == "password='[SECRET_0002]'"
    assert red.redact("the admin1 page, the admin role").text == "the admin1 page, the admin role"


def test_a_strong_secret_is_known_from_then_on(red) -> None:
    red.redact("DB_PASSWORD=Kiwi_2291_bleu")
    assert "Kiwi" not in red.redact("tape Kiwi_2291_bleu ici").text


def test_a_json_key_gives_its_value_away(red) -> None:
    out, _ = red.redact_obj(
        {"password": "hunter2", "first_name": "Priya", "cvv": "123",
         "phone": "0688 872 49 99", "primary_key": "order_id"})
    assert out["primary_key"] == "order_id"
    for key in ("password", "first_name", "cvv", "phone"):
        assert out[key].startswith("["), key


def test_label_shortcuts_never_hide_a_match() -> None:
    """``labels`` only skips work: with and without it, a rule finds the same."""
    import dataclasses
    from pathlib import Path

    from piiredact.lang import BUILTIN_LANGUAGES, build_rules

    dataset = Path(__file__).resolve().parent.parent / "benchmark" / "dataset.jsonl"
    texts = [line for line in dataset.read_text(encoding="utf-8").replace("{+}", "").splitlines()]
    texts += [json.dumps(json.loads(line), ensure_ascii=False).upper() for line in texts]
    texts += ["Téléphone : 04 78 22 11 09", "RÉF. client AB-123456", "BÉNÉFICIAIRE='Zoé Roux'",
              "Clé API = 9aF3kLm2Qw8xZt7B", "bénéficiaire: 'Zoé Roux'", "CODE PIN 4921"]
    for rule in build_rules(BUILTIN_LANGUAGES):
        if rule.labels or rule.needs:
            full = dataclasses.replace(rule, labels=(), needs=())
            for text in texts:
                assert list(rule.finditer(text)) == list(full.finditer(text)), (rule, text)


# -- encoded values -----------------------------------------------------------


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


@pytest.mark.parametrize(
    "form",
    [
        urllib.parse.quote(MAIL, safe=""),
        urllib.parse.quote(urllib.parse.quote(MAIL, safe=""), safe=""),
        MAIL.replace("@", "&#64;"), MAIL.replace("@", "&#x40;"), MAIL.replace("@", "&commat;"),
        MAIL.replace("@", "\\u0040"), MAIL.replace("@", " [at] ").replace(".fr", " [dot] fr"),
        MAIL.replace("@", "{at}"), "jean.dupont AT example DOT fr",
        _b64(f"to {MAIL} now"), _b64(f"to {MAIL} now").rstrip("="),
        _b64(f"to {MAIL} ???>>>").replace("+", "-").replace("/", "_"),
        f"to {MAIL}".encode().hex(), " ".join(MAIL), "**jean.dupont**@example.fr",
        MAIL.replace("@", "\uff20"), "jean\u200b.dupont@example.fr",
    ],
)
def test_encoded_values_are_masked_and_restored_exactly(red, form) -> None:
    text = f"mail {form} end"
    out = red.redact(text).text
    assert out == "mail [EMAIL_0001] end"
    # Invisible and full-width characters come back as the plain ones.
    assert red.restore(out) == text.replace("\u200b", "").replace("\uff20", "@")


def test_only_the_value_is_masked_in_encoded_text(red) -> None:
    text = "GET /a%20b?mail=jean%40example.fr&next=%2Fhome&n=100%25"
    assert red.redact(text).text == "GET /a%20b?mail=[EMAIL_0001]&next=%2Fhome&n=100%25"


def test_known_values_are_found_in_encoded_text(red) -> None:
    red.learn("PERSON", "Bertrand Fauchier")
    assert red.redact("q=Bertrand%20Fauchier").text == "q=[PERSON_0002]"
    assert "[PERSON_" in red.redact(_b64("ask Bertrand Fauchier")).text


@pytest.mark.parametrize(
    "text",
    ["x**2 + y**2 = z**2", "width=100%25", "&copy; 2026 Acme &amp; Sons", "meet at 5 (dot)",
     "https://x.example/search?q=hello%20world%21", "a b c d e f g h i j k l",
     _b64("hello world this is a test"), "00 11 22 33 44 55", "std::vector<int>::iterator"],
)
def test_harmless_encoded_text_is_untouched(red, text) -> None:
    assert red.redact(text).text == text


def test_decoded_offsets_point_at_the_original() -> None:
    text = "a%40b **c** d&#64;e %2540"
    decoded = next(written_forms(text))[0]
    assert decoded.text == "a@b c d@e %40"
    for start in range(len(decoded.text)):
        first, last = decoded.original(start, start + 1)
        assert text[first:last] in ("%40", "&#64;", "%25") or text[first:last] == decoded.text[start]


@pytest.mark.parametrize(
    "unit", ["%41", "%", "&#64;", "&a", "\\u0041", " [at] ", "(", "a at b dot ", "x ", "**", "<b>",
             "QUJD", "4a", "a at ", "=", "%25"],
)
def test_decoding_is_linear_on_hostile_input(unit) -> None:
    text = (unit * 60000)[:60000]
    started = time.perf_counter()
    for _ in written_forms(text):
        pass
    list(blobs(text))
    assert time.perf_counter() - started < 1.0


# -- formats from elsewhere ---------------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["378282246310005", "3782 822463 10005", "4111.1111.1111.1111", "4111/1111/1111/1111",
     "6011111111111117", "+34 612 345 678", "+55 11 91234-5678", "+86 138 0013 8000",
     "+1 (415) 555-0132"],
)
def test_foreign_formats_are_masked(red, value) -> None:
    assert value not in red.redact(f"n {value}, ok").text


@pytest.mark.parametrize(
    "text",
    ["years 2019 2020 2021 2022 were good", "@@ -1,3 +12345678,9 @@", "x\n+1735689600\n",
     "12:30:45 done", "MAC 00:1A:2B:3C:4D:5E", "took 1735689600123456789 ns"],
)
def test_numbers_that_only_look_foreign_are_kept(red, text) -> None:
    assert red.redact(text).text == text


def test_senders_that_are_nobody_are_kept(red) -> None:
    text = "Co-authored-by: Bot <noreply@example.com>, git@github.com:acme/x.git"
    assert red.redact(text).text == text


def test_ipv6_is_masked_in_the_strict_profile(strict_redactor) -> None:
    assert strict_redactor.redact("from 2001:db8::ff00:42:8329 at 10:22:31").text.count("[IP_") == 1
    assert strict_redactor.redact("bind [::1]:80 and ::").text == "bind [::1]:80 and ::"


# -- the user's screen --------------------------------------------------------


def test_claude_code_shows_real_values_on_screen_only(red, monkeypatch) -> None:
    monkeypatch.setattr(claude_code, "get_redactor", lambda: red)
    token = red.redact(MAIL, session="s").text

    def show(session):
        return claude_code.handle_event({
            "hook_event_name": "MessageDisplay", "session_id": session, "index": 0,
            "final": True, "delta": f"Write to {token}\n"})

    assert show("s")["hookSpecificOutput"]["displayContent"] == f"Write to {MAIL}\n"
    assert show("other") == {}


# -- logs ---------------------------------------------------------------------


@pytest.fixture
def log(red):
    logger = logging.Logger("app")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s %(user)s", defaults={"user": ""}))
    logger.addHandler(handler)
    assert install(logger, red) == 1 and install(logger, red) == 1
    assert len(handler.filters) == 1
    return logger, stream


def test_messages_arguments_and_extras_are_filtered(log) -> None:
    logger, stream = log
    logger.info("to %s", MAIL)
    logger.info({"to": MAIL})
    logger.info("hello", extra={"user": MAIL})
    logger.info("wrong %s %s", MAIL)
    assert MAIL not in stream.getvalue() and stream.getvalue().count("[EMAIL_0001]") == 3


def test_stack_traces_are_filtered(log) -> None:
    logger, stream = log
    try:
        raise ValueError(f"no such user {MAIL}")
    except ValueError:
        logger.exception("failed", stack_info=True)
    assert MAIL not in stream.getvalue() and "ValueError: no such user [EMAIL_" in stream.getvalue()


def test_a_log_line_that_cannot_be_checked_is_withheld(red, log, monkeypatch) -> None:
    def boom(*_args, **_kwargs):
        raise RuntimeError("locked")

    monkeypatch.setattr(red.vault, "token_for", boom)
    log[0].info("to %s", MAIL)
    assert log[1].getvalue().strip() == WITHHELD


def test_the_pipe_filter_keeps_lines_and_blocks(red) -> None:
    source = (f"user {MAIL}\n" + json.dumps({"to": MAIL}) + "\n-----BEGIN PRIVATE KEY-----\nMIIabc\n"
              "-----END PRIVATE KEY-----\nend")
    sink = io.StringIO()
    filter_stream(io.StringIO(source), sink, red)
    out = sink.getvalue()
    assert MAIL not in out and "MIIabc" not in out
    assert out.splitlines()[0] == "user [EMAIL_0001]" and out.endswith("\nend")
    assert json.loads(out.splitlines()[1]) == {"to": "[EMAIL_0001]"}


def test_the_filter_ignores_its_own_records(red) -> None:
    item = RedactingFilter(red)
    record = logging.makeLogRecord({"msg": "x"})
    item._busy.on = True
    assert item.filter(record) is True


# -- skipping rules that cannot match -----------------------------------------


def test_skipping_a_rule_never_changes_what_it_finds():
    """``needs``, ``labels`` and ``digits`` save time; they may not lose a match."""
    from dataclasses import replace
    from pathlib import Path

    from piiredact.lang import build_rules

    folder = Path(__file__).parent.parent / "benchmark"
    cases = [json.loads(line) for name in ("dataset", "dataset-2", "dataset-3")
             for line in (folder / f"{name}.jsonl").read_text("utf-8").splitlines()]
    texts = [json.dumps(case, ensure_ascii=False) for case in cases]
    texts += [case["text"] for case in cases if "text" in case]
    texts += [
        # The shortest form of each number, and every separator its rule allows.
        "1 85 05 2A 123 456", "185052B123456", "123 456 789 01234", "12345678901234",
        "FR 1A 123 456 789", "0612345678", "06.12.34.56.78", "+33 (0)6 12 34 56 78",
        "0033612345678", "AB-123-CD", "3 bis rue Haute", "1/2/26", "3 mars 2026", "69007 Lyon",
        "123-45-6789", "AB 12 34 56 C", "AB123456", "12-3456789", "(415) 555-0100",
        "+1 415.555.0100", "+14155550100", "020 7946 0958", "+44 (0)20 7946 0958", "AB12 CDE",
        "1 Main Street", "9 Larch Close, Leeds LS6 2AB", "2026-12-23", "March 3, 2026", "4111 1111 1111 1111",
        "4111\r\n1111\r\n1111\r\n1111", "4111/1111/1111/1111", "3782 822463 10005", "501800000009",
        "+4 1234567", "+49 (0)30 123456", "0041 44 668 18 00", "1.2.3.4",
        "GB82 WEST 1234 5698 7654 32", "Élève : Zoé Martin", "Attn: Jane Doe",
        "ghs_" + "a1" * 12, "rk_live_" + "a1" * 10, "shpss_" + "a1" * 14, "SG." + "a" * 16 + "." + "b" * 16,
    ]
    matched = set()
    for number, rule in enumerate(build_rules(("fr", "en"))):
        always = replace(rule, needs=(), labels=(), digits=0)
        for text in texts:
            expected = list(always.finditer(text))
            assert list(rule.finditer(text)) == expected, (rule.entity_type, text)
            if expected:
                matched.add(number)
        if rule.digits:
            assert number in matched, f"no example for {rule.pattern.pattern}"
