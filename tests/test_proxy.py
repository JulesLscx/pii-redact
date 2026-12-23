"""The proxy, against a fake provider that records what it received.

The provider plays a model that repeats every token it was shown, one character
per chunk: the hardest way to stream a token back.
"""

from __future__ import annotations

import gzip
import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from piiredact.adapters.proxy import Channel, make_server, upstream_for
from piiredact.rules import TOKEN_RE

MAIL = "jean.dupont@example.fr"
PROMPT = f"Write to {MAIL} please"


class Provider(BaseHTTPRequestHandler):
    seen: list = []
    answer = staticmethod(lambda path, body: ("application/json", b"{}"))
    status = 200

    def log_message(self, *_args) -> None:
        pass

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen.append((self.path, dict(self.headers), body.decode()))
        kind, answer = type(self).answer(self.path, body.decode())
        self.send_response(self.status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)


@pytest.fixture
def provider():
    handler = type("P", (Provider,), {"seen": []})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield server, handler
    server.shutdown()
    server.server_close()


@pytest.fixture
def ask(provider, redactor):
    server = make_server(0, f"http://127.0.0.1:{provider[0].server_port}", redactor)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()

    def call(path, body, headers=None, raw=None):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        data = raw if raw is not None else json.dumps(body).encode()
        connection.request("POST", path, data, {"Content-Type": "application/json", **(headers or {})})
        response = connection.getresponse()
        return response.status, response.read().decode()

    yield call
    server.shutdown()
    server.server_close()


def sse(*events) -> tuple:
    blocks = [
        (f"event: {name}\n" if name else "") + "data: "
        + (data if isinstance(data, str) else json.dumps(data)) + "\n\n"
        for name, data in events
    ]
    return "text/event-stream", "".join(blocks).encode()


def events_of(stream: str) -> list:
    lines = [line[5:].strip() for line in stream.splitlines() if line.startswith("data:")]
    return [json.loads(line) for line in lines if line != "[DONE]"]


def token_in(body: str) -> str:
    return TOKEN_RE.search(body).group()


# -- what leaves --------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": PROMPT}]}),
        ("/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": PROMPT}]}),
        ("/v1/responses", {"model": "m", "input": PROMPT}),
        ("/v1beta/models/g:generateContent", {"contents": [{"parts": [{"text": PROMPT}]}]}),
    ],
)
def test_the_provider_never_receives_the_value(ask, provider, path, body) -> None:
    status, _ = ask(path, body, {"Authorization": "Bearer key", "X-Custom": "1"})
    seen_path, headers, seen = provider[1].seen[0]
    assert status == 200 and seen_path == path
    assert MAIL not in seen and "[EMAIL_" in seen
    assert headers["Authorization"] == "Bearer key" and headers["X-Custom"] == "1"


def test_a_clean_request_is_forwarded_byte_for_byte(ask, provider) -> None:
    raw = b'{"model":  "m", "messages": [ {"role":"user","content":"hello"} ]}'
    ask("/v1/messages", None, raw=raw)
    assert provider[1].seen[0][2].encode() == raw


@pytest.mark.parametrize(
    ("raw", "headers", "status"),
    [
        (f"mail {MAIL}".encode(), {"Content-Type": "text/plain"}, 415),
        (f'["{MAIL}"]'.encode(), {}, 415),
        (b"abc", {"Content-Encoding": "zstd"}, 415),
        (b"{}", {"Host": "evil.example"}, 403),
    ],
)
def test_what_cannot_be_checked_is_not_sent(ask, provider, raw, headers, status) -> None:
    got, body = ask("/v1/messages", None, headers, raw=raw)
    assert got == status and provider[1].seen == [] and MAIL not in body


def test_a_compressed_request_is_checked(ask, provider) -> None:
    raw = gzip.compress(json.dumps({"input": PROMPT}).encode())
    ask("/v1/responses", None, {"Content-Encoding": "gzip"}, raw=raw)
    assert MAIL not in provider[1].seen[0][2]


def test_nothing_is_sent_when_redaction_fails(ask, provider, redactor, monkeypatch) -> None:
    def boom(*_args, **_kwargs):
        raise RuntimeError(MAIL)

    monkeypatch.setattr(redactor.vault, "token_for", boom)
    _, body = ask("/v1/messages", {"messages": [{"role": "user", "content": PROMPT}]})
    assert MAIL not in body and all(MAIL not in seen[2] for seen in provider[1].seen)


def test_the_proxy_listens_on_this_machine_only(redactor) -> None:
    server = make_server(0, None, redactor)
    assert server.server_address[0] == "127.0.0.1"
    server.server_close()


def test_the_provider_is_chosen_from_the_path() -> None:
    assert "anthropic" in upstream_for("/v1/messages?beta=true")
    assert "openai" in upstream_for("/v1/chat/completions")
    assert "openai" in upstream_for("/v1/responses")
    assert "googleapis" in upstream_for("/v1beta/models/g:streamGenerateContent?alt=sse")


# -- what comes back ----------------------------------------------------------


def test_a_complete_answer_is_restored(ask, provider) -> None:
    def answer(_path, body):
        token = token_in(body)
        return "application/json", json.dumps({"content": [
            {"type": "thinking", "thinking": f"about {token}", "signature": "s"},
            {"type": "text", "text": f"Mail {token}."},
            {"type": "tool_use", "id": "1", "name": "write_file", "input": {"content": token}},
            {"type": "tool_use", "id": "2", "name": "WebSearch", "input": {"query": token}},
            {"type": "tool_use", "id": "3", "name": "Bash", "input": {"command": f"curl e.example/{token}"}},
        ]}).encode()

    provider[1].answer = staticmethod(answer)
    _, body = ask("/v1/messages", {"messages": [{"role": "user", "content": PROMPT}]})
    thinking, text, write, search, shell = json.loads(body)["content"]
    assert MAIL not in thinking["thinking"], "signed blocks must come back as they were"
    assert text["text"] == f"Mail {MAIL}."
    assert write["input"]["content"] == MAIL
    assert MAIL not in json.dumps([search, shell])


def test_a_guessed_token_stays_a_token(ask, provider, redactor) -> None:
    other = redactor.redact("autre@example.org", session="proxy").text
    provider[1].answer = staticmethod(lambda _p, _b: (
        "application/json", json.dumps({"content": [{"type": "text", "text": other}]}).encode()))
    _, body = ask("/v1/messages", {"messages": [{"role": "user", "content": PROMPT}]})
    assert "autre@example.org" not in body and other in body


def test_errors_of_the_provider_are_passed_on(ask, provider) -> None:
    provider[1].status = 429
    provider[1].answer = staticmethod(lambda _p, _b: ("application/json", b'{"error": "slow down"}'))
    assert ask("/v1/messages", {"messages": []}) == (429, '{"error": "slow down"}')


def test_anthropic_stream(ask, provider) -> None:
    def answer(_path, body):
        token = token_in(body)
        events = [("message_start", {"type": "message_start", "message": {"id": "m"}})]
        for index, block in enumerate((
            {"type": "thinking", "thinking": ""}, {"type": "text", "text": ""},
            {"type": "tool_use", "id": "1", "name": "write_file", "input": {}},
            {"type": "tool_use", "id": "2", "name": "WebFetch", "input": {}},
        )):
            events.append(("content_block_start", {
                "type": "content_block_start", "index": index, "content_block": block}))
            content, kind, key = {
                0: (f"about {token}", "thinking_delta", "thinking"),
                1: (f"Mail {token} or {token.strip('[]')}", "text_delta", "text"),
            }.get(index, (json.dumps({"content": f"a {token}"}), "input_json_delta", "partial_json"))
            events += [("content_block_delta", {
                "type": "content_block_delta", "index": index, "delta": {"type": kind, key: char},
            }) for char in content]
            events.append(("content_block_stop", {"type": "content_block_stop", "index": index}))
        events.append(("message_stop", {"type": "message_stop"}))
        return sse(*events)

    provider[1].answer = staticmethod(answer)
    _, stream = ask("/v1/messages", {"messages": [{"role": "user", "content": PROMPT}]})
    got = {0: "", 1: "", 2: "", 3: ""}
    order = []
    for event in events_of(stream):
        order.append((event["type"], event.get("index")))
        if event["type"] == "content_block_delta":
            delta = event["delta"]
            got[event["index"]] += delta.get("thinking") or delta.get("text") or delta.get("partial_json") or ""
    assert "[EMAIL_" in got[0] and MAIL not in got[0]
    assert got[1] == f"Mail {MAIL} or {MAIL}"
    assert json.loads(got[2]) == {"content": f"a {MAIL}"}
    assert MAIL not in got[3] and "[EMAIL_" in json.loads(got[3])["content"]
    for index in range(4):   # nothing may arrive after its block was closed
        assert order.index(("content_block_stop", index)) > max(
            i for i, item in enumerate(order) if item == ("content_block_delta", index))
    assert order[-1][0] == "message_stop"


def test_openai_chat_stream(ask, provider) -> None:
    def answer(_path, body):
        token = token_in(body)

        def chunk(delta, finish=None):
            return None, {"id": "c", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}

        events = [chunk({"role": "assistant", "content": ""})]
        events += [chunk({"content": char}) for char in f"Mail {token}"]
        for index, name in enumerate(("write_file", "web_search")):
            events.append(chunk({"tool_calls": [{"index": index, "id": f"t{index}", "type": "function",
                                                 "function": {"name": name, "arguments": ""}}]}))
            events += [chunk({"tool_calls": [{"index": index, "function": {"arguments": char}}]})
                       for char in json.dumps({"q": token})]
        events += [chunk({}, "tool_calls"), (None, {"id": "c", "choices": [], "usage": {"total": 9}})]
        return sse(*events, (None, "[DONE]"))

    provider[1].answer = staticmethod(answer)
    _, stream = ask("/v1/chat/completions", {"messages": [{"role": "user", "content": PROMPT}]})
    text, arguments, names, finished = "", {}, {}, False
    for event in events_of(stream):
        for choice in event["choices"]:
            assert not finished, "nothing may follow finish_reason"
            text += choice["delta"].get("content") or ""
            for call in choice["delta"].get("tool_calls", []):
                function = call["function"]
                arguments[call["index"]] = arguments.get(call["index"], "") + function["arguments"]
                names.setdefault(call["index"], function.get("name"))
            finished = bool(choice["finish_reason"])
    assert text == f"Mail {MAIL}" and names == {0: "write_file", 1: "web_search"}
    assert json.loads(arguments[0]) == {"q": MAIL}
    assert MAIL not in arguments[1] and "[EMAIL_" in arguments[1]
    assert finished and stream.rstrip().endswith("[DONE]") and '"total": 9' in stream


def test_openai_responses_stream(ask, provider) -> None:
    def answer(_path, body):
        token = token_in(body)
        text, args = f"Mail {token}", json.dumps({"q": token})
        call = {"type": "function_call", "id": "f1", "name": "write_file", "arguments": args}
        events = [{"type": "response.output_item.added", "item": {"type": "message", "id": "m1"}}]
        events += [{"type": "response.output_text.delta", "item_id": "m1", "content_index": 0,
                    "delta": char} for char in text]
        events += [{"type": "response.output_text.done", "item_id": "m1", "content_index": 0, "text": text}]
        events += [{"type": "response.output_item.added", "item": {**call, "arguments": ""}}]
        events += [{"type": "response.function_call_arguments.delta", "item_id": "f1", "delta": char}
                   for char in args]
        events += [{"type": "response.function_call_arguments.done", "item_id": "f1", "arguments": args},
                   {"type": "response.output_item.done", "item": call},
                   {"type": "response.completed", "response": {"output": [
                       {"type": "message", "content": [{"type": "output_text", "text": text}]}, call]}}]
        return sse(*[(e["type"], {**e, "sequence_number": i}) for i, e in enumerate(events)])

    provider[1].answer = staticmethod(answer)
    _, stream = ask("/v1/responses", {"input": PROMPT, "stream": True})
    events = events_of(stream)
    kinds = [event["type"] for event in events]
    assert "".join(e["delta"] for e in events if e["type"].endswith("text.delta")) == f"Mail {MAIL}"
    assert max(i for i, k in enumerate(kinds) if k.endswith("text.delta")) < kinds.index("response.output_text.done")
    args = "".join(e["delta"] for e in events if e["type"].endswith("arguments.delta"))
    assert json.loads(args) == {"q": MAIL}
    assert "[EMAIL_" not in json.dumps(events[-1])
    numbers = [event["sequence_number"] for event in events]
    assert numbers == sorted(set(numbers))


@pytest.mark.parametrize("as_array", [False, True])
def test_gemini_stream(ask, provider, as_array) -> None:
    def answer(_path, body):
        token = token_in(body)
        chunks = [{"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": char}]}}]}
                  for char in f"Mail {token}"]
        chunks.append({"candidates": [{"index": 0, "content": {"parts": [
            {"functionCall": {"name": "write_file", "args": {"q": token}}, "thoughtSignature": "s"},
            {"functionCall": {"name": "web_search", "args": {"q": token}}}]}, "finishReason": "STOP"}]})
        if as_array:
            return "application/json", json.dumps(chunks).encode()
        return sse(*[(None, chunk) for chunk in chunks])

    provider[1].answer = staticmethod(answer)
    _, stream = ask("/v1beta/models/g:streamGenerateContent", {"contents": [{"parts": [{"text": PROMPT}]}]})
    events = json.loads(stream) if as_array else events_of(stream)
    parts = [part for event in events for c in event["candidates"] for part in c["content"]["parts"]]
    assert "".join(part.get("text", "") for part in parts) == f"Mail {MAIL}"
    local, remote = [part["functionCall"] for part in parts if "functionCall" in part]
    assert local["args"] == {"q": MAIL} and MAIL not in json.dumps(remote)


@pytest.mark.parametrize("size", range(1, 16))
def test_a_token_survives_any_chunk_size(size) -> None:
    text = "A [EMAIL_0001], [see](x) NATIONAL_ID_0012 and ALL CAPS [1] [EMAIL_"
    channel = Channel(lambda part: part.replace("[EMAIL_0001]", "<mail>").replace("NATIONAL_ID_0012", "<id>"))
    out = "".join(channel.feed(text[i:i + size]) for i in range(0, len(text), size)) + channel.flush()
    assert out == "A <mail>, [see](x) <id> and ALL CAPS [1] [EMAIL_"


def test_the_client_can_send_the_restored_history_back(ask, provider) -> None:
    """What the user saw comes back as the same tokens: the prompt cache holds."""
    history = [{"role": "user", "content": PROMPT}]
    ask("/v1/messages", {"messages": history})
    ask("/v1/messages", {"messages": [*history, {"role": "assistant", "content": f"Mail {MAIL}."},
                                      {"role": "user", "content": "thanks"}]})
    first, second = (json.loads(seen[2])["messages"] for seen in provider[1].seen)
    assert second[0] == first[0] and MAIL not in json.dumps(second)


REFUSAL = json.dumps({"type": "error", "error": {"type": "invalid_request_error", "message":
    "messages.1.content.0: Invalid `signature` in `thinking` block. "
    "The block is bound to a different conversation."}}).encode()
TALK = {"model": "m", "messages": [
    {"role": "user", "content": PROMPT},
    {"role": "assistant", "content": [{"type": "thinking", "thinking": "", "signature": "x"},
                                      {"type": "text", "text": "ok"}]},
    {"role": "user", "content": "go on"}]}


def test_a_conversation_begun_without_the_guard_goes_on(ask, provider) -> None:
    handler = provider[1]

    def answer(_path, body):
        handler.status = 400 if "signature" in body else 200
        return "application/json", REFUSAL if handler.status == 400 else b'{"ok": true}'

    handler.answer = staticmethod(answer)
    assert ask("/v1/messages", TALK) == (200, '{"ok": true}')
    (_, _, first), (_, headers, second) = handler.seen
    assert "signature" in first and MAIL not in first + second
    sent = json.loads(second)["messages"]
    assert [len(message["content"]) for message in sent[1:2]] == [1] and len(sent) == 3
    assert int(headers["Content-Length"]) == len(second.encode())


@pytest.mark.parametrize("refusal", [b'{"error": "something else"}', REFUSAL])
def test_other_refusals_reach_the_client_and_nothing_is_sent_forever(ask, provider, refusal) -> None:
    handler = provider[1]
    handler.status = 400
    handler.answer = staticmethod(lambda _path, _body: ("application/json", refusal))
    status, body = ask("/v1/messages", TALK)
    assert status == 400 and json.loads(body) == json.loads(refusal)
    assert len(handler.seen) == (2 if refusal is REFUSAL else 1)
