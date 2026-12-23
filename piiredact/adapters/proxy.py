"""Local proxy — the guard for any client that lets you change its base URL.

::

    piiredact proxy                                   # 127.0.0.1:8377
    ANTHROPIC_BASE_URL=http://127.0.0.1:8377     claude
    OPENAI_BASE_URL=http://127.0.0.1:8377/v1     codex

It sees the whole request, so it covers what no hook can: prompts typed by the
user, failed tools, memory, files the client attaches on its own. It speaks the
Anthropic Messages, OpenAI Chat Completions, OpenAI Responses and Gemini
formats, streamed or not, and needs nothing from the client.

On the way out, the request goes through the same pass as everywhere else. On
the way back, text gets its real values, and so do the arguments of local tools;
arguments of calls that leave the machine keep their tokens.

**Which tokens may be restored** is decided per request: only those that stand
for a value this very request contained. An API call carries its whole
conversation, so that is every value the model can legitimately refer to. A
token that was already written in the request, in a poisoned document for
instance, proves nothing and stays a token. When the provider keeps the
conversation (``previous_response_id``, ``conversation``), the proxy remembers
which tokens it issued in it.

**Failing closed.** A body that cannot be read, and therefore checked, is
refused with an explanation. Nothing about a request is ever logged.
"""

from __future__ import annotations

import gzip
import json
import re
import threading
import urllib.error
import urllib.request
from collections import Counter, OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, FrozenSet, Iterable, Iterator, List, Optional, Tuple

from .. import get_redactor
from ..payloads import PROTOCOL_KEYS, prepare_args, redact_request
from ..redactor import Redactor, loads_strict
from ..rules import TOKEN_RE

DEFAULT_PORT = 8377
MAX_BODY = 64 * 1024 * 1024
TIMEOUT = 600

#: Session under which the proxy records the tokens it issues.
SESSION = "proxy"

_ANTHROPIC = "https://api.anthropic.com"
_OPENAI = "https://api.openai.com"
_GEMINI = "https://generativelanguage.googleapis.com"

_HOP_BY_HOP = frozenset(
    {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
     "transfer-encoding", "upgrade", "host", "content-length", "content-encoding",
     "accept-encoding"}
)
_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]"})

#: Text at the end of a chunk that may be the first half of a token.
_PARTIAL_RE = re.compile(r"(?:\[[A-Z_]{0,16}\d{0,12}|(?<![A-Za-z0-9_\[])[A-Z][A-Z_]{0,15}\d{0,12})$")

_SIGNED = frozenset({"thinking", "redacted_thinking"})


def upstream_for(path: str) -> str:
    """The provider a path belongs to, when none was configured."""
    if path.startswith("/v1beta") or ":generateContent" in path or ":streamGenerateContent" in path:
        return _GEMINI
    if path.startswith(("/v1/messages", "/v1/complete", "/api/")):
        return _ANTHROPIC
    return _OPENAI


# ---------------------------------------------------------------------------
# The way back
# ---------------------------------------------------------------------------


class Restorer:
    """Puts real values back into one answer."""

    def __init__(self, redactor: Redactor, issued: Iterable[str] = ()) -> None:
        self.redactor = redactor
        self.issued: FrozenSet[str] = frozenset(issued)

    def _accept(self, token: str, _value: str) -> bool:
        return token in self.issued

    def remember(self, answer: Any) -> None:
        """File what was issued under the id a next request may refer to."""
        if isinstance(answer, dict) and str(answer.get("id") or "").startswith("resp"):
            CHAINS.put(answer["id"], self.issued)

    def text(self, text: str) -> str:
        return self.redactor.restore(text, accept=self._accept)

    def args(self, tool: str, args: Any) -> Any:
        """Arguments as the client should run them; tokens if in doubt."""
        try:
            return prepare_args(self.redactor, tool, args, SESSION, self._accept)[0]
        except Exception:
            return args

    def json_args(self, tool: str, raw: str) -> str:
        try:
            args = json.loads(raw)
        except ValueError:
            return raw   # incomplete: leave the tokens in
        ready = self.args(tool, args)
        return raw if ready == args else json.dumps(ready, ensure_ascii=False)

    def answer(self, node: Any) -> Any:
        """A complete answer, or a complete piece of one, in any format."""
        if isinstance(node, list):
            return [self.answer(item) for item in node]
        if isinstance(node, str):
            return self.text(node)
        if not isinstance(node, dict):
            return node
        if node.get("type") in _SIGNED or node.get("encrypted_content"):
            return node   # signed: it must come back byte for byte
        out: Dict[str, Any] = {}
        tool = str(node.get("name") or "")
        for key, value in node.items():
            if key in PROTOCOL_KEYS and isinstance(value, str):
                out[key] = value
            elif key == "arguments" and isinstance(value, str):
                # Without a name there is no telling where the call goes.
                out[key] = self.json_args(tool, value) if tool else value
            elif key in ("input", "args", "arguments") and tool and isinstance(value, dict):
                out[key] = self.args(tool, value)
            elif key == "input" and tool and isinstance(value, str):
                # A free-form tool call: judged as a command, the strictest kind.
                out[key] = self.args(tool, {"command": value})["command"]
            else:
                out[key] = self.answer(value)
        return out


class Channel:
    """One stream of text inside an answer, where a token may span two chunks."""

    def __init__(self, restore: Callable[[str], str]) -> None:
        self._restore = restore
        self._held = ""

    def feed(self, text: str) -> str:
        text = self._held + text
        partial = _PARTIAL_RE.search(text)
        cut = partial.start() if partial else len(text)
        self._held = text[cut:]
        return self._restore(text[:cut]) if cut else ""

    def flush(self) -> str:
        text, self._held = self._held, ""
        return self._restore(text) if text else ""


def _tokens(text: str) -> "Counter[str]":
    return Counter(match.group() for match in TOKEN_RE.finditer(text))


class _Chains:
    """Tokens issued in the conversations that a provider keeps for the client.

    In memory only: after a restart the tokens of an old conversation stay
    tokens, which is the safe way to forget.
    """

    def __init__(self, limit: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._limit = limit
        self._issued: "OrderedDict[str, FrozenSet[str]]" = OrderedDict()

    def get(self, key: str) -> FrozenSet[str]:
        with self._lock:
            return self._issued.get(key, frozenset())

    def put(self, key: str, issued: FrozenSet[str]) -> None:
        with self._lock:
            self._issued[key] = self._issued.get(key, frozenset()) | issued
            self._issued.move_to_end(key)
            while len(self._issued) > self._limit:
                self._issued.popitem(last=False)


CHAINS = _Chains()

Event = Tuple[Optional[str], Dict[str, Any]]


class Stream:
    """Rewrites the events of a streamed answer, whatever the provider.

    Arguments of a tool call are held until they are complete, because where the
    call goes, and so whether it may have real values, depends on all of them.
    """

    def __init__(self, restorer: Restorer) -> None:
        self.restorer = restorer
        self._channels: Dict[Any, Channel] = {}
        self._waiting: Dict[Any, Event] = {}   # how to emit what a channel holds
        self._tools: Dict[Any, Dict[str, Any]] = {}
        self._sequence: Optional[int] = None

    def feed(self, name: Optional[str], data: Dict[str, Any]) -> Iterator[Event]:
        kind = str(data.get("type") or "")
        self.restorer.remember(data.get("response"))
        if "choices" in data:
            events = self._openai_chat(data)
        elif "candidates" in data:
            events = self._gemini(data)
        elif kind.startswith("response."):
            events = self._openai_responses(name, data, kind)
        else:
            events = self._anthropic(name, data, kind)
        for event_name, event in events:
            if "sequence_number" in data:   # we may have inserted some events
                self._sequence = (
                    data["sequence_number"] if self._sequence is None else self._sequence + 1
                )
                event = {**event, "sequence_number": self._sequence}
            yield event_name, event

    def end(self) -> Iterator[Event]:
        """Whatever is still held when the provider stops talking."""
        for key in list(self._waiting):
            yield from self._flush(key)

    # -- shared --------------------------------------------------------------

    def _text(self, key: Any, text: str, name: Optional[str], template: Callable[[str], dict]) -> str:
        channel = self._channels.setdefault(key, Channel(self.restorer.text))
        self._waiting[key] = (name, template)   # type: ignore[assignment]
        return channel.feed(text)

    def _flush(self, key: Any) -> Iterator[Event]:
        waiting = self._waiting.pop(key, None)
        rest = self._channels[key].flush() if waiting else ""
        if waiting and rest:
            name, template = waiting
            yield name, template(rest)   # type: ignore[operator]

    # -- Anthropic -----------------------------------------------------------

    def _anthropic(self, name: Optional[str], data: dict, kind: str) -> Iterator[Event]:
        index = data.get("index")
        if kind == "content_block_start":
            block = data.get("content_block") or {}
            if str(block.get("type", "")).endswith("tool_use"):
                self._tools[index] = {"name": block.get("name", ""), "raw": ""}
            yield name, data
        elif kind == "content_block_delta":
            delta = data.get("delta") or {}
            if delta.get("type") == "text_delta":
                def template(text: str) -> dict:
                    return {**data, "delta": {**delta, "text": text}}

                text = self._text(index, str(delta.get("text", "")), name, template)
                if text:
                    yield name, template(text)
            elif delta.get("type") == "input_json_delta" and index in self._tools:
                self._tools[index]["raw"] += str(delta.get("partial_json", ""))
            else:
                yield name, data   # thinking and its signature, citations
        elif kind == "content_block_stop":
            yield from self._flush(index)
            tool = self._tools.pop(index, None)
            if tool and tool["raw"]:
                yield "content_block_delta", {
                    "type": "content_block_delta", "index": index,
                    "delta": {"type": "input_json_delta",
                              "partial_json": self.restorer.json_args(tool["name"], tool["raw"])},
                }
            yield name, data
        else:
            yield name, data

    # -- OpenAI chat completions ---------------------------------------------

    def _openai_chat(self, data: dict) -> Iterator[Event]:
        before: List[Event] = []
        choices = []
        for choice in data["choices"] or []:
            number = choice.get("index", 0)
            delta = dict(choice.get("delta") or {})

            def around(new_delta: dict, choice: dict = choice) -> dict:
                rest = {k: v for k, v in data.items() if k != "usage"}
                return {**rest, "choices": [{**choice, "delta": new_delta, "finish_reason": None}]}

            for field in ("content", "refusal", "reasoning_content"):
                if isinstance(delta.get(field), str):
                    delta[field] = self._text(
                        (number, field), delta[field], None,
                        lambda text, field=field, around=around: around({field: text}),
                    )
            if delta.get("tool_calls"):
                calls = []
                for call in delta["tool_calls"]:
                    function = dict(call.get("function") or {})
                    slot = self._tools.setdefault(
                        (number, call.get("index", 0)), {"name": "", "raw": ""})
                    slot["name"] = function.get("name") or slot["name"]
                    slot["raw"] += function.get("arguments") or ""
                    slot["around"] = around
                    if function.get("name") or call.get("id"):
                        calls.append({**call, "function": {**function, "arguments": ""}})
                delta["tool_calls"] = calls
                if not calls:
                    del delta["tool_calls"]
            if choice.get("finish_reason"):
                for key in [key for key in self._waiting if key[0] == number]:
                    before.extend(self._flush(key))
                before.extend(self._chat_tools(number))
            if delta or choice.get("finish_reason") or not choice.get("delta"):
                choices.append({**choice, "delta": delta})
        yield from before
        if choices or not data["choices"]:
            yield None, {**data, "choices": choices}

    def _chat_tools(self, number: int) -> Iterator[Event]:
        for key in [key for key in self._tools if key[0] == number]:
            slot = self._tools.pop(key)
            arguments = self.restorer.json_args(slot["name"], slot["raw"])
            yield None, slot["around"]({
                "tool_calls": [{"index": key[1], "function": {"arguments": arguments}}]})

    # -- OpenAI responses ----------------------------------------------------

    def _openai_responses(self, name: Optional[str], data: dict, kind: str) -> Iterator[Event]:
        item = data.get("item_id") or data.get("output_index")
        if kind == "response.output_item.added":
            added = data.get("item") or {}
            self._tools[added.get("id") or data.get("output_index")] = {
                "name": added.get("name") or "", "raw": ""}
            yield name, data
        elif kind.endswith("_arguments.delta") or kind == "response.custom_tool_call_input.delta":
            self._tools.setdefault(item, {"name": "", "raw": ""})["delta"] = (name, data)
        elif kind.endswith(".delta") and isinstance(data.get("delta"), str):
            key = (item, kind, data.get("content_index"), data.get("summary_index"))

            def template(text: str) -> dict:
                return {**data, "delta": text}

            text = self._text(key, data["delta"], name, template)
            if text:
                yield name, template(text)
        elif kind.endswith("_arguments.done") or kind == "response.custom_tool_call_input.done":
            tool = self._tools.get(item) or {"name": ""}
            field = "arguments" if "arguments" in data else "input"
            called = {"name": data.get("name") or tool["name"], field: data.get(field, "")}
            whole = self.restorer.answer(called)[field] if called["name"] else called[field]
            if "delta" in tool:
                delta_name, delta = tool["delta"]
                yield delta_name, {**delta, "delta": whole}
            yield name, {**data, field: whole}
        else:
            if kind.endswith((".done", ".completed", ".incomplete", ".failed")):
                for key in [key for key in self._waiting
                            if data.get("item_id") in (None, key[0])]:
                    yield from self._flush(key)
            yield name, self.restorer.answer(data)

    # -- Gemini --------------------------------------------------------------

    def _gemini(self, data: dict) -> Iterator[Event]:
        candidates = []
        for candidate in data["candidates"] or []:
            number = candidate.get("index", 0)
            content = dict(candidate.get("content") or {})

            def around(part: dict, candidate: dict = candidate, content: dict = content) -> dict:
                rest = {k: v for k, v in candidate.items() if k != "finishReason"}
                return {"candidates": [{**rest, "content": {**content, "parts": [part]}}]}

            parts: List[dict] = []
            for part in content.get("parts") or []:
                if isinstance(part.get("text"), str):
                    key = (number, bool(part.get("thought")))
                    base = {k: v for k, v in part.items() if k not in ("text", "thoughtSignature")}
                    text = self._text(
                        key, part["text"], None,
                        lambda text, base=base, around=around: around({**base, "text": text}),
                    )
                    if text or "thoughtSignature" in part:
                        parts.append({**part, "text": text})
                else:
                    parts.append(self.restorer.answer(part))
            if candidate.get("finishReason"):
                for key in [key for key in self._waiting if key[0] == number]:
                    for _, event in self._flush(key):
                        parts.extend(event["candidates"][0]["content"]["parts"])
            if parts or candidate.get("finishReason") or not content.get("parts"):
                if "parts" in content:
                    content["parts"] = parts
                elif parts:
                    content = {**content, "parts": parts}
                candidates.append(
                    {**candidate, "content": content} if content else candidate)
        if candidates or not data["candidates"]:
            yield None, {**data, "candidates": candidates}


def rewrite_sse(lines: Iterable[bytes], stream: Stream) -> Iterator[bytes]:
    """Rewrite a server-sent event stream, one event at a time."""
    name: Optional[str] = None
    data: List[bytes] = []
    raw: List[bytes] = []

    def event() -> Iterator[bytes]:
        body = b"\n".join(data)
        try:
            parsed = json.loads(body) if body[:1] == b"{" else None
        except ValueError:
            parsed = None
        if parsed is None:
            if body == b"[DONE]":
                yield from _encode(stream.end())
            yield b"".join(raw) + b"\n"   # a comment, a ping, [DONE]
            return
        yield from _encode(stream.feed(name, parsed))

    for line in lines:
        stripped = line.rstrip(b"\r\n")
        if stripped:
            raw.append(stripped + b"\n")
            if stripped.startswith(b"event:"):
                name = stripped[6:].strip().decode("utf-8", "replace")
            elif stripped.startswith(b"data:"):
                data.append(stripped[5:].strip())
        elif raw:
            yield from event()
            name, data, raw = None, [], []
    if raw:
        yield from event()
    yield from _encode(stream.end())


def _encode(events: Iterable[Event]) -> Iterator[bytes]:
    for name, data in events:
        head = f"event: {name}\n" if name else ""
        yield f"{head}data: {json.dumps(data, ensure_ascii=False)}\n\n".encode("utf-8")


# ---------------------------------------------------------------------------
# The server
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Following a redirect would send the request, and its key, somewhere else."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class Refused(Exception):
    """The request was not sent. The message is safe to show."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


#: How Anthropic refuses reasoning whose earlier messages are not the same.
_CHANGED = b"bound to a different conversation"


def _without_reasoning(body: bytes) -> Optional[bytes]:
    """The request without its signed reasoning, the documented way to go on.

    Needed when a conversation began without the guard: its history is masked
    now and was not then. The model reads everything but its own old thoughts.
    """
    request = json.loads(body)
    messages = []
    for message in request.get("messages") or ():
        content = message.get("content")
        if isinstance(content, list):
            content = [block for block in content if not isinstance(block, dict)
                       or block.get("type") not in ("thinking", "redacted_thinking")]
            if not content:
                continue
            message = {**message, "content": content}
        messages.append(message)
    if messages == request.get("messages"):
        return None
    return json.dumps({**request, "messages": messages}, ensure_ascii=False).encode("utf-8")


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    upstream: Optional[str] = None
    redactor: Optional[Redactor] = None
    opener = urllib.request.build_opener(_NoRedirect)

    def log_message(self, *_args: Any) -> None:
        """Say nothing: even a path can hold a value or a key."""

    def do_GET(self) -> None:
        self._relay()

    do_POST = do_PUT = do_PATCH = do_DELETE = do_GET

    def _relay(self) -> None:
        self._started = False
        try:
            self._forward()
        except Refused as refusal:
            self._refuse(refusal.status, str(refusal))
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True   # the client went away
        except urllib.error.URLError:
            self._refuse(502, "the provider could not be reached")
        except Exception as exc:
            self._refuse(500, f"internal error ({type(exc).__name__}), nothing was sent on")

    def _refuse(self, status: int, message: str) -> None:
        self.close_connection = True
        if self._started:
            return   # too late for a status; the cut stream is the signal
        body = json.dumps(
            {"type": "error", "error": {"type": "pii_redact", "message": f"pii-redact: {message}"}}
        ).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            body = b""
            while size := int(self.rfile.readline().split(b";")[0], 16):
                body += self.rfile.read(size)
                self.rfile.readline()
                if len(body) > MAX_BODY:
                    raise Refused(413, "the request is too large to be checked")
            while self.rfile.readline().strip():
                pass
        else:
            size = int(self.headers.get("Content-Length") or 0)
            if size > MAX_BODY:
                raise Refused(413, "the request is too large to be checked")
            body = self.rfile.read(size)
        encoding = self.headers.get("Content-Encoding", "identity").lower()
        if encoding == "gzip":
            body = gzip.decompress(body)
        elif encoding != "identity":
            raise Refused(415, f"a request compressed with {encoding[:10]} cannot be checked")
        return body

    def _guard(self, body: bytes, red: Redactor) -> Tuple[bytes, Restorer]:
        if not body:
            return body, Restorer(red)
        try:
            request = loads_strict(body)
        except ValueError:   # not JSON, or a key written twice: which one counts?
            request = None
        if not isinstance(request, dict):
            raise Refused(415, "only well-formed JSON requests can be checked; this one was not sent")
        safe, count = redact_request(red, request, SESSION)
        sent = json.dumps(safe, ensure_ascii=False)
        # What redaction added, as opposed to what the request already said.
        issued = set(_tokens(sent) - _tokens(json.dumps(request, ensure_ascii=False)))
        conversation = request.get("conversation")
        if isinstance(conversation, dict):
            conversation = conversation.get("id")
        if conversation:
            CHAINS.put(str(conversation), frozenset(issued))
        for key in (conversation, request.get("previous_response_id")):
            if key:
                issued |= CHAINS.get(str(key))
        return (sent.encode("utf-8") if count else body), Restorer(red, issued)

    def _forward(self) -> None:
        # A web page can make a browser call 127.0.0.1 under a name of its own.
        host = self.headers.get("Host", "").rsplit(":", 1)[0]
        if host not in _LOCAL_HOSTS:
            raise Refused(403, "only local clients are served")
        red = self.redactor or get_redactor()
        body, restorer = self._guard(self._read_body(), red)
        base = (self.upstream or upstream_for(self.path)).rstrip("/")
        headers = {k: v for k, v in self.headers.items() if k.lower() not in _HOP_BY_HOP}
        headers["Accept-Encoding"] = "identity"
        request = urllib.request.Request(
            base + self.path, data=body or None, headers=headers, method=self.command)
        try:
            response = self.opener.open(request, timeout=TIMEOUT)
        except urllib.error.HTTPError as error:
            response = error   # an answer like any other: a quota, a bad key
            if error.code == 400:
                refusal = error.read()
                shorter = _without_reasoning(body) if _CHANGED in refusal else None
                if shorter is None:
                    self._answer(error, restorer, refusal)
                    return
                error.close()
                request.data = shorter
                request.remove_header("Content-length")
                try:
                    response = self.opener.open(request, timeout=TIMEOUT)
                except urllib.error.HTTPError as again:
                    response = again
        with response:
            self._answer(response, restorer)

    def _answer(self, response: Any, restorer: Restorer, read: Optional[bytes] = None) -> None:
        kind = response.headers.get("Content-Type", "")
        streamed = "text/event-stream" in kind
        if read is not None:
            streamed = False
        body = b"" if streamed else response.read() if read is None else read
        if "json" in kind and body:
            body = self._restore_json(body, restorer)
        self.send_response(response.status)
        for key, value in response.headers.items():
            if key.lower() not in _HOP_BY_HOP:
                self.send_header(key, value)
        self.send_header(*(("Transfer-Encoding", "chunked") if streamed
                           else ("Content-Length", str(len(body)))))
        self.end_headers()
        self._started = True
        if not streamed:
            self.wfile.write(body)
            return
        for piece in rewrite_sse(response, Stream(restorer)):
            self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
            self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")

    @staticmethod
    def _restore_json(body: bytes, restorer: Restorer) -> bytes:
        try:
            answer = json.loads(body)
        except ValueError:
            return body
        if isinstance(answer, list) and any("candidates" in item for item in answer
                                            if isinstance(item, dict)):
            stream = Stream(restorer)   # Gemini streams a JSON array without alt=sse
            restored: Any = [event for item in answer for _, event in stream.feed(None, item)]
            restored += [event for _, event in stream.end()]
        else:
            restorer.remember(answer)
            restored = restorer.answer(answer)
        return body if restored == answer else json.dumps(restored, ensure_ascii=False).encode()


def make_server(
    port: int = DEFAULT_PORT, upstream: Optional[str] = None, redactor: Optional[Redactor] = None
) -> ThreadingHTTPServer:
    """A server on 127.0.0.1, and nowhere else: whoever reaches it reads values."""
    handler = type("Handler", (ProxyHandler,), {"upstream": upstream, "redactor": redactor})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.daemon_threads = True
    return server
