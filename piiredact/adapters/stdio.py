"""Line-delimited JSON adapter — the universal integration path.

One JSON object per line in, one per line out. No framing, no dependencies, no
assumptions about the host: OpenCode, Codex, an editor extension or a shell
script can all drive the engine through this.

Request::

    {"op": "redact",  "text": "IBAN FR76 ..."}
    {"op": "restore", "text": "écris à [EMAIL_0001]"}
    {"op": "redact_args", "tool": "web_search", "args": {...}}
    {"op": "restore_args", "tool": "write_file", "args": {...}}
    {"op": "call", "tool": "bash", "args": {...}, "cwd": "/project"}
    {"op": "learn", "type": "PERSON", "value": "Amélie"}
    {"op": "redact_request", "request": {"messages": [...]}}
    {"op": "status"}

Add ``"session": "<conversation id>"`` to any request to limit what can be
restored to the values that conversation was shown.

``call`` is ``restore_args`` plus a verdict: ``decision`` is "allow", "ask" (the
call would send a file that holds personal data) or "deny", with a ``reason``.
``redact_request`` with ``"values": true`` also answers with the real value of
each token in the request, for a host that shows them on the user's screen.

Response::

    {"ok": true, "text": "IBAN [IBAN_0001]", "counts": {"IBAN": 1}, "ms": 1.2}
    {"ok": false, "error": "unknown op"}

Keeping one process warm amortises interpreter startup and keeps the vault,
the compiled rules and the gazetteer in memory — which is the difference
between a ~1 ms call and a ~50 ms one.

An error answer names the kind of error and nothing else: exception messages can
quote the input. A host must treat ``"ok": false`` as "do not send".
"""

from __future__ import annotations

import json
import sys
import time
from typing import Any, Dict, IO, Optional

from .. import get_redactor
from ..payloads import prepare_args, redact_request
from ..rules import TOKEN_RE
from .calls import judge


def handle_request(request: Dict[str, Any]) -> Dict[str, Any]:
    """Execute one request object and return the response object."""
    op = str(request.get("op") or "").strip().lower()
    red = get_redactor()
    session = str(request.get("session") or "") or None
    started = time.perf_counter()

    if op == "redact":
        result = red.redact(str(request.get("text") or ""), session=session)
        return {
            "ok": True,
            "text": result.text,
            "counts": result.counts(),
            "truncated": result.truncated,
            "ms": round(result.elapsed_ms, 3),
        }

    if op == "restore":
        text = red.restore(str(request.get("text") or ""), session)
        return {"ok": True, "text": text, "ms": _ms(started)}

    if op == "redact_args":
        new_args, count = red.redact_obj(request.get("args") or {}, session=session)
        return {"ok": True, "args": new_args, "count": count, "ms": _ms(started)}

    if op == "redact_request":
        new_request, count = redact_request(red, request.get("request") or {}, session)
        response = {"ok": True, "request": new_request, "count": count}
        if request.get("values"):
            shown = {match.group() for match in TOKEN_RE.finditer(json.dumps(new_request))}
            real = {token: red.restore(token, session) for token in shown}
            response["values"] = {token: value for token, value in real.items() if value != token}
        return {**response, "ms": _ms(started)}

    if op == "restore_args":
        new_args, changed, egress = prepare_args(
            red, str(request.get("tool") or ""), request.get("args") or {}, session
        )
        response = {"ok": True, "args": new_args, "changed": changed, "ms": _ms(started)}
        if egress:
            response["reason"] = "egress tool — arguments intentionally left tokenised"
        return response

    if op == "call":
        args = request.get("args") or {}
        call = judge(red, str(request.get("tool") or ""), args, session, request.get("cwd"))
        return {"ok": True, **call._asdict(), "ms": _ms(started)}

    if op == "learn":
        token = red.learn(
            str(request.get("type") or "PERSON").upper(),
            str(request.get("value") or ""),
        )
        return {"ok": True, "token": token, "ms": _ms(started)}

    if op == "status":
        settings = red.settings
        return {
            "ok": True,
            "enabled": settings.enabled,
            "profile": settings.profile,
            "types": sorted(settings.types),
            "mappings": red.vault.count(),
            "ms": _ms(started),
        }

    return {"ok": False, "error": "unknown op"}


def _ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 3)


def serve(stream_in: Optional[IO[str]] = None, stream_out: Optional[IO[str]] = None) -> None:
    """Read requests until EOF. Malformed lines answer with an error, not a crash."""
    source = stream_in if stream_in is not None else sys.stdin
    sink = stream_out if stream_out is not None else sys.stdout
    for line in source:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError as exc:
            response: Dict[str, Any] = {"ok": False, "error": f"invalid JSON at column {exc.colno}"}
        except RecursionError:
            response = {"ok": False, "error": "RecursionError"}
        else:
            try:
                response = handle_request(request)
            except Exception as exc:  # never let one bad request kill the server
                response = {"ok": False, "error": type(exc).__name__}
        sink.write(json.dumps(response, ensure_ascii=False) + "\n")
        sink.flush()
