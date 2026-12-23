# Add a connector

This document explains how to wire `pii-redact` into a host that is not yet
supported. It targets people writing a new adapter, not people changing the
core engine. That separation is intentional: **connectors must not contain
detection logic**.

## 1. Minimal contract

The core intentionally exposes two entry points:

```python
from piiredact import redact, restore

result = redact(text)   # -> RedactionResult: .text, .counts(), .truncated, .elapsed_ms
real   = restore(text)  # -> str
```

Writing a connector means answering only two questions:

| Question | Required answer |
|---|---|
| **Where does text leave the machine?** | Run that path through `redact()` before sending. |
| **Where does text come back to the user or a local tool?** | Run that path through `restore()` before rendering/executing. |

Everything else (SQLite vault, compiled rules, literal directory, hash cache)
lives behind `get_redactor()`. A connector should call
`piiredact.redact` / `piiredact.restore`, or `get_redactor()` only when it
needs lower-level methods (`redact_obj`, `redact_payload`, `restore_obj`,
`learn`).

> Practical consequence: keep the process warm. Spawning `python -m piiredact
> redact` per event pays interpreter startup every time.

## 2. Which connector to build

- If the host can load Python and provides callbacks/hooks: build a dedicated
  in-process adapter (model: `piiredact/adapters/hermes.py`).
- If the host can spawn a subprocess: reuse
  `piiredact/adapters/stdio.py` (`python3 -m piiredact serve`).
- If the host lets you change its base URL: you need no connector, use the proxy
  (`piiredact proxy`, `piiredact/adapters/proxy.py`).
- If the host only speaks HTTP: wrap the stdio request handler (see below).
- If you only want clean logs: `piiredact/logfilter.py` or `piiredact filter`.
- If you only want observability and no interception: model
  `piiredact/adapters/telemetry.py`.

- If the host runs a command per event: model `piiredact/adapters/codex.py` or
  `antigravity.py`. `adapters/calls.py` decides about a tool call for all of them.
- If the host loads TypeScript: model `piiredact/hosts/pi.ts`, which keeps one
  `piiredact serve` open and uses its `redact_request` and `call` operations.

Then read what the host does when a hook crashes, and whether *every* request
passes through it: pi sends the original request if an extension throws, and
writes its summaries outside the request hook. `scripts/check_hosts.py` is the
test to extend: it runs the real program against a fake model.

## 3. Common integration cases

### (a) Outbound-only redaction

```python
from piiredact import redact


def on_outbound(text: str) -> str:
    return redact(text).text
```

If content is JSON, prefer `get_redactor().redact_payload(payload)` so JSON
structure stays valid.

If you process a full provider payload (messages, tools, correlation IDs), use
`piiredact.payloads.redact_request()` instead of custom traversal.

### (b) Closed loop (redact + restore)

```python
from piiredact import redact, restore


def ask(model, question: str, document: str) -> str:
    reply = model(redact(document).text, redact(question).text)
    return restore(reply)
```

Core guarantees that make this safe:

- **Idempotence**: `redact(redact(x)) == redact(x)`
- **Unknown token passthrough**: `restore()` leaves unknown tokens unchanged

### (c) Restoring local tool arguments

Do not re-implement policy; one call decides and applies it:

```python
from piiredact.payloads import prepare_args

args, changed, egress = prepare_args(get_redactor(), tool_name, args, session)
```

- Local tools: real values are restored before execution.
- Everything else (web, MCP, subagents, any tool or shell program that is not
  known to be local): tokens stay, and real values the arguments contain are
  tokenised. If your host names its file tools in its own way, add them to
  `LOCAL_TOOLS` in `policy.py`; until then they work on tokens.

### (d) Several conversations in one process

Pass the host's conversation id everywhere: `redact(text, session=sid)`,
`restore(text, session=sid)`. A token then restores only where it was shown.
Without an id, any caller can restore any token.

## 4. Pitfalls

- **Never postpone restoration on critical inbound paths.**
- **Use asymmetric fail-safe behavior**:
  - Outbound (`redact`) error: never let clear text pass. `payloads.withhold()`
    replaces the content and keeps its shape. Find out what your host does when
    a callback fails or returns nothing: most of them use the original text.
  - Inbound (`restore`) error: token can remain as inert marker.
- **Respect `PII_REDACT_BLOCK`** via `settings.block`; do not invent custom
  blocking policy.
- **Do not break prompt caching**: outbound payload bytes must be deterministic
  for identical history.
- **Do not add rule ordering in adapters**: priorities and overlap resolution
  already exist in the core.
- **Never log values**: only counters/sizes/timings, and the *type* of an
  exception, never its message.
- **Never expose vault reads to the agent**.

## 5. HTTP server variant

For HTTP-only hosts, wrap `piiredact.adapters.stdio.handle_request()` and keep
transport concerns isolated from core logic.

Always bind to `127.0.0.1`, not `0.0.0.0`, unless you add proper
authentication/authorization and treat the service as sensitive as the vault.

## 6. Reference connector: telemetry

`piiredact/adapters/telemetry.py` is the reference for outbound observability.
It emits only safe metrics fields (counts, sizes, timings, booleans), never raw
text, spans, or token values.

Available sinks:

- `JsonLinesSink(stream)`
- `MemorySink()`
- `HttpSink(url, batch_size=..., transport=...)`

A failed telemetry batch is dropped by design to preserve agent latency and
memory bounds.

## 7. Completion checklist

- [ ] All outbound paths pass through `redact()`.
- [ ] All inbound render/execute paths pass through `restore()`.
- [ ] Tool arguments go through `prepare_args()`.
- [ ] The host's conversation id is passed as `session`.
- [ ] Outbound failures are fail-safe (no clear-text leakage).
- [ ] `settings.block` is honored.
- [ ] Output is deterministic for identical history.
- [ ] Logs contain counters only.
- [ ] A leak test replays `tests/fixtures.py::ALL_FIXTURES` through the connector
      and asserts no declared secret survives.
