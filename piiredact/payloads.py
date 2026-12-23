"""Provider-payload surgery — the last-mile guarantee.

Redacting tool results covers the main leak path, but not all of it: the user
can paste an IBAN into the chat, a memory plugin can inject a recalled note, a
system prompt can carry a profile. The only place where *everything* destined
for the model converges is the provider request itself, so that is where the
final pass runs.

Three rules govern this module:

* **Everything is content unless it is known to be protocol.** The reverse — a
  list of fields known to hold text — leaks every time a provider adds one.
* **Protocol stays byte-identical.** Correlation ids, tool schemas, signed
  reasoning and base64 media are never rewritten.
* **Deterministic output.** The same conversation must serialise to the same
  bytes on every call, otherwise the provider's prompt cache misses on every
  turn and the user pays for it twice (latency and tokens). Token allocation is
  content-addressed precisely so this holds.

The walk does not depend on a provider: OpenAI chat and responses, Anthropic
messages and Gemini contents all come out of the same code.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional, Tuple

from .redactor import WITHHELD

logger = logging.getLogger(__name__)

_REMOTE_RE = re.compile(r"(?<![\w-])(?:ssh|scp|sftp|rsync|git)(?![\w-])")

#: Top-level request keys that are configuration, not conversation.
FROZEN_KEYS = frozenset(
    {
        "tools",
        "tool_choice",
        "toolConfig",
        "tool_config",
        "functions",
        "function_call",
        "response_format",
        "generationConfig",
        "generation_config",
        "safetySettings",
        "extra_headers",
        "model",
        "stop",
        "stop_sequences",
        "include",
        "betas",
        "service_tier",
    }
)

#: Keys that hold protocol values wherever they appear inside a message.
PROTOCOL_KEYS = frozenset(
    {
        "id",
        "call_id",
        "tool_call_id",
        "tool_use_id",
        "item_id",
        "file_id",
        "previous_response_id",
        "container_id",
        "type",
        "role",
        "name",
        "model",
        "status",
        "phase",
        "signature",
        "thoughtSignature",
        "thought_signature",
        "encrypted_content",
        "encrypted_index",
        "cache_control",
        "media_type",
        "mime_type",
        "mimeType",
        "format",
        "detail",
    }
)

#: Blocks the provider signs or encrypts: a changed byte is a rejected request.
#: The model wrote them from text that was already tokenised.
_SIGNED_BLOCKS = frozenset({"thinking", "redacted_thinking"})

#: ``block type -> key`` holding free-form tool data, where nothing is protocol:
#: a "name" in there is a person's, not a function's.
_DATA_KEYS = frozenset({"input", "args", "arguments", "response", "structuredContent"})
_CALL_TYPES = frozenset({"tool_use", "server_tool_use", "mcp_tool_use"})


def withhold(value: Any) -> Any:
    """Same shape as *value*, with every piece of content replaced by a notice."""
    if isinstance(value, str):
        return WITHHELD
    if isinstance(value, dict):
        return {
            key: item if key in PROTOCOL_KEYS and isinstance(item, str) else withhold(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [withhold(item) for item in value]
    if isinstance(value, bool) or value is None:
        return value
    return 0


def redact_request(
    redactor: Any, request: Dict[str, Any], session: Optional[str] = None
) -> Tuple[Dict[str, Any], int]:
    """Return ``(new_request, span_count)`` with every text field redacted.

    The input dict is not mutated; the host decides whether to adopt the copy.
    A field that cannot be checked is withheld, never sent as it was.
    """
    if not isinstance(request, dict):
        return request, 0
    walker = _Walker(redactor, session)
    out = {
        key: value if key in FROZEN_KEYS else walker.node(value)
        for key, value in request.items()
    }
    return (out, walker.count) if walker.count else (request, 0)


class _Walker:
    def __init__(self, redactor: Any, session: Optional[str]) -> None:
        self.redactor = redactor
        self.session = session
        self.count = 0

    def node(self, node: Any) -> Any:
        if isinstance(node, str):
            return self.data(node)
        if isinstance(node, list):
            return [self.node(item) for item in node]
        if not isinstance(node, dict):
            return node
        kind = node.get("type")
        if kind in _SIGNED_BLOCKS or node.get("encrypted_content"):
            return node
        out: Dict[str, Any] = {}
        for key, value in node.items():
            if key in PROTOCOL_KEYS and not isinstance(value, (dict, list)):
                out[key] = value
            elif key == "data" and _is_media(node):
                out[key] = value
            elif key in _DATA_KEYS and (kind in _CALL_TYPES or key != "input"):
                out[key] = self.data(value)
            else:
                out[key] = self.node(value)
        return out

    def data(self, value: Any) -> Any:
        """Redact a value in which every string, key and number is content."""
        if isinstance(value, str) and value[:5] == "data:" and ";base64," in value[:100]:
            return value
        try:
            new_value, count = self.redactor.redact_obj(value, session=self.session)
        except Exception as exc:
            logger.warning("pii-redact: field withheld: %s", type(exc).__name__)
            self.count += 1
            return withhold(value)
        self.count += count
        return new_value


def _is_media(node: Dict[str, Any]) -> bool:
    """True for a base64 blob: an image, a sound, a PDF — but not plain text."""
    if node.get("type") == "text":
        return False
    return any(key in node for key in ("media_type", "mime_type", "mimeType", "format"))


def restore_args(redactor: Any, args: Any, session: Optional[str] = None) -> Tuple[Any, bool]:
    """De-pseudonymise tool arguments. Returns ``(new_args, changed)``.

    Every field is eligible: only an exact token is ever replaced, and no
    correlation id looks like one.
    """
    restored = redactor.restore_obj(args, session)
    return restored, restored != args


def redact_egress_args(
    redactor: Any, args: Any, session: Optional[str] = None
) -> Tuple[Any, int]:
    """Tokenise the arguments of a call that leaves the machine.

    Shell commands keep the e-mail-shaped ``user@host`` that ssh, git and rsync
    use as an address, because rewriting it can only break the command.
    """
    from .policy import commands_in

    if commands_in(args) and _REMOTE_RE.search(commands_in(args)):
        return args, 0
    try:
        return redactor.redact_obj(args, session=session)
    except Exception as exc:
        logger.warning("pii-redact: arguments withheld: %s", type(exc).__name__)
        return withhold(args), 1


def contains_token(redactor: Any, value: Any) -> bool:
    """True when *value* still holds a token that maps to a real value."""
    from .rules import TOKEN_RE

    if isinstance(value, str):
        return any(
            redactor.vault.value_for(match.group(0)) is not None
            for match in TOKEN_RE.finditer(value)
        )
    if isinstance(value, dict):
        return any(contains_token(redactor, item) for item in value.values())
    if isinstance(value, list):
        return any(contains_token(redactor, item) for item in value)
    return False
