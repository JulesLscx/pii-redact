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
* **History never changes.** A message that the model has answered is sent again
  byte for byte, even when a value in it is only recognised later: the provider
  has read it already. Changing it would protect nothing, miss the prompt cache,
  and make providers that sign their reasoning refuse the conversation.

The walk does not depend on a provider: OpenAI chat and responses, Anthropic
messages and Gemini contents all come out of the same code.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections import Counter
from typing import Any, Callable, Dict, List, Optional, Tuple

from .decode import is_opaque
from .policy import is_command_key, should_restore_args
from .redactor import WITHHELD, Marks, marking

logger = logging.getLogger(__name__)

#: ``user@host`` where a remote program expects an address: the destination of
#: ssh/sftp, and ``user@host:path`` for the programs that copy. Anything else
#: that looks like an e-mail in the same command is content.
_ADDRESS = r"[\w.+\-]+@[\w.\-]+"
_REMOTE_RE = re.compile(
    rf"(?<![\w\-/.])(?:ssh|sftp)(?:\s+-\w+(?:\s+[^\s@\-][^\s@]*)?)*\s+({_ADDRESS})(?=[\s:]|$)"
    rf"|(?<![\w\-/.])(?:scp|rsync|git)\s[^|;&\n]*"
)
_COPY_ADDRESS_RE = re.compile(rf"(?<=\s){_ADDRESS}(?=:)")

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


def withhold(value: Any, data: bool = False) -> Any:
    """Same shape as *value*, with every piece of content replaced by a notice.

    With ``data=True`` nothing but a block's ``type`` is trusted to be protocol:
    the ``name`` in a tool's output is as likely a person's as a function's.
    """
    kept = ("type",) if data else PROTOCOL_KEYS
    if isinstance(value, str):
        return WITHHELD
    if isinstance(value, dict):
        out: Dict[Any, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if data and isinstance(key, str) and not key.isidentifier():
                key = f"withheld_{index}"   # a key can be a value too
            if key in kept and isinstance(item, str) and len(item) < 64:
                out[key] = item
            else:
                out[key] = withhold(item, data)
        return out
    if isinstance(value, (list, tuple)):
        return [withhold(item, data) for item in value]
    if isinstance(value, bool) or value is None:
        return value
    return 0


def withhold_request(request: Dict[str, Any]) -> Dict[str, Any]:
    """A provider request with its configuration intact and no conversation."""
    return {
        key: value if key in FROZEN_KEYS else withhold(value)
        for key, value in request.items()
    }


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
    out = _same_as_before(walker, request)
    return (out, walker.count) if walker.count else (request, 0)


#: The conversation, as the providers call it.
_TURNS = ("messages", "input", "contents")
_CACHE_MARK_RE = re.compile(r', "cache_control": (?:\{[^{}]*\}|null)')


def _from_model(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    kind = str(item.get("type") or "")
    return item.get("role") in ("assistant", "model") or kind == "reasoning" or kind.endswith("_call")


def _same_as_before(walker: "_Walker", request: Dict[str, Any]) -> Dict[str, Any]:
    """Redact *request*, replaying each part that the model already answered to.

    A part is recognised by the session, the first message, its own content, and
    how many times that content came before. What follows the last answer is
    always checked afresh.
    """
    parts: List[Tuple[Any, Any, Any]] = []   # (key, index or None, value)
    answered = -1
    for key, value in request.items():
        if key in FROZEN_KEYS or not isinstance(value, (str, list, dict)):
            continue
        if key in _TURNS and isinstance(value, list):
            parts += [(key, index, item) for index, item in enumerate(value)]
            answered = max([answered, *(i for i, item in enumerate(value) if _from_model(item))])
        else:
            parts.append((key, None, value))
    written = [_CACHE_MARK_RE.sub("", json.dumps(value, ensure_ascii=False)) for _, _, value in parts]
    first = next((text for (_, index, _), text in zip(parts, written) if index == 0), "")
    start = hashlib.blake2b(f"{walker.session}\0{first}".encode("utf-8", "replace"), digest_size=16)
    seen: Counter = Counter()
    names: List[bytes] = []
    for (key, index, _), text in zip(parts, written):
        name = start.copy()
        where = "" if index is not None else key
        name.update(f"\0{where}\0{seen[where, text]}\0{text}".encode("utf-8", "replace"))
        seen[where, text] += 1
        names.append(name.digest())
    vault = walker.redactor.vault
    old = [answered >= 0 and (index is None or index <= answered) for _, index, _ in parts]
    recorded = vault.sent([name for name, is_old in zip(names, old) if is_old])

    # What the end of a request reveals can be in its beginning: check it again.
    for _ in range(2):
        generation = vault.generation
        walker.count = 0
        done: List[Any] = []
        fresh: Dict[bytes, str] = {}
        for (_, _, value), name, is_old in zip(parts, names, old):
            known = recorded.get(name) if is_old else None
            walker.failed = False
            with marking(Marks(known)) as marks:
                done.append(walker.node(value))
            if known is None and marks.complete and not walker.failed:
                fresh[name] = marks.dump()
        if vault.generation == generation:
            break
    vault.remember_sent(fresh)

    out = dict(request)
    for (key, index, _), value in zip(parts, done):
        if index is None:
            out[key] = value
        else:
            if index == 0:
                out[key] = []
            out[key].append(value)
    return out


_NO_BRACKETS = str.maketrans("", "", "[]")


class _Walker:
    def __init__(self, redactor: Any, session: Optional[str]) -> None:
        self.redactor = redactor
        self.session = session
        self.count = 0
        self.failed = False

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
            if key == "name" and "role" in node and isinstance(value, str):
                # Who is speaking. Providers accept no brackets in there.
                out[key] = str(self.data(value)).translate(_NO_BRACKETS)
            elif key in PROTOCOL_KEYS and not isinstance(value, (dict, list)):
                out[key] = value
            elif key == "data" and _is_media(node) and is_opaque(value):
                out[key] = value
            elif key in _DATA_KEYS and (kind in _CALL_TYPES or key != "input"):
                out[key] = self.data(value)
            else:
                out[key] = self.node(value)
        return out

    def data(self, value: Any) -> Any:
        """Redact a value in which every string, key and number is content."""
        if isinstance(value, str) and value[:5] == "data:" and is_opaque(value):
            return value
        try:
            new_value, count = self.redactor.redact_obj(value, session=self.session)
        except Exception as exc:
            logger.warning("pii-redact: field withheld: %s", type(exc).__name__)
            self.count += 1
            self.failed = True
            return withhold(value, data=True)
        self.count += count
        return new_value


def _is_media(node: Dict[str, Any]) -> bool:
    """True for a base64 blob: an image, a sound, a PDF — but not plain text."""
    if node.get("type") == "text":
        return False
    return any(key in node for key in ("media_type", "mime_type", "mimeType", "format"))


#: ``(token, value) -> may it be restored here?``
Accept = Callable[[str, str], bool]


def restore_args(
    redactor: Any, args: Any, session: Optional[str] = None, accept: Optional[Accept] = None
) -> Tuple[Any, bool]:
    """De-pseudonymise tool arguments. Returns ``(new_args, changed)``.

    Every field is eligible: only an exact token is ever replaced, and no
    correlation id looks like one. Inside a command or a script, a value that a
    shell would interpret stays a token: the value comes from a document, and a
    document must not get to run ``$(...)`` through the agent.
    """

    def inert(token: str, value: str) -> bool:
        return _SHELL_ACTIVE_RE.search(value) is None and (accept is None or accept(token, value))

    if not isinstance(args, dict):
        restored = redactor.restore_obj(args, session, accept)
    else:
        restored = {
            key: redactor.restore_obj(value, session, inert if is_command_key(key) else accept)
            for key, value in args.items()
        }
    return restored, restored != args


_SHELL_ACTIVE_RE = re.compile(r"[`$\\;&|<>\"\n\r]")


def redact_egress_args(
    redactor: Any, args: Any, session: Optional[str] = None
) -> Tuple[Any, int]:
    """Tokenise the arguments of a call that leaves the machine.

    The one exception is the ``user@host`` that ssh, scp, rsync and git take as
    an address: rewriting it can only break the command. Everything else in the
    same command is checked.
    """
    try:
        if not isinstance(args, dict):
            return redactor.redact_obj(args, session=session)
        out: Dict[Any, Any] = {}
        count = 0
        for key, value in args.items():
            if is_command_key(key) and isinstance(value, str):
                out[key], n = _redact_command(redactor, value, session)
            else:
                pair, n = redactor.redact_obj({key: value}, session=session)
                out.update(pair)
            count += n
        return out, count
    except Exception as exc:
        logger.warning("pii-redact: arguments withheld: %s", type(exc).__name__)
        return withhold(args, data=True), 1


def _redact_command(redactor: Any, command: str, session: Optional[str]) -> Tuple[str, int]:
    spared: List[str] = []

    def hide(match: "re.Match[str]") -> str:
        if match.group(1) is None:   # scp/rsync/git: every ``user@host:path``
            return _COPY_ADDRESS_RE.sub(_hide_one, match.group())
        return match.group()[: match.start(1) - match.start()] + _mark(match.group(1))

    def _hide_one(match: "re.Match[str]") -> str:
        return _mark(match.group())

    def _mark(address: str) -> str:
        spared.append(address)
        # Private-use characters: no rule and no known value can match them.
        return f"\ue000{chr(0xE100 + len(spared) - 1)}\ue001"

    hidden = command
    if "@" in command and not re.search("[\ue000-\uf8ff]", command):
        hidden = _REMOTE_RE.sub(hide, command)
    result = redactor.redact(hidden, session=session)
    text = result.text
    for index, address in enumerate(spared):
        text = text.replace(f"\ue000{chr(0xE100 + index)}\ue001", address)
    return text, len(result.spans) + int(result.truncated)


def prepare_args(
    redactor: Any,
    tool: str,
    args: Any,
    session: Optional[str] = None,
    accept: Optional[Accept] = None,
) -> Tuple[Any, bool, bool]:
    """What *tool* should really be called with: ``(args, changed, egress)``.

    The single decision every adapter shares. Local tools get real values;
    calls that leave the machine keep their tokens, and any real value that is
    in there anyway is tokenised.
    """
    settings = redactor.settings
    scope = (settings.egress_extra, settings.local_extra)
    if should_restore_args(tool, *scope, args=args):
        if not settings.restore_tool_args:
            return args, False, False
        restored, changed = restore_args(redactor, args, session, accept)
        # Judge the command again now that its values are visible: a token may
        # have been hiding a URL.
        if not changed or should_restore_args(tool, *scope, args=restored):
            return restored, changed, False
    safe, count = redact_egress_args(redactor, args, session)
    return safe, count > 0, True


def contains_token(redactor: Any, value: Any) -> bool:
    """True when *value* still holds a token that maps to a real value."""
    from .rules import TOKEN_RE

    if isinstance(value, str):
        return any(
            redactor.vault.value_for(match.group(0)) is not None
            for match in TOKEN_RE.finditer(value)
        )
    if isinstance(value, dict):
        return any(contains_token(redactor, item) for item in (*value, *value.values()))
    if isinstance(value, list):
        return any(contains_token(redactor, item) for item in value)
    return False
