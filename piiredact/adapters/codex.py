"""Codex CLI adapter: the hooks of ``~/.codex/hooks.json``.

The events look like Claude Code's; what may be answered differs.

* A hook cannot ask the user, so a file with personal data goes with a warning,
  or is refused in block mode.
* A tool's output is replaced by ending its normal processing with the masked
  text as the reason. Codex shortens such texts above about 2,500 tokens and
  tells the model where the rest is: a file that holds the masked text.
* Nothing rewrites the prompt or the text on the user's screen. With an API key,
  the proxy (:mod:`.proxy`) does both.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Tuple

from .. import get_redactor
from ..policy import should_restore_args
from ..redactor import WITHHELD
from .calls import DENY_UNCHECKED, judge

_PROMPT_WARNING = (
    "pii-redact: personal data was detected in this message. Codex does not "
    "allow a hook to rewrite the prompt, so it was sent as typed."
)
_PROMPT_UNCHECKED = (
    "pii-redact: this message could not be checked for personal data, so it was "
    "not sent. Run `piiredact doctor` to see why."
)


def run(raw: str) -> Tuple[str, int]:
    """Answer one hook call: ``(stdout, exit code)``. Never raises."""
    try:
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise ValueError("not an object")
    except (ValueError, RecursionError):
        return "", 2   # refuses a call or a prompt, and replaces an output
    try:
        answer = handle_event(event)
    except Exception:
        answer = _fail_closed(event)
    return json.dumps(answer, ensure_ascii=False), 0


def handle_event(event: Dict[str, Any]) -> Dict[str, Any]:
    red = get_redactor()
    if not red.settings.enabled:
        return {}
    name = event.get("hook_event_name")
    session = str(event.get("session_id") or "") or None

    if name == "PreToolUse":
        args = event.get("tool_input")
        if not isinstance(args, dict):
            return {}
        call = judge(red, str(event.get("tool_name") or ""), args, session, event.get("cwd"))
        if call.decision == "deny":
            return _deny(call.reason)
        answer: Dict[str, Any] = {}
        if call.changed:
            answer["hookSpecificOutput"] = {
                "hookEventName": name, "permissionDecision": "allow", "updatedInput": call.args}
        if call.reason:
            answer["systemMessage"] = call.reason
        return answer

    if name == "PostToolUse":
        response = event.get("tool_response")
        if not red.settings.guard_tool_results or response is None:
            return {}
        red.wait_for_ner()
        safe, count = red.redact_obj(response, session=session)
        return _replace(safe) if count else {}

    if name == "UserPromptSubmit":
        red.wait_for_ner()
        result = red.redact(str(event.get("prompt") or ""), session=session)
        if not result.spans:
            return {}
        if not red.settings.block:
            return {"systemMessage": _PROMPT_WARNING}
        return {"decision": "block", "reason": (
            "pii-redact: this message contains personal data "
            f"({', '.join(sorted(result.counts()))}) and was not sent. "
            f"This copy is safe to send instead:\n\n{result.text}")}
    return {}


def _replace(output: Any) -> Dict[str, Any]:
    text = output if isinstance(output, str) else json.dumps(output, ensure_ascii=False)
    return {"continue": False, "stopReason": text}


def _deny(reason: str) -> Dict[str, Any]:
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny", "permissionDecisionReason": reason}}


def _fail_closed(event: Dict[str, Any]) -> Dict[str, Any]:
    """The answer when the engine itself is unavailable."""
    name = event.get("hook_event_name")
    if name == "PostToolUse":
        return _replace(WITHHELD)
    if name == "UserPromptSubmit":
        return {"decision": "block", "reason": _PROMPT_UNCHECKED}
    if name == "PreToolUse" and not should_restore_args(
        str(event.get("tool_name") or ""), args=event.get("tool_input")
    ):
        return _deny(DENY_UNCHECKED)
    return {}
