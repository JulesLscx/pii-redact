"""Antigravity adapter (``agy`` and the apps): ``~/.gemini/config/hooks.json``.

Antigravity goes on as if nothing had been said when a hook fails, whatever the
exit code. So this one always answers, and a refusal is an ordinary answer.

Replacing a tool's output needs Antigravity CLI 1.5.22 or App 2.38. Nothing
rewrites the prompt or the text on the user's screen: the answer shows tokens,
the files that tools write hold the real values.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict

from .. import get_redactor
from ..policy import should_restore_args
from ..redactor import WITHHELD
from .calls import DENY_UNCHECKED, judge

_PROMPT_UNCHECKED = (
    "pii-redact: this message could not be checked for personal data, so it was "
    "not sent. Run `piiredact doctor` to see why."
)


def run(raw: str) -> str:
    """Answer one hook call. Never raises."""
    try:
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise ValueError("not an object")
    except (ValueError, RecursionError):
        if re.search(r'"hookEventName"\s*:\s*"PostToolUse"', raw):
            event = {"hookEventName": "PostToolUse"}
        elif re.search(r'"hookEventName"\s*:\s*"PreInvocation"', raw):
            event = {"hookEventName": "PreInvocation"}
        else:
            event = {"hookEventName": "PreToolUse"}
        return json.dumps(_fail_closed(event))
    try:
        answer = handle_event(event)
    except Exception:
        answer = _fail_closed(event)
    return json.dumps(answer, ensure_ascii=False)


def _call(event: Dict[str, Any]) -> Dict[str, Any]:
    call = event.get("toolCall")
    return call if isinstance(call, dict) else {}


def handle_event(event: Dict[str, Any]) -> Dict[str, Any]:
    red = get_redactor()
    if not red.settings.enabled:
        return {}
    name = event.get("hookEventName")
    # A subagent works on what its parent was shown.
    session = str(event.get("rootConversationId") or event.get("conversationId") or "") or None

    if name == "PreToolUse":
        args = _call(event).get("args")
        if not isinstance(args, dict):
            return {}
        call = judge(red, str(_call(event).get("name") or ""), args, session, event.get("cwd") or None)
        answer: Dict[str, Any] = {}
        if call.decision != "allow":
            answer = {"decision": call.decision, "reason": call.reason}
        if call.changed and call.decision != "deny":
            answer["overwrite"] = {k: v for k, v in call.args.items() if args.get(k) != v}
        return answer

    if name == "PostToolUse":
        if not red.settings.guard_tool_results:
            return {}
        red.wait_for_ner()
        output = "\n".join(str(event[key]) for key in ("result", "error") if event.get(key))
        safe, count = red.redact_payload(output, session=session)
        return {"overwriteResult": safe} if count else {}

    if name == "PreInvocation" and not event.get("invocationNum"):
        red.wait_for_ner()
        # Also teaches the vault these values, so that files are masked of them.
        result = red.redact(str(event.get("lastUserInput") or ""), session=session)
        if result.spans and red.settings.block:
            return {
                "injectSteps": [{"errorMessage": {"userMessage": (
                    "pii-redact: this message contains personal data "
                    f"({', '.join(sorted(result.counts()))}) and was not sent. "
                    f"This copy is safe to send instead:\n\n{result.text}")}}],
                "terminationBehavior": "terminate",
            }
    return {}


def _fail_closed(event: Dict[str, Any]) -> Dict[str, Any]:
    """The answer when the engine itself is unavailable."""
    name = event.get("hookEventName")
    if name == "PostToolUse":
        return {"overwriteResult": WITHHELD}
    if name == "PreInvocation" and not event.get("invocationNum"):
        return {
            "injectSteps": [{"errorMessage": {"userMessage": _PROMPT_UNCHECKED}}],
            "terminationBehavior": "terminate",
        }
    if name == "PreToolUse" and not should_restore_args(
        str(_call(event).get("name") or ""), args=_call(event).get("args")
    ):
        return {"decision": "deny", "reason": DENY_UNCHECKED}
    return {}
