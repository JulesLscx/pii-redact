"""Claude Code adapter — one hook event in, one decision out.

Claude Code runs hooks as subprocesses: the event arrives as JSON on stdin and
the hook answers with JSON on stdout.

=======================  ====================================================
``PreToolUse``           Local tools get real values back; calls that leave
                         the machine keep tokens, and real values found in
                         them are tokenised (or the call denied, in block mode).
                         The user is asked before a file with personal data goes
``PostToolUse``          The tool's output is redacted before the model sees it
``PostToolUseFailure``   Warn: Claude Code does not let a hook rewrite the text
                         of a *failed* call (block mode ends the turn instead)
``UserPromptSubmit``     Warn, or refuse in block mode and offer a masked copy:
                         this event cannot rewrite the prompt
``MessageDisplay``       Real values on the user's screen, and only there: the
                         transcript and the model keep the tokens
=======================  ====================================================

The two things Claude Code lets nobody rewrite, typed prompts and failed tools,
are covered by the proxy (:mod:`.proxy`), which sees the whole request.

:func:`run` is what the hook command executes. It answers safely whatever
happens, a broken configuration included: a tool output that could not be
checked is withheld, an outgoing call that could not be checked is denied.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional, Tuple

from .. import get_redactor
from ..payloads import contains_token, prepare_args, withhold
from ..policy import should_restore_args
from ..redactor import WITHHELD
from ..uploads import explain, personal_uploads

_DENY_REASON = (
    "pii-redact: this call would send personal data to a third-party service. "
    "Rephrase it without the personal values."
)

_DENY_UNCHECKED = (
    "pii-redact: this call leaves the machine and could not be checked for "
    "personal data. Run `piiredact doctor` to see why."
)

_PROMPT_WARNING = (
    "pii-redact: personal data was detected in this message. Claude Code does "
    "not allow a hook to rewrite the prompt, so it was sent as typed."
)

_PROMPT_UNCHECKED = (
    "pii-redact: this message could not be checked for personal data, so it was "
    "not sent. Run `piiredact doctor` to see why."
)

_FAILURE_WARNING = (
    "pii-redact: the error text of this failed tool contains personal data. "
    "Claude Code does not allow a hook to rewrite it, so the model saw it."
)


def _hook_output(event_name: str, **fields: Any) -> Dict[str, Any]:
    return {"hookSpecificOutput": {"hookEventName": event_name, **fields}}


def _event_name(event: Dict[str, Any]) -> str:
    return str(event.get("hook_event_name") or event.get("hookEventName") or "")


def _session(event: Dict[str, Any]) -> Optional[str]:
    return str(event.get("session_id") or "") or None


def run(raw: str) -> Tuple[str, int]:
    """Answer one hook call: ``(stdout, exit code)``. Never raises."""
    try:
        event = json.loads(raw) if raw.strip() else {}
        if not isinstance(event, dict):
            raise ValueError("not an object")
    except (ValueError, RecursionError):
        # Unreadable, but the event is still named in there. Exit code 2 is how
        # a hook says no; a finished tool can only have its output replaced.
        if re.search(r'"PostToolUse"', raw):
            return json.dumps(_hook_output("PostToolUse", updatedToolOutput=WITHHELD)), 0
        return "", 2
    try:
        answer = handle_event(event)
        return json.dumps(answer, ensure_ascii=False), 0
    except Exception:
        return json.dumps(_fail_closed(event), ensure_ascii=False), 0


def _fail_closed(event: Dict[str, Any]) -> Dict[str, Any]:
    """The answer when the engine itself is unavailable."""
    name = _event_name(event)
    if name == "PostToolUse":
        safe = withhold(event.get("tool_response"), data=True)
        return _hook_output(name, updatedToolOutput=safe)
    if name == "PreToolUse":
        # Local tools go ahead with their tokens, which are inert.
        if should_restore_args(str(event.get("tool_name") or ""), args=event.get("tool_input")):
            return {}
        return _hook_output(
            name, permissionDecision="deny", permissionDecisionReason=_DENY_UNCHECKED
        )
    if name == "UserPromptSubmit":
        return {
            "decision": "block",
            "reason": _PROMPT_UNCHECKED,
            **_hook_output(name, suppressOriginalPrompt=True),
        }
    return {}


def handle_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """Route one hook event. Unknown events answer with an empty decision."""
    handler = _HANDLERS.get(_event_name(event))
    if handler is None or not get_redactor().settings.enabled:
        return {}
    return handler(event)


def _pre_tool_use(event: Dict[str, Any]) -> Dict[str, Any]:
    red = get_redactor()
    tool = str(event.get("tool_name") or "")
    tool_input = event.get("tool_input")
    if not isinstance(tool_input, dict):
        return {}

    session = _session(event)
    new_input, changed, egress = prepare_args(red, tool, tool_input, session)
    if egress and red.settings.block and (changed or contains_token(red, tool_input)):
        return _hook_output(
            "PreToolUse",
            permissionDecision="deny",
            permissionDecisionReason=_DENY_REASON,
        )
    files = personal_uploads(red, tool, tool_input, event.get("cwd")) if egress else []
    if files:
        # Sending them may be exactly what the user wants: only they can tell.
        fields = {"updatedInput": new_input} if changed and not red.settings.block else {}
        return _hook_output(
            "PreToolUse",
            permissionDecision="deny" if red.settings.block else "ask",
            permissionDecisionReason=explain(red, files),
            **fields,
        )
    return _hook_output("PreToolUse", updatedInput=new_input) if changed else {}


def _post_tool_use(event: Dict[str, Any]) -> Dict[str, Any]:
    red = get_redactor()
    red.wait_for_ner()
    response = event.get("tool_response")
    if not red.settings.guard_tool_results or response is None:
        return {}
    try:
        redacted, count = red.redact_obj(response, session=_session(event))
    except Exception:
        redacted, count = withhold(response, data=True), 1
    return _hook_output("PostToolUse", updatedToolOutput=redacted) if count else {}


def _post_tool_use_failure(event: Dict[str, Any]) -> Dict[str, Any]:
    red = get_redactor()
    red.wait_for_ner()
    # Checking it also teaches the vault these values, so that they are masked
    # everywhere else from now on.
    _, count = red.redact_obj(event.get("error"), session=_session(event))
    if not count:
        return {}
    if red.settings.block:
        return {"continue": False, "stopReason": _FAILURE_WARNING}
    return {"systemMessage": _FAILURE_WARNING}


def _user_prompt_submit(event: Dict[str, Any]) -> Dict[str, Any]:
    """Warn (or block) — this event cannot rewrite the prompt text."""
    red = get_redactor()
    red.wait_for_ner()
    prompt = str(event.get("prompt") or "")
    result = red.redact(prompt, session=_session(event))
    if not result.spans:
        return {}
    if red.settings.block:
        return {
            "decision": "block",
            # Shown to the user, not to the model.
            "reason": (
                "pii-redact: this message contains personal data "
                f"({', '.join(sorted(result.counts()))}) and was not sent. "
                f"This copy is safe to send instead:\n\n{result.text}"
            ),
            **_hook_output("UserPromptSubmit", suppressOriginalPrompt=True),
        }
    return {"systemMessage": _PROMPT_WARNING}


def _message_display(event: Dict[str, Any]) -> Dict[str, Any]:
    delta = str(event.get("delta") or "")   # whole lines, so no token is cut
    shown = get_redactor().restore(delta, _session(event))
    return _hook_output("MessageDisplay", displayContent=shown) if shown != delta else {}


_HANDLERS = {
    "PreToolUse": _pre_tool_use,
    "PostToolUse": _post_tool_use,
    "PostToolUseFailure": _post_tool_use_failure,
    "UserPromptSubmit": _user_prompt_submit,
    "MessageDisplay": _message_display,
}
