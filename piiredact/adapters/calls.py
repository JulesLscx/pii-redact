"""One decision about one tool call, shared by every host.

Hosts differ in how they are told; what is right does not depend on them.
"""

from __future__ import annotations

from typing import Any, NamedTuple, Optional

from ..payloads import contains_token, prepare_args
from ..uploads import explain, personal_uploads

DENY_REASON = (
    "pii-redact: this call would send personal data to a third-party service. "
    "Rephrase it without the personal values."
)

DENY_UNCHECKED = (
    "pii-redact: this call leaves the machine and could not be checked for "
    "personal data. Run `piiredact doctor` to see why."
)


class Call(NamedTuple):
    """What the tool should be called with, and whether it should be."""

    args: Any
    changed: bool
    decision: str = "allow"   # or "ask", or "deny"
    reason: str = ""


def judge(
    red: Any, tool: str, args: Any, session: Optional[str] = None, cwd: Optional[str] = None
) -> Call:
    """Local calls get real values; the others keep tokens and may need a yes.

    A host that cannot ask treats "ask" as a yes with a warning: refusing what
    the user wanted breaks their work. Block mode never asks, it refuses.
    """
    new_args, changed, egress = prepare_args(red, tool, args, session)
    if not egress:
        return Call(new_args, changed)
    block = red.settings.block
    if block and (changed or contains_token(red, args)):
        return Call(new_args, changed, "deny", DENY_REASON)
    files = personal_uploads(red, tool, args, cwd)
    if files:
        return Call(new_args, changed, "deny" if block else "ask", explain(red, files))
    return Call(new_args, changed)
