"""Hermes Agent adapter — four seams, each with one job.

======================  ==================================================
Seam                    Job
======================  ==================================================
``transform_tool_result``  Redact what tools bring *in* (file reads, document
                           extraction, shell output) before the model sees it.
``llm_request`` mw         Last-mile pass over the provider payload — catches
                           anything that reached the context another way
                           (pasted text, recalled memory, injected profile).
``tool_request`` mw        Put real values *back* into local tool arguments,
                           so the agent keeps working on real data.
``transform_llm_output``   Put real values back into the answer the user reads.
======================  ==================================================

Read together they form a closed loop: real values exist on disk, in tools and
on the user's screen; only the span between "leaving the machine" and "coming
back" is tokenised. That is what lets the user still ask "what is the billing
address?" and get a real answer from a model that never saw it.

Every callback is fail-safe in the direction that matters, a broken configuration
included. Content that could not be checked on its way *out* is replaced by a
notice; a value that could not be restored on its way *in* stays a token, which
is inert. Returning ``None`` would tell Hermes to use the original, so no outbound
error path does.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
from typing import Any, Dict, List, Optional

from .. import get_redactor, reset_redactor
from ..config import Settings, default_data_dir, load_settings
from ..payloads import (
    contains_token,
    prepare_args,
    redact_egress_args,
    redact_request,
    withhold,
    withhold_request,
)
from ..policy import should_restore_args
from ..redactor import WITHHELD, Redactor
from ..uploads import explain, personal_uploads

logger = logging.getLogger(__name__)

#: Sentinel returned to the model when block mode refuses an operation.
_BLOCK_PREFIX = "pii-redact blocked this operation"
_ALLOW_UPLOADS = "To allow it: PII_REDACT_CHECK_UPLOADS=0."


# ---------------------------------------------------------------------------
# Settings / singleton
# ---------------------------------------------------------------------------


def _resolve_settings() -> Settings:
    """Build settings, letting Hermes decide where state lives.

    An explicit location — ``PII_REDACT_DB`` or ``[vault] path`` in
    ``config.toml`` — always wins. Otherwise the vault follows the *active*
    Hermes home, which is a context-local value under profiles and kanban
    workers and therefore has to be resolved through the host rather than read
    from the environment.
    """
    settings = load_settings()
    if settings.db_path != default_data_dir() / "mapping.db":
        return settings  # explicitly configured by the user
    try:
        from hermes_constants import get_hermes_home  # type: ignore

        home = get_hermes_home()
    except Exception:
        return settings
    return dataclasses.replace(settings, db_path=home / "pii-redact" / "mapping.db")


def _build_redactor() -> Redactor:
    return Redactor(_resolve_settings())


try:  # Prefer the host's thread-safe primitive when it is importable.
    from plugins.plugin_utils import lazy_singleton  # type: ignore

    _get_redactor = lazy_singleton(_build_redactor)
except Exception:  # standalone / test import of this module
    _get_redactor = None  # type: ignore[assignment]


def redactor() -> Redactor:
    """Return the process-wide redactor."""
    if _get_redactor is not None:
        return _get_redactor()
    return get_redactor(_resolve_settings())


def reset() -> None:
    """Drop the singleton — used by tests and by ``on_session_reset``."""
    if _get_redactor is not None and hasattr(_get_redactor, "reset"):
        _get_redactor.reset()  # type: ignore[attr-defined]
    reset_redactor()


def _settings() -> Settings:
    return redactor().settings


# ---------------------------------------------------------------------------
# Outbound: what the model is allowed to see
# ---------------------------------------------------------------------------


def on_transform_tool_result(
    tool_name: str = "",
    args: Any = None,
    result: Any = None,
    session_id: str = "",
    **_: Any,
) -> Optional[str]:
    """Redact a tool result before it re-enters the conversation."""
    if not isinstance(result, (str, dict, list)) or not result:
        return None
    try:
        red = redactor()
        settings = red.settings
        if not settings.enabled or not settings.guard_tool_results:
            return None
        redacted, count = red.redact_obj(result, session=session_id or None)
    except Exception as exc:
        logger.warning("pii-redact: result of %s withheld: %s", tool_name, type(exc).__name__)
        return json.dumps({"error": WITHHELD}, ensure_ascii=False)
    if count == 0:
        return None
    if settings.log_counts:
        logger.info("pii-redact: %s result — %d value(s) tokenised", tool_name, count)
    return redacted if isinstance(redacted, str) else json.dumps(redacted, ensure_ascii=False)


def on_llm_request(
    request: Any = None, session_id: str = "", **_: Any
) -> Optional[Dict[str, Any]]:
    """Final pass over the provider payload. Returns ``{"request": ...}``.

    Deterministic by construction: the same history yields the same tokens and
    therefore the same bytes, so the provider's prompt cache still hits. The
    content-hash cache in the core is what keeps this pass cheap even though it
    runs on the whole conversation before every single API call.
    """
    if not isinstance(request, dict):
        return None
    try:
        red = redactor()
        settings = red.settings
        if not settings.enabled or not settings.guard_payload:
            return None
        new_request, count = redact_request(red, request, session_id or None)
    except Exception as exc:
        logger.warning("pii-redact: payload withheld: %s", type(exc).__name__)
        return {"request": withhold_request(request), "source": "pii-redact"}
    if count == 0:
        return None
    if settings.log_counts:
        logger.info("pii-redact: payload — %d value(s) tokenised before send", count)
    return {"request": new_request, "source": "pii-redact"}


# ---------------------------------------------------------------------------
# Inbound: giving the real values back
# ---------------------------------------------------------------------------


def on_tool_request(
    tool_name: str = "",
    args: Any = None,
    session_id: str = "",
    **_: Any,
) -> Optional[Dict[str, Any]]:
    """Set the arguments a tool really runs with. Returns ``{"args": ...}``.

    Local tools get real values. Calls that leave the machine keep their tokens
    (see :mod:`piiredact.policy`), and a real value found in one is tokenised:
    restoring there would trade a leak to the model for a leak to a third party.
    """
    if not isinstance(args, dict) or not args:
        return None
    try:
        red = redactor()
        if not red.settings.enabled:
            return None
        new_args, changed, _egress = prepare_args(red, tool_name, args, session_id or None)
    except Exception as exc:
        logger.warning("pii-redact: arguments of %s unchecked: %s", tool_name, type(exc).__name__)
        if should_restore_args(tool_name, args=args):
            return None   # a local tool runs on tokens, which are inert
        return {"args": withhold(args, data=True), "source": "pii-redact"}
    if not changed:
        return None
    return {"args": new_args, "source": "pii-redact"}


def on_transform_llm_output(
    response_text: str = "", session_id: str = "", **_: Any
) -> Optional[str]:
    """Restore tokens in the final answer so the user reads real values."""
    if not response_text:
        return None
    try:
        restored = redactor().restore(response_text, session_id or None)
    except Exception as exc:
        logger.warning("pii-redact: output restore failed: %s", type(exc).__name__)
        return None
    return restored if restored != response_text else None


# ---------------------------------------------------------------------------
# Block mode + lifecycle
# ---------------------------------------------------------------------------


def on_pre_tool_call(
    tool_name: str = "",
    args: Any = None,
    **_: Any,
) -> Optional[Dict[str, str]]:
    """Refuse to let identified data reach a third-party tool.

    Only in block mode, off by default. Otherwise a file with personal data that
    the call would send is reported in the log. For the arguments, a web search / fetch / browser call whose
    arguments still carry real PII (or a token that would resolve to it) is
    refused with an explanation the model can act on, rather than being
    silently rewritten.
    """
    if not isinstance(args, dict) or not args:
        return None
    try:
        red = redactor()
        settings = red.settings
        if not settings.enabled:
            return None
        if should_restore_args(
            tool_name, settings.egress_extra, settings.local_extra, args=args
        ):
            return None  # local tool: nothing leaves the machine
        files = personal_uploads(red, tool_name, args)
        if files:
            reason = explain(red, files)
            if settings.block:
                return {"action": "block", "message": f"{reason}. {_ALLOW_UPLOADS}"}
            # There is nobody to ask from here, and the user may have asked for it.
            logger.warning("%s. To refuse such calls: PII_REDACT_BLOCK=1.", reason)
        if not settings.block:
            return None
        _, count = redact_egress_args(red, args)
        risky = count > 0 or contains_token(red, args)
    except Exception as exc:
        # on_tool_request withholds the arguments of the same call.
        logger.warning("pii-redact: scan failed for %s: %s", tool_name, type(exc).__name__)
        return None
    if not risky:
        return None
    return {
        "action": "block",
        "message": (
            f"{_BLOCK_PREFIX}: calling `{tool_name}` would send personal data to "
            "a third-party service. Rephrase the request without the personal "
            "values ([TYPE_NNNN] tokens are never resolved for an external "
            "tool). To lift the block: PII_REDACT_BLOCK=0."
        ),
    }


def on_session_start(**_: Any) -> None:
    """Warm everything expensive off the latency-critical path.

    The gazetteer compiles in-line (milliseconds); the spaCy model, when
    enabled, loads on a background thread because a cold load costs seconds and
    must never land inside a tool call.
    """
    try:
        red = redactor()
        red.warm_up()
        if red.settings.use_ner:
            red.ner.prewarm()
    except Exception as exc:
        logger.warning("pii-redact: warm-up failed: %s", type(exc).__name__)


def on_session_reset(**_: Any) -> None:
    reset()


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def register(ctx: Any) -> None:
    """Wire every seam. Called by the plugin's ``register(ctx)``."""
    ctx.register_hook("transform_tool_result", on_transform_tool_result)
    ctx.register_hook("transform_llm_output", on_transform_llm_output)
    ctx.register_hook("pre_tool_call", on_pre_tool_call)
    ctx.register_hook("on_session_start", on_session_start)
    ctx.register_hook("on_session_reset", on_session_reset)
    ctx.register_middleware("llm_request", on_llm_request)
    ctx.register_middleware("tool_request", on_tool_request)

    try:
        settings = _resolve_settings()
    except Exception as exc:
        # Stay registered: every seam above withholds what it cannot check,
        # whereas a plugin that fails to load protects nothing.
        logger.error(
            "pii-redact: invalid configuration (%s); content is withheld until it is "
            "fixed. Run `piiredact doctor`.", type(exc).__name__,
        )
        return
    logger.info(
        "pii-redact active — lang=%s profile=%s types=%d ner=%s block=%s db=%s",
        ",".join(settings.languages),
        settings.profile,
        len(settings.types),
        settings.use_ner,
        settings.block,
        settings.db_path,
    )


#: Hooks and middleware this adapter installs — mirrored in ``plugin.yaml``.
HOOKS: List[str] = [
    "transform_tool_result",
    "transform_llm_output",
    "pre_tool_call",
    "on_session_start",
    "on_session_reset",
]
MIDDLEWARE: List[str] = ["llm_request", "tool_request"]
