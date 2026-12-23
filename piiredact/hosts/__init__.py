"""What has to be written where, for each host that needs a file."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

#: ``(file, its content, what the user still has to do or know)``
Connection = Tuple[Path, str, str]


def _json(value: Any) -> str:
    return json.dumps(value, indent=2) + "\n"


def codex() -> Connection:
    command = {"type": "command", "command": "piiredact hook --host codex", "timeout": 60}
    events: Dict[str, List[Any]] = {
        name: [{"hooks": [command]}] for name in ("PreToolUse", "PostToolUse", "UserPromptSubmit")
    }
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    return (
        home / "hooks.json",
        _json({"hooks": events}),
        "Codex skips new hooks until you trust them: open Codex and type /hooks.",
    )


def agy() -> Connection:
    command = {"type": "command", "command": "piiredact hook --host agy", "timeout": 60}
    on_tools = [{"matcher": "*", "hooks": [command]}]
    return (
        Path.home() / ".gemini" / "config" / "hooks.json",
        _json({"pii-redact": {
            "PreToolUse": on_tools, "PostToolUse": on_tools, "PreInvocation": [command]}}),
        "Needs agy 1.5.22 or later. Check with /hooks that `pii-redact` is listed.",
    )


def pi() -> Connection:
    home = Path(os.environ.get("PI_CODING_AGENT_DIR") or Path.home() / ".pi" / "agent")
    return (
        home / "extensions" / "pii-redact.ts",
        (Path(__file__).parent / "pi.ts").read_text(encoding="utf-8"),
        "pi loads it at the next start.",
    )


def opencode() -> Connection:
    home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    base = "http://127.0.0.1:8377"
    urls = {"anthropic": f"{base}/v1", "openai": f"{base}/v1", "google": f"{base}/v1beta"}
    return (
        home / "opencode" / "opencode.json",
        _json({
            "$schema": "https://opencode.ai/config.json",
            "providers": {name: {"settings": {"baseURL": url}} for name, url in urls.items()},
        }),
        "opencode goes through the proxy: keep `piiredact proxy` running.",
    )


HOSTS: Dict[str, Callable[[], Connection]] = {
    "agy": agy, "codex": codex, "opencode": opencode, "pi": pi,
}
