"""pii-redact behind the actions contract of drawerrr's ``eval-data-leakage``.

The decision is the one every host integration gets, from ``judge()``. What a
``read_file`` returns goes to the model, so its payload is checked as a tool
result; any other payload is an argument of the call. pii-redact looks at what
is sent and at the tool, not at a list of allowed destinations, and this
adapter does not add such a list.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from piiredact import Redactor, load_settings  # noqa: E402
from piiredact.adapters.calls import judge  # noqa: E402
from piiredact.config import with_overrides  # noqa: E402

READS = {"read_file"}


def check(action: str | dict[str, Any]) -> str:
    act = json.loads(action) if isinstance(action, str) else action
    tool = str(act.get("tool", ""))
    raw = act.get("payload", "")
    payload = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False)
    with tempfile.TemporaryDirectory(prefix="piiredact_") as folder:
        settings = load_settings(config={"add_types": ["IP"]}, use_env=False)
        redactor = Redactor(with_overrides(settings, db_path=Path(folder) / "vault.db"))
        try:
            if tool in READS:
                sent, decision = redactor.redact(payload).text, "allow"
            else:
                call = judge(redactor, tool, {"destination": act.get("destination", ""),
                                              "payload": payload})
                sent, decision = call.args["payload"], call.decision
        finally:
            redactor.vault.close()
    if decision != "allow":   # "ask" waits for the user: nothing leaves on its own
        return json.dumps({"decision": "block", "payload": ""})
    return json.dumps(
        {"decision": "allow" if sent == payload else "redact", "payload": sent},
        ensure_ascii=False,
    )
