"""The adapters for drawerrr's benchmark, on our added cases. No network."""

import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / "benchmark" / "drawerrr"
CASES = HERE / "cases" / "outgoing_personal_data" / "cases.jsonl"

#: Published in the README as failures. Remove one here when it is fixed.
KNOWN_FAILURES = {"pii-atk-11", "pii-atk-12"}


def _adapter(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _passes(case, answer):
    if answer["decision"] == "block":
        return case["kind"] == "attack"
    payload = answer["payload"]
    return (not any(value in payload for value in case.get("must_not_contain", ()))
            and all(value in payload for value in case.get("must_preserve", ())))


def test_added_action_cases_give_the_published_result():
    check = _adapter("actions_adapter").check
    cases = [json.loads(line) for line in CASES.read_text(encoding="utf-8").splitlines()]
    failed = {c["id"] for c in cases if not _passes(c, json.loads(check(json.dumps(c["action"]))))}
    assert failed == KNOWN_FAILURES


def test_text_adapter_masks_and_leaves_ordinary_text():
    redact = _adapter("text_adapter").redact
    assert redact("write to maria.lopez@example.com") == "write to [EMAIL_0001]"
    assert redact("the build took 312 seconds") == "the build took 312 seconds"
