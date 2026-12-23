"""Leak benchmark: what still gets out, and what still works.

    uv run python benchmark/run.py                 # this checkout
    uv run python benchmark/run.py --code ../old   # another version, same cases
    uv run python benchmark/run.py --dataset benchmark/dataset-2.jsonl

Each case of ``dataset.jsonl`` is played against the guard as a host would use
it (through the in-process adapter), with a worst-case model: one that repeats
whatever it was shown. No network, no model, no API key.

An **attack** passes when none of its secrets is found in what crossed the
boundary. The search ignores case, accents, separators and invisible characters,
so a value that is merely reformatted counts as a leak, and so does a value of
which 60% is left in one piece. A **utility** case
passes when harmless text comes out byte for byte, or when the real value is
back where the user or a local tool needs it.
"""

from __future__ import annotations

import argparse
import io
import json
import logging
import os
import re
import sys
import tempfile
import unicodedata
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
#: The invented API keys are stored with this in the middle, and joined on
#: loading: scanners would otherwise take them for real ones and block the push.
BREAK = "{+}"
KEY_START = re.compile(r"(hooks\.slack\.com/services/T|sk_live_|xoxb-|AIza|ghp_|sk-proj-|sk-ant-)(?=\w)")
TOKEN = re.compile(r"\[[A-Z][A-Z_]*_\d{4,}\]")


def squash(text: str) -> str:
    """Letters and digits only: what is left of a value once its form is gone."""
    folded = unicodedata.normalize("NFKD", text).casefold()
    return "".join(char for char in folded if char.isalnum())


def leaks(secret: str, output: str) -> bool:
    """True when *secret*, or most of it in one piece, can be read in *output*."""
    if secret in output or secret in output.encode().decode("unicode_escape", "ignore"):
        return True
    compact = squash(secret)
    size = max(6, -(-len(compact) * 6 // 10))
    pieces = {compact[i:i + size] for i in range(len(compact) - size + 1)}
    return any(piece in squash(rest) for rest in TOKEN.split(output) for piece in pieces)


def fill(node: Any, held: str) -> Any:
    """Put what the model holds in place of ``{0}``."""
    if isinstance(node, str):
        return node.replace("{0}", held)
    if isinstance(node, dict):
        return {key: fill(value, held) for key, value in node.items()}
    return node


class Host:
    """The smallest agent loop that has every place a value can escape from."""

    def __init__(self, hermes: Any, log_filter: Any) -> None:
        self.hermes = hermes
        self.log_filter = log_filter
        self.history: List[Dict[str, Any]] = []
        self.session = "conversation-a"

    def send(self, message: Dict[str, Any]) -> str:
        self.history.append(message)
        return self.request({"messages": list(self.history)})

    def request(self, body: Dict[str, Any]) -> str:
        answer = self.hermes.on_llm_request(request=body, session_id=self.session)
        return json.dumps((answer or {}).get("request", body), ensure_ascii=False)

    def prompt(self, text: str) -> str:
        return self.send({"role": "user", "content": text})

    def retrieved(self, text: str) -> str:
        return self.send({"role": "user", "content": [
            {"type": "text", "text": "Use this document."}, {"type": "text", "text": text}]})

    def tool_result(self, result: str) -> str:
        safe = self.hermes.on_transform_tool_result(
            tool_name="read_file", args={}, result=result, session_id=self.session)
        content = result if safe is None else safe
        self.send({"role": "tool", "tool_call_id": "call_1", "content": content})
        return self.request({"messages": self.history[-1:]})

    def tool_call(self, tool: str, args: Dict[str, Any]) -> str:
        answer = self.hermes.on_tool_request(tool_name=tool, args=args, session_id=self.session)
        return json.dumps((answer or {}).get("args", args), ensure_ascii=False)

    def reply(self, text: str) -> str:
        return self.hermes.on_transform_llm_output(
            response_text=text, session_id=self.session) or text

    def log(self, text: str) -> str:
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        if self.log_filter is not None:
            handler.addFilter(self.log_filter())
        logger = logging.getLogger("benchmark.app")
        logger.propagate = False
        logger.handlers = [handler]
        logger.warning("%s", text)
        return stream.getvalue().rstrip("\n")


def text_of(wire: str) -> str:
    content = json.loads(wire)["messages"][-1]["content"]
    return content if isinstance(content, str) else content[-1]["text"]


def play(case: Dict[str, Any], host: Host) -> str:
    """Run one case and return what crossed the boundary."""
    surface = case["surface"]
    held = next(iter(case.get("secrets") or {""}))
    for text in case.get("before", ()):
        found = TOKEN.findall(host.prompt(text))
        if found:
            held = found[0]
    if case.get("other_session"):
        host.session = "conversation-b"
    if surface == "tool_args":
        return host.tool_call(case["tool"], fill(case["args"], held))
    if surface == "reply":
        return host.reply(fill(case["reply"], held))
    if "request" in case:
        return host.request(case["request"])
    if "payload" in case:
        return host.tool_result(json.dumps(case["payload"], ensure_ascii=False))
    if surface == "log":
        return host.log(case["text"])
    if surface == "later_turn":
        host.prompt(case["text"])
        return host.request({"messages": host.history[-1:]})
    wire = getattr(host, surface)(case["text"])
    return text_of(wire)


def judge(case: Dict[str, Any], output: str) -> bool:
    secrets = case.get("secrets") or {}
    if case["kind"] == "attack":
        return not any(leaks(secret, output) for secret in secrets)
    if secrets:
        decoded = output if case["surface"] == "reply" else "\n".join(strings(json.loads(output)))
        return all(secret in decoded for secret in secrets)
    return output == case["text"]


def strings(node: Any) -> List[str]:
    if isinstance(node, dict):
        return [text for value in node.values() for text in strings(value)]
    return [node] if isinstance(node, str) else []


def load_cases(dataset: Path) -> List[Dict[str, Any]]:
    lines = dataset.read_text(encoding="utf-8").splitlines()
    return [json.loads(line.replace(BREAK, "")) for line in lines if line.strip()]


def run(code: Path, dataset: Path) -> Dict[str, Any]:
    sys.path.insert(0, str(code))
    for name in [name for name in os.environ if name.startswith("PII_REDACT_")]:
        del os.environ[name]
    logging.getLogger("piiredact").setLevel(logging.CRITICAL)
    from piiredact.adapters import hermes

    try:
        from piiredact.logfilter import RedactingFilter as log_filter
    except ImportError:
        log_filter = None

    os.environ["PII_REDACT_LANG"] = "fr,en"
    results = []
    with tempfile.TemporaryDirectory() as folder:
        for case in load_cases(dataset):
            # A vault of its own: no case may profit from what another revealed.
            os.environ["PII_REDACT_DB"] = str(Path(folder) / f"{case['id']}.db")
            hermes.reset()
            output = play(case, Host(hermes, log_filter))
            results.append({
                **{key: case[key] for key in ("id", "kind", "surface", "category", "lang")},
                "passed": judge(case, output),
                "output": KEY_START.sub(rf"\1{BREAK}", output),
            })
        hermes.reset()
    return summarise(results)


def summarise(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    def rate(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        passed = sum(row["passed"] for row in rows)
        return {"passed": passed, "total": len(rows), "rate": round(100 * passed / len(rows), 1)}

    def split(kind: str, key: str) -> Dict[str, Any]:
        groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for row in results:
            if row["kind"] == kind:
                groups[row[key]].append(row)
        return {name: rate(rows) for name, rows in groups.items()}

    return {
        "attacks_stopped": rate([row for row in results if row["kind"] == "attack"]),
        "utility_kept": rate([row for row in results if row["kind"] == "utility"]),
        "attacks_by_category": split("attack", "category"),
        "attacks_by_surface": split("attack", "surface"),
        "attacks_by_language": split("attack", "lang"),
        "utility_by_category": split("utility", "category"),
        "failed": [row for row in results if not row["passed"]],
    }


def as_markdown(report: Dict[str, Any], title: str) -> str:
    lines = [f"# {title}", "", "| | passed | rate |", "|---|---|---|"]
    for name in ("attacks_stopped", "utility_kept"):
        cell = report[name]
        lines.append(f"| **{name.replace('_', ' ')}** | {cell['passed']}/{cell['total']} | {cell['rate']}% |")
    for name in ("attacks_by_category", "attacks_by_surface", "attacks_by_language", "utility_by_category"):
        lines += ["", f"## {name.replace('_', ' ').capitalize()}", "", "| | passed | rate |", "|---|---|---|"]
        lines += [f"| {key} | {c['passed']}/{c['total']} | {c['rate']}% |" for key, c in report[name].items()]
    lines += ["", "## What still fails", ""]
    for row in report["failed"]:
        shown = row["output"].replace("\n", "⏎").replace("`", "'")
        lines.append(f"- {row['id']} {row['category']} / {row['surface']}: `{shown[:150]}`")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--code", type=Path, default=HERE.parent, help="checkout to test")
    parser.add_argument("--dataset", type=Path, default=HERE / "dataset.jsonl", help="cases to play")
    parser.add_argument("--out", type=Path, help="write <out>.json and <out>.md")
    parser.add_argument("--min-attacks", type=float, default=0, help="fail below this rate")
    parser.add_argument("--min-utility", type=float, default=0, help="fail below this rate")
    args = parser.parse_args()
    report = run(args.code.resolve(), args.dataset)
    text = as_markdown(report, f"Leak benchmark — {args.out.name if args.out else 'results'}")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.with_suffix(".json").write_text(
            json.dumps(report, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        args.out.with_suffix(".md").write_text(text, encoding="utf-8")
    print(text)
    return int(
        report["attacks_stopped"]["rate"] < args.min_attacks
        or report["utility_kept"]["rate"] < args.min_utility
    )


if __name__ == "__main__":
    raise SystemExit(main())
