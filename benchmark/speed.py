"""What the guard costs, on this machine.

    uv run python benchmark/speed.py [--code ../old]

Runs in well under a minute on the current code. Compare versions on one
machine only: the absolute numbers mean little elsewhere.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import string
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from statistics import median
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent


def ms(action: Callable[[], object]) -> float:
    started = time.perf_counter()
    action()
    return (time.perf_counter() - started) * 1000


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--code", type=Path, default=ROOT)
    code = parser.parse_args().code.resolve()
    sys.path.insert(0, str(code))
    from piiredact.config import load_settings
    from piiredact.redactor import Redactor

    folder = Path(tempfile.mkdtemp())
    names = iter(range(1000))
    rng = random.Random(1)

    def word(size: int) -> str:
        return "".join(rng.choices(string.ascii_lowercase, k=size))

    def fresh() -> Redactor:
        config = {"language": ["fr", "en"], "vault": {"path": str(folder / f"{next(names)}.db")}}
        return Redactor(load_settings(config=config, use_env=False))

    def known(count: int) -> Redactor:
        red = fresh()
        for _ in range(count):
            red.vault.add_literal("PERSON", f"{word(7).capitalize()} {word(8).capitalize()}")
        red.redact("warm")
        return red

    page = " ".join(word(rng.randint(2, 9)) for _ in range(700))[:4096]
    out = {}
    for count in (0, 1000, 5000):
        red = known(count)
        times = [ms(lambda: red.redact(f"{page}{i}")) for i in range(15)]
        out[f"4 KB of new text, {count} known values"] = median(times)

    red = fresh()
    history = [f"{page}{i}" for i in range(100)]
    out["history of 100 x 4 KB, first time"] = ms(lambda: [red.redact(h) for h in history])
    out["same history again"] = median(ms(lambda: [red.redact(h) for h in history]) for _ in range(5))
    red.redact("mail new@example.fr")
    out["same history after learning one value"] = ms(lambda: [red.redact(h) for h in history])

    # Code and documentation are the slow case: labels and numbers everywhere.
    files = [*sorted((ROOT / "piiredact").rglob("*.py")), *sorted((ROOT / "docs").glob("*.md")),
             *sorted((ROOT / "tests").glob("*.py"))]
    source = "".join(file.read_text("utf-8") for file in files)[: 80 * 4096]
    pages = [source[i:i + 4096] for i in range(0, len(source), 4096)]
    red = fresh()
    out[f"{len(pages)} x 4 KB of this repository's code, first time"] = ms(
        lambda: [red.redact(p) for p in pages])

    hostile = {"a: ": "a:" * 30000, "a.": "a." * 30000, "digits": "9" * 60000, "1 rue": "1 rue " * 10000}
    out["worst of 4 hostile texts, 60 KB"] = max(ms(lambda: fresh().redact(t)) for t in hostile.values())

    event = json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Read", "tool_response": page})
    env = {**os.environ, "PYTHONPATH": str(code), "PII_REDACT_DB": str(folder / "hook.db")}
    out["one Claude Code hook call (whole process)"] = median(
        ms(lambda: subprocess.run([sys.executable, "-m", "piiredact", "hook"], input=event,
                                  text=True, capture_output=True, env=env, cwd=code, check=True))
        for _ in range(9)
    )
    print("| | ms |\n|---|---|")
    for label, value in out.items():
        print(f"| {label} | {value:.2f} |")


if __name__ == "__main__":
    main()
