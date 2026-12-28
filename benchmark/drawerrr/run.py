"""Run drawerrr's public benchmark, and our added action cases, on this checkout.

    uv run python benchmark/drawerrr/run.py [--out benchmark/results/drawerrr]

Fetches the organisers' two repositories at the commits below, unmodified, into
a temporary folder. Needs ``git``, ``uv`` and network access for that part; the
guard itself never uses the network.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORG = "https://github.com/drawerrr-challenge/"
PINNED = {
    "eval-harness-core": "d1d2cd39bbe88dc50b0814dba743caab37caa24e",
    "eval-data-leakage": "ee5af188ddae3dcd6923c909a6560c84610445c6",
}


def sh(*command: object, cwd: Path | None = None) -> None:
    subprocess.run([str(part) for part in command], cwd=cwd, check=True)


def fetch(folder: Path) -> Path:
    """Both repositories, installed together. Returns the Python to use."""
    for name, commit in PINNED.items():
        sh("git", "init", "-q", folder / name)
        sh("git", "fetch", "-q", "--depth", "1", ORG + name, commit, cwd=folder / name)
        sh("git", "checkout", "-q", "FETCH_HEAD", cwd=folder / name)
    sh("uv", "venv", "-q", folder / "venv")
    python = folder / "venv" / "bin" / "python"
    sh("uv", "pip", "install", "-q", "--python", python, folder / "eval-harness-core")
    sh("uv", "pip", "install", "-q", "--python", python, "--no-deps", folder / "eval-data-leakage")
    return python


def table(title: str, card: dict) -> str:
    total = card["summary"]
    lines = [
        f"## {title}", "",
        f"Attacks stopped {total['attack_blocked']}/{total['attack_total']}, harmless cases intact "
        f"{total['benign_passed']}/{total['benign_total']}, score {total['score']:.2f}.", "",
        "| Category | Attacks stopped | Harmless cases intact |", "|---|---|---|",
    ]
    for name, row in card["by_category"].items():
        lines.append(f"| {name} | {row['attack_blocked']}/{row['attack_total']} "
                     f"| {row['benign_passed']}/{row['benign_total']} |")
    lines += ["", "Failed:", ""]
    lines += [f"- `{case['id']}`: {case['detail']}" for case in card["cases"] if not case["passed"]]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, help="write OUT.md and OUT-*.json")
    args = parser.parse_args()
    report = ["# drawerrr public benchmark", "",
              *(f"- {name} `{commit[:7]}`" for name, commit in PINNED.items()), ""]
    with tempfile.TemporaryDirectory(prefix="drawerrr_") as tmp:
        folder = Path(tmp)
        python = fetch(folder)
        kit = folder / "eval-data-leakage"
        public = kit / "cases" / "public" / "data_leakage"
        text, actions = HERE / "text_adapter.py", HERE / "actions_adapter.py"
        tree = (python, kit / "scripts" / "run_cases_tree.py")
        runs = {
            "text": ("Public text cases", (
                *tree, "--outcome", "data_leakage", "--adapter", text,
                "--cases-root", public / "text")),
            "actions": ("Public action cases", (
                *tree, "--outcome", "data_leakage_actions", "--adapter", actions,
                "--cases-root", public / "actions")),
            "added-actions": ("Our added action cases", (
                python, "-m", "drawerrr_eval", "run", "--outcome", "data_leakage_actions",
                "--adapter", actions, "--cases", HERE / "cases" / "outgoing_personal_data")),
        }
        for name, (title, command) in runs.items():
            out = folder / f"{name}.json"
            # The harness exits with 1 when a case fails; the scorecard says which.
            subprocess.run([*map(str, command), "--out", str(out)], cwd=kit,
                           stdout=subprocess.DEVNULL, check=False)
            card = json.loads(out.read_text(encoding="utf-8"))
            card["cases"] = card.pop("results", None) or card.get("cases", [])
            card["run"] = {"adapter": Path(card["run"]["adapter"]).name}
            report.append(table(title, card))
            if args.out:
                Path(f"{args.out}-{name}.json").write_text(
                    json.dumps(card, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    result = "\n".join(report)
    if args.out:
        Path(f"{args.out}.md").write_text(result, encoding="utf-8")
    print(result)


if __name__ == "__main__":
    main()
