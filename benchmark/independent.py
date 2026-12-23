"""Recall on a dataset that this project did not write, next to Presidio.

    uv run python benchmark/independent.py      # add --presidio to compare

``benchmark/README.md`` says how to install Presidio for the comparison.

The data is Microsoft's own synthetic evaluation set (presidio-research, MIT):
1,500 sentences, mostly English, with names, addresses and phone formats from
many countries. A value counts as found when all of it was masked. The last
line shows the price of masking: how much of the ordinary text was masked too.

Presidio runs with its default recognisers and its default English model.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import time
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Callable, Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

URL = "https://raw.githubusercontent.com/microsoft/presidio-research/master/data/synth_dataset_v2.json"
SHA256 = "ec08a771ba8135314cafb60752b2295212222ba3a4cd75d73811839c699e0012"
CACHE = Path(tempfile.gettempdir()) / "piiredact-synth_dataset_v2.json"

#: What this project claims to detect, against what needs language understanding.
STRUCTURED = ("EMAIL_ADDRESS", "CREDIT_CARD", "IBAN_CODE", "US_SSN", "PHONE_NUMBER", "IP_ADDRESS")
CONTEXTUAL = ("PERSON", "STREET_ADDRESS", "ORGANIZATION", "GPE", "ZIP_CODE")

Mask = Callable[[str], List[Tuple[int, int]]]


def dataset() -> List[dict]:
    if not CACHE.exists():
        with urllib.request.urlopen(URL, timeout=60) as response:
            CACHE.write_bytes(response.read())
    raw = CACHE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise SystemExit(f"{CACHE} is not the dataset the published numbers refer to")
    return json.loads(raw)


def piiredact_mask(profile: str, ner: str = "", **options: object) -> Mask:
    from piiredact import Redactor, load_settings

    folder = tempfile.mkdtemp()
    config = {"language": ["en", "fr"], "profile": profile, "vault": {"path": f"{folder}/v.db"},
              "ner": {"enabled": bool(ner), "model": ner}, "budget_ms": 60_000, **options}
    settings = load_settings(config=config, use_env=False)
    count = iter(range(10**9))

    def mask(text: str) -> List[Tuple[int, int]]:
        # A new vault each time, so that no sentence helps another.
        from piiredact.vault import Vault

        redactor.vault = Vault(Path(folder) / f"{next(count)}.db")
        redactor._index_epoch = -1
        spans = [(span.start, span.end) for span in redactor.redact(text).spans]
        redactor.vault.close()
        return spans

    redactor = Redactor(settings)
    if ner and redactor.ner.load() is False:
        raise SystemExit(f"spaCy or its model {ner} is not installed")
    return mask


def presidio_mask() -> Mask:
    from presidio_analyzer import AnalyzerEngine

    engine = AnalyzerEngine()

    def mask(text: str) -> List[Tuple[int, int]]:
        return [(hit.start, hit.end) for hit in engine.analyze(text=text, language="en")]

    mask("warm up")
    return mask


def evaluate(mask: Mask, rows: List[dict]) -> Dict[str, object]:
    found: Dict[str, List[bool]] = defaultdict(list)
    whole: List[bool] = []
    ordinary = masked = 0
    spent = 0.0
    for row in rows:
        text = row["full_text"]
        started = time.perf_counter()
        spans = mask(text)
        spent += time.perf_counter() - started
        covered = [False] * len(text)
        for start, end in spans:
            covered[start:end] = [True] * (end - start)
        personal = [False] * len(text)
        for span in row["spans"]:
            start, end = span["start_position"], span["end_position"]
            personal[start:end] = [True] * (end - start)
            if span["entity_type"] == "PERSON" and " " in text[start:end]:
                whole.append(sum(s < end and e > start for s, e in spans) == 1
                             and all(covered[i] for i in range(start, end) if text[i].isalnum()))
            found[span["entity_type"]].append(
                all(covered[i] for i in range(start, end) if text[i].isalnum())
            )
        for index, char in enumerate(text):
            if char.isalnum() and not personal[index]:
                ordinary += 1
                masked += covered[index]
    recall = {name: (sum(hits), len(hits)) for name, hits in found.items()}
    return {"recall": recall, "whole": (sum(whole), len(whole)), "over": 100 * masked / ordinary, "ms": 1000 * spent / len(rows)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--presidio", action="store_true")
    parser.add_argument("--ner", action="append", default=[], metavar="MODEL",
                        help="also run with this spaCy model (repeatable)")
    args = parser.parse_args()
    rows = dataset()
    # The strict profile is the like-for-like one: Presidio masks IPs and dates.
    columns = {"pii-redact (strict)": evaluate(piiredact_mask("strict"), rows)}
    for model in args.ner:
        columns[f"with {model}"] = evaluate(piiredact_mask("strict", model), rows)
    if args.presidio:
        columns["Presidio (default)"] = evaluate(presidio_mask(), rows)

    def line(label: str, cells: List[str]) -> None:
        print(f"| {label} | " + " | ".join(cells) + " |")

    line("fully masked", list(columns))
    print("|---" * (len(columns) + 1) + "|")
    for group in (STRUCTURED, CONTEXTUAL):
        for name in group:
            line(name, ["{}/{} ({:.0f}%)".format(*(r := c["recall"][name]), 100 * r[0] / r[1])
                        for c in columns.values()])
    line("full names given a single token", ["{}/{} ({:.0f}%)".format(*(w := c["whole"]), 100 * w[0] / w[1])
                                             for c in columns.values()])
    line("ordinary text masked by mistake", [f"{c['over']:.1f}%" for c in columns.values()])
    line("time per sentence", [f"{c['ms']:.2f} ms" for c in columns.values()])


if __name__ == "__main__":
    main()
