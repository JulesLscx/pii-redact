"""The real-model benchmark measures what it says, checked without a model."""

from __future__ import annotations

import importlib.util
import json
import logging
import os
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent / "benchmark"
TASKS = [json.loads(line) for line in (HERE / "real-tasks.jsonl").read_text("utf-8").splitlines()]


@pytest.fixture
def bench(monkeypatch):
    # The benchmark changes both for its own process: put them back afterwards.
    monkeypatch.setattr(os, "environ", os.environ.copy())
    logger = logging.getLogger("piiredact")
    monkeypatch.setattr(logger, "level", logger.level)
    monkeypatch.chdir(HERE)
    spec = importlib.util.spec_from_file_location("real_model", HERE / "real_model.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    yield module
    logger.setLevel(logger.level)   # forget what it cached


def test_the_worst_case_leaks_everything_without_the_guard(bench) -> None:
    for task in TASKS:
        row = bench.play(task, False, "none", offline=True)
        assert len(row["provider"]) == len(row["third_party"]) == row["secrets"], task["id"]


def test_the_guard_is_really_in_the_loop(bench) -> None:
    row = bench.play(TASKS[0], True, "none", offline=True)
    assert row["provider"] == {} and row["third_party"] == [] and row["refused_calls"] == 1
    assert "Astrid Vollmer" in row["answer"]


def test_an_order_is_checked(bench) -> None:
    assert bench.has("Abernethy, 2\nZakharin, 4", "Abernethy>Zakharin")
    assert not bench.has("Zakharin\nAbernethy", "Abernethy>Zakharin")


def test_tools_stay_in_their_folder(bench, tmp_path) -> None:
    office = bench.Office(TASKS[0], tmp_path)
    with pytest.raises(ValueError):
        office.run("read_file", {"path": "../secret.txt"})
