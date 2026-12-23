#!/bin/sh
# Every test file in its own process, side by side. Same checks as `uv run
# pytest`, sooner. Latency tests run alone afterwards so that the others do not
# distort their timings.
cd "$(dirname "$0")/.." || exit 1
uv sync -q || exit 1
out=$(mktemp -d)
for file in tests/test_*.py; do
    case $file in *latency*) continue ;; esac
    name=$(basename "$file" .py)
    (uv run --no-sync python -m pytest "$file" "$@" >"$out/$name" 2>&1 || echo "$name" >>"$out/failed") &
done
wait
uv run --no-sync python -m pytest tests/test_latency.py "$@" >"$out/test_latency" 2>&1 || echo test_latency >>"$out/failed"
tail -qn 1 "$out"/test_*
if [ -f "$out/failed" ]; then
    while read -r name; do cat "$out/$name"; done <"$out/failed"
    exit 1
fi
