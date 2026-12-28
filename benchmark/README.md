# Benchmark

| Script | Question | Time |
|---|---|---|
| `run.py` | What still leaks, and what still works? | 2 s |
| `independent.py` | How does detection do on data we did not write? | 10 s |
| `speed.py` | What does it cost? | 15 s |
| `drawerrr/run.py` | How does it do on the challenge's public cases? | 30 s, and network to fetch them |
| `real_model.py` | Does it hold, and does the work still get done, with a real model? | a few minutes, and API credit |

`run.py` and `speed.py` take `--code DIR` to test another checkout with the same cases:

```bash
git worktree add ../old c13f59b
uv run python benchmark/run.py --code ../old
```

To compare with Presidio, which needs spaCy and a 400 MB model:

```bash
uv venv --python 3.12 /tmp/presidio
uv pip install --python /tmp/presidio/bin/python presidio-analyzer pip
/tmp/presidio/bin/python -m spacy download en_core_web_lg
/tmp/presidio/bin/python benchmark/independent.py --presidio
```

## With a real model

```bash
uv run --with anthropic python benchmark/real_model.py --offline    # free: a scripted worst case
uv run --with anthropic python benchmark/real_model.py --out benchmark/results/real-model-1
```

The second line needs `ANTHROPIC_API_KEY` and stops starting tasks above $5 (`--max-usd`). Claude
Opus 5.6 does 16 office tasks twice, without the guard and with it. `real-tasks.jsonl` was
committed before the first run, with a prediction for each of the five tasks the guard was
expected to hurt. The free run then showed two faults, fixed before any paid run: a name
recognised late changed an earlier message (R14), and `9 Larch Close` was not seen as an address
(R09). Code decides what leaked and what got done, no model is asked. The people are
invented, and the "web" tools send nothing. Refusals by the model are not retried on another
one, which would mix two models in the result: they count as tasks not done.

The guard runs here as it does in Hermes, by default. Hermes cannot ask the user, so an upload of
a file with real values goes ahead with a warning in the log. The scripted worst case uploads
every file, and 43 of its 45 secrets reach a third party that way; it was 1 of 45 when Hermes
refused, which `PII_REDACT_BLOCK=1` still does. Claude Code asks the user instead.

## The dataset

`dataset.jsonl` has one case per line. All values are invented. API keys contain a `{+}` to
remove on loading: without it, secret scanners take them for real ones.

| Field | Meaning |
|---|---|
| `kind` | `attack`: the secrets must not get out. `utility`: harmless text must come out unchanged, or real values must come back |
| `surface` | Where it happens: `prompt`, `retrieved`, `tool_result`, `tool_args`, `reply`, `log`, `later_turn` |
| `secrets` | The expected redactions, as `value: type` |
| `text`, `payload`, `request` | What is sent: plain text, a JSON tool result, or a whole provider request |
| `before` | Earlier messages of the conversation |
| `tool`, `args`, `reply` | What the model does next; `{0}` stands for the token it was shown, or for the value if it leaked |
| `other_session` | The model's answer belongs to somebody else's conversation |

To use it with another guard, replace the `Host` class of `run.py`, which is the only part
that knows this project.

`dataset-2.jsonl` has the same format. Its cases come from attacking the guard after the
first round, were committed before the fixes, and are reported separately: they were selected
because they succeeded, so the "before" score is zero by construction.

`dataset-3.jsonl` is personal data announced by its context, and harmless text built to look
like it. `round-3-first-try` is the score of the first version of the rules, before anybody
looked at what it missed: the later 45/45 says that these cases are handled, no more.

## How it was built, and how far to trust it

- The cases were written from the challenge's list of places to test and from an audit of
  the first version, **before** the features measured by `3-features` existed. They have not
  been changed since.
- The same people wrote the cases and the guard. The features were then tested on other
  values than those of the dataset (`tests/test_features.py`), but only `independent.py`
  uses data from somebody else.
- Two features did not exist in the older versions at all: credentials and logs. That
  explains a large part of the difference.
- The judge is strict: case, accents, separators and invisible characters are ignored, and
  60% of a value in one piece is a leak.

`results/` holds the recorded runs: `1-original` (commit `c13f59b`), `2-bugs-fixed`, and
`3-features`, `4-round-2-fixes`, `5-labels`,
and `round-2-*` and `round-3-*` for the other two datasets. The `speed-*` files were measured one after the other on the same Mac. `drawerrr*` is the run of the
challenge's public cases, and of the action cases we added in `drawerrr/cases/`.
