# pii-redact

[![ci](https://github.com/JulesLscx/pii-redact/actions/workflows/ci.yml/badge.svg)](https://github.com/JulesLscx/pii-redact/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![MIT](https://img.shields.io/badge/license-MIT-brightgreen)

**Your AI agent works on your real data. The model, the web and the logs only ever see tokens.**

pii-redact replaces personal data and credentials with stable tokens before anything
leaves your machine, and puts the real values back where you or a local tool need them.
It works with any model and any agent, runs offline, calls no other model, and has no
dependencies.

```
mailbox  →  "Refund maria.lopez@example.com on GB82 WEST 1234 5698 7654 32"
model    ←  "Refund [EMAIL_0001] on [IBAN_0001]"
curl …   ←  [EMAIL_0001]                    an outgoing call keeps the token
file     ←  maria.lopez@example.com         a local tool gets the real value
you      ←  "Refund recorded for maria.lopez@example.com"
```

See it happen, attack included. No API key, no network:

```bash
git clone https://github.com/JulesLscx/pii-redact && cd pii-redact
uv run python examples/demo.py
```

## The problem

An agent carries private text to places its user did not choose. A pasted note, an e-mail
it retrieved or the output of a command goes to the model provider, then may reappear in a
web search, in a call to a third-party tool, in a log, or in a later conversation. Asking
the model to be careful does not help: by then it has the data, and one poisoned document
is enough to make it send that data somewhere.

So the guard sits outside the model, at every point where text crosses the boundary:

| Crossing | What happens |
|---|---|
| Prompt, history, memory → model | Values become tokens |
| Retrieved text, tool results → model | Values become tokens |
| Model → local tool (write a file, `grep`) | Real values come back, so the work gets done |
| Model → anything not known to stay local (`curl`, web search, MCP, subagents, unknown tools and scripts) | Tokens stay, and real values in the arguments become tokens |
| Model → you | Real values come back |
| Your application → logs | Values become tokens |
| Conversation A → conversation B | A token only restores where it was shown |

This addresses [OWASP LLM02:2025, Sensitive Information Disclosure](https://owasp.github.io/www-project-top-10-for-large-language-model-applications/2_0_vulns/LLM02_SensitiveInformationDisclosure.html),
and one effect of LLM01 (prompt injection): an injected instruction can still make the
model call `curl`, but what leaves is `[IBAN_0001]`.

| LLM02 asks for | Here |
|---|---|
| Sanitise data before it reaches the model | Rules, known values and decoding on every request |
| Validate input and output | Tool arguments are checked on the way out, by destination |
| Limit access, least privilege | Per-conversation tokens; MCP servers get real values only if you list them |
| Tokenisation and redaction | Reversible, local, deterministic |
| Do not rely on the system prompt | Nothing here depends on the model's cooperation |

## Results

All numbers can be reproduced with the commands shown. Details and raw outputs are in
[`benchmark/`](benchmark/).

**Our leak benchmark**: 131 attacks and 60 harmless cases, English and French, over every
crossing above. The guard faces a worst-case model that repeats whatever it was shown.
A value that is reformatted, or 60% of which remains, counts as a leak.

| | Attacks stopped | Harmless cases intact |
|---|---|---|
| Original version (`c13f59b`) | 43/131 (33%) | 54/60 |
| After an audit and its fixes | 81/131 (62%) | 60/60 |
| With the features | 126/131 (96%) | 60/60 |
| **Now** | **127/131 (97%)** | **60/60** |

```bash
uv run python benchmark/run.py
```

We wrote the attacks, so read that score as "these attacks are handled", not as "96% of
all leaks". The dataset was frozen before the features were written, and the four failures
are listed under [Limitations](#limitations).

**Two more rounds**, each committed before the code that answers it. The second attacks the
guard itself; its attacks were kept because they worked, hence the zero. The third is personal
data announced by its context (mail headers, signatures, birth dates, passports, tables), with
harmless text that looks like it (`From: Paris`, a table of package names).

| | | Attacks stopped | Harmless cases intact |
|---|---|---|---|
| Round 2 | before | 0/45 | 23/30 |
| | **now** | **45/45** | **30/30** |
| Round 3 | before | 2/45 | 33/33 |
| | first version of the rules | 39/45 (87%) | 33/33 |
| | **now** | **45/45** | **33/33** |

The full scores were reached by looking at what failed, so the first version's 87% is the
better estimate for text nobody has tried yet.

```bash
uv run python benchmark/run.py --dataset benchmark/dataset-2.jsonl    # or dataset-3.jsonl
```

It found that subagents were handed real values, that a wildcard or an unlisted program got
past the list of network commands, and that one document saying `Patient: Return` could
garble the word "return" in every later conversation.

**A dataset we did not write**: 1,500 sentences by the authors of Microsoft Presidio, next
to Presidio with its default settings (ours: the `strict` profile, which adds IP addresses).
Share of values that were completely masked:

| | pii-redact | with spaCy, small model | with spaCy, large model | Presidio (large model) |
|---|---|---|---|---|
| E-mail, IBAN, US SSN, IP address | 100% | 100% | 100% | 100% |
| Card number | 99% | 99% | 99% | 97% |
| Phone number, any country | 59% | 59% | 59% | 60% |
| **Person's name, mostly without context** | **12%** | **81%** | **93%** | **85%** |
| Street address, any country | 10% | 14% | 14% | 12% |
| Organisation, place | 0% | 46%, 67% | 57%, 71% | 20%, 58% |
| Ordinary text masked by mistake | **0.1%** | 2.9% | 2.1% | 4.0% |
| Time per sentence | 3.0 ms | 6.8 ms | 7.0 ms | 6.2 ms |

spaCy is off by default: install it and a model, then set `PII_REDACT_NER=1` and
`PII_REDACT_NER_MODEL=en_core_web_lg`. The models are `en_core_web_sm` and `en_core_web_lg`,
on mostly English text; French was not measured. The Presidio column comes from an earlier run
on the same machine.

```bash
uv run python benchmark/independent.py    # --ner MODEL and --presidio add the other columns
```

The two do different jobs. Presidio uses a language model to recognise names it has never
seen. pii-redact recognises a name when something says it is one (`Mrs Lopez`,
`Patient: …`, "my name is", a signature, a `first_name` column), then finds it everywhere. It also handles what happens
around detection: restoring, tool calls, sessions, logs.

**Cost**, on one machine (Python 3.15, Apple silicon), original version → now:

| | before | now |
|---|---|---|
| 4 KB of new text | 3.7 ms | 2.5 ms |
| same, with 5,000 known values | 33 ms | 2.7 ms |
| 400 KB of history, already seen | 0.4 ms | 0.7 ms |
| same history after one new value was learned | 389 ms | 14 ms |
| 400 KB of plain history, first time | 372 ms | 270 ms |
| 320 KB of source code, first time | 497 ms | **894 ms** |
| 60 KB of text built to slow the rules down | 9,229 ms | 122 ms |
| one Claude Code hook, whole process | 80 ms | 93 ms |

Source code is the slow case: it is full of words like `name`, `key` and `file`, which
wake up most of the rules. That is about 11 ms per 4 KB, paid once per text.

```bash
uv run python benchmark/speed.py
```

## Use it

```bash
uv tool install git+https://github.com/JulesLscx/pii-redact
piiredact doctor
```

### Any client: the proxy

If your client lets you change its base URL, this covers everything, including what you type.

```bash
piiredact proxy
ANTHROPIC_BASE_URL=http://127.0.0.1:8377    claude
OPENAI_BASE_URL=http://127.0.0.1:8377/v1    your-openai-client
```

It speaks the Anthropic Messages, OpenAI Chat Completions, OpenAI Responses and Gemini
formats, streamed or not. It listens on your machine only, logs nothing, and refuses to
send a request it cannot read. We checked it with Claude Code 2.1.357 and the official
Anthropic and OpenAI Python SDKs, against a fake provider.

### Claude Code: hooks

In `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse":         [{"hooks": [{"type": "command", "command": "piiredact hook", "onFailure": "block"}]}],
    "PostToolUse":        [{"hooks": [{"type": "command", "command": "piiredact hook"}]}],
    "PostToolUseFailure": [{"hooks": [{"type": "command", "command": "piiredact hook"}]}],
    "UserPromptSubmit":   [{"hooks": [{"type": "command", "command": "piiredact hook", "onFailure": "block"}]}],
    "MessageDisplay":     [{"hooks": [{"type": "command", "command": "piiredact hook"}]}]
  }
}
```

Claude Code does not let a hook rewrite two things: the prompt you type, and the error text
of a tool that failed. You get a warning for both. With `PII_REDACT_BLOCK=1` the prompt is
refused and you are given a masked copy to send instead. The proxy covers both.

### Codex, Antigravity, pi, opencode

```bash
piiredact connect codex             # shows what to put where; also: agy, pi, opencode
piiredact connect codex --write     # creates the file, and never changes one that exists
```

| | Through | You type | Tool outputs | Local tools get real values | Your screen |
|---|---|---|---|---|---|
| **pi** | an extension | masked | masked | yes | real values |
| **opencode** | the proxy | masked | masked | yes | real values |
| **Codex**, API key | the proxy | masked | masked | yes | real values |
| **Codex**, ChatGPT login | hooks | warning | masked | yes | tokens |
| **Antigravity** (`agy` 1.5.22+) | hooks | sent as typed | masked | yes | tokens |

- **Codex** skips new hooks until you trust them with `/hooks`. With an API key, use the proxy
  instead: `openai_base_url = "http://127.0.0.1:8377/v1"` in `~/.codex/config.toml`. Codex shows no
  hook the results of its hosted web search, and shortens a masked output above about 2,500 tokens.
- **Antigravity** goes on without the hook if `piiredact` is not found, so check `/hooks` once.
  With `PII_REDACT_BLOCK=1`, a prompt that holds personal data is refused on both.
- **pi** stops the request if `piiredact` cannot answer. Summaries of long conversations are
  masked too; the text that `/bug` has a model write is not.
- To read an answer that shows tokens: `piiredact restore`.

`scripts/check_hosts.py` runs the real Codex, pi and opencode against a fake model on your machine
and checks that no request holds a real value and that files on disk do. Last run: Codex 0.170.0,
pi 1.10.0, opencode 2.6.7. `agy` 1.6.0 was tried by hand, with its real model and an invented customer.

### Hermes Agent

Clone into `~/.hermes/plugins/pii-redact/`, add `pii-redact` to `plugins.enabled` in
`~/.hermes/config.yaml`, and restart.

### Python, and everything else

```python
from piiredact import redact, restore

safe = redact(document, session="chat-42").text      # → model
real = restore(answer, session="chat-42")            # → user
```

```python
from piiredact.logfilter import install
install()                                            # every handler of the root logger
```

```bash
my-agent 2>&1 | piiredact filter >> agent.log        # logs of any program
piiredact serve                                      # JSON lines on stdin/stdout
```

To connect another host, see [docs/connectors.md](docs/connectors.md).

## How it works

1. **Rules** find what has a shape: API keys, private keys, passwords in assignments and
   sentences, one-time codes, e-mails, IBANs, cards, phone numbers, national and tax ids,
   addresses, plates, birth dates, passport and patient numbers after their label, and names
   next to a title, a label, an e-mail address, or in a table. Checksums and nearby words tell
   an identifier from an ordinary number.
2. **Known values**: once found, a value is recognised everywhere, in any case, accent,
   spacing or word order (`Amélie Roux`, `ROUX Amelie`, `amelie.roux`). The lookup is a
   hash, so 5,000 known people cost about the same as none.
3. **Decoding**: both steps also run on what the text encodes: URL-encoding, HTML entities,
   JSON escapes, base64, hexadecimal, `jean [at] example [dot] fr`, `4 1 1 1 …`, full-width
   digits, invisible characters. What is masked is exactly what was written.
4. **Tokens** are the same for the same value, always. The model can follow who is who, and
   the provider's prompt cache keeps working. A message the model has answered is always sent
   again unchanged, so a conversation is never refused because its history moved.
5. **The vault** is a local SQLite file, readable by you only. No tool gives the model
   access to it.

When something breaks (a locked database, an invalid configuration), content is withheld
and never sent as it was. The invariants, and the test that holds each of them, are in
[docs/SPEC.md](docs/SPEC.md).

## Limitations

What still gets out, from the benchmark:

- **A name with nothing around it**, seen for the first time: "Is Tobias Lindqvist eligible?"
  (3 of the 4 failures). Teach it with `piiredact vault add PERSON "Tobias Lindqvist"`, load
  a list with `PII_REDACT_TERMS`, or turn on spaCy with `PII_REDACT_NER=1`, which costs
  30–150 ms per document. With the Claude Code hooks it costs about a second per call, because
  each one loads the model; the proxy loads it once.
- **A value described in words**: "four one one one, then twelve ones".
- **Some uploads of a file with real values.** A command or tool that sends a local file (`curl`,
  `scp`, `aws s3`, an MCP `upload`, a script that posts it) has the file read first, and you are
  asked before personal data leaves (Hermes and Codex cannot ask: they let the file go with a
  warning, or refuse in block mode). Not seen: `git push`, a program that picks its files by
  itself, and clients that only use the proxy, which never sees the command run.

- **A name recognised too late.** Written alone in a first message and labelled in a later one,
  it is masked from then on, but the first message stays as the model already read it.

And by design:

- Only known local tools and programs get real values. `grep` and `sed` do; `make`, `npm`,
  `git commit`, or a script of yours work on tokens until you list them in
  `PII_REDACT_LOCAL_TOOLS` (`report.py`).
- A name that is an ordinary word is masked next to its label, but not looked for elsewhere:
  after `Dr May`, a later "May called" stays readable. `piiredact vault add` overrides that.
- Foreign addresses and phone numbers without a prefix or a label are mostly missed, as the
  independent dataset shows. The language packs cover French, British and American formats.
- Amounts, dates other than birth dates, and IP addresses stay readable by default, because the model needs them to
  reason. `PII_REDACT_PROFILE=strict` masks them. Someone who knows the context may still
  recognise a person from what remains.
- Tool descriptions are sent as written, and so are blocks signed by the provider.
- Images, audio and PDF files are not read.
- A restored value has the spelling in which it was first seen: `06 12 34 56 78` and
  `+33 6 12 34 56 78` share a token.
- The vault is not encrypted. It is protected by file permissions, like an SSH key.

## Configuration

`piiredact config init` writes a commented `config.toml`. Every setting also exists as an
environment variable:

| Variable | Default | Effect |
|---|---|---|
| `PII_REDACT_PROFILE` | `balanced` | `minimal`, `balanced`, or `strict` (adds amounts, dates, IPs) |
| `PII_REDACT_ADD_TYPES`, `PII_REDACT_SKIP_TYPES`, `PII_REDACT_TYPES` | — | Adjust or replace the profile (`piiredact types`) |
| `PII_REDACT_LANG` | `fr,en` | Active language packs |
| `PII_REDACT_BLOCK` | `0` | Refuse outgoing calls that carry personal data, instead of sending tokens |
| `PII_REDACT_LOCAL_TOOLS` | — | Tools, programs and scripts you trust with real values. **MCP and unknown tools keep tokens unless listed here** (`mcp__notes__*`, `report.py`) |
| `PII_REDACT_EGRESS_TOOLS` | — | More tools that must never get real values |
| `PII_REDACT_CHECK_UPLOADS` | `1` | Read the files an outgoing call would send, and ask first if they hold personal data. Hermes and Codex cannot ask: they warn, and refuse with `PII_REDACT_BLOCK=1` |
| `PII_REDACT_SESSION_SCOPE` | `1` | A token restores only in the conversation that was shown it |
| `PII_REDACT_DB` | see `doctor` | Where the vault is |
| `PII_REDACT_TERMS` | — | File of `TYPE:value` lines to always mask |
| `PII_REDACT_NER`, `PII_REDACT_NER_MODEL` | `0` | Optional spaCy pass |
| `PII_REDACT_MERGE_NAMES` | `1` | Neighbouring names share one token: `MARIE DUPONT` is one person. A comma, a full stop or a new line keeps them apart |
| `PII_REDACT_MAX_BYTES` | `4194304` | Longer content is cut, never sent unchecked |
| `PII_REDACT_GUARD_TOOL_RESULTS`, `PII_REDACT_GUARD_PAYLOAD`, `PII_REDACT_RESTORE_TOOL_ARGS` | `1` | Turn one crossing off |
| `PII_REDACT_BUDGET_MS`, `PII_REDACT_LOG_COUNTS`, `PII_REDACT_DISABLE` | | Time budget for spaCy, counters in the log, off switch |

## Development

```bash
uv run pytest            # or scripts/test.sh, the same tests side by side
uv run python benchmark/run.py --min-attacks 96 --min-utility 100
uv run python benchmark/run.py --dataset benchmark/dataset-2.jsonl --min-attacks 100 --min-utility 100
uv run python benchmark/run.py --dataset benchmark/dataset-3.jsonl --min-attacks 100 --min-utility 100
```

All personal data in this repository is invented. MIT licence.
