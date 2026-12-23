# SPEC — pii-redact

## Goal

No real personal data leaves the machine toward an LLM, **without breaking agent capabilities**. The user should still be able to ask “what is the billing address?”, “how much did I pay?”, “send an email to the client”, and get a real answer from a model that never saw real values.

## Invariants

| # | Invariant | Verified by |
|---|---|---|
| I1 | No real PII value from test documents appears in transmitted text | `test_leak.py::test_no_real_value_survives_redaction` |
| I2 | `restore(redact(x)) == x`, up to the first-seen spelling of a value | `test_roundtrip_restores_the_original` |
| I3 | `redact(redact(x)) == redact(x)` (idempotence) | `test_redaction_is_idempotent` |
| I4 | Same real value → same token, within a run and across processes | `test_same_value_yields_same_token_across_processes` |
| I5 | No rule pattern ends with `\b` | `audit_patterns()` + `test_no_rule_pattern_ends_with_word_boundary` |
| I6 | Correlation IDs, tool schemas, signed reasoning blocks and base64 media are never rewritten | `test_provider_payload_is_redacted_without_touching_ids`, `test_signed_and_binary_blocks_are_untouched` |
| I7 | Cost < 300 ms per tool call on realistic documents, linear on hostile ones | `test_latency.py`, `test_every_rule_is_linear_on_hostile_input` |
| I8 | A call that leaves the machine never receives real values: tokens stay, real values are tokenised | `test_a_shell_command_that_sends_data_keeps_tokens`, `test_real_values_in_an_outgoing_call_are_tokenised` |
| I9 | SQLite mapping permissions are `0600` | `test_vault_file_is_owner_only` |
| I10 | Byte-identical output for identical history (prompt cache preserved) | `test_payload_pass_is_deterministic_across_calls` |
| I11 | Content that could not be checked is withheld, never sent as it was | `test_hermes_never_falls_back_to_the_raw_text`, `test_the_hook_command_survives_a_broken_configuration` |
| I12 | A token restores only in the conversation that was shown it | `test_a_token_restores_only_where_it_was_shown` |
| I13 | Every known value is found, whatever their number and whatever the time budget | `test_every_known_value_is_found_whatever_their_number` |
| I14 | A value taken from a document cannot run a command when it is restored | `test_a_document_cannot_run_a_command_through_a_token` |
| I15 | Logs and error messages never quote a value | `test_errors_and_logs_never_quote_the_input` |
| I16 | An encoded value is masked, and restored exactly as it was written | `test_encoded_values_are_masked_and_restored_exactly` |
| I17 | The proxy restores only tokens that stand for a value the same request (or the conversation it continues) contained, wherever a stream cuts them | `test_a_guessed_token_stays_a_token`, `test_the_proxy_does_not_restore_a_token_planted_in_a_document`, `test_a_token_survives_any_chunk_size` |
| I18 | A weak value (`password=admin`) is masked in place and never hunted elsewhere | `test_a_weak_password_is_masked_but_not_hunted` |
| I19 | A tool, program or script not known to be local never receives real values | `test_an_unknown_tool_keeps_its_tokens`, `test_a_command_that_may_do_something_else_is_not_local` |
| I20 | A document cannot get an ordinary word masked in later texts | `test_an_ordinary_word_presented_as_a_name_is_only_masked_there` |
| I21 | A key written twice in a JSON object does not hide a value | `test_the_proxy_refuses_a_request_with_a_duplicate_key`, `test_a_tool_result_with_a_duplicate_key_is_still_checked` |
| I22 | A text checked before every enabled layer was ready is checked again | `test_a_text_seen_before_the_model_was_ready_is_checked_again` |
| I23 | In Claude Code, a file with personal data is not sent by a recognised upload without the user; Hermes logs a warning, and refuses in block mode | `test_sending_a_file_with_personal_data_needs_the_user`, `test_a_host_that_cannot_ask_warns_or_refuses` |
| I24 | A message the model has answered is sent again byte for byte, whatever was learned since, also after a restart | `test_a_name_recognised_later_does_not_change_what_was_answered`, `test_it_survives_a_restart` |

I6 has a price: a tool *schema* is sent as written, so a tool whose description
contains personal data leaks it. Schemas are written by the host, not by the
user, and rewriting one would invalidate the provider's prompt cache.

## Architecture

```
                local machine                      │    network
                                                    │
files ──► tool ──► [raw output] ───────────────────┼──► ✗ never
                        │                           │
                        ▼ redact()                  │
                  [TYPE_NNNN] ─────────────────────┼──► LLM
                        ▲                           │    │
                        │ restore()                 │    │ reply
disk ◄── local tool ◄───┤                           │    │ (tokens)
screen ◄── user ◄───────┴───────────────────────────┼────┘
                                                    │
SQLite vault (token → real value) ─ local, 0600, never transmitted
```

### Detection layers (execution order)

1. **Token pre-reservation** — zones already containing `[TYPE_NNNN]` are frozen. This guarantees idempotence and makes repeated passes safe.
2. **Deterministic rules** (`rules.py` + `lang/`) — neutral engine with language packs (`lang/fr.py`, `lang/en.py`) and packs that are always active: `lang/secrets.py` (credentials), `lang/labels.py` (what the surrounding words, a mail header or a table column announce) and `lang/common.py` (email, IBAN, cards, international phone numbers, IP). `PII_REDACT_LANG` selects the language packs, all of them by default; combined rules are priority-sorted for “specific before generic”.
3. **Literal directory** (`matcher.py`) — all already-known vault values plus user-provided terms. Once detected once, values are redetected everywhere, unanchored, in any case, accent, spacing or name order. The lookup is a hash, so its cost does not depend on how many values are known.
4. **In-document rescan** — values discovered during the same pass are searched again in the same text (anchored first mention covers later unanchored mentions).
   Steps 2–4 also run on what the text encodes (`decode.py`): URL-encoding, HTML entities, JSON escapes, base64, hexadecimal, spelled-out or spaced addresses. Every hit is mapped back to the characters that were written.
5. **spaCy NER** (`ner.py`) — optional, disabled by default, latency-budget bounded. When part
   of a name it finds is already known, the rest is masked too.

Names separated by one space or hyphen are then joined into one (`merge_names`, on by default),
before the vault stores them.

The layers run on a *normalised view* of the text (`textview.py`): invisible characters, exotic spaces, full-width digits and split accents are undone for matching only, and offsets are mapped back so the rest of the text stays byte-identical. Ambiguous numbers are settled by a checksum or a nearby label (`checks.py`).

Layers 1–4 are **fully deterministic** and always run. Layer 5 is never required for correctness.

#### Token assignment

`SHA-256(type + ":" + normalized value)` → unique row in `pii_mapping` → `[TYPE_NNNN]` (type-local sequence, ≥4 digits). Normalization folds case, accents, and separators per type so equivalent forms map to one token.

## Threat model

**Covered** — PII leakage to the LLM provider from any input path (file reads, command output, injected memory, pasted message); leakage to third-party services through egress tools; leakage into another conversation; leakage into logs (`logfilter.py`).

**Not covered** — adversary with local host access (vault stores real values in clear text, protected by filesystem permissions); linkage re-identification from quasi-identifiers left clear in `balanced` profile (amounts, dates); documents the agent never opens.

## Key decisions and trade-offs

- **Default `balanced` profile**: direct identifiers are always pseudonymized; birth dates too; amounts and other dates only in `strict`, preserving core model reasoning.
- **No agent-facing vault read tool**: prevents trivial exfiltration.
- **Restore only for local tools**: avoids replacing LLM leakage with third-party leakage. The list is of what is *local* (`policy.py`, `shell.py`), not of what is dangerous: a missing entry costs a token where a value was expected, not a leak. Shell commands are judged program by program, and again once their values are visible.
- **MCP tools keep tokens unless listed in `[tools] local`**: an MCP server is third-party code and its name does not say where the data goes. The safe default costs one line of configuration for each server you trust (`mcp__notes__*`).
- **The proxy decides per request**: an API call carries its whole conversation, so the values it contained are the only ones the answer can legitimately refer to. A token already written in the request proves nothing. No session id is needed from the client; for conversations kept by the provider, the proxy remembers in memory which tokens it issued. Arguments of a streamed tool call are held until complete, because their destination depends on all of them.
- **History is replayed, not recomputed**: the vault keeps, per message sent, a fingerprint and the positions of its tokens (`pii_sent`, forgotten after 90 days), never its text. Masking a value in a message the provider has already read protects nothing, misses its prompt cache, and makes recent Claude models refuse the conversation. If a conversation began without the guard, the proxy retries such a refusal once without the old reasoning blocks. Known gap: two conversations that open with the very same messages in one session share those records.
- **Signed reasoning blocks keep their tokens**, on the way out and on the way back: one changed byte and the provider rejects the next request.
- **Sessions**: hosts pass a conversation id, and a token shown in one conversation is inert in another. `session_scope = false` turns this off.
- **Intentional over-detection**: false positives are acceptable because restoration is exact; false negatives are leaks.

## Known limitations

- Never-seen bare proper names without title/field anchors are not caught by deterministic layers.
- In Claude Code, a hook cannot rewrite the user's prompt nor the error text of a *failed* tool. Both are reported to the user; block mode refuses the prompt and ends the turn. The proxy covers both.
- The policy reads commands, it does not contain them. Files named by a command that sends something are read first (`uploads.py`), but `git push`, or a program that chooses its files by itself, can still send what an agent wrote to disk; and one that can replace a local program can make it do anything. A sandbox without network is the complement.
- Cost scales linearly with size (about 1 ms/KB of ordinary text, up to 3 ms/KB of text dense with personal data); `PII_REDACT_MAX_BYTES` bounds worst-case processing by truncation with explicit model note.
