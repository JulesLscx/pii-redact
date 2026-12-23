"""Pipeline orchestration: detect → tokenise → (later) restore.

Layer order is deliberate, cheapest and most certain first:

1. **token pre-claim** — regions already holding a token are frozen, which is
   what makes the whole operation idempotent and safe to apply at several
   layers of the same request;
2. **deterministic rules** (:mod:`.rules` + :mod:`.lang`) — structured PII for
   the selected languages. What they find is learned immediately;
3. **literal gazetteer** (:mod:`.matcher`) — every value ever tokenised,
   including the ones step 2 found a moment ago, plus the user's terms file;
4. **statistical NER** (:mod:`.ner`) — opt-in, deadline-guarded, and its finds
   feed layer 3 so it never has to see the same value twice.

Layers 1-3 always run: a latency budget must never decide whether a known value
leaks. They are linear in the size of the text, do not depend on the size of the
vault, and are cached separately — rule hits depend only on the text, so when a
new value is learned the history is re-checked against the gazetteer without
running the rules again.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .cache import LruCache
from .config import Settings, load_settings
from .lang import build_rules
from .matcher import LiteralMatcher, parse_terms_file
from .ner import NerBackend
from .normalize import content_hash
from .rules import BARE_TOKEN_RE, TOKEN_RE, Rule, rule_spans, token_spans
from .textview import TextView
from .types import RedactionResult, Span, resolve_overlaps
from .vault import Vault

logger = logging.getLogger(__name__)

#: Appended when the fail-closed guard cuts oversized content. Phrased for the
#: model: it explains the gap so the agent asks for a narrower read instead of
#: silently reasoning on a truncated document.
TRUNCATION_NOTICES = {
    "en": (
        "\n\n[pii-redact] Content truncated locally before transmission "
        "(larger than the scan limit). Re-read a smaller range to get the rest."
    ),
    "fr": (
        "\n\n[pii-redact] Contenu tronqué localement avant transmission "
        "(taille supérieure à la limite de scan). Relancez la lecture sur une "
        "portion plus petite pour obtenir la suite."
    ),
}


#: What the model reads when redaction itself failed. Sending the raw text
#: instead would turn any bug or locked database into a leak.
WITHHELD = "[pii-redact] Content withheld: it could not be checked for personal data."

#: Extra characters scanned past the size limit, so that a value sitting on the
#: cut is recognised as a whole instead of being sent as an unrecognisable half.
_CUT_MARGIN = 512

#: Where tool results carry the bytes of an image, a sound or a PDF. Scanning
#: them finds nothing and masking a stretch of them destroys the file.
_BLOB_KEYS = frozenset({"data", "base64"})
_MIME_KEYS = ("type", "media_type", "mime_type", "mimeType", "mediaType")
_BINARY_MIME_RE = re.compile(r"(?:image|audio|video)/|application/(?:pdf|octet-stream)")


def _is_binary(node: Dict[Any, Any]) -> bool:
    return any(_BINARY_MIME_RE.match(str(node.get(key, ""))) for key in _MIME_KEYS)


#: Integers shorter than this cannot be an account, card or national number.
_MIN_NUMBER_DIGITS = 9


def truncation_notice(languages: Sequence[str]) -> str:
    """Return the notice in the first configured language that has one."""
    for code in languages:
        notice = TRUNCATION_NOTICES.get(code)
        if notice:
            return notice
    return TRUNCATION_NOTICES["en"]


class Redactor:
    """Stateful facade over the vault, the matchers and the caches.

    One instance per process is the intended usage (see
    :func:`piiredact.get_redactor`); it is safe to share across threads.
    """

    def __init__(
        self,
        settings: Optional[Settings] = None,
        vault: Optional[Vault] = None,
    ) -> None:
        self.settings = settings or load_settings()
        self.vault = vault or Vault(self.settings.db_path)
        # The active rule set is composed once, from the neutral pack plus the
        # selected language packs, and re-sorted by priority so "specific
        # before generic" holds across languages and not only within one.
        self.rules: Tuple[Rule, ...] = build_rules(self.settings.languages)
        self.matcher = LiteralMatcher()
        self.ner = NerBackend(self.settings.effective_ner_model)
        self._redact_cache: LruCache[Tuple[str, Tuple[Span, ...], Dict[str, str], bool]] = (
            LruCache(self.settings.cache_entries)
        )
        self._rule_cache: LruCache[Tuple[Span, ...]] = LruCache(self.settings.cache_entries)
        self._index_lock = threading.Lock()
        self._index_epoch = -1
        self._index_row = 0
        self._index_generation = -1
        self._terms_loaded = False

    # -- public API ----------------------------------------------------------

    def redact(
        self,
        text: str,
        deadline_ms: Optional[int] = None,
        session: Optional[str] = None,
    ) -> RedactionResult:
        """Replace every detected PII value with its stable token.

        *session* names the conversation the result is shown to; only that
        conversation will be able to :meth:`restore` the tokens.
        """
        started = time.perf_counter()
        if not text or not self.settings.enabled:
            return RedactionResult(text=text, elapsed_ms=0.0)

        self._load_terms_once()
        digest = content_hash(text)
        cached = self._redact_cache.get(self.vault.generation, digest)
        if cached is not None:
            redacted, spans, tokens, truncated = cached
            self.vault.grant(session, tokens)
            return RedactionResult(
                text=redacted,
                spans=list(spans),
                tokens=dict(tokens),
                truncated=truncated,
                elapsed_ms=(time.perf_counter() - started) * 1000,
                cached=True,
            )

        budget = self.settings.budget_ms if deadline_ms is None else deadline_ms
        deadline = started + (budget / 1000.0)

        limit = self.settings.max_bytes
        truncated = 0 < limit < len(text)
        view = TextView(text[:limit + _CUT_MARGIN] if truncated else text)
        found, generation = self._detect(view, digest, deadline)
        spans = [self._to_original(view, span) for span in found]
        cut = len(view.original)
        if truncated:
            straddling = [s.start for s in spans if s.start < limit < s.end]
            cut = min([limit, *straddling])
            spans = [span for span in spans if span.end <= cut]
        redacted, tokens = self._apply(view.original[:cut], spans)
        if truncated:
            redacted += truncation_notice(self.settings.languages)

        self.vault.grant(session, tokens)
        # Filed under the generation the gazetteer actually saw: a value learned
        # by another thread in the meantime must not be masked by this entry.
        self._redact_cache.put(
            generation, digest, (redacted, tuple(spans), tokens, truncated)
        )
        elapsed = (time.perf_counter() - started) * 1000
        if self.settings.log_counts and spans:
            logger.info(
                "pii-redact: %d span(s) redacted in %.1f ms %s",
                len(spans), elapsed, _counts(spans),
            )
        return RedactionResult(
            text=redacted,
            spans=spans,
            tokens=tokens,
            truncated=truncated,
            elapsed_ms=elapsed,
        )

    def restore(
        self,
        text: str,
        session: Optional[str] = None,
        accept: Optional[Callable[[str], bool]] = None,
    ) -> str:
        """Put the real values back. Unknown tokens are left untouched.

        This is the half that preserves functionality: the model reasons over
        tokens, and the user — or the tool about to run — receives real data.
        A token this *session* was never shown restores to itself, exactly like
        an unknown one, so a guessed or injected token reveals nothing. *accept*
        may refuse individual values, which then stay tokens as well.
        """
        if not text or not self.settings.enabled:
            return text
        if not self.settings.session_scope:
            session = None

        def _value(token: str) -> Optional[str]:
            value = self.vault.value_for(token)
            if value is None or not self.vault.may_restore(session, token):
                return None
            if accept is not None and not accept(value):
                return None
            return value

        def _from_token(match: "Any") -> str:
            value = _value(match.group(0))
            return value if value is not None else match.group(0)

        restored = TOKEN_RE.sub(_from_token, text) if "[" in text else text

        if self.settings.restore_bare_tokens and "_" in restored:
            def _from_bare(match: "Any") -> str:
                value = _value(f"[{match.group(1)}_{match.group(2)}]")
                return value if value is not None else match.group(0)

            restored = BARE_TOKEN_RE.sub(_from_bare, restored)
        return restored

    def redact_obj(
        self,
        obj: Any,
        deadline_ms: Optional[int] = None,
        session: Optional[str] = None,
    ) -> Tuple[Any, int]:
        """Recursively redact a JSON-like structure: strings, keys and numbers.

        Returns ``(new_obj, span_count)``. Working on the parsed structure
        rather than the serialised blob means a replacement can never straddle
        a quote and corrupt the envelope the host is about to parse.
        """
        if isinstance(obj, str):
            return self.redact_payload(obj, deadline_ms=deadline_ms, session=session)
        if isinstance(obj, dict):
            out: Dict[Any, Any] = {}
            count = 0
            for key, value in obj.items():
                if key in _BLOB_KEYS and _is_binary(obj):
                    out[key] = value
                    continue
                new_key = key
                if isinstance(key, str):
                    result = self.redact(key, deadline_ms=deadline_ms, session=session)
                    if result.spans:
                        new_key = result.text
                        count += len(result.spans)
                        while new_key in out:   # two spellings of one value
                            new_key += "+"
                new_value, n = self.redact_obj(value, deadline_ms, session)
                out[new_key] = new_value
                count += n
            return out, count
        if isinstance(obj, (list, tuple)):
            items = []
            count = 0
            for value in obj:
                new_value, n = self.redact_obj(value, deadline_ms, session)
                items.append(new_value)
                count += n
            return items, count
        if isinstance(obj, int) and not isinstance(obj, bool):
            if abs(obj) >= 10 ** (_MIN_NUMBER_DIGITS - 1):
                result = self.redact(str(obj), deadline_ms=deadline_ms, session=session)
                if result.spans:
                    return result.text, len(result.spans)
        return obj, 0

    def redact_payload(
        self,
        payload: str,
        deadline_ms: Optional[int] = None,
        session: Optional[str] = None,
    ) -> Tuple[str, int]:
        """Redact a string that may or may not be JSON.

        Hermes tool results are JSON strings; other hosts hand over raw text.
        Trying the structured path first keeps the JSON valid, and the raw path
        is the fallback — either way the return value is a string of the same
        kind that came in.
        """
        stripped = payload.lstrip()
        if stripped[:1] in "{[":
            try:
                parsed = json.loads(payload)
            except (ValueError, TypeError, RecursionError):
                parsed = None
            if isinstance(parsed, (dict, list)):
                redacted, count = self.redact_obj(parsed, deadline_ms, session)
                if count == 0:
                    return payload, 0
                return json.dumps(redacted, ensure_ascii=False), count
        result = self.redact(payload, deadline_ms=deadline_ms, session=session)
        return result.text, len(result.spans) + int(result.truncated)

    def restore_obj(
        self,
        obj: Any,
        session: Optional[str] = None,
        accept: Optional[Callable[[str], bool]] = None,
    ) -> Any:
        """Recursively restore tokens inside a JSON-like structure."""
        if isinstance(obj, str):
            return self.restore(obj, session, accept)
        if isinstance(obj, dict):
            return {
                self.restore(key, session, accept) if isinstance(key, str) else key:
                self.restore_obj(value, session, accept)
                for key, value in obj.items()
            }
        if isinstance(obj, list):
            return [self.restore_obj(value, session, accept) for value in obj]
        return obj

    def learn(self, entity_type: str, value: str) -> str:
        """Register a value manually; returns its token."""
        token = self.vault.add_literal(entity_type, value)
        self.vault.grant(None, [token])
        return token

    def warm_up(self) -> None:
        """Load terms and known values now rather than on the first call."""
        self._load_terms_once()
        self._sync_index()

    # -- internals -----------------------------------------------------------

    def _detect(
        self, view: TextView, digest: str, deadline: float
    ) -> Tuple[List[Span], int]:
        """Return the spans of *view* and the vault generation they reflect."""
        wanted = self.settings.types
        text = view.text

        # 1-2. Tokens are frozen, then rules run. Neither depends on the vault.
        by_rule = self._rule_cache.get(0, digest)
        if by_rule is None:
            claimed = token_spans(text)
            by_rule = tuple(
                resolve_overlaps(rule_spans(text, wanted, claimed, self.rules))
            )
            self._rule_cache.put(0, digest, by_rule)
        collected = list(by_rule)

        # 3. Learn those values, then look for every known value — so a bare
        #    second mention is caught in the same pass as the anchored first.
        for span in by_rule:
            self.vault.token_for(span.entity_type, span.text)
        generation = self._sync_index()
        claimed = token_spans(text)
        claimed.extend(by_rule)
        collected.extend(self.matcher.spans(text, claimed, wanted))

        # 4. Optional NER, last and strictly budget-gated.
        if (
            self.settings.use_ner
            and len(text) <= self.settings.ner_max_chars
            and time.perf_counter() < deadline
        ):
            by_ner = self.ner.spans(text, wanted, claimed)
            if by_ner:
                for span in by_ner:
                    self.vault.token_for(span.entity_type, span.text)
                collected.extend(by_ner)
                generation = self._sync_index()
                collected.extend(self.matcher.spans(text, claimed, wanted))

        return resolve_overlaps(collected), generation

    def _sync_index(self) -> int:
        """Bring the gazetteer up to date; returns the generation it reflects."""
        with self._index_lock:
            generation = self.vault.generation
            if self._index_epoch != self.vault.epoch:
                self.matcher.clear()
                self._index_epoch = self.vault.epoch
                self._index_row = 0
                self._index_generation = -1
            if self._index_generation != generation:
                for rowid, entity_type, value in self.vault.entries_after(self._index_row):
                    self.matcher.add(entity_type, value)
                    self._index_row = rowid
                self._index_generation = generation
            return generation

    @staticmethod
    def _to_original(view: TextView, span: Span) -> Span:
        """Map a span found on the view back to offsets in the real text."""
        start, end = view.start(span.start), view.end(span.end)
        original = view.original[start:end]
        # Invisible characters inside a value are dropped from what is stored:
        # restoring them would hand the user a broken address.
        text = original if len(original) == len(span.text) else span.text
        return Span(start, end, span.entity_type, text, span.origin)

    def _load_terms_once(self) -> None:
        """Seed the vault from the user's terms file, if configured."""
        if self._terms_loaded:
            return
        self._terms_loaded = True
        path: Optional[Path] = self.settings.terms_path
        if path is None or not path.exists():
            return
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError as exc:
            logger.warning("pii-redact: cannot read terms file %s: %s", path, exc)
            return
        for entity_type, value in parse_terms_file(raw):
            try:
                self.learn(entity_type, value)
            except Exception as exc:
                # The value itself is personal data: log its type only.
                logger.warning(
                    "pii-redact: skipping a %s term: %s", entity_type, type(exc).__name__
                )

    def _apply(self, text: str, spans: Sequence[Span]) -> Tuple[str, Dict[str, str]]:
        """Splice tokens into *text* for the (already disjoint) spans."""
        if not spans:
            return text, {}
        pieces: List[str] = []
        tokens: Dict[str, str] = {}
        cursor = 0
        for span in spans:
            token = self.vault.token_for(span.entity_type, span.text)
            pieces.append(text[cursor:span.start])
            pieces.append(token)
            tokens[token] = span.text
            cursor = span.end
        pieces.append(text[cursor:])
        return "".join(pieces), tokens


def _counts(spans: Sequence[Span]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for span in spans:
        out[span.entity_type] = out.get(span.entity_type, 0) + 1
    return out
