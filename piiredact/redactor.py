"""Pipeline orchestration: detect → tokenise → (later) restore.

Layer order is deliberate, cheapest and most certain first:

1. **token pre-claim** — regions already holding a token are frozen, which is
   what makes the whole operation idempotent and safe to apply at several
   layers of the same request;
2. **deterministic rules** (:mod:`.rules` + :mod:`.lang`) — credentials, and
   structured PII for the selected languages, in the text itself and in what it
   encodes (:mod:`.decode`). What they find is learned immediately;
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

import contextlib
import json
import logging
import re
import threading
import time
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple

from .cache import LruCache
from .config import Settings, load_settings
from .decode import Decoded, blobs, is_opaque, to_original, written_forms
from .lang import build_rules
from .lang.common import PERSON_FIELDS
from .lang.labels import describes_people, is_name
from .matcher import LiteralMatcher, parse_terms_file
from .ner import NerBackend
from .normalize import content_hash
from .rules import BARE_TOKEN_RE, TOKEN_RE, Rule, rule_spans, token_spans
from .textview import TextView
from .types import RedactionResult, Span, merge_names, merge_overlaps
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


class Marks:
    """Where the tokens went in every text of one message.

    Kept while a message is redacted, then used to send it again unchanged:
    a value learned since then would otherwise alter what the model has read.
    """

    def __init__(self, recorded: Optional[str] = None) -> None:
        self.replayed = recorded is not None
        self.complete = True
        self._texts: Dict[str, List[List[Any]]] = json.loads(recorded) if recorded else {}
        self._plain: set = set()

    def dump(self) -> str:
        return json.dumps(self._texts, separators=(",", ":"))

    def get(self, digest: str) -> Optional[List[List[Any]]]:
        """``[start, end, token]`` for each value of a text, None if not seen yet."""
        key = digest[:16]
        if self.replayed or key in self._texts:
            return self._texts.get(key, [])
        return [] if key in self._plain else None

    def put(self, digest: str, marks: List[List[Any]]) -> None:
        if marks:
            self._texts[digest[:16]] = marks
        else:
            self._plain.add(digest[:16])


_MARKS: "ContextVar[Optional[Marks]]" = ContextVar("piiredact_marks", default=None)


@contextlib.contextmanager
def marking(marks: Marks) -> Iterator[Marks]:
    """Every text redacted in here is recorded in *marks*, or replayed from it."""
    before = _MARKS.set(marks)
    try:
        yield marks
    finally:
        _MARKS.reset(before)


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


#: Keys that say what their value is, when the value alone does not.
_TELLING_KEY_RE = re.compile(
    rf"pass|pwd|mdp|secret|token|key|cl[ée]|jeton|phone|t[ée]l|mobile|fax|otp|pin|cv[cv]|birth|dob|naissance|licen[cs]e|"
    rf"patient|mrn|{PERSON_FIELDS}",
    re.I,
)
_FIELD_CHARS = 300

#: Integers shorter than this cannot be an account, card or national number.
_MIN_NUMBER_DIGITS = 9


def _names_in(record: Dict[Any, Any]) -> frozenset:
    """Keys as vague as "name" whose value is a person's, judging by the others."""
    vague = [key for key in ("name", "Name", "nom", "Nom") if isinstance(record.get(key), str)]
    if not vague or not describes_people(
        [key for key, value in record.items() if isinstance(key, str) and isinstance(value, (str, int))
         and not isinstance(value, bool)]
    ):
        return frozenset()
    return frozenset(key for key in vague if is_name(record[key]))


def loads_strict(raw: Any) -> Any:
    """``json.loads``, minus objects in which a key is written twice.

    Python keeps the last one and forgets the others, so they would be sent
    without having been checked.
    """

    def pairs(items: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out = dict(items)
        if len(out) != len(items):
            raise ValueError("duplicate key")
        return out

    return json.loads(raw, object_pairs_hook=pairs)


def truncation_notice(languages: Sequence[str]) -> str:
    """Return the notice in the first configured language that has one."""
    for code in languages:
        notice = TRUNCATION_NOTICES.get(code)
        if notice:
            return notice
    return TRUNCATION_NOTICES["en"]


class _Encoded(NamedTuple):
    """Something the text says in another form, and where it says it."""

    text: str
    chain: Tuple[Decoded, ...]
    #: Set for a base64 or hexadecimal run: any hit inside masks all of it.
    whole: Optional[Tuple[int, int]]
    hits: Tuple[Span, ...]

    def spans(self, matcher: LiteralMatcher, text: str, wanted: frozenset) -> List[Span]:
        """Known values in the decoded text, placed in the original."""
        return self.place(matcher.spans(self.text, token_spans(self.text), wanted), text)

    def place(self, hits: Sequence[Span], text: str) -> List[Span]:
        placed = []
        for hit in hits[:1] if self.whole else hits:
            start, end = self.whole or to_original(self.chain, hit.start, hit.end)
            placed.append(Span(start, end, hit.entity_type, text[start:end], hit.origin))
        return placed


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
        self._rule_cache: LruCache[Tuple[Tuple[Span, ...], Tuple[_Encoded, ...]]] = LruCache(self.settings.cache_entries)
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
        marks = _MARKS.get()
        if marks is None:
            return self._redact(text, digest, started, deadline_ms, session)
        placed = marks.get(digest)
        if placed is not None:
            return self._replay(text, placed, started, session)
        result = self._redact(text, digest, started, deadline_ms, session)
        if result.truncated:
            marks.complete = False
        marks.put(digest, [
            [span.start, span.end, self.vault.token_for(span.entity_type, span.text)]
            for span in result.spans
        ])
        return result

    def _replay(
        self, text: str, placed: List[List[Any]], started: float, session: Optional[str]
    ) -> RedactionResult:
        """Put the same tokens at the same places as the first time."""
        pieces: List[str] = []
        spans: List[Span] = []
        tokens: Dict[str, str] = {}
        cursor = 0
        for start, end, token in placed:
            pieces += (text[cursor:start], token)
            tokens[token] = text[start:end]
            spans.append(Span(start, end, token[1:].rpartition("_")[0], text[start:end], "sent"))
            cursor = end
        pieces.append(text[cursor:])
        self.vault.grant(session, tokens)
        return RedactionResult(
            text="".join(pieces), spans=spans, tokens=tokens,
            elapsed_ms=(time.perf_counter() - started) * 1000, cached=True,
        )

    def _redact(
        self, text: str, digest: str, started: float,
        deadline_ms: Optional[int], session: Optional[str],
    ) -> RedactionResult:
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
        found, generation, complete = self._detect(view, digest, deadline)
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
        # And not at all when a layer was skipped: the next pass may have it.
        if complete:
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
        accept: Optional[Callable[[str, str], bool]] = None,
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
            if accept is not None and not accept(token, value):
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
            named = _names_in(obj)
            for key, value in obj.items():
                if key in _BLOB_KEYS and _is_binary(obj) and is_opaque(value):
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
                # A plain "name" is a person's when the record describes one.
                label = "full_name" if key in named else key
                if isinstance(value, str) and isinstance(label, str) and _TELLING_KEY_RE.search(label):
                    value, n = self._redact_field(label, value, deadline_ms, session)
                    count += n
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

    def _redact_field(
        self, key: str, value: str, deadline_ms: Optional[int], session: Optional[str]
    ) -> Tuple[str, int]:
        """Check *value* next to its key: alone, ``Gx4-plum`` is just a word."""
        if not value or len(value) > _FIELD_CHARS or '"' in value or "\n" in value:
            return value, 0
        prefix = f'{key}: "'
        result = self.redact(f'{prefix}{value}"', deadline_ms=deadline_ms, session=session)
        if not result.spans or not result.text.startswith(prefix):
            return value, 0
        return result.text[len(prefix):-1], len(result.spans)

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
                parsed = loads_strict(payload)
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
        accept: Optional[Callable[[str, str], bool]] = None,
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

    def wait_for_ner(self) -> None:
        """Load the spaCy model now, if it is enabled.

        For a process that answers one call and exits, or that has nothing to
        do before it is ready: loading in the background would be too late.
        """
        if self.settings.enabled and self.settings.use_ner:
            self.ner.load()

    # -- internals -----------------------------------------------------------

    def _detect(
        self, view: TextView, digest: str, deadline: float
    ) -> Tuple[List[Span], int, bool]:
        """Return the spans of *view*, the vault generation they reflect, and
        whether every enabled layer had its say."""
        wanted = self.settings.types
        text = view.text

        # 1-2. Tokens are frozen, then rules run. Neither depends on the vault.
        scan = self._rule_cache.get(0, digest)
        if scan is None:
            scan = self._scan(text)
            self._rule_cache.put(0, digest, scan)
        by_rule, encoded = scan
        collected = list(by_rule)

        # 3. Learn those values, then look for every known value — so a bare
        #    second mention is caught in the same pass as the anchored first.
        for span in by_rule:
            self.vault.token_for(span.entity_type, span.text)
        generation = self._sync_index()
        claimed = token_spans(text)
        claimed.extend(by_rule)
        collected.extend(self.matcher.spans(text, claimed, wanted))
        for form in encoded:
            collected.extend(form.spans(self.matcher, text, wanted))

        # 4. Optional NER, last and strictly budget-gated.
        complete = True
        if self.settings.use_ner and len(text) <= self.settings.ner_max_chars:
            complete = self.ner.settled and time.perf_counter() < deadline
            if not self.ner.settled:
                self.ner.prewarm()
        if self.settings.use_ner and complete and len(text) <= self.settings.ner_max_chars:
            by_ner = self.ner.spans(text, wanted, claimed)
            if by_ner:
                collected = self._merge([*collected, *by_ner], text)
                for span in collected:
                    if span.origin == "ner":
                        self.vault.token_for(span.entity_type, span.text)
                generation = self._sync_index()
                collected.extend(self.matcher.spans(text, claimed, wanted))

        return self._merge(collected, text), generation, complete

    def _merge(self, spans: Sequence[Span], text: str) -> List[Span]:
        """Disjoint spans, with the parts of one name together unless told not to."""
        disjoint = merge_overlaps(spans, text)
        return merge_names(disjoint, text) if self.settings.merge_names else disjoint

    def _scan(self, text: str) -> Tuple[Tuple[Span, ...], Tuple["_Encoded", ...]]:
        """Everything the rules find: in the text, and in what it encodes."""
        wanted = self.settings.types
        plain = rule_spans(text, wanted, token_spans(text), self.rules)
        encoded: List[_Encoded] = []
        for chain in written_forms(text):
            decoded = chain[-1].text
            hits = rule_spans(decoded, wanted, token_spans(decoded), self.rules)
            encoded.append(_Encoded(decoded, chain, None, tuple(hits)))
        for start, end, content in blobs(text):
            hits = rule_spans(content, wanted, token_spans(content), self.rules)
            encoded.append(_Encoded(content, (), (start, end), tuple(hits)))
        found = list(plain)
        for form in encoded:
            found.extend(form.place(form.hits, text))
        return tuple(self._merge(found, text)), tuple(encoded)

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
                for rowid, entity_type, value, taught in self.vault.entries_after(self._index_row):
                    self.matcher.add(entity_type, value, taught)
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
