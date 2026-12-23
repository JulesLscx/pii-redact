"""SQLite mapping store — the only place a real value is ever written.

The vault is strictly local: it holds ``token -> real value`` so the pipeline
can put the real data back after the model has answered. It is created with
``0600`` permissions inside a ``0700`` directory because its contents are, by
construction, the exact material we are keeping off the network.

Concurrency: a Hermes session is multi-threaded (delegated tool calls,
background workers) and several processes can share one home (gateway, CLI,
kanban workers). The connection therefore runs in WAL mode with
``check_same_thread=False`` behind an ``RLock``, and every write is a single
``INSERT ... ON CONFLICT`` so two racing threads converge on the same token
instead of allocating two.
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .normalize import hash_value

SCHEMA = """
PRAGMA journal_mode=WAL;

-- Local-only correspondence table. Never transmitted, never summarised into
-- a prompt: the model only ever sees the `token` column's shape.
CREATE TABLE IF NOT EXISTS pii_mapping (
    token       TEXT PRIMARY KEY,
    entity_type TEXT NOT NULL,
    real_value  TEXT NOT NULL,
    value_hash  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    UNIQUE(entity_type, value_hash)
);

CREATE TABLE IF NOT EXISTS pii_counters (
    entity_type TEXT PRIMARY KEY,
    next_seq    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pii_type ON pii_mapping(entity_type);

-- Which conversation was shown which token. Restoring is limited to these, so
-- guessing "[EMAIL_0001]" in one session never reveals another session's data.
CREATE TABLE IF NOT EXISTS pii_grants (
    session TEXT NOT NULL,
    token   TEXT NOT NULL,
    PRIMARY KEY (session, token)
) WITHOUT ROWID;

-- Values the user registered by hand, as opposed to those found in a text.
CREATE TABLE IF NOT EXISTS pii_taught (
    token TEXT PRIMARY KEY
) WITHOUT ROWID;

-- Where the tokens went in each message already sent, so that it can be sent again
-- byte for byte. Fingerprints and positions: neither the text nor its values.
CREATE TABLE IF NOT EXISTS pii_sent (
    message BLOB PRIMARY KEY,
    marks   TEXT NOT NULL,
    day     INTEGER NOT NULL
) WITHOUT ROWID;

-- Bumped on every deletion, so other processes know to drop what they cached.
CREATE TABLE IF NOT EXISTS pii_meta (
    key TEXT PRIMARY KEY,
    n   INTEGER NOT NULL
);
"""


#: Days after which a message that was sent is forgotten, and how many of them
#: are kept in memory.
SENT_DAYS = 90
_SENT_IN_MEMORY = 50_000

#: Grant recorded when the host gives no session id: restorable from anywhere.
ANY_SESSION = "*"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Vault:
    """Deterministic ``value <-> token`` store backed by SQLite."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self._token_cache: Dict[str, str] = {}   # value_hash -> token
        self._value_cache: Dict[str, str] = {}   # token -> real value
        self._literal_cache: Dict[Tuple[str, str], str] = {}  # (type, raw) -> token
        self._grants: Dict[str, Set[str]] = {}   # session -> tokens shown to it
        self._sent: Dict[bytes, str] = {}   # message fingerprint -> its marks
        self._sent_pruned = False
        self._generation = 0
        self._epoch = 0
        self._prepare_paths()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()
            self._data_version = self._read_data_version()
            self._state = self._read_state()
        self._harden_permissions()

    # -- lifecycle -----------------------------------------------------------

    def _prepare_paths(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass

    def _harden_permissions(self) -> None:
        """Restrict the DB (and its WAL siblings) to the owner."""
        for suffix in ("", "-wal", "-shm"):
            target = Path(str(self.path) + suffix)
            try:
                if target.exists():
                    os.chmod(target, 0o600)
            except OSError:
                pass

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "Vault":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- token allocation ----------------------------------------------------

    @property
    def generation(self) -> int:
        """Bumped on every new mapping.

        Callers cache derived artefacts (the literal gazetteer, redaction
        results) keyed on this counter, so a new value invalidates them without
        any cross-object bookkeeping. Values learned by *another process*
        sharing the vault count too: SQLite's ``data_version`` says in
        microseconds whether anyone else has written.
        """
        with self._lock:
            version = self._read_data_version()
            if version != self._data_version:
                self._data_version = version
                state = self._read_state()
                if state[1] != self._state[1]:
                    self._drop_caches()
                if state != self._state:
                    self._state = state
                    self._generation += 1
            return self._generation

    @property
    def epoch(self) -> int:
        """Bumped when mappings were deleted: derived indexes must be rebuilt."""
        return self._epoch

    def _read_data_version(self) -> int:
        return int(self._conn.execute("PRAGMA data_version").fetchone()[0])

    def _read_state(self) -> Tuple[int, int]:
        """``(last mapping row, number of deletions)``."""
        row = self._conn.execute(
            "SELECT (SELECT COALESCE(MAX(rowid), 0) FROM pii_mapping), "
            "(SELECT COALESCE(SUM(n), 0) FROM pii_meta WHERE key = 'deletions')"
        ).fetchone()
        return int(row[0]), int(row[1])

    def _drop_caches(self) -> None:
        self._token_cache = {}
        self._value_cache = {}
        self._literal_cache = {}
        self._grants = {}
        self._epoch += 1

    def token_for(self, entity_type: str, value: str) -> str:
        """Return the stable token for *value*, creating it on first sight."""
        # Raw-form fast path: the same literal usually recurs many times in one
        # document, and this skips normalisation + hashing for every repeat.
        literal_key = (entity_type, value)
        literal_hit = self._literal_cache.get(literal_key)
        if literal_hit is not None:
            return literal_hit
        digest = hash_value(entity_type, value)
        cached = self._token_cache.get(digest)
        if cached is not None:
            self._literal_cache[literal_key] = cached
            return cached

        with self._lock:
            row = self._conn.execute(
                "SELECT token FROM pii_mapping WHERE entity_type = ? AND value_hash = ?",
                (entity_type, digest),
            ).fetchone()
            if row is not None:
                token = str(row["token"])
                self._token_cache[digest] = token
                self._literal_cache[literal_key] = token
                return token

            token = self._allocate_locked(entity_type, value.strip(), digest)
            self._token_cache[digest] = token
            self._literal_cache[literal_key] = token
            self._value_cache[token] = value.strip()
            self._generation += 1
            self._state = self._read_state()
            return token

    def _allocate_locked(self, entity_type: str, value: str, digest: str) -> str:
        """Allocate the next sequence number and insert the mapping.

        Runs inside ``self._lock``. The ``ON CONFLICT`` clause makes the insert
        idempotent across *processes* too: if another process won the race, we
        re-read its token rather than raising.
        """
        cur = self._conn.execute(
            "INSERT INTO pii_counters(entity_type, next_seq) VALUES (?, 2) "
            "ON CONFLICT(entity_type) DO UPDATE SET next_seq = next_seq + 1 "
            "RETURNING next_seq",
            (entity_type,),
        )
        next_seq = int(cur.fetchone()[0])
        seq = next_seq - 1 if next_seq > 1 else 1
        token = f"[{entity_type}_{seq:04d}]"
        self._conn.execute(
            "INSERT INTO pii_mapping(token, entity_type, real_value, value_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(entity_type, value_hash) DO NOTHING",
            (token, entity_type, value, digest, _now()),
        )
        self._conn.commit()
        row = self._conn.execute(
            "SELECT token FROM pii_mapping WHERE entity_type = ? AND value_hash = ?",
            (entity_type, digest),
        ).fetchone()
        return str(row["token"]) if row is not None else token

    # -- restore -------------------------------------------------------------

    def value_for(self, token: str) -> Optional[str]:
        """Return the real value behind *token*, or ``None`` if unknown."""
        cached = self._value_cache.get(token)
        if cached is not None:
            return cached
        with self._lock:
            row = self._conn.execute(
                "SELECT real_value FROM pii_mapping WHERE token = ?", (token,)
            ).fetchone()
        if row is None:
            return None
        value = str(row["real_value"])
        self._value_cache[token] = value
        return value

    # -- session grants ------------------------------------------------------

    def grant(self, session: Optional[str], tokens: Iterable[str]) -> None:
        """Record that *session* was shown *tokens*, and may restore them."""
        key = session or ANY_SESSION
        with self._lock:
            known = self._grants.setdefault(key, set())
            fresh = [token for token in tokens if token not in known]
            if not fresh:
                return
            self._conn.executemany(
                "INSERT OR IGNORE INTO pii_grants(session, token) VALUES (?, ?)",
                [(key, token) for token in fresh],
            )
            self._conn.commit()
            known.update(fresh)

    def may_restore(self, session: Optional[str], token: str) -> bool:
        """True when *token* was shown to *session* (or to a session-less host).

        ``session=None`` is the local user at the command line or a library
        caller that does not separate conversations: unrestricted.
        """
        if session is None:
            return True
        with self._lock:
            for key in (session, ANY_SESSION):
                known = self._grants.setdefault(key, set())
                if token in known:
                    return True
                if self._conn.execute(
                    "SELECT 1 FROM pii_grants WHERE session = ? AND token = ?", (key, token)
                ).fetchone():
                    known.add(token)
                    return True
        return False

    # -- messages already sent -----------------------------------------------

    def sent(self, messages: Iterable[bytes]) -> Dict[bytes, str]:
        """The marks of those of *messages* that were sent before."""
        with self._lock:
            found = {key: self._sent[key] for key in messages if key in self._sent}
            missing = [key for key in messages if key not in found]
            for start in range(0, len(missing), 500):
                part = missing[start:start + 500]
                try:
                    rows = self._conn.execute(
                        f"SELECT message, marks FROM pii_sent WHERE message IN ({','.join('?' * len(part))})",
                        part,
                    ).fetchall()
                except sqlite3.Error:
                    break   # not knowing costs a rewritten message, not a leak
                found.update((bytes(row[0]), str(row[1])) for row in rows)
            self._keep_sent(found)
        return found

    def remember_sent(self, messages: Dict[bytes, str]) -> None:
        """Record how *messages* were sent."""
        with self._lock:
            fresh = {key: marks for key, marks in messages.items() if self._sent.get(key) != marks}
            if not fresh:
                return
            self._keep_sent(fresh)
            try:
                self._write_sent(fresh)
            except sqlite3.Error:
                pass   # kept in memory: this process, at least, will not change them

    def _keep_sent(self, messages: Dict[bytes, str]) -> None:
        if len(self._sent) + len(messages) > _SENT_IN_MEMORY:
            self._sent = {}
        self._sent.update(messages)

    def _write_sent(self, messages: Dict[bytes, str]) -> None:
        today = int(time.time() // 86400)
        with self._conn:
            self._conn.executemany(
                "INSERT OR REPLACE INTO pii_sent(message, marks, day) VALUES (?, ?, ?)",
                [(key, marks, today) for key, marks in messages.items()],
            )
            if not self._sent_pruned:
                self._sent_pruned = True
                self._conn.execute("DELETE FROM pii_sent WHERE day < ?", (today - SENT_DAYS,))

    # -- bulk reads (gazetteer, CLI) ----------------------------------------

    def entries(self, types: Optional[Iterable[str]] = None) -> List[Tuple[str, str, str]]:
        """Return ``(entity_type, real_value, token)`` rows, longest value first.

        Longest-first ordering matters for the literal matcher: "Marie Curie"
        must be tried before "Marie", otherwise the alternation would leave a
        dangling surname in the text sent to the model.
        """
        query = "SELECT entity_type, real_value, token FROM pii_mapping"
        params: Tuple[str, ...] = ()
        wanted = tuple(types) if types is not None else ()
        if wanted:
            placeholders = ",".join("?" for _ in wanted)
            query += f" WHERE entity_type IN ({placeholders})"
            params = wanted
        query += " ORDER BY LENGTH(real_value) DESC, token ASC"
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [(str(r["entity_type"]), str(r["real_value"]), str(r["token"])) for r in rows]

    def entries_after(self, rowid: int) -> List[Tuple[int, str, str, bool]]:
        """Return ``(rowid, entity_type, real_value, taught by hand)`` after *rowid*."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT rowid, entity_type, real_value, "
                "token IN (SELECT token FROM pii_taught) FROM pii_mapping "
                "WHERE rowid > ? ORDER BY rowid",
                (rowid,),
            ).fetchall()
        return [(int(r[0]), str(r[1]), str(r[2]), bool(r[3])) for r in rows]

    def count(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM pii_mapping").fetchone()[0])

    def counts_by_type(self) -> Dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT entity_type, COUNT(*) AS n FROM pii_mapping GROUP BY entity_type"
            ).fetchall()
        return {str(r["entity_type"]): int(r["n"]) for r in rows}

    # -- maintenance ---------------------------------------------------------

    def forget(self, token: str) -> bool:
        """Delete one mapping. The token then restores to itself (fail-safe)."""
        with self._lock:
            cur = self._conn.execute("DELETE FROM pii_mapping WHERE token = ?", (token,))
            self._conn.execute("DELETE FROM pii_grants WHERE token = ?", (token,))
            self._conn.execute("DELETE FROM pii_taught WHERE token = ?", (token,))
            self._rebuild_indexes()
            return cur.rowcount > 0

    def _rebuild_indexes(self) -> None:
        """Commit, and have every process forget what it derived from the table."""
        self._conn.execute(
            "INSERT INTO pii_meta(key, n) VALUES ('deletions', 1) "
            "ON CONFLICT(key) DO UPDATE SET n = n + 1"
        )
        self._conn.commit()
        self._drop_caches()
        self._state = self._read_state()
        self._generation += 1

    def add_literal(self, entity_type: str, value: str) -> str:
        """Register a value by hand so it is redacted from now on.

        This is the escape hatch for anything the rules cannot know: a
        pseudonym, a project code name, a child's first name. It is looked for
        everywhere, even when it is also an ordinary word.
        """
        with self._lock:
            token = self.token_for(entity_type, value)
            added = self._conn.execute(
                "INSERT OR IGNORE INTO pii_taught(token) VALUES (?)", (token,)
            ).rowcount
            if added:
                self._rebuild_indexes()
        return token
