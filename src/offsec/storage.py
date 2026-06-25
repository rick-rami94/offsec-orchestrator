"""Pluggable ordered-JSON store: in-memory by default, SQLite when configured.

The review queue and audit chain are append-ordered logs of JSON records. In a
demo/test run they live in process memory (zero config). Set ``OFFSEC_DB_PATH``
and the same data is durably persisted in SQLite, so the review queue and audit
trail survive restarts — the difference between a demo and something you could
actually operate.
"""

from __future__ import annotations

import json
import sqlite3
import threading

from .config import get_settings

# In-memory backend: store-name -> list of JSON strings.
_MEM: dict[str, list[str]] = {}
_LOCK = threading.Lock()


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS entries ("
        "  seq INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  store TEXT NOT NULL,"
        "  payload TEXT NOT NULL)"
    )
    return conn


class JsonStore:
    """An ordered, appendable list of JSON-serializable records."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._db = get_settings().db_path.strip()

    @property
    def sqlite(self) -> bool:
        return bool(self._db)

    def append(self, obj: dict) -> None:
        raw = json.dumps(obj)
        if self.sqlite:
            with _LOCK, _connect(self._db) as conn:
                conn.execute("INSERT INTO entries (store, payload) VALUES (?, ?)", (self.name, raw))
        else:
            with _LOCK:
                _MEM.setdefault(self.name, []).append(raw)

    def all(self) -> list[dict]:
        if self.sqlite:
            with _LOCK, _connect(self._db) as conn:
                rows = conn.execute(
                    "SELECT payload FROM entries WHERE store = ? ORDER BY seq", (self.name,)
                ).fetchall()
            return [json.loads(r[0]) for r in rows]
        with _LOCK:
            return [json.loads(r) for r in _MEM.get(self.name, [])]

    def pop(self, index: int) -> dict | None:
        """Remove and return the record at `index` (queue semantics)."""
        if self.sqlite:
            with _LOCK, _connect(self._db) as conn:
                rows = conn.execute(
                    "SELECT seq, payload FROM entries WHERE store = ? ORDER BY seq", (self.name,)
                ).fetchall()
                if index >= len(rows):
                    return None
                seq, payload = rows[index]
                conn.execute("DELETE FROM entries WHERE seq = ?", (seq,))
            return json.loads(payload)
        with _LOCK:
            bucket = _MEM.get(self.name, [])
            if index >= len(bucket):
                return None
            return json.loads(bucket.pop(index))

    def clear(self) -> None:
        if self.sqlite:
            with _LOCK, _connect(self._db) as conn:
                conn.execute("DELETE FROM entries WHERE store = ?", (self.name,))
        else:
            with _LOCK:
                _MEM.pop(self.name, None)
