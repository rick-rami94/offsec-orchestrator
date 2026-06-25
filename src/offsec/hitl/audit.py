"""Tamper-evident, optionally tamper-*proof* audit log (SHA-256 hash chain).

Each decision is appended as a record linked to its predecessor:
``record_hash = digest(content + previous_hash)``. Because each digest commits to
the one before it, any modification, reordering, or deletion of a past record
invalidates every digest after it, and ``verify()`` detects it.

- No key  → digest is SHA-256: the log is integrity-*evident* (anyone can detect
  tampering, but anyone could also recompute the chain).
- Key set (``OFFSEC_AUDIT_HMAC_KEY``) → digest is HMAC-SHA256: integrity-*protected*
  — tampering cannot be silently recomputed without the key.

Records persist via the configured store (in-memory or SQLite); set
``OFFSEC_DB_PATH`` for an audit trail that survives restarts.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone

from ..config import get_settings
from ..storage import JsonStore

GENESIS_HASH = "0" * 64
_STORE = "audit_chain"

_CONTENT_FIELDS = (
    "timestamp",
    "task_id",
    "action",
    "decision",
    "approver",
    "target",
    "proposed_action",
    "final_input",
    "previous_hash",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _digest(content: dict) -> str:
    """HMAC-SHA256 when an audit key is configured, else plain SHA-256."""
    payload = json.dumps(
        {k: content.get(k, "") for k in _CONTENT_FIELDS},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    key = get_settings().audit_hmac_key
    if key:
        return hmac.new(key.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


class AuditChain:
    """Append-only, hash-chained audit log."""

    def __init__(self) -> None:
        self._store = JsonStore(_STORE)

    def records(self) -> list[dict]:
        return self._store.all()

    def append(
        self,
        *,
        task_id: str,
        action: str,
        decision: str,
        approver: str,
        target: str = "",
        proposed_action: str = "",
        final_input: str = "",
        timestamp: str | None = None,
    ) -> dict:
        records = self.records()
        previous_hash = records[-1]["record_hash"] if records else GENESIS_HASH
        content = {
            "timestamp": timestamp or _utc_now(),
            "task_id": task_id,
            "action": action,
            "decision": decision,
            "approver": approver,
            "target": target,
            "proposed_action": proposed_action,
            "final_input": final_input,
            "previous_hash": previous_hash,
        }
        record = {**content, "record_hash": _digest(content)}
        self._store.append(record)
        return record

    def verify(self) -> tuple[bool, int | None]:
        """Validate the chain; returns (True, None) or (False, first_bad_index).

        Uses the currently configured key, so verification with the wrong key (or
        no key, when records were signed) fails — exactly what you want.
        """
        prev = GENESIS_HASH
        for i, rec in enumerate(self.records()):
            if rec.get("previous_hash") != prev:
                return (False, i)
            content = {k: rec.get(k, "") for k in _CONTENT_FIELDS}
            if not hmac.compare_digest(_digest(content), str(rec.get("record_hash", ""))):
                return (False, i)
            prev = rec["record_hash"]
        return (True, None)

    def clear(self) -> None:
        self._store.clear()


def verify_audit() -> bool:
    return AuditChain().verify()[0]
