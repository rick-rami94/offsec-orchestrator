"""Tamper-evident audit log backed by a SHA-256 hash chain.

Every approved/denied action and review decision is appended as a record that
links to its predecessor: ``record_hash = sha256(content + previous_hash)``.
Because each hash commits to the one before it, any modification, reordering, or
deletion of a past record invalidates every hash after it, and ``verify()``
detects it. In-process store (single-operator tool); swap the backing list for a
WORM/append-only store in production.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

# Module-level store so the chain survives within a process run.
_LOCAL: list[str] = []

GENESIS_HASH = "0" * 64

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


def _hash_content(content: dict) -> str:
    payload = json.dumps(
        {k: content.get(k, "") for k in _CONTENT_FIELDS},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditChain:
    """Append-only, hash-chained audit log."""

    def records(self) -> list[dict]:
        return [json.loads(r) for r in _LOCAL]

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
        record = {**content, "record_hash": _hash_content(content)}
        _LOCAL.append(json.dumps(record))
        return record

    def verify(self) -> tuple[bool, int | None]:
        """Validate the chain; returns (True, None) or (False, first_bad_index)."""
        prev = GENESIS_HASH
        for i, rec in enumerate(self.records()):
            if rec.get("previous_hash") != prev:
                return (False, i)
            content = {k: rec.get(k, "") for k in _CONTENT_FIELDS}
            if _hash_content(content) != rec.get("record_hash"):
                return (False, i)
            prev = rec["record_hash"]
        return (True, None)

    def clear(self) -> None:
        _LOCAL.clear()


def verify_audit() -> bool:
    return AuditChain().verify()[0]
