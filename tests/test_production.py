"""Production-hardening: durable persistence, HMAC-signed audit, fail-safe gating."""

from __future__ import annotations

import json

import offsec.storage as storage
from offsec.hitl.audit import AuditChain
from offsec.hitl.queue import ReviewItem, ReviewQueue
from offsec.mcp.manager import _category_for
from offsec.tools.registry import is_active_category


def _item() -> ReviewItem:
    return ReviewItem(task_id="t1", task="x", reason="r", level="approve_action", proposed_action="p")


# ── SQLite persistence ───────────────────────────────────────────────────────
def test_state_persists_across_new_instances(settings, configure, tmp_path):
    db = tmp_path / "offsec.db"
    configure(settings, db_path=str(db))
    AuditChain().clear()
    ReviewQueue().clear()

    AuditChain().append(task_id="t1", action="a", decision="approve", approver="alice")
    ReviewQueue().push(_item())

    # Simulate a restart: brand-new objects reading the same database file.
    assert db.exists()
    assert len(AuditChain().records()) == 1
    assert len(ReviewQueue().pending()) == 1
    assert AuditChain().verify()[0] is True


def test_sqlite_queue_pop_semantics(settings, configure, tmp_path):
    configure(settings, db_path=str(tmp_path / "q.db"))
    q = ReviewQueue()
    q.clear()
    q.push(_item())
    res = q.resolve(0, "approve", approver="alice")
    assert res is not None
    assert ReviewQueue().pending() == []


# ── HMAC-signed audit ────────────────────────────────────────────────────────
def test_hmac_chain_verifies_with_key(settings, configure):
    configure(settings, audit_hmac_key="key-A")
    AuditChain().clear()
    AuditChain().append(task_id="t1", action="a", decision="approve", approver="alice")
    assert AuditChain().verify()[0] is True


def test_hmac_wrong_key_fails_verification(settings, configure):
    configure(settings, audit_hmac_key="key-A")
    AuditChain().clear()
    AuditChain().append(task_id="t1", action="a", decision="approve", approver="alice")
    configure(settings, audit_hmac_key="key-B")
    assert AuditChain().verify()[0] is False


def test_hmac_detects_tamper(settings, configure):
    configure(settings, audit_hmac_key="key-A")
    AuditChain().clear()
    AuditChain().append(task_id="t1", action="a", decision="reject", approver="bob")
    rec = json.loads(storage._MEM["audit_chain"][0])
    rec["approver"] = "mallory"
    storage._MEM["audit_chain"][0] = json.dumps(rec)
    assert AuditChain().verify()[0] is False


# ── fail-safe categorization ─────────────────────────────────────────────────
def test_unknown_categories_are_gated():
    assert is_active_category("uncategorized") is True
    assert is_active_category("recon") is True
    assert is_active_category("exploit") is True
    # only explicitly read-only categories are non-gated
    assert is_active_category("re") is False
    assert is_active_category("builtin") is False


def test_unprefixed_tool_is_uncategorized():
    assert _category_for("some_vendor_tool") == "uncategorized"
    assert _category_for("re_strings") == "re"
    assert _category_for("recon_port_scan") == "recon"
