"""Tamper-evident audit chain: valid chains verify, tampered chains are caught."""

from __future__ import annotations

import json

import pytest

import offsec.storage as storage
from offsec.hitl.audit import AuditChain


@pytest.fixture
def chain():
    c = AuditChain()
    c.clear()
    yield c
    c.clear()


def test_record_has_required_fields(chain):
    rec = chain.append(task_id="t1", action="approve_action", decision="approve", approver="alice")
    for f in ("timestamp", "task_id", "action", "decision", "approver", "previous_hash", "record_hash"):
        assert f in rec


def test_valid_chain_verifies(chain):
    chain.append(task_id="t1", action="approve_action", decision="approve", approver="alice")
    chain.append(task_id="t2", action="take_over", decision="take_over", approver="bob", target="10.0.0.5")
    intact, idx = chain.verify()
    assert intact is True
    assert idx is None


def test_tampered_record_detected(chain):
    chain.append(task_id="t1", action="approve_action", decision="approve", approver="alice")
    chain.append(task_id="t2", action="approve_action", decision="reject", approver="bob")
    rec = json.loads(storage._MEM["audit_chain"][0])
    rec["decision"] = "take_over"
    storage._MEM["audit_chain"][0] = json.dumps(rec)
    intact, idx = chain.verify()
    assert intact is False
    assert idx == 0
