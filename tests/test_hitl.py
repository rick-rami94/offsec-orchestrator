"""Human decisions on proposed actions are meaningful and audited."""

from __future__ import annotations

import pytest

from offsec.hitl.audit import AuditChain
from offsec.hitl.queue import ReviewItem, ReviewQueue


def _item() -> ReviewItem:
    return ReviewItem(
        task_id="t1",
        task="recon",
        reason="active_action_proposed",
        level="approve_action",
        proposed_action="recon_port_scan(target=scanme)",
        category="recon",
        risk="medium",
        tool="recon_port_scan",
        args={"target": "scanme"},
        target="scanme",
    )


def test_approve_keeps_proposed_action():
    q = ReviewQueue()
    q.push(_item())
    res = q.resolve(0, "approve", approver="alice")
    assert res.final_result == "recon_port_scan(target=scanme)"
    assert res.item.args == {"target": "scanme"}


def test_reject_discards():
    q = ReviewQueue()
    q.push(_item())
    assert q.resolve(0, "reject", approver="alice").final_result is None


def test_edit_and_take_over_require_text():
    q = ReviewQueue()
    q.push(_item())
    with pytest.raises(ValueError):
        q.resolve(0, "edit", approver="alice", note="")


def test_take_over_uses_human_text():
    q = ReviewQueue()
    q.push(_item())
    res = q.resolve(0, "take_over", approver="alice", note="I ran it manually")
    assert res.final_result == "I ran it manually"


def test_resolve_requires_approver():
    q = ReviewQueue()
    q.push(_item())
    with pytest.raises(ValueError):
        q.resolve(0, "approve", approver="")


def test_audit_captures_target_and_provenance():
    q = ReviewQueue()
    q.push(_item())
    q.resolve(0, "approve", approver="alice")
    rec = q.audit_log()[0]
    assert rec["target"] == "scanme"
    assert rec["approver"] == "alice"
    assert rec["decision"] == "approve"
    assert AuditChain().verify()[0] is True
