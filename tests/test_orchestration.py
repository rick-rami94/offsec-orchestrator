"""Orchestration + the governed propose -> approve -> execute loop."""

from __future__ import annotations

from offsec.graph import run_task
from offsec.graph.supervisor import plan_subtasks
from offsec.hitl.audit import AuditChain
from offsec.hitl.queue import ReviewQueue
from offsec.mcp.manager import ensure_connected, execute_tool


def test_plan_routes_across_roles():
    kinds = [s["kind"] for s in plan_subtasks("Recon the host, reverse the binary, and write a report")]
    assert "recon" in kinds and "re" in kinds and "reporting" in kinds


def test_plan_defaults_to_analysis():
    assert [s["kind"] for s in plan_subtasks("ponder things")] == ["analysis"]


def test_re_specialist_runs_read_only_tool():
    ensure_connected()
    result = run_task("Reverse engineer the strings in the sample binary")
    re_sub = next(c for c in result["completed"] if c["kind"] == "re")
    assert "re_strings" in re_sub["result"]
    assert "re_strings" in result.get("tools_used", [])


def test_active_action_is_proposed_not_executed(settings, configure):
    configure(settings, scope_targets="scanme.example.com")
    ensure_connected()
    result = run_task("Recon the target host")
    assert result["escalated"] is True
    pending = ReviewQueue().pending()
    assert pending
    recon = next(p for p in pending if p.category == "recon")
    assert recon.tool == "recon_port_scan"
    assert recon.level == "approve_action"
    # Nothing offensive ran yet: no audit records until a human decides.
    assert AuditChain().records() == []


def test_governed_approve_then_execute(settings, configure):
    configure(settings, scope_targets="scanme.example.com")
    ensure_connected()
    run_task("Recon the target host")
    queue = ReviewQueue()

    res = queue.resolve(0, "approve", approver="alice")
    assert res.decision == "approve"

    # Only after approval do we execute, and scope is re-checked at run time.
    out = execute_tool(res.item.tool, res.item.args)
    assert "SIMULATED" in out

    # The decision is on the tamper-evident chain.
    log = queue.audit_log()
    assert len(log) == 1
    assert log[0]["decision"] == "approve"
    assert AuditChain().verify()[0] is True


def test_exploit_proposal_requires_takeover(settings, configure):
    configure(settings, scope_targets="scanme.example.com")
    ensure_connected()
    run_task("Find an exploit for the discovered service")
    pending = ReviewQueue().pending()
    exploit_item = next(p for p in pending if p.category == "exploit")
    assert exploit_item.risk == "high"
    assert exploit_item.level == "take_over"
