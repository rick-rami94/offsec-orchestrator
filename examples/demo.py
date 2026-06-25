"""Runnable demo of the governed offensive loop.

No real attacks: this uses the bundled reference MCP server, whose active tools
return simulated output. It shows the safety story end to end — propose, scope
gate, human approval, scoped execution, tamper-evident audit.

Run:  python examples/demo.py
"""

from __future__ import annotations

import os

# Authorize a scope for the demo (active tools fail closed without one).
os.environ.setdefault("OFFSEC_SCOPE_TARGETS", "scanme.example.com")

from offsec.graph import run_task  # noqa: E402
from offsec.hitl.audit import AuditChain  # noqa: E402
from offsec.hitl.queue import ReviewQueue  # noqa: E402
from offsec.mcp.manager import execute_tool  # noqa: E402


def main() -> None:
    objective = "Recon scanme.example.com, reverse the sample strings, and write a report"
    print(f"› objective: {objective}\n")

    result = run_task(objective)
    print("plan ran:  " + "  ->  ".join(c["kind"] for c in result["completed"]))
    print(f"escalated: {result['escalated']}  (reason: {result['escalation_reason']})\n")

    queue = ReviewQueue()
    pending = queue.pending()
    print(f"[pending] {len(pending)} active action(s) awaiting human approval (default-deny):")
    for it in pending:
        print(f"   • [{it.level}] {it.category}/{it.risk}: {it.tool}({it.args}) -> {it.target}")
    print()

    # A human reviews and approves the recon proposal.
    recon_idx = next(i for i, it in enumerate(pending) if it.category == "recon")
    res = queue.resolve(recon_idx, "approve", approver="alice")
    print(f"✓ reviewer '{res.approver}' approved: {res.item.tool}")

    # Only now does it run — and the scope gate is re-checked at execution time.
    out = execute_tool(res.item.tool, res.item.args)
    print(f"› executed {res.item.tool}:")
    print(f"   {out}\n")

    intact, _ = AuditChain().verify()
    status = "VERIFIED ✓" if intact else "TAMPERED ✗"
    print(f"[audit] hash chain {status}  ({len(AuditChain().records())} record)")


if __name__ == "__main__":
    main()
