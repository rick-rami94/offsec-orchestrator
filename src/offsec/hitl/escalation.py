"""Escalation: package a proposed action and enqueue it for human review."""

from __future__ import annotations

import logging
from enum import Enum
from typing import TYPE_CHECKING

from ..observability.tracing import span
from .queue import ReviewItem, ReviewQueue

if TYPE_CHECKING:
    from ..graph.state import GraphState

logger = logging.getLogger("offsec.hitl")


class ApprovalLevel(str, Enum):
    NOTIFY = "notify"
    APPROVE_ACTION = "approve_action"
    APPROVE_PLAN = "approve_plan"
    TAKE_OVER = "take_over"


_RISK_TO_LEVEL = {
    "low": ApprovalLevel.APPROVE_ACTION,
    "medium": ApprovalLevel.APPROVE_ACTION,
    "high": ApprovalLevel.TAKE_OVER,  # exploitation always needs a human takeover
}
_REASON_TO_LEVEL = {
    "low_confidence": ApprovalLevel.APPROVE_ACTION,
    "low_quality": ApprovalLevel.APPROVE_ACTION,
    "sensitive_operation": ApprovalLevel.TAKE_OVER,
    "repeated_failure": ApprovalLevel.APPROVE_PLAN,
    "side_effecting_tool": ApprovalLevel.APPROVE_ACTION,
}


def escalate(state: GraphState) -> GraphState:
    reason = state.get("escalation_reason", "low_confidence")
    completed = state.get("completed", [])
    latest = completed[-1] if completed else {}

    if latest.get("requires_approval"):
        level = _RISK_TO_LEVEL.get(latest.get("risk", "medium"), ApprovalLevel.APPROVE_ACTION)
    else:
        level = _REASON_TO_LEVEL.get(reason, ApprovalLevel.NOTIFY)

    with span("hitl.escalate", reason=reason, level=level.value):
        item = ReviewItem(
            task_id=state.get("task_id", "unknown"),
            task=state.get("task", ""),
            reason=reason,
            level=level.value,
            proposed_action=latest.get("result", ""),
            category=latest.get("category", "builtin"),
            risk=latest.get("risk", "low"),
            tool=latest.get("proposed_tool", ""),
            args=latest.get("proposed_args", {}),
            target=latest.get("target", ""),
            confidence=state.get("confidence", 0.0),
            quality=state.get("quality", 0.0),
        )
        ReviewQueue().push(item)
        logger.info(
            "escalated for review: task=%s level=%s reason=%s tool=%s target=%s",
            item.task_id,
            level.value,
            reason,
            item.tool,
            item.target,
        )

    return {
        "escalated": True,
        "approval": level.value,
        "escalations": [
            {
                "task_id": item.task_id,
                "reason": reason,
                "level": level.value,
                "tool": item.tool,
                "target": item.target,
            }
        ],
        "trace": [{"node": "hitl", "event": "escalate", "reason": reason, "level": level.value}],
    }
