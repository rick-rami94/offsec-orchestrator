"""Reviewer node: scores the latest specialist output and decides escalate/accept."""

from __future__ import annotations

from ..config import get_settings
from ..hitl.sensitivity import classify
from ..observability.tracing import span
from ..tools.registry import REGISTRY
from .state import GraphState


def review(state: GraphState) -> GraphState:
    settings = get_settings()
    completed = state.get("completed", [])
    latest = completed[-1] if completed else None

    with span("reviewer.review"):
        if latest is None:
            quality, confidence = 0.0, 0.0
        else:
            quality = min(1.0, 0.5 + len(latest.get("result", "")) / 400)
            confidence = latest.get("confidence", 0.0)

        tools_used = state.get("tools_used", [])
        used_side_effecting = [t for t in tools_used if REGISTRY.requires_approval(t)]
        text_sensitive, labels = classify(latest.get("result", "")) if latest else (False, [])

        reason = ""
        escalate = False
        # A proposed active action is the authoritative trigger: it must never run
        # without a human, regardless of how confident the agent is.
        if latest and latest.get("requires_approval"):
            escalate, reason = True, "active_action_proposed"
        elif used_side_effecting:
            escalate, reason = True, "side_effecting_tool"
        elif confidence < settings.confidence_threshold:
            escalate, reason = True, "low_confidence"
        elif quality < settings.quality_threshold:
            escalate, reason = True, "low_quality"
        elif text_sensitive:
            escalate, reason = True, "sensitive_operation"

    return {
        "quality": quality,
        "confidence": confidence,
        "escalated": escalate,
        "escalation_reason": reason,
        "trace": [
            {
                "node": "reviewer",
                "event": "review",
                "quality": round(quality, 3),
                "confidence": round(confidence, 3),
                "escalate": escalate,
                "reason": reason,
                "sensitivity": labels,
            }
        ],
    }
