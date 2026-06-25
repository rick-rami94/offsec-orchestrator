"""Shared state passed between graph nodes."""

from __future__ import annotations

import operator
from typing import Annotated, Literal, TypedDict

# Specialist roles. recon/exploit *propose* active actions (gated); re executes
# read-only analysis; analysis/reporting synthesize.
SpecialistKind = Literal["recon", "re", "exploit", "analysis", "reporting"]


class Subtask(TypedDict, total=False):
    id: str
    kind: SpecialistKind
    instruction: str
    status: Literal["pending", "done", "rejected"]
    result: str
    confidence: float
    # Set when a specialist proposes an active (side-effecting) action that must
    # be human-approved before it can run.
    requires_approval: bool
    proposed_tool: str
    proposed_args: dict
    category: str
    risk: str
    target: str


class GraphState(TypedDict, total=False):
    task_id: str
    task: str

    plan: list[Subtask]
    completed: Annotated[list[Subtask], operator.add]
    tools_used: Annotated[list[str], operator.add]

    retries: int
    quality: float
    confidence: float

    # Human-in-the-loop
    escalated: bool
    escalation_reason: str
    approval: str
    escalations: Annotated[list[dict], operator.add]

    # Final
    answer: str
    trace: Annotated[list[dict], operator.add]
