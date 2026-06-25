"""In-process review queue for human approval of proposed offensive actions.

Resolving an item records an attributable decision (and, for edit/take_over, the
human's replacement text) into the tamper-evident audit chain.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field

from .audit import AuditChain

_LOCAL: list[str] = []

VALID_DECISIONS = ("approve", "reject", "edit", "take_over")
_TEXT_REQUIRED = ("edit", "take_over")


@dataclass
class ReviewItem:
    task_id: str
    task: str
    reason: str
    level: str
    proposed_action: str
    category: str = "builtin"
    risk: str = "low"
    tool: str = ""
    args: dict = field(default_factory=dict)
    target: str = ""
    confidence: float = 0.0
    quality: float = 0.0

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @staticmethod
    def from_json(raw: str) -> ReviewItem:
        return ReviewItem(**json.loads(raw))


@dataclass
class Resolution:
    task_id: str
    decision: str
    approver: str
    timestamp: str
    proposed_action: str
    final_input: str
    final_result: str | None
    item: ReviewItem | None = field(default=None)


class ReviewQueue:
    def push(self, item: ReviewItem) -> None:
        _LOCAL.append(item.to_json())

    def pending(self) -> list[ReviewItem]:
        return [ReviewItem.from_json(r) for r in _LOCAL]

    def resolve(
        self,
        index: int,
        decision: str,
        approver: str,
        note: str | None = None,
    ) -> Resolution | None:
        if not approver:
            raise ValueError("approver identity is required to resolve a review item")
        if decision not in VALID_DECISIONS:
            raise ValueError(f"unknown decision: {decision!r} (expected one of {VALID_DECISIONS})")
        note = (note or "").strip()
        if decision in _TEXT_REQUIRED and not note:
            raise ValueError(f"decision {decision!r} requires reviewer-provided text")

        if index >= len(_LOCAL):
            return None
        raw = _LOCAL.pop(index)
        item = ReviewItem.from_json(raw)

        if decision == "approve":
            final_result: str | None = item.proposed_action
        elif decision == "reject":
            final_result = None
        else:  # edit | take_over substitute the reviewer's text
            final_result = note

        record = AuditChain().append(
            task_id=item.task_id,
            action=item.level,
            decision=decision,
            approver=approver,
            target=item.target,
            proposed_action=item.proposed_action,
            final_input=note,
        )
        return Resolution(
            task_id=item.task_id,
            decision=decision,
            approver=approver,
            timestamp=record["timestamp"],
            proposed_action=item.proposed_action,
            final_input=note,
            final_result=final_result,
            item=item,
        )

    def audit_log(self) -> list[dict]:
        return AuditChain().records()
