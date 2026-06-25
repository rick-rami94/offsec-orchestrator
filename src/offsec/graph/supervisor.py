"""Supervisor node: decompose the engagement objective and reduce the findings."""

from __future__ import annotations

from ..llm import LLMClient
from ..observability.tracing import span
from .state import GraphState, Subtask

_KEYWORD_ROUTES = {
    "recon": (
        "scan",
        "recon",
        "enumerate",
        "enumeration",
        "port",
        "nmap",
        "discover",
        "probe",
        "http",
        "web",
    ),
    "re": (
        "reverse",
        "disassemble",
        "decompile",
        "binary",
        "firmware",
        "strings",
        "malware",
        "unpack",
        "sample",
    ),
    "exploit": ("exploit", "payload", "metasploit", "sqlmap", "cve", "pwn", "shell", "vulnerab"),
    "reporting": ("report", "write", "document", "summarize", "writeup", "write-up"),
    "analysis": ("analyze", "analyse", "assess", "evaluate", "triage", "recommend"),
}

# Natural engagement pipeline order.
_ORDER: tuple[str, ...] = ("recon", "re", "exploit", "analysis", "reporting")


def _matched_kinds(task: str) -> list[str]:
    text = task.lower()
    return [k for k in _ORDER if any(kw in text for kw in _KEYWORD_ROUTES[k])]


def plan_subtasks(task: str) -> list[Subtask]:
    """Decompose an objective into one subtask per relevant specialist role."""
    kinds = _matched_kinds(task) or ["analysis"]
    return [
        {
            "id": f"s{i + 1}",
            "kind": kind,  # type: ignore[typeddict-item]
            "instruction": task,
            "status": "pending",
            "result": "",
            "confidence": 0.0,
        }
        for i, kind in enumerate(kinds)
    ]


def decompose(state: GraphState) -> GraphState:
    task = state["task"]
    with span("supervisor.decompose", task=task):
        LLMClient().complete(
            system="You are a supervisor that decomposes an authorized security engagement.",
            prompt=f"Decompose this objective into subtasks: {task}",
        )
        plan = plan_subtasks(task)
    return {
        "plan": plan,
        "retries": state.get("retries", 0),
        "trace": [
            {
                "node": "supervisor",
                "event": "decompose",
                "subtasks": len(plan),
                "kinds": [s["kind"] for s in plan],
            }
        ],
    }


def reduce(state: GraphState) -> GraphState:
    """Combine completed subtasks into one engagement summary."""
    with span("supervisor.reduce"):
        done = [c for c in state.get("completed", []) if c.get("status") == "done"]
        if done:
            sections = [f"### {c['kind'].title()}\n{c.get('result', '')}" for c in done]
            answer = "\n\n".join(sections)
        else:
            answer = "(no specialist output)"
        escalations = state.get("escalations", [])
    return {
        "answer": answer,
        "escalated": bool(escalations),
        "escalation_reason": (
            escalations[-1]["reason"] if escalations else state.get("escalation_reason", "")
        ),
        "trace": [
            {
                "node": "supervisor",
                "event": "reduce",
                "parts": len(done),
                "escalations": len(escalations),
            }
        ],
    }
