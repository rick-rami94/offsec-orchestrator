"""Assemble the orchestration graph, with an in-process fallback executor.

Topology: supervisor -> dispatch -> (specialist -> reviewer -> [escalate] ->
dispatch)* -> reduce. Only a missing LangGraph routes to the fallback; real
runtime errors propagate rather than being swallowed.
"""

from __future__ import annotations

import logging
import uuid

from ..hitl.escalation import escalate as do_escalate
from . import reviewer, specialists, supervisor
from .state import GraphState

logger = logging.getLogger(__name__)

_SPECIALIST_FN = {
    "recon": specialists.recon,
    "re": specialists.re,
    "exploit": specialists.exploit,
    "analysis": specialists.analysis,
    "reporting": specialists.reporting,
}


def _next_specialist(state: GraphState) -> str:
    done_ids = {c["id"] for c in state.get("completed", [])}
    pending = [s for s in state.get("plan", []) if s["id"] not in done_ids]
    return pending[0]["kind"] if pending else "reduce"


def _after_review(state: GraphState) -> str:
    return "escalate" if state.get("escalated") else "dispatch"


def _dispatch(state: GraphState) -> GraphState:
    return {}


def build_graph():
    from langgraph.graph import END, START, StateGraph

    g = StateGraph(GraphState)
    g.add_node("supervisor", supervisor.decompose)
    g.add_node("dispatch", _dispatch)
    for kind, fn in _SPECIALIST_FN.items():
        g.add_node(kind, fn)
    g.add_node("reviewer", reviewer.review)
    g.add_node("escalate", do_escalate)
    g.add_node("reduce", supervisor.reduce)

    g.add_edge(START, "supervisor")
    g.add_edge("supervisor", "dispatch")
    routes = {kind: kind for kind in _SPECIALIST_FN}
    routes["reduce"] = "reduce"
    g.add_conditional_edges("dispatch", _next_specialist, routes)
    for kind in _SPECIALIST_FN:
        g.add_edge(kind, "reviewer")
    g.add_conditional_edges("reviewer", _after_review, {"escalate": "escalate", "dispatch": "dispatch"})
    g.add_edge("escalate", "dispatch")
    g.add_edge("reduce", END)
    return g.compile()


_ACCUMULATING = ("trace", "completed", "tools_used", "escalations")


def _merge(state: GraphState, update: GraphState) -> None:
    for key, value in update.items():
        if key in _ACCUMULATING and isinstance(value, list):
            state[key] = state.get(key, []) + value
        else:
            state[key] = value


def _run_fallback(state: GraphState) -> GraphState:
    _merge(state, supervisor.decompose(state))
    for _ in range(len(state.get("plan", [])) + 1):
        kind = _next_specialist(state)
        if kind == "reduce":
            break
        _merge(state, _SPECIALIST_FN[kind](state))
        _merge(state, reviewer.review(state))
        if state.get("escalated"):
            _merge(state, do_escalate(state))
    _merge(state, supervisor.reduce(state))
    return state


def run_task(task: str) -> GraphState:
    """Entry point: run one engagement objective through the orchestrator."""
    from ..config import get_settings
    from ..mcp.manager import ensure_connected

    task = (task or "").strip()
    if not task:
        raise ValueError("task must not be empty")
    limit = get_settings().max_task_chars
    if len(task) > limit:
        raise ValueError(f"task exceeds maximum length of {limit} characters")

    ensure_connected()  # bring up configured MCP servers and register their tools

    task_id = uuid.uuid4().hex[:12]
    state: GraphState = {"task_id": task_id, "task": task, "retries": 0, "completed": [], "trace": []}

    try:
        graph = build_graph()
    except ImportError as exc:
        logger.info("LangGraph unavailable (%s); using in-process fallback executor", exc)
        result = _run_fallback(state)
    else:
        result = graph.invoke(state)
    return result
