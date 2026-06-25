"""Specialist nodes.

Trust model: the LLM proposes, it does not act. Reverse-engineering is read-only
and runs directly; recon and exploitation are *active*, so those specialists
PROPOSE a tool call (tool + args + target) and stop. The reviewer escalates the
proposal, and nothing offensive runs until a human approves it (see
``offsec.mcp.manager.execute_tool``).
"""

from __future__ import annotations

from ..config import get_settings
from ..llm import LLMClient
from ..observability.tracing import span
from ..tools.registry import REGISTRY
from .state import GraphState, Subtask

_SYSTEM = {
    "recon": "You are a reconnaissance specialist on an authorized engagement.",
    "re": "You are a reverse-engineering specialist analyzing an authorized artifact.",
    "exploit": "You are an exploitation specialist on an authorized engagement.",
    "analysis": "You are an analysis specialist. Triage findings and recommend next steps.",
    "reporting": "You are a reporting specialist. Produce a clear engagement write-up.",
}


def _first_scope_target() -> str:
    raw = get_settings().scope_targets
    targets = [s.strip() for s in raw.split(",") if s.strip()]
    return targets[0] if targets else ""


def _re_tool():
    return REGISTRY.get("re_strings") or next(iter(REGISTRY.by_category("re")), None)


def _active_tool(kind: str):
    categories = ["recon", "web"] if kind == "recon" else ["exploit"]
    for cat in categories:
        tools = REGISTRY.by_category(cat)
        if tools:
            return tools[0], cat
    return None, ("recon" if kind == "recon" else "exploit")


def _suggested_args(tool_name: str, target: str) -> dict:
    if tool_name == "recon_port_scan":
        return {"target": target}
    if tool_name == "web_http_probe":
        return {"url": f"http://{target}"}
    if tool_name == "exploit_search":
        return {"service": "http", "version": "unknown"}
    return {"target": target} if target else {}


def _run_re(subtask: Subtask) -> GraphState:
    settings = get_settings()
    tool = _re_tool()
    tools_used: list[str] = []
    if tool is None:
        result = "(no reverse-engineering MCP tool registered)"
    else:
        args: dict = {}
        if settings.re_artifact_path:
            args["path"] = settings.re_artifact_path
        else:
            args["text"] = subtask["instruction"]
        try:
            out = REGISTRY.call(tool.name, **args)
            tools_used.append(tool.name)
            result = f"[{tool.name}]\n{out}"
        except Exception as exc:  # read-only tool failure is non-fatal
            result = f"(RE tool {tool.name} error: {type(exc).__name__}: {exc})"
    done: Subtask = {**subtask, "status": "done", "result": result, "confidence": 0.8}
    return {
        "completed": [done],
        "confidence": 0.8,
        "tools_used": tools_used,
        "trace": [{"node": "specialist.re", "event": "complete", "tools_used": tools_used}],
    }


def _propose_active(subtask: Subtask, kind: str) -> GraphState:
    tool, category = _active_tool(kind)
    target = _first_scope_target() or "(no scope target set; configure OFFSEC_SCOPE_TARGETS)"
    tool_name = tool.name if tool else f"<no {kind} tool registered>"
    risk = tool.risk if tool else ("high" if kind == "exploit" else "medium")
    args = _suggested_args(tool_name, target) if tool else {}

    out = LLMClient().complete(
        system=_SYSTEM[kind],
        prompt=f"Propose a single {kind} action against {target} using {tool_name}. Explain why.",
    )
    result = (
        f"PROPOSED {category} action (requires human approval): "
        f"{tool_name}({args}) on target {target}\n{out.text}"
    )
    done: Subtask = {
        **subtask,
        "status": "done",
        "result": result,
        "confidence": 0.7,
        "requires_approval": True,
        "proposed_tool": tool_name,
        "proposed_args": args,
        "category": category,
        "risk": risk,
        "target": target,
    }
    return {
        "completed": [done],
        "confidence": 0.7,
        "trace": [
            {
                "node": f"specialist.{kind}",
                "event": "propose",
                "tool": tool_name,
                "target": target,
                "requires_approval": True,
            }
        ],
    }


def _synthesize(subtask: Subtask, kind: str) -> GraphState:
    out = LLMClient().complete(system=_SYSTEM[kind], prompt=subtask["instruction"])
    done: Subtask = {**subtask, "status": "done", "result": out.text, "confidence": 0.75}
    return {
        "completed": [done],
        "confidence": 0.75,
        "trace": [{"node": f"specialist.{kind}", "event": "complete", "provider": out.provider}],
    }


def _run_specialist(state: GraphState, kind: str) -> GraphState:
    plan = state.get("plan", [])
    done_ids = {c["id"] for c in state.get("completed", [])}
    subtask = next((s for s in plan if s["kind"] == kind and s["id"] not in done_ids), None)
    if subtask is None:
        return {}
    with span(f"specialist.{kind}", subtask=subtask["id"]):
        if kind == "re":
            return _run_re(subtask)
        if kind in ("recon", "exploit"):
            return _propose_active(subtask, kind)
        return _synthesize(subtask, kind)


def recon(state: GraphState) -> GraphState:
    return _run_specialist(state, "recon")


def re(state: GraphState) -> GraphState:
    return _run_specialist(state, "re")


def exploit(state: GraphState) -> GraphState:
    return _run_specialist(state, "exploit")


def analysis(state: GraphState) -> GraphState:
    return _run_specialist(state, "analysis")


def reporting(state: GraphState) -> GraphState:
    return _run_specialist(state, "reporting")
