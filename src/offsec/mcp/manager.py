"""Connect to MCP servers and expose their tools through the registry.

Each configured server is launched over stdio; its advertised tools are imported
into the tool registry and tagged with a category (re / recon / web / exploit).
Active categories become side-effecting + scope-gated + default-deny, so they
inherit the approval/audit guarantees automatically.

Degrades gracefully: a server that fails to launch is skipped, not fatal.
"""

from __future__ import annotations

import json
import logging
import sys

from ..config import get_settings
from ..scope import assert_in_scope
from ..tools.registry import REGISTRY, Tool, is_active_category
from .client import MCPClient, MCPError

logger = logging.getLogger(__name__)

# Map a tool-name prefix to a category when the server doesn't declare one.
_PREFIX_CATEGORY = {"re_": "re", "recon_": "recon", "web_": "web", "exploit_": "exploit"}
# Arguments that name a target subject to the scope gate.
_SCOPE_ARG_KEYS = ("target", "url", "host", "rhost", "ip", "address")

_CLIENTS: list[MCPClient] = []
_CONNECTED = False


def _category_for(tool_name: str) -> str:
    for prefix, category in _PREFIX_CATEGORY.items():
        if tool_name.startswith(prefix):
            return category
    # Unknown naming convention: leave it uncategorized so it is gated by default.
    return "uncategorized"


def _scope_target(kwargs: dict) -> str:
    for key in _SCOPE_ARG_KEYS:
        if kwargs.get(key):
            return str(kwargs[key])
    return ""


def _make_fn(client: MCPClient, tool_name: str, requires_scope: bool):
    def _fn(**kwargs) -> str:
        if requires_scope:
            # Hard ROE gate, independent of (and prior to) human approval.
            assert_in_scope(_scope_target(kwargs))
        return client.call_tool(tool_name, kwargs)

    return _fn


def _server_declarations() -> list[dict]:
    settings = get_settings()
    decls: list[dict] = []
    raw = settings.mcp_servers.strip()
    if raw:
        decls.extend(json.loads(raw))
    if settings.mcp_enable_reference_server:
        decls.append(
            {
                "name": "reference",
                "command": sys.executable,
                "args": ["-m", "offsec.mcp_servers.reference_server"],
            }
        )
    return decls


def connect_all() -> list[str]:
    """Launch configured MCP servers and register their tools. Returns tool names."""
    settings = get_settings()
    registered: list[str] = []
    for decl in _server_declarations():
        try:
            client = MCPClient(
                name=decl["name"],
                command=decl["command"],
                args=decl.get("args"),
                env=decl.get("env"),
                cwd=decl.get("cwd"),
                timeout=settings.mcp_call_timeout_seconds,
            )
            client.start()
            tools = client.list_tools()
        except MCPError as exc:
            logger.warning("MCP server %r unavailable, skipping: %s", decl.get("name"), exc)
            continue
        _CLIENTS.append(client)
        forced = decl.get("category")
        for t in tools:
            category = forced or _category_for(t.name)
            # Fail safe: anything not explicitly read-only is gated.
            active = is_active_category(category)
            if category == "uncategorized":
                logger.warning(
                    "tool %r from server %r has no known category; gating it as active. "
                    "Set 'category' on the server declaration to classify it.",
                    t.name,
                    decl["name"],
                )
            REGISTRY.register(
                Tool(
                    name=t.name,
                    fn=_make_fn(client, t.name, active),
                    schema=t.input_schema,
                    category=category,
                    side_effecting=active,
                    approved=False,  # default-deny for active tools
                    requires_scope=active,
                    source=f"mcp:{decl['name']}",
                )
            )
            registered.append(t.name)
    return registered


def ensure_connected() -> None:
    """Connect to MCP servers once per process (idempotent)."""
    global _CONNECTED
    if not _CONNECTED:
        connect_all()
        _CONNECTED = True


def execute_tool(name: str, arguments: dict | None = None) -> str:
    """Run a registered tool (used after human approval). Scope is re-checked."""
    tool = REGISTRY.get(name)
    if tool is None:
        raise KeyError(f"unknown tool: {name}")
    target = _scope_target(arguments or {})
    if tool.requires_scope:
        assert_in_scope(target)  # raises ScopeError (logged by the scope gate)
    logger.info("executing tool=%s category=%s target=%s", name, tool.category, target)
    return REGISTRY.call(name, **(arguments or {}))


def shutdown_all() -> None:
    for client in _CLIENTS:
        client.close()
    _CLIENTS.clear()
