"""Security posture: default-deny tools, scope-gated execution, fail-closed auth."""

from __future__ import annotations

import pytest

from offsec.hitl.auth import AuthError, authenticate, session_expired
from offsec.mcp.manager import ensure_connected, execute_tool
from offsec.scope import ScopeError
from offsec.tools.registry import REGISTRY


# ── default-deny tool approval ───────────────────────────────────────────────
def test_active_tools_default_deny_re_tools_allowed():
    ensure_connected()
    # Active (recon/web/exploit) MCP tools are side-effecting and gated.
    assert REGISTRY.requires_approval("recon_port_scan") is True
    assert REGISTRY.requires_approval("web_http_probe") is True
    assert REGISTRY.requires_approval("exploit_search") is True
    # Read-only RE tools run without approval.
    assert REGISTRY.requires_approval("re_strings") is False
    # Unknown tools are denied.
    assert REGISTRY.requires_approval("nope") is True


# ── scope gate on execution ──────────────────────────────────────────────────
def test_execute_in_scope_runs(settings, configure):
    configure(settings, scope_targets="10.0.0.0/24")
    ensure_connected()
    out = execute_tool("recon_port_scan", {"target": "10.0.0.5"})
    assert "SIMULATED" in out


def test_execute_out_of_scope_is_refused(settings, configure):
    configure(settings, scope_targets="192.168.0.0/24")
    ensure_connected()
    with pytest.raises(ScopeError):
        execute_tool("recon_port_scan", {"target": "10.0.0.5"})


def test_execute_with_empty_scope_fails_closed(settings, configure):
    configure(settings, scope_targets="")
    ensure_connected()
    with pytest.raises(ScopeError):
        execute_tool("recon_port_scan", {"target": "10.0.0.5"})


# ── reviewer auth (secure by default) ────────────────────────────────────────
def test_auth_enabled_no_users_fails_closed(settings, configure):
    configure(settings, review_auth_enabled=True, review_users="")
    with pytest.raises(AuthError):
        authenticate("alice", "whatever")


def test_invalid_token_rejected(settings, configure):
    configure(settings, review_auth_enabled=True, review_users="alice:s3cret")
    with pytest.raises(AuthError):
        authenticate("alice", "nope")
    assert authenticate("alice", "s3cret").name == "alice"


def test_session_expires(settings, configure):
    configure(settings, review_session_timeout_minutes=15)
    assert session_expired(1000.0, now=1000.0 + 14 * 60) is False
    assert session_expired(1000.0, now=1000.0 + 15 * 60 + 1) is True
