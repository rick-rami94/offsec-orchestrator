"""The MCP client speaks real JSON-RPC over stdio to the reference server."""

from __future__ import annotations

import sys

import pytest

from offsec.mcp.client import MCPClient, MCPError


@pytest.fixture
def client():
    c = MCPClient(name="ref", command=sys.executable, args=["-m", "offsec.mcp_servers.reference_server"])
    c.start()
    yield c
    c.close()


def test_lists_tools(client):
    names = {t.name for t in client.list_tools()}
    assert {"re_strings", "re_file_info", "recon_port_scan"} <= names


def test_re_strings_does_real_work(client):
    out = client.call_tool("re_strings", {"text": "ab\x00\x01HELLO_WORLD\x02cd", "min_len": 5})
    assert "HELLO_WORLD" in out


def test_tool_error_is_raised(client):
    with pytest.raises(MCPError):
        client.call_tool("re_file_info", {"path": "/no/such/file/here.bin"})


def test_unknown_command_degrades_to_error():
    c = MCPClient(name="missing", command="definitely-not-a-real-binary-xyz")
    with pytest.raises(MCPError):
        c.start()
