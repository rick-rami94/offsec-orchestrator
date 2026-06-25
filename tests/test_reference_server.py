"""Unit tests for the bundled reference MCP server's request handlers."""

from __future__ import annotations

import json

from offsec.mcp_servers import reference_server as rs


def _call(name: str, arguments: dict) -> dict:
    return rs._handle(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
    )["result"]


def test_initialize_returns_protocol_version():
    r = rs._handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert r["result"]["protocolVersion"]
    assert r["result"]["serverInfo"]["name"] == "offsec-reference-server"


def test_initialized_notification_has_no_response():
    assert rs._handle({"method": "notifications/initialized"}) is None


def test_tools_list_advertises_all_categories():
    r = rs._handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = {t["name"] for t in r["result"]["tools"]}
    assert {"re_strings", "re_file_info", "recon_port_scan", "web_http_probe", "exploit_search"} == names


def test_re_strings_from_text():
    res = _call("re_strings", {"text": "ab\x00HELLO_WORLD\x01cd", "min_len": 5})
    assert "HELLO_WORLD" in res["content"][0]["text"]
    assert res["isError"] is False


def test_re_strings_from_path(tmp_path):
    p = tmp_path / "s.bin"
    p.write_bytes(b"\x00GOODSTRING\x00")
    res = _call("re_strings", {"path": str(p), "min_len": 4})
    assert "GOODSTRING" in res["content"][0]["text"]


def test_re_strings_none_found():
    res = _call("re_strings", {"text": "ab", "min_len": 10})
    assert "(no strings found)" in res["content"][0]["text"]


def test_re_file_info_reports_size_and_hash(tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"abcd")
    info = json.loads(_call("re_file_info", {"path": str(p)})["content"][0]["text"])
    assert info["size"] == 4
    assert len(info["sha256"]) == 64


def test_active_tools_return_simulated_output():
    for name, args in [
        ("recon_port_scan", {"target": "x"}),
        ("web_http_probe", {"url": "http://x"}),
        ("exploit_search", {"service": "http"}),
    ]:
        res = _call(name, args)
        assert res["isError"] is False
        assert "SIMULATED" in res["content"][0]["text"]


def test_unknown_tool_is_error():
    res = _call("does_not_exist", {})
    assert res["isError"] is True


def test_tool_exception_surfaced_as_error():
    res = _call("re_file_info", {"path": "/no/such/file.bin"})
    assert res["isError"] is True


def test_unknown_method_returns_error():
    r = rs._handle({"jsonrpc": "2.0", "id": 9, "method": "bogus/method"})
    assert r["error"]["code"] == -32601


def test_notification_unknown_method_is_ignored():
    assert rs._handle({"method": "some/notification"}) is None
