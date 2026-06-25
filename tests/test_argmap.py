"""Schema-driven argument mapping for arbitrary MCP tools."""

from __future__ import annotations

from offsec.mcp.argmap import build_arguments


def test_maps_target_into_named_param():
    schema = {
        "properties": {"target": {"type": "string"}, "ports": {"type": "string"}},
        "required": ["target"],
    }
    assert build_arguments(schema, "10.0.0.5") == {"target": "10.0.0.5"}


def test_url_param_gets_scheme():
    schema = {"properties": {"url": {"type": "string"}}, "required": ["url"]}
    assert build_arguments(schema, "example.com") == {"url": "http://example.com"}


def test_url_param_keeps_existing_scheme():
    schema = {"properties": {"url": {"type": "string"}}, "required": ["url"]}
    assert build_arguments(schema, "https://example.com") == {"url": "https://example.com"}


def test_target_aliases_are_recognized():
    for key in ("host", "rhost", "ip", "hostname", "domain"):
        schema = {"properties": {key: {"type": "string"}}}
        assert build_arguments(schema, "10.0.0.5") == {key: "10.0.0.5"}


def test_fills_other_required_params_by_type():
    schema = {
        "properties": {"host": {"type": "string"}, "port": {"type": "integer"}, "fast": {"type": "boolean"}},
        "required": ["host", "port", "fast"],
    }
    args = build_arguments(schema, "h1")
    assert args == {"host": "h1", "port": 0, "fast": False}


def test_no_properties_falls_back_to_target():
    assert build_arguments({}, "10.0.0.5") == {"target": "10.0.0.5"}
    assert build_arguments(None, "") == {}


def test_required_without_target_is_still_filled():
    schema = {"properties": {"service": {"type": "string"}}, "required": ["service"]}
    assert build_arguments(schema, "10.0.0.5") == {"service": ""}
