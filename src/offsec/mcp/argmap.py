"""Build tool-call arguments from an MCP tool's declared input schema.

Earlier the specialists hardcoded arguments for the bundled reference tools. This
reads each tool's JSON ``inputSchema`` instead, so an *arbitrary* MCP server's
tool gets a sensible proposed call: the engagement target is mapped into whatever
the tool names its target parameter, and any other required parameters are filled
with type-appropriate placeholders for a human to review/edit before approval.
"""

from __future__ import annotations

# Parameter names (case-insensitive) that should receive the engagement target.
_TARGET_KEYS = (
    "target",
    "url",
    "uri",
    "host",
    "hostname",
    "rhost",
    "ip",
    "address",
    "domain",
    "endpoint",
)

_TYPE_DEFAULTS = {
    "string": "",
    "integer": 0,
    "number": 0,
    "boolean": False,
    "array": [],
    "object": {},
}


def _target_value(param_name: str, target: str) -> str:
    """URL-shaped params get a scheme if the target is a bare host."""
    lowered = param_name.lower()
    if ("url" in lowered or "uri" in lowered or "endpoint" in lowered) and "://" not in target:
        return f"http://{target}"
    return target


def build_arguments(schema: dict | None, target: str) -> dict:
    """Map `target` into a tool's schema and fill other required params minimally."""
    props = (schema or {}).get("properties") or {}
    if not props:
        # Unknown schema: best effort — pass the target if we have one.
        return {"target": target} if target else {}

    args: dict = {}
    target_key = next((k for k in props if k.lower() in _TARGET_KEYS), None)
    if target_key and target:
        args[target_key] = _target_value(target_key, target)

    for required in (schema or {}).get("required", []):
        if required in args:
            continue
        ptype = props.get(required, {}).get("type", "string")
        args[required] = _TYPE_DEFAULTS.get(ptype, "")

    return args
