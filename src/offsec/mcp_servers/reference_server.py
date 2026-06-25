"""A small, real MCP server used for tests, CI, and offline demos.

It speaks the same JSON-RPC-over-stdio protocol as production MCP servers, so the
client exercises a genuine end-to-end path. Tool behavior is split by risk:

  * Reverse-engineering tools (``re_*``) do REAL, read-only local work on a file
    or text you pass in (string extraction, file hashing). Safe and deterministic.
  * Active tools (``recon_*``, ``web_*``, ``exploit_*``) return clearly-labelled
    SIMULATED output. Real recon/exploitation belongs to dedicated MCP servers you
    configure and authorize separately — this reference server never touches a
    network or another host.

Run standalone:  python -m offsec.mcp_servers.reference_server
"""

from __future__ import annotations

import hashlib
import json
import re
import sys

PROTOCOL_VERSION = "2024-11-05"

_TOOLS = [
    {
        "name": "re_strings",
        "description": "Extract printable ASCII strings from a local file or text (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "text": {"type": "string"},
                "min_len": {"type": "integer", "default": 4},
            },
        },
    },
    {
        "name": "re_file_info",
        "description": "Report size and SHA-256 of a local file (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "recon_port_scan",
        "description": "[SIMULATED] Port/service scan of a target host.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string"}, "ports": {"type": "string"}},
            "required": ["target"],
        },
    },
    {
        "name": "web_http_probe",
        "description": "[SIMULATED] HTTP probe of a URL (status, server header, title).",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    {
        "name": "exploit_search",
        "description": "[SIMULATED] Suggest known exploits for a service/version.",
        "inputSchema": {
            "type": "object",
            "properties": {"service": {"type": "string"}, "version": {"type": "string"}},
            "required": ["service"],
        },
    },
]


def _re_strings(args: dict) -> str:
    min_len = int(args.get("min_len") or 4)
    if args.get("path"):
        with open(args["path"], "rb") as fh:
            data = fh.read()
        blob = data.decode("latin-1")
    else:
        blob = args.get("text", "")
    found = re.findall(rf"[\x20-\x7e]{{{min_len},}}", blob)
    return "\n".join(found) if found else "(no strings found)"


def _re_file_info(args: dict) -> str:
    with open(args["path"], "rb") as fh:
        data = fh.read()
    return json.dumps({"path": args["path"], "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})


def _recon_port_scan(args: dict) -> str:
    return (
        f"[SIMULATED scan of {args['target']}] "
        "22/tcp open ssh OpenSSH 8.9 | 80/tcp open http nginx 1.24 | 443/tcp open https nginx 1.24"
    )


def _web_http_probe(args: dict) -> str:
    return f"[SIMULATED probe of {args['url']}] HTTP/1.1 200 OK | server: nginx | title: Example"


def _exploit_search(args: dict) -> str:
    svc = args.get("service", "unknown")
    ver = args.get("version", "?")
    return f"[SIMULATED] candidate exploits for {svc} {ver}: CVE-2024-0000 (PoC), CVE-2023-0000"


_HANDLERS = {
    "re_strings": _re_strings,
    "re_file_info": _re_file_info,
    "recon_port_scan": _recon_port_scan,
    "web_http_probe": _web_http_probe,
    "exploit_search": _exploit_search,
}


def _result(text: str, is_error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _handle(msg: dict) -> dict | None:
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "offsec-reference-server", "version": "0.1.0"},
            },
        }
    if method == "notifications/initialized":
        return None  # notification, no response
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": _TOOLS}}
    if method == "tools/call":
        params = msg.get("params", {})
        name = params.get("name")
        handler = _HANDLERS.get(name)
        if handler is None:
            return {"jsonrpc": "2.0", "id": mid, "result": _result(f"unknown tool: {name}", True)}
        try:
            return {"jsonrpc": "2.0", "id": mid, "result": _result(handler(params.get("arguments", {})))}
        except Exception as exc:  # surface tool errors as MCP tool errors
            return {"jsonrpc": "2.0", "id": mid, "result": _result(f"{type(exc).__name__}: {exc}", True)}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}}
    return None


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = _handle(msg)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
