"""A minimal but real Model Context Protocol (MCP) client over stdio.

Speaks JSON-RPC 2.0 across a child process's stdin/stdout using newline-delimited
messages, the framing the MCP stdio transport defines. It implements the subset
the orchestrator needs: ``initialize`` -> ``notifications/initialized`` handshake,
``tools/list``, and ``tools/call``. That makes it protocol-compatible with real
MCP servers (radare2 / Ghidra / nmap / etc.) — point it at one via config.

No third-party dependency: a background reader thread turns the server's stdout
into a queue of messages, so request/response correlation and timeouts work
without async machinery.
"""

from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from dataclasses import dataclass, field

from .. import __version__

PROTOCOL_VERSION = "2024-11-05"
_EOF = object()


class MCPError(Exception):
    """Raised on transport failure, server error, or a tool error result."""


@dataclass
class MCPTool:
    name: str
    description: str
    input_schema: dict = field(default_factory=dict)


class MCPClient:
    """Launches and talks to a single MCP server subprocess over stdio."""

    def __init__(
        self,
        name: str,
        command: str,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.name = name
        self.command = command
        self.args = args or []
        self.env = env
        self.cwd = cwd
        self.timeout = timeout
        self._proc: subprocess.Popen[str] | None = None
        self._q: queue.Queue = queue.Queue()
        self._id = 0
        self._started = False

    # ── lifecycle ────────────────────────────────────────────────────────────
    def start(self) -> None:
        import os

        full_env = {**os.environ, **(self.env or {})}
        try:
            self._proc = subprocess.Popen(  # noqa: S603 - command comes from operator config
                [self.command, *self.args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
                env=full_env,
                cwd=self.cwd,
            )
        except (FileNotFoundError, OSError) as exc:
            raise MCPError(f"could not launch MCP server '{self.name}': {exc}") from exc

        threading.Thread(target=self._reader_loop, daemon=True).start()
        self._handshake()
        self._started = True

    def close(self) -> None:
        if self._proc and self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=5)
            except Exception:
                self._proc.kill()

    def __enter__(self) -> MCPClient:
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ── JSON-RPC plumbing ────────────────────────────────────────────────────
    def _reader_loop(self) -> None:
        assert self._proc and self._proc.stdout
        for line in self._proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                self._q.put(json.loads(line))
            except json.JSONDecodeError:
                continue  # ignore non-JSON noise on stdout
        self._q.put(_EOF)

    def _send(self, method: str, params: dict | None = None, notify: bool = False) -> int | None:
        assert self._proc and self._proc.stdin
        msg: dict = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        req_id = None
        if not notify:
            self._id += 1
            req_id = self._id
            msg["id"] = req_id
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()
        return req_id

    def _request(self, method: str, params: dict | None = None) -> dict:
        req_id = self._send(method, params)
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                msg = self._q.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty as exc:
                raise MCPError(f"timeout waiting for '{method}' from '{self.name}'") from exc
            if msg is _EOF:
                raise MCPError(f"MCP server '{self.name}' closed the connection")
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise MCPError(str(msg["error"].get("message", msg["error"])))
                return msg.get("result", {})
            # otherwise a notification or unrelated message: keep waiting

    def _handshake(self) -> dict:
        result = self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "offsec-orchestrator", "version": __version__},
            },
        )
        self._send("notifications/initialized", notify=True)
        return result

    # ── MCP operations ───────────────────────────────────────────────────────
    def list_tools(self) -> list[MCPTool]:
        result = self._request("tools/list")
        return [
            MCPTool(
                name=t["name"],
                description=t.get("description", ""),
                input_schema=t.get("inputSchema", {}),
            )
            for t in result.get("tools", [])
        ]

    def call_tool(self, name: str, arguments: dict | None = None) -> str:
        result = self._request("tools/call", {"name": name, "arguments": arguments or {}})
        parts = [block.get("text", "") for block in result.get("content", []) if block.get("type") == "text"]
        text = "\n".join(p for p in parts if p)
        if result.get("isError"):
            raise MCPError(text or f"tool '{name}' returned an error")
        return text
