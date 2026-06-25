"""CLI entry point: run an authorized engagement objective through the orchestrator."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys

from .config import get_settings
from .graph import run_task
from .observability.tracing import setup_tracing


def _setup_logging() -> None:
    """Structured-ish logging to stderr; level via OFFSEC_LOG_LEVEL (default INFO)."""
    level = os.environ.get("OFFSEC_LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )


def cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Governed agentic orchestration for RE and authorized pentesting."
    )
    parser.add_argument("task", nargs="?", help="The engagement objective to run.")
    parser.add_argument("--trace", action="store_true", help="Print the execution trace.")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of text.")
    parser.add_argument(
        "--list-tools", action="store_true", help="Connect MCP servers and list registered tools."
    )
    args = parser.parse_args(argv)

    _setup_logging()
    setup_tracing()
    settings = get_settings()

    if args.list_tools:
        from .mcp.manager import ensure_connected
        from .tools.registry import REGISTRY

        ensure_connected()
        print(json.dumps(REGISTRY.schemas(), indent=2))
        return 0

    if not args.task:
        parser.print_help()
        return 1

    print(
        f"› provider={settings.active_provider}  scope={settings.scope_targets or '(empty)'}",
        file=sys.stderr,
    )
    result = run_task(args.task)

    if args.json:
        print(json.dumps(result, indent=2, default=str))
        return 0

    print("\n=== ENGAGEMENT SUMMARY ===")
    print(result.get("answer", "(none)"))
    print("\n=== REVIEW ===")
    print(f"escalated={result.get('escalated')}  reason={result.get('escalation_reason', '')}")

    from .hitl.queue import ReviewQueue

    pending = ReviewQueue().pending()
    if pending:
        print("\n=== PENDING HUMAN APPROVAL (default-deny) ===")
        for i, item in enumerate(pending):
            print(f"[{i}] {item.level} | {item.category}/{item.risk} | {item.tool} -> {item.target}")

    if args.trace:
        print("\n=== TRACE ===")
        for evt in result.get("trace", []):
            print(json.dumps(evt))
    return 0


if __name__ == "__main__":
    raise SystemExit(cli())
