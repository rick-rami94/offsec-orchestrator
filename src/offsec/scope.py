"""Engagement scope / rules-of-engagement gate.

Active offensive tools (recon / web / exploit) may only touch targets that match
the configured allow-list. This is a hard gate, evaluated before human approval:
an out-of-scope target is refused outright, never queued for review.

Fail closed: an empty scope means *nothing* is authorized.
"""

from __future__ import annotations

import ipaddress
import logging

from .config import get_settings

logger = logging.getLogger("offsec.scope")


class ScopeError(Exception):
    """Raised when a target is outside the authorized engagement scope."""


def _parse(raw: str) -> list[str]:
    return [s.strip().lower() for s in raw.split(",") if s.strip()]


def _host_of(target: str) -> str:
    """Reduce a URL/host[:port] to a bare host for matching."""
    t = target.strip().lower()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/", 1)[0]
    # strip a trailing :port (leave bare IPv6 alone — those contain many colons)
    if t.count(":") == 1:
        t = t.split(":", 1)[0]
    return t


def _matches(host: str, entry: str) -> bool:
    # CIDR or single IP entry
    try:
        net = ipaddress.ip_network(entry, strict=False)
        try:
            return ipaddress.ip_address(host) in net
        except ValueError:
            return False
    except ValueError:
        pass
    # wildcard domain, e.g. "*.lab.internal"
    if entry.startswith("*."):
        suffix = entry[1:]  # ".lab.internal"
        return host == entry[2:] or host.endswith(suffix)
    return host == entry


def in_scope(target: str, scope: list[str] | None = None) -> bool:
    target = (target or "").strip()
    if not target:
        return False
    if scope is None:
        scope = _parse(get_settings().scope_targets)
    if not scope:
        return False  # fail closed: empty scope authorizes nothing
    host = _host_of(target)
    return any(_matches(host, entry) for entry in scope)


def assert_in_scope(target: str) -> None:
    if not in_scope(target):
        logger.warning("scope gate DENIED out-of-scope target: %r", target)
        raise ScopeError(
            f"target {target!r} is not in the authorized engagement scope (set OFFSEC_SCOPE_TARGETS)"
        )
