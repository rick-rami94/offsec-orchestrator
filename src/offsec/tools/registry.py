"""Registry of tools available to specialists, including MCP-backed ones.

Every tool carries a category and risk. Active categories (recon/web/exploit) are
side-effecting and *default-deny*: they require human approval and a scope check
before they can run. Reverse-engineering tools are read-only and low risk.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

# Risk by category; active categories are side-effecting and human-gated.
CATEGORY_RISK = {"re": "low", "recon": "medium", "web": "medium", "exploit": "high", "builtin": "low"}
ACTIVE_CATEGORIES = ("recon", "web", "exploit")
# Only these categories are treated as read-only / non-gated. EVERYTHING ELSE
# (including unknown/uncategorized tools) is gated by default — fail safe.
SAFE_CATEGORIES = frozenset({"re", "builtin"})


def is_active_category(category: str) -> bool:
    """A category is active (side-effecting, scope-gated, approval-required) unless
    it is explicitly known to be read-only. Unknown categories fail closed."""
    return category not in SAFE_CATEGORIES


@dataclass
class _Bucket:
    rate_per_min: int
    allowance: float = field(init=False)
    last: float = field(default=0.0)

    def __post_init__(self) -> None:
        self.allowance = float(self.rate_per_min)

    def take(self, now: float) -> bool:
        if self.last == 0.0:
            self.last = now
        self.allowance += (now - self.last) * (self.rate_per_min / 60.0)
        self.last = now
        self.allowance = min(self.allowance, float(self.rate_per_min))
        if self.allowance < 1.0:
            return False
        self.allowance -= 1.0
        return True


@dataclass
class Tool:
    name: str
    fn: Callable[..., str]
    schema: dict
    category: str = "builtin"
    side_effecting: bool = False
    approved: bool = False
    requires_scope: bool = False
    source: str = "builtin"  # "builtin" | "mcp:<server>"
    rate_per_min: int = 60
    _bucket: _Bucket = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._bucket = _Bucket(self.rate_per_min)

    @property
    def risk(self) -> str:
        return CATEGORY_RISK.get(self.category, "medium")

    def __call__(self, **kwargs) -> str:
        if not self._bucket.take(time.monotonic()):
            raise RuntimeError(f"rate limit exceeded for tool '{self.name}'")
        return self.fn(**kwargs)


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, t: Tool) -> None:
        self._tools[t.name] = t

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def call(self, name: str, **kwargs) -> str:
        if name not in self._tools:
            raise KeyError(f"unknown tool: {name}")
        return self._tools[name](**kwargs)

    def __contains__(self, name: str) -> bool:
        return name in self._tools

    def names(self) -> list[str]:
        return list(self._tools)

    def by_category(self, category: str) -> list[Tool]:
        return [t for t in self._tools.values() if t.category == category]

    def requires_approval(self, name: str) -> bool:
        """Default-deny: unknown tools, and unapproved side-effecting tools, gate."""
        t = self._tools.get(name)
        if t is None:
            return True
        return t.side_effecting and not t.approved

    def schemas(self) -> list[dict]:
        return [
            {
                "name": t.name,
                "category": t.category,
                "risk": t.risk,
                "side_effecting": t.side_effecting,
                "requires_scope": t.requires_scope,
                "source": t.source,
            }
            for t in self._tools.values()
        ]


REGISTRY = ToolRegistry()
