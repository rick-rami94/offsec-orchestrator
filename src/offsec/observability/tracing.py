"""Lightweight tracing shim.

`span(...)` is a no-op context manager by default so instrumentation never breaks
a run. It is a deliberate seam: swap in OpenTelemetry here without touching call
sites. Kept dependency-free for this focused build.
"""

from __future__ import annotations

from contextlib import contextmanager


def setup_tracing():
    return None


@contextmanager
def span(name: str, **attributes):
    yield None
