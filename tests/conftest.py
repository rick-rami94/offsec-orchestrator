"""Shared fixtures: clean per-test HITL state and a settings handle."""

from __future__ import annotations

import pytest

from offsec.config import get_settings
from offsec.hitl.audit import AuditChain
from offsec.hitl.queue import ReviewQueue


@pytest.fixture(autouse=True)
def _clean_hitl_state():
    ReviewQueue().clear()
    AuditChain().clear()
    yield
    ReviewQueue().clear()
    AuditChain().clear()


@pytest.fixture
def settings():
    """A fresh settings object whose fields can be overridden in a test."""
    get_settings.cache_clear()
    s = get_settings()
    yield s
    get_settings.cache_clear()


@pytest.fixture
def configure():
    """Return a helper that overrides fields on a settings object in-place."""

    def _apply(settings, **overrides):
        for key, value in overrides.items():
            object.__setattr__(settings, key, value)
        return settings

    return _apply
