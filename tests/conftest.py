"""Shared fixtures: clean per-test HITL state and a settings handle."""

from __future__ import annotations

import pytest

import offsec.hitl.queue as queue_mod
from offsec.config import get_settings
from offsec.hitl.audit import AuditChain


@pytest.fixture(autouse=True)
def _clean_hitl_state():
    queue_mod._LOCAL.clear()
    AuditChain().clear()
    yield
    queue_mod._LOCAL.clear()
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
