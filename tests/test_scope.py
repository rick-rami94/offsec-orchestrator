"""Engagement scope gate: only authorized targets pass; empty scope fails closed."""

from __future__ import annotations

import pytest

from offsec.scope import ScopeError, assert_in_scope, in_scope


def test_ip_in_cidr():
    assert in_scope("10.0.0.5", ["10.0.0.0/24"]) is True
    assert in_scope("10.0.1.5", ["10.0.0.0/24"]) is False


def test_exact_host():
    assert in_scope("scanme.example.com", ["scanme.example.com"]) is True
    assert in_scope("evil.example.com", ["scanme.example.com"]) is False


def test_wildcard_domain():
    assert in_scope("api.lab.internal", ["*.lab.internal"]) is True
    assert in_scope("lab.internal", ["*.lab.internal"]) is True
    assert in_scope("lab.external", ["*.lab.internal"]) is False


def test_url_and_port_are_reduced_to_host():
    assert in_scope("http://10.0.0.5:8080/admin", ["10.0.0.0/24"]) is True


def test_empty_scope_fails_closed():
    assert in_scope("10.0.0.5", []) is False
    assert in_scope("anything", []) is False


def test_empty_target_is_never_in_scope():
    assert in_scope("", ["10.0.0.0/24"]) is False


def test_assert_raises_when_out_of_scope():
    # default scope (settings) is empty in tests -> fail closed
    with pytest.raises(ScopeError):
        assert_in_scope("10.0.0.5")
