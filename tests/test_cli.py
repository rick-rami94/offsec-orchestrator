"""CLI smoke tests: the `offsec` entry point runs end-to-end on the mock provider."""

from __future__ import annotations

import json

from offsec.main import cli


def test_no_task_prints_help_and_returns_1(capsys):
    rc = cli([])
    assert rc == 1
    assert "usage" in (capsys.readouterr().out).lower()


def test_runs_in_text_mode_with_pending_approval(settings, configure, capsys):
    configure(settings, scope_targets="scanme.example.com")
    rc = cli(["Recon the host and write a report"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "ENGAGEMENT SUMMARY" in out
    assert "REVIEW" in out
    # the recon proposal is queued for a human, not executed
    assert "PENDING HUMAN APPROVAL" in out


def test_json_mode_emits_valid_json(capsys):
    rc = cli(["Reverse engineer the sample strings", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload.get("answer")


def test_trace_flag_prints_trace(capsys):
    rc = cli(["Reverse engineer the sample strings", "--trace"])
    assert rc == 0
    assert "TRACE" in capsys.readouterr().out


def test_list_tools_connects_and_lists(capsys):
    rc = cli(["--list-tools"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "recon_port_scan" in out
    assert "re_strings" in out
