"""Orchestrator tests — human gate, blocked actions, validation."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ai_soc.orchestrator import BLOCKED_ACTIONS, Orchestrator

BASE = {
    "alert_id": "ALT-T2",
    "title": "Test alert",
    "severity": "medium",
    "category": "network",
    "source": "synthetic",
    "timestamp": "2026-11-20T00:00:00Z",
    "affected_assets": ["SRV-001"],
    "indicators": ["203.0.113.45"],
}


def test_pauses_without_approval():
    result = Orchestrator().run(BASE)
    assert result["status"] == "awaiting_analyst_review"
    assert "action_results" not in result
    assert any(
        e["step"] == "analyst_review" and e["status"] == "pending"
        for e in result["audit_log"]
    )


def test_blocked_actions_rejected_even_when_approved():
    result = Orchestrator().run(
        BASE, analyst_approved=True, requested_actions=sorted(BLOCKED_ACTIONS)
    )
    assert result["status"] == "completed"
    for r in result["action_results"]:
        assert r["action"] in BLOCKED_ACTIONS
        assert r["executed"] is False
    assert any(e["status"] == "rejected" for e in result["audit_log"])


def test_allowed_stub_action_recorded_not_executed():
    result = Orchestrator().run(
        BASE, analyst_approved=True, requested_actions=["create_ticket"]
    )
    assert result["action_results"][0]["executed"] is False
    assert "Stub only" in result["action_results"][0]["reason"]


def test_unknown_action_rejected():
    result = Orchestrator().run(
        BASE, analyst_approved=True, requested_actions=["launch_missiles"]
    )
    assert result["action_results"][0]["executed"] is False


def test_invalid_alert_rejected():
    result = Orchestrator().run({"title": "missing fields"})
    assert result["status"] == "rejected_validation"


def test_audit_log_covers_pipeline_steps():
    result = Orchestrator().run(BASE, analyst_approved=True)
    steps = {e["step"] for e in result["audit_log"]}
    assert {
        "alert_received",
        "validation",
        "normalization",
        "enrichment",
        "analysis",
        "analyst_review",
        "report",
    } <= steps


def test_blocked_actions_set_complete():
    for action in (
        "disable_security_control",
        "delete_evidence",
        "isolate_endpoint",
        "disable_user_account",
        "change_firewall_rule",
        "block_production_traffic",
        "delete_logs",
        "disable_edr",
    ):
        assert action in BLOCKED_ACTIONS
