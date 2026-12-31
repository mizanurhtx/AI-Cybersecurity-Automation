"""Orchestrator tests — human gate, blocked actions, validation."""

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
        e["step"] == "analyst_review" and e["status"] == "pending" for e in result["audit_log"]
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
    result = Orchestrator().run(BASE, analyst_approved=True, requested_actions=["create_ticket"])
    assert result["action_results"][0]["executed"] is False
    assert "Stub only" in result["action_results"][0]["reason"]


def test_unknown_action_rejected():
    result = Orchestrator().run(BASE, analyst_approved=True, requested_actions=["launch_missiles"])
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


def test_only_explicit_true_authorizes_review():
    for value in ["false", "yes", 1, None]:
        result = Orchestrator().run(BASE, analyst_approved=value)
        assert result["status"] == "awaiting_analyst_review"
        assert "action_results" not in result


def test_reused_orchestrator_isolates_history(tmp_path):
    path = tmp_path / "audit.jsonl"
    engine = Orchestrator(path)
    first = engine.run(BASE)
    history = list(first["audit_log"])
    second = engine.run(dict(BASE, alert_id="SECOND"))
    assert first["audit_log"] == history
    assert "ALT-T2" not in str(second["audit_log"])
    assert len(path.read_text().splitlines()) == len(history) + len(second["audit_log"])


def test_invalid_envelope_is_rejected():
    assert Orchestrator().run([])["status"] == "rejected_validation"


def test_evaluation_gate():
    from evaluations.evaluation import passed

    assert not passed({"checks": [], "processing_failures": 0})
    for count, total, errors, expected in [(0, 0, 0, False), (1, 2, 0, False), (1, 1, 1, False)]:
        data = {"checks": [{"passed": count, "total": total}], "processing_failures": errors}
        assert passed(data) is expected
    assert passed({"checks": [{"passed": 2, "total": 2}], "processing_failures": 0})
