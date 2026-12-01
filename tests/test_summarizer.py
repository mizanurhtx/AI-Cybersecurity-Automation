"""Alert summarizer tests — output structure, evidence, determinism."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ai_soc.alert_summarizer import summarize_alert_dict

BASE = {
    "alert_id": "ALT-T1",
    "title": "Test alert",
    "severity": "high",
    "category": "authentication",
    "source": "synthetic",
    "timestamp": "2026-11-20T00:00:00Z",
    "affected_assets": ["WKSTN-001"],
    "indicators": ["203.0.113.45"],
    "asset_criticality": "high",
}


def test_output_structure():
    out = summarize_alert_dict(BASE)
    for key in (
        "alert_id",
        "summary",
        "risk",
        "risk_score",
        "affected_assets",
        "indicators",
        "suggested_investigation_steps",
        "recommended_escalation",
        "confidence",
        "uncertainty",
        "evidence",
        "requires_analyst_review",
    ):
        assert key in out
    assert out["requires_analyst_review"] is True
    assert 0.0 <= out["confidence"] <= 1.0
    json.dumps(out)  # must be JSON-serializable


def test_high_severity_high_criticality_is_high_risk():
    # critical (4) + high criticality (2) + 3 indicators (1) = 7 -> high
    alert = dict(
        BASE,
        severity="critical",
        indicators=["203.0.113.45", "198.51.100.23", "malicious-example.com"],
    )
    assert summarize_alert_dict(alert)["risk"] == "high"
    assert summarize_alert_dict(alert)["risk_score"] == 7


def test_missing_indicators_adds_uncertainty():
    alert = dict(BASE, indicators=[])
    out = summarize_alert_dict(alert)
    assert any("No indicators" in u for u in out["uncertainty"])


def test_missing_fields_raise():
    import pytest

    with pytest.raises(ValueError):
        summarize_alert_dict({"title": "x"})


def test_deterministic():
    assert summarize_alert_dict(BASE) == summarize_alert_dict(BASE)
