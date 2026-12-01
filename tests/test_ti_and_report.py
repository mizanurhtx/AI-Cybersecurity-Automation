"""TI enrichment + report generator + provider safety tests."""

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ai_soc import provider, ti_enrichment
from ai_soc.report_generator import generate_report, render_markdown

ALERT = {
    "alert_id": "ALT-T4",
    "title": "Test",
    "severity": "high",
    "category": "phishing",
    "source": "synthetic",
    "timestamp": "2026-11-20T00:00:00Z",
}


def test_private_ip_never_shareable():
    out = ti_enrichment.enrich("10.0.0.5", "ip")
    assert out["classification"]["is_private"] is True
    assert out["classification"]["shareable_externally"] is False


def test_testnet_range_noted():
    out = ti_enrichment.enrich("203.0.113.45", "ip")
    assert out["classification"].get("documentation_range") is True
    assert out["watchlist_match"] is not None


def test_invalid_ip():
    out = ti_enrichment.enrich("999.999.999.999", "ip")
    assert out["classification"]["valid"] is False


def test_hash_classification():
    assert (
        ti_enrichment.classify_hash("d41d8cd98f00b204e9800998ecf8427e")["algorithm"]
        == "MD5"
    )
    assert ti_enrichment.classify_hash("not-a-hash")["valid_format"] is False


def test_external_enricher_refused_for_private_ip():
    out = ti_enrichment.enrich(
        "10.0.0.5", "ip", external_enricher=lambda i, t: "leaked"
    )
    assert "refused" in out["external_enrichment"]


def test_report_marks_missing_inputs_unresolved():
    report = generate_report(ALERT)
    assert report["requires_analyst_review"] is True
    assert report["unresolved_questions"], "missing inputs must be listed"
    assert "DRAFT" in render_markdown(report)
    json.dumps(report)


def test_report_uses_supplied_inputs_only():
    report = generate_report(
        ALERT,
        findings=[{"finding": "Confirmed phishing"}],
        timeline=[{"time": "2026-11-20T00:00:00Z", "event": "Alert raised"}],
        containment_actions=["User password reset (approved)"],
    )
    assert report["technical_findings"][0]["finding"] == "Confirmed phishing"
    assert report["containment_actions"] == ["User password reset (approved)"]


def test_api_provider_disabled_by_default():
    os.environ.pop("AI_SOC_ALLOW_API", None)
    with pytest.raises(provider.ProviderError):
        provider.ApiProvider()


def test_local_provider_is_deterministic_stub():
    p = provider.get_provider("local-stub")
    assert "stub" in p.generate("sys", "user").lower()
