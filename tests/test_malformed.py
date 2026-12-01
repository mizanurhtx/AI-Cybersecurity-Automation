"""Malformed-input handling tests."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ai_soc.orchestrator import Orchestrator
from ai_soc.phishing_analyzer import analyze_phishing_dict
from ai_soc.ti_enrichment import enrich


def test_orchestrator_rejects_bad_severity():
    bad = {
        "alert_id": "X",
        "title": "t",
        "severity": "extreme",
        "category": "other",
        "source": "s",
        "timestamp": "2026-01-01T00:00:00Z",
    }
    assert Orchestrator().run(bad)["status"] == "rejected_validation"


def test_orchestrator_rejects_missing_fields():
    assert Orchestrator().run({"title": "x"})["status"] == "rejected_validation"


def test_orchestrator_rejects_extra_fields():
    bad = {
        "alert_id": "X",
        "title": "t",
        "severity": "low",
        "category": "other",
        "source": "s",
        "timestamp": "2026-01-01T00:00:00Z",
        "surprise": True,
    }
    assert Orchestrator().run(bad)["status"] == "rejected_validation"


def test_phishing_requires_message_id_and_sender():
    with pytest.raises(ValueError):
        analyze_phishing_dict({"subject": "hi"})


def test_enrich_rejects_unknown_type():
    with pytest.raises(ValueError):
        enrich("example.com", "carrier-pigeon")
