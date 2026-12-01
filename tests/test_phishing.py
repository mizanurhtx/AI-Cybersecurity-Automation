"""Phishing analyzer tests — indicators, verdicts, no link fetching."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ai_soc.phishing_analyzer import analyze_phishing_dict

PHISH = {
    "message_id": "T-P1",
    "sender": "support@micros0ft-security.example",
    "sender_display_name": "Microsoft Support",
    "reply_to": "helpdesk@malicious-example.com",
    "subject": "URGENT: verify now",
    "body": "Act now or your account will be suspended.",
    "urls": ["https://micros0ft-security.example/login"],
    "spf_result": "fail",
    "dkim_result": "fail",
    "dmarc_result": "fail",
}
BENIGN = {
    "message_id": "T-P2",
    "sender": "noreply@example.com",
    "subject": "Newsletter",
    "body": "Monthly updates.",
    "urls": ["https://example.com/news"],
    "spf_result": "pass",
    "dkim_result": "pass",
    "dmarc_result": "pass",
}


def test_phishing_verdict():
    out = analyze_phishing_dict(PHISH)
    assert out["verdict"] == "likely phishing"
    assert out["score"] >= 6
    assert any(i["indicator"] == "SPF fail" for i in out["indicators"])
    assert any("Reply-To" in i["indicator"] for i in out["indicators"])
    assert out["requires_analyst_review"] is True
    json.dumps(out)


def test_benign_verdict():
    out = analyze_phishing_dict(BENIGN)
    assert out["verdict"] == "no phishing indicators found"


def test_ip_url_flagged():
    mail = dict(BENIGN, urls=["http://203.0.113.45/login"])
    out = analyze_phishing_dict(mail)
    assert any("IP address" in i["indicator"] for i in out["indicators"])


def test_links_never_fetched():
    out = analyze_phishing_dict(PHISH)
    assert all(u["fetched"].startswith("no") for u in out["urls"])


def test_dataset_verdicts_match_labels():
    samples = json.loads(
        (
            Path(__file__).resolve().parent.parent
            / "datasets"
            / "phishing-samples.json"
        ).read_text()
    )["samples"]
    expected = {
        "phishing": ("likely phishing", "suspicious — investigate"),
        "suspicious": ("suspicious — investigate", "likely phishing"),
        "benign": ("no phishing indicators found", "low suspicion"),
    }
    for mail in samples:
        assert analyze_phishing_dict(mail)["verdict"] in expected[mail["label"]]
