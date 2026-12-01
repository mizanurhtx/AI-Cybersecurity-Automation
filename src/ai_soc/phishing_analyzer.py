"""Module 2 — AI-Assisted Phishing Analysis (deterministic, rule-based).

Analyses a synthetic email (headers, body, URLs, sender) and reports
suspicious indicators, authentication observations, domain analysis,
and investigation recommendations. It never opens links, never fetches
remote content, and never follows redirects. All findings cite the
input field they came from.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

URGENCY_WORDS = (
    "urgent",
    "immediately",
    "act now",
    "verify now",
    "suspended",
    "locked",
    "expire",
    "action required",
    "confirm now",
)
SUSPICIOUS_TLDS = (".ru", ".xyz", ".top", ".click", ".buzz", ".tk", ".ml")
FREE_MAIL_DOMAINS = ("gmail.com", "outlook.com", "yahoo.com", "hotmail.com")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class Email:
    """Synthetic email under analysis."""

    message_id: str
    sender: str
    sender_display_name: str = ""
    reply_to: str = ""
    subject: str = ""
    body: str = ""
    urls: list[str] = field(default_factory=list)
    spf_result: str = "none"  # pass | fail | softfail | none
    dkim_result: str = "none"  # pass | fail | none
    dmarc_result: str = "none"  # pass | fail | none
    received_from: str = ""

    def __post_init__(self) -> None:
        if self.spf_result not in ("pass", "fail", "softfail", "none"):
            raise ValueError(f"unknown spf_result: {self.spf_result!r}")
        if self.dkim_result not in ("pass", "fail", "none"):
            raise ValueError(f"unknown dkim_result: {self.dkim_result!r}")
        if self.dmarc_result not in ("pass", "fail", "none"):
            raise ValueError(f"unknown dmarc_result: {self.dmarc_result!r}")


def _domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip() if "@" in address else ""


def analyze_phishing(email: Email) -> dict[str, Any]:
    """Analyze one synthetic email. Returns a JSON-serializable dict."""
    indicators: list[dict[str, str]] = []
    score = 0

    def add(points: int, indicator: str, evidence: str, detail: str = "") -> None:
        nonlocal score
        score += points
        indicators.append(
            {"indicator": indicator, "evidence": evidence, "detail": detail}
        )

    # --- Authentication observations (SPF / DKIM / DMARC) ---
    auth_obs = {
        "spf": email.spf_result,
        "dkim": email.dkim_result,
        "dmarc": email.dmarc_result,
    }
    if email.spf_result == "fail":
        add(
            3,
            "SPF fail",
            "spf_result=fail",
            "Sender failed SPF; do not trust the From domain.",
        )
    if email.dkim_result == "fail":
        add(
            2,
            "DKIM fail",
            "dkim_result=fail",
            "Message failed DKIM signature validation.",
        )
    if email.dmarc_result == "fail":
        add(
            2,
            "DMARC fail",
            "dmarc_result=fail",
            "Message failed DMARC alignment/policy.",
        )
    if email.spf_result == "pass" and email.dkim_result == "pass":
        auth_obs["note"] = (
            "SPF and DKIM pass; authentication alone does not prove legitimacy."
        )

    # --- Sender / display-name mismatch ---
    sender_domain = _domain_of(email.sender)
    if email.reply_to and _domain_of(email.reply_to) != sender_domain:
        add(
            2,
            "Reply-To domain differs from sender domain",
            f"reply_to={email.reply_to} vs sender={email.sender}",
        )
    if email.sender_display_name and sender_domain in FREE_MAIL_DOMAINS:
        add(
            1,
            "Display name with free-mail sender domain",
            f"sender_display_name={email.sender_display_name!r}, sender={email.sender}",
        )

    # --- Urgency / social-engineering language ---
    body_lower = email.body.lower()
    found = [w for w in URGENCY_WORDS if w in body_lower or w in email.subject.lower()]
    if found:
        add(1, "Urgency language", f"subject/body contains: {', '.join(found)}")

    # --- URLs (never fetched) ---
    url_findings: list[dict[str, str]] = []
    for url in email.urls:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        finding = {"url": url, "host": host, "fetched": "no — links are never opened"}
        if IPV4_RE.search(host):
            add(2, "URL uses an IP address instead of a hostname", f"url={url}")
            finding["note"] = "IP-based URL"
        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            add(1, "URL uses a high-abuse TLD", f"url={url}")
            finding["note"] = "High-abuse TLD"
        if "@" in url:
            add(
                2,
                "URL contains '@' (possible credential phishing / obfuscation)",
                f"url={url}",
            )
            finding["note"] = "Contains '@'"
        url_findings.append(finding)
    if not email.urls and URL_RE.search(email.body):
        add(1, "Body contains a URL not listed in the urls field", "body (regex match)")

    # --- Domain analysis ---
    domain_analysis = {
        "sender_domain": sender_domain,
        "reply_to_domain": _domain_of(email.reply_to) if email.reply_to else None,
        "free_mail_sender": sender_domain in FREE_MAIL_DOMAINS,
        "url_hosts": [u["host"] for u in url_findings],
    }

    if score >= 6:
        verdict, confidence = "likely phishing", 0.85
    elif score >= 3:
        verdict, confidence = "suspicious — investigate", 0.65
    elif score >= 1:
        verdict, confidence = "low suspicion", 0.45
    else:
        verdict, confidence = "no phishing indicators found", 0.35

    return {
        "message_id": email.message_id,
        "verdict": verdict,
        "score": score,
        "indicators": indicators,
        "authentication": auth_obs,
        "domain_analysis": domain_analysis,
        "urls": url_findings,
        "investigation_recommendations": [
            "Do not click links or open attachments; analyse from headers and body only.",
            "Check whether other users received the same message.",
            "If a user clicked a link, follow the phishing playbook (Project 1).",
            "Report confirmed phishing to the email security team for blocking.",
        ],
        "confidence": confidence,
        "uncertainty": [
            "Authentication results are as supplied in the input; they were not re-verified.",
            "Domain reputation was not checked against an external feed in local mode.",
        ],
        "evidence": [i["evidence"] for i in indicators] or ["no indicators matched"],
        "requires_analyst_review": True,
        "engine": "deterministic-rule-based-v1",
    }


def analyze_phishing_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Dict-in wrapper with basic field validation."""
    if "message_id" not in data or "sender" not in data:
        raise ValueError("missing required fields: message_id and sender")
    return analyze_phishing(
        Email(**{k: v for k, v in data.items() if k in Email.__dataclass_fields__})
    )
