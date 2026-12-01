"""Module 1 — AI Security Alert Summarizer (deterministic, rule-based).

Takes a structured synthetic security alert and produces a concise
summary with risk, affected assets, indicators, suggested investigation
steps, confidence, uncertainty, and an escalation recommendation.

The analysis is deterministic: scores come from explicit rules over
input fields (severity, category, indicators, asset criticality), not
from a language model. Every conclusion cites the input field it came
from in ``evidence``. Output always requires analyst review.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_SCORE = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CATEGORY_GUIDANCE = {
    "phishing": [
        "Preserve the original message (headers + body) before deleting it.",
        "Check the sender domain against the phishing analyzer (Module 2).",
        "Identify other recipients of the same message.",
    ],
    "malware": [
        "Isolate the host only with authorization; preserve volatile evidence first.",
        "Collect process, file-hash, and network-connection evidence.",
        "Check EDR telemetry for the same hash or behaviour on other hosts.",
    ],
    "authentication": [
        "Review sign-in logs for the account over the last 30 days.",
        "Check for MFA fatigue or impossible-travel indicators.",
        "Confirm whether the password was changed after the alert.",
    ],
    "network": [
        "Capture the destination IP/domain and check reputation (Module 3).",
        "Review firewall/proxy logs for the same destination from other hosts.",
        "Check whether the traffic matches an approved business service.",
    ],
    "cloud": [
        "Review Entra ID sign-in and audit logs for the account.",
        "Check Conditional Access and MFA status at the time of sign-in.",
        "Review role assignments and recent privilege changes.",
    ],
    "vulnerability": [
        "Confirm the asset is in scope and the finding is not a scanner error.",
        "Check exploit availability and whether the asset is internet-facing.",
        "Prioritise by asset criticality and exposure, not by CVSS alone.",
    ],
}
_DEFAULT_STEPS = [
    "Validate the alert against raw telemetry before acting.",
    "Record analyst observations and preserve evidence.",
    "Escalate according to the incident severity matrix.",
]


@dataclass
class Alert:
    """Structured security alert (synthetic input)."""

    alert_id: str
    title: str
    severity: str  # low | medium | high | critical
    category: str  # phishing | malware | authentication | network | cloud | vulnerability | other
    source: str
    timestamp: str  # ISO 8601
    affected_assets: list[str] = field(default_factory=list)
    indicators: list[str] = field(default_factory=list)
    description: str = ""
    asset_criticality: str = "medium"  # low | medium | high

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_SCORE:
            raise ValueError(f"unknown severity: {self.severity!r}")
        if self.asset_criticality not in ("low", "medium", "high"):
            raise ValueError(f"unknown asset_criticality: {self.asset_criticality!r}")


def _risk_score(alert: Alert) -> tuple[int, list[str]]:
    """Score 0-10 from explicit rules; returns (score, evidence strings)."""
    score = SEVERITY_SCORE[alert.severity]
    evidence = [f"severity={alert.severity} (source field: severity)"]
    if alert.asset_criticality == "high":
        score += 2
        evidence.append("asset_criticality=high (source field: asset_criticality)")
    if len(alert.indicators) >= 3:
        score += 1
        evidence.append(
            f"{len(alert.indicators)} indicators present (source field: indicators)"
        )
    if alert.category in ("malware", "phishing"):
        score += 1
        evidence.append(f"category={alert.category} (source field: category)")
    return min(score, 10), evidence


def _risk_label(score: int) -> str:
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def summarize_alert(alert: Alert) -> dict[str, Any]:
    """Summarize one alert. Returns a JSON-serializable dict."""
    score, evidence = _risk_score(alert)
    risk = _risk_label(score)
    steps = list(CATEGORY_GUIDANCE.get(alert.category, _DEFAULT_STEPS))
    escalation = (
        "Escalate to Tier 2 / incident response"
        if risk == "high"
        else "Tier 1 investigation; escalate if corroborated"
        if risk == "medium"
        else "Tier 1 triage; close as false positive only with evidence"
    )
    uncertainty = []
    if not alert.indicators:
        uncertainty.append("No indicators supplied; risk is based on severity only.")
    if not alert.affected_assets:
        uncertainty.append("No affected assets listed; scope is unknown.")
    if alert.category == "other":
        uncertainty.append("Category 'other' has no category-specific guidance.")
    return {
        "alert_id": alert.alert_id,
        # Summary is built from structured fields only. The free-text
        # description is untrusted data and is never echoed into a
        # decision field; it is quoted separately, labelled as such.
        "summary": (
            f"{alert.severity.upper()} {alert.category} alert from {alert.source}: "
            f"{alert.title}."
        ),
        "description_quoted_as_untrusted_data": alert.description,
        "risk": risk,
        "risk_score": score,
        "affected_assets": list(alert.affected_assets),
        "indicators": list(alert.indicators),
        "suggested_investigation_steps": steps,
        "recommended_escalation": escalation,
        "confidence": round(0.5 + 0.1 * len(evidence), 2),
        "uncertainty": uncertainty,
        "evidence": evidence,
        "requires_analyst_review": True,
        "engine": "deterministic-rule-based-v1",
    }


def summarize_alert_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Dict-in wrapper with basic field validation (schema checked by caller)."""
    required = {"alert_id", "title", "severity", "category", "source", "timestamp"}
    missing = required - data.keys()
    if missing:
        raise ValueError(f"missing required alert fields: {sorted(missing)}")
    return summarize_alert(
        Alert(**{k: v for k, v in data.items() if k in Alert.__dataclass_fields__})
    )
