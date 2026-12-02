# Module 1 — AI Security Alert Summarizer

**Implementation:** `src/ai_soc/alert_summarizer.py`

## What it does

Turns a structured alert into a concise summary: risk score (1–8, from explicit rules over severity, asset criticality, indicator count, and category), affected assets, indicators, category-specific investigation steps, and an escalation recommendation.

## Input

`Alert` dataclass / dict matching `schemas/alert.schema.json`.

```json
{"alert_id": "ALT-001", "title": "Multiple failed logons followed by successful logon",
 "severity": "high", "category": "authentication", "source": "Entra ID sign-in logs (synthetic)",
 "timestamp": "2026-11-20T14:32:00Z", "affected_assets": ["WKSTN-014"],
 "indicators": ["203.0.113.45"], "asset_criticality": "high"}
```

## Output (example)

```json
{"alert_id": "ALT-001", "risk": "medium", "risk_score": 5,
 "suggested_investigation_steps": ["Review sign-in logs for the account over the last 30 days.", "..."],
 "recommended_escalation": "Tier 1 investigation; escalate if corroborated",
 "confidence": 0.7, "uncertainty": [], "evidence": ["severity=high (source field: severity)", "..."],
 "requires_analyst_review": true, "engine": "deterministic-rule-based-v1"}
```

## Limitations

- Risk scoring is rule-based, not learned; it cannot detect novel attack patterns.
- Confidence is a heuristic (0.5 + 0.1 per evidence item), not a calibrated probability.
- Category "other" has no specific guidance.
