# Module 5 — AI-Assisted SOC Investigation Assistant

**Implementation:** `src/ai_soc/investigation_assistant.py`

## What it does

For one alert: correlates related synthetic events by exact match on asset names and indicator strings; suggests one generic investigative query per category; maps candidate MITRE ATT&CK techniques from a fixed, documented category table; recommends evidence to collect; and produces an investigation checklist.

## Input / output (example)

```json
{"alert_id": "ALT-001", "related_events": [{"event_id": "EVT-101", "shared_assets": ["WKSTN-014"], "shared_indicators": ["203.0.113.45"], "basis": "exact match on asset or indicator"}],
 "suggested_queries": ["authentication failures grouped by user and source IP, last 24h"],
 "mitre_techniques_suggested": ["T1110.001 Password Guessing", "T1110.003 Password Spraying", "T1078 Valid Accounts"],
 "mitre_note": "Suggested techniques only — the analyst must confirm each one against evidence.",
 "evidence_to_collect": ["Sign-in logs (30 days)", "MFA challenge history", "..."],
 "confidence": 0.7, "requires_analyst_review": true}
```

## Limitations

- Technique mapping is category-based, not evidence-based; it is a suggestion, not a finding.
- Correlation is exact-match only; related events with different spellings are missed.
- Suggested queries are generic SIEM wording, not a vendor dialect.
