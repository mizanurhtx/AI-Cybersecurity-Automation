# Module 4 — Incident Report Generator

**Implementation:** `src/ai_soc/report_generator.py`

## What it does

Builds a structured incident report (executive summary, technical findings, timeline, impact assessment, containment actions, recommendations, unresolved questions) from supplied inputs only, and renders it to Markdown. Anything not supplied is marked "Not provided" and listed under unresolved questions — the generator never invents facts.

## Input

`generate_report(alert, findings, timeline, analyst_observations, containment_actions, recommendations)` — all optional except `alert`.

## Output (example)

```json
{"report_id": "INC-ALT-001", "title": "Multiple failed logons followed by successful logon",
 "severity": "high", "executive_summary": "Alert ALT-001 (authentication) was raised by ...",
 "technical_findings": [{"finding": "..."}], "timeline": [{"time": "...", "event": "..."}],
 "unresolved_questions": ["No containment actions recorded; containment status unknown."],
 "confidence": 0.6, "requires_analyst_review": true, "engine": "deterministic-template-v1"}
```

`render_markdown(report)` produces the Markdown version.

## Limitations

- Template-based: report quality depends entirely on the quality of analyst-supplied findings.
- Impact assessment repeats only what the alert description states.
