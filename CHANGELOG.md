# Changelog

All notable changes to this project will be documented here.

## [0.1.0] — 2026-12-01

### Added
- Six modules: alert summarizer, phishing analyzer, TI enrichment, report generator, investigation assistant, orchestrator (`src/ai_soc/`).
- Deterministic rule-based analysis engine (stdlib only); optional provider abstraction with local stub and disabled-by-default API provider.
- Human-in-the-loop gate and `BLOCKED_ACTIONS` enforcement in the orchestrator.
- JSON schemas for alert, phishing, enrichment, report, and investigation outputs.
- Synthetic datasets: 10 alerts, 5 phishing emails, 10 IOCs, 12 prompt-injection/control lines.
- Prompt templates with injection-defense notes.
- Evaluation harness with measured results (`evaluations/evaluation-report.md`).
- 38 pytest tests; Ruff and Bandit clean.
- Documentation: architecture, human-in-the-loop policy, security model, per-module docs, integration design notes.

### Fixed (during development, before release)
- Stdlib validator crashed on schemas using `"type": ["object", "null"]`; now accepts a list of types.
- Summarizer echoed raw alert descriptions into decision fields; summary now uses structured fields only.
- Injection flagger missed an HTML-comment smuggling attempt; patterns added.
- One test expectation corrected (risk-score arithmetic: high severity + high criticality + 1 indicator = 5, "medium").
