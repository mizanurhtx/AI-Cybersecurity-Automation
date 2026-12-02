# Changelog

All notable changes to this project will be documented here.

## [0.1.1] — 2026-12-01 (CI run recorded by GitHub as 2026-12-02 00:03 UTC)

### Fixed

- Module 1 doc example corrected to match the code: the shown alert scores risk "medium", score 5, confidence 0.7, escalation "Tier 1 investigation; escalate if corroborated" (the doc claimed high / 7 / 0.8 / Tier 2). The risk-score range is 1–8, not 0–10; fixed in the module doc and in the `alert_summarizer` docstring.
- Module 2 doc example corrected: PHISH-001 scores 10, not 9.
- Module 3 doc example corrected: `203.0.113.45` is a TEST-NET documentation address and Python's `ipaddress` classifies it as private (`is_private: true`, `is_global: false`), not public. Added a note explaining this.
- Removed the duplicate architecture file (`architecture/architecture.md` was byte-identical to `docs/architecture.md`); the README now points only to `docs/architecture.md`.
- README clone URL no longer uses the `<your-username>` placeholder.
- README configuration instructions no longer tell users to copy `.env.example` to `.env`: nothing in the code loads a `.env` file, so the instructions now say to export the variables in the shell. `.env.example` carries the same note.
- Report generator now labels the quoted alert description in `impact_assessment` as untrusted data, matching the summarizer's treatment of free-text fields.
- `validation.load_schema` no longer imports `json`/`Path` inside the function body; `ai_soc.__all__` now includes `input_safety`.

### Changed

- Tests no longer repeat a `sys.path.insert(0, .../src)` preamble in every file; `pyproject.toml` now sets `pythonpath = ["src"]` for pytest (same as the Python-Security-Automation repo).
- README and TESTING.md now state that GitHub Actions CI has executed and passes (latest run 2026-12-01, 18:03 CST — GitHub recorded 2026-12-02 00:03 UTC, success), replacing the stale "not yet executed on GitHub" notes.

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
