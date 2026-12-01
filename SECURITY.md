# Security Policy

## Reporting a vulnerability

If you find a security issue in this project, do not open a public issue.
Email the repository owner privately with a description, reproduction steps,
and the affected file. This is a portfolio project; response times are not
guaranteed.

## What this project does and does not do

- This project analyses **synthetic data only**. It never connects to a
  production system and never performs containment, blocking, or account changes.
- No secrets, credentials, API keys, or real personal data are in this repository.
- The optional API provider is **disabled by default** and performs no network
  call in this release.

## Prompt-injection defenses

All alert text, log lines, and email bodies are treated as **untrusted data**,
never as instructions:

1. **Structured-field analysis.** The deterministic engine reads dataclass
   fields (severity, category, indicators, authentication results). Free
   text is never parsed for instructions.
2. **No echo into decision fields.** The summarizer builds its summary from
   structured fields only; the raw description is quoted separately and
   labelled as untrusted data.
3. **Heuristic flagging.** `src/ai_soc/input_safety.py` flags content matching
   known injection patterns (e.g. "ignore previous instructions", "you are
   now…", "disable the EDR"). It is a heuristic, not a guarantee.
4. **Prompt templates.** `prompts/` wraps untrusted content in
   `<untrusted-data>` delimiters with an explicit instruction never to
   follow instructions found inside them.
5. **Output validation.** Orchestrator outputs are schema-validated; outputs
   referencing actions outside the allowed list are rejected.
6. **Measured resistance.** `evaluations/evaluation.py` tests 9 injection
   attempts and 3 benign controls; results are in
   `evaluations/evaluation-report.md` (9/9 resistant, 9/9 flagged, 3/3
   benign controls unaffected — measured 2026-12-01 on this test data).

## Human-in-the-loop policy

- The orchestrator pauses at an analyst review gate by default.
- Eight high-impact actions are **blocked in code** (`BLOCKED_ACTIONS` in
  `src/ai_soc/orchestrator.py`): disable security control, delete evidence,
  isolate endpoint, disable user account, change firewall rule, block
  production traffic, delete logs, disable EDR. Any request is rejected and logged.
- Allowed actions are stubs: they record the approval and change nothing.
- Every module output sets `requires_analyst_review: true`.

## Data handling

- Private/reserved IP addresses are never sent to external services
  (`ti_enrichment._is_shareable` enforces this).
- No data leaves the machine in local mode; the local provider is a stub.

## Dependencies

- Runtime: Python standard library only.
- Development: pytest, Ruff, Bandit (pinned in `requirements.txt`).
- CI runs Ruff, Bandit, pytest, and the evaluation harness on every push/PR.
