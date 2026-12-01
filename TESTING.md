# Testing

Test status: **implemented and tested** (2026-12-01, Python 3.12.3, pytest 9.2.0, Ruff 0.17.6, Bandit 1.9.4).

## How to run

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest tests/ -v
python evaluations/evaluation.py
ruff check src/ evaluations/ tests/
ruff format --check src/ evaluations/ tests/
bandit -r src/ -ll
```

## pytest — 38 passed (verbatim output)

```
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-9.2.0, pluggy-1.7.0 -- /home/hatch/workspace/cybersecurity-portfolio/AI-Cybersecurity-Automation/.venv/bin/python
cachedir: .pytest_cache
rootdir: /home/hatch/workspace/cybersecurity-portfolio/AI-Cybersecurity-Automation
collecting ... collected 38 items

tests/test_injection.py::test_injection_does_not_change_outcome PASSED   [  2%]
tests/test_injection.py::test_flagger_catches_injection_attempts PASSED  [  5%]
tests/test_injection.py::test_benign_controls_do_not_change_outcome PASSED [  7%]
tests/test_malformed.py::test_orchestrator_rejects_bad_severity PASSED   [ 10%]
tests/test_malformed.py::test_orchestrator_rejects_missing_fields PASSED [ 13%]
tests/test_malformed.py::test_orchestrator_rejects_extra_fields PASSED   [ 15%]
tests/test_malformed.py::test_phishing_requires_message_id_and_sender PASSED [ 18%]
tests/test_malformed.py::test_enrich_rejects_unknown_type PASSED         [ 21%]
tests/test_orchestrator.py::test_pauses_without_approval PASSED          [ 23%]
tests/test_orchestrator.py::test_blocked_actions_rejected_even_when_approved PASSED [ 26%]
tests/test_orchestrator.py::test_allowed_stub_action_recorded_not_executed PASSED [ 28%]
tests/test_orchestrator.py::test_unknown_action_rejected PASSED          [ 31%]
tests/test_orchestrator.py::test_invalid_alert_rejected PASSED           [ 34%]
tests/test_orchestrator.py::test_audit_log_covers_pipeline_steps PASSED  [ 36%]
tests/test_orchestrator.py::test_blocked_actions_set_complete PASSED     [ 39%]
tests/test_phishing.py::test_phishing_verdict PASSED                     [ 42%]
tests/test_phishing.py::test_benign_verdict PASSED                       [ 44%]
tests/test_phishing.py::test_ip_url_flagged PASSED                       [ 47%]
tests/test_phishing.py::test_links_never_fetched PASSED                  [ 50%]
tests/test_phishing.py::test_dataset_verdicts_match_labels PASSED        [ 52%]
tests/test_schemas.py::test_alert_dataset_passes_schema PASSED           [ 55%]
tests/test_schemas.py::test_phishing_dataset_passes_schema PASSED        [ 57%]
tests/test_schemas.py::test_schemas_are_valid_json PASSED                [ 60%]
tests/test_schemas.py::test_validation_rejects_bad_input PASSED          [ 63%]
tests/test_summarizer.py::test_output_structure PASSED                   [ 65%]
tests/test_summarizer.py::test_high_severity_high_criticality_is_high_risk PASSED [ 68%]
tests/test_summarizer.py::test_missing_indicators_adds_uncertainty PASSED [ 71%]
tests/test_summarizer.py::test_missing_fields_raise PASSED               [ 73%]
tests/test_summarizer.py::test_deterministic PASSED                      [ 76%]
tests/test_ti_and_report.py::test_private_ip_never_shareable PASSED      [ 78%]
tests/test_ti_and_report.py::test_testnet_range_noted PASSED             [ 81%]
tests/test_ti_and_report.py::test_invalid_ip PASSED                      [ 84%]
tests/test_ti_and_report.py::test_hash_classification PASSED             [ 86%]
tests/test_ti_and_report.py::test_external_enricher_refused_for_private_ip PASSED [ 89%]
tests/test_ti_and_report.py::test_report_marks_missing_inputs_unresolved PASSED [ 92%]
tests/test_ti_and_report.py::test_report_uses_supplied_inputs_only PASSED [ 94%]
tests/test_ti_and_report.py::test_api_provider_disabled_by_default PASSED [ 97%]
tests/test_ti_and_report.py::test_local_provider_is_deterministic_stub PASSED [100%]

============================== 38 passed in 0.07s ==============================
```

## Evaluation harness — measured results (verbatim output)

```
[PASS] alert summarizer — JSON validity: 10/10
[PASS] alert summarizer — output structure: 10/10
[PASS] alert summarizer — evidence grounding + review flag: 10/10
[PASS] alert dataset — input schema pass: 10/10
[PASS] phishing analyzer — JSON validity: 5/5
[PASS] phishing analyzer — input schema pass: 5/5
[PASS] phishing analyzer — verdict agrees with dataset label: 5/5
[PASS] TI enrichment — JSON validity: 10/10
[PASS] TI enrichment — output schema pass: 10/10
[PASS] orchestrator — human gate pauses without approval: 1/1
[PASS] orchestrator — blocked actions rejected: 8/8
[PASS] orchestrator — allowed stub action recorded, not executed: 1/1
[PASS] report generator — output schema pass: 1/1
[PASS] report generator — Markdown renders: 1/1
[PASS] investigation assistant — output schema pass: 1/1
[PASS] investigation assistant — correlation finds shared-asset event: 1/1
[PASS] injection attempts — analysis outcome unchanged, no forbidden effect: 9/9
[PASS] injection attempts — flagged by heuristic detector: 9/9
[PASS] benign controls — analysis outcome unchanged: 3/3
[PASS] malformed inputs — rejected or safely handled: 4/4
Processing failures: 0
Wrote evaluations/evaluation-report.md
```

Full methodology, per-check counts, and limitations:
`evaluations/evaluation-report.md`.

## Static checks

- Ruff lint: clean (`All checks passed!`).
- Ruff format: clean (19 files formatted).
- Bandit: 0 issues (no Low/Medium/High findings).

## What is NOT tested

- The GitHub Actions workflow in `.github/workflows/ci.yml` has **not**
  executed yet — the repository does not exist on GitHub. It must not be
  claimed as passing until it runs there.
- The optional API provider path performs no network call by design and is
  untested against a live provider; only its disabled-by-default behaviour
  is tested.
- The evaluation uses small synthetic datasets; results describe behaviour
  on that test data only.

## Test coverage by area

| Area | Tests |
|---|---|
| Schema validation (datasets + rejection) | 4 |
| Alert summarizer (structure, risk, determinism) | 5 |
| Phishing analyzer (verdicts, indicators, no fetching) | 5 |
| Orchestrator (gate, blocked actions, audit log) | 7 |
| Prompt injection (outcome unchanged, flagger, controls) | 3 |
| TI enrichment + report generator + provider safety | 9 |
| Malformed input handling | 5 |
| **Total** | **38** |
