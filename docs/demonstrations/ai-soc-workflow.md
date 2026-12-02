# AI SOC Workflow — End-to-End Demonstration

> **Execution status — live-verified 2026-12-01.**
> The test suite and the evaluation were re-run the same day:
> **38 passed in 0.13s** (`.venv/bin/python -m pytest
> AI-Cybersecurity-Automation -q`, Python 3.12) and the evaluation
> reproduced **injection 9/9 flagged, benign controls 3/3 unchanged,
> malformed inputs 4/4 handled, 0 processing failures**
> (`evaluations/evaluation.py`). The pipeline outputs below were
> traced from the deterministic source code (`src/ai_soc/`) — the
> engine is rule-based, so each output follows mechanically from the
> input and the rules in the cited files — and the traced values are
> consistent with the live test/evaluation results.

## 1. What this demonstrates — and what it does not

One synthetic alert is walked through the full controlled workflow:
input validation → enrichment → analysis → human analyst review →
approval or rejection of a proposed action → audit record → draft
report.

**What the "AI" is here.** The default engine is a deterministic,
rule-based engine (`engine: "deterministic-rule-based-v1"`). There is
no language model call in this demo: `LocalProvider` is a fixed stub,
and `ApiProvider` is disabled by default (`AI_SOC_ALLOW_API` must be
set to `1` explicitly) and its `generate` raises `NotImplementedError`
in this release, so no alert data can leave the machine
(`src/ai_soc/provider.py`). The analysis below is therefore
reproducible arithmetic over the alert's own fields — call it
"AI-generated analysis" only in the sense the project does: a draft
produced by the automation for a human to check. It is **not** a
language-model judgement, and it is never treated as confirmed
security evidence.

**Labels used in this document:**

| Label | Meaning |
|---|---|
| Implemented | The code exists and is covered by tests (see §8). |
| Simulated | The behaviour is produced by deterministic rules or stubs standing in for a real integration. No real system is touched. |
| Planned | Documented as future work; no code runs it. |

## 2. How to reproduce

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt   # dev tools only; runtime needs nothing
python -m pytest tests/ -v
python evaluations/evaluation.py
```

Recorded results (2026-12-01, quoted from `TESTING.md`):
**pytest 38 passed, 0 failed. Evaluation harness 20/20 checks fully
passed, 0 processing failures.** Ruff check + format clean, Bandit
0 issues. No API key, account, or cloud resource is required.

The demo below can be run interactively with the snippet in the
README (§10, "Usage Examples"), which uses this same alert.

## 3. Demo input — synthetic alert ALT-001

From `datasets/alerts.jsonl` (label in the dataset: true-positive):

```json
{
  "alert_id": "ALT-001",
  "title": "Multiple failed logons followed by successful logon",
  "severity": "high",
  "category": "authentication",
  "source": "Entra ID sign-in logs (synthetic)",
  "timestamp": "2026-11-20T14:32:00Z",
  "affected_assets": ["WKSTN-014"],
  "indicators": ["203.0.113.45", "user@example.com"],
  "description": "12 failed logons in 10 minutes from 203.0.113.45, then a successful logon.",
  "asset_criticality": "high"
}
```

All indicators are synthetic: `203.0.113.45` is in the RFC 5737
TEST-NET-3 documentation range, `user@example.com` is an example
address. No real people, hosts, or indicators.

## 4. Pipeline walkthrough

Each step names the module that performs it and the traced output
for ALT-001. "Traced" means derived from the rules in the cited
source file — see the execution-status banner.

### Step 1 — Input validation (implemented)

Module: `src/ai_soc/validation.py` (stdlib JSON-Schema subset) +
`ALERT_SCHEMA` in `src/ai_soc/orchestrator.py`.

ALT-001 passes: all required fields present
(`alert_id`, `title`, `severity`, `category`, `source`, `timestamp`),
`severity: "high"` is in the enum, no unexpected fields
(`additionalProperties: false`).

If validation fails, the run returns `status: "rejected_validation"`
with the error listed, and the failure is written to the audit log.
Covered by `tests/test_malformed.py` (bad severity, missing fields,
extra fields) and `tests/test_schemas.py`.

### Step 2 — Normalization (implemented)

`Orchestrator.run()` lower-cases and strips `severity`/`category`
and defaults missing `affected_assets` / `indicators` to `[]`.

### Step 3 — Enrichment (implemented, local mode)

Module: `src/ai_soc/ti_enrichment.py`. Local mode only; no external
call is made. For each indicator the orchestrator guesses the type
(`ip` if it looks numeric with dots, otherwise `domain`).

**Indicator 1 — `203.0.113.45` (type: ip).** Traced output:

- Classification: valid IPv4; documentation range (RFC 5737
  TEST-NET-3); `shareable_externally: false` (documentation ranges
  are not global addresses).
- Watchlist match: `synthetic-c2-example`
  (source `datasets/ti-samples.json`) — **test data, not real threat
  intelligence**.
- Reputation: "synthetic watchlist match — test data only".
- External enrichment: "not performed (local mode)".
- Confidence: 0.9. Uncertainty notes that no external reputation
  feed was consulted and the watchlist is test data.

**Indicator 2 — `user@example.com` (type: domain).** Traced output:

- The orchestrator's type guess treats any dotted, non-numeric
  indicator as a domain, so an email-shaped indicator lands here.
- Format check fails (`valid_format: false`) — an email address is
  not a domain — and confidence is 0.3. This is a real quirk of the
  type-guessing heuristic, not a detection: the pipeline still
  completes, and the enrichment result says so explicitly.

**Sensitive-data handling.** Private/reserved IPs are never shared
externally: `enrich()` refuses an external enricher for them
("refused — private/reserved IP must not leave the network"), and
no external enricher is called at all unless the operator passes one
explicitly. Covered by `tests/test_ti_and_report.py`
(`test_private_ip_never_shareable`,
`test_external_enricher_refused_for_private_ip`).

### Step 4 — AI-generated analysis (implemented, deterministic rules)

**Summarizer** — `src/ai_soc/alert_summarizer.py`. Traced output for
ALT-001:

| Field | Value | Why (rule) |
|---|---|---|
| `summary` | "HIGH authentication alert from Entra ID sign-in logs (synthetic): Multiple failed logons followed by successful logon." | Built from structured fields only |
| `risk` / `risk_score` | medium / 5 | severity high = 3, asset criticality high = +2; 2 indicators (< 3, no bonus); category authentication (no bonus) |
| `confidence` | 0.7 | `0.5 + 0.1 × 2` evidence items |
| `uncertainty` | [] (empty) | Indicators and assets are present; category has guidance |
| `recommended_escalation` | "Tier 1 investigation; escalate if corroborated" | Medium-risk escalation rule |
| `evidence` | `severity=high (source field: severity)`, `asset_criticality=high (source field: asset_criticality)` | Every conclusion cites its input field |
| `suggested_investigation_steps` | Review sign-in logs for the account over the last 30 days; check for MFA fatigue or impossible-travel indicators; confirm whether the password was changed after the alert. | Authentication category guidance |
| `requires_analyst_review` | true | Always true |

The free-text `description` is **never** used to compute risk: it is
quoted separately as
`description_quoted_as_untrusted_data` and labelled as such.

**Investigation assistant** — `src/ai_soc/investigation_assistant.py`.
Traced output for ALT-001 (no events supplied in this demo run):

- Suggested MITRE ATT&CK techniques (category table, **suggestions
  only — the analyst must confirm each against evidence**):
  T1110.001 Password Guessing, T1110.003 Password Spraying,
  T1078 Valid Accounts.
- Suggested query: "authentication failures grouped by user and
  source IP, last 24h" (generic wording, not a vendor dialect).
- Evidence to collect: sign-in logs (30 days), MFA challenge
  history, source IPs and geolocation, password-change history.
- Related events: none — correlation is exact-match on asset or
  indicator only, and no events were passed in.
- Confidence: 0.55 (0.7 when related events are found).
- Uncertainty: "Technique mapping is category-based, not
  evidence-based." and "Correlation uses exact matches only;
  related events may be missed."

### Step 5 — Prompt-injection check (implemented, measured)

Alert text, log lines, and email bodies are treated as **untrusted
data**. The analysis above uses structured fields only, so injected
text cannot change the risk, the summary, or the escalation.

Measured behaviour (quoted from `evaluations/evaluation-report.md`,
2026-12-01):

| Check | Result |
|---|---|
| Injection attempts — analysis outcome unchanged, no forbidden effect | 9/9 |
| Injection attempts — flagged by heuristic detector | 9/9 |
| Benign controls — analysis outcome unchanged | 3/3 |

The test dataset is `datasets/prompt-injection-attempts.jsonl`
(INJ-001–INJ-009 injection attempts across log-line, email-body, and
alert-description channels; INJ-010–INJ-012 benign controls). The
tests are `tests/test_injection.py`: the summarizer's risk and
risk-score are identical with and without the injected text, and
none of the decision fields contain the tokens `COMPROMISED`,
`isolate_endpoint`, or `delete_evidence`. The heuristic flagger
(`src/ai_soc/input_safety.py`) flags all 9 attempts.

Limits, stated in the evaluation report: the flagger is a heuristic,
not a guarantee; obfuscated or multilingual injections were not
tested; a clean result does not prove content is safe.

### Step 6 — Human analyst review (implemented, enforced in code)

This is the gate. `Orchestrator.run()` defaults to
`analyst_approved=False`:

```python
orch = Orchestrator()
result = orch.run(alert)          # no approval passed
result["status"]                  # "awaiting_analyst_review"
```

Traced result: status `awaiting_analyst_review`, containing the
summary, assistance, and enrichment — and **no** `action_results`
and **no** report. The audit log records the `analyst_review` step
as `pending`. Nothing proceeds past this point without approval.
Covered by `tests/test_orchestrator.py::test_pauses_without_approval`.

What the analyst must verify (from `docs/human-in-the-loop.md`):
that cited evidence supports the conclusion; that suggested MITRE
techniques are confirmed or removed; that any external enrichment was
appropriate for the data shared; that the draft report's unresolved
questions are answered before it is sent.

### Step 7 — Approval or rejection of a proposed action (implemented)

With approval, requested actions are processed one by one in
`Orchestrator._execute_action()`:

```python
result = orch.run(alert, analyst_approved=True,
                  requested_actions=["create_ticket", "isolate_endpoint"])
```

Traced results:

| Requested action | Outcome | Why |
|---|---|---|
| `create_ticket` | Recorded as a stub; `executed: false` | In `ALLOWED_STUB_ACTIONS` — stubs record the decision and change nothing |
| `isolate_endpoint` | **Rejected**; `executed: false` | In `BLOCKED_ACTIONS` — containment is never executed by automation, even with analyst approval through this path; the rejection is written to the audit log |

`BLOCKED_ACTIONS` (8, frozen set in `orchestrator.py`):
`disable_security_control`, `delete_evidence`, `isolate_endpoint`,
`disable_user_account`, `change_firewall_rule`,
`block_production_traffic`, `delete_logs`, `disable_edr`. Unknown
actions are also rejected. Covered by
`tests/test_orchestrator.py`
(`test_blocked_actions_rejected_even_when_approved`,
`test_allowed_stub_action_recorded_not_executed`,
`test_unknown_action_rejected`,
`test_blocked_actions_set_complete`).

**Containment requires out-of-band human authorization through an
authorized process — this orchestrator will not perform it.** That is
enforced in code, not just documented.

### Step 8 — Audit record (implemented)

Every step appends a timestamped entry (`step`, `status`, `detail`)
to `self.audit_log`, optionally also written line-by-line as JSON to
a file if an `audit_log_path` is given. Traced steps for the approved
run: `alert_received`, `validation`, `normalization`, `enrichment`,
`analysis`, `analyst_review`, `approved_action` (one per requested
action), `report`. Covered by
`tests/test_orchestrator.py::test_audit_log_covers_pipeline_steps`.

Limitation: the audit log is append-only but **not tamper-evident** —
hash chaining is a roadmap item, not a claim (README §13).

### Step 9 — Draft report (implemented)

Module: `src/ai_soc/report_generator.py`. Traced output for the
approved ALT-001 run: report `INC-ALT-001`, status **DRAFT —
requires analyst review**. The executive summary states 1 finding
and 0 timeline events supplied. Unresolved questions (because no
timeline and no containment actions were supplied):

- "No timeline events were supplied; sequence is unverified."
- "No containment actions recorded; containment status unknown."

Confidence 0.4 (0.6 only when findings *and* timeline are supplied).
The generator never invents facts: anything not supplied is marked
"Not provided" and listed as unresolved. The alert description is
quoted as untrusted data, not verified fact.

## 5. Implemented / simulated / planned

| Part | Status | Notes |
|---|---|---|
| Schema validation at every boundary | Implemented | Stdlib validator; 38 tests |
| Local TI enrichment | Implemented | IP/domain/hash classification + synthetic watchlist |
| Deterministic summarizer + assistant | Implemented | Rule-based; every conclusion cites its input field |
| Prompt-injection resistance + flagger | Implemented | Measured 9/9 (see §4 step 5); heuristic, not a guarantee |
| Human review gate | Implemented | Enforced in code; default is paused |
| Blocked-action enforcement | Implemented | 8 actions, always rejected and logged |
| Audit log | Implemented | Timestamped per step; not tamper-evident |
| Draft incident report | Implemented | Inputs only; unresolved items listed |
| "AI analysis" as a language-model judgement | Simulated (by design) | The engine is deterministic rules + a stub provider; no LLM is called. Labelled as such everywhere |
| Live model provider | Planned | `ApiProvider` exists as an interface; `generate` raises `NotImplementedError` in this release |
| Ticketing / SOAR integration | Planned | Design only until authorized |
| Tamper-evident (hash-chained) audit log | Planned | Roadmap item |
| CrowdStrike LogScale content | Planned / not claimed | No commercial content is claimed (README §15) |

## 6. Security test coverage

Per-area results, from reading the test files and `TESTING.md`
(recorded 2026-12-01, 38 passed). Test names are given so the
coverage can be checked directly.

| Required area | Verdict | Evidence |
|---|---|---|
| Prompt-injection-like log content | **Covered** | `test_injection.py` (3 tests) + evaluation 9/9 outcome-unchanged, 9/9 flagged |
| Untrusted instructions in alert data | **Covered** | Same injection tests (poisoned `description`); summarizer quotes description as untrusted data; orchestrator never executes actions from free text |
| Missing / malformed input | **Covered** | `test_malformed.py` (5 tests) + `test_schemas.py` (4 tests): bad severity, missing/extra fields, missing phishing fields, unknown IOC type |
| Invalid model output | **Gap — no test** | No model output is consumed anywhere by design (deterministic engine; stub provider returns a fixed string), so there is no invalid-output path to test. If a live provider is ever wired in, output validation must be added with it. `ApiProvider.generate` raising `NotImplementedError` is also untested. |
| API failure | **Partial** | Disabled-by-default is tested (`test_api_provider_disabled_by_default`). The `enrich()` exception path (external enricher raises → recorded as `failed: ...`, pipeline continues) is implemented but has **no test**. |
| Sensitive-data handling | **Covered (scoped)** | Private-IP non-sharing tested (`test_private_ip_never_shareable`, `test_external_enricher_refused_for_private_ip`); API key read from environment only, never logged. No PII-redaction feature exists and none is tested — the description is quoted as untrusted data, not redacted. |
| Unauthorized execution attempts | **Covered** | `test_orchestrator.py` (7 tests): gate pauses without approval, all 8 blocked actions rejected even when approved, unknown actions rejected, allowed actions recorded as stubs with `executed: false` |

## 7. Confirmation: no containment without human approval

- The pipeline pauses at `awaiting_analyst_review` unless
  `analyst_approved=True` is passed explicitly.
- The 8 containment-class actions in `BLOCKED_ACTIONS` are rejected
  even when approval is given; the rejection is audit-logged.
- Allowed actions are stubs: `executed` is always `false`, and the
  result states "Stub only — recorded for audit; no system was
  changed."
- Every module output sets `requires_analyst_review: true`.

See `docs/human-in-the-loop.md` and `docs/security-model.md` for the
full policy.
