# AI-Powered Cybersecurity and SOC Automation

[![CI](https://github.com/mizanurhtx/AI-Cybersecurity-Automation/actions/workflows/ci.yml/badge.svg)](https://github.com/mizanurhtx/AI-Cybersecurity-Automation/actions/workflows/ci.yml)

Practical AI-assisted SOC tools that make investigation faster while keeping a human in charge of every decision. The default engine is deterministic and rule-based — it works with no external model, no API key, and no data leaving the machine. An optional model-provider layer exists for later, and it is disabled by default.

> **Status (2026-12-01): implemented and tested.** 38 pytest tests pass, Ruff and Bandit clean, evaluation harness run with measured results. The GitHub Actions workflow (`.github/workflows/ci.yml`) has executed on GitHub 2026-12-01 (CST; GitHub recorded 2026-12-02 00:03 UTC) — passing (latest run: success). See [Testing](#14-testing-instructions) and `TESTING.md`.

## 1. Project Overview

SOC analysts triage more alerts than they can read carefully. This project builds six small, testable modules that draft summaries, flag phishing indicators, enrich indicators, draft incident reports, suggest investigation steps, and run a controlled workflow — and it enforces, in code, that automation never takes a containment action on its own.

## 2. Problem Statement

- Alert triage is slow and inconsistent; analysts need a reliable first draft, not a black box.
- Language-model assistants can hallucinate, follow injected instructions hidden in logs or emails, and leak data to external providers.
- Many "AI SOC" demos are a chatbot wrapper with no validation, no audit trail, and no human gate.

## 3. Objectives

1. Draft alert summaries grounded in the alert's own fields.
2. Analyse phishing emails without opening links.
3. Enrich indicators locally, without leaking private addresses externally.
4. Draft incident reports from supplied inputs only — never inventing facts.
5. Suggest investigation steps and MITRE ATT&CK techniques for the analyst to verify.
6. Run a controlled workflow with an enforced human approval gate and audit log.
7. Measure, honestly, how the engine behaves on test data — including prompt-injection attempts.

## 4. Key Features

- Deterministic rule-based engine (stdlib only); reproducible results.
- Every output carries confidence, uncertainty, cited evidence, and `requires_analyst_review: true`.
- Human-in-the-loop gate: the orchestrator pauses until an analyst approves.
- `BLOCKED_ACTIONS` enforced in code — 8 high-impact actions are always rejected and logged.
- Prompt-injection defenses: structured-field analysis, no echo of untrusted text into decision fields, heuristic flagger, delimited prompt templates.
- JSON schema validation at every boundary (stdlib validator, no dependency).
- Evaluation harness with measured counts — no invented accuracy percentages.

## 5. Technical Architecture

```mermaid
flowchart TD
    A[Synthetic alert / email / IOC] --> B[Input validation\nvalidation.py + JSON schemas]
    B -->|invalid| X[Rejected + logged]
    B --> C[Normalization]
    C --> D[Local enrichment\nti_enrichment.py]
    D --> E[Deterministic analysis\nModules 1, 2, 5]
    E --> F{Human review gate}
    F -->|not approved| G[Status: awaiting_analyst_review]
    F -->|approved| H[Approved action — stub only]
    H --> I[Audit log — every step]
    E --> J[Draft report — Module 4]
    I --> J
```

Full architecture, component diagram, and design decisions: `docs/architecture.md`.

![Component architecture](docs/images/architecture.png)

*Component architecture, rendered verbatim from the Mermaid diagram in `docs/architecture.md` — inputs, the deterministic engine in `src/ai_soc`, and outputs.*

## 6. Technology Stack

| Layer | Technology |
|---|---|
| Language | Python 3.10+ (developed/tested on 3.12.3) |
| Runtime dependencies | None — standard library only |
| Testing | pytest 9.2.0 |
| Linting/formatting | Ruff 0.17.6 |
| Security scanning | Bandit 1.9.4 |
| CI | GitHub Actions (`.github/workflows/ci.yml`) — pytest, Ruff check + format, Bandit, evaluation harness, JSON validation on every push and pull request. Executed on GitHub 2026-12-01 (CST; GitHub recorded 2026-12-02 00:03 UTC) — passing (latest run: success). |
| Schemas | JSON Schema draft-07 (validated by a stdlib validator) |

## 7. Repository Structure

```
AI-Cybersecurity-Automation/
├── README.md  SOURCES.md  CHANGELOG.md  SECURITY.md  CONTRIBUTING.md  TESTING.md
├── LICENSE  pyproject.toml  requirements.txt  .env.example
├── src/ai_soc/            # alert_summarizer, phishing_analyzer, ti_enrichment,
│                          # report_generator, investigation_assistant, orchestrator,
│                          # provider, validation, input_safety
├── schemas/               # alert, phishing, enrichment, report, investigation
├── datasets/              # alerts.jsonl (10), phishing-samples.json (5),
│                          # ti-samples.json (10), prompt-injection-attempts.jsonl (12)
├── prompts/               # system prompt + user templates (injection-defense notes)
├── modules/               # per-module documentation with input/output examples
├── evaluations/           # evaluation.py + evaluation-report.md (measured results)
├── tests/                 # 38 pytest tests
├── integrations/          # conceptual integration notes (Projects 1, 2, 4)
├── docs/                  # architecture, human-in-the-loop, security model
└── .github/workflows/     # ci.yml
```

## 8. Installation Instructions

Windows (PowerShell) — primary environment:

```powershell
git clone https://github.com/mizanurhtx/AI-Cybersecurity-Automation.git
cd AI-Cybersecurity-Automation
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt   # dev tools only; runtime needs nothing
```

Linux/macOS:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

No API key, account, or cloud resource is required.

## 9. Configuration Instructions

- No configuration is needed for the default local mode.
- Optional API provider: export the variables in your shell (`export AI_SOC_ALLOW_API=1 AI_SOC_API_KEY=...`). This project does not load a `.env` file — copying `.env.example` to `.env` on its own does nothing. The provider still performs no network call in this release (`ApiProvider.generate` raises `NotImplementedError` by design). Never commit a real `.env`.

## 10. Usage Examples

```python
import sys; sys.path.insert(0, "src")
from ai_soc.orchestrator import Orchestrator

alert = {"alert_id": "ALT-001", "title": "Multiple failed logons",
         "severity": "high", "category": "authentication",
         "source": "Entra ID sign-in logs (synthetic)",
         "timestamp": "2026-11-20T14:32:00Z",
         "affected_assets": ["WKSTN-014"], "indicators": ["203.0.113.45"],
         "asset_criticality": "high"}

orch = Orchestrator()
print(orch.run(alert)["status"])  # awaiting_analyst_review — human gate

result = orch.run(alert, analyst_approved=True,
                  requested_actions=["create_ticket", "isolate_endpoint"])
print(result["status"])           # completed
print(result["action_results"])   # create_ticket: stub recorded;
                                  # isolate_endpoint: REJECTED (blocked action)
```

Run the evaluation:

```powershell
python evaluations/evaluation.py
```

End-to-end demonstration — one synthetic alert through validation, enrichment, analysis, the human review gate, action approval/rejection, audit log, and draft report: [docs/demonstrations/ai-soc-workflow.md](docs/demonstrations/ai-soc-workflow.md).

## 11. Screenshots or Diagrams

![Evaluation harness output](docs/images/evaluation.png)

*`python evaluations/evaluation.py` (run 2026-12-01) — all 20 checks pass, 0 processing failures. The harness measures the deterministic engine on the synthetic datasets; the full report it writes is in [evaluations/evaluation-report.md](evaluations/evaluation-report.md).*

![Test suite passing](docs/images/tests.png)

*`pytest tests/ -v` (last 38 lines) — 38 passed in 0.12s. Full verbatim output is in [TESTING.md](TESTING.md).*

![Component architecture](docs/images/architecture.png)

*Component architecture, rendered verbatim from the Mermaid diagram in [`docs/architecture.md`](docs/architecture.md). The data-flow diagram with the human approval gate is in section 5. No fabricated screenshots are used anywhere — outputs are JSON and Markdown, shown in `modules/` and `TESTING.md`.*

## 12. Modules

| # | Module | Implementation | Docs |
|---|---|---|---|
| 1 | AI Security Alert Summarizer | `src/ai_soc/alert_summarizer.py` | `modules/module-1-alert-summarizer.md` |
| 2 | AI-Assisted Phishing Analysis | `src/ai_soc/phishing_analyzer.py` | `modules/module-2-phishing-analyzer.md` |
| 3 | Threat Intelligence Enrichment | `src/ai_soc/ti_enrichment.py` | `modules/module-3-ti-enrichment.md` |
| 4 | Incident Report Generator | `src/ai_soc/report_generator.py` | `modules/module-4-report-generator.md` |
| 5 | AI-Assisted SOC Investigation Assistant | `src/ai_soc/investigation_assistant.py` | `modules/module-5-investigation-assistant.md` |
| 6 | Security Automation Orchestrator | `src/ai_soc/orchestrator.py` | `modules/module-6-orchestrator.md` |

## 13. Security Considerations

- All alert/log/email content is untrusted data; see `SECURITY.md` and `docs/security-model.md`.
- Prompt-injection defenses are layered and measured (9/9 injection attempts resisted, 9/9 flagged, 2026-12-01).
- Private IPs are never shared externally; external enrichment is off by default.
- No secrets in the repository; CI includes Bandit and (on GitHub) secret scanning via push protection when enabled.
- The audit log is append-only but not tamper-evident — hash chaining is a roadmap item, not a claim.

## 14. Testing Instructions

See `TESTING.md` for the full verbatim output. Summary (2026-12-01; re-verified 2026-12-01 with identical results):

- **pytest: 38 passed, 0 failed.**
- **Evaluation harness: 20/20 checks fully passed, 0 processing failures** — including JSON validity 10/10 alerts, 5/5 phishing, 10/10 enrichment; phishing verdict agreement 5/5; blocked actions rejected 8/8; injection resistance 9/9; benign controls 3/3.
- **Ruff: clean (check and format). Bandit: 0 issues.**
- **Run on GitHub 2026-12-01 (CST; GitHub recorded 2026-12-02 00:03 UTC) — passing** (latest run: success). Every step in the workflow was also run locally on 2026-12-01 and passed: pytest 38 passed, Ruff check + format clean, Bandit 0 issues, evaluation harness 20/20, JSON files valid.

**Continuous Integration.** Every push and pull request runs
`.github/workflows/ci.yml` on Python 3.12: install dev dependencies,
Ruff check, Ruff format check, Bandit, pytest, the evaluation harness
(`python evaluations/evaluation.py`), and a JSON validity check over
`schemas/*.json` and `datasets/*.json`.

## 15. Known Limitations

- Small synthetic datasets — results describe behaviour on this test data only, not real-world performance.
- Confidence values are heuristics, not calibrated probabilities.
- MITRE technique mapping is category-based, not evidence-based; the analyst must verify each technique.
- The injection flagger is a heuristic; obfuscated or multilingual injections were not tested.
- The optional API provider performs no network call in this release.
- The audit log is not tamper-evident.
- No CrowdStrike LogScale content: commercial documentation was not verifiable in this environment, so none is claimed.

## 16. Future Development Roadmap

1. Hash-chained (tamper-evident) audit log.
2. Larger synthetic evaluation datasets, including obfuscated injection attempts.
3. Optional local-model integration behind the provider interface, evaluated the same way.
4. Ticketing/SOAR stub integrations (design only until authorized).
5. Sigma-rule export for Module 5 suggested queries (manual review step retained).

## 17. References

See `SOURCES.md` — NIST SP 800-61 Rev. 3, NIST CSF 2.0, MITRE ATT&CK, OWASP LLM Top 10, RFC 5737, RFC 1918, Python documentation, JSON Schema draft-07. All references checked 2026-12-01.

## 18. License Information

MIT License — see `LICENSE`. Copyright (c) 2026 Mizanur Rahman.
