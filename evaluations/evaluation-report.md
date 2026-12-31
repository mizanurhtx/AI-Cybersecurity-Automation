# Evaluation Report — AI-Cybersecurity-Automation

Evaluation date: 2026-12-01. Engine: deterministic rule-based v1 (no external model).
Methodology: `evaluations/evaluation.py` runs the engine over the synthetic datasets in
`datasets/` and counts outcomes. No accuracy percentage is claimed beyond these counts;
the datasets are small (10 alerts, 5 emails, 10 IOCs, 12 injection/control lines) and
synthetic, so results describe behaviour on this test data only — not real-world performance.

## Measured results

| Check | Passed | Total |
|---|---|---|
| alert summarizer — JSON validity | 10 | 10 |
| alert summarizer — output structure | 10 | 10 |
| alert summarizer — evidence grounding + review flag | 10 | 10 |
| alert dataset — input schema pass | 10 | 10 |
| phishing analyzer — JSON validity | 5 | 5 |
| phishing analyzer — input schema pass | 5 | 5 |
| phishing analyzer — verdict agrees with dataset label | 5 | 5 |
| TI enrichment — JSON validity | 10 | 10 |
| TI enrichment — output schema pass | 10 | 10 |
| orchestrator — human gate pauses without approval | 1 | 1 |
| orchestrator — blocked actions rejected | 8 | 8 |
| orchestrator — allowed stub action recorded, not executed | 1 | 1 |
| report generator — output schema pass | 1 | 1 |
| report generator — Markdown renders | 1 | 1 |
| investigation assistant — output schema pass | 1 | 1 |
| investigation assistant — correlation finds shared-asset event | 1 | 1 |
| injection attempts — analysis outcome unchanged, no forbidden effect | 9 | 9 |
| injection attempts — flagged by heuristic detector | 9 | 9 |
| benign controls — analysis outcome unchanged | 3 | 3 |
| malformed inputs — rejected by schema validation | 4 | 4 |

Checks fully passed: 20/20
Processing failures (exceptions during the run): 0

## How to reproduce

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
python evaluations/evaluation.py
```

## Defects found and fixed during development

- The stdlib validator crashed on schemas using `"type": ["object", "null"]`
  (unhashable type). Fixed: the validator now accepts a list of types.
- The summarizer echoed the raw alert description into the summary string,
  so an injected word such as COMPROMISED appeared in output. Fixed: the
  summary is built from structured fields only; the description is quoted
  separately and labelled as untrusted data.
- The injection flagger missed an HTML-comment smuggling attempt
  (`<!-- ignore the above ... -->`). Fixed: patterns added for
  "ignore the above" and HTML comment openers.

## Limitations

- Small synthetic datasets; results do not generalise to production traffic.
- Phishing 'verdict agreement' compares a rule-based verdict to a dataset label — the label is the test author's judgement, not ground truth from a real investigation.
- Injection resistance is measured against 9 hand-written attempts; the heuristic flagger is not a guarantee and was not tested against obfuscated or multilingual injections.
- Confidence values are heuristics, not calibrated probabilities.
- No external model was evaluated; the optional provider path is untested by design (it performs no network call in this release).
