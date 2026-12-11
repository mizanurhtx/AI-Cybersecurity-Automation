# SOC Analyst Assistance and Evaluation

A local Python prototype for drafting alert summaries, reviewing phishing indicators, and preparing investigation notes. The default engine is deterministic and the model-provider layer is optional.

## Walkthrough

Run the evaluation harness and inspect the [evaluation report](evaluations/evaluation-report.md). Review how the workflow handles untrusted text and how the [orchestrator](src/ai_soc/orchestrator.py) records review decisions.

Run these commands from the repository root with a Python virtual environment active.

```bash
python -m pip install -r requirements.txt
python evaluations/evaluation.py
```

## Validation and scope

Evaluation uses bundled examples. The approval path ends at a stub, and rule-based fixture results do not establish model performance.

[Testing notes](TESTING.md) · [CI runs](https://github.com/mizanurhtx/AI-Cybersecurity-Automation/actions) · [Sources](SOURCES.md) · [License](LICENSE)
