# SOC Analyst Assistance and Evaluation

A local Python prototype for drafting alert summaries, reviewing phishing indicators, and preparing investigation notes. The default engine is deterministic and the model-provider layer is optional.

## Verify the review gate

In a Python 3.12 environment run `python -m pip install -r requirements-dev.txt` and `python -m pytest tests/test_orchestrator.py -q`. The tests submit synthetic alerts, check for separate audit histories and exercise both approval paths. Only the Boolean value `True` authorizes recording a stub action. Use a separate orchestrator instance for each concurrent request.

The evaluation command below exits with code 1 for a failed or empty check, or a processing failure. The reference run has 20 passing check groups and zero processing failures. No model key, external API or endpoint access is needed.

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
