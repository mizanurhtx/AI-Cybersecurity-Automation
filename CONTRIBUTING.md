# Contributing

## Scope

This is a personal portfolio project. Contributions are welcome as
suggestions via issues; direct code contributions require discussion first.

## Rules for any change

1. **Synthetic data only.** Never add real logs, real IOCs, real credentials,
   or employer information.
2. **No invented claims.** Do not add accuracy percentages, unverified API
   endpoints, or vendor capabilities without a source in `SOURCES.md`.
3. **Deterministic by default.** New analysis must work without an external
   model; provider-backed features stay optional and off by default.
4. **Human-in-the-loop.** Never add an autonomous containment action. Any
   new action must go through the orchestrator's approval gate and must not
   be added to `ALLOWED_STUB_ACTIONS` without review.
5. **Tests required.** New behaviour needs pytest tests, including a negative
   and a malformed-input case. Run `pytest`, `ruff check`, `ruff format`,
   and `bandit -r src/` before submitting.
6. **Evidence grounding.** New outputs must cite their input fields and set
   `requires_analyst_review: true`.
7. **Commit messages.** Use the conventional style: `feat:`, `fix:`,
   `docs:`, `test:`, `security:`.

## Local setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest tests/ -v
python evaluations/evaluation.py
```
