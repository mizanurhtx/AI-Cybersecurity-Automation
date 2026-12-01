# Human-in-the-Loop Policy

## Principle

AI output assists the analyst; it never decides. A human owns every
containment, escalation, and closure decision.

## Approval model

| Decision | Who decides | Automation's role |
|---|---|---|
| Alert triage / summary | Analyst | Draft summary with evidence |
| Investigation direction | Analyst | Suggest queries, evidence, techniques |
| Escalation | Analyst | Recommend, with reasons |
| Containment (isolate, disable, block) | Analyst + authorized process | **Blocked in code** — orchestrator rejects it |
| Report finalisation | Analyst | Draft only, labelled DRAFT |
| External AI provider use | Operator (explicit opt-in) | Disabled by default |

## How the gate is enforced

1. `Orchestrator.run()` defaults to `analyst_approved=False` and
   returns `awaiting_analyst_review` before any action step.
2. `BLOCKED_ACTIONS` is a frozen set in `orchestrator.py`; the
   `_execute_action` method rejects any member and logs the rejection.
3. Allowed actions are stubs — they record the decision, change nothing.
4. Every module output sets `requires_analyst_review: true`.

## What the analyst must verify

- That cited evidence actually supports the conclusion.
- That MITRE techniques suggested by Module 5 are confirmed or removed.
- That any external enrichment was appropriate for the data shared.
- That the draft report's unresolved questions are answered before it is sent.
