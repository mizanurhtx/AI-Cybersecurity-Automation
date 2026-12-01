# Module 6 — Security Automation Orchestrator

**Implementation:** `src/ai_soc/orchestrator.py`

## What it does

Runs the controlled workflow:

```
alert received → validation → normalization → enrichment (local)
→ analysis → ANALYST REVIEW (human gate) → approved action (stub, logged)
→ audit log → draft report
```

## Human gate

`run(..., analyst_approved=False)` (the default) stops at the review
gate and returns `status="awaiting_analyst_review"`. No action is
taken without explicit approval.

## Blocked actions (enforced in code)

`disable_security_control`, `delete_evidence`, `isolate_endpoint`,
`disable_user_account`, `change_firewall_rule`,
`block_production_traffic`, `delete_logs`, `disable_edr`.

Any request for a blocked action is rejected and the rejection is
written to the audit log. Allowed actions are stubs only
(`create_ticket`, `notify_analyst`, `collect_logs`,
`open_investigation`) — they record the approval; no system is changed.

## Audit log

Every step appends a timestamped entry (in-memory list, optionally
also written as JSON lines to a file). The log records validation
results, enrichment counts, the review decision, and every action
request with its outcome.

## Limitations

- Approved actions are stubs; a real integration (ticketing, SOAR)
  must be built, reviewed, and authorized separately.
- The audit log file is append-only in this release; tamper-evidence
  (hash chaining) is a roadmap item, not implemented.
