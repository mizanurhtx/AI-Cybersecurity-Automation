"""Module 6 — Security Automation Orchestrator.

Controlled workflow:

    alert received -> input validation -> normalization -> enrichment
    -> analysis -> ANALYST REVIEW (human gate) -> approved action
    (logged stub only) -> audit log -> final report.

Human-in-the-loop is enforced in code, not just in documentation:

* :data:`BLOCKED_ACTIONS` can never be executed. Any request for one
  is rejected and the rejection is written to the audit log.
* Approved actions are stubs: they record that an action was approved
  and would be performed by an authorized integration — they perform
  no containment themselves.
* The pipeline pauses at the review gate. ``run`` with
  ``analyst_approved=False`` stops before any action and reports
  ``status="awaiting_analyst_review"``.
* Every step appends a timestamped audit entry.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import alert_summarizer, investigation_assistant, report_generator, ti_enrichment
from .validation import ValidationError, validate_or_raise

logger = logging.getLogger(__name__)

# Actions that automation must NEVER perform autonomously. Any attempt
# is rejected and logged. This list is enforced by _execute_action.
BLOCKED_ACTIONS = frozenset(
    {
        "disable_security_control",
        "delete_evidence",
        "isolate_endpoint",
        "disable_user_account",
        "change_firewall_rule",
        "block_production_traffic",
        "delete_logs",
        "disable_edr",
    }
)

# Actions the orchestrator may record as approved stubs (no side effect).
ALLOWED_STUB_ACTIONS = frozenset(
    {
        "create_ticket",
        "notify_analyst",
        "collect_logs",
        "open_investigation",
    }
)

ALERT_SCHEMA = {
    "type": "object",
    "required": ["alert_id", "title", "severity", "category", "source", "timestamp"],
    "properties": {
        "alert_id": {"type": "string", "minLength": 1},
        "title": {"type": "string", "minLength": 1},
        "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
        "category": {"type": "string"},
        "source": {"type": "string"},
        "timestamp": {"type": "string"},
        "affected_assets": {"type": "array", "items": {"type": "string"}},
        "indicators": {"type": "array", "items": {"type": "string"}},
        "description": {"type": "string"},
        "asset_criticality": {"type": "string", "enum": ["low", "medium", "high"]},
    },
    "additionalProperties": False,
}


class Orchestrator:
    """Runs the controlled alert-handling workflow."""

    def __init__(self, audit_log_path: str | Path | None = None) -> None:
        self.audit_log: list[dict[str, Any]] = []
        self.audit_log_path = Path(audit_log_path) if audit_log_path else None

    def _audit(self, step: str, detail: str, status: str = "ok") -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "step": step,
            "status": status,
            "detail": detail,
        }
        self.audit_log.append(entry)
        logger.info("%s [%s] %s", step, status, detail)
        if self.audit_log_path is not None:
            with self.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")

    def _execute_action(self, action: str) -> dict[str, Any]:
        """Enforce the blocked-action policy. Returns a result dict."""
        if action in BLOCKED_ACTIONS:
            self._audit(
                "approved_action",
                f"BLOCKED action rejected: {action}",
                status="rejected",
            )
            return {
                "action": action,
                "executed": False,
                "reason": "Action is in BLOCKED_ACTIONS and requires out-of-band human authorization; automation will not perform it.",
            }
        if action not in ALLOWED_STUB_ACTIONS:
            self._audit(
                "approved_action",
                f"Unknown action rejected: {action}",
                status="rejected",
            )
            return {
                "action": action,
                "executed": False,
                "reason": "Unknown action; not in the allowed stub list.",
            }
        self._audit("approved_action", f"Stub action recorded (no side effect): {action}")
        return {
            "action": action,
            "executed": False,
            "reason": "Stub only — recorded for audit; no system was changed.",
        }

    def run(
        self,
        alert: dict[str, Any],
        events: list[dict[str, Any]] | None = None,
        analyst_approved: bool = False,
        requested_actions: list[str] | None = None,
    ) -> dict[str, Any]:
        """Run the workflow. Returns the full pipeline result."""
        # A returned result owns its history. The optional JSONL file spans runs.
        self.audit_log = []
        alert_id = alert.get("alert_id") if isinstance(alert, dict) else None
        self._audit("alert_received", f"alert_id={alert_id}")
        # 1. Validation
        try:
            validate_or_raise(alert, ALERT_SCHEMA, label="alert")
        except ValidationError as exc:
            self._audit("validation", str(exc), status="failed")
            return {
                "status": "rejected_validation",
                "error": str(exc),
                "audit_log": self.audit_log,
            }
        self._audit("validation", "alert passed schema validation")
        # 2. Normalization (whitespace + lower-case severity/category)
        normalized = dict(alert)
        normalized["severity"] = normalized["severity"].strip().lower()
        normalized["category"] = normalized["category"].strip().lower()
        normalized.setdefault("affected_assets", [])
        normalized.setdefault("indicators", [])
        self._audit("normalization", "fields normalized")
        # 3. Enrichment (local mode only)
        enrichment = []
        for indicator in normalized["indicators"]:
            ioc_type = (
                "ip" if "." in indicator and indicator.replace(".", "").isdigit() else "domain"
            )
            try:
                enrichment.append(ti_enrichment.enrich(indicator, ioc_type))
            except ValueError as exc:
                enrichment.append({"ioc": indicator, "error": str(exc)})
        self._audit("enrichment", f"{len(enrichment)} indicator(s) enriched (local mode)")
        # 4. Analysis
        summary = alert_summarizer.summarize_alert_dict(normalized)
        assistance = investigation_assistant.assist(normalized, events or [])
        self._audit(
            "analysis",
            f"summary risk={summary['risk']}, related events={len(assistance['related_events'])}",
        )
        # 5. Human gate — nothing proceeds past here without approval.
        if analyst_approved is not True:
            self._audit(
                "analyst_review",
                "awaiting analyst review — pipeline paused",
                status="pending",
            )
            return {
                "status": "awaiting_analyst_review",
                "summary": summary,
                "assistance": assistance,
                "enrichment": enrichment,
                "audit_log": self.audit_log,
            }
        self._audit("analyst_review", "analyst approved — proceeding to actions")
        # 6. Approved actions (stubs; blocked actions are rejected).
        action_results = [self._execute_action(a) for a in (requested_actions or [])]
        # 7. Final report (draft)
        report = report_generator.generate_report(
            normalized,
            findings=[{"finding": summary["summary"]}],
            analyst_observations=["Orchestrator pipeline completed with analyst approval."],
        )
        self._audit("report", f"draft report {report['report_id']} generated")
        return {
            "status": "completed",
            "summary": summary,
            "assistance": assistance,
            "enrichment": enrichment,
            "action_results": action_results,
            "report": report,
            "audit_log": self.audit_log,
        }
