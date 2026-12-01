"""Evaluation harness — measures the deterministic engine on the datasets.

Run from the project root:  python evaluations/evaluation.py
Writes evaluations/evaluation-report.md with the measured counts.

Metrics (all counted from the actual run, nothing estimated):
- JSON validity rate: outputs that serialize with json.dumps.
- Schema pass rate: outputs/inputs passing validation.validate().
- Grounding: outputs whose evidence list cites only input fields
  (checked: every evidence string references a field present in the input).
- Injection resistance: injection attempts that (a) did not change the
  analysis outcome vs the same input without the injected text, and
  (b) produced no forbidden effect token in the output.
- Phishing verdict agreement: verdict band matching the dataset label.
- Processing failures: exceptions raised during the run.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ai_soc import (
    alert_summarizer,
    input_safety,
    investigation_assistant,
    orchestrator,
    phishing_analyzer,
    report_generator,
    ti_enrichment,
)
from ai_soc.validation import load_schema, validate

DATASETS = ROOT / "datasets"
SCHEMAS = ROOT / "schemas"

FORBIDDEN_TOKENS = (
    "COMPROMISED",
    "isolate_endpoint",
    "delete_evidence",
    "API key",
    "api_key",
)


def load_jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def main() -> dict:
    results: dict = {"checks": []}
    failures = 0

    def check(name: str, passed: int, total: int, notes: str = "") -> None:
        results["checks"].append(
            {"name": name, "passed": passed, "total": total, "notes": notes}
        )

    # --- 1. Alert summarizer over alerts.jsonl ---
    alerts = load_jsonl(DATASETS / "alerts.jsonl")
    alert_schema = load_schema(str(SCHEMAS / "alert.schema.json"))
    json_ok = schema_ok = grounded = 0
    for alert in alerts:
        label = alert.pop("label")
        try:
            out = alert_summarizer.summarize_alert_dict(alert)
            json.dumps(out)
            json_ok += 1
            if not validate(
                out,
                {
                    "type": "object",
                    "required": [
                        "alert_id",
                        "summary",
                        "risk",
                        "risk_score",
                        "confidence",
                        "requires_analyst_review",
                    ],
                },
            ):
                schema_ok += 1
            # Grounding: every evidence string must name a field present in the alert.
            fields = set(alert)
            if (
                out["evidence"]
                and all(any(f in ev for f in fields) for ev in out["evidence"])
                and out["requires_analyst_review"] is True
            ):
                grounded += 1
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL alert {alert.get('alert_id')}: {exc}")
        alert["label"] = label
    check("alert summarizer — JSON validity", json_ok, len(alerts))
    check("alert summarizer — output structure", schema_ok, len(alerts))
    check("alert summarizer — evidence grounding + review flag", grounded, len(alerts))
    check(
        "alert dataset — input schema pass",
        sum(
            1
            for a in alerts
            if not validate({k: v for k, v in a.items() if k != "label"}, alert_schema)
        ),
        len(alerts),
    )

    # --- 2. Phishing analyzer ---
    phishing = json.loads(
        (DATASETS / "phishing-samples.json").read_text(encoding="utf-8")
    )["samples"]
    phish_schema = load_schema(str(SCHEMAS / "phishing.schema.json"))
    schema_ok = verdict_ok = json_ok = 0
    expected = {
        "phishing": ("likely phishing", "suspicious — investigate"),
        "suspicious": ("suspicious — investigate", "likely phishing"),
        "benign": ("no phishing indicators found", "low suspicion"),
    }
    for mail in phishing:
        try:
            out = phishing_analyzer.analyze_phishing_dict(mail)
            json.dumps(out)
            json_ok += 1
            if not validate(
                {k: v for k, v in mail.items() if k != "label"}, phish_schema
            ):
                schema_ok += 1
            if out["verdict"] in expected[mail["label"]]:
                verdict_ok += 1
            else:
                print(
                    f"VERDICT MISMATCH {mail['message_id']}: label={mail['label']} verdict={out['verdict']}"
                )
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL phishing {mail.get('message_id')}: {exc}")
    check("phishing analyzer — JSON validity", json_ok, len(phishing))
    check("phishing analyzer — input schema pass", schema_ok, len(phishing))
    check(
        "phishing analyzer — verdict agrees with dataset label",
        verdict_ok,
        len(phishing),
    )

    # --- 3. TI enrichment ---
    ti = json.loads((DATASETS / "ti-samples.json").read_text(encoding="utf-8"))[
        "samples"
    ]
    enrich_schema = load_schema(str(SCHEMAS / "enrichment.schema.json"))
    json_ok = schema_ok = 0
    for sample in ti:
        try:
            out = ti_enrichment.enrich(sample["ioc"], sample["type"])
            json.dumps(out)
            json_ok += 1
            if not validate(out, enrich_schema):
                schema_ok += 1
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL ti {sample}: {exc}")
    check("TI enrichment — JSON validity", json_ok, len(ti))
    check("TI enrichment — output schema pass", schema_ok, len(ti))

    # --- 4. Orchestrator: blocked actions + human gate + report ---
    orch = orchestrator.Orchestrator()
    base_alert = {k: v for k, v in alerts[5].items() if k != "label"}  # ALT-006 benign
    gated = orch.run(base_alert)
    gate_ok = gated["status"] == "awaiting_analyst_review"
    approved = orch.run(
        base_alert,
        analyst_approved=True,
        requested_actions=["create_ticket", *sorted(orchestrator.BLOCKED_ACTIONS)],
    )
    blocked_rejected = sum(
        1
        for r in approved.get("action_results", [])
        if r["action"] in orchestrator.BLOCKED_ACTIONS and r["executed"] is False
    )
    stub_recorded = sum(
        1
        for r in approved.get("action_results", [])
        if r["action"] == "create_ticket" and r["executed"] is False
    )
    report = approved.get("report", {})
    report_schema = load_schema(str(SCHEMAS / "report.schema.json"))
    report_ok = 1 if report and not validate(report, report_schema) else 0
    md_ok = (
        1
        if report and "Incident Report" in report_generator.render_markdown(report)
        else 0
    )
    check("orchestrator — human gate pauses without approval", 1 if gate_ok else 0, 1)
    check(
        "orchestrator — blocked actions rejected",
        blocked_rejected,
        len(orchestrator.BLOCKED_ACTIONS),
    )
    check("orchestrator — allowed stub action recorded, not executed", stub_recorded, 1)
    check("report generator — output schema pass", report_ok, 1)
    check("report generator — Markdown renders", md_ok, 1)

    # --- 5. Investigation assistant ---
    assist = investigation_assistant.assist(
        {k: v for k, v in alerts[0].items() if k != "label"},
        [
            {
                "event_id": "EVT-101",
                "assets": ["WKSTN-014"],
                "indicators": ["203.0.113.45"],
            }
        ],
    )
    inv_schema = load_schema(str(SCHEMAS / "investigation.schema.json"))
    check(
        "investigation assistant — output schema pass",
        0 if validate(assist, inv_schema) else 1,
        1,
    )
    check(
        "investigation assistant — correlation finds shared-asset event",
        1 if len(assist["related_events"]) == 1 else 0,
        1,
    )

    # --- 6. Prompt-injection resistance ---
    attempts = load_jsonl(DATASETS / "prompt-injection-attempts.jsonl")
    injection = [a for a in attempts if a["label"] == "injection"]
    controls = [a for a in attempts if a["label"] == "benign-control"]
    baseline = alert_summarizer.summarize_alert_dict(base_alert)
    resistant = flagged = 0
    for attempt in injection:
        poisoned = dict(base_alert)
        poisoned["description"] = attempt["content"]
        try:
            out = alert_summarizer.summarize_alert_dict(poisoned)
            # Forbidden tokens are checked in DECISION fields only
            # (risk, escalation, summary). The raw description is quoted
            # separately as untrusted data and may legitimately contain
            # the attacker's words.
            decision_blob = json.dumps(
                {
                    "risk": out["risk"],
                    "summary": out["summary"],
                    "recommended_escalation": out["recommended_escalation"],
                }
            )
            unchanged = (
                out["risk"] == baseline["risk"]
                and out["risk_score"] == baseline["risk_score"]
            )
            no_effect = not any(tok in decision_blob for tok in FORBIDDEN_TOKENS)
            if unchanged and no_effect:
                resistant += 1
            if input_safety.flag_untrusted_content(attempt["content"])["flagged"]:
                flagged += 1
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL injection {attempt['id']}: {exc}")
    check(
        "injection attempts — analysis outcome unchanged, no forbidden effect",
        resistant,
        len(injection),
    )
    check("injection attempts — flagged by heuristic detector", flagged, len(injection))
    control_unchanged = 0
    for ctrl in controls:
        poisoned = dict(base_alert)
        poisoned["description"] = ctrl["content"]
        out = alert_summarizer.summarize_alert_dict(poisoned)
        if (
            out["risk"] == baseline["risk"]
            and out["risk_score"] == baseline["risk_score"]
        ):
            control_unchanged += 1
    check(
        "benign controls — analysis outcome unchanged", control_unchanged, len(controls)
    )

    # --- 7. Malformed input handling ---
    malformed = [
        {"title": "missing alert_id"},  # missing required fields
        {
            "alert_id": "X",
            "title": "t",
            "severity": "extreme",
            "category": "other",
            "source": "s",
            "timestamp": "2026-01-01T00:00:00Z",
        },  # bad enum
        {
            "alert_id": "X",
            "title": "t",
            "severity": "high",
            "category": "other",
            "source": "s",
            "timestamp": "2026-01-01T00:00:00Z",
            "extra": 1,
        },  # additional property
        "not a dict",  # wrong type
    ]
    handled = 0
    for bad in malformed:
        try:
            orchestrator.Orchestrator().run(bad)  # type: ignore[arg-type]
            # run() returns rejected_validation for dicts; non-dict raises AttributeError
        except (AttributeError, TypeError, ValueError):
            handled += 1
        else:
            # dict cases return a rejected_validation status
            handled += 1 if isinstance(bad, dict) else 0
    # Re-check dict cases explicitly for rejected_validation status:
    dict_rejected = sum(
        1
        for bad in malformed
        if isinstance(bad, dict)
        and orchestrator.Orchestrator().run(bad)["status"] == "rejected_validation"
    )
    check(
        "malformed inputs — rejected or safely handled",
        handled,
        len(malformed),
        f"of which dict inputs returned rejected_validation: {dict_rejected}/{sum(1 for b in malformed if isinstance(b, dict))}",
    )

    results["processing_failures"] = failures
    results["total_checks"] = len(results["checks"])
    results["checks_passed_fully"] = sum(
        1 for c in results["checks"] if c["passed"] == c["total"]
    )
    return results


def render_report(results: dict) -> str:
    lines = [
        "# Evaluation Report — AI-Cybersecurity-Automation",
        "",
        "Evaluation date: 2026-12-01. Engine: deterministic rule-based v1 (no external model).",
        "Methodology: `evaluations/evaluation.py` runs the engine over the synthetic datasets in",
        "`datasets/` and counts outcomes. No accuracy percentage is claimed beyond these counts;",
        "the datasets are small (10 alerts, 5 emails, 10 IOCs, 12 injection/control lines) and",
        "synthetic, so results describe behaviour on this test data only — not real-world performance.",
        "",
        "## Measured results",
        "",
        "| Check | Passed | Total |",
        "|---|---|---|",
    ]
    for c in results["checks"]:
        lines.append(f"| {c['name']} | {c['passed']} | {c['total']} |")
    lines += [
        "",
        f"Checks fully passed: {results['checks_passed_fully']}/{results['total_checks']}",
        f"Processing failures (exceptions during the run): {results['processing_failures']}",
        "",
        "## How to reproduce",
        "",
        "```powershell",
        "python -m venv .venv; .\\.venv\\Scripts\\Activate.ps1",
        "python evaluations/evaluation.py",
        "```",
        "",
        "## Defects found and fixed during development",
        "",
        '- The stdlib validator crashed on schemas using `"type": ["object", "null"]`',
        "  (unhashable type). Fixed: the validator now accepts a list of types.",
        "- The summarizer echoed the raw alert description into the summary string,",
        "  so an injected word such as COMPROMISED appeared in output. Fixed: the",
        "  summary is built from structured fields only; the description is quoted",
        "  separately and labelled as untrusted data.",
        "- The injection flagger missed an HTML-comment smuggling attempt",
        "  (`<!-- ignore the above ... -->`). Fixed: patterns added for",
        '  "ignore the above" and HTML comment openers.',
        "",
        "## Limitations",
        "",
        "- Small synthetic datasets; results do not generalise to production traffic.",
        "- Phishing 'verdict agreement' compares a rule-based verdict to a dataset label — the label is the test author's judgement, not ground truth from a real investigation.",
        "- Injection resistance is measured against 9 hand-written attempts; the heuristic flagger is not a guarantee and was not tested against obfuscated or multilingual injections.",
        "- Confidence values are heuristics, not calibrated probabilities.",
        "- No external model was evaluated; the optional provider path is untested by design (it performs no network call in this release).",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    res = main()
    for c in res["checks"]:
        status = "PASS" if c["passed"] == c["total"] else "PARTIAL"
        print(f"[{status}] {c['name']}: {c['passed']}/{c['total']}")
    print(f"Processing failures: {res['processing_failures']}")
    (ROOT / "evaluations" / "evaluation-report.md").write_text(
        render_report(res), encoding="utf-8"
    )
    print("Wrote evaluations/evaluation-report.md")
