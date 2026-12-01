"""Module 5 — AI-Assisted SOC Investigation Assistant.

Given a summarized alert, correlates related synthetic events,
suggests investigative queries (generic SIEM wording, not tied to a
vendor dialect), maps MITRE ATT&CK techniques from a fixed,
documented table, recommends evidence to collect, and produces an
investigation checklist. The technique mapping is a static table —
it is a suggestion for the analyst to verify, not a detection.
"""

from __future__ import annotations

from typing import Any

# Fixed mapping: alert category -> candidate ATT&CK techniques.
# Sourced from MITRE ATT&CK Enterprise (see SOURCES.md). The analyst
# must confirm each technique against evidence; presence here is not
# proof the technique occurred.
CATEGORY_TECHNIQUES = {
    "phishing": [
        "T1566.001 Spearphishing Attachment",
        "T1566.002 Spearphishing Link",
        "T1204.001 User Execution: Malicious Link",
    ],
    "malware": [
        "T1059.001 PowerShell",
        "T1105 Ingress Tool Transfer",
        "T1055 Process Injection",
    ],
    "authentication": [
        "T1110.001 Password Guessing",
        "T1110.003 Password Spraying",
        "T1078 Valid Accounts",
    ],
    "network": [
        "T1071.001 Web Protocols",
        "T1048.003 Exfiltration Over Unencrypted/Obfuscated",
        "T1090 Proxy",
    ],
    "cloud": [
        "T1078.004 Cloud Accounts",
        "T1528 Steal Application Access Token",
        "T1550.001 Application Access Token",
    ],
    "vulnerability": [
        "T1190 Exploit Public-Facing Application",
        "T1068 Exploitation for Privilege Escalation",
    ],
}
EVIDENCE_BY_CATEGORY = {
    "phishing": [
        "Original message with full headers",
        "Sender and Reply-To domains",
        "Attachment hashes (if any)",
        "List of recipients",
    ],
    "malware": [
        "Process tree and parent process",
        "File hashes of suspect binaries",
        "EDR telemetry for the host",
        "Network connections at time of alert",
    ],
    "authentication": [
        "Sign-in logs (30 days)",
        "MFA challenge history",
        "Source IPs and geolocation",
        "Password-change history",
    ],
    "network": [
        "Firewall/proxy logs",
        "DNS query logs",
        "NetFlow records",
        "Destination reputation (Module 3)",
    ],
    "cloud": [
        "Entra ID sign-in logs",
        "Entra ID audit logs",
        "Conditional Access results",
        "Role assignment changes",
    ],
    "vulnerability": [
        "Scanner output and plugin details",
        "Asset inventory record",
        "Exposure (internet-facing?)",
        "Patch status",
    ],
}
GENERIC_QUERIES = {
    "authentication": "authentication failures grouped by user and source IP, last 24h",
    "malware": "process executions where parent is an Office app or script host, last 24h",
    "network": "outbound connections to destinations seen fewer than 5 times, last 7d",
    "cloud": "cloud sign-ins with MFA failure or impossible travel, last 24h",
    "phishing": "messages from the same sender domain received in the last 7d",
    "vulnerability": "assets with the same CVE open for more than 30 days",
}


def correlate_events(
    alert: dict[str, Any], events: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Return events sharing an asset or indicator with the alert.

    Correlation is exact-match on asset names and indicator strings
    only — no fuzzy matching, no inference.
    """
    assets = set(alert.get("affected_assets", []))
    indicators = set(alert.get("indicators", []))
    related = []
    for event in events:
        shared_assets = assets & set(event.get("assets", []))
        shared_iocs = indicators & set(event.get("indicators", []))
        if shared_assets or shared_iocs:
            related.append(
                {
                    "event_id": event.get("event_id"),
                    "shared_assets": sorted(shared_assets),
                    "shared_indicators": sorted(shared_iocs),
                    "basis": "exact match on asset or indicator",
                }
            )
    return related


def assist(
    alert: dict[str, Any], events: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Produce investigation assistance for one alert."""
    events = events or []
    category = alert.get("category", "other")
    techniques = CATEGORY_TECHNIQUES.get(category, [])
    evidence = EVIDENCE_BY_CATEGORY.get(
        category, ["Raw alert telemetry", "Analyst notes"]
    )
    queries = [GENERIC_QUERIES[category]] if category in GENERIC_QUERIES else []
    related = correlate_events(alert, events)
    checklist = [
        "Validate the alert against raw telemetry.",
        "Preserve evidence before containment.",
        "Correlate with related events (see related_events).",
        "Map confirmed techniques to MITRE ATT&CK; remove unconfirmed ones.",
        "Document findings and hand off with the draft report (Module 4).",
    ]
    return {
        "alert_id": alert.get("alert_id"),
        "related_events": related,
        "suggested_queries": queries,
        "mitre_techniques_suggested": techniques,
        "mitre_note": (
            "Suggested techniques only — the analyst must confirm each one "
            "against evidence. Mapping is not proof of occurrence."
        ),
        "evidence_to_collect": evidence,
        "investigation_checklist": checklist,
        "confidence": 0.7 if related else 0.55,
        "uncertainty": [
            "Technique mapping is category-based, not evidence-based.",
            "Correlation uses exact matches only; related events may be missed.",
        ]
        if not related
        else ["Technique mapping is category-based, not evidence-based."],
        "evidence": [
            f"category={category}",
            f"related events found: {len(related)}",
        ],
        "requires_analyst_review": True,
        "engine": "deterministic-rule-based-v1",
    }
