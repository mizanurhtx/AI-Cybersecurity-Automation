"""Module 3 — Threat Intelligence Enrichment (local mode by default).

Enriches IP addresses, domains, and file hashes with structured,
sourced observations. Local mode uses only:

* IP classification from the stdlib ``ipaddress`` module
  (private / public / reserved / documentation / loopback).
* A built-in synthetic watchlist of example indicators (clearly
  labelled synthetic; it is test data, not threat intelligence).
* Hash format validation (MD5 / SHA-1 / SHA-256 length and hex).

External enrichment is OPTIONAL and OFF by default. When enabled, the
caller must supply an enrichment callback; the module never sends
private/internal IPs to an external service (see ``_is_shareable``).
No external call is made in this release.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

# Synthetic watchlist — TEST DATA ONLY. These are example indicators
# used by the test dataset; they are not real threat intelligence.
SYNTHETIC_WATCHLIST = {
    "203.0.113.45": {
        "label": "synthetic-c2-example",
        "source": "datasets/ti-samples.json",
    },
    "198.51.100.23": {
        "label": "synthetic-scanner-example",
        "source": "datasets/ti-samples.json",
    },
    "malicious-example.com": {
        "label": "synthetic-phishing-domain",
        "source": "datasets/ti-samples.json",
    },
}
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _is_shareable(ip: str) -> bool:
    """True only for public, non-reserved addresses safe to share externally."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global and not addr.is_reserved


def classify_ip(ip: str) -> dict[str, Any]:
    """Classify an IP address using only the stdlib ipaddress module."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"input": ip, "valid": False, "error": "not a valid IP address"}
    result: dict[str, Any] = {
        "input": ip,
        "valid": True,
        "version": addr.version,
        "is_private": addr.is_private,
        "is_global": addr.is_global,
        "is_reserved": addr.is_reserved,
        "is_loopback": addr.is_loopback,
        "is_multicast": addr.is_multicast,
        "is_link_local": addr.is_link_local,
        "shareable_externally": _is_shareable(ip),
    }
    if (
        addr in ipaddress.ip_network("192.0.2.0/24")
        or addr in ipaddress.ip_network("198.51.100.0/24")
        or addr in ipaddress.ip_network("203.0.113.0/24")
    ):
        result["documentation_range"] = True
        result["note"] = "TEST-NET documentation range (RFC 5737); not a real host."
    return result


def classify_domain(domain: str) -> dict[str, Any]:
    """Basic structural checks for a domain (no DNS lookup performed)."""
    domain = domain.strip().lower().rstrip(".")
    valid = (
        bool(re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain)) and len(domain) <= 253
    )
    return {
        "input": domain,
        "valid_format": valid,
        "labels": domain.split(".") if valid else [],
        "is_example_domain": domain.endswith((".example", ".example.com")),
        "note": "No DNS resolution performed; format check only.",
    }


def classify_hash(value: str) -> dict[str, Any]:
    """Identify a hash by length and hex content (no lookup)."""
    value = value.strip().lower()
    lengths = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}
    algo = lengths.get(len(value)) if HEX_RE.fullmatch(value) else None
    return {
        "input": value,
        "valid_format": algo is not None,
        "algorithm": algo,
        "note": "Format identification only; no hash database lookup performed.",
    }


def enrich(ioc: str, ioc_type: str, external_enricher: Any = None) -> dict[str, Any]:
    """Enrich one IOC. ``external_enricher`` is an optional callable;
    it is never called for non-shareable IPs and never called at all
    unless the operator passes one explicitly."""
    ioc_type = ioc_type.lower()
    if ioc_type == "ip":
        base = classify_ip(ioc)
    elif ioc_type == "domain":
        base = classify_domain(ioc)
    elif ioc_type == "hash":
        base = classify_hash(ioc)
    else:
        raise ValueError(f"unsupported ioc_type: {ioc_type!r} (ip | domain | hash)")
    watch = SYNTHETIC_WATCHLIST.get(ioc.lower() if ioc_type == "domain" else ioc)
    result: dict[str, Any] = {
        "ioc": ioc,
        "type": ioc_type,
        "classification": base,
        "watchlist_match": watch,
        "reputation": (
            "synthetic watchlist match — test data only"
            if watch
            else "no match in local synthetic watchlist"
        ),
        "external_enrichment": "not performed (local mode)",
        "confidence": 0.9 if base.get("valid") else 0.3,
        "uncertainty": [
            "Local mode only; no external reputation feed was consulted.",
            "Synthetic watchlist is test data, not real threat intelligence.",
        ],
        "evidence": [f"ioc={ioc}", f"type={ioc_type}"],
        "requires_analyst_review": True,
        "engine": "deterministic-rule-based-v1",
    }
    if external_enricher is not None:
        if ioc_type == "ip" and not _is_shareable(ioc):
            result["external_enrichment"] = (
                "refused — private/reserved IP must not leave the network"
            )
        else:
            try:
                result["external_enrichment"] = external_enricher(ioc, ioc_type)
            except Exception as exc:  # noqa: BLE001 - enrichment failure must not break the pipeline
                result["external_enrichment"] = f"failed: {exc}"
                result["uncertainty"].append(
                    "External enrichment failed; local result stands."
                )
    return result
