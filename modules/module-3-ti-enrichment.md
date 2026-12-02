# Module 3 — Threat Intelligence Enrichment

**Implementation:** `src/ai_soc/ti_enrichment.py`

## What it does

Local-mode enrichment for IPs, domains, and hashes:

- IP: classification via stdlib `ipaddress` (private/public/reserved/loopback/link-local, TEST-NET documentation ranges per RFC 5737).
- Domain: format validation only; no DNS resolution.
- Hash: algorithm identification by length + hex content (MD5/SHA-1/SHA-256); no database lookup.
- Synthetic watchlist: a small built-in list of example indicators, labelled test data — not real threat intelligence.

## Input / output (example)

```json
{"ioc": "203.0.113.45", "type": "ip"}
→ {"ioc": "203.0.113.45", "type": "ip",
    "classification": {"valid": true, "is_private": true, "is_global": false, "documentation_range": true, "...": "..."},
    "watchlist_match": {"label": "synthetic-c2-example", "source": "datasets/ti-samples.json"},
    "reputation": "synthetic watchlist match — test data only",
    "external_enrichment": "not performed (local mode)", "confidence": 0.9,
    "requires_analyst_review": true}
```

## Safety rule

Private/reserved IPs are never sent to an external service. If an optional external enricher callback is supplied, it is refused for non-shareable IPs and failures are recorded without breaking the pipeline.

Note the example above: `203.0.113.45` is a TEST-NET documentation address (RFC 5737), and Python's `ipaddress` module classifies TEST-NET ranges as private (`is_private: true`, `is_global: false`, `shareable_externally: false`). It is still flagged as a documentation range, not as a real host.

## Limitations

- Local mode consults no real reputation feed; "no match" means "not in the synthetic test list", not "benign".
- No DNS, WHOIS, or passive-DNS lookups are performed.
