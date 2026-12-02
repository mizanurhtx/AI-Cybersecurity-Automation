# Module 2 — AI-Assisted Phishing Analysis

**Implementation:** `src/ai_soc/phishing_analyzer.py`

## What it does

Scores a synthetic email on explicit indicators: SPF/DKIM/DMARC results, Reply-To vs sender domain mismatch, free-mail sender with a display name, urgency language, IP-based URLs, high-abuse TLDs, and `@` in URLs. Verdict bands: score ≥ 6 "likely phishing", ≥ 3 "suspicious — investigate", ≥ 1 "low suspicion", else "no phishing indicators found".

## Input

`Email` dataclass / dict matching `schemas/phishing.schema.json`. URLs are analysed as strings only — **never opened, never fetched**.

## Output (example)

```json
{"message_id": "PHISH-001", "verdict": "likely phishing", "score": 10,
 "indicators": [{"indicator": "SPF fail", "evidence": "spf_result=fail", "detail": "..."}],
 "authentication": {"spf": "fail", "dkim": "fail", "dmarc": "fail"},
 "domain_analysis": {"sender_domain": "micros0ft-security.example", "...": "..."},
 "confidence": 0.85, "requires_analyst_review": true, "engine": "deterministic-rule-based-v1"}
```

## Limitations

- Authentication results are taken as supplied; they are not re-verified against DNS.
- No external domain reputation is consulted in local mode.
- Lookalike-domain detection is limited to exact domain strings; homoglyph analysis is not implemented.
