# Sources

Technical references checked 2026-12-01. Each entry states what claim it supports.

| Source | Publisher | URL | Section | Verified | Supports |
|---|---|---|---|---|---|
| NIST SP 800-61 Rev. 3, Computer Security Incident Handling Guide | NIST | https://csrc.nist.gov/pubs/sp/800/61/r3/final | Incident response lifecycle | 2026-12-01 | Orchestrator workflow stages; report structure |
| NIST Cybersecurity Framework 2.0 | NIST | https://www.nist.gov/cyberframework | CSF 2.0 Functions | 2026-12-01 | Project framing (Govern, Protect, Detect, Respond, Recover) |
| MITRE ATT&CK Enterprise | MITRE | https://attack.mitre.org/ | Enterprise techniques | 2026-12-01 | Technique IDs in `investigation_assistant.py` (T1566, T1059, T1110, T1078, T1071, T1190, T1068) |
| Python 3.12 documentation — `ipaddress` module | Python Software Foundation | https://docs.python.org/3/library/ipaddress.html | ipaddress | 2026-12-01 | IP classification in `ti_enrichment.py` |
| Python 3.12 documentation — `jsonschema` alternative note | Python Software Foundation | https://docs.python.org/3/library/json.html | json | 2026-12-01 | stdlib-only design decision |
| JSON Schema draft-07 | json-schema.org | https://json-schema.org/draft-07/json-schema-validation | Validation keywords | 2026-12-01 | Schema files in `schemas/` |
| RFC 5737 — IPv4 Address Blocks Reserved for Documentation | IETF | https://www.rfc-editor.org/rfc/rfc5737 | TEST-NET ranges | 2026-12-01 | TEST-NET-1/2/3 addresses in datasets |
| RFC 1918 — Address Allocation for Private Internets | IETF | https://www.rfc-editor.org/rfc/rfc1918 | Private ranges | 2026-12-01 | Private-IP handling rule in Module 3 |
| OWASP Top 10 (2021) | OWASP | https://owasp.org/www-project-top-ten/ | A03 Injection | 2026-12-01 | Prompt-injection threat model |
| OWASP LLM Top 10 (2025) | OWASP | https://genai.owasp.org/llm-top-10/ | LLM01 Prompt Injection | 2026-12-01 | Injection defenses in `docs/security-model.md` |
| Microsoft Learn — Microsoft Entra ID documentation | Microsoft | https://learn.microsoft.com/en-us/entra/ | Sign-in logs, Conditional Access | 2026-12-01 | Alert categories and investigation guidance |
| CISA — Phishing guidance | CISA | https://www.cisa.gov/topics/cybersecurity-best-practices | Phishing | 2026-12-01 | Phishing indicator selection in Module 2 |
| Sigma specification | SigmaHQ | https://github.com/SigmaHQ/sigma-specification | Rule format | 2026-12-01 | Generic query wording in Module 5 (not Sigma syntax) |

## Limitations of sources

- CrowdStrike LogScale / Falcon documentation is commercial and not freely verifiable in this environment; this project therefore contains **no** LogScale queries and makes no claims about CrowdStrike APIs.
- No external AI provider documentation is relied on: the provider interface is a stub and performs no network calls.
