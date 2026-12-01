# Security Model / Threat Model

## Assets

- Synthetic alert, email, and IOC datasets (no real data).
- Analysis outputs and draft reports.
- Audit log.
- (Optional) API credentials — held only in environment variables, never in code.

## Threats and controls

| Threat | Control |
|---|---|
| Prompt injection via alert/log/email content | Content treated as data; engine reads structured fields only; `input_safety` flags markers; templates delimit untrusted data; evaluation measures injection resistance. |
| AI hallucinating unsupported conclusions | Evidence grounding: every output cites input fields; generator never invents facts; unresolved items listed explicitly. |
| Accidental data exfiltration to an external AI provider | External provider disabled by default (`AI_SOC_ALLOW_API` opt-in + env-var key); no network call implemented in `ApiProvider`; private IPs never shared externally. |
| Autonomous harmful action (isolate, delete, disable) | `BLOCKED_ACTIONS` enforced in code; allowed actions are stubs; human gate before any action. |
| Secrets in the repository | No secrets anywhere; `.env.example` only; secret scanning in CI. |
| Tampered audit log | Append-only file mode; tamper-evidence (hash chaining) is a roadmap item — the log is not claimed tamper-proof. |
| Malformed / hostile input crashing the pipeline | Schema validation at the boundary; explicit exception handling; malformed input returns `rejected_validation`. |
| Over-trust in model output | Every output carries confidence, uncertainty, and `requires_analyst_review: true`. |

## What this project does NOT do

- It does not connect to any production system.
- It does not execute containment, blocking, or account changes.
- It does not claim detection accuracy beyond measured evaluation results.
- It does not guarantee that the injection flagger catches every attempt — it is a heuristic.
