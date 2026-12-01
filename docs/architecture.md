# Architecture

## Data flow

```mermaid
flowchart TD
    A[Synthetic alert / email / IOC] --> B[Input validation\nvalidation.py + JSON schemas]
    B -->|invalid| X[Rejected + logged]
    B --> C[Normalization]
    C --> D[Local enrichment\nti_enrichment.py]
    D --> E[Deterministic analysis\nModules 1, 2, 5]
    E --> F{Human review gate}
    F -->|not approved| G[Status: awaiting_analyst_review]
    F -->|approved| H[Approved action — stub only]
    H --> I[Audit log — every step]
    E --> J[Draft report — Module 4]
    I --> J
```

## Human approval points

1. **Review gate (orchestrator):** the pipeline pauses until `analyst_approved=True`.
2. **Blocked actions:** eight high-impact actions are rejected in code regardless of approval.
3. **Report:** every report is labelled DRAFT and requires analyst review.
4. **External providers:** disabled by default; opt-in requires `AI_SOC_ALLOW_API=1` plus an env-var key.

## Component architecture

```mermaid
flowchart LR
    subgraph inputs [Inputs — untrusted data]
        A1[alerts.jsonl]
        A2[phishing-samples.json]
        A3[ti-samples.json]
        A4[injection attempts]
    end
    subgraph engine [Deterministic engine — src/ai_soc]
        V[validation.py]
        S[input_safety.py]
        M1[alert_summarizer]
        M2[phishing_analyzer]
        M3[ti_enrichment]
        M4[report_generator]
        M5[investigation_assistant]
        O[orchestrator]
        P[provider.py — stub/API interface]
    end
    subgraph outputs [Outputs]
        R[JSON + Markdown reports]
        L[Audit log]
        E2[evaluations/]
    end
    inputs --> V --> M1 & M2 & M3 --> O --> R
    O --> L
    M1 & M5 --> M4 --> R
```

## Design decisions

- **Stdlib only at runtime:** no dependency risk, no supply-chain surface, runs on any Python 3.10+ install.
- **Deterministic engine by default:** results are reproducible and testable; a language model is an optional, explicitly configured layer, never the default.
- **Untrusted input boundary:** all free text is data. The engine reads structured fields only.
