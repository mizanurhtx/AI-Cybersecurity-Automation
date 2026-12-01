# JSON Schemas

Draft-07 style schemas for module inputs and outputs.

| Schema | Used by |
|---|---|
| `alert.schema.json` | Alert summarizer input, orchestrator input |
| `phishing.schema.json` | Phishing analyzer input |
| `enrichment.schema.json` | TI enrichment output |
| `report.schema.json` | Report generator output |
| `investigation.schema.json` | Investigation assistant output |

Validation is performed by `src/ai_soc/validation.py`, a stdlib-only
validator covering `type`, `required`, `properties`, `items`, `enum`,
`minimum`/`maximum`, `minLength`, and `additionalProperties`. It is
not a full JSON Schema implementation; `tests/test_schemas.py` checks
that every dataset record passes its schema under this validator.
