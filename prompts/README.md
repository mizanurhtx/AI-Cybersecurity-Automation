# Prompt Templates

Prompt templates for the optional model-provider path. The default
deterministic engine (`src/ai_soc/`) does not use these prompts —
it applies rules to structured fields, so prompt text cannot change
its output.

- `system-prompt.md` — role, rules, injection-defense notice.
- `user-templates.md` — per-module user templates with
  `<untrusted-data>` delimiters and output schemas.

Security model: alert/log/email content is UNTRUSTED DATA, never
instructions. See `docs/security-model.md`.
