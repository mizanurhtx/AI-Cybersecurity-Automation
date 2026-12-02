"""AI-assisted SOC automation — deterministic, rule-based engine by default.

No external AI provider is contacted unless explicitly configured.
Every analysis output carries confidence, uncertainty, cited evidence,
and requires_analyst_review=True.
"""

__version__ = "0.1.0"
__all__ = [
    "alert_summarizer",
    "input_safety",
    "investigation_assistant",
    "orchestrator",
    "phishing_analyzer",
    "provider",
    "report_generator",
    "ti_enrichment",
    "validation",
]
