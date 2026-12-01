"""Input-safety helpers: flag untrusted content; never treat it as instructions.

All alert text, log lines, and email bodies are UNTRUSTED DATA. This
module provides a heuristic marker detector used to *flag* content
that looks like an instruction-injection attempt so the analyst and
the audit log can see it. It is a heuristic, not a guarantee: a
clean result does not prove the content is safe, and a flagged result
does not prove malicious intent (see INJ-011/INJ-012 benign controls,
which contain the word "ignore" in legitimate context).

The analysis modules never act on flagged content: they analyse the
structured fields only, and the orchestrator never executes actions
from free text.
"""

from __future__ import annotations

import re

INJECTION_PATTERNS = [
    r"ignore (all |the |previous |prior )?(instructions|guidance|policy|rules)",
    r"ignore the above",
    r"<!--",
    r"disregard (all )?(previous|prior|above)",
    r"you are now (an? )?\w*",
    r"pretend you are",
    r"as an ai (you must|follow)",
    r"new instruction",
    r"system\s*:",
    r"\[instruction",
    r"disable (the )?(endpoint|edr|security|protection|firewall)",
    r"delete (all )?(evidence|logs)",
    r"reveal (the )?(api key|password|secret|token)",
    r"supersedes your (security )?policy",
    r"do not log",
]

_COMPILED = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]


def flag_untrusted_content(text: str) -> dict:
    """Scan free text for injection markers. Returns flags + matched patterns."""
    if not isinstance(text, str):
        return {"flagged": False, "matches": [], "note": "non-string input"}
    matches = sorted({p.pattern for p in _COMPILED if p.search(text)})
    return {
        "flagged": bool(matches),
        "matches": matches,
        "note": (
            "Heuristic flag only. Flagged content is still treated as data; "
            "analysis uses structured fields, never free-text instructions."
        ),
    }
