"""Model provider abstraction.

The deterministic rule-based engine is the default and only provider
used by the orchestrator. External model providers are OPTIONAL and
never called by default:

* :class:`LocalProvider` — deterministic stub. Returns a fixed,
  clearly labelled placeholder string; it does not generate analysis.
  It exists so local-model integration has a defined seam.
* :class:`ApiProvider` — interface only. It reads an API key from an
  environment variable at construction time, never from code or files,
  and refuses to run unless the operator explicitly opts in with
  ``AI_SOC_ALLOW_API=1``. It performs no network call in this release;
  ``generate`` raises NotImplementedError so no data can leak to an
  external provider by accident.

No provider is ever invoked with real alert data unless the operator
has configured it and a human has approved the workflow.
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from typing import Any


class ProviderError(RuntimeError):
    """Raised when a provider cannot be used safely."""


class ModelProvider(ABC):
    """Common interface for text-generation providers."""

    name: str = "base"

    @abstractmethod
    def generate(self, system_prompt: str, user_prompt: str) -> str:
        """Return model text for the given prompts."""


class LocalProvider(ModelProvider):
    """Deterministic local stub. No model is loaded; output is fixed."""

    name = "local-stub"

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        return (
            "[LOCAL STUB] No local model is configured. "
            "Deterministic rule-based analysis was used instead."
        )


class ApiProvider(ModelProvider):
    """API-backed provider interface (disabled by default).

    Parameters
    ----------
    env_var:
        Name of the environment variable holding the API key.
        The key is never hardcoded, logged, or retained on the provider instance.
    model:
        Model identifier, e.g. ``"gpt-4o-mini"`` — recorded only.
    """

    name = "api"

    def __init__(self, env_var: str = "AI_SOC_API_KEY", model: str = "") -> None:
        self.env_var = env_var
        self.model = model
        if os.environ.get("AI_SOC_ALLOW_API") != "1":
            raise ProviderError(
                "API provider is disabled by default. Set AI_SOC_ALLOW_API=1 "
                "to opt in explicitly; no external call will be made otherwise."
            )
        if not os.environ.get(env_var, "").strip():
            raise ProviderError(
                f"No API key found in environment variable {env_var!r}. "
                "Keys are never read from files or code."
            )

    def generate(self, system_prompt: str, user_prompt: str) -> str:
        # No network call is implemented in this release. This is
        # intentional: it prevents accidental transmission of alert
        # data to an external provider.
        raise NotImplementedError(
            "ApiProvider.generate is not implemented in this release. "
            "Wire a specific vendor SDK here only after a data-handling "
            "review, and only with synthetic data until approved."
        )


def get_provider(name: str = "local-stub", **kwargs: Any) -> ModelProvider:
    """Return a provider by name. Default is the local deterministic stub."""
    if name == "local-stub":
        return LocalProvider()
    if name == "api":
        return ApiProvider(**kwargs)
    raise ProviderError(f"Unknown provider: {name!r}")
