import pytest

from ai_soc.provider import ApiProvider, ProviderError, get_provider


def test_default_provider_needs_no_key(monkeypatch):
    monkeypatch.delenv("AI_SOC_API_KEY", raising=False)
    monkeypatch.delenv("AI_SOC_ALLOW_API", raising=False)
    assert get_provider().name == "local-stub"


def test_api_requires_opt_in(monkeypatch):
    monkeypatch.setenv("AI_SOC_ALLOW_API", "0")
    monkeypatch.setenv("AI_SOC_API_KEY", "synthetic-test-value")
    with pytest.raises(ProviderError, match="disabled"):
        ApiProvider()


@pytest.mark.parametrize("key", ["", "   "])
def test_api_rejects_empty_key(monkeypatch, key):
    monkeypatch.setenv("AI_SOC_ALLOW_API", "1")
    monkeypatch.setenv("AI_SOC_API_KEY", key)
    with pytest.raises(ProviderError, match="No API key"):
        ApiProvider()


def test_api_does_not_retain_key_or_generate(monkeypatch):
    monkeypatch.setenv("AI_SOC_ALLOW_API", "1")
    monkeypatch.setenv("AI_SOC_API_KEY", "synthetic-test-value")
    provider = ApiProvider()
    assert "synthetic-test-value" not in vars(provider).values()
    with pytest.raises(NotImplementedError):
        provider.generate("system", "synthetic input")
