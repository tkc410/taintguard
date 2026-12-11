"""Model selection. ``MODEL=mock`` (default) needs nothing; the others are optional."""
from __future__ import annotations

import os

from demo_agent.models.base import Model, ModelError, ModelUnavailable

PROVIDERS = ("mock", "anthropic", "openai", "ollama")


def get_model(provider: str | None = None) -> Model:
    provider = (provider or os.environ.get("MODEL") or "mock").strip().lower()
    if provider == "mock":
        from demo_agent.models.mock import MockModel
        return MockModel()
    if provider not in PROVIDERS:
        raise ModelUnavailable(f"unknown MODEL={provider!r}; choose one of {', '.join(PROVIDERS)}")
    from demo_agent.models import http
    return {"anthropic": http.AnthropicModel, "openai": http.OpenAIModel, "ollama": http.OllamaModel}[provider]()


__all__ = ["Model", "ModelError", "ModelUnavailable", "get_model", "PROVIDERS"]
