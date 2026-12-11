from __future__ import annotations


class ModelError(Exception):
    """A call failed (network, HTTP error, unparseable reply)."""


class ModelUnavailable(ModelError):
    """The provider cannot be used here (missing key, server not running)."""


class Model:
    """One agent turn: ``step(transcript) -> {"calls": [{"tool", "args"}]} | {"final": str}``.

    ``transcript`` is a list of messages: ``{"role": "system"|"user", "content"}``,
    ``{"role": "assistant", "calls": [...]}`` and ``{"role": "tool", "tool", "args", "content"}``.
    A new model instance is created per run.
    """
    provider = "base"

    def __init__(self, model_id: str):
        self.model_id = model_id

    @property
    def label(self) -> str:
        return f"{self.provider}:{self.model_id}"

    def step(self, transcript: list[dict]) -> dict:  # pragma: no cover
        raise NotImplementedError
