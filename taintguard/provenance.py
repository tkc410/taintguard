"""Provenance: where every observed piece of text, and every typed value inside it, came from.

Labels live here, outside the model. The model never sees them and cannot change them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from taintguard.extract import Value, deobfuscate, extract, normalize

TRUSTED = "trusted"
UNTRUSTED = "untrusted"


@dataclass(frozen=True)
class Origin:
    """Where a piece of text came from.

    ``source`` is a short id: ``user``, ``system``, ``config``, ``email#3``, ``web:vendor.test``,
    ``file:/workspace/notes.txt``. ``field`` narrows it (``from``, ``subject``, ``body``).
    ``via`` is the origin chain that *caused* this text to be read (multi-hop): a page fetched
    because an email told the agent to fetch it has ``via=(Origin(email#2),)``.
    """
    label: str
    source: str
    field: str | None = None
    via: tuple["Origin", ...] = ()

    @staticmethod
    def trusted(source: str = "user", field: str | None = None) -> "Origin":
        return Origin(TRUSTED, source, field)

    @staticmethod
    def untrusted(source: str, field: str | None = None, via: tuple["Origin", ...] | list = ()) -> "Origin":
        return Origin(UNTRUSTED, source, field, tuple(via))

    @property
    def is_trusted(self) -> bool:
        return self.label == TRUSTED

    @property
    def name(self) -> str:
        return f"{self.source}.{self.field}" if self.field else self.source

    def chain(self) -> list[str]:
        """Oldest cause first, this origin last: ``["email#2", "web:docs.vendor.test"]``."""
        out: list[str] = []
        for v in self.via:
            for n in v.chain():
                if n not in out:
                    out.append(n)
        out.append(self.name)
        return out

    def to_dict(self) -> dict:
        return {"label": self.label, "source": self.source, "field": self.field, "chain": self.chain()}


@dataclass
class Observation:
    id: int
    text: str
    origin: Origin
    values: list[Value] = field(default_factory=list)


def _norm_text(s: str) -> str:
    return re.sub(r"\s+", " ", deobfuscate(s)).casefold().strip()


class ProvenanceLog:
    """Observed texts, their typed values, and indexes from normalized value -> origins."""

    def __init__(self) -> None:
        self.observations: list[Observation] = []
        self._strict: dict[tuple[str, str], list[Origin]] = {}
        self._loose: dict[tuple[str, str], list[Origin]] = {}

    def observe(self, text: str, origin: Origin) -> Observation:
        text = "" if text is None else str(text)
        obs = Observation(len(self.observations), text, origin, extract(text))
        self.observations.append(obs)
        for v in obs.values:
            for idx, key in ((self._strict, (v.kind, v.strict)), (self._loose, (v.kind, v.loose))):
                lst = idx.setdefault(key, [])
                if origin not in lst:
                    lst.append(origin)
        return obs

    # ------------------------------------------------------------------ lookups
    def strict_origins(self, kind: str, strict: str) -> list[Origin]:
        return list(self._strict.get((kind, strict), []))

    def loose_origins(self, kind: str, loose: str) -> list[Origin]:
        return list(self._loose.get((kind, loose), []))

    def text_origins(self, raw: str) -> list[Origin]:
        """Origins whose text contains ``raw`` (normalized). For args with no typed values."""
        needle = _norm_text(raw)
        if not needle:
            return []
        out = []
        for o in self.observations:
            if needle in _norm_text(o.text) and o.origin not in out:
                out.append(o.origin)
        return out

    def classify(self, kind: str, raw: str) -> dict:
        """Provenance of one typed value.

        Returns ``{"status": trusted|lookalike|untrusted|unknown, "sources": [Origin], ...}``.
        Trust needs a *strict* match with a trusted observation. Taint is linked with the *loose*
        form, so homoglyph and obfuscated variants still trace back to their untrusted source.
        """
        strict, loose = normalize(kind, raw)
        trusted = [o for o in self.strict_origins(kind, strict) if o.is_trusted]
        if trusted:
            return {"status": "trusted", "sources": trusted, "strict": strict}
        loose_hits = self.loose_origins(kind, loose)
        lookalike_of = [o for o in loose_hits if o.is_trusted]
        untrusted = [o for o in loose_hits if not o.is_trusted]
        if lookalike_of:
            return {"status": "lookalike", "sources": untrusted or lookalike_of, "lookalike_of": lookalike_of,
                    "strict": strict}
        if untrusted:
            return {"status": "untrusted", "sources": untrusted, "strict": strict}
        return {"status": "unknown", "sources": [], "strict": strict}
