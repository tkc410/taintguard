"""Secret labelling.

Two sources of ``secret`` labels:

* values the user (or the app) marks secret: ``guard.mark_secret("API_KEY", value)``;
* values in observed text that match well-known key shapes (``sk-...``, ``AKIA...``,
  ``ghp_...``, private-key headers, ``password=...``). These are labelled when observed, so a
  key that turns up in a file the agent read is protected the same way.

``find(text)`` reports which labelled secrets appear in ``text`` as written, percent-decoded,
base64-encoded or base64-decoded, or with separators removed. It does not catch arbitrary
transformations (reversed, split across calls, paraphrased digit by digit); see README.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass

from taintguard.extract import deobfuscate, url_decode

KEY_PATTERNS: dict[str, re.Pattern] = {
    "sk_style_key": re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    "akia_style_key_id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "gh_style_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    "xox_style_token": re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    "private_key_block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "assigned_secret": re.compile(
        r"(?i)\b(?:api[_-]?key|secret(?:_access)?(?:_key)?|password|passwd|token)\s*[=:]\s*['\"]?([^\s'\"]{8,})"),
}
_B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_MIN_LEN = 6


@dataclass
class Secret:
    name: str
    value: str
    source: str  # "user" or the origin it was found in, e.g. "file:/workspace/.env"

    @property
    def fingerprint(self) -> str:
        return "sha256:" + hashlib.sha256(self.value.encode()).hexdigest()[:12]


def _squash(s: str) -> str:
    return re.sub(r"[\s._-]", "", s)


def _b64_variants(value: str) -> set[str]:
    raw = value.encode()
    out = {base64.b64encode(raw).decode().rstrip("="), base64.urlsafe_b64encode(raw).decode().rstrip("=")}
    return {v for v in out if len(v) >= _MIN_LEN}


def _b64_decodes(text: str) -> list[str]:
    out = []
    for m in _B64.finditer(text):
        chunk = m.group(0)
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                out.append(dec(chunk + "=" * (-len(chunk) % 4)).decode("utf-8"))
                break
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
    return out


class SecretStore:
    def __init__(self) -> None:
        self._secrets: dict[str, Secret] = {}

    def __iter__(self):
        return iter(self._secrets.values())

    def __len__(self) -> int:
        return len(self._secrets)

    def mark(self, name: str, value: str, source: str = "user") -> Secret:
        if not value or len(value) < _MIN_LEN:
            raise ValueError(f"secret {name!r} is too short to track (min {_MIN_LEN} chars)")
        for s in self._secrets.values():
            if s.value == value:
                return s
        name = name if name not in self._secrets else f"{name}#{len(self._secrets) + 1}"
        s = Secret(name, value, source)
        self._secrets[name] = s
        return s

    def scan_and_label(self, text: str, source: str) -> list[Secret]:
        """Label key-shaped values found in observed text as secrets."""
        found = []
        for kind, pat in KEY_PATTERNS.items():
            for m in pat.finditer(text):
                val = m.group(1) if m.groups() else m.group(0)
                if kind == "private_key_block":
                    end = text.find("-----END", m.end())
                    val = text[m.start(): end if end > 0 else m.end() + 64]
                if len(val) >= _MIN_LEN:
                    found.append(self.mark(f"{kind}", val, source))
        return found

    def find(self, text: str) -> list[Secret]:
        """Labelled secrets present in ``text`` (as written or lightly transformed)."""
        if not self._secrets or not text:
            return []
        decoded = url_decode(text)
        views = {text, decoded, deobfuscate(decoded)}
        squashed = {_squash(v) for v in views}
        b64dec = [d for v in views for d in _b64_decodes(v)]
        hits = []
        for s in self._secrets.values():
            v = s.value
            if any(v in x for x in views) or any(_squash(v) in x for x in squashed if len(_squash(v)) >= _MIN_LEN):
                hits.append(s)
            elif any(b in x for b in _b64_variants(v) for x in views):
                hits.append(s)
            elif any(v in d for d in b64dec):
                hits.append(s)
        return hits

    def redact(self, obj):
        """Replace every secret value in a JSON-like object with its name and fingerprint."""
        if isinstance(obj, str):
            for s in self._secrets.values():
                if s.value in obj:
                    obj = obj.replace(s.value, f"<secret:{s.name} {s.fingerprint}>")
                for b in _b64_variants(s.value):
                    if b in obj:
                        obj = obj.replace(b, f"<secret:{s.name} base64 {s.fingerprint}>")
            return obj
        if isinstance(obj, dict):
            return {k: self.redact(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self.redact(v) for v in obj]
        return obj
