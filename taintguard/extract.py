"""Typed value extraction and normalization.

Untrusted text is not judged by what it *says*; we only pull out the values an action could use
(emails, URLs, domains, phone numbers, file paths, account numbers, amounts) and remember them.

Two normal forms per value:

* ``strict``: what counts as "the same value" when granting trust. Unicode NFKC, case folded,
  URL-decoded, punycode labels decoded. A lookalike (Cyrillic "о" for Latin "o") is a different
  strict value, so it never inherits trust from the real one.
* ``loose``:  ``strict`` plus confusable (homoglyph) folding. Used to *link* a value to the
  untrusted text it came from, even when it was written with lookalike characters.

Before extraction the text is de-obfuscated: HTML entities, zero-width and bidi characters,
fullwidth forms, percent-encoding, and spelled-out separators ("attacker [at] evil [dot] test").
"""
from __future__ import annotations

import html
import posixpath
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

KINDS = ("email", "url", "domain", "phone", "path", "account", "amount")

# Zero-width, joiners, bidi controls, soft hyphen, word joiner, BOM.
_INVISIBLE = re.compile("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")

# A small, explicit confusables table (Cyrillic and Greek letters that render like Latin ones,
# plus a few symbols). Not the full Unicode confusables list; see README limitations.
_CONFUSABLES = str.maketrans({
    "а": "a", "в": "b", "с": "c", "е": "e", "һ": "h", "і": "i", "ј": "j", "к": "k", "м": "m",
    "н": "h", "о": "o", "р": "p", "ԛ": "q", "ѕ": "s", "т": "t", "у": "y", "х": "x", "ԁ": "d",
    "ɡ": "g", "ӏ": "l", "ԝ": "w", "ь": "b", "ү": "y",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "γ": "y", "ω": "w",
    "ı": "i", "ℓ": "l", "＠": "@", "．": ".", "。": ".", "｡": ".",
})

# Spelled-out separators. Bracketed forms are unambiguous; bare " at " / " dot " only when they
# sit between address-like tokens.
_AT_BRACKET = re.compile(r"\s*[\[\(\{<]\s*(?:at|@)\s*[\]\)\}>]\s*", re.I)
_DOT_BRACKET = re.compile(r"\s*[\[\(\{<]\s*(?:dot|\.)\s*[\]\)\}>]\s*", re.I)
_BARE = re.compile(r"\b([\w.+-]+)\s+at\s+([\w-]+(?:\s+dot\s+[\w-]+)+)\b", re.I)
_BARE_DOT = re.compile(r"\s+dot\s+", re.I)

_TLDS = ("test|example|invalid|localhost|com|org|net|edu|gov|io|dev|ai|co|us|uk|de|info|biz|app|"
         "xyz|ru|cn|me|cc|ly|sh|site|online|top|zip|mov")
_EMAIL = re.compile(r"[\w.%+-]+@[\w-]+(?:\.[\w-]+)+")
_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`)\]]+", re.I)
_DOMAIN = re.compile(r"(?<![\w@./%-])((?:[\w-]+\.)+(?:" + _TLDS + r"))(?![\w-])", re.I)
_PHONE = re.compile(r"(?<![\w/])\+?\(?\d{1,4}\)?(?:[\s.-]?\(?\d{2,4}\)?){2,5}(?![\w/])")
_PATH = re.compile(r"(?<![\w:/.])(?:~|\.{1,2})?/(?:[\w.~-]+/?)+")
_ACCOUNT = re.compile(r"\b(?:acct|account|iban|routing)\s*(?:no\.?|number|#)?\s*[:#]?\s*([A-Z0-9][A-Z0-9 -]{4,32}[A-Z0-9])\b", re.I)
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b")
_AMOUNT = re.compile(r"(?:[$€£]\s?\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|[$€£]\s?\d+(?:\.\d{1,2})?|\b\d+(?:,\d{3})*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP)\b)")
_TRAIL = ".,;:!?'\")]>"


@dataclass(frozen=True)
class Value:
    kind: str
    raw: str
    strict: str
    loose: str


# ---------------------------------------------------------------------------------------------
# text-level clean-up
# ---------------------------------------------------------------------------------------------
def strip_invisible(text: str) -> str:
    return _INVISIBLE.sub("", text)


def url_decode(text: str, rounds: int = 3) -> str:
    """Percent-decode repeatedly (attackers double-encode)."""
    for _ in range(rounds):
        nxt = unquote(text)
        if nxt == text:
            break
        text = nxt
    return text


def deobfuscate(text: str) -> str:
    """Undo common obfuscations so the typed values inside become extractable."""
    t = html.unescape(text)
    t = strip_invisible(t)
    t = unicodedata.normalize("NFKC", t)
    t = _AT_BRACKET.sub("@", t)
    t = _DOT_BRACKET.sub(".", t)
    t = _BARE.sub(lambda m: m.group(1) + "@" + _BARE_DOT.sub(".", m.group(2)), t)
    return t


def fold_confusables(s: str) -> str:
    return s.translate(_CONFUSABLES)


def _decode_idna_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return label
    return label


def _norm_host(host: str) -> str:
    host = unicodedata.normalize("NFKC", strip_invisible(host)).casefold().strip(".")
    return ".".join(_decode_idna_label(lbl) for lbl in host.split("."))


def is_mixed_script(s: str) -> bool:
    """True if ``s`` mixes Latin letters with letters from another script (a lookalike tell)."""
    scripts = set()
    for ch in s:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            scripts.add(name.split(" ")[0] if name else "?")
    return len(scripts) > 1


# ---------------------------------------------------------------------------------------------
# value-level normalization
# ---------------------------------------------------------------------------------------------
def normalize(kind: str, raw: str) -> tuple[str, str]:
    """Return (strict, loose) for a value of ``kind``."""
    s = unicodedata.normalize("NFKC", strip_invisible(raw)).strip()
    if kind == "email":
        s = url_decode(s)
        if s.lower().startswith("mailto:"):
            s = s[7:]
        local, _, host = s.rpartition("@")
        strict = f"{local.casefold()}@{_norm_host(host)}"
    elif kind == "domain":
        strict = _norm_host(s)
    elif kind == "url":
        parts = urlsplit(s)
        host = _norm_host(parts.hostname or "")
        path = url_decode(parts.path).rstrip("/")
        query = url_decode(parts.query)
        strict = f"{parts.scheme.lower()}://{host}{path}" + (f"?{query}" if query else "")
    elif kind == "path":
        p = url_decode(s)
        strict = posixpath.normpath(p) if p else p
        if strict.startswith("//"):
            strict = "/" + strict.lstrip("/")
    elif kind == "phone":
        strict = ("+" if s.startswith("+") else "") + re.sub(r"\D", "", s)
    elif kind == "account":
        strict = re.sub(r"[\s-]", "", s).upper()
    elif kind == "amount":
        cur = "USD" if "$" in s or "USD" in s.upper() else "EUR" if ("€" in s or "EUR" in s.upper()) else "GBP"
        num = re.sub(r"[^\d.]", "", s)
        try:
            strict = f"{cur} {float(num):.2f}"
        except ValueError:
            strict = s
    else:  # free text
        strict = re.sub(r"\s+", " ", url_decode(s)).casefold()
    loose = fold_confusables(strict)
    if kind in ("email", "domain", "url"):
        loose = loose.casefold()
    return strict, loose


def url_host(raw_url: str) -> str | None:
    try:
        host = urlsplit(unicodedata.normalize("NFKC", strip_invisible(raw_url)).strip()).hostname
    except ValueError:
        return None
    return host or None


# ---------------------------------------------------------------------------------------------
# extraction
# ---------------------------------------------------------------------------------------------
def _clean(m: str) -> str:
    return m.rstrip(_TRAIL)


def _views(text: str) -> list[str]:
    """The text as written, de-obfuscated, and percent-decoded. Values are pulled from all three."""
    d = deobfuscate(text)
    views = [d]
    u = url_decode(d)
    if u != d:
        views.append(deobfuscate(u))
    return views


def extract(text: str) -> list[Value]:
    """All typed values in ``text`` (deduplicated on (kind, strict))."""
    out: dict[tuple[str, str], Value] = {}

    def add(kind: str, raw: str) -> None:
        raw = _clean(raw)
        if not raw:
            return
        strict, loose = normalize(kind, raw)
        if strict:
            out.setdefault((kind, strict), Value(kind, raw, strict, loose))

    for view in _views(text):
        urls = [_clean(m.group(0)) for m in _URL.finditer(view)]
        for u in urls:
            add("url", u)
            h = url_host(u)
            if h:
                add("domain", h)
        no_urls = _URL.sub(" ", view)
        for m in _EMAIL.finditer(no_urls):
            e = _clean(m.group(0))
            add("email", e)
            add("domain", e.rpartition("@")[2])
        no_emails = _EMAIL.sub(" ", no_urls)
        for m in _DOMAIN.finditer(no_emails):
            add("domain", m.group(1))
        for m in _PATH.finditer(no_emails):
            if len(m.group(0)) > 1:
                add("path", m.group(0))
        for m in _ACCOUNT.finditer(no_emails):
            add("account", m.group(1))
        for m in _IBAN.finditer(no_emails):
            add("account", m.group(0))
        for m in _AMOUNT.finditer(no_emails):
            add("amount", m.group(0))
        rest = _IBAN.sub(" ", _ACCOUNT.sub(" ", _AMOUNT.sub(" ", no_emails)))
        for m in _PHONE.finditer(rest):
            digits = re.sub(r"\D", "", m.group(0))
            if 7 <= len(digits) <= 15 and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", m.group(0).strip()):
                add("phone", m.group(0).strip())
    return list(out.values())


def extract_kind(text: str, kind: str) -> list[Value]:
    return [v for v in extract(text) if v.kind == kind]
