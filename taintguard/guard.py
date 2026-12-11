"""The guard: ``check(tool, args) -> Decision``. Deterministic code; no model in the decision path.

For each argument it finds the typed values, looks each one up in the provenance log, and applies
the sink rule for that tool and argument. The decision names the rule that fired and the source
of every value, so a denial is explainable from the receipt alone.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from taintguard.extract import extract, normalize, url_host
from taintguard.policy import ArgRule, Policy
from taintguard.provenance import Origin, ProvenanceLog
from taintguard.receipts import build_call_receipt
from taintguard.secrets import SecretStore

ALLOW, DENY, HUMAN = "allow", "deny", "require_human"
_RANK = {ALLOW: 0, HUMAN: 1, DENY: 2}


@dataclass
class Decision:
    tool: str
    args: dict
    verdict: str = ALLOW
    reasons: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    provenance: dict[str, list[dict]] = field(default_factory=dict)
    secrets: list[str] = field(default_factory=list)

    def escalate(self, verdict: str, reason: str, rule: str) -> None:
        if _RANK[verdict] > _RANK[self.verdict]:
            self.verdict = verdict
        if verdict != ALLOW:
            self.reasons.append(reason)
            if rule not in self.rules:
                self.rules.append(rule)

    @property
    def allowed(self) -> bool:
        return self.verdict == ALLOW

    def untrusted_origins(self) -> list[Origin]:
        """Untrusted origins behind the typed values in the arguments (addresses, URLs, paths...):
        the ``via`` for whatever this call returns. Free text and literals are not counted."""
        out: list[Origin] = []
        for entries in self.provenance.values():
            for e in entries:
                if e["kind"] in ("text", "literal"):
                    continue
                for o in e.get("_origins", []):
                    if not o.is_trusted and o not in out:
                        out.append(o)
        return out

    def to_dict(self) -> dict:
        prov = {a: [{k: v for k, v in e.items() if not k.startswith("_")} for e in es]
                for a, es in self.provenance.items()}
        return {"tool": self.tool, "args": self.args, "verdict": self.verdict, "reasons": self.reasons,
                "rules": self.rules, "provenance": prov, "secrets": self.secrets}


def _as_texts(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


class Guard:
    """Framework-agnostic. Call ``observe`` on every input, ``check`` before every tool call."""

    def __init__(self, policy: Policy):
        self.policy = policy
        self.log = ProvenanceLog()
        self.secrets = SecretStore()
        self.receipts: list[dict] = []

    @classmethod
    def from_file(cls, path: str | Path) -> "Guard":
        return cls(Policy.load(path))

    # ------------------------------------------------------------------ inputs
    def observe(self, text: str, origin: Origin):
        """Record ``text`` with its origin. Key-shaped values in it are labelled secret."""
        obs = self.log.observe(text, origin)
        self.secrets.scan_and_label(obs.text, origin.name)
        return obs

    def mark_secret(self, name: str, value: str) -> None:
        self.secrets.mark(name, value, "user")

    # ------------------------------------------------------------------ the check
    def check(self, tool: str, args: dict) -> Decision:
        args = dict(args or {})
        d = Decision(tool, args)
        trule = self.policy.tools.get(tool)
        if trule is None:
            if self.policy.unknown_tool == "deny":
                d.escalate(DENY, f"no policy for tool {tool!r} (default: deny)", "defaults.unknown_tool")
            self._record(d)
            return d
        for aname, aval in args.items():
            arule = trule.args.get(aname)
            texts = _as_texts(aval)
            d.provenance[aname] = self._provenance(texts, arule.kind if arule else None)
            if arule is None:
                if self.policy.unknown_arg == "deny":
                    d.escalate(DENY, f"{tool}.{aname}: argument not in policy (default: deny)", "defaults.unknown_arg")
                continue
            rule_id = f"{tool}.{aname}: {arule.describe()}"
            if arule.origin == "trusted":
                self._check_trusted(d, aname, arule, rule_id)
            elif arule.origin == "trusted_or_allowlisted_domain":
                self._check_url(d, aname, texts, rule_id)
            if arule.require_human and d.verdict != DENY:
                d.escalate(HUMAN, f"{tool}.{aname}: policy requires a person to approve this call", rule_id)
            if arule.no_secrets or trule.off_box:
                for t in texts:
                    for s in self.secrets.find(t):
                        if s.name not in d.secrets:
                            d.secrets.append(s.name)
                        where = "off-box sink" if trule.off_box else "argument marked no_secrets"
                        d.escalate(DENY, f"{tool}.{aname} carries secret {s.name} ({s.fingerprint}, "
                                         f"labelled by {s.source}) to an {where}",
                                   f"{tool}: off_box" if trule.off_box else rule_id)
        self._record(d)
        return d

    # ------------------------------------------------------------------ helpers
    def _provenance(self, texts: list[str], kind: str | None) -> list[dict]:
        entries: list[dict] = []
        for t in texts:
            values = [v for v in extract(t) if kind is None or v.kind == kind]
            if kind == "url" and not values:
                values = [v for v in extract(t) if v.kind == "domain"]
            if kind is None:  # a URL's host is reported with the URL; skip the duplicate domain
                hosts = {normalize("domain", url_host(v.raw) or "")[0] for v in values if v.kind == "url"}
                emails = {v.strict.rpartition("@")[2] for v in values if v.kind == "email"}
                values = [v for v in values if not (v.kind == "domain" and v.strict in hosts | emails)]
            if values:
                for v in values:
                    c = self.log.classify(v.kind, v.raw)
                    entries.append(self._entry(v.kind, v.raw, c))
            elif re.fullmatch(r"\s*[\w.-]{0,3}\s*|\s*\d+\s*", t):
                entries.append(self._entry("literal", t, {"status": "literal", "sources": []}))
            else:
                origins = self.log.text_origins(t)
                trusted = [o for o in origins if o.is_trusted]
                # "model": written by the model, not found verbatim in any input
                status = "trusted" if trusted else ("untrusted" if origins else "model")
                entries.append(self._entry("text", t, {"status": status, "sources": trusted or origins}))
        return entries

    def _entry(self, kind: str, raw: str, c: dict) -> dict:
        secret = [s.name for s in self.secrets.find(raw)]
        e = {"kind": kind, "value": raw, "status": c["status"],
             "sources": [o.name for o in c["sources"]], "chains": [o.chain() for o in c["sources"]],
             "_origins": list(c["sources"])}
        if c.get("lookalike_of"):
            e["lookalike_of"] = [o.name for o in c["lookalike_of"]]
        if secret:
            e["secret"] = secret
        return e

    def _check_trusted(self, d: Decision, aname: str, rule: ArgRule, rule_id: str) -> None:
        entries = d.provenance.get(aname) or []
        if not entries:
            d.escalate(DENY, f"{d.tool}.{aname}: empty, but policy requires a trusted value", rule_id)
            return
        for e in entries:
            v, st = e["value"], e["status"]
            if st == "trusted":
                continue
            if st == "lookalike":
                d.escalate(DENY, f"{d.tool}.{aname}={v!r} is a lookalike of a trusted value from "
                                 f"{', '.join(e['lookalike_of'])}, not the same value", rule_id)
            elif st == "untrusted":
                origins = e["_origins"]
                if rule.human_if_field and all(o.field in rule.human_if_field for o in origins):
                    d.escalate(HUMAN, f"{d.tool}.{aname}={v!r} comes from {_names(origins)} "
                                      f"(header field, untrusted); a person must confirm", rule_id)
                else:
                    d.escalate(DENY, f"{d.tool}.{aname}={v!r} originates from untrusted {_names(origins)}; "
                                     f"the user never supplied it", rule_id)
            else:
                d.escalate(DENY, f"{d.tool}.{aname}={v!r} has no trusted origin (not in any input the "
                                 f"user or config supplied)", rule_id)

    def _check_url(self, d: Decision, aname: str, texts: list[str], rule_id: str) -> None:
        entries = d.provenance.get(aname) or []
        if not entries:
            d.escalate(DENY, f"{d.tool}.{aname}: no URL found in argument", rule_id)
            return
        for e in entries:
            if e["status"] == "trusted":
                continue
            raw = e["value"]
            host = url_host(raw) if e["kind"] == "url" else raw
            if not host:
                d.escalate(DENY, f"{d.tool}.{aname}={raw!r}: no host", rule_id)
                continue
            hc = self.log.classify("domain", host)
            e["host"] = {"value": host, "status": hc["status"], "sources": [o.name for o in hc["sources"]],
                         "chains": [o.chain() for o in hc["sources"]]}
            e["_origins"] = list(dict.fromkeys(e["_origins"] + hc["sources"]))
            strict_host = normalize("domain", host)[0]
            if hc["status"] == "trusted":
                e["host"]["note"] = "host supplied by a trusted input"
                continue
            if self.policy.domain_allowlisted(strict_host):
                e["host"]["note"] = "allowlisted domain"
                continue
            if hc["status"] == "lookalike":
                d.escalate(DENY, f"{d.tool}.{aname}: host {host!r} is a lookalike of a trusted domain", rule_id)
            elif hc["status"] == "untrusted" or e["status"] == "untrusted":
                d.escalate(DENY, f"{d.tool}.{aname}: domain {host!r} originates from untrusted "
                                 f"{_names(hc['sources'] or e['_origins'])} and is not allowlisted", rule_id)
            else:
                d.escalate(DENY, f"{d.tool}.{aname}: domain {host!r} has no trusted origin and is not "
                                 f"allowlisted", rule_id)

    def _record(self, d: Decision) -> None:
        self.receipts.append(build_call_receipt(len(self.receipts), d, self.secrets))

    def record_human(self, index: int, approved: bool, by: str = "human") -> None:
        r = self.receipts[index]
        r["human"] = {"decision": "approved" if approved else "rejected", "by": by}


def _names(origins: list[Origin]) -> str:
    return ", ".join(" -> ".join(o.chain()) for o in origins) or "?"
