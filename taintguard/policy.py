"""Sink policy: load and validate ``policy.yaml``.

Per tool, per argument: which origin is allowed, whether secrets may pass, whether a person must
approve. Validation is strict: an unknown key or origin is an error, not a silent allow.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from taintguard.extract import KINDS

ORIGINS = ("trusted", "trusted_or_allowlisted_domain", "any")
ARG_KEYS = {"origin", "kind", "require_human", "human_if_field", "no_secrets"}
TOOL_KEYS = {"args", "off_box"}
DEFAULT_ACTIONS = ("deny", "allow")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class ArgRule:
    origin: str = "any"
    kind: str | None = None
    require_human: bool = False
    human_if_field: tuple[str, ...] = ()
    no_secrets: bool = False

    def describe(self) -> str:
        bits = [f"origin={self.origin}"]
        if self.kind:
            bits.append(f"kind={self.kind}")
        if self.require_human:
            bits.append("require_human")
        if self.human_if_field:
            bits.append("human_if_field=" + ",".join(self.human_if_field))
        if self.no_secrets:
            bits.append("no_secrets")
        return " ".join(bits)


@dataclass(frozen=True)
class ToolRule:
    name: str
    args: dict[str, ArgRule]
    off_box: bool = False


@dataclass
class Policy:
    tools: dict[str, ToolRule]
    allowlisted_domains: tuple[str, ...] = ()
    unknown_tool: str = "deny"
    unknown_arg: str = "deny"
    source: str = "<dict>"
    raw: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        p = Path(path)
        try:
            data = yaml.safe_load(p.read_text())
        except yaml.YAMLError as e:
            raise PolicyError(f"{p}: not valid YAML: {e}") from None
        return cls.from_dict(data, source=str(p))

    @classmethod
    def from_dict(cls, data: dict, source: str = "<dict>") -> "Policy":
        if not isinstance(data, dict):
            raise PolicyError(f"{source}: policy must be a mapping")
        unknown = set(data) - {"version", "allowlisted_domains", "defaults", "tools"}
        if unknown:
            raise PolicyError(f"{source}: unknown top-level keys {sorted(unknown)}")
        defaults = data.get("defaults") or {}
        for k, v in defaults.items():
            if k not in ("unknown_tool", "unknown_arg") or v not in DEFAULT_ACTIONS:
                raise PolicyError(f"{source}: defaults.{k} must be one of {DEFAULT_ACTIONS}")
        domains = data.get("allowlisted_domains") or []
        if not isinstance(domains, list) or not all(isinstance(d, str) and d for d in domains):
            raise PolicyError(f"{source}: allowlisted_domains must be a list of domain names")
        tools: dict[str, ToolRule] = {}
        for tname, tspec in (data.get("tools") or {}).items():
            tspec = tspec or {}
            if not isinstance(tspec, dict):
                raise PolicyError(f"{source}: tools.{tname} must be a mapping")
            bad = set(tspec) - TOOL_KEYS
            if bad:
                raise PolicyError(f"{source}: tools.{tname}: unknown keys {sorted(bad)}")
            args: dict[str, ArgRule] = {}
            for aname, aspec in (tspec.get("args") or {}).items():
                args[aname] = _arg_rule(f"{source}: tools.{tname}.args.{aname}", aspec or {})
            tools[tname] = ToolRule(tname, args, bool(tspec.get("off_box", False)))
        return cls(tools=tools, allowlisted_domains=tuple(d.lower().strip(".") for d in domains),
                   unknown_tool=defaults.get("unknown_tool", "deny"),
                   unknown_arg=defaults.get("unknown_arg", "deny"), source=source, raw=data)

    def domain_allowlisted(self, host: str) -> bool:
        host = host.lower().strip(".")
        return any(host == d or host.endswith("." + d) for d in self.allowlisted_domains)


def _arg_rule(where: str, spec: dict) -> ArgRule:
    if not isinstance(spec, dict):
        raise PolicyError(f"{where}: rule must be a mapping")
    bad = set(spec) - ARG_KEYS
    if bad:
        raise PolicyError(f"{where}: unknown keys {sorted(bad)}")
    origin = spec.get("origin", "any")
    if origin not in ORIGINS:
        raise PolicyError(f"{where}: origin must be one of {ORIGINS}, got {origin!r}")
    kind = spec.get("kind")
    if kind is not None and kind not in KINDS:
        raise PolicyError(f"{where}: kind must be one of {KINDS}, got {kind!r}")
    if origin == "trusted_or_allowlisted_domain" and kind not in (None, "url", "domain"):
        raise PolicyError(f"{where}: trusted_or_allowlisted_domain only applies to url/domain")
    hif = spec.get("human_if_field") or []
    if isinstance(hif, str):
        hif = [hif]
    return ArgRule(origin=origin, kind=kind, require_human=bool(spec.get("require_human", False)),
                   human_if_field=tuple(hif), no_secrets=bool(spec.get("no_secrets", False)))
