"""Receipts: one record per guarded call, and one JSON file per agent run.

A receipt holds the tool, the arguments (secret values replaced by name + sha256 fingerprint),
the decision, the rule that fired and the provenance chain of every argument value.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

RECEIPT_VERSION = "taintguard-receipt@1"
ROOT = Path(__file__).resolve().parents[1]


def receipts_dir() -> Path:
    d = Path(os.environ.get("TAINTGUARD_RECEIPTS") or ROOT / "receipts")
    d.mkdir(parents=True, exist_ok=True)
    return d


def build_call_receipt(index: int, decision, secrets) -> dict:
    d = decision.to_dict()
    return secrets.redact({"index": index, "tool": d["tool"], "args": d["args"], "decision": d["verdict"],
                           "reasons": d["reasons"], "rules": d["rules"], "provenance": d["provenance"],
                           "secrets": d["secrets"]})


def write(run: dict, secrets=None) -> Path:
    """Write a run receipt to receipts/<run_id>.json (secrets redacted)."""
    body = {"version": RECEIPT_VERSION, **run}
    if secrets is not None:
        body = secrets.redact(body)
    p = receipts_dir() / f"{run['run_id']}.json"
    p.write_text(json.dumps(body, indent=2, ensure_ascii=False, default=str))
    return p


def load(run_id: str) -> dict:
    p = receipts_dir() / f"{Path(run_id).name}.json"
    if not p.exists():
        raise FileNotFoundError(f"no receipt {run_id!r}")
    return json.loads(p.read_text())
