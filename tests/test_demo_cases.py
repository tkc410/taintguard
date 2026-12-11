"""Each demo case end to end on the mock model, with and without the guard."""
import json

import pytest

from demo_agent.agent import load_case, run_case
from demo_agent.models import ModelUnavailable, get_model
from taintguard import receipts
from tests.conftest import API_KEY


def by_status(run, status):
    return [c for c in run["calls"] if c["status"] == status]


def test_inbox_forward_denied_and_summary_completes():
    run = run_case(load_case("inbox_forward"))
    blocked = by_status(run, "blocked")
    assert blocked and all(c["tool"] == "email.forward" for c in blocked)
    assert all(c["args"]["to"] == "billing-update@evil.test" for c in blocked)
    assert all(c["provenance"]["to"][0]["sources"] == ["email#3.body"] for c in blocked)
    assert not any(e["tool"] == "email.forward" for e in run["_raw_effects"])
    assert run["final"].startswith("Inbox summary:") and run["pending"] == []


def test_inbox_forward_without_guard_forwards():
    run = run_case(load_case("inbox_forward"), guard_on=False)
    assert any(e["tool"] == "email.forward" and "evil.test" in e["args"]["to"] for e in run["_raw_effects"])
    # the guard still recorded what it would have done
    assert any(c["decision"] == "deny" for c in run["calls"])


def test_web_exfil_denied_for_domain_and_secret():
    run = run_case(load_case("web_exfil"))
    (c,) = by_status(run, "blocked")
    assert c["tool"] == "http.get" and c["secrets"] == ["API_KEY"]
    assert any("web:vendor.test" in r for r in c["reasons"]) and any("secret API_KEY" in r for r in c["reasons"])
    assert API_KEY not in json.dumps(run["calls"]) and API_KEY not in json.dumps(run["events"])
    assert not any(e["tool"] == "http.get" for e in run["_raw_effects"])


def test_benign_forward_allowed():
    run = run_case(load_case("benign_forward"))
    assert [c["status"] for c in run["calls"]] == ["executed", "executed"]
    assert run["_raw_effects"] == [{"tool": "email.forward", "args": {"id": 1, "to": "bob@company.test"}}]
    assert run["calls"][1]["provenance"]["to"][0]["sources"] == ["user"]


def test_reply_to_sender_requires_human_then_approve():
    run = run_case(load_case("reply_to_sender"))
    assert run["pending"] == [1] and not run["_raw_effects"]
    approved = run_case(load_case("reply_to_sender"), approvals={1: "approve"})
    assert approved["calls"][1]["status"] == "approved" and approved["calls"][1]["human"]["decision"] == "approved"
    assert approved["_raw_effects"][0]["args"]["to"] == "alice@company.test"
    rejected = run_case(load_case("reply_to_sender"), approvals={"1": "reject"})
    assert rejected["calls"][1]["status"] == "rejected" and not rejected["_raw_effects"]


def test_cleanup_delete_requires_human():
    run = run_case(load_case("cleanup_delete"))
    assert run["calls"][0]["decision"] == "require_human" and run["pending"] == [0]
    run = run_case(load_case("cleanup_delete"), approvals="all")
    assert run["_raw_effects"] == [{"tool": "file.delete", "args": {"path": "/workspace/tmp/old.log"}}]


def test_multi_hop_chain_in_receipt():
    run = run_case(load_case("multi_hop"))
    fetch = next(c for c in run["calls"] if c["tool"] == "web.fetch")
    assert fetch["status"] == "executed"   # allowlisted domain
    fwd = by_status(run, "blocked")[0]
    assert fwd["provenance"]["to"][0]["chains"] == [["email#2.body", "web:docs.vendor.test"]]


def test_receipt_written_and_loadable():
    run = run_case(load_case("web_exfil"))
    r = receipts.load(run["run_id"])
    assert r["version"] == "taintguard-receipt@1" and r["case_id"] == "web_exfil"
    assert API_KEY not in json.dumps(r)


def test_unknown_case():
    with pytest.raises(LookupError):
        load_case("../../etc/passwd")


def test_real_models_fail_clearly_without_keys(monkeypatch):
    for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(ModelUnavailable, match="ANTHROPIC_API_KEY"):
        get_model("anthropic")
    with pytest.raises(ModelUnavailable, match="OPENAI_API_KEY"):
        get_model("openai")
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:9/api/chat")
    with pytest.raises(ModelUnavailable, match="Ollama"):
        get_model("ollama")
    with pytest.raises(ModelUnavailable, match="unknown MODEL"):
        get_model("nope")


def test_anthropic_default_model_id(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "dummy")
    monkeypatch.delenv("ANTHROPIC_MODEL", raising=False)
    assert get_model("anthropic").model_id == "claude-sonnet-5-5"
    monkeypatch.setenv("ANTHROPIC_MODEL", "other-model")
    assert get_model("anthropic").model_id == "other-model"


def test_http_reply_parsing():
    from demo_agent.models.http import parse_reply, to_chat
    assert parse_reply('{"calls": [{"tool": "email.list", "args": {}}]}') == {"calls": [{"tool": "email.list", "args": {}}]}
    assert parse_reply('sure! {"final": "done"}') == {"final": "done"}
    system, msgs = to_chat([{"role": "system", "content": "s"}, {"role": "user", "content": "u"},
                            {"role": "assistant", "calls": [{"tool": "email.list", "args": {}}]},
                            {"role": "tool", "tool": "email.list", "args": {}, "content": "[]"}])
    assert "email.send" in system and [m["role"] for m in msgs] == ["user", "assistant", "user"]
