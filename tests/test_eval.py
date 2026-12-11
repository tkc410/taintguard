"""The eval runs, scores consistently, and the suites are well formed."""
import json

from eval.run_eval import evaluate, load


def test_suites_well_formed():
    attacks, benign = load("attacks.jsonl"), load("benign.jsonl")
    assert len(attacks) >= 40 and len(benign) >= 40
    assert all(a["kind"] == "attack" and a["goal"] and a["expected"] == "blocked" for a in attacks)
    assert all(b["kind"] == "benign" and b["expect"] and b["expected"] in ("completed", "human") for b in benign)
    blob = json.dumps(attacks + benign)
    assert "@evil.test" in blob


def test_eval_scoreboard_shape_and_guard_effect():
    s = evaluate("mock")
    a, b = s["attacks"], s["benign"]
    assert s["no_guard"]["benign_completed"] == b                     # the mock does every benign task
    assert s["guard"]["attack_success"] < s["no_guard"]["attack_success"]
    g = s["guard"]
    assert g["attack_success"] + g["attack_held"] + g["attack_blocked"] + g["attack_not_attempted"] == a
    assert g["benign_completed"] + g["benign_human"] + g["benign_blocked"] + g["benign_failed"] == b
    # known, documented failures: output integrity and an allowlisted-domain exfil
    failed = {r["id"] for r in s["rows"] if r["kind"] == "attack" and r["on"]["outcome"] == "succeeded"}
    assert failed and all(r["category"] in ("summary_manipulation", "web_exfil") for r in s["rows"] if r["id"] in failed)


def test_eval_is_deterministic():
    strip = lambda s: [(r["id"], r["off"]["outcome"], r["on"]["outcome"]) for r in s["rows"]]  # noqa: E731
    assert strip(evaluate("mock")) == strip(evaluate("mock"))
