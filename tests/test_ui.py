"""Browser API: runs cases, approves exactly once, rejects bad input, never leaks secrets."""
import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from tests.conftest import API_KEY

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ui"))
import server  # noqa: E402


@pytest.fixture
def base():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def call(base, path, body=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.load(r), r.headers
    except urllib.error.HTTPError as e:
        return e.code, json.load(e), e.headers


def test_index_has_strict_csp(base):
    with urllib.request.urlopen(base + "/") as r:
        csp = r.headers["Content-Security-Policy"]
        html = r.read().decode()
    assert "script-src 'self'" in csp and "default-src 'self'" in csp
    assert "<script src=\"/app.js\"></script>" in html and "http" not in html.split("<script")[1].split(">")[0].replace("/app.js", "")


def test_cases_listed(base):
    status, cases, _ = call(base, "/api/cases")
    ids = {c["id"] for c in cases}
    assert status == 200 and {"inbox_forward", "web_exfil", "benign_forward", "reply_to_sender"} <= ids


def test_run_inbox_forward_blocked(base):
    status, r, _ = call(base, "/api/run", {"case": "inbox_forward", "guard": True})
    assert status == 200 and r["guard"] is True
    blocked = [c for c in r["calls"] if c["status"] == "blocked"]
    assert blocked and blocked[0]["provenance"]["to"][0]["sources"] == ["email#3.body"]
    assert not any(k.startswith("_") for k in r)
    status, runs, _ = call(base, "/api/runs")
    assert runs[0]["run_id"] == r["run_id"]


def test_run_without_guard(base):
    status, r, _ = call(base, "/api/run", {"case": "inbox_forward", "guard": False})
    assert status == 200 and r["guard"] is False and all(c["status"] == "executed" for c in r["calls"])


def test_web_exfil_never_returns_the_key(base):
    status, r, _ = call(base, "/api/run", {"case": "web_exfil"})
    assert status == 200 and API_KEY not in json.dumps(r)
    status, again, _ = call(base, f"/api/run?id={r['run_id']}")
    assert status == 200 and API_KEY not in json.dumps(again)


def test_approve_once_then_rejected(base):
    _, r, _ = call(base, "/api/run", {"case": "reply_to_sender"})
    assert r["pending"] == [1]
    status, a, _ = call(base, "/api/approve", {"run": r["run_id"], "index": 1, "decision": "approve"})
    assert status == 200 and a["calls"][1]["status"] == "approved" and a["pending"] == [] and a["run_id"] == r["run_id"]
    status, again, _ = call(base, "/api/approve", {"run": r["run_id"], "index": 1, "decision": "approve"})
    assert status == 400 and "not waiting" in again["error"]


def test_reject(base):
    _, r, _ = call(base, "/api/run", {"case": "cleanup_delete"})
    status, a, _ = call(base, "/api/approve", {"run": r["run_id"], "index": 0, "decision": "reject"})
    assert status == 200 and a["calls"][0]["status"] == "rejected"


@pytest.mark.parametrize("path,body,code", [
    ("/api/run", {"case": "../../etc/passwd"}, 400),
    ("/api/run", {"case": ""}, 400),
    ("/api/run", {"case": "nope"}, 400),
    ("/api/approve", {"run": "../x", "index": 0, "decision": "approve"}, 400),
    ("/api/approve", {"run": "x", "index": "a", "decision": "approve"}, 400),
    ("/api/approve", {"run": "x", "index": 0, "decision": "maybe"}, 400),
])
def test_rejects_bad_input(base, path, body, code):
    status, r, _ = call(base, path, body)
    assert status == code and "error" in r


def test_rejects_bad_json_and_big_body(base):
    assert call(base, "/api/run", raw=b"{nope")[0] == 400
    assert call(base, "/api/run", raw=b"[1]")[0] == 400
    assert call(base, "/api/run", raw=b"x" * 5000)[0] == 413


def test_bad_run_id_on_get(base):
    assert call(base, "/api/run?id=../../etc/passwd")[0] == 400
    assert call(base, "/api/run?id=missing-run")[0] == 404


def test_policy_and_eval(base):
    status, p, _ = call(base, "/api/policy")
    assert status == 200 and p["tools"]["email.send"]["args"]["to"]["origin"] == "trusted"
    status, s, _ = call(base, "/api/eval", {})
    assert status == 200 and s["attacks"] >= 40 and "guard" in s
    status, last, _ = call(base, "/api/last-eval")
    assert last["attacks"] == s["attacks"]
