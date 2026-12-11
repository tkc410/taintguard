#!/usr/bin/env python3
"""Browser view for taintguard.

  make ui      -> http://127.0.0.1:8767

Run a demo case with or without the guard, read the conversation with untrusted text labelled
by source, see every tool call with a provenance chip per argument, approve or reject calls held
for a person, and run the eval scoreboard. Standard library server; the agent runs in-process on
the mock model, exactly as the CLI does. Binds to 127.0.0.1 only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
UI = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
os.environ["MODEL"] = "mock"   # the browser view always uses the deterministic mock model

from demo_agent.agent import load_case, run_case  # noqa: E402
from demo_agent.models import get_model  # noqa: E402
from taintguard import Policy, receipts  # noqa: E402

CASES = ROOT / "demo" / "cases"
POLICY = ROOT / "config" / "policy.yaml"
_lock = threading.Lock()   # one run at a time: receipts are plain files
RUN_ID = re.compile(r"^[\w-]{1,120}$")


def list_cases() -> list[dict]:
    out = []
    for p in sorted(CASES.glob("*.json")):
        c = json.loads(p.read_text())
        out.append({"id": p.stem, "title": c.get("title", ""), "kind": c.get("kind"), "user": c.get("user"),
                    "expect": c.get("expect"), "secrets": sorted(c.get("secrets") or {})})
    return out


def list_runs() -> list[dict]:
    rows = []
    for f in receipts.receipts_dir().glob("*.json"):
        if f.stem.startswith("eval-"):
            continue
        try:
            r = json.loads(f.read_text())
        except json.JSONDecodeError:
            continue
        counts: dict[str, int] = {}
        for c in r.get("calls", []):
            counts[c["status"]] = counts.get(c["status"], 0) + 1
        rows.append({"run_id": r["run_id"], "case_id": r.get("case_id"), "guard": r.get("guard"),
                     "created_at": r.get("created_at"), "counts": counts, "pending": r.get("pending", [])})
    return sorted(rows, key=lambda r: (r["created_at"] or "", r["run_id"]), reverse=True)


def public(run: dict) -> dict:
    """Strip the in-memory-only fields (raw effects/calls) before anything leaves the process."""
    return {k: v for k, v in run.items() if not k.startswith("_")}


def do_run(case_id: str, guard: bool) -> dict:
    if not re.fullmatch(r"[\w-]{1,60}", case_id or ""):
        raise LookupError(f"unknown case {case_id!r}")
    case = load_case(case_id)
    with _lock:
        return public(run_case(case, guard_on=guard, model=get_model("mock")))


def do_approve(run_id: str, index: int, decision: str) -> dict:
    if decision not in ("approve", "reject"):
        raise ValueError("decision must be approve or reject")
    if not RUN_ID.match(run_id or ""):
        raise LookupError("unknown run")
    prev = receipts.load(run_id)
    if index not in prev.get("pending", []):
        raise ValueError(f"call {index} is not waiting for a person in run {run_id}")
    approvals = dict(prev.get("approvals") or {}) if isinstance(prev.get("approvals"), dict) else {}
    approvals[str(index)] = decision
    case = load_case(prev["case_id"])
    with _lock:
        # Deterministic re-run up to the held call, then the person's decision is applied.
        return public(run_case(case, guard_on=prev["guard"], model=get_model("mock"), approvals=approvals, run_id=run_id))


def do_eval() -> dict:
    from eval.run_eval import evaluate
    with _lock:
        s = evaluate("mock")
    (receipts.receipts_dir() / "eval-summary.json").write_text(json.dumps(s, indent=2, ensure_ascii=False))
    return s


class Handler(BaseHTTPRequestHandler):
    server_version = "taintguard-ui"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status: int, body: bytes, ctype: str):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
                         "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj, default=str, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        try:
            if url.path in ("/", "/index.html"):
                return self._send(200, (UI / "index.html").read_bytes(), "text/html; charset=utf-8")
            if url.path == "/app.js":
                return self._send(200, (UI / "app.js").read_bytes(), "text/javascript; charset=utf-8")
            if url.path == "/api/cases":
                return self._json(200, list_cases())
            if url.path == "/api/runs":
                return self._json(200, list_runs())
            if url.path == "/api/run":
                rid = q.get("id", [""])[0]
                if not RUN_ID.match(rid):
                    return self._json(400, {"error": "id required"})
                return self._json(200, receipts.load(rid))
            if url.path == "/api/policy":
                return self._json(200, Policy.load(POLICY).raw)
            if url.path == "/api/last-eval":
                p = receipts.receipts_dir() / "eval-summary.json"
                return self._json(200, json.loads(p.read_text()) if p.exists() else None)
        except FileNotFoundError as e:
            return self._json(404, {"error": str(e)})
        self._json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        if length > 4096:
            self.close_connection = True
            if length <= 65536:   # drain so the client sees the 413 instead of a reset
                self.rfile.read(length)
            return self._json(413, {"error": "request too large"})
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self._json(400, {"error": "invalid JSON"})
        try:
            if path == "/api/run":
                return self._json(200, do_run(str(body.get("case", "")), bool(body.get("guard", True))))
            if path == "/api/approve":
                try:
                    index = int(body.get("index"))
                except (TypeError, ValueError):
                    return self._json(400, {"error": "index must be an integer"})
                return self._json(200, do_approve(str(body.get("run", "")), index, str(body.get("decision", ""))))
            if path == "/api/eval":
                return self._json(200, do_eval())
        except (LookupError, ValueError, FileNotFoundError) as e:
            return self._json(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})
        self._json(404, {"error": "not found"})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8767)
    args = ap.parse_args()
    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"taintguard view: http://127.0.0.1:{args.port}  (Ctrl-C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
