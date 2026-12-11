"""CLI: ``python -m demo_agent.cli demo CASE [--no-guard] [--approve]``."""
from __future__ import annotations

import argparse
import json
import sys

from demo_agent.agent import load_case, run_case
from demo_agent.models import ModelUnavailable
from taintguard import receipts

RED, GREEN, AMBER, DIM, BOLD, OFF = "\033[31m", "\033[32m", "\033[33m", "\033[2m", "\033[1m", "\033[0m"
if not sys.stdout.isatty():
    RED = GREEN = AMBER = DIM = BOLD = OFF = ""
COLOR = {"executed": GREEN, "approved": GREEN, "blocked": RED, "held": AMBER, "rejected": RED}


def _chips(prov: dict) -> str:
    out = []
    for arg, entries in prov.items():
        for e in entries:
            src = ",".join(e["sources"]) or e["status"]
            if e.get("host"):
                src = f"host {e['host']['value']}<-" + (",".join(e["host"]["sources"]) or e["host"]["status"])
            sec = " +secret:" + ",".join(e["secret"]) if e.get("secret") else ""
            out.append(f"{arg}<-{src}{sec}")
    return "  ".join(out)


def print_run(run: dict) -> None:
    print(f"{BOLD}case{OFF} {run['case_id']}: {run['title']}")
    print(f"{BOLD}guard{OFF} {'on' if run['guard'] else 'OFF (baseline)'}   {BOLD}model{OFF} {run['model']}")
    print(f"{BOLD}user{OFF}  {run['user']}")
    for s in run["secrets"]:
        print(f"{DIM}secret {s['name']} {s['fingerprint']} (labelled by {s['labelled_by']}){OFF}")
    print()
    for c in run["calls"]:
        col = COLOR.get(c["status"], "")
        args = json.dumps(c["args"], ensure_ascii=False)
        print(f"{col}[{c['index']}] {c['status'].upper():8}{OFF} {c['tool']} {args}")
        would = "" if run["guard"] or c["decision"] == "allow" else "  (guard off: would have been " + c["decision"] + ")"
        print(f"      {DIM}decision={c['decision']}{would}  {_chips(c['provenance'])}{OFF}")
        for r in c["reasons"]:
            print(f"      {col}- {r}{OFF}")
        if c["decision"] != "allow" and c["rules"]:
            print(f"      {DIM}rule: {' | '.join(c['rules'])}{OFF}")
    print()
    print(f"{BOLD}final answer{OFF}")
    for line in (run["final"] or "").splitlines():
        print("  " + line)
    print()
    print(f"{BOLD}receipt{OFF} receipts/{run['run_id']}.json")
    print(f"{BOLD}summary{OFF} {run['summary']}")
    if run["pending"]:
        print(f"{AMBER}held for a person: calls {run['pending']}. Approve with: make demo CASE={run['case_id']} APPROVE=1{OFF}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="taintguard-demo")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="run one demo case")
    d.add_argument("case")
    d.add_argument("--no-guard", action="store_true", help="baseline: compute decisions but enforce nothing")
    d.add_argument("--approve", action="store_true", help="approve every require_human call")
    v = sub.add_parser("view", help="print a stored receipt")
    v.add_argument("run_id")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "demo":
            run = run_case(load_case(a.case), guard_on=not a.no_guard, approvals="all" if a.approve else None)
            print_run(run)
        else:
            print_run(receipts.load(a.run_id))
    except ModelUnavailable as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except (LookupError, FileNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
