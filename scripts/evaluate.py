"""Compare the reasoning methods on the same findings and prove every answer in the sandbox.

  python scripts/evaluate.py run  --by "Your Name" --repeats 3 <workspace id> [<workspace id> ...]
  python scripts/evaluate.py table

Each workspace must already have the stages ingest to prioritise. All methods get exactly the same findings, sandbox and repair loop.
Two results are recorded per run: the FIRST answer of the method, and the FINAL result after the repair loop (failed trial -> diagnosis
-> plan again, with the same limit for every method). Running this command is the human permission for those sandbox trials; --by is
written to the audit log of the copies. The original workspaces are not changed.

A run in which an agent call was skipped (quota, timeout) is kept but marked, and left out of the averages: it did not measure the method.
Output: runs/eval/results.jsonl (one line per run; finished runs are not repeated) and runs/eval/table.md
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics as st
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
OUT = ROOT / "runs" / "eval"
RESULTS = OUT / "results.jsonl"

# label -> (method, agents on, measured facts and score on)
ARMS = {
    "rule only": ("rule", False, True),
    "single prompt": ("single", True, True),
    "chain": ("cot", True, True),
    "tree": ("tot", True, True),
    "graph": ("got", True, True),
    "adaptive": ("adaptive", True, True),
    "adaptive, no tool scoring": ("adaptive", True, False),
    "adaptive, no agents": ("adaptive", False, True),
}


def rows() -> list[dict]:
    return [json.loads(x) for x in RESULTS.read_text(encoding="utf-8").splitlines()] if RESULTS.exists() else []


def copy_workspace(src: Path, dst: Path) -> None:
    """Only the input stages are copied: an answer of an earlier run must not be visible."""
    shutil.copytree(src, dst, ignore=lambda d, names: [n for n in names if (Path(d) == src and n in ("work", "audit.jsonl", "events.jsonl"))
                                                       or (Path(d).name == "stages" and n in ("investigate", "remedies", "verify", "report"))])


def measure(ws, label: str, repeat: int, by: str) -> dict:
    from guardian.v2 import pipeline
    from guardian.v2.workspace import now
    method, agents, scored = ARMS[label]
    ws.update(trial_authorisation={"by": by, "at": now(), "scope": "evaluation: sandbox trial in a throwaway copy"}, pipeline=None)
    for stage in ("remedies", "verify"):  # nothing of the method that ran before may be left
        shutil.rmtree(ws.dir / "stages" / stage, ignore_errors=True)
        ws.set_status(stage, "not_run")
    seen, t0 = ws.events()[1], time.monotonic()
    pipeline._set(ws, status="running", started=now(), replans=[], pid=os.getpid())
    pl = pipeline._repair(ws, {"method": method, "mode": "live" if agents else "offline", "tool_scoring": scored, "fresh": True}, [])
    if pl["status"] == "failed":
        raise RuntimeError(pl.get("error"))
    evs = [e for e in ws.events(seen)[0] if e["stage"] in ("remedies", "verify")]
    res, v = ws.read("remedies"), ws.read("verify") or {}
    total, before = sum(p["facts"]["total"] for p in res["plans"]), len((ws.read("vulns") or {}).get("rows", []))
    tries = v.get("attempts") or []

    def result(a: dict | None) -> dict:  # a plan that changes nothing is safe and fixes nothing
        return {"verdict": a["verdict"], "fixed": a["fixed"], "new": a["new"], "why": a["why"]} if a else \
            {"verdict": "NO FIX", "fixed": 0, "new": 0, "why": "no automatic fix"}
    last = result(tries[-1] if tries else None)
    return {"repo": ws.id, "label": label, "repeat": repeat, "at": now(), "findings": total, "first": result(tries[0] if tries else None), "final": last,
            "attempts": len(tries), "before": before, "after": v.get("after_total") if tries else before,
            "tests": next((c["status"] for c in v.get("checks", []) if c["name"] == "tests"), "not-run"),
            "plans": {p["name"]: p["to_version"] or p["action"] for p in res["plans"]}, "routes": sorted(p["reasoning"]["method"] for p in res["plans"]),
            "calls": sum(e["kind"] == "agent_done" for e in evs), "skipped_calls": sum(e["kind"] == "agent_skipped" for e in evs) if agents else 0,
            "tokens": sum(e.get("tokens") or 0 for e in evs if e["kind"] == "agent_done"),
            "models": sorted({e["model"] for e in evs if e["kind"] == "agent_done" and e.get("model")}), "seconds": round(time.monotonic() - t0)}


def run(args) -> None:
    from guardian.env import load_dotenv
    load_dotenv()
    from guardian.v2.workspace import Workspace
    sources = [Workspace.load(i).dir for i in args.workspaces]
    OUT.mkdir(parents=True, exist_ok=True)
    os.environ["GUARDIAN_WORKSPACES_DIR"] = str(OUT / "ws")
    for src in sources:
        dst = OUT / "ws" / src.name
        if not dst.exists():
            copy_workspace(src, dst)
    labels = args.only or list(ARMS)
    for repeat in range(1, args.repeats + 1):  # repeat by repeat, so that a run that is stopped early is still balanced
        for src in sources:
            for label in labels:
                if repeat > 1 and not ARMS[label][1]:
                    continue  # no agent, no randomness: one run says everything
                if any(r["repo"] == src.name and r["label"] == label and r["repeat"] == repeat and not (args.retry and r["skipped_calls"]) for r in rows()):
                    continue
                try:
                    r = measure(Workspace.load(src.name), label, repeat, args.by)
                except Exception as e:  # noqa: BLE001 - a failed run is reported and tried again next time
                    print(f"{src.name} {label} #{repeat}: ERROR {type(e).__name__}: {e}", flush=True)
                    continue
                with RESULTS.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(r) + "\n")
                print(f"{src.name} {label} #{repeat}: first {r['first']['verdict']}, final {r['final']['verdict']} "
                      f"fixed {r['final']['fixed']}/{r['findings']} new {r['final']['new']} attempts {r['attempts']} calls {r['calls']} skipped {r['skipped_calls']} {r['seconds']}s", flush=True)
    table()


def table() -> None:
    last = {(r["repo"], r["label"], r["repeat"]): r for r in rows()}  # a retried run replaces the marked one
    out = ["First answer: the method's own plan, tested once. Final: after the repair loop, which is the same for every method.", ""]

    def span(xs, f="{:.0f}"):
        xs = [x for x in xs if x is not None]
        return "" if not xs else f.format(st.mean(xs)) + (f" ({f.format(min(xs))} to {f.format(max(xs))})" if max(xs) != min(xs) else "")

    def verdicts(ok, k):
        vs = [r[k]["verdict"] for r in ok]
        return ", ".join(f"{v} {vs.count(v)}" for v in dict.fromkeys(vs))

    def safe(r, k):  # nothing counts as fixed when the sandbox rejected the plan
        return 100 * (r[k]["fixed"] if r[k]["verdict"] != "FAILED" else 0) / max(r["findings"], 1)
    for repo in dict.fromkeys(k[0] for k in last):
        out += [f"## {repo}", "", "| Method | Runs counted | Left out | First answer | Final | Safely fixed at first, % | Safely fixed at the end, % | New vulnerabilities at first "
                "| Sandbox attempts | Agent calls | Tokens | Time, s |", "|" + "---|" * 12]
        for label in ARMS:
            rs = [r for (a, b, _), r in last.items() if (a, b) == (repo, label)]
            ok = [r for r in rs if not r["skipped_calls"]]
            if rs:
                cells = [label, len(ok), len(rs) - len(ok), verdicts(ok, "first"), verdicts(ok, "final"), span([safe(r, "first") for r in ok]),
                         span([safe(r, "final") for r in ok]), span([r["first"]["new"] for r in ok]), *(span([r[k] for r in ok]) for k in
                                                                                                      ("attempts", "calls", "tokens", "seconds"))]
                out.append("| " + " | ".join(map(str, cells)) + " |")
        out.append("")
    out += ["Left out: runs in which at least one agent call was skipped (quota or timeout). \"Safely fixed\" is the share of the findings of the planned packages that are "
            "gone, and 0 when the sandbox rejected the plan. PARTIAL means nothing failed but something could not be proven.", ""]
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "table.md").write_text("\n".join(out), encoding="utf-8")
    print("\n".join(out))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("workspaces", nargs="+")
    r.add_argument("--by", required=True, help="your name: you allow the sandbox trials of this evaluation")
    r.add_argument("--repeats", type=int, default=3)
    r.add_argument("--only", nargs="*", choices=list(ARMS))
    r.add_argument("--retry", action="store_true", help="repeat the runs that had skipped agent calls")
    sub.add_parser("table")
    a = ap.parse_args()
    run(a) if a.cmd == "run" else table()
