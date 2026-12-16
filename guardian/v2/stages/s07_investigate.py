"""Stage 7 - Agent investigation: ADK agents on the top items of any ecosystem; code checks every claim.

Page: guardian/api/static/pages/s07_investigate.js · Output: stages/investigate/result.json
Order per item: Change Detective (signals) or Risk Analyst (vulnerabilities), then the Refuter reads that answer.
Agents never set a score: `apply_findings` turns checked answers into factor changes by fixed rules and re-scores.
"""

from __future__ import annotations

import concurrent.futures as cf
import re
import time

from ... import scoring
from ...agents import adk_runtime, team
from ...agents.repo_tools import RepoTools
from ...config import load as load_cfg
from ...evidence import EvidenceIndex
from ..proc import offline
from ..workspace import Workspace

DEMOTE = {"verified": "heuristic", "heuristic": "inferred", "inferred": "inferred", "unknown": "unknown"}
SELF_PRAISE = re.compile(r"(?i)\b(harmless|benign|safe|demo|example only|for testing|not malicious)\b")


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def pick_items(items: list[dict], top: int) -> list[dict]:
    """Top vulnerabilities (one per package, so one package cannot fill the list) plus the top signals."""
    vul, seen = [], set()
    for it in (i for i in items if i["kind"] == "vuln" and i.get("ref")):
        if it["component_id"] not in seen:
            seen.add(it["component_id"])
            vul.append(it)
        if len(vul) >= top:
            break
    sig = [i for i in items if i["kind"] == "signal" and i.get("ref")][:max(1, top // 2)]
    return vul + sig


def has_support(claims: list[dict]) -> bool:
    return any(c["support_checked"] and not any(SELF_PRAISE.search(q) for q in c["quotes"]) for c in claims)


def apply_findings(item: dict, analyst: dict | None, refuter: dict | None, index: EvidenceIndex) -> dict:
    """Fixed rules: checked agent answers -> factor changes -> new score computed by code."""
    factors = {r["factor"]: {"value": r["value"], "grade": r["grade"], "evidence": r["evidence"]} for r in item["factor_rows"]}
    before, notes, bonus, candidate = {"score": item["score"], "band": item["band"], "confidence": item["confidence"]}, [], 0, False
    corpus = " \n ".join(_norm(v["excerpt"]) for v in index.items.values())
    if analyst:
        quote = _norm(analyst.get("call_site_quote"))
        if analyst["app_reaches"] == "yes" and len(quote) >= 8 and quote in corpus:
            if (factors["reachability"]["value"] or 0) < 0.8:
                factors["reachability"] = scoring.factor(0.8, "inferred", f"the app uses {analyst.get('vulnerable_symbol') or 'the package'} at "
                                                         f"{analyst.get('call_site_file')}:{analyst.get('call_site_line')} (agent, quote checked)")
                notes.append("reachability raised: the call site quoted by the Risk Analyst exists")
        elif analyst["app_reaches"] == "yes":
            notes.append("reachability unchanged: the quoted call site was not found in the evidence")
        elif analyst["app_reaches"] == "no" and factors["reachability"]["grade"] == "unknown" and has_support(analyst["claims"]):
            factors["reachability"] = scoring.factor(0.2, "inferred", "no use of the vulnerable feature found in the app's source (agent, quote checked)")
            notes.append("reachability lowered: checked evidence shows no use in the app's own source")
    if refuter:
        v = refuter["verdict"]
        if v in ("downgraded", "refuted") and not has_support(refuter["claims"]):
            notes.append(f"Refuter said {v}, but no quote supports it: treated as inconclusive")
        elif v == "upheld":
            bonus = 5
            notes.append("Refuter upheld the finding: confidence +5")
        elif v == "downgraded" and refuter["weakest_factor"] in factors:
            f = factors[refuter["weakest_factor"]]
            f["grade"] = DEMOTE[f["grade"]]
            notes.append(f"Refuter weakened the evidence for {refuter['weakest_factor'].replace('_', ' ')}")
        elif v == "refuted":
            candidate = True
            notes.append("Refuter says it does not apply: marked for a human to confirm, score unchanged")
    rails = [(g["name"], "floor" if "raised" in g["effect"] else "cap", int(re.search(r"\d+", g["effect"]).group()), g["reason"])
             for g in item["guardrails"]]
    if any("raised: the call site" in n for n in notes):
        rails = [r for r in rails if r[1] != "cap"]  # a cap for "not loaded" no longer holds once a call site is proven
    s = scoring.score(factors, rails)
    return {"ref": item["ref"], "title": item["title"], "before": before,
            "after": {"score": s["score"], "band": s["band"], "confidence": min(100, s["confidence"] + bonus)},
            "notes": notes or ["no change"], "not_affected_candidate": candidate}


def run_investigate(ws: Workspace, opts: dict) -> dict:
    cfg = load_cfg()
    ok, why = adk_runtime.available()
    if offline() or opts.get("mode") == "offline":
        ok, why = False, "offline mode: no AI calls"
    top = int(opts.get("top") or 4)
    items = pick_items((ws.read("prioritise") or {"items": []})["items"], top)
    tools, deadline = RepoTools(ws), time.monotonic() + float(cfg["agents"].get("stage_budget_s", 240))
    runs, adjustments = [], []

    def one(item: dict):
        index, done = EvidenceIndex(), []

        def agent(role, payload, schema, fns):
            if not ok:
                rec = {"status": "skipped", "result": None, "reason": why, "model": None, "tokens": 0, "seconds": 0, "tool_calls": []}
            else:
                rec = adk_runtime.run(role=role, instruction=team.INSTRUCTIONS[role], payload=payload, schema=schema, tools=fns, index=index,
                                      deadline=deadline, cache=not opts.get("fresh"),
                                      emit=lambda kind, text, **f: ws.event("investigate", text, kind=f"agent_{kind}", agent=role, item=item["ref"], **f))
            if rec["status"] == "ok":
                rec["result"]["claims"] = [index.check_claim(c, rec["model"]) for c in rec["result"]["claims"]]
            done.append({"agent": role, "ref": item["ref"], "title": item["title"], **{k: v for k, v in rec.items() if k != "tool_calls"},
                         "tool_calls": [{"tool": t["tool"], "args": t["args"], "evidence_id": t["evidence_id"], "excerpt": t["result"][:400]}
                                        for t in rec["tool_calls"]]})
            return rec["result"]

        head = f"Finding {item['ref']}: {item['title']}\nScore {item['score']} ({item['band']}).\nFacts:\n{tools.get_finding(item['ref'])}\n"
        if item["kind"] == "signal":
            first = agent("change_detective", head, team.ChangeReport, [tools.get_finding, tools.read_source])
        else:
            first = agent("risk_analyst", head, team.RiskReport, [tools.get_advisory, tools.find_usage, tools.read_source, tools.dependency_path])
        told = {k: v for k, v in (first or {}).items() if k != "claims"}
        second = agent("refuter", head + f"\nThe first agent's answer (inferred, may be wrong): {told or 'not available'}", team.Refutation,
                       [tools.get_advisory, tools.find_usage, tools.read_source, tools.dependency_path] if item["kind"] == "vuln"
                       else [tools.get_finding, tools.read_source])
        adj = apply_findings(item, first if item["kind"] == "vuln" else None, second, index) if (first or second) else None
        return done, adj

    ws.event("investigate", f"{len(items)} items selected for the agents")
    with cf.ThreadPoolExecutor(int(cfg["run"].get("agent_concurrency", 4))) as ex:
        for done, adj in ex.map(one, items):
            runs += done
            if adj:
                adjustments.append(adj)

    agents = []
    for key, name, stage, what, method, use in team.TEAM:
        mine = [r for r in runs if r["agent"] == key]
        agents.append({"key": key, "name": name, "stage": stage, "what": what, "method": method, "how_code_uses_it": use,
                       "model": adk_runtime.models_for(key)[0], "ok": sum(r["status"] == "ok" for r in mine),
                       "skipped": sum(r["status"] != "ok" for r in mine), "tokens": sum(r["tokens"] or 0 for r in mine),
                       "tool_calls": sum(len(r["tool_calls"]) for r in mine)})
    claims = [c for r in runs if r["status"] == "ok" for c in r["result"]["claims"]]
    result = {"mode": "live" if ok else "skipped", "reason": None if ok else why, "framework": "Google ADK", "top": top, "agents": agents,
              "runs": runs, "adjustments": adjustments, "quotes_kept": sum(len(c["quotes"]) for c in claims),
              "quotes_dropped": sum(len(c["dropped_quotes"]) for c in claims), "tokens": sum(r["tokens"] or 0 for r in runs)}
    ws.write("investigate", result)
    return {"items": len(items), "agent_runs": sum(r["status"] == "ok" for r in runs), "skipped": sum(r["status"] != "ok" for r in runs),
            "scores_changed": sum(a["before"]["score"] != a["after"]["score"] for a in adjustments)}
