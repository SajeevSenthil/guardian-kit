"""Stage 10 - Report: what was found, what was recommended and why, what the sandbox proved, and who decided.

Page: guardian/api/static/pages/s10_report.js · Output: stages/report/ (result.json, report.json, report.md)
"""

from __future__ import annotations

import json

from ..proc import now
from ..tools import tool_version
from ..workspace import Workspace

METHOD = {"cot": "Chain of Thoughts", "tot": "Tree of Thoughts", "got": "Graph of Thoughts", "rule": "rule only", "single": "single prompt", "none": "none"}


def run_report(ws: Workspace, opts: dict) -> dict:
    from ...audit import verify as audit_verify
    from .. import runner
    m = ws.meta
    stages = []
    for s in runner.ORDER[:-1]:
        st = m.get("stages", {}).get(s, {})
        stages.append({"stage": s, "title": runner.TITLES[s], "status": st.get("status", "not_run"), "summary": st.get("summary"),
                       "seconds": st.get("seconds"), "file": f"stages/{s}/result.json" if (ws.dir / "stages" / s / "result.json").exists() else None})

    def fresh(s: str) -> dict:  # a stage that was not part of this run is reported as not run, not with old data
        return (ws.read(s) or {}) if m.get("stages", {}).get(s, {}).get("status") in ("ok", "awaiting_approval") else {}
    sb, vu, pr, ag, rm, vf = (fresh(x) for x in ("sbom", "vulns", "prioritise", "investigate", "remedies", "verify"))
    adj = {a["ref"]: a for a in ag.get("adjustments") or []}
    top = [{**{k: it[k] for k in ("rank", "title", "score", "band", "why")}, "after_agents": (adj.get(it.get("ref")) or {}).get("after")}
           for it in (pr.get("items") or [])[:10]]
    plans = [{"id": p["id"], "package": p["name"], "from": p["from_version"], "to": p["to_version"], "title": p.get("title"), "kind": p["kind"],
              "method": (p.get("reasoning") or {}).get("method"), "because": (p.get("reasoning") or {}).get("because"), "value": p.get("value"),
              "reason": p.get("reason"), "removes": len(p.get("target_pairs") or []), "decision": p["decision"]} for p in rm.get("plans") or []]
    runs = ag.get("runs") or []
    cost = rm.get("cost") or {}
    rep = {"generated": now(), "workspace": ws.id, "source": m["source"], "sha": m.get("sha"), "consent": m.get("consent"),
           "trial_authorisation": m.get("trial_authorisation"), "stages": stages, "sbom": sb.get("totals") or {}, "vulnerabilities": vu.get("counts") or {},
           "tools": {k: {"status": v.get("status"), "version": v.get("version")} for k, v in (vu.get("tools") or {}).items()}, "top_risks": top,
           "agents": {"framework": ag.get("framework"), "mode": ag.get("mode"), "answers": sum(r["status"] == "ok" for r in runs),
                      "skipped": sum(r["status"] != "ok" for r in runs), "quotes_kept": ag.get("quotes_kept"), "quotes_dropped": ag.get("quotes_dropped"),
                      "models": sorted({r["model"] for r in runs if r.get("model")} | set((rm.get("agent") or {}).get("models") or [])),
                      "tokens": (ag.get("tokens") or 0) + (cost.get("tokens") or 0)},
           "plans": plans, "joint": rm.get("joint"), "attempts": vf.get("attempts") or [],
           "verification": {k: vf.get(k) for k in ("verdict", "headline", "why_verdict", "before_total", "after_total", "checks", "adoption")}
           if vf else {"verdict": "not run"}, "remaining": len(vf.get("remaining") or []),
           "tool_versions": {t: tool_version(t) for t in ("syft", "osv-scanner", "grype", "docker")}}
    ok, msg = audit_verify(ws.dir) if (ws.dir / "audit.jsonl").exists() else (False, "no audit log")
    rep["audit"] = {"ok": ok, "detail": msg}
    out = ws.stage_dir("report")
    (out / "report.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "report.md").write_text(markdown(rep), encoding="utf-8")
    rep["files"] = {"json": ws.rel(out / "report.json"), "md": ws.rel(out / "report.md"), "audit": "audit.jsonl",
                    "sbom_cdx": (sb.get("files") or {}).get("syft_cdx"), "sbom_spdx": (sb.get("files") or {}).get("syft_spdx"), "patch": vf.get("patch")}
    ws.write("report", rep)
    return {"stages_ok": sum(1 for s in stages if s["status"] in ("ok", "awaiting_approval")), "verdict": rep["verification"].get("verdict"),
            "audit": "ok" if ok else "not ok"}


def markdown(r: dict) -> str:
    v, sev = r["verification"], r["vulnerabilities"].get("by_severity") or {}
    L = [f"# Guardian report: {r['source'].get('filename') or r['source'].get('value')}", "", f"Commit `{r['sha']}`. Generated {r['generated']}.", "",
         "## Result", "", f"**{v.get('verdict')}**" + (f": {v['headline']}. {v['why_verdict']}." if v.get("headline") else ""), ""]
    if v.get("after_total") is not None:
        L += [f"Known vulnerabilities before: {v['before_total']}. After the tested fix: {v['after_total']}.", ""]
    L += ["## Inventory and vulnerabilities", "", f"{r['sbom'].get('components', 'unknown')} components. "
          + (", ".join(f"{n} {k}" for k, n in sev.items() if n) or "No findings" if r["vulnerabilities"] else "Vulnerability scan not run") + ".", "",
          "## Top risks", ""]
    L += [f"{t['rank']}. {t['title']} ({t['band']} {t['score']}"
          + (f", {t['after_agents']['score']} after the agents" if t["after_agents"] and t["after_agents"]["score"] != t["score"] else "") + f"): {t['why']}"
          for t in r["top_risks"]]
    L += ["", "## Recommended fixes", "", "| Package | Recommendation | Reasoning | Removes | Decision |", "|---|---|---|---|---|"]
    L += [f"| {p['package']} {p['from']} | {p['title'] if p['kind'] != 'manual' else 'No automatic fix: ' + str(p['reason'])} | {METHOD.get(p['method'], p['method'])} "
          f"| {p['removes']} | {p['decision']['status']}{' by ' + p['decision']['by'] if p['decision'].get('by') else ''} |" for p in r["plans"]]
    L += ["", "## Sandbox", ""]
    for a in r["attempts"]:
        L.append(f"- Attempt {a['attempt']}: **{a['verdict']}**, {a['fixed']} of {a['total']} targeted findings gone. {a['why']}")
        if a.get("diagnosis"):
            L.append(f"  - Diagnosis: {a['diagnosis']['root_cause']}")
    L += [f"- {c['label']}: {c['status']}. {c['detail']}" for c in v.get("checks") or []] or ["Not run."]
    if v.get("adoption"):
        L += ["", f"The tested fix was {v['adoption']['decision']} by {v['adoption']['by']} on {v['adoption']['at']}."]
    L += ["", "## Evidence", "", f"Agents: {r['agents']['answers']} answers, {r['agents']['quotes_kept'] or 0} quotes confirmed and {r['agents']['quotes_dropped'] or 0} "
          f"rejected by code. Models: {', '.join(r['agents']['models']) or 'none'}.", f"Open vulnerabilities after the fix: {r['remaining']}.",
          f"Audit log: {'intact' if r['audit']['ok'] else 'NOT intact'} ({r['audit']['detail']}).", "", "## Stages", ""]
    L += [f"- {s['title']}: {s['status'].replace('_', ' ')}" + (f" ({s['seconds']} s)" if s["seconds"] else "") for s in r["stages"]]
    return "\n".join(L) + "\n"
