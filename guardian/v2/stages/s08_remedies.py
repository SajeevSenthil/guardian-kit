"""Stage 8 - Remedies: the reasoning engine recommends fixes; every fix becomes a hash-bound plan for a human.

Decisions are recorded ONLY through guardian/api/routes_approval.py (a human click), or by the sandbox-trial
authorisation the same human gave on the start form (`apply_trial_authorisation`). Neither changes the source repository.
Page: guardian/api/static/pages/s08_remedies.js · Output: stages/remedies/ (result.json, P-*.patch, approved_set.json)
"""

from __future__ import annotations

import hashlib
import json
import time

from ...agents import adk_runtime, team
from ...config import load as load_cfg
from ..edits import apply_edit, clone, plan_hash
from ..proc import now, offline
from ..proc import run as _run
from ..reasoning.candidates import build_problems, fact_line, weights
from ..reasoning.engine import Engine
from ..workspace import Workspace


def _plan(n: int, p: dict, c: dict, route: dict, trace_id: str | None, options: list[dict]) -> dict:
    fixed = {tuple(x) for x in c["facts"]["fixed"]}
    left = [r for r in p["rows"] if (r["component_id"], r["advisory"]) not in fixed]
    bundled = {x["component_id"] for x in p["copies"] if x["bundled"]}
    auto = c["action"] != "defer" and bool(c["edits"])
    to = c["version"]
    plan = {"id": f"P-{n:04d}", "component_id": p["component_id"], "ecosystem": p["ecosystem"], "name": p["name"], "root": p["root"],
            "from_version": p["from_version"], "from_versions": sorted({x["version"] for x in p["copies"] if x["version"]} or {p["from_version"]}),
            "to_version": to, "action": c["action"], "kind": "upgrade" if auto else "manual", "title": c["title"],
            "targets": sorted({a for _, a in fixed}) if auto else [], "target_pairs": sorted(map(list, fixed)) if auto else [],
            "unfixable": sorted({r["advisory"] for r in left}),
            "not_covered": [{"advisory": r["advisory"], "version": r["version"], "severity": r["severity"],
                             "why": "this copy is bundled inside another package; only that package can replace it" if r["component_id"] in bundled
                             else "no published fix" if not r["fixed"] else "not reached by the chosen option"} for r in left],
            "priority": {"rank": p["rank"], "score": p["score"], "band": p["band"]},
            "edits": c["edits"] if auto else [], "companions": [{k: m[k] for k in ("name", "from", "to", "jump")} for m in c.get("companions") or ()],
            "facts": c["facts"], "value": c["value"], "parts": c["parts"], "breaking_notes": c.get("breaking_notes"),
            "reasoning": {"method": route["method"], "reason": route["reason"], "trace": trace_id, "because": c.get("decided_because")},
            "options": [{"id": o["id"], "title": o["title"], "value": o["value"], "facts": fact_line(o, scores=False)} for o in options],
            "usage": p["usage"], "major_upgrade": c["facts"]["jump"] == "major", "decision": {"status": "pending"}, "patch": None,
            "patch_sha256": None, "rollback": "revert the patch or restore the previous version"}
    if not auto:
        bundled_only = all(x["bundled"] for x in p["copies"]) and p["copies"]
        plan["reason"] = (c.get("decided_because") if c.get("edits") or options[:-1] else None) or (
            "every vulnerable copy is bundled inside another package, so no version setting can replace it" if bundled_only
            else f"Guardian cannot edit the manifest that brings {p['name']} in ({p['ecosystem']}); upgrade it by hand")
    if plan["major_upgrade"] and auto:
        plan["breaking_risk"] = f"major version change to {to}: interfaces may have changed; only the tests can confirm it"
    plan["why"] = (f"Ranked #{p['rank']} ({p['band']}, {p['score']}). {c['title']} removes {len(fixed)} of {len(p['rows'])} advisories."
                   if auto else f"Ranked #{p['rank']} ({p['band']}, {p['score']}). {plan['reason']}")
    return plan


def run_remedies(ws: Workspace, opts: dict) -> dict:
    cfg = load_cfg()
    top = int(opts.get("top") or cfg.get("reasoning", {}).get("max_packages", 8))
    ok, why = adk_runtime.available()
    if offline() or opts.get("mode") == "offline":
        ok, why = False, "offline mode: rules only"
    blocked = opts.get("blocked") or []
    eng = Engine(ws, method=opts.get("method") or "adaptive", llm=ok, blocked=blocked, cache=not opts.get("fresh"),
                 tool_scoring=opts.get("tool_scoring", True),
                 emit=lambda kind, text, **f: ws.event("remedies", text, kind=kind, **f),
                 deadline=time.monotonic() + float(cfg["agents"].get("stage_budget_s", 240)))
    problems = build_problems(ws, eng.ctx, top)
    ws.event("remedies", f"{len(problems)} vulnerable packages to plan, in priority order")
    res = eng.solve(problems)
    # planning again after a failed trial: a person's "no" to exactly this fix still stands; a "yes" has to be given again
    said_no = {p["plan_hash"]: p["decision"] for p in (ws.read("remedies") or {}).get("plans", [])
               if p["decision"]["status"] in ("rejected", "deferred")} if blocked else {}
    out = ws.stage_dir("remedies")
    for old in [*out.glob("P-*.patch"), *out.glob("approved_set.json")]:
        old.unlink()
    trace_of = {k: t["id"] for t in res["traces"] for k in t["packages"]}
    plans = [_plan(n, p, res["decisions"][p["key"]], res["routes"][p["key"]], trace_of.get(p["key"]), res["options"][p["key"]])
             for n, p in enumerate(problems, 1)]
    work = clone(ws, "plan") if any(p["edits"] for p in plans) else None
    for plan in plans:
        if plan["edits"]:
            try:
                for e in plan["edits"]:
                    apply_edit(work, e)
                pb = _run(["git", "diff", "--no-color"], cwd=work).stdout.encode("utf-8")
                (out / f"{plan['id']}.patch").write_bytes(pb)
                plan["patch"], plan["patch_sha256"] = ws.rel(out / f"{plan['id']}.patch"), hashlib.sha256(pb).hexdigest()
            except Exception as e:  # noqa: BLE001 - recorded on the plan, shown to the human
                plan.update(kind="manual", reason=f"edit could not be prepared: {e}", edits=[])
            _run(["git", "checkout", "--", "."], cwd=work)
        b = next((b for b in blocked if b["key"] == f"{plan['ecosystem']}:{plan['name']}"), None)
        if b and plan["kind"] == "manual":
            plan["reason"] = (f"{plan['name']} {b['version'] or 'removal'} broke the project in the sandbox ({b['why']}) and no safe option is left: "
                              "this upgrade needs a code change")
            plan["why"] = f"Ranked #{plan['priority']['rank']}. {plan['reason']}"
        plan["plan_hash"] = plan_hash(plan)
        if blocked and plan["kind"] != "manual" and plan["plan_hash"] in said_no:
            plan["decision"] = said_no[plan["plan_hash"]]
    result = {"plans": plans, "sent": False, "approved_set": None, "traces": res["traces"], "interactions": res["interactions"],
              "joint": res["joint"], "cost": res["cost"], "blocked": blocked, "weights": weights(), "method": eng.method,
              "agent": {"mode": "live" if ok else "skipped", "reason": None if ok else why, "name": "Remediation Planner",
                        "models": sorted({c["model"] for c in eng.calls if c["model"]})},
              "note": "Agents propose and compare. Code checks every option against the registry, OSV and a dry run, and makes the choice."}
    ws.write("remedies", result)
    summary = _summary(result)
    ws.set_status("remedies", "awaiting_approval", summary=summary)
    return summary


def _summary(res: dict) -> dict:
    ps = res["plans"]
    actionable = [p for p in ps if p["kind"] != "manual"]
    return {"plans": len(ps), "actionable": len(actionable),
            "decided": sum(1 for p in actionable if p["decision"]["status"] != "pending"),
            "approved": sum(1 for p in actionable if p["decision"]["status"] == "approved")}


# ---------- human decisions: called ONLY from guardian/api/routes_approval.py ----------
def record_decision(ws: Workspace, plan_id: str, decision: str, approver: str, hash_shown: str, note: str = "") -> dict:
    res = ws.read("remedies")
    if not res:
        raise LookupError("no remedies yet")
    if res.get("sent"):
        raise PermissionError("the approved set was already sent to the sandbox; re-run remedies to change it")
    plan = next((p for p in res["plans"] if p["id"] == plan_id), None)
    if not plan:
        raise LookupError(f"no plan {plan_id}")
    if decision not in ("approve", "reject", "defer"):
        raise ValueError("decision must be approve, reject or defer")
    if not (approver or "").strip():
        raise ValueError("approver name is required")
    if plan["kind"] == "manual" and decision == "approve":
        raise ValueError("a manual plan cannot be approved: it has no edit to apply")
    if hash_shown != plan["plan_hash"] or plan_hash(plan) != plan["plan_hash"]:
        raise PermissionError("plan_hash mismatch: the plan changed since it was shown; reload and review it again")
    plan["decision"] = {"status": {"approve": "approved", "reject": "rejected", "defer": "deferred"}[decision],
                        "by": approver.strip(), "at": now(), "note": note, "plan_hash": plan["plan_hash"], "mode": "reviewed"}
    ws.write("remedies", res)
    ws.set_status("remedies", "awaiting_approval", summary=_summary(res))
    ws.audit(f"plan_{decision}", actor=approver.strip(), plan=plan_id, plan_hash=plan["plan_hash"], note=note)
    return plan


def freeze_approved(ws: Workspace) -> dict:
    res = ws.read("remedies")
    act = [p for p in res["plans"] if p["kind"] != "manual"]
    if any(p["decision"]["status"] == "pending" for p in act):
        raise ValueError("decide every plan first (approve, reject or defer)")
    appr = [p for p in act if p["decision"]["status"] == "approved"]
    if not appr:
        raise ValueError("approve at least one plan to send to the sandbox")
    return _freeze(ws, res, appr)


# ---------- one-click runs ----------
def apply_trial_authorisation(ws: Workspace) -> dict | None:
    """The person who started a one-click run allowed sandbox trials of whatever the planner recommends. Bind that
    permission to the exact plan hashes and audit it. It covers the throwaway clone only: adopting the fix is a
    separate decision after the proof (s09 record_adoption). Returns None when there is no permission or no plan."""
    auth, res = ws.meta.get("trial_authorisation"), ws.read("remedies")
    if not auth or not (auth.get("by") or "").strip() or not res or res.get("sent"):
        return None
    appr = [p for p in res["plans"] if p["kind"] != "manual" and p["decision"]["status"] == "pending"]
    if not appr:
        return None
    for p in appr:
        p["decision"] = {"status": "approved", "by": auth["by"], "at": now(), "mode": "trial-authorised", "plan_hash": p["plan_hash"],
                         "note": f"sandbox trial allowed on the start form at {auth['at']}"}
        ws.audit("plan_trial_authorised", actor=auth["by"], plan=p["id"], plan_hash=p["plan_hash"], given_at=auth["at"], scope="sandbox only")
    return _freeze(ws, res, appr)


def _freeze(ws: Workspace, res: dict, appr: list[dict]) -> dict:
    aset = {"at": now(), "plans": [{"id": p["id"], "plan_hash": p["plan_hash"], "by": p["decision"]["by"],
                                    "mode": p["decision"].get("mode", "reviewed")} for p in appr]}
    f = ws.stage_dir("remedies") / "approved_set.json"
    f.write_text(json.dumps(aset, indent=2), encoding="utf-8")
    res["sent"], res["approved_set"] = True, ws.rel(f)
    ws.write("remedies", res)
    ws.set_status("remedies", "ok", summary=_summary(res))
    ws.audit("send_to_sandbox", actor=appr[0]["decision"]["by"], plans=[p["id"] for p in appr])
    return aset


PLANNER = next(t for t in team.TEAM if t[0] == "remediation_planner")
