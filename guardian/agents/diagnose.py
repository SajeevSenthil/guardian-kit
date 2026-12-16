"""Why did the sandbox reject the fix, and which plan is responsible?

Code narrows the suspects from the failed checks and the log. The Diagnostician explains the failure and may reorder
the suspects, but it can only name plans that were in the failed set. Code then blocks that version and plans again.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..evidence import EvidenceIndex
from ..v2.edits import pulls, read_lock
from ..v2.workspace import Workspace
from . import adk_runtime, team
from .repo_tools import import_names


def excerpt(log: str, names: list[str], limit: int = 5200) -> str:
    """The lines around errors and around the changed packages: what a person would look at first."""
    lines = re.sub(r"\x1b\[[0-9;]*m", "", log).splitlines()
    rx = re.compile(r"error|fail|not ok|cannot|unexpected|is not a|expected|traceback|ERR!|" + "|".join(re.escape(n) for n in names), re.I)
    keep: set[int] = set()
    for i, ln in enumerate(lines):
        if rx.search(ln):
            keep |= set(range(max(0, i - 1), min(len(lines), i + 4)))
    out, last = [], -1
    for i in sorted(keep):
        if last >= 0 and i != last + 1:
            out.append("...")
        out.append(lines[i][:260])
        last = i
    text = "\n".join(out)
    return text if len(text) <= limit else text[: limit // 2] + "\n...\n" + text[-limit // 2:]


ERR_LINE = re.compile(r"\b(?:\w*Error|\w*Exception)\b\s*:\s*\S")
LIB = ("node_modules/", "site-packages/", "node:", "/lib/python")


def errors(log: str) -> list[dict]:
    """Every error in the log with the application line closest to it: [{message, frame}].
    Node prints the stack below the error, innermost first; Python prints it above, innermost last."""
    lines, out = log.replace("\\", "/").splitlines(), []
    for i, ln in enumerate(lines):
        if not ERR_LINE.search(ln):
            continue
        frame = None
        for x in lines[i + 1:i + 12]:
            if not re.match(r"[#\s]*at\s", x):
                break
            if not any(k in x for k in LIB):
                frame = x
                break
        if frame is None:
            frame = next((x for x in reversed(lines[max(0, i - 30):i]) if re.search(r'File "[^"]+", line \d+|^\S+\.py:\d+:', x)
                          and not any(k in x for k in LIB)), None)
        out.append({"message": ln, "frame": frame})
    return out


def suspects(result: dict, plans: list[dict], log: str, locks: dict[str, dict] | None = None) -> list[dict]:
    """Plans ranked by code: [{plan, points, why}]. locks = the resolved npm tree of the failed fix, per project folder."""
    failed = {c["name"]: c["detail"] for c in result["checks"] if c["status"] == "fail"}
    out, errs = [], errors(log)
    for p in plans:
        pts, why = 0.0, []
        names = {p["name"], *import_names(p["ecosystem"], p["name"])}
        if {"tests", "install", "lockfile"} & failed.keys():
            text = log + " ".join(failed.values())
            hits = sum(len(re.findall(rf"(?:node_modules/|site-packages/|['\"`\s(@/]){re.escape(n)}(?=['\"`\s)@/:.(]|$)", text)) for n in names)
            if hits:
                pts += min(1.5, 0.5 + hits / 4)  # a framework is in every stack trace: being mentioned often proves little
                why.append(f"the log mentions {p['name']} {hits} time(s)")
            if any(re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", e["message"], re.I) for n in names for e in errs):
                pts += 3
                why.append(f"the error message names {p['name']}")
            users = {u["file"] for u in p["usage"]["imports"]}
            near = [f for f in users if re.search(rf"{re.escape(f)}[:(\"' ]", text)]
            if near:
                direct = next((f for f in near for e in errs if e["frame"] and f in e["frame"]), None)
                pts += 2 if direct else 0.5
                why.append(f"the error was raised in {direct}, which imports it" if direct
                           else f"the failing code path goes through {near[0]}, which imports it")
            pts += 2 * p["parts"]["breaking"]
            if p["major_upgrade"]:
                why.append("it is a major version change")
            held = (p.get("facts") or {}).get("forced")
            if held and "tests" in failed:
                pts += 2.5
                why.append(f"it is forced on {held[0]['by']}, which asks for {held[0]['range']}")
        per = next((x for x in result.get("per_plan", []) if x["plan"] == p["id"]), None)
        if "targets_fixed" in failed and per and per["still_present"]:
            pts += 4
            why.append(f"{len(per['still_present'])} of its targets are still present")
        mine = {p["name"], *(m["name"] for m in p["companions"])}
        if "no_new_vulnerabilities" in failed and any(x["package"] in mine for x in result["new_vulnerabilities"]):
            pts += 4
            why.append("a version it brings in has a new advisory")
        elif "no_new_vulnerabilities" in failed and (locks or {}).get(p.get("root")):
            reach = set().union(*(pulls(locks[p["root"]], n) for n in mine))
            hit = next((x for x in result["new_vulnerabilities"] if (x["package"], x["version"]) in reach), None)
            if hit:
                pts += 3
                why.append(f"it brings in {hit['package']} {hit['version']}, which has a new advisory")
        out.append({"plan": p["id"], "points": round(pts, 2), "why": "; ".join(why) or "no direct sign"})
    return sorted(out, key=lambda x: -x["points"])


def diagnose(ws: Workspace, *, llm: bool = True, emit=None, agent=None) -> dict:
    """{root_cause, next_step, culprit: {plan, key, version, title}|None, ranked, by, status, model, reason}"""
    result, rem = ws.read("verify"), ws.read("remedies")
    ids = {p["id"] for p in result["attempts"][-1]["plans"]}
    plans = [p for p in rem["plans"] if p["id"] in ids]
    logs = [Path(ws.safe_path(t["log"])) for t in result["tests"].values()] + \
        [Path(ws.safe_path(c["log"])) for c in result["checks"] if c["name"] == "lockfile" and c["status"] == "fail" and c["log"]]
    log = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in logs if p.exists())
    short = excerpt(log, [p["name"] for p in plans])
    ranked = suspects(result, plans, short, {r: read_lock(ws.dir / "work" / "verify" / r) for r in {p.get("root") or "." for p in plans}})
    failed = [c for c in result["checks"] if c["status"] == "fail"]
    out = {"root_cause": "; ".join(f"{c['label'].lower()}: {c['detail']}" for c in failed), "next_step": "Set this plan aside and plan again",
           "by": "code", "ranked": ranked, "status": "skipped", "model": None, "reason": None, "claims": []}
    first = ranked[0]["plan"] if ranked and ranked[0]["points"] > 0 else None  # no sign at all: nobody is blamed
    if llm and plans:
        index = EvidenceIndex()
        eid = index.add_tool_output("sandbox_log", {"attempt": result["attempt"]}, short)
        payload = ("FAILED CHECKS\n" + "\n".join(f"- {c['label']}: {c['detail']}" for c in failed) + "\n\nPLANS THAT WERE APPLIED\n"
                   + "\n".join(f"- {p['id']}: {p['title']} (version change {p['facts']['jump']}; imported in "
                               f"{', '.join(sorted({u['file'] for u in p['usage']['imports']})) or 'no file'})" for p in plans)
                   + f"\n\n{eid}: sandbox log\n<log_excerpt>\n{short}\n</log_excerpt>")
        r = (agent or adk_runtime.run)(role="diagnostician", instruction=team.INSTRUCTIONS["diagnostician"], payload=payload, schema=team.Diagnosis,
                                       emit=emit, index=index)
        out.update(status=r["status"], model=r["model"], reason=r["reason"], tokens=r["tokens"], seconds=r["seconds"])
        if r["status"] == "ok":
            d = r["result"]
            named = [x for x in d["culprit_plans"] if x in ids]
            out.update(root_cause=d["root_cause"], next_step=d["next_step"], by="agent",
                       claims=[index.check_claim(c, r["model"]) for c in d["claims"]])
            pts = {x["plan"]: x["points"] for x in ranked}
            # the agent's culprit is used unless the log points clearly at another plan
            if named and pts[named[0]] >= ranked[0]["points"] - 2:
                first = named[0]
            elif named:
                out["disagreement"] = f"the agent named {named[0]}, but the log points at {first}"
    p = next((p for p in plans if p["id"] == first), None)
    out["culprit"] = {"plan": p["id"], "key": f"{p['ecosystem']}:{p['name']}", "version": p["to_version"], "title": p["title"]} if p else None
    return out
