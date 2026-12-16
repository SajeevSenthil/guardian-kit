"""Stage 9 - Sandbox verification: apply the approved plans to a fresh clone and measure what really changed.

  approval -> apply -> lockfile -> install + tests in a container (also on the unmodified code, for comparison)
  -> rescan with the same tools as stage 4 -> compare. The verdict is computed by code from these checks.
Page: guardian/api/static/pages/s09_verify.js · Output: stages/verify/ (result.json, logs, rescans, fix.patch)
"""

from __future__ import annotations

import concurrent.futures as cf
import hashlib
import json
import re
from pathlib import Path

from ...agents.repo_tools import import_names
from .. import registry, sandbox
from ..edits import apply_edit, clone, lock_name, npm_dry_run, npm_lock, plan_hash, read_lock, rmtree
from ..identity import norm_name, norm_version
from ..proc import now, offline
from ..proc import run as _run
from ..tools import find_tool
from ..workspace import Workspace
from .s04_vulns import GRYPE_DB, _osv_targets, merge, records_from_grype, records_from_osv_scanner

WHAT = {"approval": "Approved plans unchanged", "apply": "Fix applied to a fresh clone", "lockfile": "Dependency tree resolves",
        "install": "Dependencies install", "tests": "Project tests", "loads": "Upgraded packages load", "rescan": "Rescan with the same tools",
        "targets_fixed": "Targeted vulnerabilities gone", "no_new_vulnerabilities": "No new vulnerabilities"}

TOOLS = {"osv_scanner": "OSV-Scanner", "grype": "Grype", "v1_osv": "OSV API"}


def _check(name, status, detail, log=None):
    return {"name": name, "label": WHAT[name], "status": status, "detail": detail, "log": log}


def _approved(ws: Workspace) -> tuple[list[dict], dict, dict]:
    res, f = ws.read("remedies") or {}, ws.dir / "stages" / "remedies" / "approved_set.json"
    if not res.get("sent") or not f.exists():
        raise RuntimeError("no approved plans: approve plans on the Remedies page and send them to the sandbox")
    aset = json.loads(f.read_text(encoding="utf-8"))
    plans, ok, bad = {p["id"]: p for p in res["plans"]}, [], []
    for a in aset["plans"]:
        p = plans.get(a["id"])
        good = p and p["decision"]["status"] == "approved" and plan_hash(p) == a["plan_hash"] == p["plan_hash"]
        (ok if good else bad).append(p or a)
    if bad or not ok:
        return ok, res, _check("approval", "fail", f"{', '.join(b['id'] for b in bad) or 'no plan'}: changed after approval (hash mismatch)")
    trial = any(a.get("mode") == "trial-authorised" for a in aset["plans"])
    who = ", ".join(sorted({p["decision"]["by"] for p in ok}))
    return ok, res, _check("approval", "pass", f"{len(ok)} plan(s), " + (f"sandbox trial allowed by {who} on the start form" if trial else
                                                                         f"reviewed and approved by {who}") + "; hashes match")


# ---------- tests before and after ----------
def judge_tests(before: dict | None, after: dict) -> tuple[dict, dict]:
    """Compare the run with the fix to the run without it. A suite that already failed proves nothing against the fix."""
    b, n = before or {}, after["counts"]
    count = f"{n['passed']} passed, {n['failed']} failed" if n else ""
    if after["install"] in ("none", "error"):
        c = _check("install", "not-run", after["detail"])
        return c, _check("tests", "not-run", after["detail"])
    if after["install"] == "fail":
        if b.get("install") == "fail":
            why = f"the original code does not install in {after['image']} either ({b['detail']}), so this says nothing about the fix"
            return _check("install", "not-run", why), _check("tests", "not-run", why)
        return _check("install", "fail", f"with the fix, dependencies do not install: {after['detail']}"), \
            _check("tests", "not-run", "not reached: the install failed")
    inst = _check("install", "pass", f"clean install in {after['image']}, no host folder mounted")
    if after["tests"] == "none":
        return inst, _check("tests", "not-run", after["detail"])
    if after["tests"] == "ok":
        note = " (they failed before the fix)" if b.get("tests") == "fail" else " (same result before the fix)" if b.get("tests") == "ok" else ""
        return inst, _check("tests", "pass", f"{count or 'the test command succeeded'}, network off{note}")
    if b.get("tests") == "fail" or b.get("install") == "fail":
        bn = b.get("counts")
        if n and bn and n["passed"] < bn["passed"]:
            return inst, _check("tests", "fail", f"{count}; before the fix {bn['passed']} passed: the fix breaks {bn['passed'] - n['passed']} more")
        return inst, _check("tests", "not-run", f"inconclusive: the suite already fails without the fix ({b.get('detail') or 'see log'})"
                            + (f"; with it: {count}" if count else ""))
    return inst, _check("tests", "fail", (f"{count}: " if count else "") + after["detail"]
                        + (" (all tests passed before the fix)" if b.get("tests") == "ok" else ""))


def container_checks(ws: Workspace, work: Path, approved: list[dict], legacy: bool, out: Path, say) -> tuple[list[dict], dict]:
    exe, why = (None, "offline mode: containers were not started") if offline() else sandbox.docker()
    roots = list(dict.fromkeys(p["root"] for p in approved))
    if not any(sandbox.test_plan(work / r) for r in roots) or sandbox.test_plan(work / roots[0]) is None:
        roots = ["."]
    if not exe:
        return [_check("install", "not-run", why), _check("tests", "not-run", why)], {}
    checks, info = {}, {}
    head = _run(["git", "rev-parse", "HEAD"], cwd=ws.src).stdout.strip()
    base_dir = None
    for r in roots[:2]:
        tag = "" if r == "." else "-" + re.sub(r"\W+", "-", r)
        load = [(p["ecosystem"], import_names(p["ecosystem"], p["name"])[0]) for p in approved
                if p["root"] == r and p["action"] != "remove" and p["usage"]["n_imports"]][:8]
        cache = out / f"baseline{tag}.json"
        old = json.loads(cache.read_text(encoding="utf-8")) if cache.exists() else {}
        with cf.ThreadPoolExecutor(2) as ex:
            f2 = ex.submit(sandbox.run_tests, exe, work / r, out / f"tests{tag}.log", legacy=legacy, load=load, say=lambda s: say(f"with the fix: {s}"))
            if old.get("head") == head and old["run"]["install"] != "error":
                before = old["run"]
                say("the result without the fix is reused from the last attempt")
            else:
                base_dir = base_dir or clone(ws, "baseline")
                before = sandbox.run_tests(exe, base_dir / r, out / f"baseline{tag}.log", say=lambda s: say(f"without the fix: {s}"))
                if before["install"] == "fail" and "ERESOLVE" in before["detail"]:
                    before = sandbox.run_tests(exe, base_dir / r, out / f"baseline{tag}.log", legacy=True,
                                               say=lambda s: say(f"without the fix, ignoring peer conflicts: {s}"))
                cache.write_text(json.dumps({"head": head, "run": before}), encoding="utf-8")
            after = f2.result()
        info[r] = {"before": before, "after": after, "log": ws.rel(out / f"tests{tag}.log"),
                   "baseline_log": ws.rel(out / f"baseline{tag}.log") if (out / f"baseline{tag}.log").exists() else None}
        worst = ["pass", "warn", "not-run", "fail"]
        for c in judge_tests(before, after):
            c["log"] = info[r]["log"]
            c["detail"] = (f"{r}: " if len(roots) > 1 else "") + c["detail"]
            if c["name"] not in checks or worst.index(c["status"]) > worst.index(checks[c["name"]]["status"]):
                checks[c["name"]] = c
        if after["loads"]:
            bad = [k for k, v in after["loads"].items() if not v]
            checks["loads"] = _check("loads", "warn" if bad else "pass", f"cannot be loaded on their own: {', '.join(bad)}" if bad else
                                     f"{', '.join(after['loads'])} load without an error", info[r]["log"])
    return list(checks.values()), info


# ---------- rescan ----------
def rescan(ws: Workspace, work: Path, out: Path) -> tuple[list[dict], dict]:
    records, tools = [], {}
    targets = _osv_targets(ws.read("ingest") or {})
    exe = find_tool("osv-scanner")
    if exe and targets and not offline():
        cmd = [exe, "scan", "source", "--format", "json"]
        for _, f in targets:
            cmd += ["-L", (f"requirements.txt:{f}" if Path(f).name.startswith("requirements") else f)]
        r = _run(cmd, cwd=work)
        if r.returncode in (0, 1) and r.stdout.strip():
            (out / "rescan-osv-scanner.json").write_text(r.stdout, encoding="utf-8")
            records += records_from_osv_scanner(json.loads(r.stdout))
            tools["osv_scanner"] = "ran"
        else:
            tools["osv_scanner"] = f"failed (exit {r.returncode})"
    else:
        tools["osv_scanner"] = "not-run"
    syft, grype = find_tool("syft"), find_tool("grype")
    if syft and grype:
        sb = out / "rescan-syft.cdx.json"
        _run([syft, "scan", f"dir:{work}", "-q", "-o", f"cyclonedx-json={sb}", "--exclude", "./**/node_modules/**", "--exclude", "./**/.git/**"],
             env={"SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES": "true", "SYFT_CHECK_FOR_APP_UPDATE": "false"})
        r = _run([grype, f"sbom:{sb}", "-o", "json", "-q"], env={"GRYPE_DB_CACHE_DIR": str(GRYPE_DB), "GRYPE_CHECK_FOR_APP_UPDATE": "false",
                                                                "GRYPE_DB_AUTO_UPDATE": "false"})
        if r.returncode in (0, 1) and r.stdout.strip():
            (out / "rescan-grype.json").write_text(r.stdout, encoding="utf-8")
            records += records_from_grype(json.loads(r.stdout))
            tools["grype"] = "ran"
        else:
            tools["grype"] = f"failed (exit {r.returncode})"
    else:
        tools["grype"] = "not-run"
    if ((ws.read("vulns") or {}).get("tools", {}).get("v1_osv") or {}).get("status") == "ran":  # the third source of stage 4
        pairs = [(lock_name(k), e["version"]) for k, e in read_lock(work).items() if e.get("version")]
        adv = registry.advisories_many("npm", pairs) if pairs else None
        tools["v1_osv"] = "ran" if adv is not None else "not-run"
        for (n, v), ids in (adv or {}).items():
            records += [{"tool": "v1_osv", "purl": f"pkg:npm/{n}@{v}", "name": n, "version": v, "ecosystem": "npm", "ids": {i}, "summary": "",
                         "vectors": [], "label": None, "score_hint": None, "fixed": [], "file": "package-lock.json", "refs": []} for i in ids]
    return records, tools


def compare(before: list[dict], records: list[dict], tools: dict, approved: list[dict], tools_before: dict) -> dict:
    """Before/after by package and alias. A target is 'gone' only when a tool that reported it looked again."""
    def key(x):
        return x["ecosystem"], norm_name(x["ecosystem"], x["name"] or "")

    def ver(x):
        return norm_version(x["ecosystem"], x["version"])
    ran = {t for t, s in tools.items() if s == "ran"}
    pairs = {tuple(t) for p in approved for t in p["target_pairs"]}
    ids_before: dict = {}
    for b in before:
        ids_before.setdefault(key(b), set()).update({b["advisory"], *b["aliases"]})
    by_pkg: dict = {}
    for r in records:
        by_pkg.setdefault(key(r), []).append(r)
    per_plan = []
    for p in approved:
        gone, still, unknown = [], [], []
        for cid, adv in p["target_pairs"]:
            row = next((b for b in before if b["component_id"] == cid and b["advisory"] == adv), None)
            if not row:
                continue
            ids = {adv, *row["aliases"]}
            # copies that were vulnerable before and that no plan touches are reported as remaining, not as a failed fix
            others = {ver(b) for b in before if key(b) == key(row) and ids & {b["advisory"], *b["aliases"]}
                      and (b["component_id"], b["advisory"]) not in pairs}
            label = {"advisory": adv, "version": row["version"], "severity": row["severity"]}
            if any(r["ids"] & ids and ver(r) not in others for r in by_pkg.get(key(row), [])):
                still.append(label)
            elif not {t for t, v in row["reported_by"].items() if v is True} & ran and row["reported_by"]:
                unknown.append(label)
            else:
                gone.append(label)
        per_plan.append({"plan": p["id"], "package": p["name"], "title": p.get("title"), "from": p["from_version"], "to": p["to_version"] or "removed",
                         "targets": len(p["target_pairs"]), "gone": gone, "still_present": still, "unknown": unknown})
    rows = merge(records, [], {t: {"status": "ran"} for t in ran})
    comparable = {t for t in ran if (tools_before.get(t) or {}).get("status") == "ran"}
    new = [{"package": r["name"], "version": r["version"], "ids": sorted({r["advisory"], *r["aliases"]}), "severity": r["severity"],
            "tool": ", ".join(t for t, v in r["reported_by"].items() if v is True)}
           for r in rows if not ({r["advisory"], *r["aliases"]} & ids_before.get(key(r), set())) and {t for t, v in r["reported_by"].items() if v is True} & comparable]
    remaining = [{"name": r["name"], "version": r["version"], "advisory": r["advisory"], "severity": r["severity"], "fixed": r["fixed"][:3]}
                 for r in rows if {r["advisory"], *r["aliases"]} & ids_before.get(key(r), set())]
    sev = {}
    for r in rows:
        sev[r["severity"]] = sev.get(r["severity"], 0) + 1
    return {"per_plan": per_plan, "new": new, "remaining": remaining, "after_total": len(rows), "after_by_severity": sev}


def sbom_diff(ws: Workspace, out: Path) -> dict | None:
    def comps(p: Path):
        if not p.exists():
            return None
        got: dict = {}
        for c in json.loads(p.read_text(encoding="utf-8")).get("components") or []:
            if c.get("purl"):
                got.setdefault(re.sub(r"@[^@/]*$", "", c["purl"].split("?")[0]), set()).add(c.get("version"))
        return got
    a, b = comps(ws.dir / "stages" / "sbom" / "syft.cdx.json"), comps(out / "rescan-syft.cdx.json")
    if a is None or b is None:
        return None

    def show(s):
        return ", ".join(sorted(x or "?" for x in s))
    changed = [{"name": k.split("/", 1)[-1], "before": show(a[k]), "after": show(b[k])} for k in sorted(a.keys() & b.keys()) if a[k] != b[k]]
    return {"changed": changed, "added": [{"name": k.split("/", 1)[-1], "after": show(b[k])} for k in sorted(b.keys() - a.keys())],
            "removed": [{"name": k.split("/", 1)[-1], "before": show(a[k])} for k in sorted(a.keys() - b.keys())]}


# ---------- stage ----------
def run_verify(ws: Workspace, opts: dict) -> dict:
    approved, res, gate = _approved(ws)
    out, before = ws.stage_dir("verify"), (ws.read("vulns") or {}).get("rows", [])
    attempt = int(opts.get("attempt") or 1)
    history = (ws.read("verify") or {}).get("attempts", []) if attempt > 1 else []
    checks: list[dict] = []

    def add(*cs):
        for c in cs:
            checks.append(c)
            ws.event("verify", f"{c['label']}: {c['detail']}", kind="check", check=c["name"], status=c["status"])

    def say(text):
        ws.event("verify", text)
    say(f"attempt {attempt}: {len(approved)} plan(s) on a fresh clone")
    add(gate)
    tests, cmp_, tools, diff = {}, None, {}, None
    work = clone(ws, "verify")
    try:
        if gate["status"] == "fail":
            raise RuntimeError("nothing was applied: the approval check failed")
        for p in approved:
            for e in p["edits"]:
                apply_edit(work, e)
        stat = _run(["git", "diff", "--shortstat"], cwd=work).stdout.strip()
        add(_check("apply", "pass", stat or "no change"))
    except Exception as e:  # noqa: BLE001 - a failed edit is a failed check
        add(_check("apply", "fail", str(e)))
    if checks[-1]["status"] == "pass":
        legacy = False
        npm_roots = sorted({p["root"] for p in approved if p["ecosystem"] == "npm"})
        if npm_roots and not offline():
            for r in npm_roots:
                names = {n for p in approved if p["root"] == r for n in [p["name"], *(m["name"] for m in p["companions"])]}
                had = (work / r / "package-lock.json").exists()
                got = npm_lock(work / r, names)
                (out / "npm-lock.log").write_text(got["log"], encoding="utf-8")
                legacy = legacy or got["legacy"]
                base_legacy = bool(got["legacy"]) and _base_needs_legacy(ws, r)
                add(_check("lockfile", "not-run" if got["ok"] is None else "fail" if not got["ok"] else "warn" if got["legacy"] and not base_legacy else "pass",
                           "npm is not installed" if got["ok"] is None else f"npm cannot resolve the new versions: {got['conflict']}" if not got["ok"]
                           else f"resolved only by ignoring a peer conflict: {got['conflict']}" if got["legacy"] and not base_legacy
                           else "package-lock.json updated without running any code" + (" (the project already needed --legacy-peer-deps)" if base_legacy else ""),
                           ws.rel(out / "npm-lock.log")))
                if not had:
                    say("the project had no package-lock.json; one was created for the test only")
        elif npm_roots:
            add(_check("lockfile", "not-run", "offline mode: npm was not asked to resolve the versions"))
        else:
            add(_check("lockfile", "pass", "exact pins in requirements files: nothing to regenerate"))
        _run(["git", "add", "-A"], cwd=work)
        (out / "fix.patch").write_text(_run(["git", "diff", "--cached", "--no-color"], cwd=work).stdout, encoding="utf-8", newline="\n")
        if checks[-1]["status"] != "fail":
            got, tests = container_checks(ws, work, approved, legacy, out, say)
            add(*got)
            say("scanning the fixed clone with the same tools")
            records, tools = rescan(ws, work, out)
            ran = [t for t, s in tools.items() if s == "ran"]
            lost = [t for t, v in ((ws.read("vulns") or {}).get("tools") or {}).items() if v.get("status") == "ran" and t not in ran]
            add(_check("rescan", "not-run" if not ran else "warn" if lost and not offline() else "pass",
                       f"ran: {', '.join(TOOLS[t] for t in ran) or 'none'}" + (f"; did not run again: {', '.join(TOOLS[t] for t in lost)}" if lost else "")))
            if ran:
                cmp_ = compare(before, records, tools, approved, (ws.read("vulns") or {}).get("tools") or {})
                n = {k: sum(len(x[k]) for x in cmp_["per_plan"]) for k in ("gone", "still_present", "unknown")}
                total = sum(n.values())
                add(_check("targets_fixed", "fail" if n["still_present"] or not total else "not-run" if n["unknown"] else "pass",
                           f"{n['gone']} of {total} targeted findings are gone" + (f", {n['still_present']} remain" if n["still_present"] else "")
                           + (f", {n['unknown']} could not be rechecked" if n["unknown"] else "")),
                    _check("no_new_vulnerabilities", "fail" if cmp_["new"] else "pass",
                           "; ".join(f"{x['package']} {x['version']}: {x['ids'][0]}" for x in cmp_["new"][:5]) or "none in any package"))
                diff = sbom_diff(ws, out)
            else:
                add(_check("targets_fixed", "not-run", "no scanner ran on the fixed clone, so nothing can be called fixed"))
    for name in ("tests", "targets_fixed"):  # a check that was never reached is shown, not hidden
        if not any(c["name"] == name for c in checks):
            add(_check(name, "not-run", "not reached: an earlier check failed"))
    st = {s: [c["label"].lower() for c in checks if c["status"] == s] for s in ("fail", "not-run", "warn")}
    verdict = "FAILED" if st["fail"] else "PARTIAL" if st["not-run"] or st["warn"] else "VERIFIED"
    fixed = sum(len(x["gone"]) for x in cmp_["per_plan"]) if cmp_ else 0
    total = sum(x["targets"] for x in cmp_["per_plan"]) if cmp_ else sum(len(p["target_pairs"]) for p in approved)
    new, rem = (cmp_["new"], cmp_["remaining"]) if cmp_ else ([], [])
    why = {"VERIFIED": "every check passed, including the project's own tests in an isolated container",
           "PARTIAL": "nothing failed, but not everything could be proven: " + ", ".join(st["not-run"] + st["warn"]),
           "FAILED": "failed: " + ", ".join(st["fail"])}[verdict]
    tstat = next(c["status"] for c in checks if c["name"] == "tests")
    patch = out / "fix.patch"
    result = {"verdict": verdict, "attempt": attempt, "checks": checks, "per_plan": cmp_["per_plan"] if cmp_ else [], "new_vulnerabilities": new,
              "remaining": rem, "tests": tests, "tools": tools, "sbom_diff": diff, "approved_set": res.get("approved_set"),
              "before_total": len(before), "after_total": cmp_["after_total"] if cmp_ else None,
              "after_by_severity": cmp_["after_by_severity"] if cmp_ else None,
              "headline": f"{fixed} of {total} targeted findings fixed · {len(new)} new · tests {tstat.replace('-', ' ')}", "why_verdict": why,
              "patch": ws.rel(patch) if patch.exists() else None,
              "patch_sha256": hashlib.sha256(patch.read_bytes()).hexdigest() if patch.exists() else None, "adoption": None,
              "attempts": [*history, {"attempt": attempt, "at": now(), "verdict": verdict, "fixed": fixed, "total": total, "new": len(new), "why": why,
                                      "plans": [{"id": p["id"], "title": p.get("title") or p["name"]} for p in approved],
                                      "checks": {c["name"]: c["status"] for c in checks}}]}
    ws.write("verify", result)
    ws.audit("verify", verdict=verdict, attempt=attempt, fixed=fixed, total=total, new=len(new), patch_sha256=result["patch_sha256"])
    say(f"{verdict}: {result['headline']}")
    rmtree(ws.dir / "work" / "baseline")
    return {"verdict": verdict, "fixed": f"{fixed}/{total}", "new": len(new), "tests": tstat, "attempts": attempt}


def _base_needs_legacy(ws: Workspace, root: str) -> bool:
    return bool(npm_dry_run(ws, root, [], set())["legacy"])


def record_adoption(ws: Workspace, decision: str, by: str, patch_sha256: str, note: str = "") -> dict:
    """The human decision on the proven fix. Called ONLY from guardian/api/routes_approval.py. Guardian still does not
    change the repository: accepting releases the patch for the person to apply."""
    res = ws.read("verify")
    if not res or not res.get("patch_sha256"):
        raise LookupError("there is no tested fix yet")
    if decision not in ("accept", "reject"):
        raise ValueError("decision must be accept or reject")
    if not (by or "").strip():
        raise ValueError("your name is required")
    if patch_sha256 != res["patch_sha256"]:
        raise PermissionError("the tested fix changed since it was shown; reload the page")
    if decision == "accept" and res["verdict"] == "FAILED":
        raise PermissionError("a fix that failed the sandbox cannot be accepted")
    res["adoption"] = {"decision": f"{decision}ed", "by": by.strip(), "at": now(), "note": note, "patch_sha256": patch_sha256, "verdict": res["verdict"]}
    ws.write("verify", res)
    ws.audit(f"fix_{decision}ed", actor=by.strip(), patch_sha256=patch_sha256, verdict=res["verdict"], note=note)
    return res["adoption"]
