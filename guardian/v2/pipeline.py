"""One click: every stage in order, with the repair loop.

  intake -> inventory -> graph, vulnerabilities, signals -> priority -> agents -> remedies -> sandbox -> report
                                                                          ^                    |
                                                                          +---- diagnose <-----+  (failed: at most max_replans times)

The person who starts the run either allows sandbox trials on the start form, or the run waits for plan approvals.
Progress is written to workspace.json (`pipeline`) and events.jsonl, so every page can show partial results.
"""

from __future__ import annotations

import concurrent.futures as cf
import os

from ..agents import adk_runtime
from ..agents.diagnose import diagnose
from ..config import load as load_cfg
from . import runner
from .proc import offline
from .proc import run as _run
from .stages import s08_remedies
from .workspace import Workspace, now

STEPS = [["ingest"], ["sbom"], ["graph"], ["vulns", "signals"], ["prioritise"], ["investigate"]]


def _set(ws: Workspace, **kw) -> None:
    with ws.lock:
        ws.update(pipeline={**(ws.meta.get("pipeline") or {}), **kw})


def _stage(ws: Workspace, stage: str, opts: dict) -> dict:
    ws.event(stage, f"{runner.TITLES[stage]}: started", kind="stage", status="running")
    try:
        st = runner.run_stage(ws, stage, opts)
    except (runner.NotBuilt, runner.StageError) as e:
        ws.set_status(stage, "failed", error=str(e))
        st = ws.status(stage)
    text = st.get("error") or ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in (st.get("summary") or {}).items() if not isinstance(v, list | dict))
    ws.event(stage, f"{runner.TITLES[stage]}: {text or st['status']}", kind="stage", status=st["status"], seconds=st.get("seconds"))
    return st


def run_pipeline(ws: Workspace, opts: dict | None = None) -> dict:
    """opts: mode ("offline" = no agents), method (reasoning), fresh (ignore cached answers)."""
    opts = dict(opts or {})
    _set(ws, status="running", started=now(), finished=None, error=None, opts=opts, current=["ingest"], replans=[], waiting_for=None, pid=os.getpid())
    try:
        for step in STEPS:
            _set(ws, current=step)
            with cf.ThreadPoolExecutor(len(step)) as ex:
                done = dict(zip(step, ex.map(lambda s: _stage(ws, s, opts), step), strict=True))
            bad = [s for s, st in done.items() if st["status"] == "failed"]
            if [s for s in bad if s != "investigate"]:  # agents only add judgement: the run goes on without them
                return _finish(ws, opts, "failed", f"{runner.TITLES[bad[0]]}: {done[bad[0]].get('error')}")
        return _repair(ws, opts, [])
    except Exception as e:  # noqa: BLE001 - shown on the page
        return _finish(ws, opts, "failed", f"{type(e).__name__}: {e}"[:300])


def resume_after_approval(ws: Workspace, opts: dict | None = None) -> dict:
    """Called when a person has sent approved plans to the sandbox."""
    pl = ws.meta.get("pipeline") or {}
    opts = {**(pl.get("opts") or {}), **(opts or {})}
    _set(ws, status="running", waiting_for=None, finished=None, error=None, replans=pl.get("replans") or [], pid=os.getpid())
    try:
        return _repair(ws, opts, (ws.read("remedies") or {}).get("blocked") or [], planned=True)
    except Exception as e:  # noqa: BLE001
        return _finish(ws, opts, "failed", f"{type(e).__name__}: {e}"[:300])


def _repair(ws: Workspace, opts: dict, blocked: list[dict], planned: bool = False) -> dict:
    most = int(load_cfg().get("reasoning", {}).get("max_replans", 2))
    llm = adk_runtime.available()[0] and not offline() and opts.get("mode") != "offline"
    attempt = len(blocked) + 1
    while True:
        if not planned:
            _set(ws, current=["remedies"], attempt=attempt)
            if _stage(ws, "remedies", {**opts, "blocked": blocked})["status"] == "failed":
                return _finish(ws, opts, "failed", f"Remedies: {ws.status('remedies').get('error')}")
            if not any(p["kind"] != "manual" for p in ws.read("remedies")["plans"]):
                ws.set_status("remedies", "ok")
                ws.event("verify", "there is no automatic fix to test", kind="stage", status="skipped")
                return _finish(ws, opts, "done", None)
            if not s08_remedies.apply_trial_authorisation(ws):
                _set(ws, status="waiting", waiting_for="approval", current=["remedies"])
                ws.event("remedies", "waiting for a person to review the plans", kind="stage", status="awaiting_approval")
                return ws.meta["pipeline"]
        planned = False
        _set(ws, current=["verify"], attempt=attempt)
        if _stage(ws, "verify", {**opts, "attempt": attempt})["status"] == "failed":
            return _finish(ws, opts, "failed", f"Sandbox: {ws.status('verify').get('error')}")
        res = ws.read("verify")
        if res["verdict"] != "FAILED":
            return _finish(ws, opts, "done", None)
        d = diagnose(ws, llm=llm, emit=lambda kind, text, **f: ws.event("verify", text, kind=f"agent_{kind}", agent="diagnostician", **f))
        res["attempts"][-1]["diagnosis"] = d
        ws.write("verify", res)
        c = d["culprit"]
        ws.event("verify", f"Diagnosis: {d['root_cause']}", kind="diagnosis", culprit=c)
        if not c or attempt > most:
            ws.event("verify", "no further attempt: " + ("the limit is reached" if c else "no plan could be blamed"), kind="diagnosis")
            return _finish(ws, opts, "done", None)
        # the second failure of the same package takes it out, so that the other fixes still get their proof
        again = any(b["key"] == c["key"] for b in blocked)
        blocked = [*blocked, {"key": c["key"], "version": c["version"], "why": d["root_cause"][:300], "attempt": attempt, "all": again}]
        if attempt == most:  # the last try is not the place for another risky version: every package blamed so far stays out
            blocked = [{**b, "all": True} for b in blocked]
        _set(ws, replans=blocked)
        ws.audit("replan", attempt=attempt, blocked=f"{c['key']} {c['version']}", diagnosed_by=d["by"])
        ws.event("remedies", f"planning again without {c['key'].split(':', 1)[1]} {'' if again else c['version'] or 'removal'}".strip(), kind="replan")
        attempt += 1


def _finish(ws: Workspace, opts: dict, status: str, error: str | None) -> dict:
    _set(ws, current=["report"])
    _stage(ws, "report", opts)
    _set(ws, status=status, finished=now(), current=[], error=error)
    ws.event("report", "run finished" if status == "done" else f"run stopped: {error}", kind="pipeline", status=status)
    return ws.meta["pipeline"]


def _alive(pid: int) -> bool:
    if os.name == "nt":  # os.kill(pid, 0) would end the process on Windows
        return f'"{pid}"' in _run(["tasklist", "/FI", f"PID eq {pid}", "/FI", "IMAGENAME eq python*", "/FO", "CSV", "/NH"]).stdout
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    return True


def recover() -> int:
    """At app start: mark what was interrupted instead of showing it as running. A run of another live process is left alone."""
    n = 0
    for item in Workspace.list():
        ws = Workspace.load(item["id"])
        m = ws.meta
        pid = (m.get("pipeline") or {}).get("pid")
        if pid and pid != os.getpid() and _alive(pid):
            continue
        for s, st in (m.get("stages") or {}).items():
            if st.get("status") == "running":
                ws.set_status(s, "failed", error="interrupted: the app was closed while this stage was running")
                n += 1
        if (m.get("pipeline") or {}).get("status") == "running":
            _set(ws, status="interrupted", current=[], finished=now(), error="the app was closed during the run")
    return n
