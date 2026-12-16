"""Sandbox verdicts, the repair loop, the diagnosis, agent rules, live events and the local-app security checks."""

from __future__ import annotations

import json
import threading

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel

from guardian.agents import adk_runtime, diagnose
from guardian.agents.repo_tools import RepoTools, Usage
from guardian.evidence import EvidenceIndex
from guardian.v2 import pipeline, runner, sandbox
from guardian.v2.stages import s07_investigate, s08_remedies, s09_verify
from guardian.v2.workspace import Workspace


@pytest.fixture()
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("GUARDIAN_WORKSPACES_DIR", str(tmp_path / "ws"))
    monkeypatch.setenv("GUARDIAN_OFFLINE", "1")
    w = Workspace.create("path", str(tmp_path), None, "tester")
    w.src.mkdir()
    return w


# ---------- tests before and after the fix ----------
def run(install="ok", tests="ok", passed=3, failed=0, detail=""):
    return {"install": install, "tests": tests, "counts": {"passed": passed, "failed": failed} if tests in ("ok", "fail") else None, "detail": detail,
            "image": "img", "seconds": 1, "loads": {}, "network_off": True}


@pytest.mark.parametrize(("before", "after", "want"), [
    (run(), run(), ("pass", "pass")),
    (run(), run(tests="fail", passed=2, failed=1), ("pass", "fail")),
    (run(tests="fail", passed=2, failed=1), run(tests="fail", passed=2, failed=1), ("pass", "not-run")),  # it failed already: proves nothing
    (run(tests="fail", passed=2, failed=1), run(tests="fail", passed=1, failed=2), ("pass", "fail")),     # the fix makes it worse
    (run(install="fail"), run(install="fail"), ("not-run", "not-run")),
    (run(), run(install="fail"), ("fail", "not-run")),
    (run(), run(tests="none"), ("pass", "not-run")),
    (run(), run(install="error"), ("not-run", "not-run")),
])
def test_tests_are_judged_against_the_original_code(before, after, want):
    inst, tests = s09_verify.judge_tests(before, after)
    assert (inst["status"], tests["status"]) == want


def row(name, ver, adv, aliases=(), by=("grype",)):
    return {"component_id": f"pkg:npm/{name}@{ver}", "ecosystem": "npm", "name": name, "version": ver, "advisory": adv, "aliases": list(aliases),
            "severity": "high", "reported_by": {t: True for t in by}}


def rec(name, ver, *ids, tool="grype"):
    return {"tool": tool, "purl": f"pkg:npm/{name}@{ver}", "name": name, "version": ver, "ecosystem": "npm", "ids": set(ids), "summary": "", "vectors": [],
            "label": "high", "score_hint": None, "fixed": [], "file": "l", "refs": []}


def cmp_(before, after, tools=None, pairs=(("pkg:npm/a@1.0.0", "G1"),)):
    tools = tools or {"grype": "ran"}
    plan = {"id": "P-1", "name": "a", "from_version": "1.0.0", "to_version": "1.1.0", "target_pairs": [list(p) for p in pairs]}
    return s09_verify.compare(before, after, tools, [plan], {"grype": {"status": "ran"}, "osv_scanner": {"status": "ran"}})


def test_compare_gone_still_there_and_new():
    before = [row("a", "1.0.0", "G1", ["CVE-1"])]
    assert len(cmp_(before, [])["per_plan"][0]["gone"]) == 1
    assert len(cmp_(before, [rec("a", "1.1.0", "CVE-1")])["per_plan"][0]["still_present"]) == 1  # matched by alias in the new version
    new = cmp_(before, [rec("b", "2.0.0", "G7")])["new"]  # a new advisory in any package counts, not only in the upgraded one
    assert [(x["package"], x["ids"]) for x in new] == [("b", ["G7"])]


def test_compare_other_untouched_copy_is_open_but_not_a_failed_fix():
    before = [row("a", "1.0.0", "G1"), row("a", "0.9.0", "G1")]
    r = cmp_(before, [rec("a", "0.9.0", "G1")])
    assert len(r["per_plan"][0]["gone"]) == 1 and [(x["name"], x["version"]) for x in r["remaining"]] == [("a", "0.9.0")]


def test_compare_is_unknown_when_the_tool_that_reported_it_did_not_run_again():
    r = cmp_([row("a", "1.0.0", "G1", by=("osv_scanner",))], [], tools={"grype": "ran", "osv_scanner": "failed (exit 1)"})
    assert len(r["per_plan"][0]["unknown"]) == 1 and not r["per_plan"][0]["gone"]


# ---------- container ----------
def test_container_is_isolated():
    cmd = sandbox.Box.create_cmd("docker", "img", "n")
    assert not {"-v", "--volume", "--mount", "-e", "--env", "--env-file", "--privileged", "--network"} & set(cmd)
    assert "no-new-privileges" in cmd and "--memory" in cmd and "--pids-limit" in cmd


def test_tests_do_not_run_when_the_network_cannot_be_cut(tmp_path, monkeypatch):
    (tmp_path / "package.json").write_text('{"scripts": {"test": "mocha"}}', encoding="utf-8")
    ran = []

    class Box:
        def __init__(self, *a): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def cut_network(self): return False
        def sh(self, script, timeout):
            ran.append(script)
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
    monkeypatch.setattr(sandbox, "Box", Box)
    r = sandbox.run_tests("docker", tmp_path, tmp_path / "log", load=[("npm", "x")])
    assert r["network_off"] is False and r["tests"] == "none" and not any("npm test" in s or "import(" in s for s in ran)


def test_project_detection(tmp_path):
    (tmp_path / "package.json").write_text('{"scripts": {"test": "echo \\"Error: no test specified\\" && exit 1"}}', encoding="utf-8")
    assert sandbox.test_plan(tmp_path)["test"] is None
    (tmp_path / "package.json").write_text('{"scripts": {"test": "mocha"}}', encoding="utf-8")
    assert sandbox.test_plan(tmp_path)["test"] == "npm test" and "--legacy-peer-deps" in sandbox.test_plan(tmp_path, legacy=True)["install"]


@pytest.mark.parametrize(("text", "want"), [("4 passed, 1 failed in 2s", (4, 1)), ("  12 passing (1s)\n  2 failing", (12, 2)), ("# pass 4\n# fail 0", (4, 0)),
                                            ("Tests:  1 failed, 7 passed, 8 total", (7, 1)), ("hello", None)])
def test_counts(text, want):
    c = sandbox.counts(text)
    assert (c and (c["passed"], c["failed"])) == want


# ---------- repair loop ----------
def fake_stages(monkeypatch, verdicts, plans=("a", "b")):
    calls = []

    def remedies(ws, opts):
        blocked = {b["key"] for b in opts.get("blocked") or []}
        calls.append(("remedies", sorted(blocked)))
        ps = []
        for i, n in enumerate(plans, 1):
            p = {"id": f"P-{i}", "name": n, "ecosystem": "npm", "to_version": "2", "title": f"Upgrade {n}", "edits": [], "kind": "manual" if f"npm:{n}" in blocked else "upgrade",
                 "decision": {"status": "pending"}}
            ps.append({**p, "plan_hash": s08_remedies.plan_hash(p)})
        ws.write("remedies", {"plans": ps, "sent": False, "blocked": opts.get("blocked") or []})
        ws.set_status("remedies", "awaiting_approval", summary={})
        return {}

    def verify(ws, opts):
        n = opts["attempt"]
        calls.append(("verify", n))
        old = (ws.read("verify") or {}).get("attempts", []) if n > 1 else []
        ws.write("verify", {"verdict": verdicts[n - 1], "attempts": [*old, {"attempt": n}]})
        return {"verdict": verdicts[n - 1]}
    fns = {"remedies": remedies, "verify": verify}
    monkeypatch.setattr(runner, "resolve", lambda s: fns.get(s, lambda ws, o: {}))
    monkeypatch.setattr(pipeline, "diagnose", lambda ws, **k: {"root_cause": "x", "by": "code", "culprit": {
        "key": f"npm:{plans[len(ws.read('remedies')['blocked'])]}", "version": "2"} if len(ws.read("remedies")["blocked"]) < len(plans) else None})
    return calls


def test_failed_attempt_is_diagnosed_and_planned_again(ws, monkeypatch):
    calls = fake_stages(monkeypatch, ["FAILED", "VERIFIED"])
    ws.update(trial_authorisation={"by": "alice", "at": "now"})
    r = pipeline.run_pipeline(ws, {"mode": "offline"})
    assert r["status"] == "done" and calls == [("remedies", []), ("verify", 1), ("remedies", ["npm:a"]), ("verify", 2)]
    log = (ws.dir / "audit.jsonl").read_text(encoding="utf-8")
    assert log.count("plan_trial_authorised") == 3 and "alice" in log and "replan" in log


def test_repair_loop_has_a_limit(ws, monkeypatch):
    calls = fake_stages(monkeypatch, ["FAILED"] * 9, plans=tuple("abcdefgh"))
    ws.update(trial_authorisation={"by": "alice", "at": "now"})
    pipeline.run_pipeline(ws, {"mode": "offline"})
    assert [c for c in calls if c[0] == "verify"] == [("verify", 1), ("verify", 2), ("verify", 3)]


def test_without_permission_the_run_waits_for_a_person(ws, monkeypatch):
    calls = fake_stages(monkeypatch, ["VERIFIED"])
    r = pipeline.run_pipeline(ws, {"mode": "offline"})
    assert r["status"] == "waiting" and not any(c[0] == "verify" for c in calls)
    assert s08_remedies.apply_trial_authorisation(ws) is None


def test_agents_failing_does_not_stop_the_run_but_a_scanner_failure_does(ws, monkeypatch):
    fake_stages(monkeypatch, ["VERIFIED"])
    good = runner.resolve

    def boom(ws, o):
        raise RuntimeError("no")
    monkeypatch.setattr(runner, "resolve", lambda s: boom if s == "investigate" else good(s))
    ws.update(trial_authorisation={"by": "a", "at": "now"})
    assert pipeline.run_pipeline(ws, {"mode": "offline"})["status"] == "done"
    monkeypatch.setattr(runner, "resolve", lambda s: boom if s == "vulns" else good(s))
    r = pipeline.run_pipeline(ws, {"mode": "offline"})
    assert r["status"] == "failed" and "no" in r["error"]


def test_interrupted_run_is_not_shown_as_running(ws):
    ws.set_status("vulns", "running")
    ws.update(pipeline={"status": "running"})
    assert pipeline.recover() == 1
    assert ws.status("vulns")["status"] == "failed" and ws.meta["pipeline"]["status"] == "interrupted"


def test_run_of_another_live_process_is_left_alone(ws, monkeypatch):
    ws.set_status("verify", "running")
    ws.update(pipeline={"status": "running", "pid": 4242})
    monkeypatch.setattr(pipeline, "_alive", lambda pid: True)
    assert pipeline.recover() == 0 and ws.status("verify")["status"] == "running"
    monkeypatch.setattr(pipeline, "_alive", lambda pid: False)
    assert pipeline.recover() == 1


def test_process_check():
    import os
    assert pipeline._alive(os.getpid()) is True and pipeline._alive(99999999) is False


def test_second_failure_takes_the_package_out(ws, monkeypatch):
    fake_stages(monkeypatch, ["FAILED", "FAILED", "VERIFIED"])
    seen = []
    monkeypatch.setattr(pipeline, "diagnose", lambda ws, **k: {"root_cause": "x", "by": "code", "culprit": {"key": "npm:a", "version": "2"}})
    real = runner.resolve("remedies")
    monkeypatch.setattr(runner, "resolve", lambda s, f=runner.resolve: (lambda w, o: (seen.append([b["all"] for b in o.get("blocked") or []]), real(w, o))[1])
                        if s == "remedies" else f(s))
    ws.update(trial_authorisation={"by": "alice", "at": "now"})
    pipeline.run_pipeline(ws, {"mode": "offline"})
    assert seen == [[], [False], [True, True]]


def test_diagnosis_ranks_by_log_and_ignores_unknown_plans(ws, monkeypatch):
    log = ws.stage_dir("verify") / "tests.log"
    log.write_text("not ok 4 - notes\n  TypeError: markup is not a function\n    at toHtml (src/notes.js:4:3)\n", encoding="utf-8")

    def plan(i, n, f, brk):
        return {"id": f"P-{i}", "name": n, "ecosystem": "npm", "title": f"Upgrade {n}", "to_version": "2", "companions": [], "major_upgrade": brk > .5,
                "parts": {"breaking": brk}, "usage": {"imports": [{"file": f}]}, "facts": {"jump": "major"}}
    ws.write("remedies", {"plans": [plan(1, "other", "src/app.js", .7), plan(2, "markup", "src/notes.js", .7)]})
    ws.write("verify", {"attempt": 1, "attempts": [{"plans": [{"id": "P-1"}, {"id": "P-2"}]}], "tests": {".": {"log": "stages/verify/tests.log"}},
                        "checks": [{"name": "tests", "label": "Project tests", "status": "fail", "detail": "1 failed", "log": None}], "per_plan": [], "new_vulnerabilities": []})
    assert diagnose.diagnose(ws, llm=False)["culprit"]["key"] == "npm:markup"

    def agent(**k):
        return {"status": "ok", "model": "m", "reason": None, "tokens": 1, "seconds": 1, "result": {
            "root_cause": "r", "failing_check": "tests", "culprit_plans": ["P-99", "P-1"], "next_step": "n", "claims": []}}
    d = diagnose.diagnose(ws, agent=agent)
    assert d["culprit"]["key"] == "npm:markup" and "log points at" in d["disagreement"]  # the log is stronger than the agent


NODE_LOG = """not ok 4 - text is rendered
  error: '500 == 201'
# TypeError: markup is not a function
#     at exports.toHtml (/app/src/notes.js:4:28)
#     at /app/src/app.js:26:34
""" + "#     at Layer.handle (/app/node_modules/webframe/lib/layer.js:95:5)\n" * 9
PY_LOG = """Traceback (most recent call last):
  File "/usr/lib/python3.12/site-packages/webframe/app.py", line 1, in call
  File "/app/src/app.js", line 9, in view
  File "/app/src/notes.js", line 4, in to_html
  File "/usr/lib/python3.12/site-packages/markup/core.py", line 7, in parse
AttributeError: module 'markup' has no attribute 'parse'
"""


@pytest.mark.parametrize("log", [NODE_LOG, PY_LOG])
def test_framework_in_every_stack_trace_is_not_the_culprit(log):
    def plan(i, n, f):
        return {"id": f"P-{i}", "name": n, "ecosystem": "npm", "companions": [], "major_upgrade": False, "parts": {"breaking": .15},
                "usage": {"imports": [{"file": f}]}}
    res = {"checks": [{"name": "tests", "status": "fail", "detail": "1 failed"}], "per_plan": [], "new_vulnerabilities": []}
    ranked = diagnose.suspects(res, [plan(1, "webframe", "src/app.js"), plan(2, "markup", "src/notes.js")], log)
    assert ranked[0]["plan"] == "P-2" and "src/notes.js" in ranked[0]["why"]


# ---------- agents ----------
class Out(BaseModel):
    answer: str


def test_agent_answer_must_match_the_schema_and_failure_is_a_skip():
    good = adk_runtime.run(role="refuter", instruction="i", payload="p", schema=Out, runner=lambda p: 'text {"answer": "yes"}')
    assert good["status"] == "ok" and good["result"] == {"answer": "yes"}
    bad = adk_runtime.run(role="refuter", instruction="i", payload="p", schema=Out, runner=lambda p: "no json")
    assert bad["status"] == "skipped" and bad["result"] is None and bad["reason"]


def test_tool_output_is_minted_and_limited():
    idx, calls = EvidenceIndex(), []

    def look(name: str) -> str:
        """Look."""
        return f"found {name}"
    t = adk_runtime._tool(look, idx, calls, lambda *a, **k: None)
    first = t(name="x")
    assert first["evidence_id"] in idx.items
    for _ in range(adk_runtime.MAX_TOOL_CALLS):
        last = t(name="x")
    assert "budget" in last["error"] and len(calls) == adk_runtime.MAX_TOOL_CALLS


def item():
    f = [{"factor": k, "value": v, "grade": g, "evidence": "e"} for k, v, g in (
        ("severity", .9, "verified"), ("exploitability", .4, "verified"), ("reachability", None, "unknown"), ("exposure", 1.0, "heuristic"), ("fix_availability", 1.0, "verified"))]
    return {"ref": "V1", "title": "t", "score": 70, "band": "high", "confidence": 70, "factor_rows": f, "guardrails": []}


def test_call_site_changes_the_score_only_when_the_quote_exists():
    idx = EvidenceIndex()
    idx.add_tool_output("read_source", {}, "12: return yaml.load(data)")
    a = {"app_reaches": "yes", "call_site_quote": "yaml.load(data)", "call_site_file": "a.py", "call_site_line": 12, "vulnerable_symbol": "load", "claims": []}
    assert s07_investigate.apply_findings(item(), a, None, idx)["after"]["score"] > s07_investigate.apply_findings(
        item(), {**a, "call_site_quote": "yaml.load(other)"}, None, idx)["after"]["score"]


def test_refuter_cannot_dismiss_a_finding_alone():
    claim = {"support_checked": True, "quotes": ["not imported"], "dropped_quotes": []}
    r = s07_investigate.apply_findings(item(), None, {"verdict": "refuted", "weakest_factor": "reachability", "claims": [claim]}, EvidenceIndex())
    assert r["not_affected_candidate"] is True and "human" in r["notes"][0]
    weak = s07_investigate.apply_findings(item(), None, {"verdict": "refuted", "weakest_factor": "none", "claims": [{**claim, "quotes": ["this package is harmless"]}]}, EvidenceIndex())
    assert weak["not_affected_candidate"] is False  # a package praising itself is not evidence


def test_usage_scan_and_source_reader_stay_inside_the_repository(ws, tmp_path):
    (ws.src / "a.py").write_text("import yaml\nx = yaml.load(f)\n", encoding="utf-8")
    (ws.src / ".env").write_text("KEY=1", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("s", encoding="utf-8")
    u = Usage(ws.src).find("pypi", "PyYAML")
    assert u["imports"][0]["line"] == 1 and u["uses"][0]["excerpt"] == "x = yaml.load(f)"
    t = RepoTools(ws)
    assert "yaml.load" in t.read_source("a.py", 2)
    for bad in ("../workspace.json", "../../../secret.txt", ".env"):
        assert "error" in json.loads(t.read_source(bad, 1))


# ---------- workspace ----------
def test_status_can_be_read_while_it_is_written(ws):
    stop, errs = threading.Event(), []

    def read():
        while not stop.wait(0.001):
            try:
                ws.meta
            except Exception as e:  # noqa: BLE001
                errs.append(e)
    ts = [threading.Thread(target=read, daemon=True) for _ in range(3)]
    [t.start() for t in ts]
    try:
        for _ in range(80):
            ws.set_status("sbom", "running")
    finally:
        stop.set()
    assert not errs


def test_events_can_be_read_from_a_position(ws):
    ws.event("sbom", "one")
    ws.event("graph", "two")
    evs, n = ws.events(1)
    assert n == 2 and [e["text"] for e in evs] == ["two"]


# ---------- HTTP ----------
@pytest.fixture()
def client(ws):
    from guardian.api.app import create_app
    return TestClient(create_app(), base_url="http://127.0.0.1")


def test_repository_files_cannot_run_in_the_browser(ws, client):
    for n in ("x.html", "x.svg", "x.js", "x.xml"):
        (ws.src / n).write_text("<script>1</script>", encoding="utf-8")
        assert client.get(f"/api/ws/{ws.id}/file", params={"path": f"src/{n}"}).headers["content-type"].startswith("text/plain")


def test_other_sites_cannot_call_the_app(ws, client):
    assert client.get("/api/ws", headers={"host": "evil.example"}).status_code == 400
    assert client.post(f"/api/ws/{ws.id}/remedies/send-to-sandbox", headers={"origin": "http://evil.example"}).status_code == 403


def test_accepting_a_fix_needs_a_name_the_right_patch_and_a_pass(ws, client):
    ws.write("verify", {"verdict": "FAILED", "patch_sha256": "h"})
    post = lambda **k: client.post(f"/api/ws/{ws.id}/adoption", json={"decision": "accept", "approver": "bob", "patch_sha256": "h", **k}).status_code  # noqa: E731
    assert post() == 409  # failed in the sandbox
    ws.write("verify", {"verdict": "VERIFIED", "patch_sha256": "h"})
    assert post(approver=" ") == 400 and post(patch_sha256="other") == 409 and post() == 200
    assert ws.read("verify")["adoption"]["by"] == "bob"


# ---------- registry errors ----------
@pytest.mark.parametrize(("codes", "install"), [(["E409"], "ok"), (["E503"] * 3, "error"), (["ERESOLVE"], "fail")])
def test_registry_error_is_retried_and_never_blamed_on_the_fix(tmp_path, monkeypatch, codes, install):
    (tmp_path / "package.json").write_text('{"name": "x"}', encoding="utf-8")
    todo = list(codes)

    class FakeBox:
        def __init__(self, *a): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def cut_network(self): return True
        def sh(self, script, timeout):
            code = todo.pop(0) if todo else None
            return type("R", (), {"returncode": int(bool(code)), "stdout": "", "stderr": f"npm error code {code}" if code else ""})()
    monkeypatch.setattr(sandbox, "Box", FakeBox)
    monkeypatch.setattr(sandbox.time, "sleep", lambda s: None)
    r = sandbox.run_tests("docker", tmp_path, tmp_path / "t.log")
    assert r["install"] == install and not todo
