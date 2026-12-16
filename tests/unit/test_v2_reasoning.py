"""Reasoning engine: facts, score, routing, Chain / Tree / Graph of Thoughts. No network: the registry is a fake."""

from __future__ import annotations

import json

import pytest

from guardian.v2 import registry, semver
from guardian.v2.edits import apply_edit, plan_hash, pulls
from guardian.v2.reasoning import candidates as C
from guardian.v2.reasoning import engine as E
from guardian.v2.workspace import Workspace

# name -> {version: (advisories, requires)}
PKGS = {
    "alpha": {"1.0": (["A1"], []), "1.1": (["A2"], []), "1.2": ([], []), "2.0": ([], [])},
    "beta": {"1.0": (["B1"], ["gamma<2"]), "2.0": ([], ["gamma>=2"]), "3.0": ([], ["gamma>=3"])},
    "gamma": {"1.0": ([], []), "2.0": (["G9"], []), "2.1": ([], []), "3.0": ([], [])},
    "delta": {"1.0": (["D1"], ["beta<2"]), "2.0": ([], ["beta>=2"])},
}


@pytest.fixture(autouse=True)
def fake_registry(monkeypatch):
    meta = {"peers": {}, "peers_optional": [], "deps": {}, "engine": None, "deprecated": False}
    monkeypatch.setattr(registry, "versions", lambda eco, n: {v: dict(meta) for v in PKGS[n]} if n in PKGS else None)
    monkeypatch.setattr(registry, "advisories", lambda eco, n, vs: {v: PKGS[n][v][0] for v in vs})
    monkeypatch.setattr(registry, "pypi_requires", lambda n, v: PKGS.get(n, {}).get(v, (None, None))[1])


def make(tmp_path, monkeypatch, pins: dict[str, str], source: str = "") -> Workspace:
    monkeypatch.setenv("GUARDIAN_WORKSPACES_DIR", str(tmp_path / "ws"))
    ws = Workspace.create("path", str(tmp_path), None, "tester")
    ws.src.mkdir()
    (ws.src / "requirements.txt").write_text("".join(f"{n}=={v}\n" for n, v in pins.items()), encoding="utf-8")
    (ws.src / "app.py").write_text(source, encoding="utf-8")
    ws.write("ingest", {"ecosystems": {"pypi": {"manifests": ["requirements.txt"], "lockfiles": []}}})
    rows, items = [], []
    for n, v in pins.items():
        for a in PKGS[n][v][0]:
            fixed = next((x for x in PKGS[n] if a not in PKGS[n][x][0]), None)
            cid = f"pkg:pypi/{n}@{v}"
            rows.append({"component_id": cid, "ecosystem": "pypi", "name": n, "version": v, "advisory": a, "aliases": [], "severity": "high",
                         "fixed": [fixed] if fixed else [], "summary": "", "reported_by": {"grype": True}})
            items.append({"kind": "vuln", "component_id": cid, "ref": a, "rank": len(items) + 1, "score": 80 - len(items), "band": "high"})
    ws.write("vulns", {"rows": rows})
    ws.write("prioritise", {"items": items})
    return ws


def solve(ws, agent=None, **kw):
    eng = E.Engine(ws, llm=agent is not None, agent=agent, **kw)
    return eng, eng.solve(C.build_problems(ws, eng.ctx, 8))


def fake_agent(answers: dict):
    """Answers by schema name; records what the agent was asked."""
    seen = []

    def run(*, schema, payload, **kw):
        seen.append((schema.__name__, payload))
        a = answers.get(schema.__name__)
        a = a(payload) if callable(a) else a
        return {"status": "ok" if a else "skipped", "result": schema.model_validate(a).model_dump() if a else None, "reason": None if a else "busy",
                "model": "fake", "tokens": 1, "seconds": 0, "tool_calls": []}
    run.seen = seen
    return run


# ---------- versions ----------
def test_semver_rules():
    assert semver.jump("0.2.4", "0.3.0") == "major" and semver.jump("4.17.4", "4.18.0") == "minor"
    assert semver.satisfies("5.8.1", "^5.8.0 || ^6.0.0") is True and semver.satisfies("3.5.9", "^5.8.0 || ^6.0.0") is False
    assert semver.satisfies("1.0.0", "workspace:*") is None  # unknown is never a pass


# ---------- facts and score ----------
def test_lowest_fixed_version_with_its_own_advisory_loses_to_a_clean_one(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"alpha": "1.0"})
    _, r = solve(ws)
    d = r["decisions"]["pypi:alpha"]
    assert d["version"] == "1.2" and d["facts"]["new"] == []
    low = next(c for c in r["options"]["pypi:alpha"] if c["version"] == "1.1")
    assert low["facts"]["new"] == ["A2"] and low["value"] < d["value"]


def test_unknown_advisories_cost_something_and_are_not_zero(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"alpha": "1.0"})
    monkeypatch.setattr(registry, "advisories", lambda *a: None)
    _, r = solve(ws)
    c = next(c for c in r["options"]["pypi:alpha"] if c["action"] == "upgrade")
    assert c["facts"]["new"] is None and c["parts"]["new"] == 0.5


def test_unused_package_may_be_removed_but_a_used_one_may_not(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"alpha": "1.0"})
    assert any(c["action"] == "remove" for c in solve(ws)[1]["options"]["pypi:alpha"])
    ws2 = make(tmp_path / "b", monkeypatch, {"alpha": "1.0"}, "import alpha\nalpha.go()\n") if (tmp_path / "b").mkdir() is None else None
    assert not any(c["action"] == "remove" for c in solve(ws2)[1]["options"]["pypi:alpha"])


def test_unread_requirements_are_unknown_not_a_pass(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"alpha": "1.0", "gamma": "1.0"})
    monkeypatch.setattr(registry, "pypi_requires", lambda n, v: None)
    _, r = solve(ws)
    assert not any(c["action"] == "remove" for c in r["options"]["pypi:alpha"])  # something we could not read may need it
    assert r["decisions"]["pypi:alpha"]["facts"]["dry_run"]["ok"] is None
    assert r["joint"]["ok"] is not True


# ---------- routing ----------
def test_simple_fix_uses_a_chain_and_risky_fix_uses_a_tree(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"alpha": "1.0", "beta": "1.0", "gamma": "1.0"})
    _, r = solve(ws)
    assert r["routes"]["pypi:alpha"]["method"] == "cot" and r["routes"]["pypi:beta"]["method"] == "tot"
    assert all(v["reason"] for v in r["routes"].values())


def test_linked_packages_use_a_graph_and_get_one_consistent_plan(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"beta": "1.0", "gamma": "1.0", "delta": "1.0"}, "import beta\nimport gamma\nimport delta\n")
    _, r = solve(ws)
    assert {r["routes"][k]["method"] for k in ("pypi:beta", "pypi:delta")} == {"got"}
    d = r["decisions"]
    assert d["pypi:delta"]["version"] == "2.0" and semver.key(d["pypi:beta"]["version"]) >= semver.key("2.0")
    assert r["joint"]["ok"] is True
    assert any(n["kind"] == "merge" and len(n["parents"]) >= 2 for t in r["traces"] if t["method"] == "got" for n in t["nodes"])


def test_companion_package_moves_to_a_version_without_advisories(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"beta": "1.0", "gamma": "1.0"}, "import beta\nimport gamma\nimport delta\n")
    _, r = solve(ws)
    d = r["decisions"]["pypi:beta"]
    assert d["version"] == "2.0" and [(m["name"], m["to"]) for m in d["companions"]] == [("gamma", "2.1")]  # 2.0 has an advisory
    for e in d["edits"]:
        apply_edit(ws.src, e)
        apply_edit(ws.src, e)  # two plans may share an edit
    assert (ws.src / "requirements.txt").read_text(encoding="utf-8") == "beta==2.0\ngamma==2.1\n"


# ---------- the agent proposes, code decides ----------
def test_agent_choice_is_overruled_when_the_facts_are_worse(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"alpha": "1.0"})
    _, r0 = solve(ws)
    bad = next(c["id"] for c in r0["options"]["pypi:alpha"] if c["version"] == "1.1")
    ag = fake_agent({"ChainAnswer": {"steps": [{"thought": "take the first"}], "choice": bad, "breaking_notes": "none"}})
    _, r = solve(ws, ag)
    d = r["decisions"]["pypi:alpha"]
    assert d["version"] == "1.2" and "measured facts" in d["decided_because"]


def test_agent_may_break_a_near_tie(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"beta": "1.0", "gamma": "1.0"}, "import beta\n")
    ag = fake_agent({"TreeProposal": {"reviews": []}, "TreeChoice": lambda p: {"comparison": "x", "choice": "F2", "breaking_notes": "y"}})
    _, r = solve(ws, ag)
    assert r["decisions"]["pypi:beta"]["version"] == "3.0"
    assert solve(ws)[1]["decisions"]["pypi:beta"]["version"] == "2.0"


def test_invented_version_is_rejected_by_code(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"beta": "1.0", "gamma": "1.0"})
    ag = fake_agent({"TreeProposal": {"reviews": [], "extra_versions": [{"version": "9.9.9", "idea": "newest"}]}})
    _, r = solve(ws, ag)
    nodes = r["traces"][0]["nodes"]
    assert any(n["status"] == "failed" and "no such release" in n["detail"] for n in nodes)
    assert r["decisions"]["pypi:beta"]["version"] != "9.9.9"


def test_everything_still_works_when_every_agent_call_fails(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"alpha": "1.0", "beta": "1.0", "gamma": "1.0", "delta": "1.0"})
    with_, without = solve(ws, fake_agent({}))[1], solve(ws)[1]
    assert {k: d["version"] for k, d in with_["decisions"].items()} == {k: d["version"] for k, d in without["decisions"].items()}


def test_version_that_failed_in_the_sandbox_is_never_proposed_again(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"beta": "1.0", "gamma": "1.0"}, "import beta\n")
    blocked = [{"key": "pypi:beta", "version": "2.0", "why": "broke"}]
    ag = fake_agent({"TreeProposal": {"reviews": [], "extra_versions": [{"version": "2.0", "idea": "again"}]}})
    _, r = solve(ws, ag, blocked=blocked)
    assert r["decisions"]["pypi:beta"]["action"] == "defer"
    assert not any(c["version"] in ("2.0", "3.0") for c in r["options"]["pypi:beta"])


@pytest.mark.parametrize("method", E.METHODS)
def test_every_method_gives_one_decision_per_package(tmp_path, monkeypatch, method):
    ws = make(tmp_path, monkeypatch, {"alpha": "1.0", "beta": "1.0", "gamma": "1.0"})
    _, r = solve(ws, method=method)
    assert set(r["decisions"]) == {"pypi:alpha", "pypi:beta"}
    json.dumps(r["decisions"], default=str)


def test_package_that_failed_twice_gets_no_option(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {"alpha": "1.0"})
    _, r = solve(ws, blocked=[{"key": "pypi:alpha", "version": "2.0", "why": "x", "all": True}])
    assert [c["action"] for c in r["options"]["pypi:alpha"]] == ["defer"]


def test_option_that_adds_a_vulnerability_never_beats_changing_nothing(tmp_path, monkeypatch):
    monkeypatch.setitem(PKGS, "alpha", {"1.0": (["A1"], []), "1.1": (["A2"], []), "2.0": (["A3"], [])})
    ws = make(tmp_path, monkeypatch, {"alpha": "1.0"}, "import alpha\n")
    assert solve(ws)[1]["decisions"]["pypi:alpha"]["action"] == "defer"


# ---------- npm: the whole resolved tree ----------
TREE = {"node_modules/big": {"version": "2.0.0", "dependencies": {"mid": "1"}}, "node_modules/mid": {"version": "1.0.0", "dependencies": {"deep": "1"}},
        "node_modules/deep": {"version": "9.0.0"}, "node_modules/mid/node_modules/deep": {"version": "1.0.0"}, "node_modules/other": {"version": "1.0.1"}}


def test_pulls_follows_the_nearest_copy():
    assert pulls(TREE, "big") == {("big", "2.0.0"), ("mid", "1.0.0"), ("deep", "1.0.0")}


@pytest.mark.parametrize(("ids", "ok"), [(["NEW"], False), ([], True), (None, None)])
def test_dry_run_checks_every_package_the_fix_adds(tmp_path, monkeypatch, ids, ok):
    ws = make(tmp_path, monkeypatch, {})
    (ws.src / "package.json").write_text('{"dependencies": {"big": "1.0.0", "other": "1.0.0"}}', encoding="utf-8")
    (ws.src / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "node_modules/big": {"version": "1.0.0"}, "node_modules/other": {"version": "1.0.0"}}}), encoding="utf-8")
    ws.write("ingest", {"ecosystems": {"npm": {"manifests": ["package.json"], "lockfiles": ["package-lock.json"]}}})
    monkeypatch.setattr(E, "npm_dry_run", lambda *a: {"ok": True, "legacy": False, "conflict": None, "log": "", "lock": TREE})
    monkeypatch.setattr(registry, "advisories_many", lambda eco, ps: None if ids is None else {x: ids if x == ("deep", "1.0.0") else [] for x in ps})
    eng = E.Engine(ws, llm=False)
    part = [({"key": f"npm:{n}", "name": n}, {"version": v, "companions": []}) for n, v in (("big", "2.0.0"), ("other", "1.0.1"))]
    r = eng.npm_check(".", [], set(), part)
    assert r["ok"] is ok
    if ids:
        assert [(b["package"], b["by"]) for b in r["brings"]] == [("deep", "npm:big")] and "big 2.0.0 brings deep 1.0.0" in r["text"]


def _forced_tree(v, two=None):
    return {"": {"dependencies": {"web": "2.0.0"}}, "node_modules/web": {"version": "2.0.0", "dependencies": {"pipe": "~0.19.0"}},
            **({"node_modules/files": {"version": "1.0.0", "dependencies": {"pipe": two}}} if two else {}),
            "node_modules/pipe": {"version": v}}


def test_forced_version_outside_the_declared_range():
    from guardian.v2.edits import forced
    assert forced(_forced_tree("0.19.1"), "pipe") == []
    assert forced(_forced_tree("1.2.1"), "pipe") == [{"by": "web 2.0.0", "range": "~0.19.0", "version": "1.2.1"}]
    nested = {**_forced_tree("1.2.1"), "node_modules/web/node_modules/pipe": {"version": "0.19.0"}}
    assert forced(nested, "pipe") == []  # web uses its own copy


@pytest.mark.parametrize(("second", "want"), [("~0.19.1", "0.19.1"), ("0.18.0", "0.19.0")])  # one release suits both parents; none does
def test_forced_version_is_replaced_by_one_that_fits(tmp_path, monkeypatch, second, want):
    from guardian.v2.reasoning import engine as E
    ws = make(tmp_path, monkeypatch, {})
    (ws.src / "package.json").write_text('{"dependencies": {"web": "2.0.0"}}', encoding="utf-8")
    (ws.src / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": _forced_tree("0.17.1")}), encoding="utf-8")
    ws.write("ingest", {"ecosystems": {"npm": {"manifests": ["package.json"], "lockfiles": ["package-lock.json"]}}})
    monkeypatch.setattr(E, "npm_dry_run", lambda ws, root, edits, names: {
        "ok": True, "legacy": False, "conflict": None, "log": "", "lock": _forced_tree(edits[0]["value"] if edits else "0.17.1", second)})
    monkeypatch.setattr(E.registry, "advisories_many", lambda eco, pairs: {x: [] for x in pairs})
    p = {"key": "npm:pipe", "name": "pipe", "ecosystem": "npm", "root": ".", "score": 5, "from_version": "0.17.1", "copies": [
        {"component_id": "pkg:npm/pipe@0.17.1", "version": "0.17.1", "path": "node_modules/pipe", "direct": False, "inside": None, "bundled": False}],
         "rows": [{"component_id": "pkg:npm/pipe@0.17.1", "version": "0.17.1", "advisory": "Q-1", "aliases": [], "severity": "high", "fixed": ["0.19.0"]}],
         "usage": {"supported": True, "imports": [], "uses": [], "n_imports": 0, "n_uses": 0}}

    def opt(i, v, val):
        return {"id": i, "action": "upgrade", "version": v, "title": f"Upgrade pipe to {v}", "why": "", "value": val, "companions": [],
                "edits": [{"file": "package.json", "kind": "json_set", "path": ["overrides", "pipe"], "value": v, "note": ""}],
                "facts": {"fixed": [], "total": 0, "new": [], "jump": "major", "peer_conflicts": [], "engine_ok": None, "deprecated": False, "copies": 1}}
    eng = E.Engine(ws, llm=False)
    monkeypatch.setattr(E, "with_companions", lambda *a: None)
    # two parents: the listed 0.19.0 suits only one of them, 0.19.1 is not listed and suits both
    eng.cmap = {"npm:pipe": [opt("C1", "1.2.1", .4), opt("C2", "0.19.0", .4)]}
    rel = {"engine": None, "peers": {}, "deprecated": False}
    monkeypatch.setattr(registry, "versions", lambda eco, n: {v: rel for v in ("0.17.1", "0.19.0", "0.19.1", "1.2.1")})
    monkeypatch.setattr(registry, "advisories", lambda eco, n, vs: {v: [] for v in vs})
    d = {"npm:pipe": opt("C1", "1.2.1", .4)}
    r = eng.final_joint([p], d)
    assert r["ok"] is True and d["npm:pipe"]["version"] == want and "asks for pipe ~0.19.0" in d["npm:pipe"]["decided_because"]


# ---------- npm edits ----------
def test_npm_edits_follow_where_the_copy_is(tmp_path, monkeypatch):
    ws = make(tmp_path, monkeypatch, {})
    (ws.src / "package.json").write_text('{\n  "dependencies": {"x": "1.0.0", "par": "1.0.0"}\n}\n', encoding="utf-8")
    (ws.src / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/x": {"version": "1.0.0"}, "node_modules/par": {"version": "1.0.0"}, "node_modules/par/node_modules/x": {"version": "0.9.0"},
        "node_modules/par/node_modules/y": {"version": "1.0.0", "inBundle": True}, "node_modules/z": {"version": "1.0.0"}}}), encoding="utf-8")
    ws.write("ingest", {"ecosystems": {"npm": {"manifests": ["package.json"], "lockfiles": ["package-lock.json"]}}})
    ctx = C.Context(ws)

    def prob(name, *vers):
        comps = {f"pkg:npm/{name}@{v}": [{"component_id": f"pkg:npm/{name}@{v}", "ecosystem": "npm", "name": name, "version": v, "advisory": "Q",
                                          "aliases": [], "fixed": ["2.0.0"], "severity": "high", "summary": ""}] for v in vers}
        first = next(iter(comps))
        return C._problem(ctx, {"component_id": first, "rank": 1, "score": 50, "band": "medium"}, comps[first][0], comps)
    paths = lambda p, scope="all": [(e["path"], e["value"]) for e in C.upgrade_edits(ctx, p, "2.0.0", scope)[0]]  # noqa: E731
    assert paths(prob("x", "1.0.0", "0.9.0")) == [(["dependencies", "x"], "2.0.0"), (["overrides", "x"], "$x")]
    assert paths(prob("x", "0.9.0")) == [(["overrides", "par", "x"], "2.0.0")]   # the direct copy is fine: leave it alone
    assert paths(prob("z", "1.0.0")) == [(["overrides", "z"], "2.0.0")]
    assert paths(prob("y", "1.0.0")) == []                                       # bundled: no setting can reach it
    assert C.upgrade_edits(ctx, prob("x", "1.0.0", "0.9.0"), "2.0.0", "direct")[1] == ["pkg:npm/x@1.0.0"]


def test_edits_cannot_leave_the_clone(tmp_path):
    (tmp_path / "in").mkdir()
    (tmp_path / "out.txt").write_text("a\n", encoding="utf-8")
    with pytest.raises(RuntimeError):
        apply_edit(tmp_path / "in", {"file": "../out.txt", "kind": "append_line", "new": "x"})


def test_plan_hash_covers_edits_and_companions():
    p = {"id": "P", "edits": [{"new": "a==1"}], "patch_sha256": "x"}
    assert plan_hash(p) != plan_hash({**p, "edits": [{"new": "a==2"}]})
