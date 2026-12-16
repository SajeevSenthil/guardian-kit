"""What could be done about each vulnerable package, and the facts about every option. Code only, no LLM.

Problem   = one package in one project folder, with every installed vulnerable copy and where it sits.
Candidate = one concrete option (edits + facts). `value` turns the facts into the score V used by every method.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ...agents.repo_tools import Usage
from ...config import load as load_cfg
from .. import registry
from ..edits import lock_name, read_lock
from ..identity import norm_name, norm_version
from ..semver import jump, key, satisfies
from ..workspace import Workspace

SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
SEV_W = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 2}
JUMP_ORDER = ["none", "patch", "minor", "unknown", "major"]
PIN = re.compile(r"^(\s*)([A-Za-z0-9_.\-]+)(\[[^\]]*\])?(\s*==\s*)([^\s;#\\]+)(.*)$")
NODE = "20.19.0"  # the Node release of the sandbox image


def weights() -> dict:
    return load_cfg().get("reasoning", {}).get("weights") or {"fixed": .55, "new": .2, "breaking": .2, "size": .05}


# ---------- problems ----------
class Context:
    """Everything the candidate builder reads from the repository (parsed once)."""

    def __init__(self, ws: Workspace):
        self.ws, self.usage = ws, Usage(ws.src)
        ing = (ws.read("ingest") or {}).get("ecosystems") or {}
        files = [f for f in (ing.get("npm") or {}).get("manifests", []) if Path(f).name == "package.json"]
        self.npm = {}
        for f in sorted(files, key=lambda f: f.count("/")):
            d = Path(f).parent.as_posix()
            try:
                self.npm[d] = {"pkg": json.loads((ws.src / f).read_text(encoding="utf-8")), "lock": read_lock(ws.src / d)}
            except ValueError:
                continue
        self.reqs = [f for f in (ing.get("pypi") or {}).get("manifests", []) if Path(f).suffix == ".txt"]
        self.pins = []
        for f in self.reqs:
            for i, ln in enumerate((ws.src / f).read_bytes().decode("utf-8", "replace").splitlines(), 1):
                m = PIN.match(ln)
                if m:
                    self.pins.append({"file": f, "line": i, "name": norm_name("pypi", m.group(2)), "version": m.group(5), "text": ln, "m": m})
        self.python = python_version(ws.src)
        self.known: dict[tuple[str, str], set[str]] = {}  # advisories the project already has, per package
        for r in (ws.read("vulns") or {"rows": []})["rows"]:
            self.known.setdefault((r["ecosystem"], norm_name(r["ecosystem"], r["name"])), set()).update({r["advisory"], *r.get("aliases", [])})


def python_version(src: Path) -> str:
    """The Python the project says it uses; 3.12 when it does not say."""
    for f in [src / "Dockerfile", *sorted(src.glob("*/Dockerfile"))[:5], src / ".python-version", src / "runtime.txt"]:
        if f.is_file():
            m = re.search(r"python[:\-]\s*(3\.\d+)|^(3\.\d+)", f.read_text(encoding="utf-8", errors="replace"), re.I | re.M)
            if m:
                return m.group(1) or m.group(2)
    return "3.12"


def _npm_copies(ctx: Context, name: str, version: str) -> dict[str, list[dict]]:
    out = {}
    for d, p in ctx.npm.items():
        got = []
        section = next((s for s in SECTIONS if name in (p["pkg"].get(s) or {})), None)
        for path, e in p["lock"].items():
            if lock_name(path) != name or e.get("version") != version:
                continue
            holder = path.rpartition("/node_modules/")[0]
            got.append({"path": path, "direct": bool(path == f"node_modules/{name}" and section),
                        "inside": lock_name(holder) if holder else None, "bundled": bool(e.get("inBundle"))})
        if got:
            out[d] = got
    return out


def build_problems(ws: Workspace, ctx: Context, top: int) -> list[dict]:
    """The top packages in priority order. One problem covers every vulnerable installed version of the package."""
    by_comp: dict[str, list] = {}
    for r in (ws.read("vulns") or {"rows": []})["rows"]:
        by_comp.setdefault(r["component_id"], []).append(r)
    adj = {a["ref"]: a["after"] for a in (ws.read("investigate") or {}).get("adjustments", [])} \
        if ws.status("investigate").get("status") == "ok" else {}
    items = []
    for i in (ws.read("prioritise") or {"items": []})["items"]:
        if i["kind"] == "vuln" and i.get("component_id") in by_comp:
            a = adj.get(i.get("ref"))
            items.append({**i, "score": a["score"], "band": a["band"]} if a else i)
    items.sort(key=lambda i: (-i["score"], i["rank"]))
    out, seen = [], set()
    for it in items:
        r0 = by_comp[it["component_id"]][0]
        k = (r0["ecosystem"], norm_name(r0["ecosystem"], r0["name"]))
        if k in seen:
            continue
        seen.add(k)
        comps = {c: rows for c, rows in by_comp.items() if (rows[0]["ecosystem"], norm_name(rows[0]["ecosystem"], rows[0]["name"])) == k}
        out.append(_problem(ctx, it, r0, comps))
        if len(out) >= top:
            break
    return out


def _problem(ctx: Context, it: dict, r0: dict, comps: dict[str, list]) -> dict:
    eco, name = r0["ecosystem"], r0["name"]
    copies, root = [], None
    for cid in [it["component_id"], *(c for c in comps if c != it["component_id"])]:
        v = comps[cid][0]["version"]
        if eco == "npm":
            found = _npm_copies(ctx, name, v or "")
            root = root if root is not None else next(iter(found), None)
            copies += [{"component_id": cid, "version": v, **c} for c in found.get(root, [])]
        else:
            pins = [p for p in ctx.pins if eco == "pypi" and p["name"] == norm_name("pypi", name)
                    and norm_version("pypi", p["version"]) == norm_version("pypi", v)]
            copies.append({"component_id": cid, "version": v, "path": ", ".join(f"{p['file']}:{p['line']}" for p in pins),
                           "direct": bool(pins) if eco == "pypi" else comps[cid][0].get("direct"), "inside": None, "bundled": False})
    use = ctx.usage.find(eco, name)
    return {"key": f"{eco}:{name}", "ecosystem": eco, "name": name, "root": root or ".", "rank": it["rank"], "score": it["score"],
            "band": it["band"], "ref": it.get("ref"), "component_id": it["component_id"], "from_version": r0["version"], "copies": copies,
            "rows": [r for rows in comps.values() for r in rows],
            "usage": {"supported": use["supported"], "imports": use["imports"][:6], "uses": use["uses"][:8], "n_imports": len(use["imports"]),
                      "n_uses": len(use["uses"])}}


# ---------- facts ----------
def _ids(row: dict) -> set[str]:
    return {row["advisory"], *row.get("aliases", [])}


def assess(problem: dict, moves: dict[str, str | None]) -> dict:
    """Which (component, advisory) pairs are fixed and which advisories are new when components move.
    moves: component id -> new version, or None = the copy is gone. Components not listed stay as they are."""
    eco, name, rows = problem["ecosystem"], problem["name"], problem["rows"]
    vers = sorted({v for v in moves.values() if v})
    adv = registry.advisories(eco, name, vers) if vers else {}
    known = set().union(*(_ids(r) for r in rows)) if rows else set()
    fixed, new = [], []
    for r in rows:
        if r["component_id"] not in moves:
            continue
        v, was = moves[r["component_id"]], r["version"] or "0"
        in_range = v is None or any(key(was) < key(f) <= key(v) for f in r["fixed"])
        listed = bool(v and adv and _ids(r) & set(adv[v]))
        # an advisory without a published fix counts as fixed only when OSV stops listing it for a newer version
        if not listed and (in_range or (adv is not None and key(v) > key(was))):
            fixed.append([r["component_id"], r["advisory"]])
    for v in vers if adv else ():
        new += [i for i in adv[v] if i not in known and i not in new]
    return {"fixed": sorted(fixed), "new": None if adv is None else new}


def peer_conflicts(ctx: Context, problem: dict, version: str) -> list[str]:
    """Peers the new version asks for that the project does not satisfy, and packages that limit this one."""
    eco, name = problem["ecosystem"], problem["name"]
    out = []
    if eco == "npm":
        lock = (ctx.npm.get(problem["root"]) or {}).get("lock") or {}
        meta = (registry.versions("npm", name) or {}).get(version) or {}
        for peer, rng in meta.get("peers", {}).items():
            have = (lock.get(f"node_modules/{peer}") or {}).get("version")
            if have and satisfies(have, rng) is False:
                out.append(f"{name}@{version} needs peer {peer}@{rng}, installed {have}")
        for path, e in lock.items():
            rng = (e.get("peerDependencies") or {}).get(name)
            if rng and satisfies(version, rng) is False:
                out.append(f"{lock_name(path)}@{e.get('version')} needs peer {name}@{rng}")
    elif eco == "pypi":
        n = norm_name("pypi", name)
        out = pypi_conflicts(ctx, {n: version}, only=n)
    return list(dict.fromkeys(out))[:5]


def pypi_conflicts(ctx: Context, changes: dict[str, str | None], only: str | None = None) -> list[str]:
    """Pins whose published requirements do not accept the other pins once `changes` are applied (metadata only)."""
    from packaging.requirements import InvalidRequirement, Requirement
    pins = {p["name"]: p["version"] for p in ctx.pins} | changes
    out = []
    for n, v in pins.items():
        for raw in (registry.pypi_requires(n, v) or []) if v else []:
            try:
                q = Requirement(raw)
            except InvalidRequirement:
                continue
            dep = norm_name("pypi", q.name)
            if (only and only not in (n, dep)) or (q.marker and not q.marker.evaluate({"python_version": ctx.python, "extra": ""})):
                continue
            if dep in changes and changes[dep] is None:
                out.append(f"{n}=={v} requires {q.name}, which would be removed")
            elif pins.get(dep) and (n in changes or dep in changes) and not q.specifier.contains(pins[dep], prereleases=True):
                out.append(f"{n}=={v} requires {q.name}{q.specifier}, the pin would be {pins[dep]}")
    return out


def pypi_fit(ctx: Context, changes: dict[str, str | None], bad: list[str] | None = None) -> dict:
    """Do the pins fit together? ok = None when the requirements of some pins could not be read: unknown is not a pass."""
    bad = pypi_conflicts(ctx, changes) if bad is None else bad
    if bad:
        return {"ok": False, "text": "; ".join(bad[:3])}
    pins = {p["name"]: p["version"] for p in ctx.pins} | changes
    unread = [n for n, v in pins.items() if v and registry.pypi_requires(n, v) is None]
    if unread:
        return {"ok": None, "text": f"not known: the published requirements of {len(unread)} pin(s) could not be read ({', '.join(unread[:4])})"}
    return {"ok": True, "text": "published requirements of all pins fit together"}


def engine_ok(ctx: Context, eco: str, meta: dict | None) -> bool | None:
    if not meta or not meta.get("engine"):
        return None
    if eco == "npm":
        return satisfies(NODE, meta["engine"])
    from packaging.specifiers import InvalidSpecifier, SpecifierSet
    try:
        return SpecifierSet(meta["engine"]).contains(ctx.python + ".9")
    except InvalidSpecifier:
        return None


# ---------- edits ----------
def _file(p: dict, f: str = "package.json") -> str:
    return f if p["root"] == "." else f"{p['root']}/{f}"


def upgrade_edits(ctx: Context, p: dict, v: str, scope: str) -> tuple[list[dict], list[str]]:
    """Edits that move copies to `v`, and the component ids they reach. scope: all | direct"""
    if p["ecosystem"] == "npm":
        pkg = (ctx.npm.get(p["root"]) or {}).get("pkg") or {}
        live = [c for c in p["copies"] if not c["bundled"]]
        sec = next((s for s in SECTIONS if p["name"] in (pkg.get(s) or {})), None)
        direct, nested = [c for c in live if c["direct"]], [c for c in live if not c["direct"]]
        edits = []

        def put(path, val, note):
            edits.append({"file": _file(p), "kind": "json_set", "path": path, "value": val, "note": note})
        if direct:
            put([sec, p["name"]], v, f"direct dependency: set {sec}.{p['name']} to {v}")
            if nested and scope == "all":
                put(["overrides", p["name"]], f"${p['name']}", f"copies inside other packages follow the direct version ({len(nested)} place(s))")
        elif sec:
            for parent in sorted({c["inside"] for c in nested if c["inside"]}):
                put(["overrides", parent, p["name"]], v, f"only the copy inside {parent} is vulnerable: override it to {v}")
        elif nested:
            put(["overrides", p["name"]], v, f"indirect dependency: npm overrides forces {p['name']} {v} wherever it is required")
        reached = live if scope == "all" else direct
        stay = {c["component_id"] for c in p["copies"] if c not in reached}  # a version with a copy left behind is not fixed
        return edits, sorted({c["component_id"] for c in reached} - stay)
    if p["ecosystem"] == "pypi":
        edits = []
        for q in ctx.pins:
            if q["name"] == norm_name("pypi", p["name"]):
                m = q["m"]
                edits.append({"file": q["file"], "kind": "replace_line", "line": q["line"], "old": q["text"],
                              "new": f"{m.group(1)}{m.group(2)}{m.group(3) or ''}{m.group(4)}{v}{m.group(6)}", "note": f"pin {p['name']} to {v}"})
        if not edits and "requirements.txt" in ctx.reqs:
            edits = [{"file": "requirements.txt", "kind": "append_line", "new": f"{p['name']}>={v}",
                      "note": f"indirect dependency: requirements.txt asks for at least {v}"}]
        return edits, sorted({c["component_id"] for c in p["copies"]}) if edits else []
    return [], []


def remove_edits(ctx: Context, p: dict) -> list[dict]:
    if p["ecosystem"] == "npm":
        pkg = (ctx.npm.get(p["root"]) or {}).get("pkg") or {}
        return [{"file": _file(p), "kind": "json_del", "path": [s, p["name"]], "note": f"remove {s}.{p['name']}"}
                for s in SECTIONS if p["name"] in (pkg.get(s) or {})]
    return [{"file": q["file"], "kind": "replace_line", "line": q["line"], "old": q["text"], "new": "", "note": f"remove the {p['name']} pin"}
            for q in ctx.pins if q["name"] == norm_name("pypi", p["name"])]


# ---------- companions: other packages that must move too ----------
def lowest_release(ctx: Context, eco: str, name: str, cur: str | None, accepts) -> str | None:
    """Of the releases >= the current one that every requirement accepts: the one with the fewest known advisories, then the lowest."""
    meta = registry.versions(eco, name) or {}
    ok = sorted((v for v, m in meta.items() if key(v) >= key(cur or "0") and not m["deprecated"] and accepts(v)
                 and engine_ok(ctx, eco, m) is not False), key=key)
    adv = registry.advisories(eco, name, ok) if ok else None
    return min(ok, key=lambda v: (len(adv[v]) if adv else 0, key(v)), default=None)


def companions(ctx: Context, p: dict, version: str, others: dict[str, str] | None = None) -> tuple[list[dict], list[str]]:
    """Other direct packages that have to move so that `version` fits, plus the conflicts that remain.
    others = versions already decided for other packages in the same joint plan."""
    eco, others = p["ecosystem"], dict(others or {})
    moved: dict[str, str] = {}
    if eco == "pypi":
        from packaging.requirements import Requirement
        me, pins = norm_name("pypi", p["name"]), {q["name"]: q["version"] for q in ctx.pins}
        others.pop(me, None)
        for _ in range(8):
            changes = {**others, **moved, me: version}
            bad = [c for c in (re.match(r"(\S+?)==\S+ requires (.+), the pin would be", x) for x in
                               pypi_conflicts(ctx, changes)) if c]
            dep = next((norm_name("pypi", Requirement(b.group(2)).name) for b in bad
                        if b.group(1) in (me, *moved) and norm_name("pypi", Requirement(b.group(2)).name) != me), None)
            if not dep:
                break
            specs = [Requirement(b.group(2)).specifier for b in bad if norm_name("pypi", Requirement(b.group(2)).name) == dep]
            v = lowest_release(ctx, eco, dep, changes.get(dep) or pins.get(dep), lambda x, specs=specs: all(sp.contains(x) for sp in specs))
            if not v or moved.get(dep) == v:
                break
            moved[dep] = v
        left = [c for c in pypi_conflicts(ctx, {**others, **moved, me: version})
                if c.split("==")[0] in (me, *moved) or re.search(rf"requires ({'|'.join(map(re.escape, (me, *moved)))})\b", c, re.I)]
        out = []
        for n, v in moved.items():
            for q in (q for q in ctx.pins if q["name"] == n):
                m = q["m"]
                out.append({"name": n, "from": q["version"], "to": v, "jump": jump(q["version"], v), "edits": [
                    {"file": q["file"], "kind": "replace_line", "line": q["line"], "old": q["text"], "note": f"{p['name']} {version} needs {n} {v}",
                     "new": f"{m.group(1)}{m.group(2)}{m.group(3) or ''}{m.group(4)}{v}{m.group(6)}"}]})
        return out, left[:5]
    if eco == "npm":
        proj = ctx.npm.get(p["root"]) or {"pkg": {}, "lock": {}}
        out = []
        meta = (registry.versions("npm", p["name"]) or {}).get(version) or {}
        for peer, rng in meta.get("peers", {}).items():
            have = others.get(peer) or (proj["lock"].get(f"node_modules/{peer}") or {}).get("version")
            sec = next((s for s in SECTIONS if peer in (proj["pkg"].get(s) or {})), None)
            if not have or not sec or satisfies(have, rng) is not False:
                continue
            v = lowest_release(ctx, eco, peer, have, lambda x, rng=rng: satisfies(x, rng) is True)
            if v:
                moved[peer] = v
                out.append({"name": peer, "from": have, "to": v, "jump": jump(have, v), "edits": [
                    {"file": _file(p), "kind": "json_set", "path": [sec, peer], "value": v, "note": f"{p['name']} {version} needs peer {peer} {rng}"}]})
        left = [c for c in peer_conflicts(ctx, p, version) if not any(f"needs peer {n}@" in c and c.startswith(p["name"] + "@") for n in moved)]
        return out, left
    return [], []


def with_companions(ctx: Context, p: dict, c: dict, others: dict[str, str] | None = None) -> dict | None:
    """The same option plus the companion changes that remove its conflicts; None when nothing has to move."""
    if not c["version"]:
        return None
    moves, left = companions(ctx, p, c["version"], others)
    if not moves:
        return None
    own = [e for e in c["edits"] if not e.get("companion")]
    names = ", ".join(f"{m['name']} {m['to']}" for m in moves)
    n = {**c, "companions": moves, "edits": own + [{**e, "companion": m["name"]} for m in moves for e in m["edits"]],
         "title": f"{c['title'].split(' together with ')[0]} together with {names}", "why": "moves the packages that would otherwise conflict",
         "facts": {**c["facts"], "peer_conflicts": left}}
    for m in moves:  # a companion may bring an advisory of its own
        adv = registry.advisories(p["ecosystem"], m["name"], [m["to"]])
        more = None if adv is None else [i for i in adv[m["to"]] if i not in ctx.known.get((p["ecosystem"], norm_name(p["ecosystem"], m["name"])), ())]
        n["facts"]["new"] = None if more is None or n["facts"]["new"] is None else list(dict.fromkeys([*n["facts"]["new"], *more]))
    value(p, n)
    return n


# ---------- candidates ----------
def candidates(ctx: Context, p: dict, blocked: list[dict] = ()) -> list[dict]:
    eco, name = p["ecosystem"], p["name"]
    live = [c for c in p["copies"] if not c["bundled"]]
    inst = max((c["version"] for c in p["copies"] if c["version"]), key=key, default=p["from_version"])
    fixes = [sorted((f for f in r["fixed"] if key(f) > key(r["version"] or "0")), key=key) for r in p["rows"]]
    minimal = max((f[0] for f in fixes if f), key=key, default=None)
    meta = registry.versions(eco, name)
    later = registry.later(meta, inst) if meta and inst else []
    adv = registry.advisories(eco, name, later) if later else None
    clean = [v for v in later if adv is not None and not adv[v] and not meta[v]["deprecated"] and (not minimal or key(v) >= key(minimal))]
    # a version that broke the sandbox rules out every later one too: a removed interface does not come back
    out_of_play = any(b["key"] == p["key"] and b.get("all") for b in blocked)
    mine = [b["version"] for b in blocked if b["key"] == p["key"]] + ([None] if out_of_play else [])
    worst = "0" if out_of_play else min((v for v in mine if v), key=key, default=None)
    picks: list[tuple[str, str]] = [(minimal, "lowest version that fixes every listed advisory")] if minimal else []
    same = [v for v in clean if jump(inst, v) in ("patch", "minor")]
    if same:
        picks += [(same[0], "lowest version without known advisories, no major change"), (same[-1], "newest version without a major change")]
    if clean:
        picks += [(clean[0], "lowest version without any known advisory"), (clean[-1], "newest version without any known advisory")]
    if not same or worst:  # every clean version is a major change: the best partial fix is an honest alternative
        near = [v for v in later if jump(inst, v) in ("patch", "minor") and not (worst and key(v) >= key(worst))]
        picks += [(near[-1], "newest version without a major change; fixes only part of the list")] if near else []
    out, seen = [], set()
    for v, why in picks:
        if v in seen or (worst and key(v) >= key(worst)):
            continue
        seen.add(v)
        mixed = eco == "npm" and any(c["direct"] for c in live) and any(not c["direct"] for c in live)
        for scope in ("all", "direct") if mixed else ("all",):
            c = make_upgrade(ctx, p, v, why, scope, meta)
            if c:
                out.append(c)
    direct = {c["component_id"] for c in p["copies"] if c["direct"]}
    if direct and p["usage"]["supported"] and not p["usage"]["n_imports"] and None not in mine:
        ed = remove_edits(ctx, p)
        # another pin may need it: without the requirements of every pin, removal is not offered
        known = eco != "pypi" or pypi_fit(ctx, {norm_name("pypi", name): None}, bad=[])["ok"] is True
        if ed and known:
            peer = [] if eco == "npm" else pypi_conflicts(ctx, {norm_name("pypi", name): None})
            gone = direct - {c["component_id"] for c in p["copies"] if not c["direct"]}
            out.append(_cand(p, "remove", None, ed, assess(p, dict.fromkeys(gone)), "none", peer, None, False,
                             "no file in the repository imports it (command-line or plugin use would not be visible)"))
    for i, c in enumerate(out, 1):
        c["id"] = f"C{i}"
    out.append({"id": "C0", "action": "defer", "version": None, "title": "Change nothing for now", "why": "keeps the risk, breaks nothing",
                "edits": [], "facts": {"fixed": [], "total": len(p["rows"]), "new": [], "jump": "none", "peer_conflicts": [], "engine_ok": None,
                                       "deprecated": False, "copies": len(p["copies"])}})
    for c in out:
        value(p, c)
    return out


def make_upgrade(ctx: Context, p: dict, v: str, why: str, scope: str = "all", meta: dict | None = None) -> dict | None:
    edits, reach = upgrade_edits(ctx, p, v, scope)
    if not edits:
        return None
    meta = meta if meta is not None else registry.versions(p["ecosystem"], p["name"])
    cur = {c["component_id"]: c["version"] for c in p["copies"]}
    worst = max((jump(cur[c], v) for c in reach), key=JUMP_ORDER.index, default=jump(p["from_version"], v))
    m = (meta or {}).get(v) or {}
    return _cand(p, "upgrade" if scope == "all" else "upgrade-direct", v, edits, assess(p, dict.fromkeys(reach, v)), worst,
                 peer_conflicts(ctx, p, v), engine_ok(ctx, p["ecosystem"], m), bool(m.get("deprecated")), why)


def _cand(p, action, v, edits, res, jmp, peer, engine, deprecated, why) -> dict:
    title = {"upgrade": f"Upgrade {p['name']} to {v}", "upgrade-direct": f"Upgrade only the direct {p['name']} to {v}",
             "remove": f"Remove {p['name']}"}[action]
    return {"id": None, "action": action, "version": v, "title": title, "why": why, "edits": edits,
            "facts": {"fixed": res["fixed"], "total": len(p["rows"]), "new": res["new"], "jump": jmp, "peer_conflicts": peer, "engine_ok": engine,
                      "deprecated": deprecated, "copies": len(p["copies"])}}


def value(p: dict, c: dict) -> float:
    """V = w1*fixed - w2*new - w3*breaking - w4*size, every part 0..1. Unknown counts as half, never as zero.
    An option known to add a vulnerability loses 1 more: the sandbox would reject it, so it never beats changing nothing."""
    f, w = c["facts"], weights()
    sev = {(r["component_id"], r["advisory"]): SEV_W[r["severity"]] for r in p["rows"]}
    fixed = sum(sev.get(tuple(x), 0) for x in f["fixed"]) / max(sum(sev.values()), 1)
    new = 0.5 if f["new"] is None else min(1.0, len(f["new"]) / 3)
    used = p["usage"]["n_imports"] > 0 or not p["usage"]["supported"]
    brk = 0.6 if c["action"] == "remove" else \
        {"none": 0.0, "patch": 0.05, "minor": 0.15, "unknown": 0.5, "major": 0.7 if used else 0.5}[f["jump"]]
    brk += 0.1 * any(x["jump"] == "major" for x in c.get("companions") or ())
    brk += 0.25 * bool(f.get("forced"))  # an override gives another package a version it does not ask for
    brk += 0.25 * bool(f["peer_conflicts"]) + 0.25 * (f["engine_ok"] is False) + 0.1 * f["deprecated"]
    if (f.get("dry_run") or {}).get("ok") is False:
        brk = 1.0
    parts = {"fixed": fixed, "new": new, "breaking": min(1.0, brk), "size": min(1.0, len(c["edits"]) / 4)}
    c["parts"] = {k: round(v, 3) for k, v in parts.items()}
    c["value"] = round(w["fixed"] * fixed - w["new"] * new - w["breaking"] * parts["breaking"] - w["size"] * parts["size"] - bool(f["new"]), 3)
    return c["value"]


def fact_line(c: dict, scores: bool = True) -> str:
    f = c["facts"]
    return (f"fixes {len(f['fixed'])} of {f['total']}; new advisories {'unknown' if f['new'] is None else len(f['new'])}; "
            f"version change {f['jump']}; conflicts: {'; '.join(f['peer_conflicts']) or 'none found'}; runtime supported: "
            f"{ {True: 'yes', False: 'no', None: 'unknown'}[f['engine_ok']]}"
            + (f"; forced on {f['forced'][0]['by']}, which asks for {f['forced'][0]['range']}" if f.get("forced") else "")
            + (f"; dry run: {f['dry_run']['text']}" if f.get("dry_run") else "") + (f"; V={c['value']}" if scores else ""))


def brief(p: dict, cands: list[dict], facts: bool = True) -> str:
    """The text an agent reads. facts=False hides the measured facts (the ablation and the single-prompt baseline)."""
    lines = [f"PACKAGE {p['key']} (risk score {p['score']}, {p['band']})",
             "Installed copies: " + "; ".join(f"{c['version']} at {c['path'] or 'unknown place'}" + (" [direct]" if c["direct"] else "")
                                              + (" [bundled, cannot be changed]" if c["bundled"] else "") for c in p["copies"][:8]),
             "Advisories: " + "; ".join(f"{r['advisory']} {r['severity']} in {r['version']} ({(r['summary'] or '')[:90]})" for r in p["rows"][:12]),
             f"Use in the application: {p['usage']['n_imports']} import(s), {p['usage']['n_uses']} use(s)"
             + ("" if p["usage"]["supported"] else " (scan not supported for this language)")
             + "".join(f"\n  {u['file']}:{u['line']} {u['excerpt'][:120]}" for u in (p["usage"]["imports"] + p["usage"]["uses"])[:7]), "OPTIONS"]
    for c in cands:
        lines.append(f"{c['id']}: {c['title']}" + (f" ({c['why']}) | {fact_line(c)}" if facts else ""))
    return "\n".join(lines)
