"""Edits to a throwaway clone, plan hashes, and the npm lockfile step. Nothing here runs repository code."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from .proc import run as _run
from .semver import jump, satisfies
from .tools import find_tool
from .workspace import Workspace

HASHED = ("id", "component_id", "ecosystem", "name", "from_version", "to_version", "targets", "target_pairs", "edits", "kind", "action")
NPM_LOCK = ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]


def plan_hash(plan: dict) -> str:
    body = {k: plan.get(k) for k in HASHED} | {"patch_sha256": plan.get("patch_sha256")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def rmtree(d: Path) -> None:
    if d.exists():
        shutil.rmtree(d, onerror=lambda f, p, e: (os.chmod(p, 0o700), f(p)))


def clone(ws: Workspace, name: str) -> Path:
    d = ws.dir / "work" / name
    rmtree(d)
    d.parent.mkdir(parents=True, exist_ok=True)
    r = _run(["git", "-c", "core.autocrlf=false", "clone", "-q", "--no-hardlinks", "--no-recurse-submodules",
              "-c", f"core.hooksPath={ws.dir / '.nohooks'}", str(ws.src), str(d)])
    if r.returncode:
        raise RuntimeError(f"clone failed: {r.stderr.strip()[-200:]}")
    _run(["git", "config", "core.autocrlf", "false"], cwd=d)
    return d


def _inside(root: Path, rel: str) -> Path:
    p = (root / rel).resolve()
    if root.resolve() not in p.parents:
        raise RuntimeError(f"edit outside the clone refused: {rel}")
    return p


def apply_edit(root: Path, e: dict) -> None:
    p = _inside(root, e["file"])
    raw = p.read_bytes().decode("utf-8")
    nl = "\r\n" if "\r\n" in raw else "\n"
    if e["kind"] == "replace_line":
        lines = raw.splitlines(keepends=True)
        i = e["line"] - 1
        if i < len(lines) and lines[i].rstrip("\r\n") == e["new"]:
            return  # two approved plans share this change
        if i >= len(lines) or lines[i].rstrip("\r\n") != e["old"]:
            raise RuntimeError(f"{e['file']}:{e['line']} no longer reads {e['old']!r}")
        # a removed line becomes empty, so the line numbers of other approved edits stay valid
        lines[i] = e["new"] + lines[i][len(lines[i].rstrip("\r\n")):]
        p.write_bytes("".join(lines).encode("utf-8"))
    elif e["kind"] == "append_line":
        p.write_bytes((raw + ("" if not raw or raw.endswith("\n") else nl) + e["new"] + nl).encode("utf-8"))
    elif e["kind"] in ("json_set", "json_del"):
        j = json.loads(raw)
        cur = j
        for k in e["path"][:-1]:
            if isinstance(cur.get(k), str):  # overrides: {"a": "1.0"} -> {"a": {".": "1.0"}} keeps the old meaning
                cur[k] = {".": cur[k]}
            cur = cur.setdefault(k, {})
        if e["kind"] == "json_set":
            cur[e["path"][-1]] = e["value"]
        else:
            cur.pop(e["path"][-1], None)
        m = re.search(r'\n([ \t]+)"', raw)
        ind = m.group(1) if m else "  "
        text = json.dumps(j, indent="\t" if "\t" in ind else len(ind), ensure_ascii=False) + "\n"
        p.write_bytes(text.replace("\n", nl).encode("utf-8"))
    else:
        raise RuntimeError(f"unknown edit kind {e['kind']}")


# ---------- npm lockfile ----------
def lock_name(path: str) -> str:
    return path.rpartition("node_modules/")[2]


def read_lock(d: Path) -> dict[str, dict]:
    """{lock path: entry} of package-lock.json v2/v3 (v1 is converted to the same shape)."""
    p = d / "package-lock.json"
    if not p.exists():
        return {}
    j = json.loads(p.read_text(encoding="utf-8"))
    if j.get("packages"):
        return {k: v for k, v in j["packages"].items() if "node_modules/" in k}
    out: dict[str, dict] = {}

    def walk(deps, prefix):
        for n, e in (deps or {}).items():
            path = f"{prefix}node_modules/{n}"
            out[path] = {"version": e.get("version"), "inBundle": e.get("bundled", False), "dev": e.get("dev", False),
                         "dependencies": e.get("requires") if isinstance(e.get("requires"), dict) else {}}
            walk(e.get("dependencies"), path + "/")
    walk(j.get("dependencies"), "")
    return out


def forced(lock: dict[str, dict], name: str) -> list[dict]:
    """Packages of a resolved tree that get `name` in a version outside the range they declare, with a breaking jump:
    [{by, range, version}]. Only an override can do that; npm does not warn about it."""
    out = []
    for path, e in lock.items():
        rng = (e.get("dependencies") or {}).get(name) if path else None
        if not isinstance(rng, str):
            continue
        at, got = path, None
        while got is None:  # node looks in the package's own folder first, then upwards
            got = (lock.get(f"{at}/node_modules/{name}" if at else f"node_modules/{name}") or {}).get("version")
            if not at:
                break
            at = at.rpartition("/node_modules/")[0]
        base = re.search(r"\d+(\.\d+)*", rng)
        if got and base and satisfies(got, rng) is False and jump(base.group(), got) == "major":
            out.append({"by": f"{lock_name(path)} {e.get('version')}", "range": rng, "version": got})
    return out


def pulls(lock: dict[str, dict], name: str) -> set[tuple[str, str]]:
    """Every (package, version) that the installed copies of `name` bring in, themselves included."""
    out, seen, todo = set(), set(), [p for p in lock if lock_name(p) == name]
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        e = lock[path]
        out.add((lock_name(path), e.get("version")))
        for dep in {**(e.get("dependencies") or {}), **(e.get("optionalDependencies") or {}), **(e.get("peerDependencies") or {})}:
            at = path
            while True:  # node looks in the package's own folder first, then in every folder above it
                hit = f"{at}/node_modules/{dep}" if at else f"node_modules/{dep}"
                if hit in lock or not at:
                    break
                at = at.rpartition("/node_modules/")[0]
            if hit in lock:
                todo.append(hit)
    return out


def _strip(d: Path, names: set[str]) -> None:
    """Forget the locked copies of the packages being changed: npm keeps old entries when only `overrides` changed."""
    p = d / "package-lock.json"
    if not p.exists():
        return
    j = json.loads(p.read_text(encoding="utf-8"))
    if not j.get("packages"):
        return  # v1 lockfile: npm rebuilds the tree itself
    gone = [k for k, v in j["packages"].items() if "node_modules/" in k and lock_name(k) in names and not v.get("inBundle")]
    for k in list(j["packages"]):
        if any(k == g or k.startswith(g + "/") for g in gone):
            del j["packages"][k]
    j.pop("dependencies", None)  # v2 duplicate tree; npm writes it again from `packages`
    p.write_text(json.dumps(j, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def npm_lock(d: Path, names: set[str], timeout: int = 420) -> dict:
    """Regenerate package-lock.json (no scripts, no install). {ok, legacy, conflict, log}"""
    npm = find_tool("npm") or shutil.which("npm.cmd")
    if not npm:
        return {"ok": None, "legacy": False, "conflict": None, "log": "npm is not installed"}
    _strip(d, names)
    r = _run([npm, *NPM_LOCK], cwd=d, timeout=timeout)
    log = f"$ npm {' '.join(NPM_LOCK)}\n{r.stdout}\n{r.stderr}"
    if r.returncode == 0:
        return {"ok": True, "legacy": False, "conflict": None, "log": log}
    if "ERESOLVE" not in log:
        m = re.search(r"npm (?:ERR!|error) (?!code)(.+)", log)
        return {"ok": False, "legacy": False, "conflict": (m.group(1) if m else f"npm exit {r.returncode}")[:240], "log": log}
    conflict = "peer-dependency conflict"
    f = re.search(r"Found: (\S+)", log)
    w = re.search(r"(?:peer|peerOptional) (\S+?@\"[^\"]*\") from (\S+)", log)
    if w:
        conflict = f"{w.group(2)} needs peer {w.group(1)}" + (f" but {f.group(1)} was found" if f else "")
    r = _run([npm, *NPM_LOCK, "--legacy-peer-deps"], cwd=d, timeout=timeout)
    log += f"\n$ npm {' '.join(NPM_LOCK)} --legacy-peer-deps\n{r.stdout}\n{r.stderr}"
    return {"ok": r.returncode == 0, "legacy": True, "conflict": conflict, "log": log}


def npm_dry_run(ws: Workspace, root: str, edits: list[dict], names: set[str]) -> dict:
    """Resolve the edited manifest in a temporary folder. Adds `lock` = the resulting {path: entry}."""
    src = ws.src / root
    pj = json.loads((src / "package.json").read_text(encoding="utf-8"))
    specs = [str(v) for s in ("dependencies", "devDependencies", "optionalDependencies") for v in (pj.get(s) or {}).values()]
    full = bool(pj.get("workspaces")) or any(v.startswith(("file:", "link:", "workspace:")) for v in specs)
    with tempfile.TemporaryDirectory(prefix="guardian-dry-", ignore_cleanup_errors=True) as t:
        top = Path(t) / "r"
        if full:
            shutil.copytree(ws.src, top, ignore=shutil.ignore_patterns(".git", "node_modules"), symlinks=True)
        else:
            (top / root).mkdir(parents=True)
            for f in ("package.json", "package-lock.json", "npm-shrinkwrap.json"):
                if (src / f).exists():
                    shutil.copy(src / f, top / root / f)
        for e in edits:
            apply_edit(top, e)
        r = npm_lock(top / root, names)
        r["lock"] = read_lock(top / root) if r["ok"] else {}
        return r
