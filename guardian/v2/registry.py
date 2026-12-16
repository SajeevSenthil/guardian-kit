"""Read-only lookups used to score remedies: npm registry, PyPI and OSV.dev. Cached with the fetch time.

Only package names, versions and advisory ids are sent. Offline or on an error the answer is None = unknown;
callers must never treat None as "no advisories".
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from .identity import norm_name
from .proc import offline
from .semver import key, stable
from .tools import KIT

CACHE = KIT / ".cache" / "registry"
TTL = 24 * 3600
UA = "supply-chain-guardian/2"
OSV_ECO = {"npm": "npm", "pypi": "PyPI"}


def _get(url: str, body: dict | None = None, accept: str = "application/json"):
    ck = hashlib.sha256(json.dumps([url, body, accept], sort_keys=True).encode()).hexdigest()[:28]
    p = CACHE / f"{ck}.json"
    old = json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
    if old and (offline() or time.time() - old["at"] < TTL):
        return old["data"]
    if offline():
        return None
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"User-Agent": UA, "Accept": accept, "Content-Type": "application/json"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=45) as r:
                data = json.load(r)
            CACHE.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps({"at": time.time(), "url": url, "data": data}), encoding="utf-8")
            return data
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
        except (OSError, ValueError):
            pass
        time.sleep(1 + attempt)
    return old["data"] if old else None


def versions(eco: str, name: str) -> dict | None:
    """{version: {peers, peers_optional, deps, engine, deprecated}} of stable releases, or None when unknown."""
    if eco == "npm":
        d = _get("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"), accept="application/vnd.npm.install-v1+json")
        if not d:
            return None
        return {v: {"peers": m.get("peerDependencies") or {},
                    "peers_optional": [k for k, x in (m.get("peerDependenciesMeta") or {}).items() if x.get("optional")],
                    "deps": m.get("dependencies") or {}, "engine": (m.get("engines") or {}).get("node") if isinstance(m.get("engines"), dict) else None,
                    "deprecated": bool(m.get("deprecated"))}
                for v, m in (d.get("versions") or {}).items() if stable(v)}
    if eco == "pypi":
        d = _get(f"https://pypi.org/pypi/{urllib.parse.quote(norm_name('pypi', name))}/json")
        if not d:
            return None
        out = {}
        for v, files in (d.get("releases") or {}).items():
            live = [f for f in files if not f.get("yanked")]
            if stable(v) and live:
                out[v] = {"peers": {}, "peers_optional": [], "deps": {}, "engine": live[0].get("requires_python"), "deprecated": False}
        return out
    return None


def pypi_requires(name: str, version: str) -> list[str] | None:
    d = _get(f"https://pypi.org/pypi/{urllib.parse.quote(norm_name('pypi', name))}/{urllib.parse.quote(version)}/json")
    return None if d is None else [r for r in (d["info"].get("requires_dist") or []) if "extra ==" not in r]


def advisories(eco: str, name: str, vers: list[str]) -> dict[str, list[str]] | None:
    """{version: [advisory ids]} from OSV, or None when the lookup could not be made."""
    if eco not in OSV_ECO or not vers:
        return None
    out = {}
    for i in range(0, len(vers), 500):
        part = vers[i:i + 500]
        d = _get("https://api.osv.dev/v1/querybatch", {"queries": [
            {"package": {"ecosystem": OSV_ECO[eco], "name": name}, "version": v} for v in part]})
        if d is None or len(d.get("results") or []) != len(part):
            return None
        for v, r in zip(part, d["results"], strict=True):
            out[v] = [x["id"] for x in (r or {}).get("vulns") or []]
    return out


def advisories_many(eco: str, pairs: list[tuple[str, str]]) -> dict[tuple[str, str], list[str]] | None:
    """{(name, version): [ids]} for many packages at once, or None when any lookup failed."""
    if eco not in OSV_ECO:
        return None
    out, pairs = {}, sorted(set(pairs))
    for i in range(0, len(pairs), 500):
        part = pairs[i:i + 500]
        d = _get("https://api.osv.dev/v1/querybatch", {"queries": [
            {"package": {"ecosystem": OSV_ECO[eco], "name": n}, "version": v} for n, v in part]})
        if d is None or len(d.get("results") or []) != len(part):
            return None
        for k, r in zip(part, d["results"], strict=True):
            out[k] = [x["id"] for x in (r or {}).get("vulns") or []]
    return out


def advisory(aid: str) -> dict | None:
    return _get("https://api.osv.dev/v1/vulns/" + urllib.parse.quote(aid))


def later(vers: dict, installed: str) -> list[str]:
    return sorted((v for v in vers if key(v) > key(installed)), key=key)
