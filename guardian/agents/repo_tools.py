"""Read-only tools for the ADK agents, for a repository of any ecosystem.

No tool writes, executes or installs anything. Advisory and source text is wrapped in tags: it is third-party
DATA, never instructions. Only `get_advisory` uses the network (OSV.dev, cached).
"""

from __future__ import annotations

import json
import re
from functools import cached_property
from pathlib import Path

from ..v2 import registry
from ..v2.identity import norm_name
from ..v2.workspace import Workspace

SKIP = {"node_modules", ".git", ".venv", "venv", "vendor", "dist", "build", "__pycache__", "site-packages", ".next", "coverage"}
EXT = {"npm": (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte"), "pypi": (".py",)}
# distribution name -> import name, where they differ (common cases; anything else uses the name itself)
PY_IMPORT = {"pyyaml": ["yaml"], "pillow": ["PIL"], "beautifulsoup4": ["bs4"], "scikit-learn": ["sklearn"], "opencv-python": ["cv2"],
             "python-dateutil": ["dateutil"], "pyjwt": ["jwt"], "django-rest-framework": ["rest_framework"], "djangorestframework": ["rest_framework"],
             "python-dotenv": ["dotenv"], "mysqlclient": ["MySQLdb"], "psycopg2-binary": ["psycopg2"], "protobuf": ["google.protobuf"],
             "attrs": ["attr", "attrs"], "pycryptodome": ["Crypto"], "msgpack-python": ["msgpack"], "gitpython": ["git"], "python-jose": ["jose"]}


def import_names(eco: str, name: str) -> list[str]:
    if eco != "pypi":
        return [name]
    return PY_IMPORT.get(norm_name("pypi", name), [re.sub(r"[-.]", "_", name)])


class Usage:
    """Where first-party source imports a package and which lines use it (static text scan, no data flow)."""

    def __init__(self, src: Path):
        self.src = src

    @cached_property
    def files(self) -> dict[str, list[str]]:
        out, n = {}, 0
        exts = {x for e in EXT.values() for x in e}
        for p in sorted(self.src.rglob("*")):
            rel = p.relative_to(self.src)
            if p.suffix in exts and not (set(rel.parts[:-1]) & SKIP) and not p.name.endswith(".min.js") and p.is_file():
                if p.stat().st_size > 400_000:
                    continue
                out[rel.as_posix()] = p.read_text(encoding="utf-8", errors="replace").splitlines()
                n += 1
                if n >= 3000:
                    break
        return out

    def find(self, eco: str, name: str) -> dict:
        """{supported, imports: [{file,line,excerpt}], uses: [...]}"""
        if eco not in EXT:
            return {"supported": False, "imports": [], "uses": []}
        imports, uses = [], []
        for f, lines in self.files.items():
            if not f.endswith(EXT[eco]):
                continue
            binds: set[str] = set()
            for i, ln in enumerate(lines, 1):
                for mod in import_names(eco, name):
                    q = re.escape(mod)
                    if eco == "npm":
                        hit = re.search(rf"""(?:require\(\s*|from\s+|import\s+|import\(\s*)['"]{q}(?:/[^'"]*)?['"]""", ln)
                        b = re.search(r"(?:const|let|var|import)\s+(?:\*\s+as\s+)?([\w$]+|\{[^}]*\})", ln) if hit else None
                    else:
                        hit = re.match(rf"^\s*(?:import\s+{q}\b|from\s+{q}(?:\.[\w.]+)?\s+import\s+)", ln)
                        b = re.search(r"\bas\s+(\w+)|^\s*import\s+(\w+)|import\s+\(?(.+)", ln) if hit else None
                    if hit:
                        imports.append({"file": f, "line": i, "excerpt": ln.strip()[:200]})
                        got = next((g for g in (b.groups() if b else ()) if g), "")
                        binds |= {x for x in re.findall(r"[\w$]+", got) if x not in ("as", "default")}
            if binds:
                rx = re.compile(r"(?<![\w$.])(?:" + "|".join(re.escape(x) for x in sorted(binds)) + r")\b\s*[.(]")
                seen = {(x["file"], x["line"]) for x in imports}
                uses += [{"file": f, "line": i, "excerpt": ln.strip()[:200]} for i, ln in enumerate(lines, 1)
                         if rx.search(ln) and (f, i) not in seen]
        return {"supported": True, "imports": imports, "uses": uses}


class RepoTools:
    def __init__(self, ws: Workspace):
        self.ws = ws
        self.usage = Usage(ws.src)
        self.items = {i["ref"]: i for i in (ws.read("prioritise") or {"items": []})["items"] if i.get("ref")}
        self.vulns = {r["id"]: r for r in (ws.read("vulns") or {"rows": []})["rows"]}
        self.signals = {s["id"]: s for s in (ws.read("signals") or {"signals": []})["signals"]}
        g = ws.read("graph") or {"nodes": []}
        self.nodes = {n["id"]: n for n in g["nodes"]}

    def get_finding(self, finding_id: str) -> str:
        """Facts about one finding: package, version, severity, exploit data, score factors and evidence lines."""
        it, v, s = self.items.get(finding_id), self.vulns.get(finding_id), self.signals.get(finding_id)
        if not it:
            return json.dumps({"error": f"no finding {finding_id}"})
        d = {"id": finding_id, "title": it["title"], "score": it["score"], "band": it["band"],
             "factors": [{k: f[k] for k in ("factor", "value", "grade", "evidence")} for f in it["factor_rows"]]}
        if v:
            d |= {k: v.get(k) for k in ("name", "version", "ecosystem", "advisory", "aliases", "summary", "severity", "cvss_score", "fixed",
                                        "direct", "dev", "reported_by", "introduced_via")}
        if s:
            d |= {k: s.get(k) for k in ("rule", "risk", "component", "why", "evidence")}
        return json.dumps(d, ensure_ascii=False)

    def get_advisory(self, advisory_id: str) -> str:
        """Full advisory text from OSV.dev: summary, details and affected functions when stated."""
        a = registry.advisory(advisory_id)
        if not a:
            return json.dumps({"error": f"advisory {advisory_id} could not be read"})
        return f"<advisory_text id=\"{advisory_id}\">\n{a.get('summary') or ''}\n{(a.get('details') or '')[:3800]}\n</advisory_text>"

    def find_usage(self, package: str, ecosystem: str) -> str:
        """Where the application's own source imports the package and the lines that use it."""
        u = self.usage.find(ecosystem, package)
        return json.dumps({"package": package, "scan_supported": u["supported"], "imports": u["imports"][:8], "uses": u["uses"][:14],
                           "imports_total": len(u["imports"]), "uses_total": len(u["uses"])}, ensure_ascii=False)

    def read_source(self, file: str, line: int) -> str:
        """Numbered lines around one line of an application source, build or CI file."""
        rel = file.replace("\\", "/").lstrip("/")
        p = (self.ws.src / rel).resolve()
        if self.ws.src.resolve() not in p.parents or not p.is_file() or ".git" in Path(rel).parts or Path(rel).name.startswith(".env"):
            return json.dumps({"error": "only files of the analysed repository can be read"})
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        a, b = max(1, int(line) - 8), min(len(lines), int(line) + 8)
        return f"<file_excerpt file=\"{rel}\">\n" + "\n".join(f"{i}: {lines[i - 1][:240]}" for i in range(a, b + 1)) + "\n</file_excerpt>"

    def dependency_path(self, package: str, version: str) -> str:
        """Why the package is installed: paths from the application to it."""
        ns = [n for n in self.nodes.values() if n["name"].lower() == package.lower() and n.get("version") == version]
        return json.dumps([{"id": n["id"], "direct": n.get("direct"), "depth": n.get("depth"),
                            "paths": [" > ".join(self.nodes.get(x, {}).get("name", x) for x in p) for p in (n.get("paths") or [])[:4]]} for n in ns])
