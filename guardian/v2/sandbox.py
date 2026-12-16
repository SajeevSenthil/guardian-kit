"""The isolated container: the only place where repository or package code ever runs.

No host folder is mounted and no environment is passed in: the clone is copied into the container. The install step
has network access; then the container is taken off every network, that is checked, and only then the tests run.
"""

from __future__ import annotations

import json
import re
import secrets
import time
from pathlib import Path

from .proc import run as _run
from .reasoning.candidates import python_version
from .tools import find_tool

LIMITS = ["--memory", "3g", "--cpus", "2", "--pids-limit", "1024", "--security-opt", "no-new-privileges", "--cap-drop", "NET_RAW",
          "--cap-drop", "MKNOD"]
NEEDS_COMPILER = re.compile(r"gcc|g\+\+|cc1|unable to execute|No such file or directory: 'c|pg_config|make: not found|not find any Python|node-gyp", re.I)

# the registry or the network failed, not the project: retried, and never held against a fix
TRANSIENT = re.compile(r"npm (?:ERR!|error) code (?:E(?:408|409|425|429|5\d\d)|ECONNRESET|ECONNREFUSED|ETIMEDOUT|ESOCKETTIMEDOUT|EAI_AGAIN|ENOTFOUND|"
                       r"ERR_SOCKET_TIMEOUT)\b|Read timed out|Temporary failure in name resolution|Connection (?:reset by peer|broken)|"
                       r"HTTP error (?:429|5\d\d)|(?:429|5\d\d) (?:Client|Server) Error")
PAUSES = (5, 20)  # seconds before the second and the third try


def docker() -> tuple[str | None, str]:
    """(path, "") when the daemon answers, else (None, reason)."""
    exe = find_tool("docker")
    if not exe:
        return None, "docker is not installed, so the repository's code was not run"
    if _run([exe, "info"], timeout=40).returncode:
        return None, "docker is installed but not running (start Docker Desktop)"
    return exe, ""


def test_plan(root: Path, legacy: bool = False) -> dict | None:
    """How to install and test the project in `root`. `test` is None when there is no test suite."""
    pj = root / "package.json"
    if pj.exists():
        j = json.loads(pj.read_text(encoding="utf-8"))
        t = (j.get("scripts") or {}).get("test", "")
        flags = "--no-audit --no-fund" + (" --legacy-peer-deps" if legacy else "")
        m = re.search(r"FROM\s+(?:--\S+\s+)?node:(\d+)", _read(root / "Dockerfile"), re.I)
        node = m.group(1) if m and 14 <= int(m.group(1)) <= 24 else "20"
        return {"eco": "npm", "image": f"node:{node}-bookworm-slim" if int(node) >= 16 else f"node:{node}-slim", "full": f"node:{node}",
                "install": f"npm {'ci' if (root / 'package-lock.json').exists() else 'install'} {flags}",
                "test": "npm test" if t and "no test specified" not in t else None}
    if any((root / f).exists() for f in ("requirements.txt", "pyproject.toml", "setup.py")):
        has = any(root.glob("test*/**/*.py")) or any(root.glob("**/test_*.py")) or (root / "pytest.ini").exists()
        reqs = [f for f in ("requirements.txt", "requirements-dev.txt", "requirements-test.txt", "dev-requirements.txt", "test-requirements.txt")
                if (root / f).exists()]
        req = "pip install " + (" ".join(f"-r {f}" for f in reqs) if reqs else ".")
        py = python_version(root)
        return {"eco": "pypi", "image": f"python:{py}-slim", "full": f"python:{py}",
                "install": f"python -m venv /venv && . /venv/bin/activate && pip install -q --upgrade pip && {req}"
                           + (" && (python -c 'import pytest' 2>/dev/null || pip install pytest)" if has else ""),
                "test": ". /venv/bin/activate && python -m pytest -q" if has else None}
    if (root / "go.mod").exists():
        return {"eco": "golang", "image": "golang:1.24", "full": "golang:1.24", "install": "go mod download", "test": "go test ./..."}
    return None


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""


def counts(text: str) -> dict | None:
    """{passed, failed} from pytest, mocha, jest, tap or node:test output; None when not recognised."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    for ok, bad in ((r"(\d+) passed", r"(\d+) failed"), (r"(\d+) passing", r"(\d+) failing"), (r"# pass\s+(\d+)", r"# fail\s+(\d+)")):
        a, b = re.findall(ok, text), re.findall(bad, text)
        if a or b:
            return {"passed": int(a[-1]) if a else 0, "failed": int(b[-1]) if b else 0}
    return None


class Box:
    """One container. Use as a context manager: it is always removed."""

    def __init__(self, exe: str, image: str, folder: Path):
        self.exe, self.image, self.folder, self.name = exe, image, folder, f"guardian-{secrets.token_hex(5)}"

    @staticmethod
    def create_cmd(exe: str, image: str, name: str) -> list[str]:
        return [exe, "create", "--name", name, *LIMITS, "-w", "/app", "--entrypoint", "sh", image, "-c", "sleep 3600"]

    def __enter__(self) -> "Box":
        for cmd in (self.create_cmd(self.exe, self.image, self.name), [self.exe, "cp", f"{self.folder}/.", f"{self.name}:/app"],
                    [self.exe, "start", self.name]):
            r = _run(cmd, timeout=900)
            if r.returncode:
                self.__exit__()
                raise RuntimeError(f"container could not start: {(r.stderr or r.stdout).strip()[-200:]}")
        return self

    def __exit__(self, *a) -> None:
        _run([self.exe, "rm", "-f", "-v", self.name], timeout=120)

    def sh(self, script: str, timeout: int):
        return _run([self.exe, "exec", "-w", "/app", self.name, "sh", "-c", script], timeout=timeout)

    def cut_network(self) -> bool:
        """Leave every network and confirm it. False = still connected: the caller must not run the tests."""
        def nets():
            r = _run([self.exe, "inspect", "-f", "{{json .NetworkSettings.Networks}}", self.name], timeout=40)
            return json.loads(r.stdout or "null") if r.returncode == 0 else None
        for n in nets() or {}:
            _run([self.exe, "network", "disconnect", "-f", n, self.name], timeout=40)
        return nets() == {}


def run_tests(exe: str, folder: Path, log: Path, *, legacy: bool = False, load: list[tuple[str, str]] = (), say=lambda s: None) -> dict:
    """Install and test `folder` in a fresh container.
    {install: ok|fail|none, tests: ok|fail|none, counts, image, network_off, loads: {name: bool}, seconds, detail}"""
    plan = test_plan(folder, legacy)
    res = {"install": "none", "tests": "none", "counts": None, "image": None, "network_off": None, "loads": {}, "seconds": 0, "detail": "",
           "command": None}
    if not plan:
        return {**res, "detail": "no supported project found (package.json, requirements.txt, pyproject.toml or go.mod)"}
    t0, text = time.monotonic(), []
    for image in dict.fromkeys([plan["image"], plan["full"]]):
        try:
            with Box(exe, image, folder) as box:
                res.update(image=image, command=plan["test"])
                say(f"installing dependencies in {image}")
                r = box.sh(plan["install"], 1200)
                text += [f"# image {image}\n$ {plan['install']}", r.stdout, r.stderr]
                out = r.stdout + r.stderr
                for pause in PAUSES:
                    if not r.returncode or not TRANSIENT.search(out):
                        break
                    say(f"the package registry did not answer properly ({_reason(out) or 'network error'}): trying again")
                    time.sleep(pause)
                    r = box.sh(plan["install"], 1200)
                    out = r.stdout + r.stderr
                    text += ["$ the same install again", out]
                if r.returncode and TRANSIENT.search(out):
                    res.update(install="error", detail=f"the package registry or the network failed three times ({_reason(out) or 'network error'})")
                    break
                if r.returncode:
                    res.update(install="fail", detail=_reason(out) or f"exit {r.returncode}")
                    if image != plan["full"] and NEEDS_COMPILER.search(out):
                        say("a package has to be compiled: trying the full image")
                        continue
                    break
                res.update(install="ok", detail="")
                res["network_off"] = box.cut_network()
                if not res["network_off"]:
                    res["detail"] = "the container could not be taken off the network, so no code was run"
                    break
                for eco, name in load:
                    q = name.replace("'", "")
                    c = box.sh(f"node -e \"import('{q}').then(()=>process.exit(0),e=>{{console.error(e);process.exit(1)}})\"" if eco == "npm"
                               else f". /venv/bin/activate && python -c 'import {q}'", 60)
                    res["loads"][name] = c.returncode == 0
                    text += [f"$ load {name}  (no network): exit {c.returncode}", c.stderr[-600:] if c.returncode else ""]
                if plan["test"]:
                    say(f"running {plan['test'].split('&& ')[-1]} without network")
                    r = box.sh(plan["test"], 420)
                    out = r.stdout + "\n" + r.stderr
                    text += [f"$ {plan['test']}  (no network): exit {r.returncode}", out]
                    res.update(tests="ok" if r.returncode == 0 else "fail", counts=counts(out))
                    if r.returncode:
                        res["detail"] = "timed out" if r.returncode == 124 else _reason(out) or f"exit {r.returncode}"
                        if plan["eco"] == "pypi" and r.returncode == 5:  # pytest: no tests collected
                            res.update(tests="none", detail="pytest found no tests")
                else:
                    res["detail"] = "the repository has no test suite"
                break
        except RuntimeError as e:
            res.update(install="error", detail=str(e))
            text.append(str(e))
            break
    res["seconds"] = round(time.monotonic() - t0, 1)
    log.write_text("\n".join(text), encoding="utf-8")
    return res


def _reason(out: str) -> str:
    """The most telling line of a failed command."""
    out = re.sub(r"\x1b\[[0-9;]*m", "", out)
    for rx in (r"^E\s+(\w*Error.*)$", r"^(ERROR: (?!Failed to build|Command).*)$", r"npm (?:ERR!|error) (?:code )?(E[A-Z]+.*)$", r"^\s*(\w*Error: .*)$",
               r"^(FAILED .*)$", r"^(not ok .*)$", r"^(error: .*)$", r"npm (?:ERR!|error) (.+)$"):
        m = re.search(rx, out, re.M)
        if m:
            return m.group(1).strip()[:220]
    return ""
