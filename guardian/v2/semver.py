"""Version ordering and npm range matching (the subset that appears in peerDependencies and engines)."""

from __future__ import annotations

import re

STABLE = re.compile(r"^v?\d+(\.\d+){0,3}$")


def key(v: str) -> tuple:
    nums = [int(x) for x in re.findall(r"\d+", (v or "0").split("-")[0].split("+")[0])[:4]]
    return tuple(nums + [0] * (4 - len(nums)))


def stable(v: str) -> bool:
    return bool(STABLE.match(v or ""))


def jump(a: str | None, b: str | None) -> str:
    """none | patch | minor | major. For 0.x releases a minor bump counts as major (semver allows breaking)."""
    if not a or not b:
        return "unknown"
    x, y = key(a), key(b)
    if x == y:
        return "none"
    if x[0] != y[0] or (x[0] == 0 and x[1] != y[1]):
        return "major"
    return "minor" if x[1] != y[1] else "patch"


def _bounds(tok: str) -> tuple[tuple, tuple | None] | None:
    """One comparator -> (inclusive low, exclusive high). None = cannot parse."""
    tok = tok.strip()
    if tok in ("", "*", "x", "X", "latest"):
        return (0, 0, 0, 0), None
    m = re.match(r"^(\^|~>?|>=|<=|>|<|=)?\s*v?(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?", tok)
    if not m:
        return None
    op, parts = m.group(1) or "", [p for p in m.groups()[1:] if p is not None and p not in "xX*"]
    n = [int(p) for p in parts]
    lo = tuple(n + [0] * (4 - len(n)))

    def bump(i):
        return tuple([*n[:i], n[i] + 1] + [0] * (3 - i))
    if op == "^":
        i = next((k for k, p in enumerate(n) if p), len(n) - 1)
        return lo, bump(i)
    if op in ("~", "~>"):
        return lo, bump(min(1, len(n) - 1))
    if op == ">=":
        return lo, None
    if op == ">":
        return (*lo[:3], 1) if len(n) == 3 else bump(len(n) - 1), None
    if op == "<":
        return (0, 0, 0, 0), lo
    if op == "<=":
        return (0, 0, 0, 0), (*lo[:3], 1) if len(n) == 3 else bump(len(n) - 1)
    return (lo, (*lo[:3], 1)) if len(n) == 3 else (lo, bump(len(n) - 1))


def satisfies(version: str, rng: str) -> bool | None:
    """True / False, or None when the range uses syntax we do not parse (unknown is never a pass)."""
    v = key(version)
    unknown = False
    for alt in (rng or "*").split("||"):
        alt = re.sub(r"(\^|~>?|>=|<=|>|<|=)\s+", r"\1", alt.strip())
        h = re.match(r"^(\S+)\s+-\s+(\S+)$", alt)
        toks = [f">={h.group(1)}", f"<={h.group(2)}"] if h else (alt.split() or ["*"])
        bs = [_bounds(t) for t in toks]
        if any(b is None for b in bs):
            unknown = True
            continue
        if all(v >= lo and (hi is None or v < hi) for lo, hi in bs):
            return True
    return None if unknown else False
