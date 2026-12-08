#!/usr/bin/env python3
"""Look up known vulnerabilities for a repository's locked dependencies in OSV (osv.dev).

  python3 osv_lookup.py --repo . [--offline] [--out osv.json]

Reads package-lock.json (v1-v3), requirements*.txt (exact `==` pins only), Pipfile.lock, poetry.lock and
go.mod. Sends only package name, ecosystem and version to https://api.osv.dev/v1/querybatch (documented
at google.github.io/osv.dev/post-v1-querybatch/: results come back in query order; a query with no known
vulnerabilities returns an empty object; queries with too many results return `next_page_token`, which
is followed). With --offline nothing is sent and the result is marked incomplete.

Each hit is located at its line in the lockfile, so it can become a FORTRESS finding whose snippet is
verbatim text from the repository (the same location check as code findings, audit A1).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

API = "https://api.osv.dev/v1/querybatch"
BATCH = 500  # OSV documents no per-batch limit; stay well below the response-size cap
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "vendor", ".fortress"}


def _pypi_name(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n).lower()  # PEP 503 normalization; OSV uses normalized PyPI names


def _line_of(lines: list, *needles) -> int:
    """First line containing every needle, or 0 if none does (the hit is then reported without a
    snippet rather than pinned to a guessed line)."""
    for i, ln in enumerate(lines, 1):
        if all(n in ln for n in needles):
            return i
    return 0


def parse_package_lock(text: str) -> list:
    d = json.loads(text)
    lines = text.splitlines()
    out = []
    if isinstance(d.get("packages"), dict):  # lockfileVersion 2 and 3
        for key, meta in d["packages"].items():
            if not key or "node_modules/" not in key or not isinstance(meta, dict) or "version" not in meta:
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[1]
            out.append(("npm", name, meta["version"], _line_of(lines, f'"{key}"')))
    else:  # lockfileVersion 1
        def walk(deps):
            for name, meta in (deps or {}).items():
                if isinstance(meta, dict) and "version" in meta:
                    # The package's own entry is `"name": {`; a bare `"name"` may be another package's requires.
                    out.append(("npm", name, meta["version"],
                                _line_of(lines, f'"{name}": {{') or _line_of(lines, f'"{name}"')))
                    walk(meta.get("dependencies"))
        walk(d.get("dependencies"))
    return out


def parse_requirements(text: str) -> list:
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        ln = raw.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)\s*(?:;.*)?$", ln)
        if m:
            out.append(("PyPI", _pypi_name(m.group(1)), m.group(2), i))
    return out


def parse_pipfile_lock(text: str) -> list:
    d = json.loads(text)
    lines = text.splitlines()
    out = []
    for section in ("default", "develop"):
        for name, meta in (d.get(section) or {}).items():
            v = (meta or {}).get("version", "")
            if v.startswith("=="):
                out.append(("PyPI", _pypi_name(name), v[2:],
                            _line_of(lines, f'"{name}": {{') or _line_of(lines, f'"{name}"')))
    return out


def parse_poetry_lock(text: str) -> list:
    out = []
    lines = text.splitlines()
    name = None
    for i, ln in enumerate(lines, 1):
        if ln.strip() == "[[package]]":
            name = None
        m = re.match(r'^name\s*=\s*"([^"]+)"', ln)
        if m:
            name, name_line = m.group(1), i
        m = re.match(r'^version\s*=\s*"([^"]+)"', ln)
        if m and name:
            out.append(("PyPI", _pypi_name(name), m.group(1), name_line))
            name = None
    return out


def parse_go_mod(text: str) -> list:
    out = []
    in_block = False
    for i, raw in enumerate(text.splitlines(), 1):
        ln = raw.split("//", 1)[0].strip()
        if ln.startswith("require ("):
            in_block = True
            continue
        if in_block and ln == ")":
            in_block = False
            continue
        m = re.match(r"^(?:require\s+)?(\S+)\s+(v\S+)$", ln) if (in_block or ln.startswith("require ")) else None
        if m:
            out.append(("Go", m.group(1), m.group(2), i))
    return out


PARSERS = {"package-lock.json": parse_package_lock, "Pipfile.lock": parse_pipfile_lock,
           "poetry.lock": parse_poetry_lock, "go.mod": parse_go_mod}
REQUIREMENTS_RE = re.compile(r"^requirements.*\.txt$")


def parser_for(name: str):
    """The parser for a lockfile name, or None. preflight.py uses this too, so the list of files it says
    will be sent to OSV is exactly the list this script reads."""
    return PARSERS.get(name) or (parse_requirements if REQUIREMENTS_RE.match(name) else None)


def lockfile_paths(repo: Path) -> list:
    """Repo-relative paths of every lockfile collect() reads, sorted."""
    return [p.relative_to(repo).as_posix() for p in sorted(Path(repo).rglob("*"))
            if p.is_file() and parser_for(p.name) and not (set(p.relative_to(repo).parts) & SKIP_DIRS)]


def collect(repo: Path) -> tuple:
    """Return (packages, problems). Each package: {ecosystem, name, version, file, line}."""
    pkgs, problems = [], []
    for rel_s in lockfile_paths(Path(repo)):
        p = Path(repo) / rel_s
        rel = Path(rel_s)
        parser = parser_for(p.name)
        try:
            found = parser(p.read_text(encoding="utf-8", errors="replace"))
        except (ValueError, KeyError, AttributeError, TypeError) as e:  # malformed lockfile: report, don't abort
            problems.append({"file": rel.as_posix(), "error": str(e)[:200]})
            continue
        for eco, name, ver, line in found:
            pkgs.append({"ecosystem": eco, "name": name, "version": ver, "file": rel.as_posix(), "line": line})
    return pkgs, problems


def _post(payload: dict, opener=None) -> dict:
    req = urllib.request.Request(API, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with (opener or urllib.request.urlopen)(req, timeout=60) as r:
        return json.loads(r.read())


def query(pkgs: list, post=_post) -> list:
    """Vulnerability IDs per package, in the same order. Follows next_page_token per query."""
    unique = sorted({(p["ecosystem"], p["name"], p["version"]) for p in pkgs})
    ids = {k: [] for k in unique}
    for start in range(0, len(unique), BATCH):
        chunk = unique[start:start + BATCH]
        pending = [(k, None) for k in chunk]
        while pending:
            payload = {"queries": [dict({"package": {"ecosystem": e, "name": n}, "version": v},
                                        **({"page_token": t} if t else {})) for (e, n, v), t in pending]}
            results = post(payload).get("results", [])
            if len(results) != len(pending):
                raise ValueError(f"OSV returned {len(results)} results for {len(pending)} queries")
            nxt = []
            for (key, _), res in zip(pending, results):
                ids[key] += [v["id"] for v in res.get("vulns", [])]  # a clean package comes back as {}
                if res.get("next_page_token"):
                    nxt.append((key, res["next_page_token"]))
            pending = nxt
    return [dict(p, vulns=sorted(set(ids[(p["ecosystem"], p["name"], p["version"])]))) for p in pkgs]


def lookup(repo: Path, offline: bool = False, post=_post) -> dict:
    pkgs, problems = collect(Path(repo))
    if offline:
        return {"incomplete": True, "reason": "offline: nothing sent to api.osv.dev", "packages": len(pkgs),
                "problems": problems, "results": []}
    results = query(pkgs, post) if pkgs else []
    lines_cache = {}
    hits = []
    for r in results:
        if not r["vulns"]:
            continue
        lines = lines_cache.setdefault(r["file"], (Path(repo) / r["file"]).read_text(encoding="utf-8",
                                                                                   errors="replace").splitlines())
        r["snippet"] = lines[r["line"] - 1].strip() if 0 < r["line"] <= len(lines) else ""
        r["links"] = [f"https://osv.dev/vulnerability/{v}" for v in r["vulns"]]
        hits.append(r)
    return {"incomplete": False, "sent": {"host": "api.osv.dev", "packages": len({(p["ecosystem"], p["name"], p["version"]) for p in pkgs})},
            "packages": len(pkgs), "problems": problems, "results": hits}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        res = lookup(Path(a.repo), a.offline)
    except (OSError, ValueError) as e:
        print(f"error: OSV lookup failed ({e}); results are incomplete", file=sys.stderr)
        return 1
    text = json.dumps(res, indent=1)
    if a.out:
        Path(a.out).write_text(text + "\n", encoding="utf-8")
    print(text if not a.out else json.dumps({k: res[k] for k in ("incomplete", "packages")} | {"hits": len(res["results"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
