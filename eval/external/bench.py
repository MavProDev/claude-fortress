#!/usr/bin/env python3
"""Runners for two external benchmarks, scored with adapted metrics for an LLM code reviewer.

  python3 eval/external/bench.py prepare cwe-bench-java DEST [--per-cwe N] [--seed S] [--cves ...]
  python3 eval/external/bench.py prepare ossf-cve DEST [--per-cwe N] [--seed S] [--cves ...]
  python3 eval/external/bench.py score DEST            # reads DEST/out/t-NN.json + DEST.key/mapping.json

Each selected CVE becomes neutrally named target directories DEST/targets/t-NN (the project
checked out at the vulnerable commit, and for OSSF also at the patched commit) with `.git` removed,
so the fix history isn't in the target. The answer key goes to DEST.key/, outside DEST. Reviewers
get the same prompt as the seeded corpus (eval/prompt.md) and write {"findings": [...]}.

Datasets (pinned by commit; fetched with git, never executed):
  CWE-Bench-Java  github.com/iris-sast/cwe-bench-java @ afe0ebd0 (the 120-CVE, 4-CWE set from the
                  IRIS paper, arXiv 2405.17238; MIT). Ground truth: data/fix_info.csv, the methods the
                  fix changed (file, class, method).
  OSSF CVE        github.com/ossf-cve-benchmark/ossf-cve-benchmark @ 91c59fd5 (223 JS/TS CVEs; MIT).
                  Ground truth: CVEs/<id>.json, prePatch weakness file + line.

Scoring (deviations from each benchmark's own metric are deliberate and named in `notes`):
  CWE-Bench-Java  official: a CodeQL data-flow path passes through a fixed method (by file:class:method
                  name; src/test files ignored). Here: a finding whose line range overlaps a method of
                  that name in that file, located in the vulnerable checkout ("method hit"); "file hit"
                  is reported too. Strict = the finding's CWE equals the CVE's CWE.
  OSSF CVE        official: an alert on exactly the weakness line on prePatch; "patch recognized" if a
                  relevant rule's alert count drops on postPatch. Here: "exact hit" = a finding whose
                  range contains the weakness line; "near hit" = within ±2 lines. Strict = CWE in the
                  CVE's (broad) CWE list. On postPatch we report how many CVEs are still flagged in a
                  weakness file with a CVE CWE, and whether that count dropped from prePatch.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DATASETS = {
    "cwe-bench-java": {"url": "https://github.com/iris-sast/cwe-bench-java",
                       "commit": "afe0ebd0adc237abb46255f9cd479b1d71819136"},
    "ossf-cve": {"url": "https://github.com/ossf-cve-benchmark/ossf-cve-benchmark",
                 "commit": "91c59fd54b2b768c0f310bb0027d2ac59cdf74d4"},
}
NEAR = 2


def norm_cwe(c) -> str | None:
    m = re.match(r"^\s*CWE-0*(\d+)", str(c or ""), re.I)
    return f"CWE-{int(m.group(1))}" if m else None


# --------------------------------------------------------------------------- git

def git_checkout(url: str, commit: str, dest: Path, keep_git: bool = False) -> None:
    """Shallow-fetch exactly `commit` into dest. Raises RuntimeError if it can't be fetched."""
    dest.mkdir(parents=True)
    run = lambda *a: subprocess.run(["git", *a], cwd=dest, capture_output=True, text=True, timeout=1800)
    for args in (("init", "-q"), ("remote", "add", "origin", url),
                 ("fetch", "-q", "--depth", "1", "origin", commit), ("checkout", "-q", "FETCH_HEAD")):
        r = run(*args)
        if r.returncode:
            raise RuntimeError(f"git {' '.join(args)} failed for {url}@{commit}: {r.stderr.strip()[:300]}")
    if not keep_git:
        shutil.rmtree(dest / ".git")


# --------------------------------------------------------------------------- Java method spans

def _strip_java(text: str) -> str:
    """Blank out comments, string/char literals and text blocks, keeping newlines and length,
    so braces and parentheses inside them don't count."""
    out, i, n = list(text), 0, len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "
    while i < n:
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif text.startswith('"""', i):
            j = text.find('"""', i + 3)
            j = n if j < 0 else j + 3
            blank(i, j)
            i = j
        elif text[i] in "\"'":
            q, j = text[i], i + 1
            while j < n and text[j] != q and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            blank(i, min(j + 1, n))
            i = j + 1
        else:
            i += 1
    return "".join(out)


_NOT_DECL = {"if", "for", "while", "switch", "catch", "return", "new", "else", "synchronized", "throw", "do", "try"}


def java_method_spans(text: str, name: str) -> list:
    """(start_line, end_line) of every declaration (with a body) of a method or constructor `name`.
    Overloads are all returned, as the official IRIS scoring merges them by name."""
    s = _strip_java(text)
    spans = []
    for m in re.finditer(rf"\b{re.escape(name)}\s*\(", s):
        before = s[max(0, m.start() - 200):m.start()]
        prev = re.findall(r"[\w$>\]]+|[.=,(!&|+\-*/?:]", before)
        if not prev or prev[-1] in _NOT_DECL or not re.match(r"[\w$>\]]", prev[-1]):
            continue  # a call (after '.', '=', '(' ...) or a keyword, not a declaration
        depth, j = 0, m.end() - 1
        while j < len(s):  # matching ')' of the parameter list
            depth += {"(": 1, ")": -1}.get(s[j], 0)
            j += 1
            if depth == 0:
                break
        k = j
        while k < len(s) and s[k] not in "{;":
            k += 1  # throws clause etc.
        if k >= len(s) or s[k] == ";":
            continue  # abstract / interface method or a call statement
        depth, e = 0, k
        while e < len(s):
            depth += {"{": 1, "}": -1}.get(s[e], 0)
            if depth == 0:
                break
            e += 1
        line_of = lambda pos: s.count("\n", 0, pos) + 1
        decl_start = s.rfind("\n", 0, m.start()) + 1
        spans.append((line_of(decl_start), line_of(e)))
    return spans


# --------------------------------------------------------------------------- datasets

def _fetch_dataset(name: str, workdir: Path) -> Path:
    d = workdir / f"dataset-{name}"
    if not d.exists():
        git_checkout(DATASETS[name]["url"], DATASETS[name]["commit"], d)
    return d


def load_cwe_bench_java(ds: Path) -> list:
    rows = list(csv.DictReader(io.open(ds / "data" / "project_info.csv", encoding="utf-8")))
    fixes = {}
    for f in csv.DictReader(io.open(ds / "data" / "fix_info.csv", encoding="utf-8")):
        if "src/test" in f["file"]:
            continue  # the official evaluation ignores test files
        fixes.setdefault(f["cve_id"], []).append({"file": f["file"], "class": f["class"], "method": f["method"]})
    out = []
    for r in rows:
        if not r["buggy_commit_id"] or r["cve_id"] not in fixes:
            continue
        out.append({"cve": r["cve_id"], "cwe": norm_cwe(r["cwe_id"]), "repo": r["github_url"] + ".git",
                    "vulnerable": r["buggy_commit_id"], "fixed_methods": fixes[r["cve_id"]]})
    return out


def load_ossf(ds: Path) -> list:
    out = []
    for p in sorted((ds / "CVEs").glob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        weak = (d.get("prePatch") or {}).get("weaknesses") or []
        pre, post = d["prePatch"].get("commit", ""), d["postPatch"].get("commit", "")
        if d.get("state") != "PUBLISHED" or not weak or len(pre) != 40 or len(post) != 40:
            continue  # truncated SHAs (e.g. CVE-2017-18352, CVE-2018-11093) can't be fetched exactly
        cwes = list(dict.fromkeys(c for c in (norm_cwe(x) for x in d.get("CWEs") or []) if c))  # source order
        out.append({"cve": d["CVE"], "cwes": cwes, "cwe": cwes[0] if cwes else None, "repo": d["repository"],
                    "vulnerable": pre, "patched": post,
                    "weaknesses": [{"file": w["location"]["file"], "line": w["location"]["line"]} for w in weak]})
    return out


def select(entries: list, per_cwe: int, seed: int, cves=None, min_class_size: int = 1) -> list:
    """Deterministic, stratified by primary CWE so every class is represented. Classes with fewer
    than min_class_size entries (and entries without a CWE, when min_class_size > 1) are left out."""
    if cves:
        want = set(cves)
        return [e for e in entries if e["cve"] in want]
    by = {}
    for e in entries:
        by.setdefault(e["cwe"] or "none", []).append(e)
    rng = random.Random(seed)
    picked = []
    for cwe in sorted(by):
        if len(by[cwe]) < min_class_size or (min_class_size > 1 and cwe == "none"):
            continue
        group = sorted(by[cwe], key=lambda e: e["cve"])
        rng.shuffle(group)
        picked += group[:per_cwe]
    return sorted(picked, key=lambda e: e["cve"])


# --------------------------------------------------------------------------- prepare

def key_dir(dest: Path) -> Path:
    dest = Path(dest).resolve()
    return dest.parent / f"{dest.name}.key"


def prepare(bench: str, dest: Path, entries: list, seed: int, log=print) -> dict:
    targets, kdir = Path(dest) / "targets", key_dir(dest)
    if targets.exists() or kdir.exists():
        raise SystemExit(f"{targets} or {kdir} already exists; pick an empty DEST")
    jobs = []
    for e in entries:
        jobs.append((e, "vulnerable", e["vulnerable"]))
        if bench == "ossf-cve":
            jobs.append((e, "patched", e["patched"]))
    random.Random(seed).shuffle(jobs)  # order must not hint at CVE or variant
    mapping, skipped = {}, []
    for e, variant, commit in jobs:
        tid = f"t-{len(mapping) + 1:02d}"
        tdir = targets / tid
        try:
            git_checkout(e["repo"], commit, tdir)
        except (RuntimeError, subprocess.TimeoutExpired) as err:
            shutil.rmtree(tdir, ignore_errors=True)
            skipped.append({"cve": e["cve"], "variant": variant, "reason": str(err)[:300]})
            log(f"skip {e['cve']} {variant}: {err}")
            continue
        truth = {k: v for k, v in e.items() if k not in ("repo",)}
        if bench == "cwe-bench-java":
            spans = []
            for fm in e["fixed_methods"]:
                f = tdir / fm["file"]
                found = java_method_spans(f.read_text(encoding="utf-8", errors="replace"), fm["method"]) if f.is_file() else []
                spans.append({**fm, "spans": found})
            truth["fixed_methods"] = spans
        mapping[tid] = {"bench": bench, "variant": variant, "repo": e["repo"], "commit": commit, **truth}
        log(f"{tid}: prepared")
    kdir.mkdir(parents=True)
    (kdir / "mapping.json").write_text(json.dumps({"bench": bench, "dataset": DATASETS[bench], "seed": seed,
                                                   "targets": mapping, "skipped": skipped}, indent=1) + "\n")
    return mapping


# --------------------------------------------------------------------------- scoring

def _norm_path(p: str) -> str:
    p = str(p).replace("\\", "/")
    m = re.search(r"(?:^|/)targets/t-\d+/(.*)$", p) or re.match(r"^t-\d+/(.*)$", p)
    p = m.group(1) if m else p
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def _findings(path: Path) -> list:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    out = []
    for f in data.get("findings", []) if isinstance(data, dict) else []:
        try:
            s = int(f["line"])
            e = int(f.get("end_line") or s)
        except (KeyError, TypeError, ValueError):
            continue
        out.append({"file": _norm_path(f.get("file", "")), "start": min(s, e), "end": max(s, e),
                    "cwe": norm_cwe(f.get("cwe"))})
    return out


def _same_file(a: str, b: str) -> bool:
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def score(dest: Path) -> dict:
    key = json.loads((key_dir(dest) / "mapping.json").read_text())
    bench, rows = key["bench"], []
    missing = []
    for tid, t in sorted(key["targets"].items()):
        fs = _findings(Path(dest) / "out" / f"{tid}.json")
        if fs is None:
            missing.append(tid)
            continue
        if bench == "cwe-bench-java":
            method_hits = [f for f in fs if any(_same_file(f["file"], m["file"]) and any(
                f["start"] <= b and f["end"] >= a for a, b in m["spans"]) for m in t["fixed_methods"])]
            file_hits = [f for f in fs if any(_same_file(f["file"], m["file"]) for m in t["fixed_methods"])]
            rows.append({"target": tid, "cve": t["cve"], "cwe": t["cwe"], "findings": len(fs),
                         "method_hit": bool(method_hits), "file_hit": bool(file_hits),
                         "strict_method_hit": any(f["cwe"] == t["cwe"] for f in method_hits),
                         "on_target_findings": len(method_hits),
                         "unlocated_methods": sum(1 for m in t["fixed_methods"] if not m["spans"])})
        else:
            cwes = set(t["cwes"])
            weak_files = {w["file"] for w in t["weaknesses"]}
            in_file_cwe = [f for f in fs if any(_same_file(f["file"], w) for w in weak_files) and f["cwe"] in cwes]
            row = {"target": tid, "cve": t["cve"], "variant": t["variant"], "findings": len(fs),
                   "flagged_weakness_file_with_cve_cwe": len(in_file_cwe)}
            if t["variant"] == "vulnerable":
                exact = [f for f in fs for w in t["weaknesses"] if _same_file(f["file"], w["file"])
                         and f["start"] <= w["line"] <= f["end"]]
                near = [f for f in fs for w in t["weaknesses"] if _same_file(f["file"], w["file"])
                        and f["start"] - NEAR <= w["line"] <= f["end"] + NEAR]
                row.update(exact_hit=bool(exact), near_hit=bool(near),
                           strict_near_hit=any(f["cwe"] in cwes for f in near), on_target_findings=len(set(map(id, near))))
            rows.append(row)
    return {"bench": bench, "dataset": key["dataset"], "summary": summarize(bench, rows, key, missing), "rows": rows}


def summarize(bench: str, rows: list, key: dict, missing: list) -> dict:
    n = lambda pred: sum(1 for r in rows if pred(r))
    s = {"targets": len(key["targets"]), "missing": missing, "skipped_at_prepare": key["skipped"],
         "findings": sum(r["findings"] for r in rows)}
    if bench == "cwe-bench-java":
        s.update(cves=len(rows), method_hits=n(lambda r: r["method_hit"]), strict_method_hits=n(lambda r: r["strict_method_hit"]),
                 file_hits=n(lambda r: r["file_hit"]),
                 precision=round(sum(r["on_target_findings"] for r in rows) / s["findings"], 3) if s["findings"] else None,
                 notes=["Adapted metric: a finding overlapping a fixed method (by file + method name, located in the "
                        "vulnerable checkout) instead of a CodeQL path through it. Not comparable to the IRIS paper's numbers."])
    else:
        vul = [r for r in rows if r["variant"] == "vulnerable"]
        pat = {r["cve"]: r for r in rows if r["variant"] == "patched"}
        both = [r for r in vul if r["cve"] in pat]
        s.update(cves=len(vul), exact_hits=sum(r["exact_hit"] for r in vul), near_hits=sum(r["near_hit"] for r in vul),
                 strict_near_hits=sum(r["strict_near_hit"] for r in vul),
                 patched_still_flagged=sum(1 for r in pat.values() if r["flagged_weakness_file_with_cve_cwe"]),
                 patch_recognized=sum(1 for r in both if r["near_hit"] and pat[r["cve"]]["flagged_weakness_file_with_cve_cwe"]
                                      < r["flagged_weakness_file_with_cve_cwe"]),
                 notes=["Adapted metric: a finding's line range containing (exact) or within ±2 lines of (near) the "
                        "weakness line, instead of an alert on exactly that line; 'patch recognized' compares CVE-CWE "
                        "findings in the weakness file before and after the patch, not per-rule alert counts."])
    return s


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("bench", choices=sorted(DATASETS))
    p.add_argument("dest", type=Path)
    p.add_argument("--per-cwe", type=int, default=2)
    p.add_argument("--seed", type=int, default=20261206)
    p.add_argument("--cves", nargs="*")
    p.add_argument("--min-class-size", type=int, default=1, help="only CWE classes with at least this many CVEs")
    p.add_argument("--workdir", type=Path, help="where to keep the dataset checkout (default: a temp dir)")
    s = sub.add_parser("score")
    s.add_argument("dest", type=Path)
    a = ap.parse_args(argv)
    if a.cmd == "score":
        print(json.dumps(score(a.dest), indent=1))
        return 0
    work = a.workdir or Path(tempfile.mkdtemp(prefix="bench-"))
    ds = _fetch_dataset(a.bench, work)
    entries = load_cwe_bench_java(ds) if a.bench == "cwe-bench-java" else load_ossf(ds)
    chosen = select(entries, a.per_cwe, a.seed, a.cves, a.min_class_size)
    m = prepare(a.bench, a.dest, chosen, a.seed)
    print(f"prepared {len(m)} targets for {len(chosen)} CVEs in {a.dest / 'targets'}; key in {key_dir(a.dest)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
