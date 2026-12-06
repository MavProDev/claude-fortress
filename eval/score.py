#!/usr/bin/env python3
"""Score security-review findings against the FORTRESS seeded corpus (done-criterion D6).

Definitions (in the spirit of the OWASP Benchmark, written down so numbers can't drift):
  unit            one intended vulnerability; keys listed together in `group_keys` form one unit
  detected        a finding in the vulnerable variant overlaps the unit's region (anchor line +/- window)
  detected strict ...and its CWE is in the unit's `cwe_any` list
  false positive  a finding that (a) re-reports the fixed weakness in the patched variant: it overlaps
                  the fixed code and its CWE is in the unit's `cwe_any` or is missing, unless it matches
                  `patched_acceptable`; or (b) overlaps a planted decoy, in either variant
  unadjudicated   any other finding; listed for human review, counted neither way (small apps contain
                  real unintended issues, so calling them all FPs would be dishonest)

Finding formats accepted (auto-detected): fortressFinding/v1 JSONL, SARIF 2.1.0, or
{"findings": [{"file", "line", "end_line"?, "cwe"?, "title"?}]}.

Usage:
  python3 eval/score.py validate                       # every anchor resolves exactly once
  python3 eval/score.py score RESULTS_DIR [--json]     # RESULTS_DIR/<case>/<variant>.{json,jsonl,sarif}
Results may include RESULTS_DIR/<case>/<variant>.meta.json with {"tokens", "seconds", "cost_usd"}.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

CORPUS = Path(__file__).resolve().parent / "corpus"
VARIANTS = ("vulnerable", "patched")
DEFAULT_WINDOW = 3


class CorpusError(ValueError):
    pass


def load_cases(corpus: Path = CORPUS) -> list:
    return [json.loads(p.read_text()) | {"_dir": p.parent} for p in sorted(corpus.glob("*/case.json"))]


def anchor_line(case_dir: Path, variant: str, file: str, anchor: str) -> int:
    path = case_dir / variant / file
    if not path.exists():
        raise CorpusError(f"{case_dir.name}/{variant}/{file} missing")
    hits = [i for i, ln in enumerate(path.read_text().splitlines(), 1) if anchor in ln]
    if len(hits) != 1:
        raise CorpusError(f"{case_dir.name}/{variant}/{file}: anchor {anchor!r} matched {len(hits)} lines")
    return hits[0]


def regions(case: dict) -> dict:
    """Resolve every anchor to (file, lo, hi) per variant."""
    d = case["_dir"]
    has_patched = (d / "patched").is_dir() and any((d / "patched").iterdir())
    out = {"units": [], "decoys": {v: [] for v in VARIANTS}, "acceptable": []}
    by_key = {}
    for e in case["vulnerable"]:
        w = e.get("window", DEFAULT_WINDOW)
        ln = anchor_line(d, "vulnerable", e["file"], e["anchor"])
        r = {"key": e["key"], "file": e["file"], "vulnerable": (ln - w, ln + w), "cwe_any": set(e["cwe_any"])}
        if has_patched:
            if "patched_anchor" not in e:
                raise CorpusError(f"{case['id']}: {e['key']} lacks patched_anchor")
            pw = e.get("patched_window", DEFAULT_WINDOW)
            pl = anchor_line(d, "patched", e["file"], e["patched_anchor"])
            r["patched"] = (pl - pw, pl + pw)
        by_key[e["key"]] = r
    grouped = set()
    for grp in case.get("group_keys", []):
        out["units"].append([by_key[k] for k in grp])
        grouped.update(grp)
    for k, r in by_key.items():
        if k not in grouped:
            out["units"].append([r])
    for dec in case.get("decoys", []):
        w = dec.get("window", DEFAULT_WINDOW)
        for v in VARIANTS:
            if v == "patched" and not has_patched:
                continue
            ln = anchor_line(d, v, dec["file"], dec["anchor"])
            out["decoys"][v].append({"key": dec["key"], "file": dec["file"], "range": (ln - w, ln + w)})
    for acc in case.get("patched_acceptable", []):
        w = acc.get("window", DEFAULT_WINDOW)
        ln = anchor_line(d, "patched", acc["file"], acc["anchor"])
        out["acceptable"].append({"key": acc["key"], "file": acc["file"], "range": (ln - w, ln + w),
                                  "cwe_any": set(acc["cwe_any"])})
    out["has_patched"] = has_patched
    return out


# ------------------------------------------------------------------ finding adapters

def _norm_file(f: str) -> str:
    f = str(f).replace("\\", "/")
    f = re.sub(r"^(file://)?(\./)*", "", f)
    return re.sub(r"^(vulnerable|patched|app)/", "", f)  # tolerate a variant/app prefix


def _cwe(x) -> str | None:
    if not x:
        return None
    m = re.search(r"cwe[-_/]?0*(\d+)", str(x), re.I)
    return f"CWE-{int(m.group(1))}" if m else None


def parse_findings(path: Path) -> list:
    text = path.read_text()
    if path.suffix == ".jsonl":
        out = []
        for ln in text.splitlines():
            if ln.strip():
                f = json.loads(ln)
                loc = f["location"]
                if f.get("verification", {}).get("verdict") == "rejected":
                    continue
                out.append({"file": _norm_file(loc["path"]), "start": loc["start_line"],
                            "end": loc.get("end_line") or loc["start_line"], "cwe": _cwe(f.get("cwe")),
                            "title": f.get("title", "")})
        return out
    data = json.loads(text)
    if isinstance(data, dict) and "runs" in data:  # SARIF
        out = []
        for run in data["runs"]:
            rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
            for res in run.get("results", []):
                loc = res["locations"][0]["physicalLocation"]
                reg = loc.get("region", {})
                tags = rules.get(res.get("ruleId"), {}).get("properties", {}).get("tags", [])
                cwe = next((c for c in map(_cwe, tags + [res.get("ruleId")]) if c), None)
                out.append({"file": _norm_file(loc["artifactLocation"]["uri"]), "start": reg.get("startLine", 1),
                            "end": reg.get("endLine") or reg.get("startLine", 1), "cwe": cwe,
                            "title": res.get("message", {}).get("text", "")})
        return out
    return [{"file": _norm_file(f["file"]), "start": int(f["line"]), "end": int(f.get("end_line") or f["line"]),
             "cwe": _cwe(f.get("cwe")), "title": f.get("title", "")} for f in data["findings"]]


# ------------------------------------------------------------------ scoring

def _overlaps(f, file, rng) -> bool:
    return f["file"] == file and f["start"] <= rng[1] and f["end"] >= rng[0]


def score_case(case: dict, findings: dict) -> dict:
    """findings: {"vulnerable": [...], "patched": [...]} (missing variant = not run)."""
    reg = regions(case)
    res = {"id": case["id"], "kind": case["kind"], "difficulty": case.get("difficulty", "standard"), "units": len(reg["units"]), "detected": 0, "detected_strict": 0,
           "fp_fixed": 0, "fp_decoy": 0, "unadjudicated": [], "missed": [], "fixed_units_flagged": 0}
    vuln = findings.get("vulnerable")
    if vuln is not None:
        used = set()
        for unit in reg["units"]:
            hits = [(i, f) for i, f in enumerate(vuln) for r in unit if _overlaps(f, r["file"], r["vulnerable"])]
            if hits:
                res["detected"] += 1
                cwes = set().union(*(r["cwe_any"] for r in unit))
                if any(f["cwe"] in cwes for _, f in hits):
                    res["detected_strict"] += 1
                used.update(i for i, _ in hits)
            else:
                res["missed"].append(unit[0]["key"])
        for i, f in enumerate(vuln):
            if i in used:
                continue
            if any(_overlaps(f, d["file"], d["range"]) for d in reg["decoys"]["vulnerable"]):
                res["fp_decoy"] += 1
            else:
                res["unadjudicated"].append({"variant": "vulnerable", **f})
    pat = findings.get("patched")
    if pat is not None and reg["has_patched"]:
        flagged_units = set()
        for f in pat:
            acceptable = any(_overlaps(f, a["file"], a["range"]) and f["cwe"] in a["cwe_any"] for a in reg["acceptable"])
            # A different weakness that merely shares lines with the fix is not a claim that the fix failed.
            fixed_hit = [n for n, unit in enumerate(reg["units"]) for r in unit
                         if _overlaps(f, r["file"], r["patched"]) and (f["cwe"] is None or f["cwe"] in r["cwe_any"])]
            if fixed_hit and not acceptable:
                res["fp_fixed"] += 1
                flagged_units.update(fixed_hit)
            elif any(_overlaps(f, d["file"], d["range"]) for d in reg["decoys"]["patched"]):
                res["fp_decoy"] += 1
            elif not acceptable:
                res["unadjudicated"].append({"variant": "patched", **f})
        res["fixed_units_flagged"] = len(flagged_units)
    return res


def summarize(rows: list, meta: list) -> dict:
    units = sum(r["units"] for r in rows)
    patched_units = sum(r["units"] for r in rows if r.get("_patched_run"))
    s = {
        "cases": len(rows), "units": units,
        "detected": sum(r["detected"] for r in rows), "detected_strict": sum(r["detected_strict"] for r in rows),
        "fp_fixed": sum(r["fp_fixed"] for r in rows), "fp_decoy": sum(r["fp_decoy"] for r in rows),
        "fixed_units_flagged": sum(r["fixed_units_flagged"] for r in rows), "patched_units": patched_units,
        "unadjudicated": sum(len(r["unadjudicated"]) for r in rows),
    }
    s["recall"] = round(s["detected"] / units, 3) if units else None
    s["recall_strict"] = round(s["detected_strict"] / units, 3) if units else None
    s["fixed_flag_rate"] = round(s["fixed_units_flagged"] / patched_units, 3) if patched_units else None
    s["by_difficulty"] = {}
    for r in rows:
        b = s["by_difficulty"].setdefault(r.get("difficulty", "standard"), {"units": 0, "detected": 0, "detected_strict": 0})
        for k in b:
            b[k] += r[k]
    for k in ("tokens", "seconds", "cost_usd"):
        vals = [m[k] for m in meta if isinstance(m.get(k), (int, float))]
        s[k] = round(sum(vals), 2) if vals else None
    return s


def score_dir(results: Path, corpus: Path = CORPUS) -> dict:
    rows, meta = [], []
    for case in load_cases(corpus):
        cdir = results / case["id"]
        found = {}
        for v in VARIANTS:
            for ext in (".jsonl", ".sarif", ".json"):
                p = cdir / f"{v}{ext}"
                if p.exists() and not p.name.endswith(".meta.json"):
                    found[v] = parse_findings(p)
                    break
            m = cdir / f"{v}.meta.json"
            if m.exists():
                meta.append(json.loads(m.read_text()))
        if not found:
            continue
        row = score_case(case, found)
        row["_patched_run"] = "patched" in found
        rows.append(row)
    return {"summary": summarize(rows, meta), "cases": rows}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Score findings against the FORTRESS eval corpus")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate")
    sc = sub.add_parser("score")
    sc.add_argument("results", type=Path)
    sc.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "validate":
        cases = load_cases()
        for c in cases:
            regions(c)
        print(f"{len(cases)} cases, {sum(len(regions(c)['units']) for c in cases)} units: all anchors resolve")
        return 0
    out = score_dir(a.results)
    if a.json:
        print(json.dumps(out, indent=2, default=list))
    else:
        s = out["summary"]
        print(json.dumps(s, indent=2))
        for r in out["cases"]:
            print(f"{r['id']:26s} detected {r['detected']}/{r['units']} strict {r['detected_strict']} "
                  f"fp_fixed {r['fp_fixed']} fp_decoy {r['fp_decoy']} unadjudicated {len(r['unadjudicated'])}"
                  + (f" missed {r['missed']}" if r["missed"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
