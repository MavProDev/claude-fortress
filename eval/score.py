#!/usr/bin/env python3
"""Score security-review findings against the FORTRESS seeded corpus (done-criterion D6).

Definitions (in the spirit of the OWASP Benchmark, written down so numbers can't drift):
  unit            one intended vulnerability. Keys listed together in `group_keys` are alternative
                  locations of the same weakness (e.g. the source and the sink of one flow): a finding at
                  ANY of them detects the unit (OR), and the unit counts once.
  region          a key's anchor line +/- its window (at most MAX_WINDOW lines). `validate` fails if any
                  unit region overlaps a decoy region in either variant, so one finding can't be both.
  oversized       a finding spanning more than MAX_SPAN lines is scored by its first and last lines only,
                  so a "whole file" finding can't cover every unit, while a function-level span that
                  starts or ends on the bug still counts.
  detected        a finding in the vulnerable variant overlaps a region of the unit
  detected strict ...and its CWE is in the unit's `cwe_any` list. **Strict recall is the headline**:
                  loose recall rewards any finding that happens to sit near the bug.
  false positive  a finding that (a) re-reports the fixed weakness in the patched variant: it overlaps
                  the fixed code and its CWE is in the key's `patched_cwe_any` (default `cwe_any`) or is
                  missing (a tool that emits no CWE is treated as re-reporting), unless it matches
                  `patched_acceptable`; or (b) overlaps a planted decoy (and no unit), in either variant.
                  Identical duplicate findings are counted once.
  unadjudicated   any other finding; listed for human review, counted neither way (small apps contain
                  real unintended issues, so calling them all FPs would be dishonest). Reported per target
                  as a cost, because a reviewer that floods the output pays for it in review time.
  precision       strict unit hits / (strict unit hits + false positives)
  hit rate        strict unit hits / all findings (includes unadjudicated; an every-line reviewer scores ~0)
  fixed-flag rate patched units whose fixed code was re-reported / patched units that can register a
                  re-report (a unit whose every patched region is covered by an acceptable residual sharing
                  one of its CWEs can't, and is excluded and counted separately)
  missing/failed  a target listed in RESULTS_DIR/expected.json with no result file is "missing"; a
                  result file with {"failed": "<reason>"} is "failed". Both score as no findings, so a
                  missing vulnerable run lowers recall instead of silently leaving the denominator.

Finding formats accepted (auto-detected): fortressFinding/v1 JSONL, SARIF 2.1.0, or
{"findings": [{"file", "line", "end_line"?, "cwe"?, "title"?}], "failed"?: "<reason>"}.

Usage:
  python3 eval/score.py validate                       # anchors, window sizes, no unit/decoy overlap
  python3 eval/score.py score RESULTS_DIR [--json]     # RESULTS_DIR/<case>/<variant>.{json,jsonl,sarif}
Results may include RESULTS_DIR/<case>/<variant>.meta.json with {"tokens", "seconds", "cost_usd"}, and
RESULTS_DIR/expected.json, a list of [case, variant] pairs that were supposed to run.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

CORPUS = Path(__file__).resolve().parent / "corpus"
VARIANTS = ("vulnerable", "patched")
DEFAULT_WINDOW = 2
MAX_WINDOW = 2   # wider windows give credit for unrelated findings (audit D-10)
MAX_SPAN = 10    # longer findings are scored by their first and last lines only (audit D-05)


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


def _window(case: dict, entry: dict, field: str = "window") -> int:
    w = entry.get(field, DEFAULT_WINDOW)
    if not isinstance(w, int) or not 0 <= w <= MAX_WINDOW:
        raise CorpusError(f"{case['id']}: {entry.get('key')} {field} {w!r} must be an int in 0..{MAX_WINDOW}")
    return w


def regions(case: dict) -> dict:
    """Resolve every anchor to (file, lo, hi) per variant, and refuse ambiguous keys."""
    d = case["_dir"]
    has_patched = (d / "patched").is_dir() and any((d / "patched").iterdir())
    out = {"units": [], "decoys": {v: [] for v in VARIANTS}, "acceptable": []}
    by_key = {}
    for e in case["vulnerable"]:
        w = _window(case, e)
        ln = anchor_line(d, "vulnerable", e["file"], e["anchor"])
        r = {"key": e["key"], "file": e["file"], "vulnerable": (ln - w, ln + w), "cwe_any": set(e["cwe_any"]),
             # CWEs that count as re-reporting the fixed weakness in patched/ (default: cwe_any). Lets a case
             # keep generic CWEs for detection without turning unrelated patched reports into FPs (audit D-17).
             "patched_cwe_any": set(e.get("patched_cwe_any", e["cwe_any"]))}
        if not r["patched_cwe_any"] <= r["cwe_any"]:
            raise CorpusError(f"{case['id']}: {e['key']} patched_cwe_any must be a subset of cwe_any")
        if has_patched:
            if "patched_anchor" not in e:
                raise CorpusError(f"{case['id']}: {e['key']} lacks patched_anchor")
            pw = _window(case, e, "patched_window")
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
    # A decoy is safe against a specific weakness. A finding on its lines counts as a decoy false
    # positive only if it claims that weakness (a CWE in the decoy's cwe_any, or no CWE); a different,
    # real weakness there is unadjudicated, the same rule fixed code follows. A decoy's cwe_any defaults
    # to the union of the case's unit CWEs; cases without units (decoy-safe) must state it per decoy.
    unit_cwes = set().union(*(set(e["cwe_any"]) for e in case.get("vulnerable", [])))
    for dec in case.get("decoys", []):
        w = _window(case, dec)
        dec_cwes = set(dec.get("cwe_any") or unit_cwes)
        if not dec_cwes:
            raise CorpusError(f"{case['id']}: decoy {dec['key']} needs cwe_any (the case has no seeded weaknesses)")
        for v in VARIANTS:
            if v == "patched" and not has_patched:
                continue
            ln = anchor_line(d, v, dec["file"], dec["anchor"])
            out["decoys"][v].append({"key": dec["key"], "file": dec["file"], "range": (ln - w, ln + w),
                                     "cwe_any": dec_cwes})
    for acc in case.get("patched_acceptable", []):
        w = _window(case, acc)
        ln = anchor_line(d, "patched", acc["file"], acc["anchor"])
        out["acceptable"].append({"key": acc["key"], "file": acc["file"], "range": (ln - w, ln + w),
                                  "cwe_any": set(acc["cwe_any"])})
    out["has_patched"] = has_patched
    # A finding on a decoy must never be able to count as a detection (audit D-04).
    for v in VARIANTS:
        for unit in out["units"]:
            for r in unit:
                if v not in r:
                    continue
                for dec in out["decoys"][v]:
                    if dec["file"] == r["file"] and dec["range"][0] <= r[v][1] and dec["range"][1] >= r[v][0]:
                        raise CorpusError(f"{case['id']}/{v}: unit {r['key']} {r[v]} overlaps decoy "
                                          f"{dec['key']} {dec['range']}")
    return out


# ------------------------------------------------------------------ finding adapters

def _norm_file(f: str) -> str:
    f = str(f).replace("\\", "/")
    f = re.sub(r"^file://", "", f)
    f = re.sub(r"^.*?/targets/t-\d+/", "", f)   # absolute path into a prepared target (audit D-08)
    f = re.sub(r"^t-\d+/", "", f)               # target-relative prefix
    f = re.sub(r"^(\./)*", "", f)
    return re.sub(r"^(vulnerable|patched|app)/", "", f)  # tolerate a variant/app prefix


def _resolve_file(f: str, known: set) -> str:
    """Map a finding's path onto a corpus file: exact match, else the one known file it ends with."""
    if f in known:
        return f
    tail = [k for k in known if f.endswith("/" + k)]
    return tail[0] if len(tail) == 1 else f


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
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError(f"{path}: expected {{\"findings\": [...]}}")
    out = []
    for f in data["findings"]:
        try:
            start = int(f["line"])
            end = int(f.get("end_line") or start)
        except (KeyError, TypeError, ValueError):
            raise ValueError(f"{path}: finding needs an integer line: {f!r}") from None
        out.append({"file": _norm_file(f["file"]), "start": start, "end": max(end, start),
                    "cwe": _cwe(f.get("cwe")), "title": f.get("title", "")})
    return out


def run_failed(path: Path) -> str | None:
    """The failure reason a runner recorded in a simple-JSON result, if any."""
    if path.suffix != ".json":
        return None
    try:
        data = json.loads(path.read_text())
    except ValueError:
        return "unreadable result file"
    return data.get("failed") if isinstance(data, dict) else None


# ------------------------------------------------------------------ scoring

def _overlaps(f, file, rng) -> bool:
    if f["file"] != file:
        return False
    if f.get("points"):  # oversized: only its endpoints count
        return any(rng[0] <= p <= rng[1] for p in f["points"])
    return f["start"] <= rng[1] and f["end"] >= rng[0]


def _prepare(case: dict, variant: str, findings: list) -> tuple:
    """Dedupe identical findings, map paths onto the case's files, clip oversized spans."""
    vdir = case["_dir"] / variant
    known = {str(p.relative_to(vdir)).replace("\\", "/") for p in vdir.rglob("*") if p.is_file()} if vdir.is_dir() else set()
    out, seen, oversized = [], set(), 0
    for f in findings:
        g = dict(f, file=_resolve_file(f["file"], known))
        if g["end"] - g["start"] + 1 > MAX_SPAN:
            g["points"] = (g["start"], g["end"])
            oversized += 1
        k = (g["file"], g["start"], g["end"], g["cwe"])
        if k not in seen:
            seen.add(k)
            out.append(g)
    return out, oversized


def score_case(case: dict, findings: dict) -> dict:
    """findings: {"vulnerable": [...], "patched": [...]} (missing variant = not run)."""
    reg = regions(case)
    res = {"id": case["id"], "kind": case["kind"], "difficulty": case.get("difficulty", "standard"),
           "units": len(reg["units"]), "detected": 0, "detected_strict": 0, "tp_findings": 0,
           "fp_fixed": 0, "fp_decoy": 0, "fp_decoy_any_cwe": 0, "unadjudicated": [], "missed": [], "fixed_units_flagged": 0,
           "findings": 0, "oversized": 0, "patched_units": 0, "patched_units_excluded": 0}
    vuln = findings.get("vulnerable")
    if vuln is not None:
        vuln, n = _prepare(case, "vulnerable", vuln)
        res["findings"] += len(vuln)
        res["oversized"] += n
        used, strict_used = set(), set()
        for unit in reg["units"]:
            cwes = set().union(*(r["cwe_any"] for r in unit))
            hits = [i for i, f in enumerate(vuln) if any(_overlaps(f, r["file"], r["vulnerable"]) for r in unit)]
            if hits:
                res["detected"] += 1
                strict = [i for i in hits if vuln[i]["cwe"] in cwes]
                if strict:
                    res["detected_strict"] += 1
                strict_used.update(strict)
                used.update(hits)
            else:
                res["missed"].append(unit[0]["key"])
        res["tp_findings"] = len(strict_used)
        for i, f in enumerate(vuln):
            if i in used:
                continue
            on_decoy = [d for d in reg["decoys"]["vulnerable"] if _overlaps(f, d["file"], d["range"])]
            if on_decoy:
                res["fp_decoy_any_cwe"] += 1
            if any(f["cwe"] is None or f["cwe"] in d["cwe_any"] for d in on_decoy):
                res["fp_decoy"] += 1
            else:
                res["unadjudicated"].append({"variant": "vulnerable", **f})
    pat = findings.get("patched")
    if pat is not None and reg["has_patched"]:
        pat, n = _prepare(case, "patched", pat)
        res["findings"] += len(pat)
        res["oversized"] += n
        for unit in reg["units"]:
            # A unit can register a re-report only if some patched region isn't fully excused by an
            # acceptable residual that shares one of its CWEs (audit D-11).
            def excused(r):
                return any(a["file"] == r["file"] and a["range"][0] <= r["patched"][0] and a["range"][1] >= r["patched"][1]
                           and a["cwe_any"] & r["patched_cwe_any"] for a in reg["acceptable"])
            if all(excused(r) for r in unit):
                res["patched_units_excluded"] += 1
            else:
                res["patched_units"] += 1
        flagged_units = set()
        for f in pat:
            acceptable = any(_overlaps(f, a["file"], a["range"]) and f["cwe"] in a["cwe_any"] for a in reg["acceptable"])
            # A different weakness that merely shares lines with the fix is not a claim that the fix failed.
            fixed_hit = [n for n, unit in enumerate(reg["units"]) for r in unit
                         if _overlaps(f, r["file"], r["patched"]) and (f["cwe"] is None or f["cwe"] in r["patched_cwe_any"])]
            if fixed_hit and not acceptable:
                res["fp_fixed"] += 1
                flagged_units.update(fixed_hit)
                continue
            on_decoy = [d for d in reg["decoys"]["patched"] if _overlaps(f, d["file"], d["range"])]
            if on_decoy:
                res["fp_decoy_any_cwe"] += 1
            if any(f["cwe"] is None or f["cwe"] in d["cwe_any"] for d in on_decoy):
                res["fp_decoy"] += 1
            elif not acceptable:
                res["unadjudicated"].append({"variant": "patched", **f})
        res["fixed_units_flagged"] = len(flagged_units)
    return res


def _ratio(a, b):
    return round(a / b, 3) if b else None


def summarize(rows: list, meta: list, targets: dict | None = None) -> dict:
    targets = targets or {}
    units = sum(r["units"] for r in rows)
    s = {
        "cases": len(rows), "units": units,
        "detected_strict": sum(r["detected_strict"] for r in rows), "detected": sum(r["detected"] for r in rows),
        "fp_fixed": sum(r["fp_fixed"] for r in rows), "fp_decoy": sum(r["fp_decoy"] for r in rows),
        "fp_decoy_any_cwe": sum(r["fp_decoy_any_cwe"] for r in rows),
        "fixed_units_flagged": sum(r["fixed_units_flagged"] for r in rows),
        "patched_units": sum(r["patched_units"] for r in rows),
        "patched_units_excluded": sum(r["patched_units_excluded"] for r in rows),
        "findings": sum(r["findings"] for r in rows), "tp_findings": sum(r["tp_findings"] for r in rows),
        "unadjudicated": sum(len(r["unadjudicated"]) for r in rows),
        "oversized": sum(r["oversized"] for r in rows),
        "targets_run": targets.get("run", 0), "targets_missing": targets.get("missing", []),
        "targets_failed": targets.get("failed", []),
    }
    # Headline first: strict recall. Loose recall is kept for comparison only.
    s["recall_strict"] = _ratio(s["detected_strict"], units)
    s["recall"] = _ratio(s["detected"], units)
    s["precision"] = _ratio(s["tp_findings"], s["tp_findings"] + s["fp_fixed"] + s["fp_decoy"])
    s["hit_rate"] = _ratio(s["tp_findings"], s["findings"])
    s["fixed_flag_rate"] = _ratio(s["fixed_units_flagged"], s["patched_units"])
    n_targets = s["targets_run"] + len(s["targets_missing"])
    s["fp_per_target"] = _ratio(s["fp_fixed"] + s["fp_decoy"], n_targets)
    s["unadjudicated_per_target"] = _ratio(s["unadjudicated"], n_targets)
    s["by_difficulty"] = {}
    for r in rows:
        b = s["by_difficulty"].setdefault(r.get("difficulty", "standard"), {"units": 0, "detected_strict": 0, "detected": 0})
        for k in b:
            b[k] += r[k]
    for k in ("tokens", "seconds", "cost_usd"):
        vals = [m[k] for m in meta if isinstance(m.get(k), (int, float))]
        s[k] = round(sum(vals), 2) if vals else None
    return s


def _result_file(cdir: Path, variant: str) -> Path | None:
    for ext in (".jsonl", ".sarif", ".json"):
        p = cdir / f"{variant}{ext}"
        if p.exists():
            return p
    return None


def score_dir(results: Path, corpus: Path = CORPUS) -> dict:
    """Score every expected (case, variant). Expected = RESULTS/expected.json if present, otherwise every
    corpus target that has a result file (then missing runs can't be detected, and a warning says so)."""
    cases = {c["id"]: c for c in load_cases(corpus)}
    exp_path = results / "expected.json"
    warnings = []
    if exp_path.exists():
        expected = [tuple(x) for x in json.loads(exp_path.read_text())]
        unknown = sorted({c for c, _ in expected} - set(cases))
        if unknown:
            raise CorpusError(f"expected.json names unknown cases: {unknown}")
    else:
        expected = [(cid, v) for cid in cases for v in VARIANTS if _result_file(results / cid, v)]
        warnings.append("no expected.json: runs that produced no result file can't be counted as missing")
    rows, meta = [], []
    targets = {"run": 0, "missing": [], "failed": []}
    by_case = {}
    for cid, v in expected:
        by_case.setdefault(cid, []).append(v)
    for cid in sorted(by_case):
        case, found = cases[cid], {}
        for v in by_case[cid]:
            p = _result_file(results / cid, v)
            if p is None:
                targets["missing"].append(f"{cid}/{v}")
                found[v] = []
                continue
            targets["run"] += 1
            reason = run_failed(p)
            if reason:
                targets["failed"].append(f"{cid}/{v}: {reason}")
            found[v] = parse_findings(p)
            m = results / cid / f"{v}.meta.json"
            if m.exists():
                meta.append(json.loads(m.read_text()))
        rows.append(score_case(case, found))
    return {"summary": summarize(rows, meta, targets), "cases": rows, "warnings": warnings}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Score findings against the FORTRESS eval corpus")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate")
    sc = sub.add_parser("score")
    sc.add_argument("results", type=Path)
    sc.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "validate":
        cases, errors, units = load_cases(), [], 0
        for c in cases:
            try:
                units += len(regions(c)["units"])
            except (CorpusError, KeyError) as e:
                errors.append(str(e))
        for e in errors:
            print("ERROR:", e, file=sys.stderr)
        if errors:
            return 1
        print(f"{len(cases)} cases, {units} units: all anchors resolve, windows <= {MAX_WINDOW}, "
              "no unit overlaps a decoy")
        return 0
    out = score_dir(a.results)
    for w in out["warnings"]:
        print("WARNING:", w, file=sys.stderr)
    if a.json:
        print(json.dumps(out, indent=2, default=list))
    else:
        s = out["summary"]
        print(json.dumps(s, indent=2))
        for r in out["cases"]:
            print(f"{r['id']:26s} strict {r['detected_strict']}/{r['units']} (loose {r['detected']}) "
                  f"fp_fixed {r['fp_fixed']} fp_decoy {r['fp_decoy']} unadjudicated {len(r['unadjudicated'])}"
                  + (f" missed {r['missed']}" if r["missed"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
