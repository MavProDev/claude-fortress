#!/usr/bin/env python3
"""Turn agent outputs into checked FORTRESS records. The model never writes a score, fingerprint,
occurrence or line span: this script computes them from the code and the proposed vectors.

  python3 assemble.py candidates --repo . --in candidates.jsonl --out unique.jsonl
  python3 assemble.py build --repo . --in pieces.jsonl --out run.jsonl [--today YYYY-MM-DD]

`candidates` (phase 3, before verifying): each input line is one candidate (from a hunter, from
ingest_sarif.py, or a stored finding being re-verified). For each, the snippet is located in its file
(audit A1), and start_line, end_line, occurrence and a `fingerprint` are written from the file.
Exact duplicates (same fingerprint) are dropped so each issue is verified once; candidates whose
snippet isn't in the file are listed under `not_found` and left out.

`build` (phase 4): each input line is one finding's pieces:
  {"candidate": {...}, "verdict": {...verifier reply...}, "mapping": {...mapper reply...} or null,
   "assigned_by": "model", "human_confirmed": false}
For each line:
  1. the location is the verifier's corrected_location if given, else the candidate's; the snippet is
     located again and the span, occurrence and fingerprint are computed;
  2. for confirmed and needs-review findings, the mapper's CVSS 4.0 vector is scored with cvss4.py and,
     only if both AIVSS applicability answers are yes, its AIVSS vector with aivss.py. A provisional
     AIVSS result gets reassess_by = today + REASSESS_DAYS (a FORTRESS default, not an AIVSS value).
     If the `cvss` library is missing, the finding is kept without scores and listed under `unscored`;
  3. the record is validated (schema, fingerprint, scores, standards IDs, ASD static-review gate).
Rejected findings are kept (a rejection is a result) without scores or mappings. A line that fails is
listed under `errors` with the reason and left out; nothing is guessed or repaired. A second line with
the same fingerprint is listed under `duplicates` and left out, because `findings.py merge` rejects
duplicate fingerprints.

Both commands write the good records and print a JSON summary. Exit 1: `candidates` when a snippet
wasn't found (duplicates are expected and don't count), `build` when any line was left out.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aivss  # noqa: E402
import cvss4  # noqa: E402
import findings as store  # noqa: E402
import fingerprint as fpmod  # noqa: E402

REASSESS_DAYS = 90
MAPPING_KEYS = {"owasp", "nist_800_53", "ssdf", "nist_800_171", "asd_stig", "attack", "atlas"}
VERDICTS = ("confirmed", "needs-review", "rejected")
RULE_ID_RE = re.compile(r"^[a-z0-9]+([._-][a-z0-9]+)*$")
VERIFIER = "fortress-verifier"


class PieceError(ValueError):
    """An input line that can't become a record. The message says why."""


def _obj(value, what) -> dict:
    if not isinstance(value, dict):
        raise PieceError(f"{what} must be a JSON object")
    return value


def _str(d: dict, key: str, what: str) -> str:
    v = d.get(key)
    if not isinstance(v, str) or not v.strip():
        raise PieceError(f"{what}.{key} must be a non-empty string")
    return v


def place(repo, loc: dict, what: str = "location") -> dict:
    """Locate a {path, start_line, snippet} in the repository and return the location as the file
    has it: normalized path, real start and end lines, occurrence, verbatim snippet."""
    loc = _obj(loc, what)
    path, snippet = _str(loc, "path", what), _str(loc, "snippet", what)
    start = loc.get("start_line")
    if isinstance(start, bool) or not isinstance(start, int) or start < 1:
        raise PieceError(f"{what}.start_line must be a positive integer")
    try:
        norm = fpmod.normalize_path(path)
        line, occ = fpmod.locate(Path(repo), norm, snippet, start)
        end = fpmod.end_line(Path(repo), norm, snippet, line)
    except ValueError as e:
        raise PieceError(str(e)) from e
    return {"path": norm, "start_line": line, "end_line": end, "snippet": snippet, "occurrence": occ}


def _rule_id(cand: dict) -> str:
    rid = _str(cand, "rule_id", "candidate")
    if not RULE_ID_RE.match(rid) or len(rid) > 128:
        raise PieceError(f"candidate.rule_id '{rid[:80]}' must be lower-case letters, digits and . _ - only")
    return rid


def locate_candidate(cand, repo) -> dict:
    cand = _obj(cand, "candidate")
    rid = _rule_id(cand)
    loc = place(repo, cand.get("location"), "candidate.location")
    out = dict(cand, location=dict(cand["location"], **loc))
    out["fingerprint"] = fpmod.fingerprint(rid, loc["path"], loc["snippet"], loc["occurrence"])
    return out


def _scores(mp: dict, assigned_by: str, human_confirmed: bool, today: date):
    """Return (scores, unscored_reason). Raises PieceError for an invalid vector or gate answer."""
    vector = mp.get("cvss_vector")
    gate = mp.get("aivss")
    if gate is not None:
        gate = _obj(gate, "mapping.aivss")
    wants_aivss = bool(gate and gate.get("goal_pursuit") is True and gate.get("action_selection") is True)
    if wants_aivss and not gate.get("vector"):
        raise PieceError("mapping.aivss answers yes to both applicability questions but gives no vector")
    if not vector:
        if wants_aivss:
            raise PieceError("AIVSS needs a CVSS 4.0 vector (mapping.cvss_vector)")
        return {"cvss": None, "aivss": None}, "not scored: the mapping proposed no CVSS 4.0 vector"
    try:
        cv = cvss4.score(vector)
        av = None
        if wants_aivss:
            av = aivss.assess(cv["vector"], gate["vector"], goal_pursuit=True, action_selection=True,
                              assigned_by=assigned_by, human_confirmed=human_confirmed,
                              reassess_by=(today + timedelta(days=REASSESS_DAYS)).isoformat(), today=today)
    except cvss4.CvssUnavailable as e:
        return {"cvss": None, "aivss": None}, f"not scored: {e}"
    except ValueError as e:  # invalid CVSS or AIVSS vector (AivssError is a ValueError)
        raise PieceError(str(e)) from e
    return {"cvss": cv, "aivss": av}, None


def _mappings(mp: dict) -> dict:
    raw = mp.get("mappings") or {}
    raw = _obj(raw, "mapping.mappings")
    unknown = set(raw) - MAPPING_KEYS
    if unknown:
        raise PieceError(f"unknown mapping keys {sorted(unknown)}; allowed: {sorted(MAPPING_KEYS)}")
    out = {}
    for k, v in raw.items():
        ids = [v] if isinstance(v, str) else v
        if not isinstance(ids, list) or not all(isinstance(i, str) and i.strip() for i in ids):
            raise PieceError(f"mapping.mappings.{k} must be a list of ID strings")
        if ids:
            out[k] = ids
    return out


def build(pieces, repo, today: date):
    """Return (finding, unscored_reason or None). Raises PieceError when the line can't be used."""
    pieces = _obj(pieces, "line")
    cand, ver = _obj(pieces.get("candidate"), "candidate"), _obj(pieces.get("verdict"), "verdict")
    assigned_by = pieces.get("assigned_by", "model")
    if assigned_by not in ("model", "human"):
        raise PieceError("assigned_by must be 'model' or 'human'")
    human_confirmed = pieces.get("human_confirmed", False)
    if not isinstance(human_confirmed, bool):
        raise PieceError("human_confirmed must be true or false")
    verdict, conf = ver.get("verdict"), ver.get("confidence")
    if verdict not in VERDICTS:
        raise PieceError(f"verdict.verdict must be one of {list(VERDICTS)}")
    if conf not in store.CONFIDENCE:
        raise PieceError(f"verdict.confidence must be one of {list(store.CONFIDENCE)}")
    rationale = ver.get("rationale")
    if not isinstance(rationale, str):
        raise PieceError("verdict.rationale must be a string")

    rule_id = _rule_id(cand)
    corrected = ver.get("corrected_location")
    loc = place(repo, corrected if corrected else cand.get("location"),
                "verdict.corrected_location" if corrected else "candidate.location")

    mp = pieces.get("mapping")
    unscored = None
    if verdict == "rejected":
        scores, mappings, cwe = {"cvss": None, "aivss": None}, {}, cand.get("cwe")
    elif mp is None:
        scores, mappings, cwe = {"cvss": None, "aivss": None}, {}, cand.get("cwe")
        unscored = "not scored: no mapping (the mapper's reply was missing or unusable)"
    else:
        mp = _obj(mp, "mapping")
        scores, unscored = _scores(mp, assigned_by, human_confirmed, today)
        mappings, cwe = _mappings(mp), mp.get("cwe") or cand.get("cwe")

    src = cand.get("source") or {}
    src = _obj(src, "candidate.source")
    title = _str(cand, "title", "candidate").strip().splitlines()[0][:255]
    description = cand.get("description")
    if description is not None and not isinstance(description, str):
        raise PieceError("candidate.description must be a string")
    finding = {
        "schema": "fortressFinding/v1",
        "id": "FTR-0000",  # findings.py merge assigns the real ID
        "fingerprint": fpmod.fingerprint(rule_id, loc["path"], loc["snippet"], loc["occurrence"]),
        "rule_id": rule_id,
        "title": title,
        "description": (description or "").strip() or title,
        "cwe": cwe,
        "location": loc,
        "source": {"tool": src.get("tool") or "fortress-hunter", "tool_version": src.get("tool_version"),
                   "external_id": src.get("external_id")},
        "verification": {"verdict": verdict, "confidence": conf, "rationale": rationale, "verifier": VERIFIER},
        "scores": scores,
        "mappings": mappings,
        "remediation": (mp or {}).get("remediation") if verdict != "rejected" else None,
    }
    errs = store.validate(finding)
    if errs:
        raise PieceError("; ".join(errs))
    return finding, unscored


def _read_jsonl(path):
    for n, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        if line.strip():
            try:
                yield n, json.loads(line), None
            except json.JSONDecodeError as e:
                yield n, None, f"invalid JSON: {e}"


def _write_jsonl(path, records):
    with open(path, "w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")


def run_candidates(inp, out, repo) -> dict:
    kept, first, summ = [], {}, {"candidates": 0, "unique": 0, "duplicates": [], "not_found": []}
    for n, obj, bad in _read_jsonl(inp):
        summ["candidates"] += 1
        try:
            if bad:
                raise PieceError(bad)
            c = locate_candidate(obj, repo)
        except PieceError as e:
            summ["not_found"].append({"line": n, "error": str(e)[:500]})
            continue
        if c["fingerprint"] in first:
            summ["duplicates"].append({"line": n, "same_as_line": first[c["fingerprint"]]})
            continue
        first[c["fingerprint"]] = n
        kept.append(c)
    summ["unique"] = len(kept)
    _write_jsonl(out, kept)
    return summ


def run_build(inp, out, repo, today: date) -> dict:
    kept, first = [], {}
    summ = {"assembled": 0, "by_verdict": {v: 0 for v in VERDICTS}, "unscored": [], "duplicates": [],
            "errors": []}
    for n, obj, bad in _read_jsonl(inp):
        try:
            if bad:
                raise PieceError(bad)
            f, unscored = build(obj, repo, today)
        except PieceError as e:
            summ["errors"].append({"line": n, "error": str(e)[:500]})
            continue
        if f["fingerprint"] in first:
            summ["duplicates"].append({"line": n, "same_as_line": first[f["fingerprint"]]})
            continue
        first[f["fingerprint"]] = n
        if unscored:
            summ["unscored"].append({"line": n, "reason": unscored})
        summ["by_verdict"][f["verification"]["verdict"]] += 1
        kept.append(f)
    summ["assembled"] = len(kept)
    _write_jsonl(out, kept)
    return summ


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("candidates", "build"):
        p = sub.add_parser(name)
        p.add_argument("--repo", required=True)
        p.add_argument("--in", dest="inp", required=True)
        p.add_argument("--out", required=True)
        if name == "build":
            p.add_argument("--today", help="YYYY-MM-DD (default: today's date from the system clock)")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "candidates":
            summ = run_candidates(a.inp, a.out, a.repo)
            left_out = bool(summ["not_found"])  # duplicates are expected (prior findings, extra passes)
        else:
            today = datetime.strptime(a.today, "%Y-%m-%d").date() if a.today else date.today()
            summ = run_build(a.inp, a.out, a.repo, today)
            left_out = bool(summ["errors"] or summ["duplicates"])
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(json.dumps(summ))
    return 1 if left_out else 0


if __name__ == "__main__":
    sys.exit(main())
