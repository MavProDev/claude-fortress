#!/usr/bin/env python3
"""Build fortressFinding/v1 records from agent outputs. The model never writes a score or a fingerprint.

  python3 assemble.py --repo . --in pieces.jsonl --out run.jsonl [--today YYYY-MM-DD]

Each input line is one finding's pieces:
  {"candidate": {...hunter or ingest candidate...},
   "verdict":   {...verifier reply...},
   "mapping":   {...mapper reply, or null for rejected findings...},
   "assigned_by": "model"}            # who chose the vectors; "human" once a person has confirmed them

For each line this script:
  1. takes the verifier's corrected_location if given, else the candidate's location;
  2. locates the snippet in the file at that line (audit A1) and computes occurrence and fingerprint;
  3. scores the mapper's CVSS 4.0 vector with cvss4.py and, if the applicability gate is answered yes,
     the AIVSS vector with aivss.py (provisional results get reassess_by = today + REASSESS_DAYS, a
     FORTRESS default, not a value from the AIVSS text);
  4. validates the record (schema, fingerprint, scores, standards IDs, the ASD static-review gate).
Lines that fail are reported with the reason and left out; nothing is guessed.
Prints a JSON summary: {"assembled": n, "rejected_by_verifier": n, "errors": [...]}.
"""
from __future__ import annotations

import argparse
import json
import os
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


def build(pieces: dict, repo, today: date) -> dict:
    cand, ver, mp = pieces["candidate"], pieces["verdict"], pieces.get("mapping") or {}
    loc = dict(ver.get("corrected_location") or cand["location"])
    line, occ = fpmod.locate(Path(repo), loc["path"], loc["snippet"], int(loc["start_line"]))
    path = fpmod.normalize_path(loc["path"])
    end = int(loc.get("end_line") or line) + (line - int(loc["start_line"]))
    rule_id = cand["rule_id"]
    scores = {"cvss": None, "aivss": None}
    assigned_by = pieces.get("assigned_by", "model")
    if mp.get("cvss_vector"):
        scores["cvss"] = cvss4.score(mp["cvss_vector"])
    gate = mp.get("aivss") or None
    if gate and gate.get("goal_pursuit") and gate.get("action_selection") and gate.get("vector"):
        if not scores["cvss"]:
            raise ValueError("AIVSS needs a CVSS vector")
        rec = aivss.assess(scores["cvss"]["vector"], gate["vector"], goal_pursuit=True, action_selection=True,
                           assigned_by=assigned_by, reassess_by=(today + timedelta(days=REASSESS_DAYS)).isoformat(),
                           today=today)
        scores["aivss"] = rec
    mappings = {k: v for k, v in (mp.get("mappings") or {}).items() if k in MAPPING_KEYS and v}
    unknown = set((mp.get("mappings") or {})) - MAPPING_KEYS
    if unknown:
        raise ValueError(f"unknown mapping keys {sorted(unknown)}")
    finding = {
        "schema": "fortressFinding/v1",
        "id": "FTR-0000",  # findings.py merge assigns the real ID
        "fingerprint": fpmod.fingerprint(rule_id, path, loc["snippet"], occ),
        "rule_id": rule_id,
        "title": cand["title"][:255],
        "description": cand.get("description") or cand["title"],
        "cwe": mp.get("cwe") or cand.get("cwe"),
        "location": {"path": path, "start_line": line, "end_line": max(end, line), "snippet": loc["snippet"],
                     "occurrence": occ},
        "source": {"tool": (cand.get("source") or {}).get("tool") or "fortress-hunter",
                   "tool_version": (cand.get("source") or {}).get("tool_version"),
                   "external_id": (cand.get("source") or {}).get("external_id")},
        "verification": {"verdict": ver["verdict"], "confidence": ver["confidence"],
                         "rationale": ver.get("rationale", ""), "verifier": "fortress-verifier"},
        "scores": scores,
        "mappings": mappings,
        "remediation": mp.get("remediation"),
    }
    errs = store.validate(finding)
    if errs:
        raise ValueError("; ".join(errs))
    return finding


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--today", help="YYYY-MM-DD (default: today)")
    a = ap.parse_args(argv)
    today = datetime.strptime(a.today, "%Y-%m-%d").date() if a.today else date.today()
    out, errors, rejected = [], [], 0
    for n, line in enumerate(Path(a.inp).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            pieces = json.loads(line)
            f = build(pieces, a.repo, today)
        except (ValueError, KeyError, TypeError) as e:
            errors.append({"line": n, "error": str(e)[:500]})
            continue
        rejected += f["verification"]["verdict"] == "rejected"
        out.append(f)
    with open(a.out, "w", encoding="utf-8") as fh:
        for f in out:
            fh.write(json.dumps(f, sort_keys=True, ensure_ascii=False) + "\n")
    print(json.dumps({"assembled": len(out), "rejected_by_verifier": rejected, "errors": errors}))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
