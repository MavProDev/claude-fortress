#!/usr/bin/env python3
"""AIVSS v1.0 (Release Candidate) calculator for FORTRESS.

Implements, from the OWASP AIVSS v1.0-RC text:
  §3.4  applicability gate (model-directed goal pursuit AND action selection/sequencing)
  §6.6  Agentic Effect Class ladder (first matching rule wins; no arithmetic)
  §6.7  Table 5, AIVSS U (informative only; never used to adjust CVSS)
  §6.8  Table 6, final AIVSS = max(cell for CVSS-BTE band, CVSS-BTE) for A1/A2;
        A0/AX = CVSS-BTE unchanged
  §6.9  provisional results: min/max class and AIVSS range, x_metrics, reassess_by
  §9.2  model-assigned values flagged for human confirmation
Checked against OWASP's ten published ASI reference fixtures (tools/tests/fixtures).

The version label is "AIVSS v1.0 (Release Candidate)" until OWASP announces a final release.

Usage:
  python3 aivss.py --cvss 'CVSS:4.0/...' --aivss 'AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M' \\
      --goal-pursuit yes --action-selection yes --assigned-by model --reassess-by 2027-03-01
Prints a JSON record with the §9.1 score fields. Exit 1 on invalid input or a failed
applicability gate, 2 if the `cvss` library is missing.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date, datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss4  # noqa: E402

SPEC_LABEL = "AIVSS v1.0 (Release Candidate)"
TABLE_LABEL = "AIVSS v1.0-RC baseline Table 6"
METRICS = ("LC", "CP", "AP", "RH", "ES")
ALLOWED = {
    "LC": ("D", "I", "M", "N", "X"),
    "CP": ("C", "S", "N", "X"),
    "AP": ("L", "C", "N", "X"),
    "RH": ("D", "P", "N", "X"),
    "ES": ("W", "M", "N", "X"),
}
# §6.9: least / most severe substitutes for X when computing the class range.
LEAST = {"LC": "N", "CP": "N", "AP": "N", "RH": "N"}
MOST = {"LC": "D", "CP": "C", "AP": "L", "RH": "D"}

# Table 5 rows, columns ES:N / ES:M / ES:W.
TABLE_U = {"A0": (0, 1, 2), "A1": (3, 5, 6), "A2": (7, 8, 9), "A2_RH_D": (8, 9, 10)}
ES_COL = {"N": 0, "M": 1, "W": 2}
# Table 6 (baseline) A1 / A2 cells by FIRST band. The None band is 0.0 for every class.
TABLE_6 = {"Low": (5.5, 7.1), "Medium": (7.5, 8.9), "High": (8.7, 9.5), "Critical": (9.7, 10.0)}
CLASS_ORDER = {"A0": 0, "AX": 0, "A1": 1, "A2": 2}


class AivssError(ValueError):
    pass


def parse_vector(vector: str) -> dict:
    if not isinstance(vector, str):
        raise AivssError("AIVSS vector must be a string")
    vector = vector.strip()  # strip before the prefix check (audit A22)
    if not vector.startswith("AIVSS:1.0/"):
        raise AivssError("AIVSS vector must start with 'AIVSS:1.0/'")
    parts = vector.split("/")[1:]
    seen = {}
    for p in parts:
        k, sep, v = p.partition(":")
        if not sep or k not in ALLOWED:
            raise AivssError(f"unknown AIVSS metric '{p}'")
        if k in seen:
            raise AivssError(f"duplicate AIVSS metric '{k}'")
        if v not in ALLOWED[k]:
            raise AivssError(f"invalid value {k}:{v}; allowed {'/'.join(ALLOWED[k])}")
        seen[k] = v
    if list(seen) != list(METRICS):
        raise AivssError("AIVSS vector must contain LC, CP, AP, RH, ES in that order (§6.9)")
    return seen


def effect_class(m: dict) -> str:
    """§6.6 ladder. Known A2/A1 clauses apply even when another metric is X."""
    lc, cp, ap, rh = m["LC"], m["CP"], m["AP"], m["RH"]
    lc_ctrl = lc in ("D", "I")
    if ap == "L" or (lc_ctrl and cp == "C") or (lc_ctrl and rh == "D"):
        return "A2"
    if lc_ctrl or cp in ("S", "C") or ap == "C" or rh == "D":
        return "A1"
    if "X" in (lc, cp, ap, rh):
        return "AX"
    return "A0"


def class_range(m: dict):
    lo = {k: (LEAST[k] if m[k] == "X" else m[k]) for k in LEAST}
    hi = {k: (MOST[k] if m[k] == "X" else m[k]) for k in MOST}
    return effect_class(lo), effect_class(hi), lo, hi


def uplift_u(cls: str, m: dict):
    """§6.7 Table 5. AX uses the A0 row; RH:X counts as RH != D; ES:X means U unknown (None)."""
    if m["ES"] == "X":
        return None
    if cls in ("A0", "AX"):
        row = "A0"
    elif cls == "A1":
        row = "A1"
    else:
        row = "A2_RH_D" if m["RH"] == "D" else "A2"
    return TABLE_U[row][ES_COL[m["ES"]]]


def aivss_value(cvss_bte: float, cls: str) -> float:
    """§6.8 Table 6: higher of the band cell and CVSS-BTE for A1/A2; A0/AX unchanged."""
    band = cvss4.severity_band(cvss_bte)
    if cls in ("A0", "AX") or band == "None":
        return cvss_bte
    cell = TABLE_6[band][0 if cls == "A1" else 1]
    return max(cell, cvss_bte)


def assess(cvss_vector: str, aivss_vector: str, *, goal_pursuit: bool, action_selection: bool,
           assigned_by: str = "model", human_confirmed: bool = False,
           reassess_by: str | None = None, today: date | None = None, check_future: bool = True) -> dict:
    """Score one agentic finding. Raises AivssError when the gate fails or input is invalid.

    reassess_by (audit A23): rejected when malformed, whether or not the result is provisional;
    required for a provisional result and, with check_future, must be after `today`.
    Re-validating a stored record passes check_future=False, since its date was future when set."""
    if not (goal_pursuit and action_selection):
        raise AivssError("§3.4 applicability gate failed: AIVSS applies only when the path has both "
                         "model-directed goal pursuit and action selection/sequencing. Report CVSS only.")
    if assigned_by not in ("model", "human"):
        raise AivssError("assigned_by must be 'model' or 'human'")
    m = parse_vector(aivss_vector)
    c = cvss4.score(cvss_vector)
    bte = c["score"]
    cls = effect_class(m)
    x_metrics = [k for k in ("LC", "CP", "AP", "RH") if m[k] == "X"]
    provisional = bool(x_metrics)
    cls_min, cls_max, lo, hi = class_range(m)
    due = None
    if reassess_by is not None:
        try:
            due = datetime.strptime(reassess_by, "%Y-%m-%d").date()
        except (TypeError, ValueError) as e:
            raise AivssError("reassess_by must be YYYY-MM-DD") from e
    if provisional:
        if due is None:
            raise AivssError(f"provisional result (X in {', '.join(x_metrics)}): reassess_by date required (§6.9)")
        if check_future and due <= (today or date.today()):
            raise AivssError(f"reassess_by {reassess_by} must be a future date")
    record = {
        "spec": SPEC_LABEL,
        "aivss_table": TABLE_LABEL,
        "agentic_applicability": True,
        "cvss_vector": c["vector"],
        "cvss_score": bte,
        "cvss_nomenclature": c["nomenclature"],
        "cvss_band": c["severity"],
        "aivss_vector": "AIVSS:1.0/" + "/".join(f"{k}:{m[k]}" for k in METRICS),
        "metrics": m,
        "agentic_effect_class": cls,
        "agentic_effect_class_min": cls_min,
        "agentic_effect_class_max": cls_max,
        "provisional": provisional,
        "x_metrics": x_metrics,
        "reassess_by": reassess_by if provisional else None,
        "aivss_u": uplift_u(cls, m),
        "aivss": aivss_value(bte, cls),
        "aivss_min": aivss_value(bte, cls_min),
        "aivss_max": aivss_value(bte, cls_max),
        "values_assigned_by": assigned_by,
        "human_confirmed": bool(human_confirmed),
        "notes": [],
    }
    if provisional:
        record["notes"].append("Provisional: must not be the sole basis for accepting risk or approving a "
                               "release; triage at aivss_max until re-scored (§6.9).")
    if assigned_by == "model" and not human_confirmed:
        record["notes"].append("A model assigned the CVSS vector and agentic metrics; a human assessor "
                               "should confirm them before this score is published (§9.2).")
    if m["RH"] == "N":
        record["notes"].append("RH:N requires rh_evidence (a test or an architecture review) (§6.4).")
    if m["ES"] == "X":
        record["notes"].append("ES:X: AIVSS U is unknown; ES does not affect class or AIVSS.")
    return record


def _yes(s: str) -> bool:
    if s.lower() in ("yes", "y", "true"):
        return True
    if s.lower() in ("no", "n", "false"):
        return False
    raise argparse.ArgumentTypeError("expected yes or no")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="AIVSS v1.0 (Release Candidate) calculator")
    ap.add_argument("--cvss", required=True, help="CVSS v4.0 vector (CVSS-BTE as available)")
    ap.add_argument("--aivss", required=True, help="AIVSS:1.0/LC:_/CP:_/AP:_/RH:_/ES:_")
    ap.add_argument("--goal-pursuit", type=_yes, required=True)
    ap.add_argument("--action-selection", type=_yes, required=True)
    ap.add_argument("--assigned-by", choices=("model", "human"), default="model")
    ap.add_argument("--human-confirmed", action="store_true")
    ap.add_argument("--reassess-by")
    a = ap.parse_args(argv)
    try:
        rec = assess(a.cvss, a.aivss, goal_pursuit=a.goal_pursuit, action_selection=a.action_selection,
                     assigned_by=a.assigned_by, human_confirmed=a.human_confirmed, reassess_by=a.reassess_by)
    except cvss4.CvssUnavailable as e:
        print(str(e), file=sys.stderr)
        return 2
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(json.dumps(rec, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
