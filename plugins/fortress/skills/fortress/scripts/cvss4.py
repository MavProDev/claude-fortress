#!/usr/bin/env python3
"""CVSS v4.0 scoring for FORTRESS. The model proposes a vector; this script computes the score.

Scores come from Red Hat's `cvss` library (>=3.6), which implements FIRST's MacroVector
lookup and interpolation. Tests reproduce FIRST's published v4.0 examples
(tools/tests/fixtures/first_cvss4_examples.json).

Usage:
  python3 cvss4.py 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N'
Prints JSON: vector (canonical), score, severity, nomenclature. Exit 1 = invalid vector,
exit 2 = `cvss` library missing (never estimate a score by hand instead).
"""
from __future__ import annotations

import json
import sys

INSTALL_HINT = "CVSS scoring needs the 'cvss' package (>=3.6): python3 -m pip install 'cvss>=3.6'"

THREAT = {"E"}
ENVIRONMENTAL = {"CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI",
                 "MVC", "MVI", "MVA", "MSC", "MSI", "MSA"}


class CvssUnavailable(RuntimeError):
    pass


def _lib():
    try:
        from cvss import CVSS4
        from cvss.exceptions import CVSS4Error
    except ImportError as e:  # pragma: no cover - exercised by preflight, not CI
        raise CvssUnavailable(INSTALL_HINT) from e
    return CVSS4, CVSS4Error


def severity_band(score: float) -> str:
    """FIRST qualitative rating: None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0."""
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def nomenclature(vector: str) -> str:
    """FIRST nomenclature: CVSS-B, -BT, -BE or -BTE depending on which metric groups are set."""
    keys = {}
    for part in vector.split("/")[1:]:
        k, _, v = part.partition(":")
        keys[k] = v
    has_t = any(keys.get(k, "X") != "X" for k in THREAT)
    has_e = any(keys.get(k, "X") != "X" for k in ENVIRONMENTAL)
    return "CVSS-B" + ("T" if has_t else "") + ("E" if has_e else "")


def score(vector: str) -> dict:
    """Return {vector, version, score, severity, nomenclature}. Raises ValueError if invalid."""
    CVSS4, Cvss4Error = _lib()
    if not isinstance(vector, str):
        raise ValueError("vector must be a string")
    vector = vector.strip()  # strip before the prefix check (audit A22)
    if not vector.startswith("CVSS:4.0/"):
        raise ValueError("vector must start with 'CVSS:4.0/'")
    try:
        c = CVSS4(vector)
    except Cvss4Error as e:
        raise ValueError(f"invalid CVSS v4.0 vector: {e}") from e
    s = float(c.base_score)
    canonical = c.clean_vector()
    return {
        "vector": canonical,
        "version": "4.0",
        "score": s,
        "severity": severity_band(s),
        "nomenclature": nomenclature(canonical),
        "calculator": "cvss (Red Hat) " + _lib_version(),
    }


def _lib_version() -> str:
    try:
        from importlib.metadata import version
        return version("cvss")
    except Exception:  # pragma: no cover
        return "unknown"


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 1
    try:
        print(json.dumps(score(argv[0]), indent=2))
    except CvssUnavailable as e:
        print(str(e), file=sys.stderr)
        return 2
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
