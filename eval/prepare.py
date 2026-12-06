#!/usr/bin/env python3
"""Copy corpus variants into neutrally named directories for a blind review run.

The reviewer must not see case.json, case ids or the words "vulnerable"/"patched", so each
case-variant becomes DEST/targets/t-<nn>/ and the key to that mapping is written to
DEST/mapping.json, outside every target directory.

Usage: python3 eval/prepare.py DEST [--seed N]
"""
from __future__ import annotations

import argparse
import json
import random
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score  # noqa: E402


def prepare(dest: Path, seed: int = 0, corpus: Path = score.CORPUS, cases=None) -> dict:
    """cases: optional set of case ids to include (e.g. to extend an earlier run with new cases)."""
    pairs = [(c["id"], v) for c in score.load_cases(corpus) for v in score.VARIANTS
             if (cases is None or c["id"] in cases) and (c["_dir"] / v).is_dir() and any((c["_dir"] / v).iterdir())]
    if cases and {p[0] for p in pairs} != set(cases):
        raise SystemExit(f"unknown case ids: {sorted(set(cases) - {p[0] for p in pairs})}")
    random.Random(seed).shuffle(pairs)  # order must not hint at case or variant
    targets = dest / "targets"
    if targets.exists():
        raise SystemExit(f"{targets} already exists; pick an empty DEST")
    mapping = {}
    for n, (cid, v) in enumerate(pairs, 1):
        tid = f"t-{n:02d}"
        # Never copy build or cache artifacts: .pyc files embed the source path (case name + variant).
        shutil.copytree(corpus / cid / v, targets / tid, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"))
        mapping[tid] = {"case": cid, "variant": v}
    (dest / "mapping.json").write_text(json.dumps(mapping, indent=1, sort_keys=True) + "\n")
    return mapping


def collect(dest: Path, results: Path) -> int:
    """Move DEST/out/t-NN.{json,meta.json} into RESULTS/<case>/<variant>.* for score.py."""
    mapping = json.loads((dest / "mapping.json").read_text())
    n = 0
    for tid, m in mapping.items():
        for suffix in (".json", ".meta.json"):
            src = dest / "out" / f"{tid}{suffix}"
            if src.exists():
                out = results / m["case"] / f"{m['variant']}{suffix}"
                out.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, out)
                n += suffix == ".json"
    return n


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("dest", type=Path)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--cases", nargs="+", help="only these case ids")
    ap.add_argument("--collect", type=Path, metavar="RESULTS_DIR",
                    help="instead of preparing, copy DEST/out results into RESULTS_DIR for scoring")
    a = ap.parse_args(argv)
    if a.collect:
        print(f"collected {collect(a.dest, a.collect)} result files into {a.collect}")
        return 0
    m = prepare(a.dest, a.seed, cases=set(a.cases) if a.cases else None)
    print(f"prepared {len(m)} targets in {a.dest / 'targets'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
