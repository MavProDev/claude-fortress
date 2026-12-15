#!/usr/bin/env python3
"""Copy corpus variants into neutrally named directories for a blind review run.

The reviewer must not see case.json, case ids or the words "vulnerable"/"patched", so each
case-variant becomes DEST/targets/t-<nn>/. The answer key (which target is which case and variant) is
written to a sibling directory, DEST.key/mapping.json, outside DEST entirely: the reviewer is given
only its target (and, with run_claude.py, a copy of the skill), never DEST.key (audit D-13).

Usage: python3 eval/prepare.py DEST [--seed N] [--cases ID ...]
       python3 eval/prepare.py DEST --collect RESULTS_DIR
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


def key_dir(dest: Path) -> Path:
    dest = Path(dest).resolve()
    return dest.parent / f"{dest.name}.key"


def prepare(dest: Path, seed: int = 0, corpus: Path = score.CORPUS, cases=None) -> dict:
    """cases: optional set of case ids to include (e.g. to extend an earlier run with new cases)."""
    pairs = [(c["id"], v) for c in score.load_cases(corpus) for v in score.VARIANTS
             if (cases is None or c["id"] in cases) and (c["_dir"] / v).is_dir() and any((c["_dir"] / v).iterdir())]
    if cases and {p[0] for p in pairs} != set(cases):
        raise SystemExit(f"unknown case ids: {sorted(set(cases) - {p[0] for p in pairs})}")
    random.Random(seed).shuffle(pairs)  # order must not hint at case or variant
    targets, kdir = dest / "targets", key_dir(dest)
    if targets.exists() or kdir.exists():
        raise SystemExit(f"{targets} or {kdir} already exists; pick an empty DEST")
    mapping = {}
    for n, (cid, v) in enumerate(pairs, 1):
        tid = f"t-{n:02d}"
        # Never copy build or cache artifacts: .pyc files embed the source path (case name + variant).
        shutil.copytree(corpus / cid / v, targets / tid, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"))
        mapping[tid] = {"case": cid, "variant": v}
    kdir.mkdir(parents=True)
    (kdir / "mapping.json").write_text(json.dumps(mapping, indent=1, sort_keys=True) + "\n")
    return mapping


def collect(dest: Path, results: Path) -> int:
    """Copy DEST/out/t-NN.{json,jsonl,meta.json} into RESULTS/<case>/<variant>.* for score.py.
    (`.jsonl` is a FORTRESS 2.0 findings store; score.py prefers it over `.json`.)

    Also records every target of this run in RESULTS/expected.json (merged with earlier runs), so a
    target that produced no result file is scored as "missing" instead of vanishing (audit D-07), and
    copies the runner's record (DEST/out/run.json: prompt, model, CLI version, skill hash) if present.
    """
    kpath = key_dir(dest) / "mapping.json"
    if not kpath.exists():
        kpath = Path(dest) / "mapping.json"  # runs prepared before the key moved out of DEST
    mapping = json.loads(kpath.read_text())
    results.mkdir(parents=True, exist_ok=True)
    exp_path = results / "expected.json"
    expected = {tuple(x) for x in json.loads(exp_path.read_text())} if exp_path.exists() else set()
    n = 0
    for tid, m in mapping.items():
        expected.add((m["case"], m["variant"]))
        for suffix in (".json", ".jsonl", ".meta.json"):
            src = Path(dest) / "out" / f"{tid}{suffix}"
            if src.exists():
                out = results / m["case"] / f"{m['variant']}{suffix}"
                out.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, out)
                n += suffix in (".json", ".jsonl")
    exp_path.write_text(json.dumps(sorted(map(list, expected)), indent=1) + "\n")
    run = Path(dest) / "out" / "run.json"
    if run.exists():
        (results / "runs").mkdir(exist_ok=True)
        shutil.copyfile(run, results / "runs" / f"{Path(dest).resolve().name}.json")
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
    print(f"prepared {len(m)} targets in {a.dest / 'targets'}; answer key in {key_dir(a.dest)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
