#!/usr/bin/env python3
"""FORTRESS findings store: `.fortress/findings.jsonl`, one fortressFinding/v1 record per line.

Commands:
  python3 findings.py validate FILE.jsonl
  python3 findings.py merge --store .fortress/findings.jsonl --current run.jsonl --repo . --run-id RUN
      Classifies every finding (new / re-confirmed / not-re-confirmed / fixed), keeps prior IDs,
      assigns new IDs, and rewrites the store atomically. Prints a status summary as JSON.
  python3 findings.py fingerprint --rule-id ID --path P --start-line N --snippet-file F --repo .
      Prints {fingerprint, occurrence, path}; copy occurrence into location.occurrence.

Validation uses the JSON Schema in assets/schemas/ when the `jsonschema` package is installed,
and a built-in structural check otherwise (same required fields and enums).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fingerprint as fpmod  # noqa: E402

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "assets" / "schemas" / "fortress-finding-v1.schema.json"
VERDICTS = ("confirmed", "needs-review", "rejected", "unverified")
CONFIDENCE = ("high", "medium", "low")
RERUN = ("new", "re-confirmed", "not-re-confirmed", "fixed")
REQUIRED = ("schema", "id", "fingerprint", "rule_id", "title", "description", "location", "source",
            "verification")


def _schema():
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def validate(finding: dict) -> list:
    """Return a list of error strings (empty when valid)."""
    try:
        import jsonschema
    except ImportError:
        return _validate_builtin(finding)
    v = jsonschema.Draft202012Validator(_schema())
    errs = [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in v.iter_errors(finding)]
    errs += _validate_semantics(finding)
    return errs


def _validate_builtin(f: dict) -> list:
    errs = []
    if not isinstance(f, dict):
        return ["<root>: finding must be an object"]
    for k in REQUIRED:
        if k not in f:
            errs.append(f"<root>: '{k}' is a required property")
    if f.get("schema") != "fortressFinding/v1":
        errs.append("schema: must be 'fortressFinding/v1'")
    if "id" in f and not re.match(r"^FTR-[0-9]{4,}$", str(f["id"])):
        errs.append("id: must look like FTR-0001")
    if "fingerprint" in f and not re.match(r"^[0-9a-f]{64}$", str(f["fingerprint"])):
        errs.append("fingerprint: must be 64 hex chars")
    cwe = f.get("cwe")
    if cwe is not None and not re.match(r"^CWE-[1-9][0-9]*$", str(cwe)):
        errs.append("cwe: must look like CWE-89")
    loc = f.get("location", {})
    if isinstance(loc, dict):
        for k in ("path", "start_line", "snippet"):
            if k not in loc:
                errs.append(f"location: '{k}' is a required property")
        if not isinstance(loc.get("start_line", 1), int) or loc.get("start_line", 1) < 1:
            errs.append("location/start_line: must be an integer >= 1")
    ver = f.get("verification", {})
    if isinstance(ver, dict):
        if ver.get("verdict") not in VERDICTS:
            errs.append(f"verification/verdict: must be one of {VERDICTS}")
        if ver.get("confidence") not in CONFIDENCE:
            errs.append(f"verification/confidence: must be one of {CONFIDENCE}")
    if "re_run_status" in f and f["re_run_status"] not in RERUN:
        errs.append(f"re_run_status: must be one of {RERUN}")
    return errs + _validate_semantics(f)


def _validate_semantics(f: dict) -> list:
    """Rules JSON Schema can't express."""
    errs = []
    loc = f.get("location") if isinstance(f, dict) else None
    if isinstance(loc, dict) and isinstance(loc.get("end_line"), int) and isinstance(loc.get("start_line"), int):
        if loc["end_line"] < loc["start_line"]:
            errs.append("location/end_line: must be >= start_line")
    if isinstance(loc, dict) and isinstance(loc.get("path"), str):
        try:
            fpmod.normalize_path(loc["path"])
        except ValueError as e:
            errs.append(f"location/path: {e}")
    ver = f.get("verification") if isinstance(f, dict) else None
    if isinstance(ver, dict) and ver.get("verdict") == "confirmed" and ver.get("confidence") == "high" \
            and not str(ver.get("rationale", "")).strip():
        errs.append("verification/rationale: a high-confidence confirmation needs a rationale")
    return errs


def load(path) -> list:
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}:{n}: invalid JSON: {e}") from e
    return out


def save(path, findings: list) -> None:
    """Atomic write: a crash never leaves a half-written store."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".findings-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for f in findings:
                fh.write(json.dumps(f, sort_keys=True, ensure_ascii=False) + "\n")
        os.replace(tmp, p)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _next_id(existing: list) -> int:
    nums = [int(f["id"][4:]) for f in existing if re.match(r"^FTR-\d+$", str(f.get("id", "")))]
    return max(nums, default=0) + 1


def merge_run(prior: list, current: list, repo_root, run_id: str) -> list:
    """Classify `current` against `prior`, keep prior IDs/first_seen, give new findings new IDs."""
    fps = [f["fingerprint"] for f in current]
    dupes = sorted({x for x in fps if fps.count(x) > 1})
    if dupes:
        raise ValueError(f"current run has duplicate fingerprints: {', '.join(d[:12] for d in dupes)}")
    prior_by = {f["fingerprint"]: f for f in prior}
    merged = fpmod.classify(prior, current, Path(repo_root))
    next_n = _next_id(prior)
    for f in merged:
        old = prior_by.get(f["fingerprint"])
        if f["re_run_status"] in ("new", "re-confirmed"):
            f["last_seen"] = run_id
            if old:
                f["id"] = old["id"]
                f["first_seen"] = old.get("first_seen", run_id)
            else:
                f["id"] = f"FTR-{next_n:04d}"
                next_n += 1
                f["first_seen"] = run_id
    merged.sort(key=lambda f: f["id"])
    return merged


def summary(findings: list) -> dict:
    s = {k: 0 for k in RERUN}
    for f in findings:
        s[f.get("re_run_status", "new")] += 1
    return s


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="FORTRESS findings store")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate")
    v.add_argument("file")
    m = sub.add_parser("merge")
    m.add_argument("--store", required=True)
    m.add_argument("--current", required=True)
    m.add_argument("--repo", required=True)
    m.add_argument("--run-id", required=True)
    g = sub.add_parser("fingerprint")
    g.add_argument("--rule-id", required=True)
    g.add_argument("--path", required=True)
    g.add_argument("--start-line", type=int, required=True)
    g.add_argument("--snippet-file", required=True)
    g.add_argument("--repo", required=True)
    a = ap.parse_args(argv)

    if a.cmd == "validate":
        bad = 0
        for i, f in enumerate(load(a.file), 1):
            for e in validate(f):
                print(f"{a.file}#{i}: {e}")
                bad += 1
        print(f"{bad} error(s)")
        return 1 if bad else 0
    if a.cmd == "merge":
        current = load(a.current)
        errors = []
        for i, f in enumerate(current, 1):
            # Current-run records may not have IDs yet; validate with a placeholder.
            probe = dict(f)
            probe.setdefault("id", "FTR-0000")
            errors += [f"current#{i}: {e}" for e in validate(probe)]
        if errors:
            print("\n".join(errors), file=sys.stderr)
            return 1
        try:
            merged = merge_run(load(a.store), current, a.repo, a.run_id)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        save(a.store, merged)
        print(json.dumps(summary(merged)))
        return 0
    if a.cmd == "fingerprint":
        snippet = Path(a.snippet_file).read_text(encoding="utf-8")
        occ = fpmod.occurrence_index(Path(a.repo), a.path, snippet, a.start_line)
        print(json.dumps({"fingerprint": fpmod.fingerprint(a.rule_id, a.path, snippet, occ),
                          "occurrence": occ, "path": fpmod.normalize_path(a.path)}))
        return 0
    return 1  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main())
