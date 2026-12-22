#!/usr/bin/env python3
"""FORTRESS findings store: `.fortress/findings.jsonl`, one fortressFinding/v1 record per line.

Commands:
  python3 findings.py validate FILE.jsonl
  python3 findings.py merge --store .fortress/findings.jsonl --current run.jsonl --repo . --run-id RUN
      Classifies every finding (new / re-confirmed / not-re-confirmed / fixed), keeps prior IDs,
      assigns new IDs, and rewrites the store atomically. Prints a status summary as JSON.
  python3 findings.py fingerprint --rule-id ID --path P --start-line N --snippet-file F --repo .
      Prints {fingerprint, occurrence, path}; copy occurrence into location.occurrence.
  python3 findings.py presence --store .fortress/findings.jsonl --repo . [--ids FTR-0001 ...]
      Read-only integration check after fixes: for each stored finding, is its quoted code still at its
      path (present) or gone (gone)? Writes nothing.
  python3 findings.py diff OLD.jsonl NEW.jsonl
      Compares two store snapshots by fingerprint (diff mode): findings only in NEW, only in OLD,
      and in both with a changed verdict, confidence, CVSS score or re-run status. Prints JSON.

Validation always checks the JSON Schema in assets/schemas/: with the `jsonschema` package when
it is installed, otherwise with a small built-in validator that walks the same schema (the subset
of keywords the schema uses; audit A5). On top of the schema, validation recomputes everything a
model must not assert by itself: the fingerprint (A2) and the CVSS / AIVSS scores (A3).
`merge` and `fingerprint` also require each snippet to be found in the file at its start_line (A1).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import stat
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


def validate(finding, use_jsonschema: bool = True) -> list:
    """Return a list of error strings (empty when valid). Schema errors come first; the
    semantic checks (fingerprint, scores, rationale) run only on schema-valid findings."""
    errs = None
    if use_jsonschema:
        try:
            import jsonschema
        except ImportError:
            jsonschema = None
        if jsonschema is not None:
            v = jsonschema.Draft202012Validator(_schema())
            errs = [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
                    for e in v.iter_errors(finding)]
    if errs is None:
        errs = schema_errors(_schema(), finding)
    if errs:
        return errs
    return _validate_semantics(finding)


# --- built-in validator for the JSON Schema keywords the finding schema uses (audit A5) ----------
_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}
SUPPORTED_KEYWORDS = {"$schema", "$id", "$defs", "$ref", "title", "description", "type", "const", "enum",
                      "pattern", "minLength", "maxLength", "minimum", "maximum", "required", "properties",
                      "additionalProperties", "items", "anyOf"}


def schema_errors(schema: dict, value, root: dict = None, path: str = "") -> list:
    """Validate `value` against `schema`; raises if the schema uses a keyword this doesn't know,
    so the fallback can never silently check less than the schema says."""
    root = root if root is not None else schema
    unknown = set(schema) - SUPPORTED_KEYWORDS
    if unknown:
        raise NotImplementedError(f"built-in validator doesn't support {sorted(unknown)}")
    where = path or "<root>"
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            raise NotImplementedError(f"unsupported $ref {ref}")
        return schema_errors(root["$defs"][ref[len("#/$defs/"):]], value, root, path)
    if "anyOf" in schema:
        if not any(not schema_errors(sub, value, root, path) for sub in schema["anyOf"]):
            return [f"{where}: {value!r} is not valid under any of the given schemas"]
        return []
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_TYPES[t](value) for t in types):
            return [f"{where}: {value!r} is not of type {', '.join(map(repr, types))}"]
    errs = []
    if "const" in schema and (value != schema["const"] or type(value) is not type(schema["const"])):
        errs.append(f"{where}: {schema['const']!r} was expected")
    if "enum" in schema and not any(value == e and type(value) is type(e) for e in schema["enum"]):
        errs.append(f"{where}: {value!r} is not one of {schema['enum']!r}")
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append(f"{where}: {value!r} does not match {schema['pattern']!r}")
        if len(value) < schema.get("minLength", 0):
            errs.append(f"{where}: {value!r} is too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errs.append(f"{where}: {value!r} is too long")
    if _TYPES["number"](value):
        if "minimum" in schema and value < schema["minimum"]:
            errs.append(f"{where}: {value!r} is less than the minimum of {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errs.append(f"{where}: {value!r} is greater than the maximum of {schema['maximum']}")
    if isinstance(value, dict):
        for k in schema.get("required", []):
            if k not in value:
                errs.append(f"{where}: '{k}' is a required property")
        props = schema.get("properties", {})
        for k, v in value.items():
            sub = f"{path}/{k}" if path else str(k)
            if k in props:
                errs += schema_errors(props[k], v, root, sub)
            elif schema.get("additionalProperties") is False:
                errs.append(f"{where}: Additional properties are not allowed ('{k}' was unexpected)")
    if isinstance(value, list) and "items" in schema:
        for i, v in enumerate(value):
            errs += schema_errors(schema["items"], v, root, f"{path}/{i}" if path else str(i))
    return errs


def _check_scores(scores: dict) -> list:
    """Audit A3: the model proposes vectors; scripts compute scores. Recompute and compare."""
    errs = []
    import cvss4
    cv = scores.get("cvss")
    if cv:
        try:
            want = cvss4.score(cv["vector"])
        except cvss4.CvssUnavailable as e:
            return [f"scores/cvss: cannot recompute the score ({e})"]
        except ValueError as e:
            return [f"scores/cvss/vector: {e}"]
        for k in ("vector", "score", "severity", "nomenclature"):
            if cv.get(k) != want[k]:
                errs.append(f"scores/cvss/{k}: stored {cv.get(k)!r} but the vector computes {want[k]!r}")
    av = scores.get("aivss")
    if av:
        import aivss
        try:
            want = aivss.assess(av["cvss_vector"], av["aivss_vector"], goal_pursuit=True, action_selection=True,
                                assigned_by=av["values_assigned_by"], human_confirmed=av["human_confirmed"],
                                reassess_by=av.get("reassess_by"), check_future=False)
        except cvss4.CvssUnavailable as e:
            return errs + [f"scores/aivss: cannot recompute the score ({e})"]
        except ValueError as e:
            return errs + [f"scores/aivss: {e}"]
        for k in ("cvss_vector", "cvss_score", "aivss_vector", "agentic_effect_class", "agentic_effect_class_min",
                  "agentic_effect_class_max", "provisional", "x_metrics", "reassess_by", "aivss_u", "aivss",
                  "aivss_min", "aivss_max"):
            if av.get(k) != want[k]:
                errs.append(f"scores/aivss/{k}: stored {av.get(k)!r} but the vectors compute {want[k]!r}")
        if cv and av.get("cvss_vector") != cv.get("vector"):
            errs.append("scores/aivss/cvss_vector: must equal scores/cvss/vector")
    return errs


def _mapping_ids(value, path="mappings"):
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, list):
        for n, v in enumerate(value):
            yield from _mapping_ids(v, f"{path}/{n}")
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _mapping_ids(v, f"{path}/{k}")


def standards_issues(f: dict):
    """Audit A4/C-14: every standards ID a finding carries (cwe, and every string in mappings) must
    pass standards.check. Returns (errors, warnings); validate() reports the errors."""
    try:
        import standards
    except ImportError:  # pragma: no cover - ships alongside this script
        return ["standards: scripts/standards.py is missing; cannot check IDs"], []
    errs, warns = [], []
    ids = ([("cwe", f["cwe"])] if f.get("cwe") else []) + list(_mapping_ids(f.get("mappings") or {}))
    for path, sid in ids:
        try:
            r = standards.check(sid)
        except FileNotFoundError as e:
            errs.append(f"{path}: {sid}: data file missing ({e.filename})")
            continue
        if r["level"] == "error":
            errs.append(f"{path}: {sid}: {r['message']}")
        elif r.get("type") == "disa-asd-stig" and \
                (r.get("data") or {}).get("static_review_status") != "reviewed":
            # Audit C-19 / PR5 P3: a STIG rule's static-review classification is FORTRESS's own draft
            # until a person marks it `reviewed`; until then no finding may cite the rule as evidence.
            status = (r.get("data") or {}).get("static_review_status") or "missing"
            errs.append(f"{path}: {sid}: static_review_status is '{status}', not 'reviewed'; "
                        "a STIG rule can be cited only after a person reviews it")
        elif r["level"] == "warn":
            warns.append(f"{path}: {sid}: {r['message']}")
    return errs, warns


def _validate_semantics(f: dict) -> list:
    """Rules JSON Schema can't express. Assumes `f` already passed the schema."""
    errs = []
    loc = f.get("location") if isinstance(f, dict) else None
    if isinstance(loc, dict) and isinstance(loc.get("end_line"), int) and isinstance(loc.get("start_line"), int):
        if loc["end_line"] < loc["start_line"]:
            errs.append("location/end_line: must be >= start_line")
    if isinstance(loc, dict) and isinstance(loc.get("path"), str):
        try:
            norm = fpmod.normalize_path(loc["path"])
            if norm != loc["path"]:
                errs.append(f"location/path: store the normalized path '{norm}'")
            # Audit A2: the fingerprint is derived data; a wrong or reused value would make the
            # store keep the wrong ID or classify the wrong prior finding.
            want = fpmod.fingerprint(f["rule_id"], loc["path"], loc["snippet"], loc.get("occurrence", 0))
            if f["fingerprint"] != want:
                errs.append("fingerprint: does not match rule_id, path, snippet and occurrence "
                            "(compute it with `findings.py fingerprint`)")
        except ValueError as e:
            errs.append(f"location: {e}")
    if isinstance(f.get("scores"), dict):
        errs += _check_scores(f["scores"])
    errs += standards_issues(f)[0]
    ver = f.get("verification") if isinstance(f, dict) else None
    if isinstance(ver, dict) and ver.get("verdict") == "confirmed" and ver.get("confidence") == "high" \
            and not str(ver.get("rationale", "")).strip():
        errs.append("verification/rationale: a high-confidence confirmation needs a rationale")
    return errs


def load(path) -> list:
    """Read a JSONL file of finding objects. A UTF-8 BOM is accepted (audit A14)."""
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for n, line in enumerate(p.read_text(encoding="utf-8-sig").splitlines(), 1):
        if line.strip():
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}:{n}: invalid JSON: {e}") from e
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{n}: each line must be a JSON object")
            out.append(obj)
    return out


def save(path, findings: list) -> None:
    """Atomic, durable write (audit A16): temp file in the same dir, fsync, os.replace, then
    fsync the directory on POSIX. Keeps the existing file's permission bits (0644 for a new store)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    mode = stat.S_IMODE(p.stat().st_mode) if p.exists() else 0o644
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".findings-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for f in findings:
                fh.write(json.dumps(f, sort_keys=True, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, p)
        if hasattr(os, "O_DIRECTORY"):
            dfd = os.open(str(p.parent), os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _next_id(existing: list) -> int:
    nums = [int(f["id"][4:]) for f in existing if re.match(r"^FTR-\d+$", str(f.get("id", "")))]
    return max(nums, default=0) + 1


def check_location(finding: dict, repo_root) -> list:
    """Audit A1: a current finding's snippet must be in the file at (or near) start_line, and its
    stored occurrence must be the one found there. Returns error strings."""
    loc = finding["location"]
    try:
        line, occ = fpmod.locate(Path(repo_root), loc["path"], loc["snippet"], loc["start_line"])
    except ValueError as e:
        return [f"location: {e}"]
    if occ != loc.get("occurrence", 0):
        return [f"location/occurrence: snippet at line {line} is occurrence {occ}, "
                f"record says {loc.get('occurrence', 0)}"]
    return []


def merge_run(prior: list, current: list, repo_root, run_id: str) -> list:
    """Classify `current` against `prior`, keep prior IDs/first_seen, give new findings new IDs.

    Raises ValueError if a prior record is invalid, if a current finding's snippet isn't found
    where it says (A1), or if the current run repeats a fingerprint."""
    bad = [f"store#{i}: {e}" for i, f in enumerate(prior, 1) for e in validate(f)]
    bad += [f"current#{i}: {e}" for i, f in enumerate(current, 1) for e in check_location(f, repo_root)]
    if bad:
        raise ValueError("; ".join(bad))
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
        st = f.get("re_run_status", "new")
        if st not in s:
            raise ValueError(f"unknown re_run_status {st!r}")
        s[st] += 1
    return s


DIFF_FIELDS = (("verdict", ("verification", "verdict")), ("confidence", ("verification", "confidence")),
               ("cvss_score", ("scores", "cvss", "score")), ("re_run_status", ("re_run_status",)))


def _get(f: dict, keys: tuple):
    for k in keys:
        f = f.get(k) if isinstance(f, dict) else None
    return f


def snapshot_errors(f: dict) -> list:
    """Schema errors plus a fingerprint check, without scores or standards IDs (used by diff)."""
    errs = schema_errors(_schema(), f)
    if not errs:
        loc = f["location"]
        try:
            if f["fingerprint"] != fpmod.fingerprint(f["rule_id"], loc["path"], loc["snippet"], loc.get("occurrence", 0)):
                errs.append("fingerprint: does not match rule_id, path, snippet and occurrence")
        except ValueError as e:
            errs.append(f"location: {e}")
    return errs


def presence(findings: list, repo_root, ids=None) -> list:
    """For each finding (or those in `ids`): is its snippet still in its file? Uses the same matching as the
    re-run classification (fingerprint.code_still_present)."""
    out = []
    for f in findings:
        if ids and f.get("id") not in ids:
            continue
        loc = f["location"]
        here = fpmod.code_still_present(Path(repo_root), loc["path"], loc["snippet"], int(loc.get("occurrence", 0)))
        out.append({"id": f.get("id"), "path": loc["path"], "status": "present" if here else "gone"})
    return out


def _brief(f: dict) -> dict:
    loc = f.get("location") or {}
    return {"id": f.get("id"), "title": f.get("title"), "path": loc.get("path"), "start_line": loc.get("start_line"),
            "verdict": _get(f, ("verification", "verdict")), "re_run_status": f.get("re_run_status")}


def diff(old: list, new: list) -> dict:
    """Compare two store snapshots by fingerprint. Nothing is inferred about why a finding changed."""
    o = {f["fingerprint"]: f for f in old}
    n = {f["fingerprint"]: f for f in new}
    changed = []
    for fp in sorted(set(o) & set(n), key=lambda x: (n[x].get("id") or "", x)):
        ch = {name: {"old": _get(o[fp], keys), "new": _get(n[fp], keys)} for name, keys in DIFF_FIELDS
              if _get(o[fp], keys) != _get(n[fp], keys)}
        if ch:
            changed.append(dict(_brief(n[fp]), changes=ch))
    key = lambda f: (f.get("id") or "", f["fingerprint"])  # noqa: E731
    return {"only_new": [_brief(f) for f in sorted((n[x] for x in set(n) - set(o)), key=key)],
            "only_old": [_brief(f) for f in sorted((o[x] for x in set(o) - set(n)), key=key)],
            "changed": changed, "unchanged": len(set(o) & set(n)) - len(changed)}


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
    pr = sub.add_parser("presence")
    pr.add_argument("--store", required=True)
    pr.add_argument("--repo", required=True)
    pr.add_argument("--ids", nargs="*")
    d = sub.add_parser("diff")
    d.add_argument("old")
    d.add_argument("new")
    a = ap.parse_args(argv)

    if a.cmd == "validate":
        bad = 0
        try:
            records = load(a.file)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        for i, f in enumerate(records, 1):
            errs = validate(f)
            for e in errs:
                print(f"{a.file}#{i}: {e}")
                bad += 1
            if not errs:
                for w in standards_issues(f)[1]:
                    print(f"{a.file}#{i}: warning: {w}")
        print(f"{bad} error(s)")
        return 1 if bad else 0
    if a.cmd == "merge":
        try:
            current = load(a.current)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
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
            summ = summary(merged)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        save(a.store, merged)
        print(json.dumps(summ))
        return 0
    if a.cmd == "fingerprint":
        snippet = Path(a.snippet_file).read_text(encoding="utf-8")
        try:
            line, occ = fpmod.locate(Path(a.repo), a.path, snippet, a.start_line)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print(json.dumps({"fingerprint": fpmod.fingerprint(a.rule_id, a.path, snippet, occ),
                          "occurrence": occ, "start_line": line, "path": fpmod.normalize_path(a.path)}))
        return 0
    if a.cmd == "presence":
        try:
            res = presence(load(a.store), a.repo, set(a.ids) if a.ids else None)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print(json.dumps(res, indent=1))
        return 0
    if a.cmd == "diff":
        try:
            snaps = [load(a.old), load(a.new)]
            # Schema and fingerprint only: comparing stored history must not depend on today's data pack
            # (an ID deprecated or a STIG status changed since the run would otherwise block the diff).
            bad = [f"{name}#{i}: {e}" for name, recs in zip((a.old, a.new), snaps)
                   for i, f in enumerate(recs, 1) for e in snapshot_errors(f)]
        except ValueError as e:
            bad = [str(e)]
        if bad:
            print("\n".join(bad), file=sys.stderr)
            return 1
        print(json.dumps(diff(*snaps), indent=1, ensure_ascii=False))
        return 0
    return 1  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main())
