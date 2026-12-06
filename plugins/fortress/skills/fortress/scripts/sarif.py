#!/usr/bin/env python3
"""Write SARIF 2.1.0 (OASIS Standard incl. Errata 01) from FORTRESS findings, ready for GitHub.

Covers every property GitHub code scanning marks required:
  sarifLog: $schema, version, runs · run: tool.driver, results · toolComponent: name, rules
  reportingDescriptor: id, shortDescription.text, fullDescription.text, help.text
  result: message.text, locations, partialFingerprints
plus recommended help.markdown, properties.precision, properties.security-severity.

Choices (see audit/evidence/A4-sarif-sbom-compliance.md):
- One rule per FORTRESS rule_id, not per CWE. CWE goes in tags as `external/cwe/cwe-NNN`.
- `security-severity` is rule-level in GitHub's model, so it's the highest computed CVSS
  score among that rule's results; each result also carries its own score in properties.
- partialFingerprints carries FORTRESS's own `fortressFinding/v1` key. GitHub only reads
  `primaryLocationLineHash`, which `github/codeql-action/upload-sarif` computes; never
  invent that hash. Uploading via the REST API without it can create duplicate alerts.
- Rejected findings are left out. `needs-review` findings are included at level `note`.
- No column numbers are written unless known (legacy FORTRESS hard-coded startColumn 1).

Usage: python3 sarif.py FINDINGS.jsonl --out results.sarif --tool-version 2.0.0 [--automation-id ID]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import findings as store  # noqa: E402

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
INFO_URI = "https://github.com/MavProDev/claude-fortress"
DESC_LIMIT = 1024  # GitHub: short/full description limited to 1024 chars
NAME_LIMIT = 255
TAG_LIMIT = 10     # GitHub keeps only 10 tags per rule
LIMITATIONS = [
    "Findings come from AI-assisted static review plus any ingested scanner results; review is "
    "nondeterministic and may miss issues. A clean result is not proof of absence.",
    "CVSS and AIVSS values are computed by scripts from vectors a model proposed; vectors marked "
    "values_assigned_by=model need human confirmation before publication.",
]


def _clip(s: str, n: int) -> str:
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[: n - 1] + "…"


def _cwe_tag(cwe):
    m = re.match(r"^CWE-(\d+)$", cwe or "")
    return f"external/cwe/cwe-{int(m.group(1)):03d}" if m else None


def _level(f: dict) -> str:
    if f["verification"]["verdict"] == "needs-review":
        return "note"
    sev = ((f.get("scores") or {}).get("cvss") or {}).get("severity")
    return {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "None": "note"}.get(sev, "warning")


def _cvss_score(f: dict):
    c = (f.get("scores") or {}).get("cvss") or {}
    s = c.get("score")
    return float(s) if isinstance(s, (int, float)) else None


def build(findings: list, tool_version: str, automation_id: str | None = None, rule_catalog: dict | None = None) -> dict:
    rule_catalog = rule_catalog or {}
    included = [f for f in findings
                if f["verification"]["verdict"] in ("confirmed", "needs-review")
                and f.get("re_run_status") != "fixed"]
    rules, index = [], {}
    for f in included:
        rid = f["rule_id"]
        if rid in index:
            continue
        meta = rule_catalog.get(rid, {})
        short = meta.get("short") or f["title"]
        full = meta.get("full") or f["description"]
        help_text = meta.get("help") or (f.get("remediation") or full)
        tags = ["security"]
        tag = _cwe_tag(f.get("cwe"))
        if tag:
            tags.append(tag)
        rule = {
            "id": rid,
            "name": _clip(meta.get("name") or rid, NAME_LIMIT),
            "shortDescription": {"text": _clip(short, DESC_LIMIT)},
            "fullDescription": {"text": _clip(full, DESC_LIMIT)},
            "help": {"text": help_text, "markdown": meta.get("help_markdown") or help_text},
            "properties": {"tags": tags[:TAG_LIMIT], "precision": "medium"},
        }
        index[rid] = len(rules)
        rules.append(rule)

    # Rule-level aggregates: highest CVSS among results; precision from best confidence.
    prec_rank = {"low": 0, "medium": 1, "high": 2}
    for rid, i in index.items():
        rs = [f for f in included if f["rule_id"] == rid]
        scores = [s for s in (_cvss_score(f) for f in rs) if s is not None and s > 0]
        if scores:
            rules[i]["properties"]["security-severity"] = f"{max(scores):.1f}"
        best = max((f["verification"]["confidence"] for f in rs), key=lambda c: prec_rank[c])
        rules[i]["properties"]["precision"] = best

    results = []
    for f in included:
        loc = f["location"]
        region = {"startLine": loc["start_line"]}
        if loc.get("end_line"):
            region["endLine"] = loc["end_line"]
        msg = f["title"] + (" [needs human review]" if f["verification"]["verdict"] == "needs-review" else "")
        props = {"fortress/id": f["id"], "fortress/verdict": f["verification"]["verdict"],
                 "fortress/confidence": f["verification"]["confidence"]}
        if f.get("re_run_status"):
            props["fortress/reRunStatus"] = f["re_run_status"]
        cv = (f.get("scores") or {}).get("cvss")
        if cv:
            props["fortress/cvssVector"] = cv.get("vector")
            props["fortress/cvssScore"] = cv.get("score")
        av = (f.get("scores") or {}).get("aivss")
        if av:
            props["fortress/aivssVector"] = av.get("aivss_vector")
            props["fortress/aivss"] = av.get("aivss")
            props["fortress/aivssProvisional"] = av.get("provisional")
        results.append({
            "ruleId": f["rule_id"],
            "ruleIndex": index[f["rule_id"]],
            "level": _level(f),
            "message": {"text": msg},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": loc["path"]},
                "region": region,
            }}],
            "partialFingerprints": {"fortressFinding/v1": f["fingerprint"]},
            "properties": props,
        })

    run = {
        "tool": {"driver": {
            "name": "FORTRESS",
            "version": tool_version,
            "semanticVersion": tool_version,
            "informationUri": INFO_URI,
            "rules": rules,
        }},
        "results": results,
        "properties": {"fortress/limitations": LIMITATIONS},
    }
    if automation_id:
        run["automationDetails"] = {"id": automation_id}
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="FORTRESS findings -> SARIF 2.1.0")
    ap.add_argument("findings")
    ap.add_argument("--out", required=True)
    ap.add_argument("--tool-version", required=True)
    ap.add_argument("--automation-id")
    a = ap.parse_args(argv)
    fs = store.load(a.findings)
    errs = [f"#{i}: {e}" for i, f in enumerate(fs, 1) for e in store.validate(f)]
    if errs:
        print("\n".join(errs), file=sys.stderr)
        return 1
    log = build(fs, a.tool_version, a.automation_id)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(log, fh, indent=2)
    print(f"wrote {a.out}: {len(log['runs'][0]['results'])} result(s), {len(log['runs'][0]['tool']['driver']['rules'])} rule(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
