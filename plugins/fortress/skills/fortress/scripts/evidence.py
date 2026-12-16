#!/usr/bin/env python3
"""Compliance evidence from a FORTRESS findings store (PR6): POA&M CSV, ASD STIG and SP 800-171 evidence
tables, and an evidence summary for an Authorizing Official.

  python3 evidence.py --store .fortress/findings.jsonl --context RUN/context.json --out-dir RUN/evidence

Writes poam.csv, asd-stig.md, asd-stig.csv, sp800-171.md, sp800-171.csv and ao-summary.md, and prints a
JSON summary. The rules these follow (audit/evidence/A4-sarif-sbom-compliance.md, owner decision C2):

- **Evidence, never determinations.** No Met / Not Met, no score, no CMMC status, no authorization
  recommendation, no coverage percentage.
- **POA&M CSV** uses the FedRAMP POA&M template v3.0 column names so it can be imported, but it is a
  generic tracker "for import into your organization's POA&M process", never branded a FedRAMP POA&M.
  FORTRESS fills only what it knows; Point of Contact, Scheduled Completion Date, Vendor Dependency and
  the other organizational fields are left blank. Risk Adjustment and False Positive are always "No":
  setting them to "Yes" needs an assessor's or AO's validation.
- **ASD STIG table:** a rule can show "evidence of issue" or "no issue observed (static review)" only when
  its static-review status is `reviewed` (the same gate findings.py enforces). Every other rule is
  "not reviewed". The rule summary is FORTRESS's own wording and is labelled as such; rule IDs, CAT and
  CCIs are DISA's.
- **SP 800-171 Rev 2 table:** each requirement lists the findings that are "evidence relevant to" it and
  the 800-171A objective IDs an assessor would examine. A requirement with no findings says "no evidence
  collected by this review", which is not "met".
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import findings as store  # noqa: E402
import standards  # noqa: E402

OPEN = ("confirmed", "needs-review")
# FedRAMP POA&M template v3.0 (2025-11-17), "Open POA&M Items" sheet, mandatory then situational columns,
# in the template's order (audit/evidence/A4-sarif-sbom-compliance.md §F3).
POAM_COLUMNS = ["POAM ID", "Controls", "Weakness Name", "Weakness Description", "Weakness Detector Source",
                "Weakness Source Identifier", "Asset Identifier", "Point of Contact", "Resources Required",
                "Remediation Plan", "Original Detection Date", "Scheduled Completion Date", "Status Date",
                "Vendor Dependency", "Last Vendor Check-in Date", "Vendor Dependent Product Name",
                "Original Risk Rating", "Adjusted Risk Rating", "Risk Adjustment", "False Positive",
                "Operational Requirement", "Deviation Rationale", "Supporting Documents", "Comments",
                "BOD 22-01 tracking", "BOD 22-01 Due Date", "CVE"]
NOT_DETERMINATION = ("This is evidence from an AI-assisted static source review. It is not an assessment, "
                     "not a determination that any requirement or control is met or not met, and not an "
                     "authorization recommendation.")


def _open(findings):
    return [f for f in findings if f["verification"]["verdict"] in OPEN and f.get("re_run_status") != "fixed"]


def _date(stamp: str | None) -> str:
    return (stamp or "")[:10]


def _run_date(run_id: str | None) -> str:
    """Run IDs are YYYYMMDDTHHMMSSZ from the system clock; return YYYY-MM-DD, or '' if not that form."""
    r = run_id or ""
    return f"{r[0:4]}-{r[4:6]}-{r[6:8]}" if len(r) >= 8 and r[:8].isdigit() else ""


def _asset(f: dict, ctx: dict) -> str:
    loc = f["location"]
    at = f"{ctx['repo_name']}@{ctx['commit'][:12]}" if ctx.get("commit") else ctx["repo_name"]
    return f"{at}:{loc['path']}:{loc['start_line']}"


def _csv(rows: list, columns: list) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=columns, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue()


def _md_cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def poam_csv(findings: list, ctx: dict) -> str:
    rows = []
    for f in _open(findings):
        if f["verification"]["verdict"] != "confirmed":
            continue
        cv = (f.get("scores") or {}).get("cvss")
        rows.append({c: "" for c in POAM_COLUMNS} | {
            "POAM ID": f["id"],
            "Controls": ", ".join((f.get("mappings") or {}).get("nist_800_53") or []),
            "Weakness Name": f["title"],
            "Weakness Description": f["description"],
            "Weakness Detector Source": f"FORTRESS {ctx.get('tool_version') or ''} (AI-assisted static review)".replace("  ", " "),
            "Weakness Source Identifier": f["rule_id"],
            "Asset Identifier": _asset(f, ctx),
            "Remediation Plan": f.get("remediation") or "",
            "Original Detection Date": _run_date(f.get("first_seen")),
            "Status Date": _date(ctx.get("ended") or ctx.get("started")),
            "Original Risk Rating": cv["severity"] if cv else "",
            "Risk Adjustment": "No",
            "False Positive": "No",
            "Comments": (f"CVSS 4.0 {cv['score']} ({cv['vector']}), computed by FORTRESS from a model-proposed vector. "
                         if cv else "Not scored. ") + f"Fingerprint {f['fingerprint'][:16]}. For import into your "
                         "organization's POA&M process; organizational fields are left blank.",
        })
    return _csv(rows, POAM_COLUMNS)


def stig_rows(findings: list) -> list:
    rules = standards.load("asd_stig")["items"]
    cited = {}
    for f in _open(findings):
        for sid in (f.get("mappings") or {}).get("asd_stig") or []:
            r = standards.check(sid)
            if r["level"] != "error" and r.get("data"):
                cited.setdefault(r["data"]["vuln_id"], []).append(f["id"])
    rows = []
    for vid in sorted(rules, key=lambda v: int(v.split("-")[1])):
        r = rules[vid]
        reviewed = r.get("static_review_status") == "reviewed" and r.get("static_review") not in (None, "none")
        if not reviewed:
            status = "not reviewed"
        elif vid in cited:
            status = "evidence of issue"
        else:
            status = "no issue observed (static review)"
        rows.append({"Vuln ID": vid, "Rule ID": r["rule_id"], "STIG ID": r["stig_id"], "CAT": r["cat"],
                     "CCIs": " ".join(r["ccis"]), "FORTRESS summary (not DISA text)": r["fortress_summary"],
                     "Status": status, "Findings": " ".join(sorted(set(cited.get(vid, [])))) if reviewed else ""})
    return rows


def sp800171_rows(findings: list) -> list:
    reqs = standards.load("sp800_171")["items"]
    objs = standards.load("sp800_171a")["items"]
    by_req = {}
    for oid, o in objs.items():
        by_req.setdefault(o["requirement"], []).append(oid)
    cited = {}
    for f in _open(findings):
        for rid in (f.get("mappings") or {}).get("nist_800_171") or []:
            base = rid.split("[")[0]
            if base in reqs:
                cited.setdefault(base, set()).add(f["id"])

    def key(r):
        return tuple(int(x) for x in r.split("."))
    rows = []
    for rid in sorted(reqs, key=key):
        ids = sorted(cited.get(rid, ()))
        rows.append({"Requirement": rid, "Family": reqs[rid]["family"].title(), "Type": reqs[rid]["type"],
                     "800-171A objectives": " ".join(sorted(by_req.get(rid, []), key=lambda o: (o.split("[")[0], o))),
                     "Status": "evidence relevant to this requirement" if ids else "no evidence collected by this review",
                     "Findings": " ".join(ids)})
    return rows


def _md_table(rows: list, cols: list) -> str:
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    out += ["| " + " | ".join(_md_cell(r[c]) for c in cols) + " |" for r in rows]
    return "\n".join(out) + "\n"


def _header(title: str, ctx: dict) -> str:
    at = f"`{ctx['repo_name']}`" + (f" at commit `{ctx['commit']}`" if ctx.get("commit") else "")
    return (f"# {title}\n\nRepository {at}; FORTRESS {ctx.get('tool_version') or ''} run `{ctx['run_id']}` "
            f"({ctx['mode']} mode).\n\n{NOT_DETERMINATION}\n\n")


def stig_md(rows: list, ctx: dict) -> str:
    counts = {s: sum(r["Status"] == s for r in rows) for s in ("evidence of issue", "no issue observed (static review)", "not reviewed")}
    src = standards.load("asd_stig")["provenance"]
    note = (f"Rules from {src['source_title']} {src['version']}. Rule ID, STIG ID, CAT and CCIs are DISA's; the "
            "summary is FORTRESS's own wording. A rule shows a status other than \"not reviewed\" only after a person "
            "has confirmed FORTRESS's classification of whether it can be checked in source code "
            "(`static_review_status: reviewed` in `data/asd_stig.json`).\n\n"
            f"Rows by status: evidence of issue {counts['evidence of issue']}; no issue observed "
            f"{counts['no issue observed (static review)']}; not reviewed {counts['not reviewed']}.\n\n")
    return _header("ASD STIG evidence table", ctx) + note + _md_table(rows, list(rows[0]))


def sp800171_md(rows: list, ctx: dict) -> str:
    note = ("SP 800-171 Rev 2 and SP 800-171A are withdrawn by NIST but remain the CMMC basis "
            "(32 CFR 170). \"Evidence relevant to\" means a finding bears on the requirement; an assessor decides. "
            "A CMMC assessment needs evidence for every applicable objective (32 CFR 170.24), which a code review "
            "cannot supply on its own.\n\n")
    return _header("SP 800-171 Rev 2 evidence table", ctx) + note + _md_table(rows, list(rows[0]))


def ao_summary(findings: list, ctx: dict, stig: list, sp: list) -> str:
    open_f = _open(findings)
    conf = [f for f in open_f if f["verification"]["verdict"] == "confirmed"]
    nr = [f for f in open_f if f["verification"]["verdict"] == "needs-review"]
    status = {}
    for f in findings:
        status[f.get("re_run_status", "new")] = status.get(f.get("re_run_status", "new"), 0) + 1
    sev = {}
    for f in conf:
        s = ((f.get("scores") or {}).get("cvss") or {}).get("severity", "Not scored")
        sev[s] = sev.get(s, 0) + 1
    order = ["Critical", "High", "Medium", "Low", "None", "Not scored"]
    lines = [_header("Evidence summary for the Authorizing Official", ctx).rstrip("\n"), "",
             "## What was examined", "",
             f"- Scope: {', '.join(s if s != '.' else 'the whole repository' for s in (ctx.get('scope') or ['.']))}"
             + (" (the working tree had uncommitted changes)" if ctx.get("uncommitted_changes") else ""),
             "- Method: EXAMINE of source code by AI agents, with an independent verifier per candidate. Nothing was "
             "built, run, deployed or interviewed.",
             f"- Dependency lookup: {'not run (offline)' if ctx.get('offline') else 'OSV, from lockfiles'}", "",
             "## Findings", "",
             f"- Confirmed and open: {len(conf)}"
             + (" (" + ", ".join(f"{k} {sev[k]}" for k in order if k in sev) + ")" if conf else ""),
             f"- Needs review by a person: {len(nr)}",
             f"- Re-run status across the store: " + ", ".join(f"{k} {v}" for k, v in sorted(status.items())), "",
             "Severities are CVSS 4.0 base scores computed by FORTRESS's scripts from vectors a model proposed; "
             "a person should confirm the vectors.", "",
             "## Standards evidence", "",
             f"- SP 800-171 Rev 2 requirements with evidence relevant to them: "
             f"{sum(r['Status'].startswith('evidence') for r in sp)} of {len(sp)} (`sp800-171.md`).",
             f"- ASD STIG rules: {sum(r['Status'] != 'not reviewed' for r in stig)} have a reviewed static-check "
             f"classification; the rest are \"not reviewed\" (`asd-stig.md`).",
             "- OSCAL assessment plan, assessment results and POA&M: `../oscal/`.", "",
             "## What this is not", "",
             "- Not an authorization recommendation, risk acceptance or ATO input on its own (SP 800-37 places "
             "authorization decisions with the Authorizing Official).",
             "- Not a CMMC assessment, SPRS score or STIG checklist result.",
             "- A clean result is not proof of security; AI-assisted review can miss issues.", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--store", required=True)
    ap.add_argument("--context", required=True)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args(argv)
    try:
        findings = store.load(a.store)
        ctx = json.loads(Path(a.context).read_text(encoding="utf-8"))
        stig = stig_rows(findings)
        sp = sp800171_rows(findings)
        files = {"poam.csv": poam_csv(findings, ctx),
                 "asd-stig.csv": _csv(stig, list(stig[0])), "asd-stig.md": stig_md(stig, ctx),
                 "sp800-171.csv": _csv(sp, list(sp[0])), "sp800-171.md": sp800171_md(sp, ctx),
                 "ao-summary.md": ao_summary(findings, ctx, stig, sp)}
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8")
    poam_rows = sum(1 for _ in csv.reader(io.StringIO(files["poam.csv"]))) - 1  # descriptions may hold newlines
    print(json.dumps({"written": sorted(files), "poam_rows": poam_rows,
                      "stig_rows": len(stig), "sp800_171_rows": len(sp)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
