#!/usr/bin/env python3
"""Look up and validate standards IDs against FORTRESS's pinned data pack (done-criterion D4).

FORTRESS emits a standards ID only if this script accepts it. Each result has a level:
  ok     exists and is appropriate to cite
  warn   exists, but needs care (e.g. CWE marked Allowed-with-Review or Discouraged)
  error  unknown, withdrawn, deprecated, or not allowed for mapping (CWE Groupings/Views/Prohibited)

Usage:
  python3 standards.py check CWE-89 AC-2 'AC-2(1)' 3.1.1 '3.1.1[a]' PO.1.1 V-222387 A05:2025 ASI01 AML.T0051 T1677
Prints a JSON list. Exit 1 if any ID is an error.
"""
from __future__ import annotations

import json
import re
import sys
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"


@lru_cache(maxsize=None)
def load(name: str) -> dict:
    return json.loads((DATA / f"{name}.json").read_text(encoding="utf-8"))


def _r(id_, type_, level, message, source=None, **data):
    out = {"id": id_, "type": type_, "level": level, "message": message}
    if source:
        p = load(source)["provenance"]
        out["source"] = f"{p['source_title']} {p['version']}"
    if data:
        out["data"] = data
    return out


def check_cwe(i):
    item = load("cwe")["items"].get(i)
    if not item:
        return _r(i, "cwe", "error", "not in the CWE list", "cwe")
    if item["kind"] != "weakness":
        return _r(i, "cwe", "error", f"CWE {item['kind']} entries must not be used for mapping "
                  f"(usage: {item.get('mapping_usage') or 'Prohibited'})", "cwe", name=item["name"])
    if item.get("status") == "Deprecated":
        return _r(i, "cwe", "error", "deprecated CWE entry", "cwe", name=item["name"])
    usage = item.get("mapping_usage")
    d = dict(name=item["name"], abstraction=item["abstraction"], mapping_usage=usage)
    if usage == "Prohibited":
        return _r(i, "cwe", "error", "CWE marks this entry Prohibited for mapping", "cwe", **d)
    if usage == "Discouraged":
        return _r(i, "cwe", "warn", "CWE discourages mapping to this entry; prefer a Base/Variant child", "cwe", **d)
    if usage == "Allowed-with-Review":
        return _r(i, "cwe", "warn", "CWE allows this mapping only with review; confirm no better Base/Variant fits",
                  "cwe", **d)
    return _r(i, "cwe", "ok", "allowed for mapping", "cwe", **d)


def check_800_53(i):
    item = load("sp800_53")["items"].get(i)
    if not item:
        return _r(i, "nist-800-53", "error", "not a control or enhancement in SP 800-53 Rev 5", "sp800_53")
    if item["withdrawn"]:
        return _r(i, "nist-800-53", "error", "withdrawn control", "sp800_53", title=item["title"])
    return _r(i, "nist-800-53", "ok", item["title"], "sp800_53", oscal_id=item["oscal_id"])


def check_800_53a(i):
    item = load("sp800_53")["objectives"].get(i)
    if not item:
        return _r(i, "nist-800-53a-objective", "error", "not an SP 800-53A assessment objective ID", "sp800_53")
    return _r(i, "nist-800-53a-objective", "ok", item["label"] or "", "sp800_53", control=item["control"])


def check_171(i):
    item = load("sp800_171")["items"].get(i)
    if not item:
        return _r(i, "nist-800-171r2", "error", "not an SP 800-171 Rev 2 requirement", "sp800_171")
    return _r(i, "nist-800-171r2", "ok", item["text"], "sp800_171", family=item["family"], type=item["type"])


def check_171a(i):
    item = load("sp800_171a")["items"].get(i)
    if not item:
        return _r(i, "nist-800-171a-objective", "error", "not an SP 800-171A determination statement", "sp800_171a")
    return _r(i, "nist-800-171a-objective", "ok", item["text"], "sp800_171a", requirement=item["requirement"])


def check_ssdf(i):
    d = load("ssdf")
    if i in d["items"]:
        return _r(i, "ssdf-task", "ok", d["items"][i], "ssdf")
    if i in d["practices"]:
        return _r(i, "ssdf-practice", "ok", d["practices"][i], "ssdf")
    return _r(i, "ssdf", "error", "not an SSDF 1.1 practice or task", "ssdf")


def check_stig(i):
    rules = load("asd_stig")["items"]
    vid = i
    if i.startswith("SV-") or i.startswith("APSC-"):
        key = "rule_id" if i.startswith("SV-") else "stig_id"
        vid = next((v for v, r in rules.items() if r[key] == i), None)
    item = rules.get(vid) if vid else None
    if not item:
        return _r(i, "disa-asd-stig", "error", "not a rule in the ASD STIG", "asd_stig")
    # Audit B-2: the summary is FORTRESS's AI-drafted wording, not DISA's rule title. Say so wherever
    # it surfaces; rule ID, CAT and CCIs are DISA's.
    status = item.get("static_review_status", "proposed")
    return _r(i, "disa-asd-stig", "ok", f"[FORTRESS summary, {status}; not DISA text] {item['fortress_summary']}",
              "asd_stig", vuln_id=vid, rule_id=item["rule_id"], stig_id=item["stig_id"], cat=item["cat"],
              severity=item["severity"], ccis=item["ccis"],
              summary_author="FORTRESS (AI-drafted; data/sources/asd_summaries.json)",
              static_review=item.get("static_review"), static_review_status=status)


def check_cci(i):
    item = load("cci")["items"].get(i)
    if not item:
        return _r(i, "disa-cci", "error", "not in the DISA CCI list", "cci")
    if item["status"] == "deprecated":  # audit A7: the docstring promises deprecated IDs are errors
        return _r(i, "disa-cci", "error", "deprecated CCI", "cci", status=item["status"])
    return _r(i, "disa-cci", "ok", "", "cci", nist_800_53_rev5=item["nist_800_53_rev5"], status=item["status"])


def check_owasp(i, file, type_):
    items = load(file)["items"]
    if i not in items:
        return _r(i, type_, "error", "not in this OWASP edition", file)
    return _r(i, type_, "ok", items[i], file)


def check_atlas(i):
    d = load("atlas")
    if i in d["items"]:
        item = d["items"][i]
        parent = item.get("subtechnique_of")
        # Audit B-1: a sub-technique's own name ("Models") means little without its parent.
        name = f"{d['items'][parent]['name']}: {item['name']}" if parent else item["name"]
        return _r(i, "mitre-atlas", "ok", name, "atlas", subtechnique_of=parent, tactics=item.get("tactics", []))
    if i in d["tactics"]:
        return _r(i, "mitre-atlas-tactic", "ok", d["tactics"][i]["name"], "atlas")
    return _r(i, "mitre-atlas", "error", "not in this ATLAS release", "atlas")


def check_attack(i):
    item = load("attack")["items"].get(i)
    if not item:
        return _r(i, "mitre-attack", "error", "not an active ATT&CK Enterprise technique", "attack")
    return _r(i, "mitre-attack", "ok", item["name"], "attack", tactics=item["tactics"])


FAMILIES = "AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR"
PATTERNS = [
    (re.compile(r"^CWE-\d+$"), check_cwe),
    (re.compile(rf"^({FAMILIES})-\d{{1,2}}(\(\d{{1,2}}\))?$"), check_800_53),
    (re.compile(r"^[a-z]{2}-\d{1,2}(\.\d{1,2})?_obj(\.[a-z0-9.-]+)?$"), check_800_53a),
    (re.compile(r"^3\.\d{1,2}\.\d{1,2}$"), check_171),
    (re.compile(r"^3\.\d{1,2}\.\d{1,2}\[[a-z]\]$"), check_171a),
    (re.compile(r"^(PO|PS|PW|RV)\.\d+(\.\d+)?$"), check_ssdf),
    (re.compile(r"^(V-\d{6}|SV-\d+r\d+_rule|APSC-DV-\d{6})$"), check_stig),
    (re.compile(r"^CCI-\d{6}$"), check_cci),
    (re.compile(r"^A\d{2}:2025$"), lambda i: check_owasp(i, "owasp_top10", "owasp-top10-2025")),
    (re.compile(r"^API\d{1,2}:2023$"), lambda i: check_owasp(i, "owasp_api", "owasp-api-2023")),
    (re.compile(r"^LLM\d{2}:2026$"), lambda i: check_owasp(i, "owasp_llm_2026", "owasp-llm-2026")),
    (re.compile(r"^LLM\d{2}:2025$"), lambda i: check_owasp(i, "owasp_llm_2025", "owasp-llm-2025")),
    (re.compile(r"^ASI\d{2}$"), lambda i: check_owasp(i, "owasp_agentic", "owasp-agentic-2026")),
    (re.compile(r"^AML\.TA?\d{4}(\.\d{3})?$"), check_atlas),
    (re.compile(r"^T\d{4}(\.\d{3})?$"), check_attack),
]

# For scanning free text (lint, reports). Order matters: longer/more specific first.
TEXT_RX = re.compile(
    r"\b(CWE-\d+|CCI-\d{6}|APSC-DV-\d{6}|SV-\d+r\d+_rule|V-\d{6}|AML\.TA?\d{4}(?:\.\d{3})?"
    rf"|(?:{FAMILIES})-\d{{1,2}}(?:\(\d{{1,2}}\))?|3\.\d{{1,2}}\.\d{{1,2}}(?:\[[a-z]\])?"
    r"|(?:PO|PS|PW|RV)\.\d+(?:\.\d+)?|A\d{2}:2025|API\d{1,2}:2023|LLM\d{2}:20(?:25|26)|ASI\d{2}"
    r"|T\d{4}(?:\.\d{3})?)(?![\w(])")


def stig_controls(vuln_id: str) -> dict:
    """SP 800-53 Rev 5 controls behind a STIG rule, via DISA's CCI list. Never inferred.

    Returns {"controls": [...], "unmapped_ccis": [...]}; a CCI with no Rev 5 reference in the
    CCI list is reported as unmapped rather than guessed.
    """
    rule = load("asd_stig")["items"][vuln_id]
    cci = load("cci")["items"]
    controls, unmapped = [], []
    for c in rule["ccis"]:
        refs = cci.get(c, {}).get("nist_800_53_rev5", [])
        if not refs:
            unmapped.append(c)
        for ref in refs:
            m = re.match(r"^([A-Z]{2}-\d{1,2})(?: ?(\(\d{1,2}\)))?", ref)
            if m:
                ctl = m.group(1) + (m.group(2) or "")
                if ctl not in controls:
                    controls.append(ctl)
    return {"controls": controls, "unmapped_ccis": unmapped}


def check(i: str) -> dict:
    i = i.strip()
    for rx, fn in PATTERNS:
        if rx.match(i):
            return fn(i)
    return _r(i, "unknown", "error", "unrecognized ID format")


# Audit A11: bare "3.11.4" (a version number) or "T1000" (a model name) look like SP 800-171 or
# ATT&CK IDs. In free text those two families count only with a nearby context word.
_CONTEXT = [
    (re.compile(r"^3\.\d{1,2}\.\d{1,2}$"), re.compile(r"800-171|171A|CMMC|requirement", re.I)),
    (re.compile(r"^T\d{4}(\.\d{3})?$"), re.compile(r"ATT&CK|ATTACK|technique|attack\.mitre", re.I)),
]
CONTEXT_CHARS = 60


def find_ids(text: str) -> list:
    out = []
    for m in TEXT_RX.finditer(text):
        sid = m.group(1)
        ctx = next((c for rx, c in _CONTEXT if rx.match(sid)), None)
        if ctx and not ctx.search(text[max(0, m.start() - CONTEXT_CHARS):m.start()]):
            continue
        out.append(sid)
    return out


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) < 2 or argv[0] != "check":
        print(__doc__, file=sys.stderr)
        return 1
    res = [check(i) for i in argv[1:]]
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 1 if any(r["level"] == "error" for r in res) else 0


if __name__ == "__main__":
    sys.exit(main())
