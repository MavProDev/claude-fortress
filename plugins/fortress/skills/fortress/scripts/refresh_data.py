#!/usr/bin/env python3
"""Regenerate FORTRESS's standards data pack (`data/*.json`) from primary sources.

Maintainer tool. Run from the skill folder:
  python3 scripts/refresh_data.py all            # every target
  python3 scripts/refresh_data.py cwe atlas      # selected targets
  python3 scripts/refresh_data.py --list
Options: --cache DIR (reuse/keep downloads), --today YYYY-MM-DD (provenance date),
         --max-cache-age DAYS (default 7; older cache entries are re-downloaded).
A cached download keeps its own download date in provenance.fetched, never "today" (audit A8).

Every output file gets a `provenance` block (source URL, version, fetch date, sha256 of the
downloaded artifact, licence/terms, refresh cadence, generator). Parsers fail loudly when a
source changes shape (wrong item counts, missing IDs) instead of writing a partial file.
Needs PyYAML for the ATLAS target only.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import io
import json
import re
import os
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from datetime import date, datetime
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"
UA = "fortress-refresh-data (https://github.com/MavProDev/claude-fortress)"
CPRT = "https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/{}/export/json?element=all"


class SourceChanged(RuntimeError):
    """The source no longer has the shape this parser expects."""


def expect(cond, msg):
    if not cond:
        raise SourceChanged(msg)


# --------------------------------------------------------------------------- fetching

MAX_CACHE_AGE_DAYS = 7
FETCHED = {}  # url -> YYYY-MM-DD the bytes were actually downloaded (cache hits keep their date)


def fetch(url: str, cache: Path | None) -> bytes:
    if cache:
        p = cache / hashlib.sha256(url.encode()).hexdigest()[:24]
        if p.exists():
            got = datetime.fromtimestamp(p.stat().st_mtime).date()
            if (date.today() - got).days <= MAX_CACHE_AGE_DAYS:
                FETCHED[url] = got.isoformat()
                return p.read_bytes()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=180) as r:
        body = r.read()
    if cache:
        cache.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body)
    return body


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def strip_tags(s: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", s))).strip()


def html_headings(raw: bytes) -> list:
    t = raw.decode("utf-8", errors="replace")
    return [strip_tags(h) for _, h in re.findall(r"<(h[1-6])[^>]*>(.*?)</\1>", t, re.S)]


def one_from_zip(raw: bytes, suffix: str) -> bytes:
    z = zipfile.ZipFile(io.BytesIO(raw))
    names = [n for n in z.namelist() if n.endswith(suffix)]
    expect(len(names) == 1, f"expected one *{suffix} in zip, found {names}")
    return z.read(names[0])


# --------------------------------------------------------------------------- parsers (pure)

CWE_NS = {"c": "http://cwe.mitre.org/cwe-8"}


def parse_cwe(xml_bytes: bytes):
    root = ET.fromstring(xml_bytes)
    version = root.get("Version")
    expect(version and root.get("Date"), "CWE catalog lacks Version/Date")
    items = {}
    for w in root.iterfind("c:Weaknesses/c:Weakness", CWE_NS):
        usage = w.find("c:Mapping_Notes/c:Usage", CWE_NS)
        items[f"CWE-{w.get('ID')}"] = {
            "kind": "weakness", "name": w.get("Name"), "abstraction": w.get("Abstraction"),
            "status": w.get("Status"), "mapping_usage": usage.text if usage is not None else None,
        }
    # Schema 8 (CWE 5.0) renamed Categories to Groupings; accept both. Usage comes from the
    # entry's own Mapping_Notes (all Groupings/Views are "Prohibited" in 5.0).
    for path, kind in (("c:Groupings/c:Grouping", "grouping"), ("c:Categories/c:Category", "grouping"),
                       ("c:Views/c:View", "view")):
        for e in root.iterfind(path, CWE_NS):
            usage = e.find("c:Mapping_Notes/c:Usage", CWE_NS)
            items[f"CWE-{e.get('ID')}"] = {"kind": kind, "name": e.get("Name"), "status": e.get("Status"),
                                           "mapping_usage": usage.text if usage is not None else "Prohibited"}
    n_weak = sum(1 for i in items.values() if i["kind"] == "weakness")
    n_group = sum(1 for i in items.values() if i["kind"] == "grouping")
    expect(n_weak > 900, f"only {n_weak} weaknesses parsed")
    expect(n_group > 300, f"only {n_group} groupings/categories parsed")
    return version, root.get("Date"), items


def parse_top25(raw: bytes):
    """Read the ranked table (id="Detail"; columns Rank, ID, ...), not loose CWE mentions (audit A9)."""
    t = raw.decode("utf-8", errors="replace")
    m = re.search(r'<table[^>]*\bid="Detail"[^>]*>(.*?)</table>', t, re.S)
    expect(m is not None, "Top 25 page has no table id=Detail")
    rows = []
    for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", m.group(1), re.S):
        cells = [strip_tags(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", tr, re.S)]
        if cells:
            expect(len(cells) >= 2 and cells[0].isdigit() and re.fullmatch(r"CWE-\d+", cells[1]),
                   f"unexpected Top 25 row {cells[:3]}")
            rows.append({"rank": int(cells[0]), "cwe": cells[1]})
    expect([r["rank"] for r in rows] == list(range(1, 26)), f"Top 25 ranks {[r['rank'] for r in rows]}")
    expect(len({r["cwe"] for r in rows}) == 25, "duplicate CWE in the Top 25 table")
    return rows


def parse_owasp_top10_2025(md: bytes):
    rows = re.findall(r"^\* \[(A\d{2}):2025 - (.+?)\]\(", md.decode("utf-8"), re.M)
    items = {f"{a}:2025": name.strip() for a, name in rows}
    expect(sorted(items) == [f"A{i:02d}:2025" for i in range(1, 11)], f"Top 10 2025 IDs: {sorted(items)}")
    return items


def parse_owasp_api_2023(md: bytes):
    rows = re.findall(r"\[(API\d{1,2}):2023 - (.+?)\]\[", md.decode("utf-8"))
    items = {f"{a}:2023": name.strip() for a, name in rows}
    expect(sorted(items, key=lambda k: int(k[3:-5])) == [f"API{i}:2023" for i in range(1, 11)],
           f"API 2023 IDs: {sorted(items)}")
    return items


def parse_genai_list(raw: bytes, prefix: str, year: str | None):
    """Headings like 'LLM01:2026 Prompt Injection' or 'ASI01: Agent Goal Hijack'."""
    items = {}
    if year:
        rx = re.compile(rf"^({prefix}\d{{2}}):{year} (.+)$")
    else:
        rx = re.compile(rf"^({prefix}\d{{2}}): (.+)$")
    for h in html_headings(raw):
        m = rx.match(h)
        if m:
            key = f"{m.group(1)}:{year}" if year else m.group(1)
            items.setdefault(key, m.group(2).strip())
    want = [f"{prefix}{i:02d}" + (f":{year}" if year else "") for i in range(1, 11)]
    expect(sorted(items) == want, f"{prefix} {year} IDs: {sorted(items)}")
    return items


def parse_atlas(yaml_bytes: bytes):
    import yaml  # maintainer dependency
    d = yaml.safe_load(yaml_bytes)
    version = str(d["collection"]["version"])
    tactics = {k: {"name": v["name"]} for k, v in d["tactics"].items()}
    # Format v6 links objects through relationships (atlas-data README): a sub-technique
    # "specializes" its parent and techniques reach tactics through "achieves" (audit B-1).
    rels = [r for by_type in d["relationships"].values() for lst in by_type.values() for r in lst]
    parent, achieves = {}, {}
    for r in rels:
        if r["relationship-type"] == "specializes":
            expect(r["source"] not in parent, f"{r['source']} specializes more than one technique")
            parent[r["source"]] = r["target"]
        elif r["relationship-type"] == "achieves":
            achieves.setdefault(r["source"], []).append(r["target"])
    techniques = {}
    for k, v in d["techniques"].items():
        techniques[k] = {"name": v["name"], "maturity": v.get("maturity"),
                         "subtechnique_of": parent.get(k), "tactics": sorted(set(achieves.get(k, [])))}
    expect(len(techniques) > 100 and all(k.startswith("AML.T") for k in techniques), "ATLAS techniques shape")
    for k, v in techniques.items():
        is_sub = re.fullmatch(r"AML\.T\d{4}\.\d{3}", k) is not None
        expect(is_sub == (v["subtechnique_of"] is not None), f"{k}: sub-technique/parent mismatch")
        expect(not is_sub or k.startswith(v["subtechnique_of"] + "."), f"{k}: parent {v['subtechnique_of']}")
        expect(set(v["tactics"]) <= set(tactics), f"{k}: unknown tactic in {v['tactics']}")
    return version, d.get("format-version"), tactics, techniques


def parse_attack(stix: bytes):
    d = json.loads(stix)
    col = [o for o in d["objects"] if o["type"] == "x-mitre-collection"]
    expect(len(col) == 1, "expected one ATT&CK collection object")
    version = col[0].get("x_mitre_version")
    techniques = {}
    for o in d["objects"]:
        if o["type"] != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = [r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        if not ext:
            continue
        techniques[ext[0]] = {
            "name": o["name"],
            "tactics": sorted(p["phase_name"] for p in o.get("kill_chain_phases", [])
                              if p.get("kill_chain_name") == "mitre-attack"),
        }
    expect(len(techniques) > 500, f"only {len(techniques)} ATT&CK techniques")
    return version, techniques


def parse_sp800_53(oscal: bytes):
    cat = json.loads(oscal)["catalog"]
    md = cat["metadata"]

    def walk(ctrls):
        for c in ctrls:
            yield c
            yield from walk(c.get("controls", []))

    def parts(ps):
        for p in ps:
            yield p
            yield from parts(p.get("parts", []))

    def label(obj, cls=None):
        for p in obj.get("props", []):
            if p["name"] == "label" and p.get("class") == cls:
                return p["value"]
        return None

    controls, objectives = {}, {}
    for g in cat["groups"]:
        for c in walk(g.get("controls", [])):
            lab = label(c)
            status = next((p["value"] for p in c.get("props", []) if p["name"] == "status"), None)
            controls[lab] = {"oscal_id": c["id"], "title": c["title"], "family": g["id"].upper(),
                             "withdrawn": status == "withdrawn"}
            for p in parts(c.get("parts", [])):
                if p["name"] == "assessment-objective" and p.get("id"):
                    objectives[p["id"]] = {"control": lab, "label": label(p) or label(p, "sp800-53a")}
    expect(len(controls) > 1000 and "AC-2" in controls, "800-53 controls shape")
    expect(len(objectives) > 1000, "800-53A objectives missing")
    return md["version"], md.get("oscal-version"), controls, objectives


def _cprt_elements(raw: bytes):
    d = json.loads(raw)["response"]["elements"]
    return d["documents"][0], d["elements"], d.get("relationships", [])


def parse_sp800_171r2(raw: bytes):
    doc, els, rels = _cprt_elements(raw)
    fams = {e["element_identifier"]: e["title"] for e in els if e["element_type"] == "family"}
    rtype = {r["source_element_identifier"]: r["dest_element_identifier"] for r in rels
             if r["dest_element_identifier"] in ("RT_basic", "RT_derived")}
    reqs = {}
    for e in els:
        if e["element_type"] == "requirement":
            rid = e["element_identifier"]
            reqs[rid] = {"text": e["text"], "family": fams.get(rid.rsplit(".", 1)[0]),
                         "type": {"RT_basic": "basic", "RT_derived": "derived"}.get(rtype.get(rid))}
    expect(len(reqs) == 110, f"800-171 R2 has 110 requirements, parsed {len(reqs)}")
    return doc, reqs


def parse_sp800_171a(raw: bytes):
    doc, els, _ = _cprt_elements(raw)
    objs = {}
    for e in els:
        if e["element_type"] == "determination":
            # NIST's CPRT export has trailing spaces on some identifiers (e.g. "DS-3.1.1[b] "); without strip()
            # standards.check rejected the correct ID (found while building PR6's evidence tables).
            oid = e["element_identifier"].strip()
            expect(oid.startswith("DS-"), f"unexpected determination id {oid}")
            expect(re.match(r"^3\.\d{1,3}\.\d{1,3}(\[[a-z]\])?$", oid[3:]) is not None, f"malformed determination id {oid!r}")
            objs[oid[3:]] = {"requirement": oid[3:].split("[")[0], "text": e["text"]}
    expect(len(objs) == 320, f"800-171A has 320 determination statements, parsed {len(objs)}")
    return doc, objs


def parse_ssdf(raw: bytes):
    doc, els, _ = _cprt_elements(raw)
    groups = {e["element_identifier"]: e["title"] for e in els if e["element_type"] == "group"}
    practices = {e["element_identifier"]: e["title"] for e in els if e["element_type"] == "practice"}
    tasks = {e["element_identifier"]: e["text"] for e in els if e["element_type"] == "task"}
    expect(set(groups) == {"PO", "PS", "PW", "RV"}, f"SSDF groups {sorted(groups)}")
    expect(len(practices) == 19 and len(tasks) == 42, f"SSDF 1.1: {len(practices)} practices, {len(tasks)} tasks")
    return doc, groups, practices, tasks


def parse_cci(xml_bytes: bytes):
    ns = {"c": "http://iase.disa.mil/cci"}
    root = ET.fromstring(xml_bytes)
    version = root.findtext("c:metadata/c:version", namespaces=ns)
    items = {}
    for it in root.iterfind("c:cci_items/c:cci_item", ns):
        refs = [r.get("index") for r in it.iterfind("c:references/c:reference", ns)
                if r.get("title") == "NIST SP 800-53 Revision 5" or
                (r.get("title") == "NIST SP 800-53" and r.get("version") == "5")]
        items[it.get("id")] = {"status": it.findtext("c:status", namespaces=ns), "nist_800_53_rev5": refs}
    expect(len(items) > 2000 and version, "CCI list shape")
    return version, items


def parse_asd_stig(xccdf: bytes, summaries: dict):
    ns = {"x": "http://checklists.nist.gov/xccdf/1.1"}
    root = ET.fromstring(xccdf)
    texts = [e.text or "" for e in root.findall("x:plain-text", ns)]
    release = next((t for t in texts if t.startswith("Release:")), "")
    m = re.match(r"Release: (\d+) Benchmark Date: (.+)$", release)
    expect(m is not None, f"release line '{release}'")
    version = f"V{root.findtext('x:version', namespaces=ns)}R{m.group(1)}"
    cat = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}
    rules = {}
    for g in root.findall("x:Group", ns):
        r = g.find("x:Rule", ns)
        vid = g.get("id")
        s = summaries.get(vid)
        expect(s is not None, f"no FORTRESS summary for {vid}; add it to data/sources/asd_summaries.json")
        rules[vid] = {
            "rule_id": r.get("id"),
            "stig_id": r.findtext("x:version", namespaces=ns),
            "severity": r.get("severity"),
            "cat": cat[r.get("severity")],
            "ccis": [i.text for i in r.findall("x:ident", ns) if (i.get("system") or "").endswith("cci")],
            "fortress_summary": s["summary"],
            "static_review": s["static_review"],
            "static_review_status": s.get("status", "proposed"),
        }
    expect(len(rules) > 200, f"{len(rules)} ASD rules")
    return version, m.group(2), rules


# --------------------------------------------------------------------------- targets

def content_sha256(items) -> str:
    """Hash of the extracted list (canonical JSON), for sources whose raw bytes churn."""
    return sha256(json.dumps(items, sort_keys=True, ensure_ascii=False).encode("utf-8"))


def prov(url, title, version, raw, license_, refresh_days, target, today, **extra):
    p = {"source_url": url, "source_title": title, "version": version, "fetched": FETCHED.get(url, today),
         "sha256": sha256(raw), "license": license_, "refresh_days": refresh_days,
         "generator": f"scripts/refresh_data.py {target}"}
    p.update(extra)
    return p


def with_content_hash(payload: dict) -> dict:
    if "content_sha256" in payload["provenance"]:
        payload["provenance"]["content_sha256"] = content_sha256(payload["items"])
    return payload


def t_cwe(cache, today):
    release = "5.0"  # versioned URL, so the recorded sha256 stays reproducible after 5.1 (audit B-7)
    url = f"https://cwe.mitre.org/data/xml/cwec_v{release}.xml.zip"
    raw = fetch(url, cache)
    version, rel_date, items = parse_cwe(one_from_zip(raw, ".xml"))
    expect(version == release, f"CWE file says {version}, expected {release}")
    return {"provenance": prov(url, "CWE List (XML)", version, raw, "CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)",
                               120, "cwe", today, release_date=rel_date), "items": items}


def t_cwe_top25(cache, today):
    url = "https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html"
    raw = fetch(url, cache)
    return {"provenance": prov(url, "2025 CWE Top 25 Most Dangerous Software Weaknesses", "2025", raw,
                               "CWE Terms of Use", 400, "cwe_top25", today), "items": parse_top25(raw)}


def t_owasp_top10(cache, today):
    url = "https://raw.githubusercontent.com/OWASP/Top10/master/2025/docs/en/0x00_2025-Introduction.md"
    raw = fetch(url, cache)
    return {"provenance": prov(url, "OWASP Top 10:2025", "2025", raw, "CC BY-SA 4.0", 400, "owasp_top10", today),
            "items": parse_owasp_top10_2025(raw)}


def t_owasp_api(cache, today):
    url = "https://raw.githubusercontent.com/OWASP/API-Security/master/editions/2023/en/0x11-t10.md"
    raw = fetch(url, cache)
    return {"provenance": prov(url, "OWASP API Security Top 10 2023", "2023", raw, "CC BY-SA 4.0", 400, "owasp_api", today),
            "items": parse_owasp_api_2023(raw)}


def t_owasp_llm_2026(cache, today):
    url = "https://genai.owasp.org/top-10-for-llm-applications-2026/"
    raw = fetch(url, cache)
    return {"provenance": prov(url, "OWASP Top 10 for LLM Applications 2026", "2026", raw, "CC BY-SA 4.0", 400,
                               "owasp_llm_2026", today, note="HTML page; sha256 changes with page chrome even when the list doesn't. "
                                    "content_sha256 hashes the extracted list and is reproducible (audit B-6)",
                               content_sha256=None),
            "items": parse_genai_list(raw, "LLM", "2026")}


def t_owasp_llm_2025(cache, today):
    url = "https://genai.owasp.org/llm-top-10/"
    raw = fetch(url, cache)
    return {"provenance": prov(url, "OWASP Top 10 for LLM Applications 2025", "2025", raw, "CC BY-SA 4.0", 400,
                               "owasp_llm_2025", today, note="HTML page; sha256 changes with page chrome even when the list doesn't. "
                                    "content_sha256 hashes the extracted list and is reproducible (audit B-6)",
                               content_sha256=None),
            "items": parse_genai_list(raw, "LLM", "2025")}


def t_owasp_agentic(cache, today):
    url = "https://genai.owasp.org/top-10-for-agentic-applications-2026/"
    raw = fetch(url, cache)
    return {"provenance": prov(url, "OWASP Top 10 for Agentic Applications for 2026", "2026", raw, "CC BY-SA 4.0", 400,
                               "owasp_agentic", today, note="HTML page; sha256 changes with page chrome even when the list doesn't. "
                                    "content_sha256 hashes the extracted list and is reproducible (audit B-6)",
                               content_sha256=None),
            "items": parse_genai_list(raw, "ASI", None)}


def t_atlas(cache, today):
    # Pinned release file, not ATLAS-latest.yaml (dist/ATLAS.yaml is deprecated upstream).
    release = "2026.11"
    url = f"https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-{release}.yaml"
    raw = fetch(url, cache)
    version, fmt, tactics, techniques = parse_atlas(raw)
    expect(version == release, f"ATLAS file says {version}, expected {release}")
    return {"provenance": prov(url, "MITRE ATLAS", version, raw, "Apache-2.0 (mitre-atlas/atlas-data)", 45, "atlas",
                               today, format_version=fmt),
            "tactics": tactics, "items": techniques}


def t_attack(cache, today):
    release = "20.1"
    url = f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-{release}.json"
    raw = fetch(url, cache)
    version, techniques = parse_attack(raw)
    expect(version == release, f"ATT&CK collection says {version}, expected {release}")
    return {"provenance": prov(url, "MITRE ATT&CK Enterprise (techniques only)", version, raw,
                               "MITRE ATT&CK Terms of Use (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)",
                               200, "attack", today), "items": techniques}


def t_sp800_53(cache, today):
    # Pinned commit, not `main`, so the recorded sha256 stays reproducible (audit B-7).
    commit = "f0de6d8d8c059d374f15e0ae07508d82e370fc1d"
    url = (f"https://raw.githubusercontent.com/usnistgov/oscal-content/{commit}/nist.gov/SP800-53/rev5/json/"
           "NIST_SP-800-53_rev5_catalog.json")
    raw = fetch(url, cache)
    version, oscal_v, controls, objectives = parse_sp800_53(raw)
    return {"provenance": prov(url, "NIST SP 800-53 Rev 5 controls and SP 800-53A assessment objectives (OSCAL)",
                               version, raw, "US Government work (public domain in the US)", 365, "sp800_53", today,
                               oscal_version=oscal_v),
            "items": controls, "objectives": objectives}


def t_sp800_171(cache, today):
    url = CPRT.format("sp_800_171_2_0_0")
    raw = fetch(url, cache)
    doc, reqs = parse_sp800_171r2(raw)
    return {"provenance": prov(url, "NIST SP 800-171 Rev 2 (NIST CPRT export)", doc.get("version", "Revision 2"), raw,
                               "US Government work (public domain in the US)", 365, "sp800_171", today,
                               note="Withdrawn by NIST in 2024 in favour of Rev 3, but incorporated by reference in 32 CFR 170 (CMMC)."),
            "items": reqs}


def t_sp800_171a(cache, today):
    url = CPRT.format("sp_800_171a_1_0_0")
    raw = fetch(url, cache)
    doc, objs = parse_sp800_171a(raw)
    return {"provenance": prov(url, "NIST SP 800-171A assessment objectives (NIST CPRT export)", doc.get("version", "1.0.0"),
                               raw, "US Government work (public domain in the US)", 365, "sp800_171a", today,
                               note="CPRT labels this document 'Assessing Enhanced Security Requirements…' but its link and "
                                    "content are SP 800-171A (110 requirements, 320 determination statements)."),
            "items": objs}


def t_ssdf(cache, today):
    url = CPRT.format("sp_800_218_1_1_0")
    raw = fetch(url, cache)
    doc, groups, practices, tasks = parse_ssdf(raw)
    return {"provenance": prov(url, "NIST SP 800-218 SSDF Version 1.1 (NIST CPRT export)", "1.1", raw,
                               "US Government work (public domain in the US)", 365, "ssdf", today,
                               note="SSDF 1.2 (SP 800-218r1) is an Initial Public Draft only; not included."),
            "groups": groups, "practices": practices, "items": tasks}


def t_cci(cache, today):
    url = "https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_CCI_List.zip"
    raw = fetch(url, cache)
    version, items = parse_cci(one_from_zip(raw, "U_CCI_List.xml"))
    return {"provenance": prov(url, "DISA Control Correlation Identifier (CCI) List", version, raw,
                               "DoD public release (Unclassified)", 365, "cci", today), "items": items}


def t_asd_stig(cache, today):
    url = "https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_ASD_V6R5_STIG.zip"
    raw = fetch(url, cache)
    xccdf = one_from_zip(raw, "_Manual-xccdf.xml")
    summaries = json.loads((DATA / "sources" / "asd_summaries.json").read_text(encoding="utf-8"))["rules"]
    version, bdate, rules = parse_asd_stig(xccdf, summaries)
    expect(version == "V6R5", f"ASD STIG is {version}; update the URL and summaries deliberately")
    return {"provenance": prov(url, "DISA Application Security and Development STIG", version, raw,
                               "DoD public release (Unclassified)", 120, "asd_stig", today, benchmark_date=bdate,
                               note="Rule IDs, DISA severity/CAT and CCIs are DISA's. fortress_summary and static_review "
                                    "are FORTRESS's own wording and proposals (data/sources/asd_summaries.json)."),
            "items": rules}


TARGETS = {
    "cwe": t_cwe, "cwe_top25": t_cwe_top25,
    "owasp_top10": t_owasp_top10, "owasp_api": t_owasp_api, "owasp_llm_2026": t_owasp_llm_2026,
    "owasp_llm_2025": t_owasp_llm_2025, "owasp_agentic": t_owasp_agentic,
    "atlas": t_atlas, "attack": t_attack,
    "sp800_53": t_sp800_53, "sp800_171": t_sp800_171, "sp800_171a": t_sp800_171a, "ssdf": t_ssdf,
    "cci": t_cci, "asd_stig": t_asd_stig,
}


def write(name: str, payload: dict):
    """Atomic write (audit A10): a crash mid-write never leaves a truncated data file."""
    DATA.mkdir(parents=True, exist_ok=True)
    out = DATA / f"{name}.json"
    fd, tmp = tempfile.mkstemp(dir=str(DATA), prefix=f".{name}-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, out)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Regenerate FORTRESS data pack from primary sources")
    ap.add_argument("targets", nargs="*")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--cache", type=Path)
    ap.add_argument("--today", default=date.today().isoformat())
    ap.add_argument("--max-cache-age", type=int, default=MAX_CACHE_AGE_DAYS)
    a = ap.parse_args(argv)
    globals()["MAX_CACHE_AGE_DAYS"] = a.max_cache_age
    if a.list or not a.targets:
        print("\n".join(TARGETS))
        return 0
    names = list(TARGETS) if a.targets == ["all"] else a.targets
    bad = [n for n in names if n not in TARGETS]
    if bad:
        print(f"unknown target(s): {', '.join(bad)}", file=sys.stderr)
        return 1
    failed = 0
    for n in names:
        try:
            out = write(n, with_content_hash(TARGETS[n](a.cache, a.today)))
            print(f"ok   {n:16s} -> {out.relative_to(DATA.parent)}")
        except Exception as e:  # noqa: BLE001 - one bad source (BadZipFile, ParseError, ...) must not stop the rest (A10)
            failed += 1
            print(f"FAIL {n:16s} {type(e).__name__}: {e}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
