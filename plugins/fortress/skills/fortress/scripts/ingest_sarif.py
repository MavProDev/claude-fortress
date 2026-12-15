#!/usr/bin/env python3
"""Turn SARIF 2.1.0 from other tools into FORTRESS candidate findings (PR5 ingest phase).

A candidate is *not* a finding: it is something for FORTRESS's verifier to confirm or reject.
Each candidate carries the tool's own identifiers so nothing is lost, plus a location whose
snippet is quoted verbatim from the repository (so `findings.py` can fingerprint it later).

Adapters: every tool goes through the generic SARIF 2.1.0 reader. Tools listed in KNOWN_TOOLS
get their own extras (e.g. a stable finding id property) and are accepted only at versions whose
output format has a tested fixture; an unknown version of a known tool is rejected loudly rather
than parsed by guesswork (plan §6: "versioned adapter with fixture tests").

What is read from each result:
  ruleId (or rule.id)        -> source.external_rule, rule_id (namespaced "<tool>.<rule>")
  message.text               -> title (first line) and description
  CWE                        -> rule tags "external/cwe/cwe-89" (GitHub/CodeQL style) or
                                "CWE-89: ..." (Semgrep style), result or rule properties "cwe",
                                or a relationship to a "CWE" taxonomy
  physicalLocation           -> path (repo-relative; uriBaseId resolved; must stay inside the repo),
                                start/end line, snippet (region.snippet.text, else read from the file)
  level / security-severity  -> kept for triage only; FORTRESS recomputes severity itself
Skipped and counted: suppressed results (unless --include-suppressed), baselineState "absent",
results with no physical location, locations outside the repository, and results whose snippet
can't be read (no region snippet and the file is missing or shorter than the region: "no-snippet").

Secret-bearing findings (CWE-798/259/321/312/522 ...) are flagged `secret_like: true`; their
snippet may contain the secret, so downstream steps must not copy it into reports.

Usage: python3 ingest_sarif.py RESULTS.sarif --repo . --out candidates.jsonl [--include-suppressed]
Prints a JSON summary. Exit 1 on an unreadable or unsupported log.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fingerprint as fpmod  # noqa: E402

SCHEMA = "fortressCandidate/v1"
SECRET_CWES = {"CWE-798", "CWE-259", "CWE-321", "CWE-312", "CWE-522", "CWE-256", "CWE-257"}
# Tool name (lower-case driver name) -> versions with a tested fixture and adapter extras.
# Claude Security is added once a real sample is captured (tools/tests/fixtures/claude-security-sample/).
KNOWN_TOOLS: dict = {}
_CWE_TAG = re.compile(r"^(?:external/cwe/cwe-0*(\d+)|CWE-0*(\d+))\b", re.I)


class IngestError(ValueError):
    """The log can't be ingested as a whole (not SARIF 2.1.0, unsupported tool version)."""


def _slug(s: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")
    return s or "unknown"


def _rule_id(tool: str, rule: str) -> str:
    rid = f"{_slug(tool)}.{_slug(rule)}"
    return rid[:128].rstrip("-.")


def _cwe_from(values) -> list:
    out = []
    for v in values or []:
        m = _CWE_TAG.match(str(v).strip())
        if m:
            c = f"CWE-{int(m.group(1) or m.group(2))}"
            if c not in out:
                out.append(c)
    return out


def _cwes(result: dict, rule: dict, run: dict) -> list:
    found = []
    for props in (result.get("properties") or {}, rule.get("properties") or {}):
        cwe = props.get("cwe")
        found += _cwe_from(cwe if isinstance(cwe, list) else [cwe] if cwe else [])
        found += _cwe_from(props.get("tags"))
    taxa_names = {i: (t.get("name") or "") for i, t in enumerate(run.get("taxonomies") or [])}
    for rel in (rule.get("relationships") or []) + (result.get("taxa") or []):
        tgt = rel.get("target", rel)
        comp = (tgt.get("toolComponent") or {})
        name = comp.get("name") or taxa_names.get(comp.get("index"), "")
        if name.upper() == "CWE" and tgt.get("id"):
            found += _cwe_from([f"CWE-{tgt['id']}"] if str(tgt["id"]).isdigit() else [tgt["id"]])
    return list(dict.fromkeys(found))


def _resolve_path(uri: str, base_id, run: dict, repo: Path) -> str:
    """Return a normalized repo-relative path, or raise ValueError if it leaves the repository."""
    bases = run.get("originalUriBaseIds") or {}
    prefix = ""
    seen = set()
    while base_id and base_id not in seen:  # bases may chain through their own uriBaseId
        seen.add(base_id)
        b = bases.get(base_id) or {}
        prefix = (b.get("uri") or "") + prefix
        base_id = b.get("uriBaseId")
    full = prefix + uri if prefix else uri
    parsed = urlparse(full)
    if parsed.scheme == "file":
        p = Path(unquote(parsed.path)).resolve()
        try:
            rel = p.relative_to(repo.resolve()).as_posix()
        except ValueError:
            raise ValueError(f"'{full}' is outside the repository") from None
    elif parsed.scheme:
        raise ValueError(f"'{full}' is not a file path")
    else:
        rel = unquote(full)
    return fpmod.normalize_path(rel)


def _snippet(repo: Path, path: str, region: dict):
    start = region.get("startLine")
    end = region.get("endLine") or start
    text = ((region.get("snippet") or {}).get("text") or "").rstrip("\n")
    if text.strip():
        return start, end, text, "sarif"
    f = repo / path
    if not (isinstance(start, int) and f.is_file()):
        return start, end, None, None
    lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    if start < 1 or end > len(lines):
        return start, end, None, None
    return start, end, "\n".join(lines[start - 1:end]), "file"


def _adapter(run: dict):
    driver = (run.get("tool") or {}).get("driver") or {}
    name = driver.get("name") or "unknown"
    version = driver.get("semanticVersion") or driver.get("version") or ""
    known = KNOWN_TOOLS.get(name.lower())
    if known is None:
        return name, version, "generic", {}
    if version not in known["versions"]:
        raise IngestError(f"{name} {version or '(no version)'} has no tested adapter; supported: "
                          f"{', '.join(known['versions'])}. Add a fixture before ingesting it.")
    return name, version, known["adapter"], known


def ingest(log: dict, repo, include_suppressed: bool = False):
    """Return (candidates, summary)."""
    repo = Path(repo)
    if not isinstance(log, dict) or log.get("version") != "2.1.0" or not isinstance(log.get("runs"), list):
        raise IngestError("not a SARIF 2.1.0 log (need version '2.1.0' and a runs array)")
    out = []
    summ = {"runs": [], "results": 0, "candidates": 0, "skipped": {}}

    def skip(reason):
        summ["skipped"][reason] = summ["skipped"].get(reason, 0) + 1

    for run in log["runs"]:
        name, version, adapter, extras = _adapter(run)
        rules = ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
        by_id = {r.get("id"): r for r in rules if isinstance(r, dict)}
        summ["runs"].append({"tool": name, "version": version, "adapter": adapter})
        for res in run.get("results") or []:
            summ["results"] += 1
            if res.get("suppressions") and not include_suppressed:
                skip("suppressed")
                continue
            if res.get("baselineState") == "absent":
                skip("baseline-absent")
                continue
            idx = res.get("ruleIndex")
            rule = by_id.get(res.get("ruleId")) or (rules[idx] if isinstance(idx, int) and 0 <= idx < len(rules) else {})
            rule_ref = res.get("ruleId") or rule.get("id") or "unknown"
            locs = [l.get("physicalLocation") for l in res.get("locations") or [] if l.get("physicalLocation")]
            if not locs:
                skip("no-physical-location")
                continue
            phys = locs[0]
            art = phys.get("artifactLocation") or {}
            try:
                path = _resolve_path(art.get("uri") or "", art.get("uriBaseId"), run, repo)
            except ValueError:
                skip("outside-repository")
                continue
            start, end, snippet, snippet_from = _snippet(repo, path, phys.get("region") or {})
            if not isinstance(start, int):
                skip("no-line")
                continue
            if not snippet:  # file missing or region outside it (e.g. stale results): no evidence to verify
                skip("no-snippet")
                continue
            msg = ((res.get("message") or {}).get("text") or rule.get("shortDescription", {}).get("text") or rule_ref)
            cwes = _cwes(res, rule, run)
            props = rule.get("properties") or {}
            cand = {
                "schema": SCHEMA,
                "rule_id": _rule_id(name, rule_ref),
                "title": msg.strip().splitlines()[0][:255],
                "description": msg.strip(),
                "cwe": cwes[0] if cwes else None,
                "cwe_all": cwes,
                "location": {"path": path, "start_line": start, "end_line": end, "snippet": snippet,
                             "snippet_from": snippet_from},
                "source": {"tool": name, "tool_version": version or None, "adapter": adapter,
                           "external_rule": rule_ref,
                           "external_id": (extras.get("finding_id") and (res.get("properties") or {}).get(extras["finding_id"]))
                           or next(iter((res.get("partialFingerprints") or {}).values()), None)},
                "tool_level": res.get("level") or (rule.get("defaultConfiguration") or {}).get("level"),
                "tool_security_severity": props.get("security-severity"),
                "secret_like": bool(set(cwes) & SECRET_CWES),
            }
            out.append(cand)
    summ["candidates"] = len(out)
    return out, summ


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SARIF 2.1.0 -> FORTRESS candidates")
    ap.add_argument("sarif")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--include-suppressed", action="store_true")
    a = ap.parse_args(argv)
    try:
        log = json.loads(Path(a.sarif).read_text(encoding="utf-8-sig"))
        cands, summ = ingest(log, a.repo, a.include_suppressed)
    except (OSError, json.JSONDecodeError, IngestError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    with open(a.out, "w", encoding="utf-8") as fh:
        for c in cands:
            fh.write(json.dumps(c, sort_keys=True, ensure_ascii=False) + "\n")
    print(json.dumps(summ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
