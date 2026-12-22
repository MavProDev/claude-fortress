#!/usr/bin/env python3
"""Render the FORTRESS findings report (report.md) from the run's files (PR6). Every number comes from data.

  python3 report.py --store .fortress/findings.jsonl --run-dir .fortress/runs/RUN_ID [--out report.md]

Reads, when present in --run-dir: context.json (run facts), preflight.json (tools present/missing),
merge.json (re-run counts), assemble.json (assemble summary: unscored, errors), osv.json (dependency hits)
and notes.json (things the orchestrator records that no script produced: failed hunts, components left out
by the recon cap, "needs dynamic testing" items; a JSON object of lists of strings). After phase 7 it also
reads fix-branch.json (gitsafe start), fixes.json (gitsafe log), presence.json (findings.py presence) and
reviews.json (patch-reviewer replies by finding ID) and adds a Fixes section. Missing files are reported as
missing, never filled in.

Findings with `secret_like` evidence never have their snippet printed. Model-assigned CVSS/AIVSS values are
listed for a person to confirm. No duration is printed except the run's own start and end timestamps.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import findings as store  # noqa: E402


def _lines(loc: dict) -> str:
    s, e = loc["start_line"], loc.get("end_line") or loc["start_line"]
    return f"line {s}" if s == e else f"lines {s}-{e}"


def _scope(ctx: dict) -> str:
    return ", ".join(s if s != "." else "the whole repository" for s in (ctx.get("scope") or ["."]))

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "None": 4}
SECRET_CWES = {"CWE-798", "CWE-259", "CWE-321", "CWE-312", "CWE-522", "CWE-256", "CWE-257"}
LIMITS = ["Results come from an AI-assisted review and can miss issues; a clean result is not proof of security.",
          "Standards mappings are evidence relevant to a control or requirement, never a determination that it is "
          "met or not met.",
          "CVSS 4.0 and AIVSS values are computed by scripts from vectors a model proposed; a person should confirm "
          "the vectors before relying on the scores."]


def _read(run_dir: Path, name: str):
    p = run_dir / name
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def _cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _sev(f):
    cv = (f.get("scores") or {}).get("cvss")
    return (SEV_ORDER.get(cv["severity"], 9), -cv["score"]) if cv else (8, 0)


def render(findings: list, run_dir: Path) -> str:
    ctx = _read(run_dir, "context.json") or {}
    pre = _read(run_dir, "preflight.json")
    merge = _read(run_dir, "merge.json")
    asm = _read(run_dir, "assemble.json")
    osv = _read(run_dir, "osv.json")
    notes = _read(run_dir, "notes.json") or {}
    L = ["# FORTRESS findings report", ""]
    # 1. Run
    L += ["## Run", "",
          f"- Run ID: `{ctx.get('run_id', run_dir.name)}`; mode: {ctx.get('mode', 'unknown')}; "
          f"FORTRESS {ctx.get('tool_version') or 'version unknown'}",
          f"- Repository: `{ctx.get('repo_name', 'unknown')}`"
          + (f" at commit `{ctx['commit']}`" if ctx.get("commit") else " (not a git repository or commit unknown)")
          + (" with uncommitted changes" if ctx.get("uncommitted_changes") else ""),
          f"- Scope: {_scope(ctx)}",
          f"- Started {ctx.get('started') or 'unknown'}; ended {ctx.get('ended') or 'not recorded'} (system clock)"]
    if pre:
        present = [t["name"] for t in pre.get("tools", []) if t.get("present")]
        missing = [t["name"] for t in pre.get("tools", []) if not t.get("present")]
        L.append(f"- Tools present: {', '.join(present) or 'none'}; missing: {', '.join(missing) or 'none'}")
    else:
        L.append("- Tool inventory: preflight.json missing")
    if osv is None:
        L.append("- Dependency lookup (OSV): not run")
    elif osv.get("incomplete"):
        L.append(f"- Dependency lookup (OSV): incomplete ({osv.get('reason', 'reason not recorded')})")
    else:
        L.append(f"- Dependency lookup (OSV): {osv.get('packages', 0)} package(s) checked")
    L.append("")
    # 2. Counts
    open_f = [f for f in findings if f["verification"]["verdict"] in ("confirmed", "needs-review") and f.get("re_run_status") != "fixed"]
    rejected = [f for f in findings if f["verification"]["verdict"] == "rejected" and f.get("re_run_status") != "fixed"]
    L += ["## Counts", ""]
    if merge:
        L.append("- This run vs. the store: " + ", ".join(f"{k} {v}" for k, v in merge.items()))
    else:
        L.append("- Re-run counts: merge.json missing")
    by = {}
    for f in findings:
        by[f["verification"]["verdict"]] = by.get(f["verification"]["verdict"], 0) + 1
    L.append("- Store by verdict: " + (", ".join(f"{k} {v}" for k, v in sorted(by.items())) or "empty"))
    if asm:
        L.append(f"- Assembled this run: {asm.get('assembled', 0)}; not assembled: {len(asm.get('errors') or [])}; "
                 f"duplicates: {len(asm.get('duplicates') or [])}")
    L.append("")
    # 3. Findings
    L += ["## Findings", ""]
    if open_f:
        L += ["| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Re-run |", "|---|---|---|---|---|---|---|"]
        for f in sorted(open_f, key=lambda f: (_sev(f), f["id"])):
            loc = f["location"]
            cv = (f.get("scores") or {}).get("cvss")
            score = f"{cv['score']} {cv['severity']}" if cv else "not scored"
            v = f["verification"]
            L.append(f"| {f['id']} | {_cell(f['title'])} | `{loc['path']}:{loc['start_line']}` | {f.get('cwe') or ''} | "
                     f"{score} | {v['verdict']} ({v['confidence']}) | {f.get('re_run_status', 'new')} |")
        L.append("")
        for f in sorted(open_f, key=lambda f: (_sev(f), f["id"])):
            loc = f["location"]
            L += [f"### {f['id']}: {f['title']}", "", f["description"], ""]
            if f.get("cwe") in SECRET_CWES:
                L += [f"Evidence: `{loc['path']}` {_lines(loc)} (snippet withheld: it may contain a secret).", ""]
            else:
                L += [f"Evidence (`{loc['path']}` {_lines(loc)}):", "",
                      "```", loc["snippet"], "```", ""]
            L += [f"Verifier: {f['verification']['verdict']} ({f['verification']['confidence']}). "
                  f"{f['verification']['rationale']}", ""]
            maps = f.get("mappings") or {}
            if maps:
                L += ["Evidence relevant to: " + "; ".join(f"{k}: {', '.join(v)}" for k, v in sorted(maps.items())), ""]
            if f.get("remediation"):
                L += [f"Remediation: {f['remediation']}", ""]
    else:
        L += ["No confirmed or needs-review findings are open.", ""]
    # 4. Needs a person
    model = [f for f in open_f if (f.get("scores") or {}).get("cvss")]
    aivss = [f for f in open_f if (f.get("scores") or {}).get("aivss") and not f["scores"]["aivss"].get("human_confirmed")]
    nr = [f for f in open_f if f["verification"]["verdict"] == "needs-review"]
    L += ["## Needs a person", ""]
    L.append(f"- Confirm the CVSS vectors of {len(model)} scored finding(s): " + (", ".join(f["id"] for f in model) or "none"))
    L.append("- Confirm AIVSS values: " + (", ".join(
        f["id"] + (f" (provisional, reassess by {f['scores']['aivss']['reassess_by']})" if f["scores"]["aivss"].get("provisional") else "")
        for f in aivss) or "none"))
    L.append(f"- Decide needs-review findings: " + (", ".join(f["id"] for f in nr) or "none"))
    L.append("")
    # 5. Rejected
    L += ["## Rejected candidates", "", f"{len(rejected)} rejected by the verifier (kept in the store):", ""]
    L += [f"- {f['id']}: {_cell(f['title'])}. {_cell(f['verification']['rationale'])[:300]}" for f in rejected] or ["- none"]
    L.append("")
    # 6. Dependencies
    L += ["## Dependencies (OSV)", ""]
    hits = (osv or {}).get("results") or []
    if hits:
        L += ["| Package | Version | Ecosystem | Lockfile | Advisories |", "|---|---|---|---|---|"]
        L += [f"| {h['name']} | {h['version']} | {h['ecosystem']} | `{h['file']}:{h['line']}` | "
              f"{' '.join(h.get('links') or h.get('vulns') or [])} |" for h in hits]
    else:
        L.append("No advisories found." if osv and not osv.get("incomplete") else "No dependency results (see Run).")
    for p in (osv or {}).get("problems") or []:
        L.append(f"- Lockfile not read: `{p['file']}` ({p['error']})")
    L.append("")
    # 6b. Fixes (phase 7, only when it ran)
    fixes = _read(run_dir, "fixes.json")
    if fixes is not None:
        L += _fixes_section(_read(run_dir, "fix-branch.json") or {}, fixes, _read(run_dir, "presence.json") or [],
                            _read(run_dir, "reviews.json") or {})
    # 7. Didn't run / incomplete
    L += ["## Didn't run or incomplete", ""]
    items = []
    if pre:
        items += [f"{t['name']} not installed" for t in pre.get("tools", []) if not t.get("present")]
    if asm:
        items += [f"not assembled (line {e['line']}): {e['error']}" for e in asm.get("errors") or []]
        items += [f"unscored (line {u['line']}): {u['reason']}" for u in asm.get("unscored") or []]
    for k in ("failed_hunts", "left_out_by_cap", "needs_dynamic_testing", "other"):
        items += [f"{k.replace('_', ' ')}: {x}" for x in notes.get(k) or []]
    L += [f"- {_cell(i)}" for i in items] or ["- nothing recorded"]
    L.append("")
    # 8. Limits
    L += ["## Limits", ""] + [f"- {x}" for x in LIMITS] + [""]
    return "\n".join(L)


FIX_RE = re.compile(r'^(Revert ")?fortress: fix (FTR-\d{4,}): ')


def _fixes_section(branch: dict, fixes: dict, presence: list, reviews: dict) -> list:
    """Commits on the fix branch, each with its reviewer verdict and whether the quoted code is still there.
    "Gone" is not "fixed": only a re-run (verify mode) can mark a finding fixed."""
    L = ["## Fixes", ""]
    L.append(f"Branch `{branch.get('branch', 'unknown')}` from `{branch.get('base_branch', 'unknown')}` at "
             f"`{str(fixes.get('base', ''))[:12]}`. Nothing was pushed. Review the branch before merging it.")
    L.append("")
    where = {p["id"]: p["status"] for p in presence}
    rows = []
    for c in fixes.get("commits") or []:
        m = FIX_RE.match(c.get("subject", ""))
        if not m:
            continue
        fid = m.group(2)
        verdict = (reviews.get(fid) or {}).get("verdict", "not recorded")
        rows.append(f"| {fid} | `{c['commit'][:12]}` | {'revert' if m.group(1) else 'fix'} | {verdict} | "
                    f"{where.get(fid, 'not checked')} |")
    if rows:
        L += ["| Finding | Commit | Kind | Patch review | Quoted code |", "|---|---|---|---|---|"] + rows
    else:
        L.append("- no fix commits")
    L += ["", "\"Gone\" means the quoted lines are no longer in the file; it isn't proof of a fix. Run verify mode on "
          "the branch to re-check these findings.", ""]
    return L


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--store", required=True)
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    run_dir = Path(a.run_dir)
    try:
        text = render(store.load(a.store), run_dir)
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    out = Path(a.out) if a.out else run_dir / "report.md"
    out.write_text(text, encoding="utf-8")
    print(json.dumps({"written": str(out), "lines": text.count("\n")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
