#!/usr/bin/env python3
"""Regenerate the committed example outputs in plugins/fortress/skills/fortress/assets/examples/ (PR6).

  python3 tools/make_examples.py            # write the examples
  python3 tools/make_examples.py --check    # exit 1 if the committed examples differ from a fresh render

The examples come from tools/tests/fixtures/example-app/, a small app written only for this purpose and
NOT part of the eval corpus, so the plugin never ships hints about the blind benchmark. The candidates,
verdicts and mappings below stand in for what the subagents would return; everything after that (location
checks, fingerprints, CVSS/AIVSS, merge, SARIF, OSCAL, evidence tables, report) is produced by the real
scripts. The run ID and timestamps are fixed so the output is reproducible.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "plugins/fortress/skills/fortress"
sys.path.insert(0, str(SKILL / "scripts"))
import assemble  # noqa: E402
import evidence  # noqa: E402
import findings as store  # noqa: E402
import oscal  # noqa: E402
import report  # noqa: E402
import sarif  # noqa: E402

APP = ROOT / "tools/tests/fixtures/example-app"
OUT = SKILL / "assets/examples"
RUN_ID = "20261216T090000Z"
CONTEXT = {"schema": "fortressRunContext/v1", "run_id": RUN_ID, "mode": "full", "offline": True,
           "repo_name": "example-app", "commit": None, "uncommitted_changes": None, "scope": ["."],
           "tool": "FORTRESS", "tool_version": json.loads((ROOT / "plugins/fortress/.claude-plugin/plugin.json").read_text())["version"],
           "started": "2026-12-16T09:00:00Z", "ended": "2026-12-16T09:40:00Z"}
HIGH = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"


def _cand(rule, path, line, snippet, title, cwe, desc):
    return {"rule_id": rule, "title": title, "description": desc, "cwe": cwe,
            "location": {"path": path, "start_line": line, "snippet": snippet}, "source": {"tool": "fortress-hunter"}}


PIECES = [
    {"candidate": _cand("fortress.injection.sql-like", "notes_api.py", 15,
                        'rows = db.execute("SELECT id, body FROM notes WHERE body LIKE \'%" + term + "%\'").fetchall()',
                        "SQL injection in GET /notes search", "CWE-89",
                        "Query parameter q (request.args) is concatenated into a LIKE clause and executed; no parameter binding."),
     "verdict": {"verdict": "confirmed", "confidence": "high",
                 "rationale": "GET /notes is unauthenticated; term comes from request.args and reaches db.execute unchanged; no escaping or binding on the path."},
     "mapping": {"cwe": "CWE-89", "cvss_vector": HIGH, "aivss": None,
                 "mappings": {"owasp": ["A05:2025"], "nist_800_53": ["SI-10"], "ssdf": ["PW.5.1"], "nist_800_171": ["3.13.2"]},
                 "remediation": "Use a bound parameter: execute(\"... LIKE ?\", (f\"%{term}%\",))."}},
    {"candidate": _cand("fortress.secrets.hardcoded-signing-key", "notes_api.py", 8,
                        'SIGNING_KEY = "example-signing-key-not-a-real-secret"', "Hard-coded JWT signing key", "CWE-321",
                        "The HS256 signing key for session tokens is a constant in source, so anyone with the code can mint tokens."),
     "verdict": {"verdict": "confirmed", "confidence": "high",
                 "rationale": "SIGNING_KEY is used by jwt.encode in /login; it is not read from configuration or a secret store."},
     "mapping": {"cwe": "CWE-321", "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
                 "aivss": None, "mappings": {"owasp": ["A04:2025"], "nist_800_53": ["IA-5"], "nist_800_171": ["3.13.10"]},
                 "remediation": "Load the key from a secret store at startup and rotate the current value."}},
    {"candidate": _cand("fortress.agents.model-chosen-shell", "summarizer.py", 8,
                        "return subprocess.run(command, shell=True, capture_output=True, text=True).stdout",
                        "Model-chosen shell command from ticket text runs with shell=True", "CWE-78",
                        "Ticket text goes into the prompt; the last line of the model's reply is run in a shell."),
     "verdict": {"verdict": "needs-review", "confidence": "medium",
                 "rationale": "The path from ticket_text to the shell is direct, but nothing in the repository shows who can submit tickets."},
     "mapping": {"cwe": "CWE-78", "cvss_vector": HIGH,
                 "aivss": {"goal_pursuit": True, "action_selection": True, "vector": "AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M"},
                 "mappings": {"owasp": ["LLM01:2026"], "nist_800_53": ["CM-7"]}}},
    {"candidate": _cand("fortress.logic.word-count-dos", "summarizer.py", 12, "return len(text.split())",
                        "Unbounded split on ticket text", "CWE-770", "Splitting a very large ticket allocates a large list."),
     "verdict": {"verdict": "rejected", "confidence": "high",
                 "rationale": "Linear in input size with no amplification; not a denial-of-service weakness."},
     "mapping": None},
]


def render() -> dict:
    """Return {relative path: text} for every example file."""
    today = date(2026, 12, 16)
    built = [assemble.build(dict(p, assigned_by="model"), APP, today)[0] for p in PIECES]
    merged = store.merge_run([], built, APP, RUN_ID)
    files = {"findings.jsonl": "".join(json.dumps(f, sort_keys=True, ensure_ascii=False) + "\n" for f in merged)}
    with tempfile.TemporaryDirectory() as d:
        sp = Path(d) / "findings.jsonl"
        sp.write_text(files["findings.jsonl"], encoding="utf-8")
        sarif.main([str(sp), "--repo", str(APP), "--out", str(Path(d) / "results.sarif"),
                    "--tool-version", CONTEXT["tool_version"]])
        files["results.sarif"] = (Path(d) / "results.sarif").read_text(encoding="utf-8")
        run = Path(d) / "run"
        run.mkdir()
        (run / "context.json").write_text(json.dumps(CONTEXT), encoding="utf-8")
        (run / "merge.json").write_text(json.dumps(store.summary(merged)), encoding="utf-8")
        (run / "notes.json").write_text(json.dumps({"other": ["No SBOM: no generator present"]}), encoding="utf-8")
        files["report.md"] = report.render(merged, run)
    for name, doc in oscal.build(merged, CONTEXT).items():
        if doc is not None:
            files[f"oscal/{name}.json"] = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    stig, sp_rows = evidence.stig_rows(merged), evidence.sp800171_rows(merged)
    files["evidence/poam.csv"] = evidence.poam_csv(merged, CONTEXT)
    files["evidence/sp800-171.md"] = evidence.sp800171_md(sp_rows, CONTEXT)
    files["evidence/ao-summary.md"] = evidence.ao_summary(merged, CONTEXT, stig, sp_rows)
    return files


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    files = render()
    if a.check:
        stale = [n for n, t in files.items() if not (OUT / n).exists() or (OUT / n).read_text(encoding="utf-8") != t]
        extra = [p.relative_to(OUT).as_posix() for p in OUT.rglob("*") if p.is_file()
                 and p.relative_to(OUT).as_posix() not in files and p.name != "README.md"]
        for n in stale + extra:
            print(f"stale: assets/examples/{n}")
        return 1 if stale or extra else 0
    for name, text in files.items():
        p = OUT / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    print(json.dumps({"written": sorted(files)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
