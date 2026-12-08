# Phase 6: Report

Goal: show the user what was found, how sure FORTRESS is, and what didn't run, using only the data the scripts wrote.

## SARIF

After phase 8 has merged the run into the store:

```
python3 "<skill-dir>/scripts/sarif.py" .fortress/findings.jsonl --repo . --out .fortress/runs/<RUN_ID>/results.sarif --tool-version <plugin version>
```

Take the version from the plugin's `.claude-plugin/plugin.json`. SARIF contains confirmed and needs-review findings
whose code is still present.

## Summary report

Write `.fortress/runs/<RUN_ID>/report.md` and show its summary in the conversation. Build every number from the
files, never from memory:

1. **Run:** run ID, mode, scope, tools present and missing, whether OSV ran or the result is incomplete.
2. **Counts:** the status summary from `findings.py merge`, and the assemble summary.
3. **Findings:** one row per confirmed or needs-review finding: ID, title, path and line, CWE, CVSS score and
   severity (or "not scored" with the reason), verifier verdict and confidence, re-run status.
4. **Needs a person:** model-assigned CVSS and AIVSS values awaiting human confirmation; needs-review findings and
   what each depends on.
5. **Rejected candidates:** count, and each one's one-line reason.
6. **Dependencies:** OSV hits with package, version and osv.dev links, exactly as `osv.json` lists them.
7. **Didn't run / incomplete:** missing tools, failed hunts, findings that couldn't be assembled, "needs dynamic
   testing" items, components left out by the recon cap.
8. **Limits:** results are from an AI-assisted review and can miss issues; a clean result is not proof of security;
   mappings to standards are evidence relevant to a control, never a determination that it is met or not met.

Never state how long anything took unless you measured it with the system clock, and then say so. Never quote a
`secret_like` snippet.

## Gate 2: triage

Ask the user to approve, reject or defer each confirmed and needs-review finding. Record the answers in
`.fortress/runs/<RUN_ID>/triage.json` as `{"FTR-0001": "approve", ...}`. Triage doesn't change the store's verdicts:
a rejection by the user is recorded as their decision, next to the verifier's.

## Output
`results.sarif`, `report.md`, `triage.json`.
