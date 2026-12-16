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

Render the report from the files (every number comes from data):

```
python3 "<skill-dir>/scripts/report.py" --store .fortress/findings.jsonl --run-dir .fortress/runs/<RUN_ID>
```

Before rendering, write anything only you know to `.fortress/runs/<RUN_ID>/notes.json` as lists of strings:
`failed_hunts`, `left_out_by_cap`, `needs_dynamic_testing`, `other` (for example "No SBOM: no generator
present"). Save the assemble summary as `assemble.json` and the merge counts as `merge.json` (phase 8).
The report lists what didn't run, withholds snippets of secret-related findings, and asks a person to confirm
model-proposed vectors.

Show the user the report's Run, Counts and Findings sections and the paths of the evidence files from phase 5.
Never state how long anything took beyond the start and end times the context recorded.

## Gate 2: triage

Ask the user to approve, reject or defer each confirmed and needs-review finding. Record the answers in
`.fortress/runs/<RUN_ID>/triage.json` as `{"FTR-0001": "approve", ...}`. Triage doesn't change the store's verdicts:
a rejection by the user is recorded as their decision, next to the verifier's.

## Output
`results.sarif`, `report.md`, `triage.json`.
