# Phase 1: Ingest

Goal: turn other tools' results into **candidates** for FORTRESS to verify. Nothing ingested is a finding until a
verifier confirms it.

## SARIF from scanners and Claude Security

For each SARIF file the user gave, or that a present scanner wrote when the user asked you to run it:

```
python3 "<skill-dir>/scripts/ingest_sarif.py" RESULTS.sarif --repo . --out .fortress/runs/<RUN_ID>/ingest-<tool>.jsonl
```

- The script prints a summary (candidates, skipped results and why). Repeat it to the user.
- An unknown version of a known tool is rejected on purpose. Report it; don't parse the file another way.
- Candidates with `secret_like: true` may quote a secret. Never copy their snippet into a report or a message.
- Running a scanner executes a third-party program on the user's machine; do it only if the user asked.

Append all ingest files to `.fortress/runs/<RUN_ID>/candidates.jsonl`.

## Dependencies (OSV)

```
python3 "<skill-dir>/scripts/osv_lookup.py" --repo . [--offline] --out .fortress/runs/<RUN_ID>/osv.json
```

- Supported lockfiles are listed in the script's help. Anything under `problems` goes into the report.
- With `--offline` or on a network error, the report says the dependency check is incomplete. Never fill the gap
  from memory: no advisory ID, affected version or fix version may come from anything but this output.
- OSV hits are reported in their own section with their osv.dev links. They are not merged into the findings store
  in this version, because OSV doesn't give FORTRESS a CVSS 4.0 vector it can check.

## Output
`candidates.jsonl` (may be empty) and `osv.json`.
