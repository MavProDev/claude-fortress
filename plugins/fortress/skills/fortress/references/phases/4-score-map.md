# Phase 4: Score and map

Goal: classify each confirmed or needs-review finding. You and the mapper propose; scripts decide.

## Mapper

For each finding with verdict `confirmed` or `needs-review`, dispatch one `fortress-mapper` subagent
(`fortress:fortress-mapper`) with the candidate and its verdict. Rejected findings skip the mapper (`mapping: null`).

Check every proposed ID before using it:

```
python3 "<skill-dir>/scripts/standards.py" check CWE-89 A05:2025 ...
```

If an ID comes back `error`, send the mapper the script's message and ask it once to revise. If it is still invalid,
drop that ID and note it in the report. Never invent a replacement.

## Assemble

Write one line per finding to `.fortress/runs/<RUN_ID>/pieces.jsonl`:

```json
{"candidate": {...}, "verdict": {...}, "mapping": {...} or null, "assigned_by": "model", "human_confirmed": false}
```

`assigned_by` stays `"model"` and `human_confirmed` stays `false` unless a person has reviewed the vectors in this
session and said so; never set them on your own judgment. Then run:

```
python3 "<skill-dir>/scripts/assemble.py" build --repo . --in .fortress/runs/<RUN_ID>/pieces.jsonl --out .fortress/runs/<RUN_ID>/run.jsonl
```

The script locates each snippet in the file, computes the fingerprint, computes CVSS 4.0 and (only when the mapper
answered yes to both AIVSS applicability questions) AIVSS, and validates each record against the schema and the
standards data. It prints a summary: `assembled`, counts `by_verdict`, `unscored` (kept without scores, with the
reason), `duplicates` (same fingerprint as an earlier line, left out) and `errors` (left out). Save it as
`.fortress/runs/<RUN_ID>/assemble.json`; the report reads it.

- Every `errors` entry names the line and the reason. Fix the input (ask the mapper or verifier again), never the
  output. A finding that still fails is reported as "not assembled" with the reason.
- If the CVSS library is missing, the finding is listed under `unscored` and kept without a score; never estimate
  one.
- Never write or edit a score, severity, fingerprint or occurrence by hand, in any file.

## What the scores mean

- CVSS 4.0 scores come from FIRST's algorithm via the `cvss` library. The vector was proposed by a model.
- AIVSS results are labelled with the AIVSS version from `scripts/aivss.py`. Provisional results carry a range and a
  reassess-by date. Model-assigned values are marked `values_assigned_by: model` and `human_confirmed: false`, and the
  report asks a person to confirm them.
- An ASD STIG mapping is accepted only for rules whose static-review status is `reviewed`; the others are rejected
  by validation.

## Output
`run.jsonl` (fortressFinding/v1 records without final IDs) and the assemble summary.
