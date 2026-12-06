# Phase 8: Persist

Goal: merge the run into the findings store so the next run can tell new, re-confirmed, not-re-confirmed and fixed
findings apart.

## Steps

1. Merge (it validates every record first):

   ```
   python3 "<skill-dir>/scripts/findings.py" merge --store .fortress/findings.jsonl --current .fortress/runs/<RUN_ID>/run.jsonl --repo . --run-id <RUN_ID>
   ```

   It keeps existing IDs, gives new findings new IDs, and classifies each one:
   - `new`: found only in this run;
   - `re-confirmed`: found again;
   - `not-re-confirmed`: a prior finding this run didn't report although its code is still there. It is kept and
     must be re-verified; it is never dropped;
   - `fixed`: a prior finding whose code is gone.

   It prints the counts. Save them to `.fortress/runs/<RUN_ID>/merge.json`.
2. Snapshot: `cp .fortress/findings.jsonl .fortress/runs/<RUN_ID>/store.jsonl`, so `diff` mode can compare runs later.
3. If merge fails, the store is unchanged (writes are atomic). Report the error; never edit the store by hand.

Write the store in every mode that verifies anything (`quick`, `full`, `verify`).

## Output
Updated `.fortress/findings.jsonl`, `merge.json`, `store.jsonl`.
