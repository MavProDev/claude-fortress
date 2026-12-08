# Mode: diff

Compares two stored runs. Reads only `.fortress/`; scans nothing, verifies nothing and writes nothing to the store.

1. List the runs: the folders in `.fortress/runs/` that contain `store.jsonl`. If fewer than two exist, say so and stop.
2. Use the two runs the user names, or by default the two most recent (by run ID, which sorts by time).
3. Run:

   ```
   python3 "<skill-dir>/scripts/findings.py" diff .fortress/runs/<OLD>/store.jsonl .fortress/runs/<NEW>/store.jsonl
   ```

   It prints, by fingerprint: findings only in the newer run, findings only in the older run, and findings in both
   whose verdict, confidence, CVSS score or re-run status changed.
4. Show the result as a short table and write it to `.fortress/runs/<NEW>/diff-<OLD>.md`. Say nothing about why a
   finding changed unless the stored rationale says why.
