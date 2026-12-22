# Mode: verify

Re-checks the findings already in `.fortress/findings.jsonl`. No ingest and no new hunting. Runs: 0 preflight
(steps 1, 2, 6 and 8 only) → 3 verify (prior findings only) → 4 score/map → 8 persist → 5 evidence → 6 report.

1. If there is no store, say so and suggest `quick` or `full`. Stop.
2. **Preflight:** run directory, tool inventory, secrets rule, store validation.
3. **Verify** every stored finding whose verdict is `confirmed` or `needs-review` and whose status isn't `fixed`,
   plus every `not-re-confirmed` finding (these are the ones a hunt missed). One fresh verifier each.
4. **Score and map** (phase 4) and **persist** (phase 8). A finding whose code is gone becomes `fixed` at merge.
   Findings that weren't re-verified in this run (for example `rejected` ones) come out of merge as
   `not-re-confirmed` or `fixed`; the report says they were out of scope for a verify run.
5. **Evidence** (phase 5) and **report** (phase 6).
