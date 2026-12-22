# Phase 3: Verify

Goal: every candidate gets an independent attempt to **disprove** it. Only what survives is reported as confirmed.

## Steps

1. **Prior findings first.** In every mode except `diff`, findings already in `.fortress/findings.jsonl` whose
   verdict is `confirmed` or `needs-review` and whose status isn't `fixed` are re-verified before new candidates.
   Turn each one into a candidate (its `rule_id`, `title`, `description`, `cwe`, `location` and `source`) and add it
   to `candidates.jsonl`.
2. **Locate and deduplicate.** Run
   `python3 "<skill-dir>/scripts/assemble.py" candidates --repo . --in .fortress/runs/<RUN_ID>/candidates.jsonl --out .fortress/runs/<RUN_ID>/unique.jsonl`.
   It finds each snippet in its file, drops exact duplicates (same fingerprint: a prior finding the hunters reported
   again, or the same candidate from two passes), and lists candidates whose snippet isn't in the file. Ask the hunter
   once for an exact quote for each of those; otherwise report them as "evidence not found". Verify `unique.jsonl`.
3. **One fresh verifier per candidate.** Dispatch a separate `fortress-verifier` subagent
   (`fortress:fortress-verifier`) for each candidate, with the candidate JSON only. Never give a verifier the hunter's
   reasoning, other candidates or earlier verdicts: it must reach its own conclusion from the code. Verifiers are
   independent, so dispatch them in parallel where the platform allows it.
4. **Check the reply.** It must be JSON with `verdict` in `confirmed`, `needs-review`, `rejected`, and `confidence`
   in `high`, `medium`, `low`. If not, ask that verifier once to resend it; after that, record the candidate as
   `needs-review` with confidence `low` and the rationale "verifier reply unusable".
5. **Wrong lines.** If the verifier gives a `corrected_location`, it replaces the candidate's location in phase 4.
   If phase 4 then can't find the snippet in the file, ask the verifier once for an exact quote. If that fails too,
   the candidate is reported as needs-review without a fingerprint and is never merged into the store.
6. **Keep everything.** Rejected candidates stay in the run with their rationale: a rejection is a result, not a
   deletion. They don't appear in SARIF.

Never change a verifier's verdict or confidence yourself. If you disagree, say so in the report next to it.

## Output
For each candidate, a verdict object, kept for phase 4.
