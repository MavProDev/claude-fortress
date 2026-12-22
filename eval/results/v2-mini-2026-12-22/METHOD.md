# PR8 mini run (2026-12-22): does the checklist migration regress detection?

PR8 replaced the hunting checklists with the migrated persona library. The plan's gate for PR8 is "eval doesn't
regress". Instead of re-running all 49 targets, the owner chose a mini run on the hardest cases.

## Setup
- **Plugin:** FORTRESS at the PR8 commit `4a11cf9` (`runs/run-1/manifest.json`, every file pinned by sha256).
- **Targets:** the same blind bundles as the 2026-12-07 run, so each target compares one-to-one. Ten targets, one
  variant per case so no session sees both variants of a case:
  - the **vulnerable** variant of all 6 `extreme` cases (detection): t-06, t-14, t-17, t-37, t-40, t-46;
  - the **patched** variant of 4 `hard` cases (re-reporting fixed code): t-18, t-19, t-32, t-38.
- **Harness:** unchanged (`eval/v2/SESSION-v2-group.md`, `prompt-v2.md`): one isolated cloud session with no
  repository, FORTRESS run from its top level, answer key kept in the orchestrating session.
- **Scoring:** unchanged `eval/score.py`. `baseline-2026-12-07-slice/` holds the 2026-12-07 v2 results for the same
  ten case/variants, scored the same way.

## Result

| | 2026-12-07 v2, same 10 targets | PR8 mini run |
|---|---|---|
| Extreme units detected (strict) | 6 / 6 | 6 / 6 |
| Patched units re-reported | 0 / 4 | 0 / 4 |
| Decoy false positives | 0 | 0 |
| Unadjudicated findings | 2 | 3 |
| Findings reported | 8 | 9 |
| Subagent tokens (sum) | 3,406,188 | 3,835,612 |
| Failed / missing targets | 0 / 0 | 0 / 0 |

`score.py` prints `recall_strict 0.6` for both because the 4 `hard` units count in its denominator but only their
patched variants ran here; the detection figure for this run is the `extreme` row: 6 / 6.

- **No regression** on this slice: same detections, no fixed code re-reported, no decoy hits.
- One more unadjudicated side issue (go-int-truncation and ts-open-redirect each gained one, py-webhook-timing lost
  one); counted neither way by the scorer.
- Subagent tokens rose about 13% on the same targets; the checklists are longer.
- All 10 returned stores pass `findings.py validate`. On t-18 and t-19 the mapper first proposed a deprecated CWE,
  which `standards.py` rejected, and it revised to a current one, as designed.
- Session usage meter for the whole run: $31.23 (plan usage, recorded from the session's metadata).

## Limits
Ten targets is a smoke test, not a benchmark: it can show a regression on these cases, not an improvement. The
`standard` and `hard` vulnerable variants weren't re-run. The corpus remains near its ceiling (see the 2026-12-07
METHOD.md), so a harder corpus is the better next investment.
