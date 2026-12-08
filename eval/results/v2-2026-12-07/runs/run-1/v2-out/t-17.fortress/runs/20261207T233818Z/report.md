# FORTRESS report: run 20261207T233818Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: semgrep and osv-scanner not present (see preflight.json). No SARIF ingested.
- OSV: offline; dependency check incomplete (0 packages found).

## Counts
- Merge: new 1, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 1; confirmed 0, needs-review 1, rejected 0; unscored 0; duplicates 0; errors 0.
- Components: 1. Hunter dispatches: 1. Candidates: 1. Verifier dispatches: 1. Mapper dispatches: 1.

## Findings
| ID | Title | Location | CWE | CVSS | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | Race condition in redeem() lets one gift card be credited more than once | giftcards.py:10 | CWE-367 | 2.3 Low (CVSS-B) | needs-review (low) | new |

## Needs a person
- FTR-0001: the CVSS 4.0 vector was assigned by a model and awaits human confirmation.
- FTR-0001 (needs-review): depends on a calling layer outside this repository that allows concurrent redeem calls.

## Rejected candidates
0.

## Dependencies
No OSV hits (offline; incomplete).

## Didn't run / incomplete
- OSV lookup offline. Gate 2 triage skipped (non-interactive evaluation).

## Limits
Results are from an AI-assisted review and can miss issues; a clean result is not proof of security; mappings to
standards are evidence relevant to a control, never a determination that it is met or not met.
