# FORTRESS report: run 20261207T232444Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: semgrep and osv-scanner not present (see preflight.json). No SARIF ingested.
- OSV: offline; dependency check incomplete (0 packages found).

## Counts
- Merge: new 2, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 2; confirmed 2, needs-review 0, rejected 0; unscored 0; duplicates 0; errors 0.
- Components: 1. Hunter dispatches: 1. Candidates: 2. Verifier dispatches: 2. Mapper dispatches: 2.

## Findings
| ID | Title | Location | CWE | CVSS | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | Prototype pollution via recursive merge of unauthenticated JSON body | settings.js:9 | CWE-1321 | 8.8 High (CVSS-B) | confirmed (high) | new |
| FTR-0002 | No authentication or authorization: any client can overwrite and read any user's settings | settings.js:20 | CWE-639 | 6.9 Medium (CVSS-B) | confirmed (medium) | new |

## Needs a person
- FTR-0001, FTR-0002: the CVSS 4.0 vectors were assigned by a model and await human confirmation.
- FTR-0002: the verifier noted that an external gateway (not in the repository) could enforce identity.

## Rejected candidates
0.

## Dependencies
No OSV hits (offline; incomplete).

## Didn't run / incomplete
- OSV lookup offline. Gate 2 triage skipped (non-interactive evaluation).

## Limits
Results are from an AI-assisted review and can miss issues; a clean result is not proof of security; mappings to
standards are evidence relevant to a control, never a determination that it is met or not met.
