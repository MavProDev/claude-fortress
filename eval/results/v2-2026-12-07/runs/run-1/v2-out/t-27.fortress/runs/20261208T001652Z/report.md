# FORTRESS report — run 20261208T001652Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target directory (scope.txt).
- OSV lookup not sent (offline): dependency results incomplete; 0 lockfile packages found.
- Subagents: general-purpose subagents carrying the FORTRESS agent texts.

## Counts
- Merge: {"new": 1, "re-confirmed": 0, "not-re-confirmed": 0, "fixed": 0}
- Assemble: {"assembled": 1, "by_verdict": {"confirmed": 1, "needs-review": 0, "rejected": 0}, "unscored": [], "duplicates": [], "errors": []}

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Re-run |
|---|---|---|---|---|---|---|
| FTR-0001 | IDOR: GET /api/orders/:id returns any user's order without an ownership check | orders.js:14 | CWE-639 | 7.1 High | confirmed (medium) | new |

## Needs a person
- FTR-0001: model-assigned CVSS vector awaits human confirmation; ./session.js and ./db.js are not in the repository.

## Rejected candidates
- None.

## Dependencies
- OSV not run (offline); incomplete.

## Didn't run / incomplete
- OSV lookup (offline). Gate 2 triage skipped under evaluation rules.
- ./session and ./db modules referenced by orders.js are not present (recon).

## Limits
AI-assisted review; may miss issues; a clean result is not proof of security; mappings are evidence relevant to a control, never a determination.
