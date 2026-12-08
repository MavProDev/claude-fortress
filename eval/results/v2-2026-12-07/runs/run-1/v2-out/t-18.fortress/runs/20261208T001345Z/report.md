# FORTRESS report — run 20261208T001345Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target directory (scope.txt).
- OSV lookup not sent (offline): dependency results incomplete; 0 lockfile packages found.
- Subagents: general-purpose subagents carrying the FORTRESS agent texts.

## Counts
- Merge: {"new": 0, "re-confirmed": 0, "not-re-confirmed": 0, "fixed": 0}
- Assemble: {"assembled": 0, "by_verdict": {"confirmed": 0, "needs-review": 0, "rejected": 0}, "unscored": [], "duplicates": [], "errors": []}

## Findings
- None. The hunter for component c1 (Express login/logout router, src/login.ts) returned no candidates.

## Needs a person
- Nothing.

## Rejected candidates
- None.

## Dependencies
- OSV not run (offline); incomplete.

## Didn't run / incomplete
- OSV lookup (offline). Gate 2 triage skipped under evaluation rules.
- src/auth (imported by src/login.ts) is not present in the repository and could not be reviewed (recon).

## Limits
AI-assisted review; may miss issues; a clean result is not proof of security; mappings are evidence relevant to a control, never a determination.
