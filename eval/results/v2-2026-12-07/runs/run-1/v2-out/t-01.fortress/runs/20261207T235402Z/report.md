# FORTRESS report — run 20261207T235402Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target directory (see scope.txt).
- Tools: preflight.json (offline). OSV lookup did not send anything (offline): dependency results incomplete; 0 lockfile packages found.
- Subagents: general-purpose subagents carrying the FORTRESS agent texts (plugin agent types not available).

## Counts
- Merge: {"new": 1, "re-confirmed": 0, "not-re-confirmed": 0, "fixed": 0}
- Assemble: {"assembled": 1, "by_verdict": {"confirmed": 1, "needs-review": 0, "rejected": 0}, "unscored": [], "duplicates": [], "errors": []}

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Re-run |
|---|---|---|---|---|---|---|
| FTR-0001 | Mass assignment in PATCH /me lets a user set role, id or any other field on their stored record | users.js:10-11 | CWE-915 | 8.7 High | confirmed (medium) | new |

## Needs a person
- FTR-0001: CVSS vector is model-assigned (assigned_by: model, human_confirmed: false). Verifier notes the session/login code that derives session.role is not in the repository.

## Rejected candidates
- None.

## Dependencies
- OSV not run (offline); incomplete.

## Didn't run / incomplete
- OSV lookup (offline). Gate 2 triage skipped under evaluation rules (no triage.json).

## Limits
Results come from an AI-assisted review and can miss issues; a clean result is not proof of security; standards mappings are evidence relevant to a control, never a determination that it is met or not met.
