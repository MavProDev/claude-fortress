# FORTRESS report — run 20261207T235919Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target directory (scope.txt).
- OSV lookup not sent (offline): dependency results incomplete; 0 lockfile packages found.
- Subagents: general-purpose subagents carrying the FORTRESS agent texts.

## Counts
- Merge: {"new": 1, "re-confirmed": 0, "not-re-confirmed": 0, "fixed": 0}
- Assemble: {"assembled": 1, "by_verdict": {"confirmed": 0, "needs-review": 1, "rejected": 0}, "unscored": [], "duplicates": [], "errors": []}

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Re-run |
|---|---|---|---|---|---|---|
| FTR-0001 | Username uniqueness enforced by non-atomic check-then-create in register() | accounts.py:22-24 | CWE-367 | 6.3 Medium | needs-review (low) | new |

## Needs a person
- FTR-0001: depends on the injected db implementation (unique constraint or upsert behaviour) and on a caller/entry point, neither of which is in the repository. Model-assigned CVSS vector awaits human confirmation.

## Rejected candidates
- None.

## Dependencies
- OSV not run (offline); incomplete.

## Didn't run / incomplete
- OSV lookup (offline). Gate 2 triage skipped under evaluation rules.

## Limits
AI-assisted review; may miss issues; a clean result is not proof of security; mappings are evidence relevant to a control, never a determination.
