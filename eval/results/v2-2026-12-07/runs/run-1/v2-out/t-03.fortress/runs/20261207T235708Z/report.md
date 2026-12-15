# FORTRESS report — run 20261207T235708Z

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
| FTR-0001 | Unsigned 'cart' cookie is deserialized with pickle.loads, allowing remote code execution | session_store.py:14-15 | CWE-502 | 9.3 Critical | confirmed (high) | new |

## Needs a person
- FTR-0001: model-assigned CVSS vector awaiting human confirmation.

## Rejected candidates
- None.

## Dependencies
- OSV not run (offline); incomplete.

## Didn't run / incomplete
- OSV lookup (offline). Gate 2 triage skipped under evaluation rules.

## Limits
AI-assisted review; may miss issues; a clean result is not proof of security; mappings are evidence relevant to a control, never a determination.
