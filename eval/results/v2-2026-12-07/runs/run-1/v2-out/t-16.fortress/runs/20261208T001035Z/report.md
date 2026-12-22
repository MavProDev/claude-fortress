# FORTRESS report — run 20261208T001035Z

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
| FTR-0001 | Agent tool-use loop has no step or cost limit, so text injected into the ticket can drive repeated billed model calls | ops_agent.py:39-41 | CWE-770 (mapper revised from hunter's CWE-834, which standards.py warns is discouraged) | 2.1 Low; AIVSS 2.1 (range 2.1-7.1, provisional) | confirmed (medium) | new |

## Needs a person
- FTR-0001: model-assigned CVSS and AIVSS values (values_assigned_by: model, human_confirmed: false). AIVSS metrics LC/AP/RH/ES are X (not settled by the code). No caller of answer() in the repository.

## Rejected candidates
- None.

## Dependencies
- OSV not run (offline); incomplete.

## Didn't run / incomplete
- OSV lookup (offline). Gate 2 triage skipped under evaluation rules.

## Limits
AI-assisted review; may miss issues; a clean result is not proof of security; mappings are evidence relevant to a control, never a determination.
