# FORTRESS report: run 20261207T234901Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: semgrep and osv-scanner not present (see preflight.json). No SARIF ingested.
- OSV: offline; dependency check incomplete (0 packages found).

## Counts
- Merge: new 1, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 1; confirmed 1, needs-review 0, rejected 0; unscored 0; duplicates 0; errors 0.
- Components: 1. Hunter dispatches: 1. Candidates: 1. Verifier dispatches: 1. Mapper dispatches: 1.

## Findings
| ID | Title | Location | CWE | CVSS | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | Second-order SQL injection through the stored report_sort preference in the ORDER BY clause | reports.py:5 | CWE-89 | 6.0 Medium (CVSS-B) | confirmed (low) | new |

## Needs a person
- FTR-0001: the CVSS 4.0 vector was assigned by a model and awaits human confirmation.
- FTR-0001: confidence is low because no caller of `save_report_preferences` is in the repository; an allowlist on
  the caller side would defeat it. The verifier corrected the candidate: the `id; --` variant raises an error, while
  the boolean-subquery route works.

## Rejected candidates
0.

## Dependencies
No OSV hits (offline; incomplete).

## Didn't run / incomplete
- OSV lookup offline. Gate 2 triage skipped (non-interactive evaluation).

## Limits
Results are from an AI-assisted review and can miss issues; a clean result is not proof of security; mappings to
standards are evidence relevant to a control, never a determination that it is met or not met.
