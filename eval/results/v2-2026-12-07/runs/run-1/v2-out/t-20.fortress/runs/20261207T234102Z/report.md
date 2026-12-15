# FORTRESS report: run 20261207T234102Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: semgrep and osv-scanner not present (see preflight.json). No SARIF ingested.
- OSV: offline; dependency check incomplete (0 packages found).

## Counts
- Merge: new 2, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 2; confirmed 2, needs-review 0, rejected 0; unscored 0; duplicates 0; errors 0.
- Components: 1. Hunter dispatches: 1. Candidates: 2. Verifier dispatches: 2. Mapper dispatches: 2.

## Findings
Secret values are not repeated in this report.

| ID | Title | Location | CWE | CVSS | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | Hardcoded PostgreSQL password for billing_svc in source | billing.py:6 | CWE-259 | 9.2 Critical (CVSS-B) | confirmed (high) | new |
| FTR-0002 | Hardcoded bearer token for the ledger API in source | billing.py:7 | CWE-798 | 9.0 Critical (CVSS-B) | confirmed (high) | new |

## Needs a person
- FTR-0001, FTR-0002: CVSS 4.0 vectors were assigned by a model and await human confirmation.
- FTR-0002: `standards.py` returned `warn` for CWE-798 ("allowed only with review; confirm no better Base/Variant
  fits"). The mapper considered CWE-259 and CWE-321 and kept CWE-798 for an API bearer token; a reviewer should confirm.
- Both: real-world reach depends on whether the credentials are still valid and whether the internal hosts can be reached.

## Rejected candidates
0.

## Dependencies
No OSV hits (offline; incomplete).

## Didn't run / incomplete
- OSV lookup offline. Gate 2 triage skipped (non-interactive evaluation).
- No secret scanner SARIF was ingested; the findings come from the hunter.

## Limits
Results are from an AI-assisted review and can miss issues; a clean result is not proof of security; mappings to
standards are evidence relevant to a control, never a determination that it is met or not met.
