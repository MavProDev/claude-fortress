# FORTRESS report — run 20261208T001545Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: repository root (auth.ts); default exclusions applied.
- Tools: semgrep, osv-scanner, gitleaks, trufflehog, syft, cdxgen missing. No SARIF ingested. OSV not run (--offline); dependency results incomplete.
- Dispatches: recon 1, hunter 1, verifier 1, mapper 1.

## Counts
- Merge: new 1, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 1; needs-review 1; unscored 0; duplicates 0; errors 0.

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | verifyServiceToken accepts any user JWT because neither audience nor issuer nor token type is checked | auth.ts:35-37 | CWE-287 | 2.3 Low | needs-review / low | new |

## Needs a person
- The CVSS vector was assigned by a model and is not yet human-confirmed. standards.py warns that CWE-287 is allowed for mapping only with review.
- Nothing in the repository calls verifyServiceToken. Whether one key signs both user and service tokens depends on deployment.

## Rejected candidates
None.

## Didn't run / incomplete
No external scanners; OSV offline; Gate 2 triage skipped (evaluation rules).

## Limits
Results are from an AI-assisted review and can miss issues. A clean result is not proof of security. Mappings are evidence relevant to controls, not determinations.
