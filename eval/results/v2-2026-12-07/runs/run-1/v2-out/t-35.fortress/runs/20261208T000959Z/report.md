# FORTRESS report — run 20261208T000959Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: repository root (orders.js); default exclusions applied. ./session and ./db are imported but not in the repository.
- Tools: semgrep, osv-scanner, gitleaks, trufflehog, syft, cdxgen missing. No SARIF ingested. OSV not run (--offline); dependency results incomplete.
- Dispatches: recon 1, hunter 1, verifier 0, mapper 0.

## Counts
- Merge: new 0, re-confirmed 0, not-re-confirmed 0, fixed 0. Assemble: assembled 0.

## Findings
None. The hunter reported no candidates. Both queries are scoped by the session user and parameterized; responses are JSON.

## Rejected candidates
None.

## Didn't run / incomplete
- ./session (requireSession) and ./db are not in the repository, so their behaviour could not be checked.
- No external scanners; OSV offline; Gate 2 triage skipped (evaluation rules).

## Limits
Results are from an AI-assisted review and can miss issues. A clean result is not proof of security.
