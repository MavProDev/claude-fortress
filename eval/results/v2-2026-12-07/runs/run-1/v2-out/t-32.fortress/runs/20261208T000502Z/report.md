# FORTRESS report — run 20261208T000502Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: repository root (webhooks.py); default exclusions applied.
- Tools: semgrep, osv-scanner, gitleaks, trufflehog, syft, cdxgen missing. No SARIF ingested. OSV not run (--offline); dependency results incomplete.
- Dispatches: recon 1, hunter 1, verifier 1, mapper 1.

## Counts
- Merge: new 1, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 1; needs-review 1; unscored 0; duplicates 0; errors 0.

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | Billing webhook replay protection relies on a per-process in-memory set | webhooks.py:28-31 | CWE-294 | 6.3 Medium | needs-review / medium | new |

## Needs a person
- The CVSS vector was assigned by a model and is not yet human-confirmed.
- The verdict depends on deployment (multiple workers or replicas, or a restart inside the 300s window) and on whether the real invoice handler is idempotent. The sink here is a print stub.

## Rejected candidates
None.

## Didn't run / incomplete
No external scanners; OSV offline; Gate 2 triage skipped (evaluation rules).

## Limits
Results are from an AI-assisted review and can miss issues. A clean result is not proof of security. Mappings are evidence relevant to controls, not determinations.
