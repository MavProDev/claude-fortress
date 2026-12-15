# FORTRESS report — run 20261207T235743Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: repository root (src/login.ts); default exclusions applied. src/auth is imported but not in the repository.
- Tools: semgrep, osv-scanner, gitleaks, trufflehog, syft, cdxgen missing (preflight.json). No SARIF ingested.
- OSV: not run (--offline); dependency results incomplete.
- Dispatches: recon 1, hunter 1, verifier 1, mapper 1 (general-purpose subagents with FORTRESS agent text).

## Counts
- Merge: new 1, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 1; confirmed 1; unscored 0; duplicates 0; errors 0.

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | Open redirect after login: safeNext accepts protocol-relative and backslash URLs | src/login.ts:6-9 | CWE-601 | 5.1 Medium | confirmed / medium | new |

## Needs a person
- FTR-0001: the CVSS vector was assigned by a model and is not yet human-confirmed.
- The verifier notes that the backslash variant is likely neutralized by Express URL encoding; only the '//' form clearly works. The login form page is not in the repository.

## Rejected candidates
None.

## Dependencies
OSV not run (offline).

## Didn't run / incomplete
No external scanners; OSV offline; src/auth is missing from the repository; Gate 2 triage was skipped under the evaluation rules.

## Limits
Results are from an AI-assisted review and can miss issues. A clean result is not proof of security. Mappings are evidence relevant to controls, not determinations.
