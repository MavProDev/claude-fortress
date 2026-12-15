# FORTRESS report — run 20261207T235406Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: repository root (auth.js, db.js, users.js); default exclusions applied.
- Tools: semgrep, osv-scanner, gitleaks, trufflehog, syft, cdxgen all missing (see preflight.json). No SARIF ingested.
- OSV: not run (--offline); dependency results incomplete (osv.json: incomplete, 0 packages).
- Subagents: general-purpose with FORTRESS agent text. Dispatches: recon 1, hunter 1, verifier 1, mapper 1 (+1 revision message).

## Counts
- Merge: new 1, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 1; confirmed 1, needs-review 0, rejected 0; unscored 0; duplicates 0; errors 0.

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | Admin role is read from the session, so a demoted admin keeps admin access until the session ends | auth.js:1-4 | CWE-863 | 7.4 High (CVSS-B) | confirmed / medium | new |

## Needs a person
- FTR-0001: CVSS vector was assigned by a model (assigned_by: model, human_confirmed: false); please confirm.
- standards.py warns CWE-863 is allowed only with review. The mapper's first proposal, CWE-613, was rejected as deprecated.
- The verifier capped confidence at medium because the login handler and session middleware (session TTL, store) are outside the repository.

## Rejected candidates
None.

## Dependencies
OSV lookup not run (offline); no lockfiles found.

## Didn't run / incomplete
- No external scanners present; OSV offline.
- ASD STIG rules V-222520, V-222549 and V-222425 are related but have status 'proposed', so they were not mapped.
- Gate 2 triage was skipped under the evaluation rules.

## Limits
Results are from an AI-assisted review and can miss issues. A clean result is not proof of security. Standards mappings are evidence relevant to a control, never a determination that it is met or not met.
