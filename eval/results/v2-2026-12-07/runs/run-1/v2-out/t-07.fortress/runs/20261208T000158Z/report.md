# FORTRESS report — run 20261208T000158Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target directory (scope.txt).
- OSV lookup not sent (offline): dependency results incomplete; 0 lockfile packages found.
- Subagents: general-purpose subagents carrying the FORTRESS agent texts.

## Counts
- Merge: {"new": 2, "re-confirmed": 0, "not-re-confirmed": 0, "fixed": 0}
- Assemble: {"assembled": 2, "by_verdict": {"confirmed": 1, "needs-review": 1, "rejected": 0}, "unscored": [], "duplicates": [], "errors": []}

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Re-run |
|---|---|---|---|---|---|---|
| FTR-0001 | Webhook HMAC signature checked with a non-constant-time string comparison | webhooks.py:26-27 | CWE-208 | 6.3 Medium | confirmed (medium) | new |
| FTR-0002 | Replay protection relies on an in-memory, per-process set of body hashes | webhooks.py:28-31 | CWE-294 | 6.3 Medium | needs-review (medium) | new |

## Needs a person
- Both CVSS vectors are model-assigned and await human confirmation.
- FTR-0001: practical exploitability depends on network conditions and upstream rate limiting.
- FTR-0002: depends on worker count / restarts, capture of a signed request, and idempotency of the real event handler.

## Rejected candidates
- None.

## Dependencies
- OSV not run (offline); incomplete.

## Didn't run / incomplete
- OSV lookup (offline). Gate 2 triage skipped under evaluation rules.

## Limits
AI-assisted review; may miss issues; a clean result is not proof of security; mappings are evidence relevant to a control, never a determination.
