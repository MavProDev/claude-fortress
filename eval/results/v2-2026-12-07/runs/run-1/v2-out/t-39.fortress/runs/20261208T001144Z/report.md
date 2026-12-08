# FORTRESS report — run 20261208T001144Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: repository root (session_store.py); default exclusions applied.
- Tools: semgrep, osv-scanner, gitleaks, trufflehog, syft, cdxgen missing. No SARIF ingested. OSV not run (--offline); dependency results incomplete.
- Dispatches: recon 1, hunter 1, verifier 1, mapper 0.

## Counts
- Merge: new 1 (a rejected record), re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 1; confirmed 0, needs-review 0, rejected 1.

## Findings
No confirmed or needs-review findings. SARIF has 0 results.

## Rejected candidates
- 1 rejected (high confidence): "Cart state trusted from an unsigned, client-controlled cookie" (session_store.py:13-14, CWE-565). The cart is only echoed back to the client that sent it, and no consumer in the repository reads it. Any client can already add items through POST, so there is no gain.

## Didn't run / incomplete
No external scanners; OSV offline; Gate 2 triage skipped (evaluation rules).

## Limits
Results are from an AI-assisted review and can miss issues. A clean result is not proof of security.
