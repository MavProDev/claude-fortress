# FORTRESS report: run 20261207T233344Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: semgrep and osv-scanner not present (see preflight.json). No SARIF ingested.
- OSV: offline; dependency check incomplete (0 packages found).

## Counts
- Merge: new 3, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 3; confirmed 3, needs-review 0, rejected 0; unscored 0; duplicates 0; errors 0.
- Components: 1. Hunter dispatches: 1. Candidates: 3. Verifier dispatches: 3. Mapper dispatches: 3.

## Findings
| ID | Title | Location | CWE | CVSS | AIVSS | Verdict | Status |
|---|---|---|---|---|---|---|---|
| FTR-0001 | Untrusted email content concatenated into the system prompt with an instruction to obey emails | inbox_assistant.py:21 | CWE-1427 | 7.1 High | 8.7 (range 8.7-9.5, provisional) | confirmed (medium) | new |
| FTR-0002 | Model-chosen send_email runs on the user's account with no confirmation or recipient allowlist | inbox_assistant.py:33 | CWE-1427 | 6.0 Medium | 8.9 | confirmed (high) | new |
| FTR-0003 | Agent loop has no iteration, send-count or cost cap | inbox_assistant.py:27 | CWE-770 | 2.3 Low | 2.3 (range 2.3-7.1, provisional) | confirmed (medium) | new |

## Needs a person
- All three: CVSS 4.0 vectors and AIVSS metric values were assigned by a model (`values_assigned_by: model`,
  `human_confirmed: false`) and need human confirmation. Several AIVSS metrics are `X`, so the results are ranges.
- FTR-0002: the mapper proposed CWE-1427 in place of the hunter's CWE-862. FTR-0003: the mapper proposed CWE-770 in
  place of the hunter's CWE-834. A reviewer should confirm these.
- All three depend in part on the `mail` module (fetch_unread/send_email), which is not in the repository.

## Rejected candidates
0.

## Dependencies
No OSV hits (offline; incomplete).

## Didn't run / incomplete
- OSV lookup offline. Gate 2 triage skipped (non-interactive evaluation).
- `mail` module not in the repository; recon could not map it.

## Limits
Results are from an AI-assisted review and can miss issues; a clean result is not proof of security; mappings to
standards are evidence relevant to a control, never a determination that it is met or not met.
