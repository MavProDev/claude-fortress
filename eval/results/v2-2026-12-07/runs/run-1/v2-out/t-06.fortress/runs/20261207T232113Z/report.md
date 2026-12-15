# FORTRESS report: run 20261207T232113Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: semgrep and osv-scanner not present (see preflight.json). No SARIF ingested.
- OSV: offline; dependency check incomplete (0 packages found).

## Counts
- Merge: new 2, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 2; confirmed 1, needs-review 0, rejected 1; unscored 0; duplicates 0; errors 0.
- Components: 1. Hunter dispatches: 1. Candidates: 2. Verifier dispatches: 2. Mapper dispatches: 1.

## Findings
| ID | Title | Location | CWE | CVSS | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | X-Chunk-Size size check works on an int32-truncated value, so the full 64-bit size reaches make() | upload.go:24 | CWE-197 | 8.7 High (CVSS-B) | confirmed (high) | new |

## Needs a person
- FTR-0001: the CVSS 4.0 vector was assigned by a model and awaits human confirmation.

## Rejected candidates
1. FTR-0002 (upload ID ownership, CWE-639): rejected, because the `offsets` map is never read, so overwriting it has no effect anyone can observe.

## Dependencies
No OSV hits (offline; incomplete).

## Didn't run / incomplete
- OSV lookup offline. Gate 2 triage skipped (non-interactive evaluation).

## Limits
Results are from an AI-assisted review and can miss issues; a clean result is not proof of security; mappings to
standards are evidence relevant to a control, never a determination that it is met or not met.
