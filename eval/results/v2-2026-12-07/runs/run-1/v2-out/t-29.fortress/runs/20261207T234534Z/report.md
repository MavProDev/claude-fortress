# FORTRESS report: run 20261207T234534Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: semgrep and osv-scanner not present (see preflight.json). No SARIF ingested.
- OSV: offline; dependency check incomplete (0 packages found).

## Counts
- Merge: new 2, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 2; confirmed 0, needs-review 2, rejected 0; unscored 0; duplicates 0; errors 0.
- Components: 1. Hunter dispatches: 1. Candidates: 2. Verifier dispatches: 2. Mapper dispatches: 2.

## Findings
| ID | Title | Location | CWE | CVSS | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | ZIP import has no limit on decompressed size or member count (zip bomb) | importer.py:23 | CWE-409 | 6.0 Medium (CVSS-B) | needs-review (low) | new |
| FTR-0002 | TAR import extracts all members with no size or count limits (compression bomb) | importer.py:33 | CWE-409 | 7.0 High (CVSS-B) | needs-review (low) | new |

## Needs a person
- FTR-0001, FTR-0002: CVSS 4.0 vectors were assigned by a model and await human confirmation. The two vectors differ
  only in SA (L and H) for the same shared-disk impact; a reviewer should reconcile them.
- Both (needs-review): depend on a caller outside the repository that passes attacker-supplied archives, and on whether
  `/srv/imports` has a quota or a separate volume.

## Rejected candidates
0.

## Dependencies
No OSV hits (offline; incomplete).

## Didn't run / incomplete
- OSV lookup offline. Gate 2 triage skipped (non-interactive evaluation).

## Limits
Results are from an AI-assisted review and can miss issues; a clean result is not proof of security; mappings to
standards are evidence relevant to a control, never a determination that it is met or not met.
