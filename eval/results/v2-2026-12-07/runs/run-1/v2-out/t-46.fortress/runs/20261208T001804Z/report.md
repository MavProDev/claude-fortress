# FORTRESS report — run 20261208T001804Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: repository root (tools.py, config.py); default exclusions applied.
- Tools: semgrep, osv-scanner, gitleaks, trufflehog, syft, cdxgen missing. No SARIF ingested. OSV not run (--offline); dependency results incomplete.
- Dispatches: recon 1, hunter 1, verifier 1, mapper 1.

## Counts
- Merge: new 1, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 1; confirmed 1; unscored 0; duplicates 0; errors 0.

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | AIVSS | Verdict | Status |
|---|---|---|---|---|---|---|---|
| FTR-0001 | read_file workspace confinement bypassable via sibling-directory string-prefix check | tools.py:16-18 | CWE-23 | 2.3 Low | 2.3 (range 2.3-7.1, provisional) | confirmed / medium | new |

## Needs a person
- The CVSS and AIVSS values were assigned by a model and are not yet human-confirmed. All AIVSS metrics are X (unsettled).
- Impact depends on whether sibling directories sharing the workspace prefix exist; the agent loop is not in the repository.

## Rejected candidates
None.

## Didn't run / incomplete
No external scanners; OSV offline; Gate 2 triage skipped (evaluation rules).

## Limits
Results are from an AI-assisted review and can miss issues. A clean result is not proof of security. Mappings are evidence relevant to controls, not determinations.
