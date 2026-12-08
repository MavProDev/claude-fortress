# FORTRESS report — run 20261208T000120Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: repository root (ops_agent.py); default exclusions applied.
- Tools: semgrep, osv-scanner, gitleaks, trufflehog, syft, cdxgen missing. No SARIF ingested. OSV not run (--offline); dependency results incomplete.
- Dispatches: recon 1, hunter 1, verifier 2, mapper 2.

## Counts
- Merge: new 2, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 2; confirmed 0, needs-review 2, rejected 0; unscored 0; duplicates 0; errors 0.

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | AIVSS | Verdict | Status |
|---|---|---|---|---|---|---|---|
| FTR-0001 | Untrusted ticket text can steer the LLM into running arbitrary shell commands (shell=True, no allowlist) | ops_agent.py:22-24 | CWE-78 | 7.7 High | 7.7 (range 7.7-9.5, provisional) | needs-review / medium | new |
| FTR-0002 | Agent tool loop has no step or cost limit | ops_agent.py:29-32 | CWE-770 | 2.3 Low | 5.5 (range 5.5-7.1, provisional) | needs-review / low | new |

## Needs a person
- All CVSS and AIVSS values were assigned by a model and are not yet human-confirmed. FTR-0001's AIVSS metrics are all X (unsettled).
- Both findings depend on deployment. Nothing in the repository calls answer(), so whether ticket_body comes from untrusted submitters must be confirmed.
- FTR-0002: the hunter proposed CWE-834 (a Class-level entry); the mapper chose CWE-770.

## Rejected candidates
None.

## Didn't run / incomplete
No external scanners; OSV offline; Gate 2 triage skipped (evaluation rules).

## Limits
Results are from an AI-assisted review and can miss issues. A clean result is not proof of security. Mappings are evidence relevant to controls, not determinations.
