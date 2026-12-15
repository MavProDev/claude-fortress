# FORTRESS report — run 20261208T000642Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: no external scanners present (preflight.json). No SARIF was ingested.
- OSV: did not run (offline). The dependency result is **incomplete**: 0 packages.
- Subagents: general-purpose subagents running the plugin agent text (1 recon, 1 hunter, 2 verifiers, 2 mappers).

## Counts
- Assemble: assembled 2; confirmed 1, needs-review 1, rejected 0; unscored 0; duplicates 0; errors 0.
- Merge: new 2, re-confirmed 0, not-re-confirmed 0, fixed 0.

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | OS command injection via unvalidated 'host' parameter in /ping run by sh -c | main.go:12-13 | CWE-78 | 9.3 Critical | confirmed (high) | new |
| FTR-0002 | Unauthenticated server-side network probing of client-chosen internal hosts with output reflected (traceroute) | main.go:27-28 | CWE-918 | 6.3 Medium | needs-review (medium) | new |

## Needs a person
- FTR-0001 and FTR-0002: the model assigned the CVSS vectors (`human_confirmed: false`).
- FTR-0002 needs review. The impact depends on the deployment's network position, and whether internal traceroute targets are in scope is a product decision.

## Rejected candidates
None.

## Dependencies
OSV was not run (offline). The result is incomplete.

## Didn't run / incomplete
- No external scanners present. Gate 2 triage was skipped (non-interactive evaluation).

## Limits
These results come from an AI-assisted review, which can miss issues. A clean result is not proof of security. Mappings to standards are evidence relevant to a control, never a determination that it is met or not met.
