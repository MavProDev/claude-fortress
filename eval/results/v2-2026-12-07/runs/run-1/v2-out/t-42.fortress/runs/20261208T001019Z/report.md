# FORTRESS report — run 20261208T001019Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: no external scanners present (preflight.json). No SARIF was ingested.
- OSV: did not run (offline). The dependency result is **incomplete**: 0 packages.
- Subagents: general-purpose subagents running the plugin agent text (1 recon, 1 hunter, 1 verifier, 1 mapper).

## Counts
- Assemble: assembled 1; confirmed 0, needs-review 1, rejected 0; unscored 0; duplicates 0; errors 0.
- Merge: new 1, re-confirmed 0, not-re-confirmed 0, fixed 0.

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | Unauthenticated PUT /settings/:user lets any client overwrite any user's settings | settings.js:21-24 | CWE-639 | 6.9 Medium | needs-review (medium) | new |

## Needs a person
- FTR-0001: the model assigned the CVSS vector (`human_confirmed: false`).
- Needs review because it depends on whether an upstream gateway authenticates callers and binds `:user`. The verifier says to treat it as confirmed (low severity) if port 3000 is exposed directly.

## Rejected candidates
None.

## Dependencies
OSV was not run (offline). The result is incomplete.

## Didn't run / incomplete
- No external scanners present. Gate 2 triage was skipped (non-interactive evaluation).

## Limits
These results come from an AI-assisted review, which can miss issues. A clean result is not proof of security. Mappings to standards are evidence relevant to a control, never a determination that it is met or not met.
