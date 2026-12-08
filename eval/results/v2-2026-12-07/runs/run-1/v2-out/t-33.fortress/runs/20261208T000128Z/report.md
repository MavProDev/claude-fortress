# FORTRESS report — run 20261208T000128Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: no external scanners present (preflight.json). No SARIF was ingested.
- OSV: did not run (offline). The dependency result is **incomplete**: 0 packages. No lockfile is present, so the `marked` version is unknown.
- Subagents: general-purpose subagents running the plugin agent text (1 recon, 1 hunter, 1 verifier, 1 mapper).

## Counts
- Assemble: assembled 1; confirmed 1, needs-review 0, rejected 0; unscored 0; duplicates 0; errors 0.
- Merge: new 1, re-confirmed 0, not-re-confirmed 0, fixed 0.

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | Assistant (model) output rendered as raw HTML via marked.parse + dangerouslySetInnerHTML without sanitization | src/ChatMessage.tsx:14-15 | CWE-79 | 2.3 Low | confirmed (medium) | new |

## Needs a person
- FTR-0001: the model assigned the CVSS vector (`human_confirmed: false`). The vector scores impact only on the subsequent system (SC:L/SI:L). A person should check whether that undervalues session takeover in the app's origin.
- The verifier's confidence is medium because the callers, any upstream sanitizing and the deployment CSP are not in the repository.

## Rejected candidates
None.

## Dependencies
OSV was not run (offline). The result is incomplete.

## Didn't run / incomplete
- No external scanners present. Gate 2 triage was skipped (non-interactive evaluation). A CSP needs dynamic testing.

## Limits
These results come from an AI-assisted review, which can miss issues. A clean result is not proof of security. Mappings to standards are evidence relevant to a control, never a determination that it is met or not met.
