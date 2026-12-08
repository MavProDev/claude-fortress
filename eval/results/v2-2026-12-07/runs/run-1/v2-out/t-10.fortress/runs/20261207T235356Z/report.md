# FORTRESS report — run 20261207T235356Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: semgrep, osv-scanner and the other external scanners were absent (preflight.json). No SARIF was ingested.
- OSV: did not run (offline). The dependency result is **incomplete**: 0 packages, nothing sent.
- Subagents: general-purpose subagents running the plugin agent text (1 recon, 1 hunter, 1 verifier, 1 mapper).

## Counts
- Assemble: assembled 1; confirmed 1, needs-review 0, rejected 0; unscored 0; duplicates 0; errors 0.
- Merge: new 1, re-confirmed 0, not-re-confirmed 0, fixed 0.

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | Path traversal in GET /documents lets an unauthenticated caller read any file on the server | src/main/java/com/example/docs/DocumentController.java:17-22 | CWE-22 | 8.7 High | confirmed (high) | new |

## Needs a person
- FTR-0001: the model assigned the CVSS vector (`assigned_by: model`, `human_confirmed: false`), so a person needs to confirm it. The verifier noted that PR:N assumes no external auth layer sits in front of the endpoint.
- standards.py warned that CWE-22 is "Allowed-with-Review".

## Rejected candidates
None.

## Dependencies
OSV was not run (offline). The result is incomplete.

## Didn't run / incomplete
- No external scanners present. No failed hunts. Nothing failed to assemble. No components were left out by the recon cap.
- Gate 2 triage was skipped under the evaluation rules (non-interactive).

## Limits
These results come from an AI-assisted review, which can miss issues. A clean result is not proof of security. Mappings to standards are evidence relevant to a control, never a determination that it is met or not met.
