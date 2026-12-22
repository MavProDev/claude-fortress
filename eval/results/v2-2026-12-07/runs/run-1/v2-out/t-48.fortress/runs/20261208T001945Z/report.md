# FORTRESS report — run 20261208T001945Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: no external scanners present (preflight.json). No SARIF was ingested.
- OSV: did not run (offline). The dependency result is **incomplete**: 0 packages.
- Subagents: general-purpose subagents running the plugin agent text (1 recon, 1 hunter, 3 verifiers, 2 mappers).

## Counts
- Assemble: assembled 3; confirmed 2, needs-review 0, rejected 1; unscored 0; duplicates 0; errors 0.
- Merge: new 3 (one is a rejected record), re-confirmed 0, not-re-confirmed 0, fixed 0.

## Findings
| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | 8 MiB buffer allocated from the client's header before any body arrives, and no server timeouts | upload.go:33-34 | CWE-770 | 8.7 High | confirmed (high) | new |
| FTR-0002 | Global offsets map grows without limit on keys the client picks | upload.go:38-40 | CWE-770 | 8.7 High | confirmed (high) | new |

## Needs a person
- FTR-0001 and FTR-0002: the model assigned the CVSS vectors (`human_confirmed: false`).
- FTR-0001: a buffering reverse proxy, if one is deployed, would reduce the impact. Server timeouts need dynamic testing.

## Rejected candidates (1)
- FTR-0003 `fortress.authz.upload-state-overwrite` (upload.go:39): rejected, high confidence. Nothing ever reads the offsets map, so overwriting an entry has no effect.

## Dependencies
OSV was not run (offline). The result is incomplete.

## Didn't run / incomplete
- No external scanners present. Gate 2 triage was skipped (non-interactive evaluation).

## Limits
These results come from an AI-assisted review, which can miss issues. A clean result is not proof of security. Mappings to standards are evidence relevant to a control, never a determination that it is met or not met.
