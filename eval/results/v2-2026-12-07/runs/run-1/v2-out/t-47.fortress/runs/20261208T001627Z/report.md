# FORTRESS report — run 20261208T001627Z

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
| FTR-0001 | Zip slip in import_zip: member filename joined into output path without containment check | importer.py:19-22 | CWE-22 | 6.1 Medium | confirmed (low) | new |
| FTR-0002 | Unbounded decompression of ZIP members (zip bomb) in import_zip | importer.py:21-22 | CWE-409 | 7.0 High | needs-review (low) | new |

## Needs a person
- FTR-0001 and FTR-0002: the model assigned the CVSS vectors (`human_confirmed: false`).
- Both depend on reachability. The repository has no caller of `import_zip`, so whether untrusted users supply archives is unproven.
- standards.py warned that CWE-22 is "Allowed-with-Review".
- Note: the zip bomb (7.0) scores higher than the zip slip (6.1) under these model-assigned vectors. A person should check whether that ordering reflects the real risk.

## Rejected candidates
None.

## Dependencies
OSV was not run (offline). The result is incomplete.

## Didn't run / incomplete
- No external scanners present. Gate 2 triage was skipped (non-interactive evaluation).

## Limits
These results come from an AI-assisted review, which can miss issues. A clean result is not proof of security. Mappings to standards are evidence relevant to a control, never a determination that it is met or not met.
