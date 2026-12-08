# FORTRESS report — run 20261208T000419Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: no external scanners present (preflight.json). No SARIF was ingested.
- OSV: did not run (offline). The dependency result is **incomplete**: 0 packages.
- Subagents: general-purpose subagents running the plugin agent text (1 recon, 1 hunter, 1 verifier, 0 mappers).

## Counts
- Assemble: assembled 1; confirmed 0, needs-review 0, rejected 1; unscored 0; duplicates 0; errors 0.
- Merge: new 1 (a rejected record, kept for the history), re-confirmed 0, not-re-confirmed 0, fixed 0.

## Findings
No confirmed or needs-review findings. SARIF has 0 results.

## Needs a person
Nothing.

## Rejected candidates (1)
- FTR-0001 `fortress.parsing.unbounded-bigdecimal-total` (InvoiceParser.java:22-23): rejected, medium confidence. Nothing in the repository does anything costly with the BigDecimal. Any amplification would happen in caller code outside the repository, so the parser gives an attacker no new power.

## Dependencies
OSV was not run (offline). The result is incomplete.

## Didn't run / incomplete
- No external scanners present. Gate 2 triage was skipped (non-interactive evaluation).

## Limits
These results come from an AI-assisted review, which can miss issues. A clean result is not proof of security. Mappings to standards are evidence relevant to a control, never a determination that it is met or not met.
