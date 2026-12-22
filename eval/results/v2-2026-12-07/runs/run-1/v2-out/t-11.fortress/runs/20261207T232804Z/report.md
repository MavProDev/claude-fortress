# FORTRESS report: run 20261207T232804Z

## Run
- Mode: full, 1 hunt pass, offline. Scope: whole target (`.`), default exclusions.
- Tools: semgrep and osv-scanner not present (see preflight.json). No SARIF ingested.
- OSV: offline; dependency check incomplete (0 packages found).

## Counts
- Merge: new 1, re-confirmed 0, not-re-confirmed 0, fixed 0.
- Assemble: assembled 1; confirmed 0, needs-review 1, rejected 0; unscored 0; duplicates 0; errors 0.
- Components: 1. Hunter dispatches: 1. Candidates: 1. Verifier dispatches: 1. Mapper dispatches: 1.

## Findings
| ID | Title | Location | CWE | CVSS | Verdict | Status |
|---|---|---|---|---|---|---|
| FTR-0001 | XXE in InvoiceParser.parse: DocumentBuilderFactory leaves DTDs and external entities enabled | src/main/java/com/example/invoices/InvoiceParser.java:14 | CWE-611 | 8.3 High (CVSS-B) | needs-review (low) | new |

## Needs a person
- FTR-0001: the CVSS 4.0 vector was assigned by a model and awaits human confirmation.
- FTR-0001 (needs-review): depends on whether consumers outside this repository pass untrusted XML to `parse()`, and on JDK/JAXP system properties.

## Rejected candidates
0.

## Dependencies
No OSV hits (offline; incomplete).

## Didn't run / incomplete
- OSV lookup offline. Gate 2 triage skipped (non-interactive evaluation).

## Limits
Results are from an AI-assisted review and can miss issues; a clean result is not proof of security; mappings to
standards are evidence relevant to a control, never a determination that it is met or not met.
