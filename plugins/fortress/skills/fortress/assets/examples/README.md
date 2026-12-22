# Example outputs

What one FORTRESS run produces, from the small example app in the repository's
`tools/tests/fixtures/example-app/` (not the evaluation corpus). Regenerate with `python3 tools/make_examples.py`;
CI fails if these files are out of date.

| File | What it is |
|---|---|
| `findings.jsonl` | the findings store: 2 confirmed, 1 needs-review, 1 rejected |
| `results.sarif` | SARIF 2.1.0 for GitHub code scanning |
| `report.md` | the findings report |
| `oscal/` | OSCAL v1.2.3 assessment plan, assessment results and POA&M |
| `evidence/poam.csv` | POA&M rows with the FedRAMP template v3.0 column names (a generic tracker) |
| `evidence/sp800-171.md` | SP 800-171 Rev 2 evidence table |
| `evidence/ao-summary.md` | evidence summary for an Authorizing Official |

The ASD STIG table is left out of the examples: every rule is "not reviewed" until a person confirms its
static-review classification, so the example would only repeat the rule list.
