# Phase 5: Evidence

Goal: turn the merged store into compliance evidence in standard formats. Scripts write every file; you never
edit them by hand. Runs after phase 8 (persist), before the report.

## Steps

0. **Close the run:** `python3 "<skill-dir>/scripts/context.py" finish .fortress/runs/<RUN_ID>/context.json`
   records the end time from the system clock; the OSCAL files and the report use it.
1. **OSCAL** (assessment plan, assessment results, POA&M; NIST OSCAL v1.2.3):

   ```
   python3 "<skill-dir>/scripts/oscal.py" --store .fortress/findings.jsonl --context .fortress/runs/<RUN_ID>/context.json --out-dir .fortress/runs/<RUN_ID>/oscal [--ssp-href URI]
   ```

   Ask the user once whether they have a system security plan to reference; pass its URI with `--ssp-href`.
   Otherwise the plan says the SSP wasn't provided. Every file is validated against NIST's schemas; report a
   validation error as a failure. If the summary says the files weren't validated (packages missing), say so.
   No POA&M is written when no finding is confirmed and open; the summary says why.
2. **Evidence tables, POA&M CSV and AO summary:**

   ```
   python3 "<skill-dir>/scripts/evidence.py" --store .fortress/findings.jsonl --context .fortress/runs/<RUN_ID>/context.json --out-dir .fortress/runs/<RUN_ID>/evidence
   ```

   Writes `poam.csv` (FedRAMP v3.0 column names; a generic tracker, not a FedRAMP POA&M), `asd-stig.md/.csv`,
   `sp800-171.md/.csv` and `ao-summary.md`.
3. **security.txt:** `python3 "<skill-dir>/scripts/securitytxt.py" check --repo .`. Report errors (missing
   Contact or Expires, a passed Expires, http contact) as part of the report. Only if the user asks, run
   `generate` with values they give you and show the suggestion; never write it into the repository.
4. **SBOM:** only with the user's consent, and only with a generator that preflight found (`syft` or
   `cdxgen`), produce CycloneDX JSON into `.fortress/runs/<RUN_ID>/sbom.cdx.json` using the command from that
   tool's documentation, then check it: `python3 "<skill-dir>/scripts/sbom.py" check .fortress/runs/<RUN_ID>/sbom.cdx.json`.
   Without a generator, write "No SBOM: no generator present" in notes.json; the lockfile inventory in
   `osv.json` is "manifest-only, incomplete". Never write an SBOM yourself.
5. **EU AI Act / CRA notes:** only when the user asks for them; follow
   `<skill-dir>/references/modules/eu-ai-act-cra.md`.

## Rules

- Evidence, never determinations: no Met / Not Met, no compliance or coverage percentage, no CMMC status or
  SPRS score, no authorization recommendation, no conformity claim.
- An ASD STIG rule appears with a status other than "not reviewed" only when a person has reviewed its
  static-review classification.

## Output
`oscal/`, `evidence/`, and optionally `sbom.cdx.json` and `evidence/eu-notes.md`.
