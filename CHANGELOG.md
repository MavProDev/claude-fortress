# Changelog

FORTRESS follows [Semantic Versioning](https://semver.org/).

## 2.0.0 — 2026-12-22

A rebuild as a Claude Code plugin. The plan, audit and decisions are in `audit/`; measured results are in
`eval/results/`.

### Added
- Plugin and marketplace packaging (`/plugin marketplace add MavProDev/claude-fortress`, then
  `/plugin install fortress@fortress`); the skill runs as `/fortress:fortress`.
- Pipeline with separate read-only subagents: recon, hunter, verifier (tries to disprove each candidate), mapper,
  and a patch reviewer for opt-in fixes.
- Modes `quick`, `full`, `verify` and `diff`, each with a written procedure, and `--offline`.
- Scripts that decide what the model must not: CVSS 4.0 (via the `cvss` library) and AIVSS v1.0-RC scores,
  fingerprints, finding IDs, standards-ID checks.
- Pinned standards data pack (CWE, OWASP, NIST SP 800-53, 800-171A, SSDF, ASD STIG, CCI, MITRE ATT&CK and ATLAS) with
  source URL, fetch date and sha256 per file, and a refresh script.
- Findings store with stable fingerprints: re-runs classify findings as new, re-confirmed, not-re-confirmed or
  fixed.
- Ingestion of SARIF from Claude Security and other scanners, and OSV lookups from lockfiles.
- Outputs: SARIF 2.1.0, NIST OSCAL v1.2.3 assessment plan, results and POA&M (schema-validated), a POA&M CSV, ASD
  STIG and SP 800-171 evidence tables, an authorizing-official summary, a report, security.txt and SBOM checks.
- Opt-in remediation through `gitsafe.py`: one reviewed commit per finding on a new local branch; never resets,
  stashes, cleans or pushes.
- 18 hunting checklists migrated from the legacy persona library, a dynamic-testing appendix, and a ledger of where
  each of the 446 legacy personas went.
- Evaluation harness with a seeded corpus, blind cloud runs and a scorer; CI lint for skill format, volatile facts,
  standards IDs, stated counts and invented timings.

### Changed
- Findings are evidence, not determinations: no "compliant", no coverage percentages, no authorization
  recommendation.
- No volatile facts (CVE tables, model names, dated incidents, statistics) in the skill; advisories come from live
  OSV lookups.

### Removed
- The single 5,000-line `SKILL.md` as the installed skill. It stays at the repository root and at the `v1-legacy`
  tag for existing installs.

## 1.x

The single-file skill. Available at the `v1-legacy` tag.
