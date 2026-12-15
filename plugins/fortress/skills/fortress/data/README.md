# Standards data pack

Every `*.json` file in this folder (except `_schema/`) is a pinned, machine-readable copy of
one published source. FORTRESS only emits standards IDs that exist in these files.

## Provenance block (required)

Each file has a top-level `provenance` object, checked by `tools/fortress_lint.py` (code `PROVENANCE`)
and described by [`_schema/provenance.schema.json`](_schema/provenance.schema.json):

| Field | Meaning |
|---|---|
| `source_url` | `https://` URL of the exact artifact downloaded |
| `source_title` | Publisher's title of the source |
| `version` | Publisher's version or release label (e.g. `5.0`, `V6R5`) |
| `fetched` | Date downloaded, `YYYY-MM-DD` |
| `sha256` | SHA-256 of the downloaded artifact (not of this file) |
| `license` | Licence or terms of use of the source |
| `refresh_days` | Expected refresh cadence; CI warns (`STALE`) when exceeded |
| `generator` | Command that regenerates this file, e.g. `scripts/refresh_data.py cwe` |

For most files, anyone can re-download `source_url`, check the hash, and rerun `generator` to reproduce
the file (URLs are pinned to versioned files or commits). Exceptions (audit B-6):

- The three genai.owasp.org pages (`owasp_llm_*`, `owasp_agentic`) are HTML whose bytes change with page
  chrome, so `sha256` won't match a fresh download. `content_sha256` hashes the extracted list
  (canonical JSON) and does reproduce.
- `aivss_tables.json`: `sha256` is of the owner-supplied PDF export of a live Google Doc. It identifies
  the copy that was reviewed; the Doc can change and can't be re-exported by this tooling.
- `sources/asd_summaries.json` is authored, not downloaded: its `sha256` is of the STIG zip the
  summaries were drafted from (`sha256_of` says so).
- A cached download records its own download date in `fetched`, not the date of the refresh run.

## Contents

| File | Source | Version | Fetched | Refresh (days) |
|---|---|---|---|---|
| `aivss_tables.json` | OWASP AIVSS v1.0 (Release Candidate), PDF export supplied by the project owner | 1.0-RC | 2026-12-06 | 31 |
| `asd_stig.json` | DISA Application Security and Development STIG | V6R5 | 2026-12-06 | 120 |
| `atlas.json` | MITRE ATLAS | 2026.11 | 2026-12-06 | 45 |
| `attack.json` | MITRE ATT&CK Enterprise (techniques only) | 20.1 | 2026-12-06 | 200 |
| `cci.json` | DISA Control Correlation Identifier (CCI) List | 2025-01-23 | 2026-12-06 | 365 |
| `cwe.json` | CWE List (XML) | 5.0 | 2026-12-06 | 120 |
| `cwe_top25.json` | 2025 CWE Top 25 Most Dangerous Software Weaknesses | 2025 | 2026-12-06 | 400 |
| `owasp_agentic.json` | OWASP Top 10 for Agentic Applications for 2026 | 2026 | 2026-12-06 | 400 |
| `owasp_api.json` | OWASP API Security Top 10 2023 | 2023 | 2026-12-06 | 400 |
| `owasp_llm_2025.json` | OWASP Top 10 for LLM Applications 2025 | 2025 | 2026-12-06 | 400 |
| `owasp_llm_2026.json` | OWASP Top 10 for LLM Applications 2026 | 2026 | 2026-12-06 | 400 |
| `owasp_top10.json` | OWASP Top 10:2025 | 2025 | 2026-12-06 | 400 |
| `sp800_171.json` | NIST SP 800-171 Rev 2 (NIST CPRT export) | Revision 2 | 2026-12-06 | 365 |
| `sp800_171a.json` | NIST SP 800-171A assessment objectives (NIST CPRT export) | 1.0.0 | 2026-12-06 | 365 |
| `sp800_53.json` | NIST SP 800-53 Rev 5 controls and SP 800-53A assessment objectives (OSCAL) | 5.2.0 | 2026-12-06 | 365 |
| `ssdf.json` | NIST SP 800-218 SSDF Version 1.1 (NIST CPRT export) | 1.1 | 2026-12-06 | 365 |
| `sources/asd_summaries.json` | FORTRESS-authored summaries of DISA ASD STIG rules (not DISA text) | V6R5 | 2026-12-06 | 120 |

## Rules the data encodes

- **CWE**: map only to `weakness` entries. CWE 5.0 renamed Categories to *Groupings*; every Grouping and View is
  marked `Prohibited` for mapping by CWE itself. `standards.py` turns CWE's own `Mapping_Notes/Usage` into
  ok / warn (Allowed-with-Review, Discouraged) / error (Prohibited).
- **ASD STIG**: CAT comes from DISA's per-rule severity, never from CVSS. The XCCDF stores severity as
  high / medium / low; mapping those to CAT I / II / III is the standard STIG convention (the counts
  match: 34 / 230 / 22), but no document in the V6R5 package states the mapping itself (audit B-12). Controls come from DISA's CCI list
  (`standards.stig_controls`). 33 distinct CCIs (referenced by 34 rules) have no Rev 5 reference there and are reported as unmapped.
- **ASD summaries and `static_review`** are FORTRESS's own AI-drafted wording and proposals (`status: proposed`).
  A human must review them before FORTRESS treats a rule as checkable from source code. `standards.py`
  prefixes every summary with "[FORTRESS summary, proposed; not DISA text]" and returns the author and
  review status with it (audit B-2).
- **ATLAS**: sub-technique parents and technique tactics come from the v6 `specializes` and `achieves`
  relationships (audit B-1).
- **SP 800-171 Rev 2** is withdrawn by NIST but incorporated by reference in 32 CFR 170 (CMMC).
- **SSDF 1.2** is a draft and isn't included.

## Refresh

```bash
python3 scripts/refresh_data.py all --cache /tmp/fortress-dl
```
Parsers fail loudly when a source changes shape. Version bumps (CWE, ATLAS, ATT&CK, STIG) are deliberate edits
to the pinned URL in `refresh_data.py`.
