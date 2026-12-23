# FORTRESS

AI-assisted security review for Claude Code that records every result as evidence a person can check: the exact code
it rests on, an independent verdict, scores computed by published algorithms, and standards IDs that exist in a pinned
data pack.

## Measured results

From the blind evaluation in [`eval/results/v2-2026-12-07/METHOD.md`](eval/results/v2-2026-12-07/METHOD.md): 25 seeded
weaknesses in small apps (Python, JavaScript/TypeScript, Go, Java, AI-agent code), each with a patched copy, plus
decoys. Both versions ran under one harness, in sessions that held no copy of the corpus or answer key.

| | FORTRESS 1 (legacy) | FORTRESS 2.0 |
|---|---|---|
| Seeded weaknesses found, correct CWE | 25 / 25 | 25 / 25 |
| Precision (true positives ÷ all adjudicated findings) | 1.000 | 0.963 (one low-confidence decoy hit) |
| Fixed code re-reported | 0 / 24 | 0 / 24 |
| Measured session usage, all 49 targets | 1× | about 5.8× |

What that means:

- **Detection is the same.** Both found everything; this corpus is too easy to separate them. A harder corpus is the
  next investment.
- **2.0 costs more.** It runs separate recon, hunter, verifier and mapper subagents for every component and
  candidate.
- **What 2.0 adds is evidence quality**, which the scorer doesn't measure: every finding quotes code that a script
  checks is at the stated line; a separate subagent tries to disprove it; CVSS 4.0 and AIVSS scores are computed by
  scripts, never written by the model; every CWE, OWASP, NIST and STIG ID is checked against a pinned data pack; and
  a findings store tells new, re-confirmed, not-re-confirmed and fixed findings apart across runs. All 49 stores
  from the evaluation passed validation with scores and fingerprints recomputed.
- Counting only findings the verifier marked `confirmed`: 22 / 25 found, precision 1.000.
- The checklist rewrite in 2.0 was re-checked on the 10 hardest targets
  ([`eval/results/v2-mini-2026-12-22/METHOD.md`](eval/results/v2-mini-2026-12-22/METHOD.md)): no change in what was
  found, no fixed code re-reported.

A clean result is not proof that code is secure, and FORTRESS never says it is.

## Install

FORTRESS 2.0 is a Claude Code plugin. In a Claude Code session:

```
/plugin marketplace add MavProDev/claude-fortress
/plugin install fortress@fortress
```

Or from your shell:

```bash
claude plugin marketplace add MavProDev/claude-fortress
claude plugin install fortress@fortress
```

**Requirements:** Python 3.9 or later and the `cvss` package (`pip install cvss`); preflight checks both. FORTRESS also
uses these when they are installed, and tells you which are missing: Semgrep, OSV-Scanner, Gitleaks and TruffleHog
(their SARIF is ingested), and Syft or cdxgen (to generate an SBOM, only with your consent).

`npx claudesuite install fortress` (ClaudeSuite CLI 1.4.0 or later) prints the install commands above, and tells you to remove an
older single-file FORTRESS if it finds one.

**FORTRESS 1** (the single-file skill) stays available: the root [`SKILL.md`](SKILL.md) and the `v1-legacy` tag.

## Usage

Ask Claude Code for a security review, or run `/fortress:fortress` (plugin skills are named `plugin:skill`).

| Mode | Use for |
|---|---|
| `quick` | a diff or a few named paths |
| `full` | the whole repository |
| `verify` | re-checking stored findings, no new hunt |
| `diff` | comparing two stored runs, no scan |

Add `--offline` to skip the OSV dependency lookup; the report then marks dependency results incomplete.

FORTRESS must run from the top level of a session, because it dispatches its own subagents.

## How it works

| Phase | What happens |
|---|---|
| 0 Preflight | tool inventory, what leaves the machine, scope; you agree before anything runs |
| 1 Ingest | SARIF from Claude Security and other scanners; OSV advisories for lockfile packages |
| 2 Hunt | recon maps components; one hunter per component works through the matching [checklists](plugins/fortress/skills/fortress/references/checklists/README.md) |
| 3 Verify | a separate verifier tries to disprove every candidate |
| 4 Score and map | scripts compute CVSS 4.0 and AIVSS; IDs are checked against the data pack |
| 8 Persist | merge into `.fortress/findings.jsonl` with stable fingerprints |
| 5 Evidence | OSCAL, POA&M CSV, STIG and SP 800-171 tables, AO summary |
| 6 Report | SARIF and a report; you approve, reject or defer each finding |
| 7 Remediate (opt-in) | reviewed fixes, one commit per finding on a new local branch |

**What it touches.** Review is read-only: FORTRESS writes only under `.fortress/`. It never opens `.env` files or
private keys and never repeats a secret value. The only outbound call is the OSV lookup, which sends package name,
ecosystem and version, never code. Fixes happen only if you ask, after a separate consent step, through a script
that commits only the patched files, never resets, stashes, cleans or pushes, and refuses anything outside a new
`fortress/` branch.

## Outputs

In `.fortress/runs/<RUN_ID>/`:

- `results.sarif` (SARIF 2.1.0, for GitHub code scanning) and `report.md`
- `oscal/`: NIST OSCAL v1.2.3 assessment plan, assessment results and POA&M, validated against NIST's schemas
- `evidence/`: POA&M CSV, ASD STIG and SP 800-171 evidence tables, an authorizing-official summary
- the findings store `.fortress/findings.jsonl`, shared across runs

See [`assets/examples/`](plugins/fortress/skills/fortress/assets/examples/README.md) for a complete set generated from
a small example app. These are **evidence, not compliance determinations**: FORTRESS never says a control is met, never
gives a coverage percentage, and treats an ASD STIG rule as statically reviewable only after a person has confirmed
it.

## Standards data

Every standards ID comes from a pinned, versioned data pack in
[`plugins/fortress/skills/fortress/data/`](plugins/fortress/skills/fortress/data/) (CWE, OWASP lists, NIST SP 800-53
and 800-171A, SSDF, ASD STIG, CCI, MITRE ATT&CK and ATLAS), each file with its source URL, fetch date and sha256.

## Development

```bash
python -m pip install --require-hashes -r tools/requirements-ci.txt
python -m unittest discover -s tools/tests
python tools/fortress_lint.py
```

The plan and audit trail behind 2.0 are in [`audit/`](audit/), and the evaluation harness in [`eval/`](eval/).

## Part of ClaudeSuite

FORTRESS is part of [ClaudeSuite](https://claudesuite.xyz), a collection of open-source Claude Code skills.

## License

MIT
