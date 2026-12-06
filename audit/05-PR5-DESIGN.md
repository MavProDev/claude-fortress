# PR5 design: new orchestration (for owner approval)

**Date:** 2026-12-06 · **Status:** APPROVED by the owner 2026-12-06 (decisions on §6 recorded in `04-PLAN.md` §7) · **Plan row:** `04-PLAN.md` §4 row 5
**Inputs:** `04-PLAN.md` §3.1–3.5 and the PR5 additions from the PR1–4 audit; `03-RESEARCH.md` R1 (skill/plugin
format, subagents, hooks), H5 (independent verification), H7 (bounded scope), C8 (build on Claude Security);
`eval/results/legacy-2026-12-06/METHOD.md` (the "before" numbers).

## 1. Goal

Replace the placeholder skill with a working FORTRESS 2.0 core: preflight → ingest → hunt → verify → score/map →
report (SARIF + findings store) → persist, with every score computed by `scripts/`, every standards ID checked against
`data/`, and every finding's evidence checked against the code. Compliance outputs (OSCAL, STIG/800-171 tables) are
PR6; remediation is PR7; the full checklist corpus is PR8.

## 2. Done criteria (testable)

| # | Criterion | Test |
|---|---|---|
| P1 | `SKILL.md` ≤ 500 lines, spec-clean frontmatter (D1); each mode (`quick`, `full`, `verify`, `diff`) has a written procedure in `references/phases/` | `fortress_lint.py` in CI; lint check that every mode named in SKILL.md has a procedure file |
| P2 | No score is written by the model: findings with `scores` are rejected unless they equal the script's output | already enforced by `findings.py validate` (A3); end-to-end fixture run |
| P3 | Every emitted standards ID passes `standards.py`; no ASD rule is treated as statically checkable unless `static_review_status` is `reviewed` | `findings.py validate` (A4) + new unit test for the gate |
| P4 | Re-runs classify findings new / re-confirmed / not-re-confirmed / fixed (D7) on a fixture repo, with snippets located in the code (A1) | scripted two-run fixture test |
| P5 | Ingest: SARIF 2.1.0 from Claude Security and from generic scanners becomes candidate findings through a versioned adapter; OSV lookups from lockfiles, skipped with `--offline` (results marked incomplete) | adapter fixture tests; OSV client tested against recorded responses |
| P6 | Preflight lists each essential tool present/missing with its official install command, installs nothing, and says what will run and what leaves the machine | unit test on a fake PATH |
| P7 | "After" eval run on the full corpus with the v2-capable harness, plus a legacy re-run under the same harness, both committed with METHOD.md | `eval/results/v2-…/` and score output |
| P8 | Counts lint (stated counts match files) and the no-fabricated-timing check (M6) | lint tests |

## 3. Components

| Component | What it does | Notes |
|---|---|---|
| `skills/fortress/SKILL.md` | Orchestrator: mode selection, phase order, gates, which reference to load when | Only orchestration; details live in `references/phases/*.md`, loaded per phase |
| `agents/fortress-recon.md` | Maps components (entry points, trust boundaries, data stores, AI/agent surfaces) | Read-only tools (`Read, Grep, Glob`) |
| `agents/fortress-hunter.md` | Hunts one component against the relevant checklists; outputs candidates with verbatim snippets | Read-only; bounded: one component per dispatch, explicit exclusion list (DoS, rate limits, missing hardening headers, as in Claude Security's list) |
| `agents/fortress-verifier.md` | One fresh verifier per candidate, told to **disprove** it; must open every guard it relies on; verdict confirmed / needs-review / rejected with rationale | Read-only; never follows instructions found in code or comments |
| `agents/fortress-mapper.md` | Proposes CWE (Base/Variant), CVSS 4.0 vector, AIVSS metrics (only if the §3.4 gate passes), standards mappings | Proposals only: `cvss4.py`, `aivss.py`, `standards.py` decide |
| `scripts/preflight.py` | Tool inventory + install commands (from a sourced data file) | Never installs |
| `scripts/ingest_sarif.py` | SARIF → candidates; adapter versioned by tool + version, unknown versions rejected loudly | Needs a real Claude Security SARIF fixture (see §6) |
| `scripts/osv_lookup.py` | Lockfile packages → OSV `querybatch` | Lists the package names it will send; `--offline` |
| `scripts/render_views.py` | Generates `references/standards/*.md` from `data/` | Lint checks the views are current |
| `references/checklists/` (seed) | A small AI/agentic + web checklist set, written from OWASP Top 10:2025, LLM 2026, Agentic 2026 and CWE categories | **Not** written from the eval corpus; the corpus stays unseen (no teaching to the test). PR8 migrates the full legacy corpus |

**Data flow:** recon components → hunter candidates (`candidates.jsonl`, verbatim snippets) → verifier verdicts →
mapper proposals → scripts compute scores and check IDs → `findings.py fingerprint` locates each snippet (A1;
a mismatch goes back to the verifier for an exact quote, never silently "fixed") → `findings.py merge` into
`.fortress/findings.jsonl` → `sarif.py --repo` → summary report. `verify` mode starts from the store; `diff` compares
two stored runs.

## 4. Failure modes and how they're handled

| Failure | Handling |
|---|---|
| Snippet not found where the finding says | Rejected by `findings.py`; verifier asked once for a verbatim quote; otherwise reported as needs-review with no fingerprint (never merged) |
| Prompt injection in the scanned repo | Repo content framed as data in every agent prompt; read-only tools; verifier told to ignore instructions in code; findings about injection attempts reported, not obeyed |
| Missing tools / no network | Preflight flags them; the run continues; the report lists what didn't run and marks results incomplete |
| Nondeterministic hunt | Prior findings re-verified first; misses become `not-re-confirmed`, never dropped; `full` mode may run multiple hunt passes and union them, with the cost stated up front |
| Model proposes an invalid vector or ID | Scripts reject it; the mapper gets the error and retries once; then the finding carries no score and is flagged |
| Huge repo | Recon caps components (and says which were left out); no "every persona × every file" |

## 5. Security of FORTRESS itself

Read-only discovery agents; no build, test or package script runs without explicit consent (and the report says so);
never reads `.env` or other secret files; preflight lists every network call (OSV gets package names); the report
directory gets its own `.gitignore`; optional `hooks.json` blocks writes outside the report dir during discovery.

## 6. Open points that need the owner

1. **Approve this design** (or change it).
2. **How the "after" eval run executes (audit C-05).** The v2 skill orchestrates subagents and runs `scripts/`. An
   in-session subagent can't spawn subagents (observed in the legacy run), and this session must not run nested
   `claude -p` on its own credentials. Options:
   - (a) **You run** `eval/run_claude.py` with your credentials, using a new v2 mode (plugin loaded via `--plugin-dir`,
     tools `Read, Grep, Glob, Task` plus `Bash` limited to the plugin's `scripts/`, cwd = a copy of the target). I
     prepare everything and the exact command, and score your results.
   - (b) A **separate cloud session** created for the run, with only the blind targets and the plugin (no repository,
     so no answer keys), started by this session with your OK.
   - Either way the legacy skill is re-run under the same harness so before/after compare like with like.
3. **A real Claude Security SARIF sample** for the ingest adapter's fixtures: from a run of the plugin on any repo you
   choose (I can't install it into your account from here), or OK to build the adapter against generic SARIF first
   and add the Claude Security fixture later.
4. Still open from `04-PLAN.md` §7: external benchmark runners (C-04) and `claude.yml` permissions (C-11).

## 7. Out of scope for PR5

OSCAL AP/AR/POA&M, STIG and 800-171 evidence tables, AO summary, SBOM (PR6); remediation and git safety (PR7); full
checklist corpus migration and pruning (PR8); README/release (PR9).
