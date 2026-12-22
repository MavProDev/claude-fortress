# FORTRESS — Phase 3 Upgrade Plan (for owner approval)

**Date:** 2026-12-06 · **Inputs:** `01-PHASE1-AUDIT.md` (findings), `03-RESEARCH.md` (gap matrix, verified sources), owner decisions C1–C9 (`02-LIMITATIONS-AND-VERIFY.md` §C).
**Status:** APPROVED by the owner on 2026-12-06. Phase 4 rollout follows section 4.

---

## 1. Goal

Rebuild FORTRESS into a **compliance-evidence layer for AI-assisted security review**, aimed at compliance-minded orgs (C1). It builds on Anthropic's Claude Security plugin and standard scanners (C8), adds its own AI/agentic-focused hunt, verifies every finding independently, computes every score with real code, and emits **legitimate, verifiable** compliance artifacts (C2) in standard formats, with results measured on a benchmark rather than claimed (C3).

One-line pitch for the new README: *"Every FORTRESS output is either computed by a published algorithm or traceable to a published ID, and every claim about detection is measured."*

## 2. "Done" criteria for the whole overhaul (testable)

| # | Criterion | How it's tested |
|---|---|---|
| D1 | `SKILL.md` ≤ 500 lines; `description` ≤ 1,024 chars; frontmatter passes the Agent Skills spec | CI lint job |
| D2 | No hardcoded volatile facts (CVE rows, model dates, prices, vendor stats) | CI grep denylist + review |
| D3 | All CVSS 4.0 and AIVSS scores come from scripts, never the model | Unit tests reproduce FIRST examples and all 10 AIVSS v1.0-RC fixtures (already passing in `evidence/scripts/aivss_check.py`) |
| D4 | Every standards ID FORTRESS emits exists in a pinned, versioned data file with source URL + fetch date + hash | CI lint over `data/` and over example outputs |
| D5 | OSCAL outputs validate against NIST OSCAL v1.2.3 schemas; SARIF validates against 2.1.0 and includes every property GitHub marks required | CI schema validation on fixture runs |
| D6 | An evaluation harness reports recall, false-positive rate and cost on a seeded corpus; README numbers come only from it | `eval/` run output committed with each release |
| D7 | Re-running on the same repo classifies findings as re-confirmed / new / not re-confirmed / fixed via stable fingerprints | Fixture repo test (two runs with a scripted code change between them) |
| D8 | The remediation phase never commits untracked files, never `reset --hard`s, never touches stash without consent | Scripted git-safety test on a fixture repo |

## 3. Architecture

### 3.1 Distribution (C5)
The repo becomes a **plugin marketplace** that also contains a portable skill:

```
.claude-plugin/marketplace.json          # /plugin marketplace add MavProDev/claude-fortress
plugins/fortress/
  .claude-plugin/plugin.json             # name, version (semver), description
  skills/fortress/
    SKILL.md                             # ≤500 lines: orchestration only; spec-clean frontmatter
    references/
      checklists/*.md                    # persona corpus, regrouped by domain (loaded on demand)
      standards/*.md                     # human-readable views generated from data/
      phases/*.md                        # detailed per-phase procedures, loaded when that phase runs
    scripts/                             # deterministic Python (3.9+, stdlib + `cvss`)
    data/                                # pinned machine-readable standards (see 3.4)
    assets/                              # report + OSCAL templates
  agents/                                # fortress-recon, -hunter, -verifier, -mapper, -patch-reviewer
  hooks/hooks.json                       # (optional) e.g. block writes outside the report dir during discovery
eval/                                    # benchmark harness + seeded corpus (not shipped in the plugin)
```

`npx claudesuite install fortress` keeps working: ClaudeSuite installs the plugin (or copies the skill folder for non-plugin users). The ClaudeSuite repo and site update is Phase 5.

### 3.2 Pipeline

| Phase | What happens | Key design points (finding IDs) |
|---|---|---|
| **0 Preflight** | Inventory, scope classification, consent; **tool check**: list essentials (Claude Security plugin, semgrep, osv-scanner, gitleaks/trufflehog, syft/cdxgen, Python `cvss`) as present/missing with official install commands; load prior findings store | C4 decision; never auto-install; state what will run and what it can reach (e.g. OSV gets package names) |
| **1 Ingest** | Import results: Claude Security `.jsonl`/`.sarif` if present, scanner SARIF, OSV/GHSA/KEV live lookups from lockfiles | Replaces the hardcoded CVE table (H4); C8 |
| **2 Hunt** | FORTRESS's own scan, scoped by component: AI/agentic checklists, compliance-oriented checks (static-checkable ASD rules), plus anything not covered by ingested tools | Fixes C2/H7: bounded dispatch per component, runtime-only items go to a "needs dynamic testing" appendix, explicit exclusions list |
| **3 Verify** | One fresh-context verifier per finding, told to **disprove** it; must open every sanitizer/guard it relies on; verdicts confirmed / needs-review / rejected (no silent deletes); confidence capped by what verification earned | H5; sources in `03-RESEARCH.md` R9 |
| **4 Score & map** | Model proposes CVSS vector, CWE (Base/Variant, mapping label checked), AIVSS metrics (only if the §3.4 applicability gate passes); scripts compute scores; **human confirms model-assigned values** (AIVSS v1.0-RC §9.2) and the report records that a model assigned them | C6, H3 |
| **5 Evidence** | Map verified findings to: 800-53 Rev 5 control + 800-53A objective; SSDF 1.1 practice; SP 800-171 R2 requirement + 171A objective ("evidence relevant to", never Met/Not Met); ASD STIG V6R5 rule with DISA's own CAT and CCIs; OWASP (edition-pinned); ATLAS/ATT&CK optional (default N/A) | H1, H2, H3; C2 |
| **6 Report** | Emit artifacts (3.3); **Gate 2**: approve / reject / defer each finding | Keeps the original safety posture |
| **7 Remediate** (opt-in) | Patch proposals reviewed by a separate agent; applied only on a new branch after approval, one commit per fix; build/test run only with explicit consent (untrusted code) | C5 git bug, M4 |
| **8 Persist** | `.fortress/findings.jsonl` with `fortressFinding/v1` fingerprints; next run re-verifies prior findings first | C3, H8; quick mode writes it too |

**Modes:** `quick` (diff or small scope, ingest + verify + score), `full` (everything), `verify` (re-check stored findings only), `diff` (compare two stored runs, no new scan). Each gets a written procedure (C4 finding). C6 "cost no object" means `full` may run multiple hunt passes and union them (nondeterminism mitigation), but it states the expected cost up front.

### 3.3 Outputs (C2: legitimate and verifiable)

| Artifact | Format | What makes it legitimate |
|---|---|---|
| Findings report | Markdown/HTML rendered from the data | Every number links to its computation; nondeterminism and limitations stated |
| SARIF | 2.1.0, GitHub-ready | Required props, `security-severity` from computed CVSS, rules per finding type, FORTRESS fingerprint key |
| OSCAL Assessment Plan + Assessment Results | NIST OSCAL v1.2.3 JSON | Findings as observations (method EXAMINE; TEST only for executed checks), cited by real control/objective IDs; schema-validated |
| OSCAL POA&M (+ optional CSV) | OSCAL v1.2.3 + FedRAMP v3.0 column names | Generic POA&M, never branded "FedRAMP"; never sets Risk Adjustment / False Positive |
| ASD STIG evidence table | Markdown + CSV | Rule IDs + DISA's CAT + CCIs; statuses "evidence of issue / no issue observed / not reviewed"; no coverage % |
| SP 800-171 R2 evidence table | Markdown + CSV | Requirement + objective IDs; "evidence relevant to"; states it isn't a CMMC assessment |
| Evidence summary for the Authorizing Official | Markdown | Replaces the AUTHORIZE snapshot; no authorization language |
| SBOM | CycloneDX 1.7 via cdxgen/syft | Never hand-written; flagged "manifest-only, incomplete" if no generator |
| `security.txt` / `SECURITY.md` suggestions | RFC 9116 | Required fields validated |
| EU AI Act / CRA notes (optional module) | Markdown | Only after an explicit high-risk classification question; dates per Reg. 2026/1744 |

### 3.4 Standards data pack (`data/`)
One file per source, each with `source_url`, `version`, `fetched`, `sha256`, and a `scripts/refresh_data.py` target:
CWE 5.0 (with mapping-usage labels) · CWE Top 25 2025 · OWASP Top 10:2025, LLM 2026 (+2025), Agentic 2026, API 2023 · ATLAS 2026.11 · ATT&CK v20.1 (subset) · NIST 800-53 Rev 5.2.0 + 800-53A objectives (from NIST OSCAL) · SSDF 1.1 (1.2 is still an Initial Public Draft and is deliberately not included; see §7) · SP 800-171 R2 + 171A objectives · ASD STIG V6R5 index (IDs, CAT, CCIs, FORTRESS one-line summaries; C9, a session decision covered by the owner's plan approval) · CCI → 800-53 map · AIVSS v1.0-RC Tables 5/6.
CI fails if an emitted ID isn't in `data/`, and warns when a source is older than its expected refresh cadence.

### 3.5 Security of FORTRESS itself
- **Prompt injection from the scanned repo:** all repo content is treated as data; agent prompts say so; the verifier never follows instructions found in code or comments; discovery agents get read-only tools.
- **Untrusted code execution:** builds, tests and package scripts run only with explicit consent, and the report says they ran.
- **Network:** live lookups are listed in preflight; an `--offline` flag skips them and marks the results incomplete.
- **Secrets:** never read `.env` or other secret files (kept from today); report dir gets its own `.gitignore`.

## 4. Rollout: reviewable PRs (Phase 4)

| PR | Content | Done when |
|---|---|---|
| **1. Skeleton + CI** | Marketplace/plugin layout, `plugin.json`, lint job (D1, D2, links, counts), data-provenance format; legacy `SKILL.md` tagged `v1-legacy` in git | CI green on the empty skeleton; legacy reachable via tag |
| **2. Deterministic core** | `scripts/`: CVSS 4.0 wrapper (`cvss` ≥3.6), AIVSS v1.0-RC calculator, fingerprinting, SARIF writer, findings store; unit tests | D3 tests pass (FIRST examples + 10/10 AIVSS fixtures); SARIF validates (D5) |
| **3. Standards data pack** | `data/` + refresh scripts + ID lint | D4 lint passes; every table regenerable from source |
| **4. Evaluation harness** | `eval/`: seeded vulnerable/patched corpus (several languages, incl. AI/agentic cases), runners for CWE-Bench-Java and the OpenSSF CVE Benchmark; **baseline run of legacy FORTRESS** | Produces recall / FP / cost numbers for the legacy skill ("before") |
| **5. New orchestration** | New `SKILL.md` (≤500 lines), `references/phases/*`, subagents, preflight tool check, ingestion of Claude Security / scanner SARIF, verifier, findings store **Added after the PR1–4 audit (C-05, C-10, C-15, C-19, H6, C4, M6):** before any PR5 code, settle the v2-capable eval harness (sandboxed target copy, Bash limited to `scripts/`, subagents allowed, findings read from the store) and re-run the legacy baseline under the same permissions so before/after compare like with like; the four modes (`quick`/`full`/`verify`/`diff`) each with a written procedure; OSV/GHSA/KEV live lookups from lockfiles (the H4 replacement) with `--offline`; `references/standards/*.md` generated from `data/`; prompt-injection posture for agents (§3.5) and optional `hooks.json`; what replaces the legacy Section 14 grep heuristics (H6) and how it is tested; counts lint (stated counts match files); a check that no timing/duration is fabricated (M6); `static_review_status` gate: no ASD rule is treated as statically checkable unless `reviewed`, with a test. | D1, D7 pass; eval run shows "after" numbers |
| **6. Compliance outputs** | OSCAL AP/AR/POA&M, ASD and 800-171 evidence tables, AO evidence summary, POA&M CSV, security.txt **Added (C-10, H2, M5):** Markdown/HTML findings report rendered from the data; SBOM via cdxgen/syft (never hand-written, "manifest-only, incomplete" without a generator); report dir `.gitignore`; optional EU AI Act / CRA notes module; example outputs committed under `assets/examples/` so the `STD_ID` lint checks real emitted IDs (C-14); no coverage percentages anywhere. | D5 OSCAL validation passes on fixture runs |
| **7. Remediation + git safety** | Rewritten Phase 7, patch-review agent, integration check | D8 passes |
| **8. Checklist corpus** | Persona library → `references/checklists/`, pruned (runtime-only → dynamic-testing appendix; volatile facts deleted; counter-proofs fixed, e.g. Next.js CSRF) **Added (H6, C-02):** the D2 lint is necessary but not sufficient; a human review checklist of the pruned corpus for volatile facts is part of done. | D2 passes; eval doesn't regress |
| **9. Docs + release** | README rewrite led by measured results, CHANGELOG, semver `2.0.0`, install docs (plugin + ClaudeSuite) **Added (C-03, C-06, L2):** the root `SKILL.md` stays self-contained (legacy, or a pointer to the plugin) so existing installs keep working. A `v1-legacy` tag marks the last v1 commit before 2.0 merges to `master`. **Changed 2026-12-22 (owner):** the "no pushes to master" rule and the "ClaudeSuite release before merging to master" ordering are dropped; master merges go through a PR once PR6–PR9 are done, and the ClaudeSuite update follows. | Owner review |

Then **Phase 5:** ClaudeSuite CLI + claudesuite.xyz update (separate repo).

Each PR runs the eval harness from PR 4 onward, so every change shows its effect on recall and false positives.

## 5. Out of scope
Dynamic testing / DAST; issuing compliance determinations (Met/Not Met, SPRS scores, CMMC status, ATO recommendations); a hosted service; replacing Claude Security or scanners; human calibration of AIVSS tables (OWASP's job; FORTRESS uses baseline Table 6 and names any domain profile).

## 6. Risks and how the plan handles them
| Risk | Mitigation |
|---|---|
| Claude Security plugin changes its output format | Ingestion goes through a versioned adapter with fixture tests; FORTRESS works standalone without it |
| AIVSS v1.0 final differs from the RC | Calculator isolated in one script with fixture tests; a monthly AIVSS watch already exists |
| Benchmark shows low recall | That's the point of measuring: numbers get published honestly, and PRs 5/8 iterate against them |
| Standards drift (CWE, ATLAS, STIG releases) | Data pack with refresh scripts and staleness warnings in CI |
| OSCAL complexity | Start with the minimum valid AP/AR/POA&M; validate in CI; extend later |

## 7. Decisions taken in this plan (no owner input needed; flag if you disagree)

*Decisions added while fixing the PR1–4 audit (2026-12-06):*
- **SARIF regions (C-01):** GitHub's SARIF page (re-checked 2026-12-06) marks `startColumn`, `endLine` and `endColumn` Required. FORTRESS writes whole-line regions with real columns read from the file and says in the run's properties that columns aren't narrowed to the expression.
- **`security-severity` 9.0 (C-21):** the computed CVSS score is written unchanged. GitHub maps "over 9.0" to critical, so a 9.0 may display as high there; each result also carries FIRST's band.
- **Re-run status for moved files (A1):** a prior finding whose file is gone is `fixed` only if its snippet appears nowhere else in the repo; otherwise `not-re-confirmed`.
- **SSDF 1.2 (C-16):** not included while it is an Initial Public Draft (csrc page checked 2026-12-06); revisit when final.
- **CI pins (C-17, C-22, A19):** `actions/checkout` v7.0.1 by SHA (v7's only breaking change concerns `pull_request_target`/`workflow_run`, which we don't use); `cvss>=3.6,<4`; CI installs a hash-locked `tools/requirements-ci.txt`.
- **Skill name reserved words (A26):** matched as substrings (the conservative reading of "no reserved words").
- **STIG CAT (B-12):** XCCDF high/medium/low → CAT I/II/III is documented as the STIG convention, not as a cited DISA mapping.

*Decisions taken while building PR5 (2026-12-06; low-risk calls, flag if you disagree):*
- **`quick` mode hunts its scope.** The plan lists quick as "ingest + verify + score". Without a hunt, a repo with no
  scanner output would get no new findings, so quick runs one hunter over the named paths or diff (no recon). The
  user must name the scope; FORTRESS doesn't pick one.
- **OSV hits are reported, not stored.** OSV doesn't give a CVSS 4.0 vector FORTRESS can check, so dependency
  advisories get their own report section (with osv.dev links) and stay out of `.fortress/findings.jsonl` for now.
  Revisit with the SBOM work in PR6.
- **`.fortress/.gitignore` is `*`** (written on the first run if absent): findings quote code and may quote secrets.
  The user can choose to commit the store.
- **`allowed-tools: Read Grep Glob`** only. A Bash pre-approval for the scripts is left out until its rule matching
  is tested in a real session (`allowed-tools` only pre-approves; it doesn't restrict).
- **Persist before report.** SARIF and the report are built from the merged store, so phase 8 runs before phase 6.
- **Run IDs come from `date -u`** (M6), and each run keeps a snapshot of the merged store (`store.jsonl`) so `diff`
  mode compares runs by fingerprint with `findings.py diff`.
- **Same issue under two rule IDs isn't merged.** Hunters name rules freely, so repeat passes can report one weakness
  under two `rule_id`s; dedupe is by fingerprint only (no judgment calls). Noted as a known limit.
- **TIMING lint covers seconds to hours** in shipped Markdown, not days (review cadences, deadlines); generated
  standards views are exempt because they quote requirement values.

*Decisions taken while building PR6 (2026-12-16; low-risk calls, flag if you disagree):*
- **OSCAL holds observations, never OSCAL `findings`.** An OSCAL finding needs a target status of satisfied /
  not-satisfied, which is an assessor's determination. Each confirmed or needs-review finding is an observation
  (method EXAMINE); the POA&M holds confirmed findings only.
- **The assessment plan's required `import-ssp`** points to a back-matter resource saying the SSP wasn't provided,
  unless the user gives `--ssp-href`. FORTRESS never invents an SSP.
- **Reviewed controls** are SA-11 (a source review is evidence relevant to developer testing) plus the 800-53
  controls the findings map to.
- **OSCAL validation** uses NIST's v1.2.3 JSON schemas with `jsonschema` plus `regex` (the schemas' `\p{L}` token
  pattern breaks Python's `re`); `regex` joins `tools/requirements.txt`, pinned to releases older than two weeks.
  OSCAL metaschema "allowed values" need `oscal-cli` (Java) and aren't checked; FORTRESS writes only fixed values there.
- **POA&M CSV** fills only what FORTRESS knows; organizational fields stay blank; Risk Adjustment and False
  Positive are always "No".
- **Report is Markdown only** (`scripts/report.py`), rendered from data; HTML is left out (a Markdown file renders
  on GitHub and in editors, and an HTML renderer would add an escaping surface for little gain).
- **Examples come from a separate fixture app**, not the eval corpus, so the shipped plugin carries no hints about
  the blind benchmark.
- **Data-pack fix found in PR6:** NIST's CPRT export had trailing spaces on three SP 800-171A IDs, so
  `standards.check` rejected `3.1.1[b]`, `3.1.16[a]` and `3.1.17[a]`. The parser now strips and format-checks IDs;
  `sp800_171a.json` was regenerated (same source sha256). Tests that lint the real pack use the pack's newest
  fetch date as "today" instead of a fixed date.

*Owner decisions, 2026-12-06 (answered in session):*
- **PR5 design (`05-PR5-DESIGN.md`): approved as-is.**
- **External benchmarks (C-04): build the CWE-Bench-Java and OpenSSF CVE Benchmark runners before PR5** (a PR4 follow-up on `fortress-v2/pr4-eval`), with a legacy baseline on them.
- **PR5 "after" eval run (C-05): a separate cloud session** that sees only the blind targets and the plugin (no repository, no answer keys); the legacy skill is re-run the same way.
- **Claude Security sample:** the session runs the plugin itself on the owner's repo to capture a real output sample for the ingest fixtures; the generic SARIF adapter is built now, and the real fixture is added and tested as soon as the sample exists.

*Still open:*
- **Legacy `claude.yml` permissions (C-11):** its actions are now SHA-pinned, but it still grants `contents: write` (needed only if you want `@claude` to push branches). Keep or drop?
- Scripts in **Python 3.9+** (stdlib + `cvss`), the same baseline Claude Security uses.
- Legacy skill preserved via a git tag, not a parallel `fortress-legacy` skill.
- Version the rebuild as **2.0.0**, semver from then on, with a CHANGELOG.
- Eval corpus lives in `eval/`, not in the shipped plugin.

## 8. Approval
Approve as-is, or tell me what to change. On approval, Phase 4 starts with PR 1.
