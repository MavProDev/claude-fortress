# Phase 4 review C: plan conformance and claim support (PR1–PR4)

**Reviewer:** independent agent (C, plan conformance) · **Date:** 2026-12-06
**Reviewed:** branch `fortress-v2/pr4-eval` at `157a30b` (includes the handoff update commit that landed during this review), against `fortress-overhaul`; PRs #5–#8 bodies via `gh api`; `audit/00`–`04`, `audit/evidence/A4`.
**Inputs checked by running them:** `python -m unittest discover -s tools/tests` (125 OK once `tools/requirements.txt` is installed in a venv; the bare session Python lacks `cvss` and gives 84 errors, so this is an environment issue, not a code issue), `tools/fortress_lint.py` (0/0), `eval/score.py validate` ("25 cases, 24 units"), `eval/score.py score eval/results/legacy-2026-12-06` (reproduces 13/13, 0 FP, 2,240,686 tokens), `eval/verify/*` (Python 21/21, JS 16/16, Java 4/4, Go 2/2), GitHub check-runs on all four PR heads (lint/test/plugin-validate green; `review-with-tracking` fails on the missing secret, as already recorded), `npm pack claudesuite` 1.3.2 (to see how it installs FORTRESS).
No repository file was modified except this report.

## Verdict

**Mostly on track.** PR2 and PR3 deliver what the plan promised, and their numeric claims check out. PR1 and PR4 each have a gap against their plan rows: PR1 has no counts lint and the tag exists only locally; PR4 has no CWE-Bench-Java or OpenSSF runners and its baseline covers 14 of 25 cases. Several §3 plan items have no PR row. Two claims overstate what was done: the "every GitHub-required SARIF property" claim, and the D2 lint as a gate. Two structural risks threaten PR5 and PR9: the eval harness can't exercise the v2 design, and ClaudeSuite installs a single file from `master`.

Counts: **HIGH 5 · MEDIUM 9 · LOW 9**.

---

## 1. Findings

| ID | Sev | Area | Finding | Evidence | Fix |
|---|---|---|---|---|---|
| C-01 | HIGH | Claims / D5 | **CONFIRMED.** The SARIF writer claims "every property GitHub code scanning marks required" (PR #6 body, commit 32b13d8, `sarif.py` docstring L4). The project's own evidence says GitHub marks `region.startColumn`, `endLine` and `endColumn` as Required. `sarif.py` writes only `startLine` (plus `endLine` if known), and the test *asserts* `startColumn` is absent. Not writing a column the code doesn't know may be the right call, but then the claim is false and the deviation isn't recorded as a decision. | `audit/evidence/A4-sarif-sbom-compliance.md` L40 ("all marked Required"); `scripts/sarif.py` L4–7, L18, L111–113; `tools/tests/test_findings_sarif.py` L261–262, L305 | Re-check GitHub's page. Then either emit the columns (when unknown, a whole-line span with the reason documented) or reword the claim everywhere to "required except columns, omitted deliberately because…". Record the decision in 04-PLAN §7. |
| C-02 | HIGH | D2 gate | **CONFIRMED.** The D2 volatile-fact denylist covers only CVE/GHSA IDs, `$/MTok` prices, `claude-*-YYYYMMDD` IDs and "as of <date>". I copied 11 volatile lines from legacy `SKILL.md` into a scratch copy of the repo and linted it: **3 of 11 were caught**. It missed all five EU AI Act "Aug 2 2026" rows (the obsolete dates in research headline #2), "Opus 4.7 (April 16 2026)", the LiteLLM/TeamPCP incident and "37% of enterprises". PR8's done-when is "D2 passes", so passing this lint is weak evidence. | `tools/fortress_lint.py` L56–63; scratch run gave `fortress-lint: 3 error(s)` for legacy L369, L3681, L4136 only (L3635, L3934, L4469–4473 passed) | Add patterns for month-day-year dates, regulation deadlines, "N% of" statistics and vendor model-version names. Add a regression test seeded with these legacy lines. Keep the "+ review" half of D2 as an explicit PR8 checklist item. |
| C-03 | HIGH | ClaudeSuite / release | **CONFIRMED.** ClaudeSuite 1.3.2 (published on npm) installs FORTRESS by downloading **one file**, `raw.githubusercontent.com/MavProDev/claude-fortress/master/SKILL.md`, into `~/.claude/skills/fortress/`. v2 has many files (scripts/, 17 data files, references/, assets/). No PR row owns what happens to the root `SKILL.md`. If PR9 replaces it with the v2 skill, every existing ClaudeSuite install gets an orchestrator without its scripts or data. Old npm versions keep fetching that URL indefinitely. 04-PLAN L50 ("`npx claudesuite install fortress` keeps working") is unsupported until ClaudeSuite changes. | `claudesuite-1.3.2.tgz` `package/index.js` L16–18, L95–107; `04-PLAN.md` L50; PR #5 body ("root SKILL.md stays… Phase 5 release blocker") | Add an explicit PR9 item. The root `SKILL.md` stays self-contained (legacy, or a pointer that tells users to install the plugin) until a ClaudeSuite release that installs the plugin or the whole folder is published. Ship that ClaudeSuite release *before* merging to `master`. |
| C-04 | HIGH | PR4 row | **CONFIRMED.** Plan row 4 promises "runners for CWE-Bench-Java and the OpenSSF CVE Benchmark". None exist, and no file records why: grep finds them only in 04-PLAN and 03-RESEARCH. The legacy baseline covers 14 of 25 cases (commit ad4e81f: "Legacy baseline for the new cases is not run yet"). "Cost" exists only as tokens (`cost_usd: null`). So "Produces recall / FP / cost numbers for the legacy skill" is partly met. | `git grep -i -E 'cwe-bench\|openssf'`; `eval/results/legacy-2026-12-06/METHOD.md` (runner, `cost_usd` null); `score.py score` output `"cases": 14` | Either implement the two runners or record an owner-approved deferral in 04-PLAN. Run the legacy baseline on the 11 new cases. Define tokens as the cost metric, or record dollars. |
| C-05 | HIGH | Eval vs. v2 design (PR5 risk) | **CONFIRMED.** The harness forbids exactly what v2 is designed to do. `eval/prompt.md` says "Do not run the code… Do not modify, create… any file", and `run_claude.py` hardcodes `TOOLS = "Read,Glob,Grep"`: no Bash for `cvss4.py`/`aivss.py`, no Task for the verifier subagents, no writes to `.fortress/findings.jsonl`. The legacy "before" run also didn't exercise its own protocol (METHOD.md: single-pass, 2–6 tool calls, no squads). So a PR5 "after" run either cripples v2 or needs a harness change that breaks comparability with the baseline. | `eval/prompt.md` L6–8; `eval/run_claude.py` L25, L52–53; METHOD.md "Protocol not exercised" | Before PR5, decide the v2-capable harness: a sandboxed copy of the target, Bash limited to `scripts/`, Task allowed, findings read from the store. Re-run the legacy baseline under the same permissions so before and after compare like with like. Record the decision in METHOD.md. |
| C-06 | MED | PR1 row | **CONFIRMED.** Done-when "legacy reachable via tag" isn't met on GitHub. `v1-legacy` exists locally (→ `5e17d1d` = `master`), but `git ls-remote origin` and `gh api …/git/refs/tags/v1-legacy` (404) show no remote tag. The placeholder `SKILL.md` tells users the tag exists. The gap itself is recorded in PR #5 and the handoff (owner action). | `git ls-remote origin` (no `refs/tags`); `plugins/fortress/skills/fortress/SKILL.md` L13 | The owner pushes the tag (command in the handoff). Until then, word the placeholder conditionally. |
| C-07 | MED | Claims / docs | **CONFIRMED.** `eval/README.md` is stale: "The 14 cases", "`t-01` … `t-27`", "14 cases is a smoke test", but the corpus has 25 cases / 24 units. The PR #8 body is also stale: "14 small apps", and no mention of the 11 hard/extreme cases, `eval/verify/`, or the baseline covering only 14 cases. Also, "reproducible headless runs" describes `run_claude.py`, which has never produced a committed result: the baseline used in-session subagents. | `eval/README.md` L19, L52, L84; `python3 eval/score.py validate` → "25 cases, 24 units"; `gh api …/pulls/8 .body` | Update the README and the PR #8 body. State plainly that `run_claude.py` hasn't produced any committed result yet. |
| C-08 | MED | Claims / public listing | **CONFIRMED.** `marketplace.json` and `plugin.json` advertise "independently verified findings, script-computed CVSS 4.0 / AIVSS scores, and standards-traceable evidence (OSCAL, SARIF, STIG, SP 800-171)". The skill is a non-functional placeholder, and OSCAL/STIG/800-171 outputs aren't planned before PR6. The repo is **public**. This repeats the overclaim pattern of audit H9/L1. | `.claude-plugin/marketplace.json` L11; `plugins/fortress/.claude-plugin/plugin.json` L5; `gh api repos/…` → `public` | Use "Development build of FORTRESS 2.0 (not functional yet)" until PR9. |
| C-09 | MED | D6 reproducibility | **CONFIRMED.** The model under test isn't recorded. METHOD.md says "all on the same model" without naming it, `*.meta.json` has no model field, and `run_claude.py` neither passes `--model` nor records the served model. Before/after comparisons across sessions can't be trusted without it. | `eval/results/legacy-2026-12-06/METHOD.md` (Runner); `py-sqli/vulnerable.meta.json`; `run_claude.py` L52–56, L91 | Record the exact model ID in METHOD.md and in each meta file. Add `--model` to `run_claude.py` and store the served model from the JSON result. |
| C-10 | MED | Plan coverage | **CONFIRMED.** Several §3 plan items appear in **no PR row**: SBOM via cdxgen/syft (§3.3, audit M3); the EU AI Act/CRA optional module (§3.3, research headline #2); `references/standards/*.md` views generated from `data/` (§3.1; PR3 left `.gitkeep`); all of §3.5 (prompt-injection posture, `--offline`, report-dir `.gitignore`, optional `hooks.json`); OSV/GHSA/KEV live lookups (§3.2 Phase 1, the H4 replacement; PR5 row names only SARIF ingestion); the Markdown/HTML findings report (§3.3; PR6 row omits it). Each risks being silently dropped. | `04-PLAN.md` §3.1–3.5 vs. §4 rows 5–9 | Add each item to a PR5–9 row with a done check. |
| C-11 | MED | Audit L2 | **CONFIRMED.** The legacy workflows are untouched. `claude.yml` still grants `contents: write` + `id-token: write` with unpinned `actions/checkout@v6` and `anthropics/claude-code-action@v1`, and `pr-review.yml` is still the stock prompt. Research R1 recommended SHA pinning and dropping `contents: write`. No PR row covers this. | `.github/workflows/claude.yml` L22–33; `03-RESEARCH.md` R1 row L2/B18 | Add it to a PR1 fix-up or to PR9. |
| C-12 | MED | Eval integrity | **CONFIRMED.** "Each exploit proven by execution" (ad4e81f) holds today: I ran all four verifiers. But CI never runs `eval/verify/*`, so a corpus edit can silently invalidate a case. Only anchor resolution is tested (`test_cli_validate`). | `.github/workflows/fortress-ci.yml` (no verify step); `tools/tests/test_eval.py` L156 | Add a CI job that runs `verify_py.py`, `verify_js.js`, `verify_java.sh` and `verify_go.sh` (all toolchains exist on GitHub's Ubuntu runners). |
| C-13 | MED | Handoff | **CONFIRMED.** The updated handoff says "independent audit of PR1–4 done" and points to four reports in `audit/phase4-review/`. When this review started, that directory didn't exist (`ls` failed), so the statement was written before the audit happened. The new resume prompt no longer tells a fresh session to read `01`, `02` and `03`, which PR5 and PR8 need (counter-proof fixes, CVE-table facts, R-matrix sources). The "Network status" section still carries contradictory, stale bullets. | `audit/00-HANDOFF.md` L12, L23, L41; `ls audit/phase4-review` → "No such file" at review start | See §6 below. |
| C-14 | MED | D4 enforcement | **CONFIRMED.** D4's lint passes but checks almost nothing that FORTRESS will actually emit. `findings.py` and the finding schema check CWE only by regex `^CWE-[1-9][0-9]*$`, so a prohibited Grouping or a nonexistent CWE validates. `STD_ID` scans shipped Markdown plus `assets/examples/*.json`, and no examples exist yet. | `scripts/findings.py` L65–67; `assets/schemas/fortress-finding-v1.schema.json` L14; `tools/fortress_lint.py` L301–306 | PR5: call `standards.check` when validating findings (error on `error`, keep warnings). PR5/6: commit example outputs so `STD_ID` has something to check. |
| C-15 | LOW | PR1 row | **CONFIRMED.** Plan row 1 says the lint covers "D1, D2, links, **counts**". The lint has no count-consistency check (audit M1). | `tools/fortress_lint.py` L4–18 (codes list) | Implement it in PR5 (for example, persona or artifact counts stated in `SKILL.md` must match the files), or remove it from the plan with a reason. |
| C-16 | LOW | Drift | **CONFIRMED.** Plan §3.4 says "SSDF 1.1 (+1.2 IPD, labelled draft)". The 1.2 draft was omitted. The reason is given only in `data/README.md` and the provenance note, not in the plan. | `data/ssdf.json` provenance `note`; `04-PLAN.md` §3.4 | Record the decision in 04-PLAN §7. |
| C-17 | LOW | Drift | **CONFIRMED.** Research R1 recommended `actions/checkout` v7. CI pins v6.1.0 by SHA with no recorded reason. Pinning is fine; the drift isn't explained. | `fortress-ci.yml` L25, L39; `03-RESEARCH.md` R1 | Bump the pin, or note why v6. |
| C-18 | LOW | Claims | **CONFIRMED.** PR #7 and 04-PLAN call C9 an "owner decision". 02 §C says it was "Decided by the session". The owner's approval of the plan arguably covers it, but the label overstates the owner's direct involvement in a redistribution question. | `02-LIMITATIONS-AND-VERIFY.md` L93; PR #7 body | Label it "session decision, covered by plan approval", or get explicit owner sign-off. |
| C-19 | LOW | Claims | **CONFIRMED.** PR #7 says "FORTRESS won't treat a rule as statically checkable until a human flips it to `reviewed`". No code reads `static_review_status` yet: it's only written by `refresh_data.py` L303. This is a future obligation stated as current behaviour. | `grep static_review_status scripts/` | Make it a PR5/6 done check, with a test. |
| C-20 | LOW | D3 validity | **SUSPECTED.** For the 4 FIRST examples whose page disagrees with itself, the fixture adopts the value that matches the library under test. That risks circular validation on those 4. | `tools/tests/fixtures/first_cvss4_examples.json` `note` | Keep both values and exclude those 4 from pass/fail, or confirm with FIRST. |
| C-21 | LOW | SARIF | **SUSPECTED.** A score of exactly 9.0 is emitted as `security-severity "9.0"`. A4 §4 notes GitHub's "over 9.0 is critical" makes 9.0 ambiguous. | `scripts/sarif.py` L104; A4 L42–44 | Decide and document (reviewer A's area). |
| C-22 | LOW | Repro | **SUSPECTED.** `cvss>=3.6` has no upper bound, while the tests and the AIVSS calculator are validated against 3.6. | `tools/requirements.txt` | Pin `cvss>=3.6,<4` or add a CI job on the latest version. |
| C-23 | LOW | Eval method | **SUSPECTED.** Blinding in the baseline was enforced by instruction only: in-session subagents were spawned by the same session that wrote the corpus and answer key. The corpus itself has no tells (grep for vuln/decoy/CWE in the code found none), but the subagent prompts aren't committed. | METHOD.md "Runner"; corpus grep | Commit the exact subagent prompt per run, or use `run_claude.py` for the next baselines. |

Verified numeric claims (no finding): 125 tests; 44 FIRST examples; 10 AIVSS fixtures; 17 data files / 1.5 MB; STIG 286 = 34/230/22; static_review 82/100/51/53; 27 runs / 2,240,686 tokens / 609 s; verify checks 21/16/4/2; CI green on all four heads apart from the secret-dependent check.

---

## 2. PR rows 1–4: delivered vs. promised

| PR | Promised (04-PLAN §4) | Delivered | Gaps |
|---|---|---|---|
| 1 | Marketplace/plugin layout, `plugin.json`, lint (D1, D2, links, counts), data-provenance format, `v1-legacy` tag; CI green; legacy reachable via tag | Layout ✓, manifests ✓ (`plugin validate --strict` green), lint D1 ✓ / D2 partial / links ✓ / JSON+manifest ✓ / provenance ✓, CI green ✓ | Counts lint missing (C-15); tag local only (C-06); D2 too narrow (C-02); overclaiming manifest descriptions (C-08) |
| 2 | CVSS 4.0 wrapper, AIVSS v1.0-RC, fingerprinting, SARIF writer, findings store, unit tests; D3 pass; SARIF validates | All five scripts ✓; 44 FIRST + 10/10 AIVSS ✓ (re-run here); OASIS schema validation ✓ | "Every GitHub-required property" claim contradicts own evidence (C-01) |
| 3 | `data/` + refresh scripts + ID lint; D4 lint passes; every table regenerable | 17 files with provenance ✓; `refresh_data.py` ✓; `standards.py` + `STD_ID` ✓ | SSDF 1.2 omitted without a plan note (C-16). `aivss_tables.json` is hand-transcribed (stated in provenance). DISA targets download from `dl.dod.cyber.mil`, which the handoff lists as blocked for automated clients, so "regenerable" for cci/asd_stig isn't shown in this environment (SUSPECTED). No `references/standards/*.md` (C-10) |
| 4 | Seeded corpus (languages + AI/agentic), CWE-Bench-Java and OpenSSF runners, legacy baseline; recall/FP/cost numbers | Corpus 25 cases (py/js/ts/go/java, agentic, LLM) ✓; scorer/prepare/runner ✓; exploit verifiers ✓ (extra); baseline on 14 cases ✓ | No external-benchmark runners, no recorded reason (C-04); baseline 14/25; `cost_usd` null; model unrecorded (C-09); README and PR body stale (C-07); harness can't exercise v2 (C-05) |

## 3. Done criteria D1–D8

| # | Status | Evidence |
|---|---|---|
| D1 | **Gate in place; not yet testable on a real skill.** The placeholder passes. The real `SKILL.md` arrives in PR5. The root legacy file is excluded from lint by design. | `fortress_lint.py` SKILL_* codes; CI green |
| D2 | **Partial.** The denylist exists and runs in CI, but it caught only 3 of 11 sampled legacy volatile lines. There's no "review" step. | C-02 |
| D3 | **Met for the scripts.** 44 FIRST examples, 10/10 AIVSS fixtures, §6.9/§8.2/§8.3 cases pass (re-run: 125 OK). "Never the model" gets enforced only when PR5 wires the scripts into the pipeline. | `tools/tests/test_scoring.py`; venv run |
| D4 | **Partial.** Data-pack provenance and `STD_ID` lint pass. Emitted IDs aren't checked against the pack. There are no example outputs. | C-14 |
| D5 | **Partial.** SARIF validates against OASIS 2.1.0 Errata 01, but the GitHub-required column properties are omitted (C-01). OSCAL isn't started (PR6). | `test_findings_sarif.py` L286–305 |
| D6 | **Partial.** The harness and a legacy baseline exist (14/25 cases; tokens, no dollars; model unrecorded). The README isn't yet generated from eval output (PR9). | METHOD.md; C-04, C-09 |
| D7 | **Core unit-tested.** A two-run scenario with a scripted code change yields all four statuses and keeps IDs. End-to-end needs PR5. | PR #6 body; `test_findings_sarif.py` |
| D8 | **Not started** (PR7). Legacy C5 git bug still present in root `SKILL.md`. | — |

## 4. Phase 1 audit coverage

| Finding | Status | Where |
|---|---|---|
| C1 context / format | Gate built (PR1); fix pending | PR5 |
| C2 squad arithmetic | Planned | PR5 (bounded dispatch) |
| C3 state model | **Partly addressed**: fingerprints, store, re-run statuses | PR2; wiring PR5 |
| C4 verify/diff modes | Planned (implicit in §3.2 "Modes") | PR5. The row doesn't name modes; add it |
| C5 git safety | Planned | PR7 / D8 |
| C6 scoring math | **Addressed** (cvss4.py, aivss.py). AC-vs-AT vector guidance for the model has no row | PR2; guidance → PR5/8 (add) |
| H1 pseudo-compliance | Partly (STIG CAT from DISA data, no coverage %) | PR3; outputs PR6 |
| H2 coverage metrics | Planned implicitly ("no coverage %" in §3.3) | PR6. Make it explicit |
| H3 stale standards | **Addressed** in data (PR3); text fixes come with the rewrite | PR3; PR5/8 |
| H4 volatile facts / CVE table | Lint partial (C-02); live OSV/GHSA/KEV lookup has **no row** | PR8 + unassigned (C-10) |
| H5 validation independence | Planned | PR5 verifier |
| H6 over-firing heuristics (Section 14) | **Not covered by any row.** §3.2 says "scoped by component", but nothing says what replaces the Section 14 grep heuristics or how they get tested | Silently dropped; add to PR5 or PR8 |
| H7 persona framing | Planned | PR8 (runtime-only → appendix); PR5 |
| H8 nondeterminism | Planned (multi-pass, not-re-confirmed status). No repeated-run variance in eval | PR5; eval should add repeats |
| H9 zero evaluation | **Partly addressed** | PR4 (C-04 gaps) |
| M1 internal inconsistencies | Rewrite fixes them; the promised counts lint is missing | PR5/8; C-15 |
| M2 SARIF | **Addressed** (claim caveat C-01) | PR2 |
| M3 SBOM | **No row** | Unassigned (C-10) |
| M4 untrusted code / broken verifier commands | Planned | PR7 |
| M5 artifact sprawl | Planned implicitly (§3.3 artifact list) | PR6 |
| M6 fabricated timing | Implicit in the rewrite only | PR5. Add a check |
| M7 prompt filler | Implicit | PR5/8 |
| L1 README | Planned | PR9 |
| L2 CI | **Partly**: new CI added; legacy workflows untouched, no row | C-11 |
| L3 versioning | Partly (2.0.0-alpha.1); CHANGELOG planned | PR1; PR9 |
| L4 history | Informational | n/a |

Silently dropped so far: **H6** (heuristics), **M3** (SBOM), **L2** remainder, and the H4 live-lookup half. The EU AI Act module and §3.5 self-security are plan items with no row.

## 5. Drift (built but not in the plan, or done differently)

- Hard/extreme corpus cases and `eval/verify/` exploit proofs: an addition. The reason (ceiling effect) is recorded in METHOD.md and the handoff. Good, but not in CI (C-12).
- Baseline produced with in-session subagents, not the headless runner: recorded in METHOD.md. The cost metric is tokens only.
- External benchmark runners dropped: **no recorded reason** (C-04).
- SSDF 1.2 IPD omitted; checkout v6 rather than v7: reasons missing from the plan (C-16, C-17).
- The FP definition was changed mid-baseline: recorded and tested. Fine.

## 6. Is 00-HANDOFF.md stale?

It was updated at `157a30b` during this review and is now mostly current (PR table, next steps, tag command, CI note). Still needed:
1. Remove "independent audit … done" until the four reports exist. Then list their open CONFIRMED items, or link a tracking table.
2. Restore "read `01`, `02`, `03`" in the resume prompt. PR5 and PR8 depend on them.
3. List open plan gaps: C-04 (external runners: implement or defer with owner OK), C-05 (harness design for v2 must be settled before PR5), C-10 (unassigned plan items), C-03 (ClaudeSuite single-file install; root `SKILL.md` must stay self-contained).
4. Say that the bare session Python lacks `cvss`/`jsonschema`: run `pip install -r tools/requirements.txt` (venv) before the tests, or 84 tests error.
5. Prune the contradictory "Network status" bullets to the current state.
6. Note that `eval/README.md` and the PR #8 body need updating (C-07).

## 7. Risks to PR5–PR9 and the ClaudeSuite dependency

- **PR5 measurement (HIGH):** without a harness that allows scripts and subagents, the "after" numbers will measure something other than v2 (C-05). The legacy baseline is at ceiling on the 14 standard cases. Only the 11 unbaselined hard cases can show a difference, so they must be baselined first.
- **PR5 D4/D7 wiring:** emitted IDs and fingerprints must flow through `standards.check` and the store. Nothing enforces that yet (C-14).
- **PR6:** no row covers the SBOM, the findings report or the EU AI Act module (C-10). OSCAL validation tooling (v1.2.3 schemas) isn't vendored yet.
- **PR8:** "D2 passes" is a weak gate as built (C-02). H6 heuristics have no owner.
- **PR9 / ClaudeSuite (HIGH):** published ClaudeSuite fetches only `master/SKILL.md` (C-03). Merging v2 to `master` before a ClaudeSuite release breaks existing installs or silently installs an incomplete skill. The `v1-legacy` tag isn't on GitHub yet, and the eval baseline cites the root file by sha256, so removing the root file would also orphan the "before" artifact unless the tag is pushed.
- **Stack hygiene:** fixes to PR1–3 must be merged forward through four stacked branches. Each forward merge must re-run CI (the handoff states this).
