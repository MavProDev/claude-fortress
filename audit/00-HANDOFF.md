# FORTRESS overhaul — session handoff (read this first)

**Project:** Modernize FORTRESS (`SKILL.md`, a Claude Code security-audit skill) to legitimate, current standards.
**Owner's rules:** No assumptions, no corner-cutting. **Working style (owner, 2026-12-06):** be cautious, but don't be overbearing about safety. Make sensible low-risk calls yourself and record them; ask only about decisions that really are the owner's (scope, product direction, anything hard to undo). Anything that can't be verified from a primary source goes on the limitations list, and the owner gets asked (they can provide PDFs, links, screenshots). Nothing is changed in `SKILL.md`/`README.md` until the owner approves the Phase 3 plan.

## Phases
| Phase | Status | Output |
|---|---|---|
| 1. Deep audit (read-only) | **DONE 2026-12-06** | `01-PHASE1-AUDIT.md` |
| 2. Research vs. audit findings | **DONE 2026-12-06**. E1 (AIVSS v1.0-RC) and E2 (ASD STIG V6R5) resolved with owner help; minor items E3–E8 remain in `03-RESEARCH.md` §E | `03-RESEARCH.md` (gap matrix) + `evidence/` |
| 3. Upgrade plan (owner approves) | **APPROVED by owner 2026-12-06** | `04-PLAN.md` |
| 4. Rollout in reviewable PRs | **IN PROGRESS (2026-12-22)**: PR1–PR5 merged into `fortress-overhaul`; PR6 (#11), PR7 (#12), PR8 (#13, mini eval: no regression) and PR9 (docs + 2.0.0) open as stacked drafts, CI green. Next: owner review, merge the stack into `fortress-overhaul`, tag `v1-legacy` on master, merge #4 to master. The owner dropped the no-push-to-master rule on 2026-12-22. | PRs #11–#13, PR9 |
| 5. ClaudeSuite / claudesuite.xyz refresh (separate repo `MavProDev/ClaudeSuite`) | NOT STARTED. Owner flagged it needs a major update after the overhaul. Current site copy claims "446 personas / 25 squads / 9 phases", "AIVSS (OWASP v0.1 draft)", "Every finding requires proof-of-exploit"; all must change to match the rebuilt FORTRESS (C3: lead with measured results) and the plugin install path (C5) | site + CLI update |

## Phase 4 progress, 2026-12-22
- PR8 `fortress-v2/pr8-checklists` (#13): persona library migrated to 18 checklists (`audit/08-persona-migration.csv`,
  `audit/08-CORPUS-REVIEW.md`); mini eval on the 10 hardest targets found no regression
  (`eval/results/v2-mini-2026-12-22/METHOD.md`).
- PR9 `fortress-v2/pr9-release`: README led by measured results, CHANGELOG, version 2.0.0, verified install commands
  (`/plugin marketplace add MavProDev/claude-fortress`, `/plugin install fortress@fortress`, skill runs as
  `/fortress:fortress`).
- All commits from PR6 on are authored as MavProDev (noreply address). 46 earlier commits on `fortress-overhaul`
  carry a different author; the owner chose not to rewrite merged history.

## Phase 4 progress, 2026-12-16
- PR1–PR5 merged into `fortress-overhaul` with merge commits; 350 tests + lint passed on the merged tree.
- PR6 `fortress-v2/pr6-compliance` (#11, base fortress-overhaul): OSCAL AP/AR/POA&M v1.2.3 validated against
  vendored NIST schemas, POA&M CSV (FedRAMP v3.0 column names), STIG/800-171 evidence tables, AO summary,
  security.txt and SBOM checks, report.py, examples (`tools/make_examples.py`). Decisions in `04-PLAN.md` §7.
- PR7 `fortress-v2/pr7-remediation` (base pr6): phase 7 (opt-in, Gate 3), `scripts/gitsafe.py`,
  `fortress-patch-reviewer` subagent, `findings.py presence`, report Fixes section; D8 tested on scripted
  fixture repositories (`tools/tests/test_pr7_gitsafe.py`). 385 tests pass on Python 3.9 and 3.13.

## Phase 4 progress (2026-12-06, after the audit fixes)
| PR | Branch (base) | Draft PR | State |
|---|---|---|---|
| 1 skeleton + CI + lint | `fortress-v2/pr1-skeleton` (fortress-overhaul) | MavProDev/claude-fortress#5 | audit fixes in; CI green |
| 2 deterministic core (cvss4, aivss, fingerprint, findings, sarif) | `fortress-v2/pr2-core` (pr1) | #6 | audit fixes in; CI green |
| 3 standards data pack + refresh + ID lint | `fortress-v2/pr3-data` (pr2) | #7 | audit fixes in; CI green |
| 4 eval harness + legacy baseline | `fortress-v2/pr4-eval` (pr3) | #8 | audit fixes in; baseline covers all 25 cases; CI green incl. `eval-verify` |

- **Audit of PR1–4 (`audit/phase4-review/`, 83 findings): done.** Every CONFIRMED finding is fixed or recorded as
  a decision; SUSPECTED ones were re-checked (see the commit messages on each branch and PR bodies #5–#8, each
  ending "Audit fixes"). Decisions are in `04-PLAN.md` §7. Each fix was merged forward pr1 → pr2 → pr3 → pr4.
- **Legacy baseline (`eval/results/legacy-2026-12-06/METHOD.md`, "Current result"):** strict recall 25/25 on the
  whole corpus (hard 5/5, extreme 6/6), precision 0.964, 1 false positive, 5 unadjudicated (hand-adjudicated).
  Still near a ceiling for detection; precision, false positives and cost can still differ.
- **Open owner questions** (`04-PLAN.md` §7): (1) build the CWE-Bench-Java and OpenSSF CVE Benchmark runners before
  PR5, or defer them; (2) keep or drop `contents: write` in the legacy `claude.yml`. Owner action still pending:
  push the `v1-legacy` tag (command below).
- **External benchmarks: done** (`eval/external/bench.py`; results and METHOD.md in
  `eval/results/legacy-external-2026-12-06/`). Legacy skill: CWE-Bench-Java 4/8 fixed methods found (5/8 adjudicated;
  CVE-2018-1260's ground truth is wrong in the dataset), OSSF 6/10 exact weakness lines. Reviewers named CVE IDs, so
  these public CVEs are partly memorized; the seeded corpus stays the main benchmark.
- **PR5 in progress** on `fortress-v2/pr5-orchestration`, draft PR MavProDev/claude-fortress#10 (base
  `fortress-v2/pr4-eval`). Done and tested (py3.9 + 3.13, 323 tests, lint clean): `scripts/ingest_sarif.py` (generic
  SARIF adapter, `KNOWN_TOOLS` still empty), `scripts/render_views.py` + generated `references/standards/*.md`, the
  four agents, seed `references/checklists/`, `scripts/preflight.py`, `scripts/osv_lookup.py`, and (this session):
  1. `SKILL.md` (124 lines) + `references/phases/` (phases 0, 1, 2, 3, 4, 6, 8 and `mode-quick/full/verify/diff.md`).
     `${CLAUDE_SKILL_DIR}` is substituted only in SKILL.md, so phase files say `<skill-dir>`.
  2. ASD static-review gate in `findings.standards_issues` (all 286 rules are `proposed`, so no STIG rule can be
     cited until a person reviews it); `TestAsdStaticReviewGate`.
  3. Lint codes MODES (P1), COUNTS (C-15), TIMING (M6), with tests.
  4. `scripts/assemble.py` rewritten and tested (`candidates` locate + dedupe; `build` scores via scripts, keeps
     rejected and unscored findings, validates everything); `fingerprint.end_line`; `findings.py diff`;
     `tools/tests/test_assemble.py` incl. the P4 two-run end-to-end test through the real CLIs.
  PR5 design calls made this session are listed in `04-PLAN.md` §7 ("Decisions taken while building PR5").
  5. **After-run (P7): done** (`eval/results/v2-2026-12-07/METHOD.md`). Harness in `eval/v2/` (isolated sessions with
     no repository, hash-checked downloads, answer key committed after). Result on the seeded corpus: both arms strict
     recall 25/25; precision legacy re-run 1.000 vs FORTRESS 2.0 0.963 (one needs-review decoy FP); FORTRESS 2.0 about
     3.7x tokens per target and about 5.8x measured spend. Confirmed-only: recall 22/25, precision 1.000. The verifier
     caps confidence on fragments with no visible entry point (calibration note; not tuned against the corpus).
     Lessons: subagents here have no Agent tool, so FORTRESS must run at a session's top level; run sessions in auto
     mode need the owner to confirm in their own chat before running downloaded helper code.
  **Remaining PR5 work:** owner review of PR #10 and of the after-run's reading (detection at ceiling; v2's value is
  verifiable evidence, not measured recall). Possible follow-ups, not started: harder corpus cases or running v2 on
  the external benchmarks (`eval/external/`) to find a recall difference; verifier calibration on real repositories.
- **Claude Security sample:** child cloud session "Claude Security sample scan for FORTRESS ingest fixtures" is waiting
  for the owner to approve the plugin install in that session; it pushes to `fortress-v2/csec-sample`
  (`tools/tests/fixtures/claude-security-sample/`). Review the files before adding the adapter entry.
- **Owner preferences (2026-12-06):** commits are authored as `MavProDev <253381753+MavProDev@users.noreply.github.com>`
  (set in the repo's git config); no AI co-author trailers or "generated with" footers in commits and PR text; never
  create artificial activity.
- **Environment notes:** the bare session Python lacks `cvss`/`jsonschema`: create a venv and
  `pip install --require-hashes -r tools/requirements-ci.txt` (add `eval/verify/requirements-ci.txt` for the
  verifiers) before running tests, or about 84 tests error. Node, Java and Go are preinstalled for `eval/verify/`.
- **Corrections to earlier docs:** CWE 5.0 renamed Categories to *Groupings* (the parser handles both). ATLAS
  `dist/ATLAS.yaml` is deprecated; the pin is `dist/v6/ATLAS-2026.11.yaml`. Tag `v1-legacy` exists locally only:
  pushing tags was refused here, so the owner must run
  `git fetch origin master && git tag -a v1-legacy origin/master -m "FORTRESS 1.x" && git push origin v1-legacy`.
- **CI:** `review-with-tracking` fails on every PR only because the `CLAUDE_CODE_OAUTH_TOKEN` repo secret is empty.
  Don't "fix" it in code.
- **Session rules learned:** don't run downloaded JavaScript (FIRST's calculator, npm packages such as DOMPurify):
  read the source instead. Don't spawn nested `claude -p` on this session's credentials. Downloaded files go in their
  own directory and are read with `python3 -I`. Model identifiers are not written into repository files, commits or
  PRs (so METHOD.md doesn't name the model).

## Files in this folder
- `00-HANDOFF.md`: this file (state + how to resume)
- `01-PHASE1-AUDIT.md`: verdict, mechanics, component scorecard, findings C1–C6 / H1–H9 / M1–M7 / L1–L4, what to keep, research agenda R1–R11
- `02-LIMITATIONS-AND-VERIFY.md`: access limits + reachability test (A), original unverified claims (B1–B18), owner decisions **answered** (C1–C8), still-unverified items (E)
- `03-RESEARCH.md`: Phase 2 gap matrix (finding → verified current standard → recommended change → source + date), B-claim status table, open items E1–E8, decision C8
- `04-PLAN.md`: Phase 3 upgrade plan (architecture, outputs, done criteria D1–D8, PR sequence 1–9)
- `evidence/`: raw research notes with verbatim quotes for every fact (the record behind `03-RESEARCH.md`)

## How to resume in a new session
Paste this as the first message in a new Claude Code session on this repo:

> Continue the FORTRESS overhaul, Phase 4, PR5. Run `git fetch origin fortress-v2/pr5-orchestration && git checkout fortress-v2/pr5-orchestration`. Read `audit/00-HANDOFF.md` and `audit/05-PR5-DESIGN.md` in full, then `audit/04-PLAN.md` and `audit/evidence/A8-claude-code-plugin-format.md`. Set up the venv from the Environment notes and run the tests. Then continue the "Remaining PR5 work" list in the handoff, in order. Do not rely on training data for any standard, ID, version, date, CVE or vendor claim: verify from primary sources or ask me.

## Network status
- Observed 2026-12-06 (audit-fix session): outbound access worked for every source needed: raw.githubusercontent.com,
  cwe.mitre.org, attack.mitre.org, docs.github.com, dl.dod.cyber.mil (STIG zip downloaded with the pinned sha256),
  pypi and npm registries. `api.github.com` works only for this repository (via `gh api`). Running downloaded
  JavaScript is refused by the session's safety classifier (read the source instead).
- Earlier sessions had a limited allowlist; the full history is in `02-LIMITATIONS-AND-VERIFY.md` §A0.

## Key facts established in Phase 1 (don't re-derive)
- Repo: 6 files; `SKILL.md` 5,126 lines / 336,693 bytes (~85k+ tokens), loaded whole per invocation; frontmatter description 1,237 chars.
- Built in 10 commits, 2026-04-12 → 2026-04-29. Default branch `master`.
- AIVSS: OWASP project repo is `OWASP/www-project-artificial-intelligence-vulnerability-scoring-system` (not `www-project-aivss`). Its `index.md` lists **v0.8 PDF released** and **v1.0 Release Candidate** (Google Doc `1b_eqql9bibxxfuAQEW6GNQiulGjhUPOot8LxqX7-Fx4`), plus a "1.0 calculator" at aivss.owasp.org/calculator. v0.8 PDF path: `assets/publications/AIVSS Scoring System For OWASP Agentic AI Core Security Risks v0.8.pdf` (fetchable via raw.githubusercontent.com).
- AIVSS (Phase 2): v0.8 is the latest *released* version; **v1.0 is a Release Candidate** (owner-supplied PDF, matches the calculator exactly; `evidence/scripts/aivss_check.py` reproduces all 10 fixtures). The calculator implements AIVSS 1.0-RC (calculator v1.3.0, a categorical lookup with no arithmetic; source in the repo's `calculator-source/`); v0.8 is called "withdrawn" in its code. FORTRESS's "v0.1" has no source.
- Anthropic ships an official **Claude Security plugin** (v0.13.1). Owner decision C8: FORTRESS **builds on it** as the compliance-evidence layer.
- Owner decisions C1–C8 are recorded in `02-LIMITATIONS-AND-VERIFY.md` §C. Most consequential: C1 compliance-minded orgs; C2 keep compliance outputs but make them *legitimate and verifiable* (→ OSCAL evidence, never determinations); C4 tools when present + flag missing + install instructions; C6 cost no object.
- DISA: **ASD STIG V6R5** (286 rules; CAT is assigned per rule by DISA). The catalog is readable via `POST https://www.cyber.mil/lwr/apex/v68.0/CyberDocumentController/getCyberDocumentCatalogByDocumentLibrary` with `{"documentLibrary":"STIGs"}` (owner-authorized); files download from dl.dod.cyber.mil. The GAPP SRG V1R1 is for released COTS/GOTS, not software in development.
- A monthly routine watches AIVSS versions. Its prefilled issue for v1.0-RC hasn't been filed yet (the owner does that manually).
