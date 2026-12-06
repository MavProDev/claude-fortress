# FORTRESS overhaul — session handoff (read this first)

**Project:** Modernize FORTRESS (`SKILL.md`, a Claude Code security-audit skill) to legitimate, current standards.
**Owner's rules:** No assumptions, no corner-cutting. **Working style (owner, 2026-12-06):** be cautious, but don't be overbearing about safety. Make sensible low-risk calls yourself and record them; ask only about decisions that really are the owner's (scope, product direction, anything hard to undo). Anything that can't be verified from a primary source goes on the limitations list, and the owner gets asked (they can provide PDFs, links, screenshots). Nothing is changed in `SKILL.md`/`README.md` until the owner approves the Phase 3 plan.

## Phases
| Phase | Status | Output |
|---|---|---|
| 1. Deep audit (read-only) | **DONE 2026-12-06** | `01-PHASE1-AUDIT.md` |
| 2. Research vs. audit findings | **DONE 2026-12-06**. E1 (AIVSS v1.0-RC) and E2 (ASD STIG V6R5) resolved with owner help; minor items E3–E8 remain in `03-RESEARCH.md` §E | `03-RESEARCH.md` (gap matrix) + `evidence/` |
| 3. Upgrade plan (owner approves) | **APPROVED by owner 2026-12-06** | `04-PLAN.md` |
| 4. Rollout in reviewable PRs | **IN PROGRESS**: PR1–PR4 open as stacked drafts, audit findings fixed; PR5 design approved; benchmark runners next, then PR5; PR6–PR9 not started | PRs #5–#8 |
| 5. ClaudeSuite / claudesuite.xyz refresh (separate repo `MavProDev/ClaudeSuite`) | NOT STARTED. Owner flagged it needs a major update after the overhaul. Current site copy claims "446 personas / 25 squads / 9 phases", "AIVSS (OWASP v0.1 draft)", "Every finding requires proof-of-exploit"; all must change to match the rebuilt FORTRESS (C3: lead with measured results) and the plugin install path (C5) | site + CLI update |

## Phase 4 progress (updated 2026-12-06, after the audit fixes)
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
- **PR5 in progress** on `fortress-v2/pr5-orchestration` (pushed; draft PR not opened yet). Done and tested
  (py3.9 + 3.13, lint clean): `scripts/ingest_sarif.py` (generic SARIF adapter, `KNOWN_TOOLS` still empty),
  `scripts/render_views.py` + generated `references/standards/*.md` (lint code VIEWS), the four agents in
  `plugins/fortress/agents/`, seed `references/checklists/`, `scripts/preflight.py`, `scripts/osv_lookup.py`, tests in
  `tools/tests/test_ingest.py` and `tools/tests/test_pr5_scripts.py`.
  **Draft, NOT yet tested:** `scripts/assemble.py` (agent outputs → fortressFinding/v1; scores and fingerprints from
  scripts only). Check its field names against the schema and `findings.validate` before relying on it.
  **Remaining PR5 work, in order:**
  1. Write `SKILL.md` (≤500 lines; frontmatter only name, description, license, compatibility, metadata,
     allowed-tools) and `references/phases/*.md` for phases 0 preflight, 1 ingest, 2 hunt, 3 verify, 4 score/map,
     6 report, 8 persist, plus one procedure per mode (`quick`, `full`, `verify`, `diff`). Scripts are called as
     `"${CLAUDE_SKILL_DIR}/scripts/x.py"` (substituted in SKILL.md text, not in the Bash env; see
     `audit/evidence/A8-claude-code-plugin-format.md`).
  2. ASD static-review gate (C-19): `findings.standards_issues` rejects an `asd_stig` mapping unless the rule's
     `static_review_status` is `reviewed`; add a unit test.
  3. Lint: counts lint (C-15), every mode named in SKILL.md has a procedure file (P1), no fabricated timing (M6).
  4. Test and finish `assemble.py`; end-to-end two-run fixture test (P4: new / re-confirmed / not-re-confirmed /
     fixed) through assemble → findings merge → sarif.
  5. Push, open a draft PR based on `fortress-v2/pr4-eval` (mirror any PR template; no AI footer in the PR body per
     owner preference), subscribe to its activity, watch CI.
  6. After-run (P7) via a separate cloud session holding only the blind targets and the plugin (no repo), plus a
     legacy re-run under the same harness; score; write METHOD.md.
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
