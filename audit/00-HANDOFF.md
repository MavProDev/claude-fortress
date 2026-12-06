# FORTRESS overhaul — session handoff (read this first)

**Project:** Modernize FORTRESS (`SKILL.md`, a Claude Code security-audit skill) to legitimate, current standards.
**Owner's rules:** No assumptions, no corner-cutting. Anything that can't be verified from a primary source goes on the limitations list, and the owner gets asked (they can provide PDFs, links, screenshots). Nothing is changed in `SKILL.md`/`README.md` until the owner approves the Phase 3 plan.

## Phases
| Phase | Status | Output |
|---|---|---|
| 1. Deep audit (read-only) | **DONE 2026-12-06** | `01-PHASE1-AUDIT.md` |
| 2. Research vs. audit findings | **DONE 2026-12-06** (open items E1–E8 in `03-RESEARCH.md` §E; E1 AIVSS v1.0-RC PDF and E2 ASD STIG zip need owner files) | `03-RESEARCH.md` (gap matrix) + `evidence/` |
| 3. Upgrade plan (owner approves) | **NEXT**. All owner decisions C1–C8 answered | `04-PLAN.md` |
| 4. Rollout in reviewable PRs | NOT STARTED | PRs |

## Files in this folder
- `00-HANDOFF.md`: this file (state + how to resume)
- `01-PHASE1-AUDIT.md`: verdict, mechanics, component scorecard, findings C1–C6 / H1–H9 / M1–M7 / L1–L4, what to keep, research agenda R1–R11
- `02-LIMITATIONS-AND-VERIFY.md`: access limits + reachability test (A), original unverified claims (B1–B18), owner decisions **answered** (C1–C8), still-unverified items (E)
- `03-RESEARCH.md`: Phase 2 gap matrix (finding → verified current standard → recommended change → source + date), B-claim status table, open items E1–E8, decision C8
- `evidence/`: raw research notes with verbatim quotes for every fact (the record behind `03-RESEARCH.md`)

## How to resume in a new session
Paste this as the first message in a new Claude Code session on this repo:

> Continue the FORTRESS overhaul. Run `git fetch origin fortress-overhaul && git checkout fortress-overhaul`. Read `audit/00-HANDOFF.md`, `audit/01-PHASE1-AUDIT.md`, `audit/02-LIMITATIONS-AND-VERIFY.md` and `audit/03-RESEARCH.md` in full before doing anything. Then write Phase 3, `audit/04-PLAN.md`: an upgrade plan built on owner decisions C1–C8 and the gap matrix, split into reviewable PRs, with the evaluation harness (R9/H9) early. Pause for owner approval before touching `SKILL.md` or `README.md`. Do not rely on training data for any standard, ID, date or CVE; verify from primary sources or ask me.

## Network status
- 2026-12-06 (Phase 2 session): the "allow all sites" change had **not** applied to this environment ("ReelDad + Claude 🤖": limited network, empty allowlist). With owner approval, 80 exact hosts were added in 4 batches (standards bodies, NIST, MITRE, OWASP, EU, DoD, vendor docs, OSCAL/FedRAMP/RFC). Still blocked site-side for automated clients: nvd.nist.gov (use services.nvd.nist.gov), dl.dod.cyber.mil, www.cisa.gov, www.iso.org, dodcio.defense.gov, standards.cencenelec.eu; api.github.com is refused for repos outside this session's GitHub scope (use raw.githubusercontent.com / `git clone`). Full table in `02-LIMITATIONS-AND-VERIFY.md` §A0.
- 2026-12-06: the owner switched the environment to "allow all sites". The session that wrote this file was created before that change and stayed blocked: curl and the web-fetch agent both got DNS failures for owasp.org, MITRE, FIRST, NIST, osv.dev and Google Docs. **A new session should have full access. Verify this first.**
- Unrelated CI note: PR #4's `review-with-tracking` check fails because the repo secret `CLAUDE_CODE_OAUTH_TOKEN` is unset or empty. It's not code-related, and the owner was told how to add the secret.

## Key facts established in Phase 1 (don't re-derive)
- Repo: 6 files; `SKILL.md` 5,126 lines / 336,693 bytes (~85k+ tokens), loaded whole per invocation; frontmatter description 1,237 chars.
- Built in 10 commits, 2026-04-12 → 2026-04-29. Default branch `master`.
- AIVSS: OWASP project repo is `OWASP/www-project-artificial-intelligence-vulnerability-scoring-system` (not `www-project-aivss`). Its `index.md` lists **v0.8 PDF released** and **v1.0 Release Candidate** (Google Doc `1b_eqql9bibxxfuAQEW6GNQiulGjhUPOot8LxqX7-Fx4`), plus a "1.0 calculator" at aivss.owasp.org/calculator. v0.8 PDF path: `assets/publications/AIVSS Scoring System For OWASP Agentic AI Core Security Risks v0.8.pdf` (fetchable via raw.githubusercontent.com).
- AIVSS (Phase 2): the official calculator implements **AIVSS 1.0** (calculator v1.3.0, a categorical lookup with no arithmetic; source in the repo's `calculator-source/`); v0.8 is called "withdrawn" in its code. FORTRESS's "v0.1" has no source.
- Anthropic ships an official **Claude Security plugin** (v0.13.1). Owner decision C8: FORTRESS **builds on it** as the compliance-evidence layer.
- Owner decisions C1–C8 are recorded in `02-LIMITATIONS-AND-VERIFY.md` §C. Most consequential: C1 compliance-minded orgs; C2 keep compliance outputs but make them *legitimate and verifiable* (→ OSCAL evidence, never determinations); C4 tools when present + flag missing + install instructions; C6 cost no object.
- A monthly routine watches AIVSS versions. Its prefilled issue for v1.0-RC hasn't been filed yet (the owner does that manually).
