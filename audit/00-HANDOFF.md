# FORTRESS overhaul — session handoff (read this first)

**Project:** Modernize FORTRESS (`SKILL.md`, a Claude Code security-audit skill) to legitimate, current standards.
**Owner's rules:** No assumptions, no corner-cutting. **Working style (owner, 2026-12-06):** be cautious, but don't be overbearing about safety. Make sensible low-risk calls yourself and record them; ask only about decisions that really are the owner's (scope, product direction, anything hard to undo). Anything that can't be verified from a primary source goes on the limitations list, and the owner gets asked (they can provide PDFs, links, screenshots). Nothing is changed in `SKILL.md`/`README.md` until the owner approves the Phase 3 plan.

## Phases
| Phase | Status | Output |
|---|---|---|
| 1. Deep audit (read-only) | **DONE 2026-12-06** | `01-PHASE1-AUDIT.md` |
| 2. Research vs. audit findings | **DONE 2026-12-06**. E1 (AIVSS v1.0-RC) and E2 (ASD STIG V6R5) resolved with owner help; minor items E3–E8 remain in `03-RESEARCH.md` §E | `03-RESEARCH.md` (gap matrix) + `evidence/` |
| 3. Upgrade plan (owner approves) | **APPROVED by owner 2026-12-06** | `04-PLAN.md` |
| 4. Rollout in reviewable PRs | **IN PROGRESS** (stacked draft PRs: PR1 → fortress-overhaul, PR n → PR n-1) | PRs |
| 5. ClaudeSuite / claudesuite.xyz refresh (separate repo `MavProDev/ClaudeSuite`) | NOT STARTED. Owner flagged it needs a major update after the overhaul. Current site copy claims "446 personas / 25 squads / 9 phases", "AIVSS (OWASP v0.1 draft)", "Every finding requires proof-of-exploit"; all must change to match the rebuilt FORTRESS (C3: lead with measured results) and the plugin install path (C5) | site + CLI update |

## Files in this folder
- `00-HANDOFF.md`: this file (state + how to resume)
- `01-PHASE1-AUDIT.md`: verdict, mechanics, component scorecard, findings C1–C6 / H1–H9 / M1–M7 / L1–L4, what to keep, research agenda R1–R11
- `02-LIMITATIONS-AND-VERIFY.md`: access limits + reachability test (A), original unverified claims (B1–B18), owner decisions **answered** (C1–C8), still-unverified items (E)
- `03-RESEARCH.md`: Phase 2 gap matrix (finding → verified current standard → recommended change → source + date), B-claim status table, open items E1–E8, decision C8
- `04-PLAN.md`: Phase 3 upgrade plan (architecture, outputs, done criteria D1–D8, PR sequence 1–9)
- `evidence/`: raw research notes with verbatim quotes for every fact (the record behind `03-RESEARCH.md`)

## How to resume in a new session
Paste this as the first message in a new Claude Code session on this repo:

> Continue the FORTRESS overhaul. Run `git fetch origin fortress-overhaul && git checkout fortress-overhaul`. Read `audit/00-HANDOFF.md`, `audit/01-PHASE1-AUDIT.md`, `audit/02-LIMITATIONS-AND-VERIFY.md` and `audit/03-RESEARCH.md` in full before doing anything. Also read `audit/04-PLAN.md`. If the owner has approved it, start Phase 4 with PR 1 from the plan; otherwise apply the owner's requested changes to the plan first. Do not rely on training data for any standard, ID, date or CVE; verify from primary sources or ask me.

## Network status
- 2026-12-06 (Phase 2 session): the "allow all sites" change had **not** applied to this environment ("ReelDad + Claude 🤖": limited network, empty allowlist). With owner approval, 80 exact hosts were added in 4 batches (standards bodies, NIST, MITRE, OWASP, EU, DoD, vendor docs, OSCAL/FedRAMP/RFC). Still blocked site-side for automated clients: nvd.nist.gov (use services.nvd.nist.gov), dl.dod.cyber.mil, www.cisa.gov, www.iso.org, dodcio.defense.gov, standards.cencenelec.eu; api.github.com is refused for repos outside this session's GitHub scope (use raw.githubusercontent.com / `git clone`). Full table in `02-LIMITATIONS-AND-VERIFY.md` §A0.
- 2026-12-06: the owner switched the environment to "allow all sites". The session that wrote this file was created before that change and stayed blocked: curl and the web-fetch agent both got DNS failures for owasp.org, MITRE, FIRST, NIST, osv.dev and Google Docs. **A new session should have full access. Verify this first.**
- Unrelated CI note: PR #4's `review-with-tracking` check fails because the repo secret `CLAUDE_CODE_OAUTH_TOKEN` is unset or empty. It's not code-related, and the owner was told how to add the secret.

## Key facts established in Phase 1 (don't re-derive)
- Repo: 6 files; `SKILL.md` 5,126 lines / 336,693 bytes (~85k+ tokens), loaded whole per invocation; frontmatter description 1,237 chars.
- Built in 10 commits, 2026-04-12 → 2026-04-29. Default branch `master`.
- AIVSS: OWASP project repo is `OWASP/www-project-artificial-intelligence-vulnerability-scoring-system` (not `www-project-aivss`). Its `index.md` lists **v0.8 PDF released** and **v1.0 Release Candidate** (Google Doc `1b_eqql9bibxxfuAQEW6GNQiulGjhUPOot8LxqX7-Fx4`), plus a "1.0 calculator" at aivss.owasp.org/calculator. v0.8 PDF path: `assets/publications/AIVSS Scoring System For OWASP Agentic AI Core Security Risks v0.8.pdf` (fetchable via raw.githubusercontent.com).
- AIVSS (Phase 2): v0.8 is the latest *released* version; **v1.0 is a Release Candidate** (owner-supplied PDF, matches the calculator exactly; `evidence/scripts/aivss_check.py` reproduces all 10 fixtures). The calculator implements AIVSS 1.0-RC (calculator v1.3.0, a categorical lookup with no arithmetic; source in the repo's `calculator-source/`); v0.8 is called "withdrawn" in its code. FORTRESS's "v0.1" has no source.
- Anthropic ships an official **Claude Security plugin** (v0.13.1). Owner decision C8: FORTRESS **builds on it** as the compliance-evidence layer.
- Owner decisions C1–C8 are recorded in `02-LIMITATIONS-AND-VERIFY.md` §C. Most consequential: C1 compliance-minded orgs; C2 keep compliance outputs but make them *legitimate and verifiable* (→ OSCAL evidence, never determinations); C4 tools when present + flag missing + install instructions; C6 cost no object.
- DISA: **ASD STIG V6R5** (286 rules; CAT is assigned per rule by DISA). The catalog is readable via `POST https://www.cyber.mil/lwr/apex/v68.0/CyberDocumentController/getCyberDocumentCatalogByDocumentLibrary` with `{"documentLibrary":"STIGs"}` (owner-authorized); files download from dl.dod.cyber.mil. The GAPP SRG V1R1 is for released COTS/GOTS, not software in development.
- A monthly routine watches AIVSS versions. Its prefilled issue for v1.0-RC hasn't been filed yet (the owner does that manually).
