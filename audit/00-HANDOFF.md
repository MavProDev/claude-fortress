# FORTRESS overhaul — session handoff (read this first)

**Project:** Modernize FORTRESS (`SKILL.md`, a Claude Code security-audit skill) to legitimate, current standards.
**Owner's rules:** No assumptions, no corner-cutting. Anything that can't be verified from a primary source goes on the limitations list, and the owner gets asked (they can provide PDFs, links, screenshots). Nothing is changed in `SKILL.md`/`README.md` until the owner approves the Phase 3 plan.

## Phases
| Phase | Status | Output |
|---|---|---|
| 1. Deep audit (read-only) | **DONE 2026-12-06** | `01-PHASE1-AUDIT.md` |
| 2. Research vs. audit findings | NOT STARTED, blocked on owner inputs (see `02-LIMITATIONS-AND-VERIFY.md` sections A and C) | `03-RESEARCH.md` (gap matrix) |
| 3. Upgrade plan (owner approves) | NOT STARTED | `04-PLAN.md` |
| 4. Rollout in reviewable PRs | NOT STARTED | PRs |

## Files in this folder
- `00-HANDOFF.md`: this file (state + how to resume)
- `01-PHASE1-AUDIT.md`: verdict, mechanics, component scorecard, findings C1–C6 / H1–H9 / M1–M7 / L1–L4, what to keep, research agenda R1–R11
- `02-LIMITATIONS-AND-VERIFY.md`: access limits, every unverified claim (B1–B18), owner decisions needed (C1–C7)

## How to resume in a new session
Paste this as the first message in a new Claude Code session on this repo/branch:

> Continue the FORTRESS overhaul. Read `audit/00-HANDOFF.md`, `audit/01-PHASE1-AUDIT.md`, and `audit/02-LIMITATIONS-AND-VERIFY.md` in full before doing anything. Then start Phase 2 (research) per agenda R1–R11 using the owner's answers/attachments I give you. First test which allowlisted domains are reachable and update section A. Do not rely on training data for any standard, ID, date, or CVE; verify from primary sources or add it to the limitations list and ask me. Record everything in `audit/03-RESEARCH.md` as a gap matrix (audit finding → current standard/practice → recommended change → source URL + date checked). Do not modify SKILL.md or README.md.

## Network status
- 2026-12-06: the owner switched the environment to "allow all sites". The session that wrote this file was created before that change and stayed blocked: curl and the web-fetch agent both got DNS failures for owasp.org, MITRE, FIRST, NIST, osv.dev and Google Docs. **A new session should have full access. Verify this first.**
- Unrelated CI note: PR #4's `review-with-tracking` check fails because the repo secret `CLAUDE_CODE_OAUTH_TOKEN` is unset or empty. It's not code-related, and the owner was told how to add the secret.

## Key facts established in Phase 1 (don't re-derive)
- Repo: 6 files; `SKILL.md` 5,126 lines / 336,693 bytes (~85k+ tokens), loaded whole per invocation; frontmatter description 1,237 chars.
- Built in 10 commits, 2026-04-12 → 2026-04-29. Default branch `master`.
- AIVSS: OWASP project repo is `OWASP/www-project-artificial-intelligence-vulnerability-scoring-system` (not `www-project-aivss`). Its `index.md` lists **v0.8 PDF released** and **v1.0 Release Candidate** (Google Doc `1b_eqql9bibxxfuAQEW6GNQiulGjhUPOot8LxqX7-Fx4`), plus a "1.0 calculator" at aivss.owasp.org/calculator. v0.8 PDF path: `assets/publications/AIVSS Scoring System For OWASP Agentic AI Core Security Risks v0.8.pdf` (fetchable via raw.githubusercontent.com).
- A monthly routine watches AIVSS versions. Its prefilled issue for v1.0-RC hasn't been filed yet (the owner does that manually).
