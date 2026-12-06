# FORTRESS — Phase 1 Audit (read-only)

**Date:** 2026-12-06 · **Scope:** every line of every tracked file (`SKILL.md` 5,126 lines, `README.md`, 2 CI workflows, `.gitignore`, `LICENSE`) at commit `5e17d1d`.
**Method:** full sequential read + internal-consistency cross-checking. No external sources were consulted in this phase — every claim about the outside world that I could not confirm is listed in `02-LIMITATIONS-AND-VERIFY.md`, not asserted here.

---

## 1. Verdict

**"Half-legit" is accurate.** The *architecture ideas* are good and resemble how serious AI-assisted review should work (approval gates, never auto-fix, grounding checks, counter-proofs, anti-confirmation-bias, positive findings, serial fix application). The *execution layer* is not trustworthy as written:

- It **cannot run as specified** — the squad arithmetic is impossible, two of five modes have no procedure, and the persistence model can't support the delta/verify/diff features it advertises.
- It **costs ~85k+ tokens before reading a single line of user code** (336 KB prompt loaded whole), and its description exceeds the skill-description length limit (verification pending).
- Its **numbers look official but aren't**: CVSS 4.0 scores "estimated" by hand (4.0 can't be computed that way), an AIVSS formula FORTRESS partly invented that saturates at 10.0, STIG categories derived from CVSS, CMMC "N/110 practices" coverage, an ATO-style "AUTHORIZE" recommendation, and "coverage" metrics that measure whether a persona *exists*, not whether anything was tested.
- It **hardcodes volatile facts** (CVE ranges, model retirement dates, incident details, vendor stats, April-2026 benchmark claims) that rot and that I could not verify; at least two look wrong on internal evidence alone.
- It has **never been measured**: no tests, no benchmark repos, no detection or false-positive rate. "If it has a vulnerability, Fortress finds it" is unbacked.

Bottom line: worth keeping as a **design and a checklist corpus**, but it needs a structural rebuild, not a patch.

---

## 2. What FORTRESS actually does (mechanics, as written)

A single Claude Code skill (`SKILL.md`). When `/fortress [mode]` is invoked, the entire file is loaded into the main agent, which acts as **orchestrator**:

| Phase | What the prompt instructs |
|---|---|
| 0 RECON | Glob inventory, read manifests/configs/docs (never `.env`), check a hardcoded CVE table, read ≤30 "security-critical" files, STRIDE table, manifest-only CycloneDX 1.5 SBOM, offer to run semgrep/npm audit/etc., load `.fortress/` history, classify scope, recommend squads → **Gate 1** |
| 1 ASSEMBLY | Evaluate grep/glob heuristics, cap squads (8 full / 5 quick), merge, build per-squad "context packets", assign every source file (≤20 per squad, sub-squads uncapped) |
| 2 ASSAULT | Dispatch `general-purpose` subagents in batches of 3–5; each "embodies" 15–25 personas, reads its files, returns raw JSON with a `SQUAD_COMPLETE` sentinel; re-dispatch once on failure |
| 3 VALIDATION | Orchestrator re-reads cited files: grounding (file/line/identifier), 4 counter-proofs, dedupe by line overlap, fix-dependency graph, coverage map |
| 4 REPORT | Map each finding to CWE, CVSS 4.0, OWASP Web/LLM/Agentic, NIST 800-53, SSDF, STIG CAT, ATT&CK, ATLAS, AIVSS; confidence; write 10 artifacts; **Gate 2** (approve/reject/defer each) |
| 5 EXECUTE | Stash, branch, checkpoint commit, apply fixes bottom-up with Edit, syntax-check, commit per fix, run build + tests |
| 5b INTEGRATION | Subagent checks cross-file breakage; up to 3 fix cycles; final build/test; **Gate 3** (show diff) |
| 6 DEBRIEF | Write `.fortress/last-audit.md`, `known-patterns.md`, `deferred.md`, `coverage-map.md`; hero-metrics box |

Persona library: 446 one-line checklist items across 24 numbered squads (1–23, 25) + Red Team. Standards reference tables (Section 12) and grep heuristics (Section 14) close the file.

---

## 3. Component scorecard

| Component | Lines | Verdict | Why |
|---|---|---|---|
| Frontmatter / intro / "Model Agnosticism" | 1–58 | **Rewrite** | 1,237-char marketing description; unverifiable claims ("Mythos"); no instructions |
| Modes | 25–90 | **Rewrite** | verify/diff have no procedure; quick mode breaks persistence |
| Core rules, gates, scope classification | 41–142 | **Keep (tighten)** | Strong safety posture |
| Execution log | 143–263 | **Simplify** | Useful idea, over-specified, fabricated timing metrics |
| Phase 0 recon | 265–671 | **Fix** | Good tiering; CVE table + SBOM + time estimates are wrong approach |
| Phase 1 assembly | 672–875 | **Rewrite** | Squad math impossible; heuristics over-fire |
| Phase 2 dispatch + squad prompt | 876–1198 | **Fix** | Good contract idea; fragile JSON, "every persona × every file" |
| Phase 3 validation | 1199–1521 | **Keep core, fix** | Best part of the design; needs independent verifier + rule fixes |
| Phase 4 enrichment | 1522–1790 | **Rewrite** | Scoring math, pseudo-compliance, duplicate/disagreeing tables |
| Phase 4 artifacts (10) | 1792–2746 | **Cut to essentials** | ~950 lines of templates; several artifacts misleading |
| Phase 5 / 5b execution | 2747–3270 | **Fix** | Sound flow; real git-safety bug; wrong verifier commands |
| Phase 6 debrief | 3271–3598 | **Rewrite state model** | Can't support delta/verify/diff |
| Section 11 personas | 3600–4196 | **Keep as checklists, prune** | Good coverage corpus; ~27k tokens; runtime-only + filler items |
| Section 12 standards | 4198–4546 | **Rewrite + verify** | Stale/contradictory; replace scoring with tools |
| Section 14 heuristics | 4548–5126 | **Rewrite** | Substring greps fire on almost any repo |
| README | — | **Rewrite** | Overclaims; drifts from SKILL.md |
| CI workflows | — | **Replace** | Generic boilerplate; nothing validates the skill |

Token weight (approx., bytes/4 — real count is higher): Persona taxonomy ~27k · Phase 0 ~6k · Phase 4 ~6k + ~4k templates · Phase 3 ~5.5k · Section 12 ~5.6k · Phase 2 ~4.5k · Section 14 ~4.4k.

---

## 4. Findings

Severity here = impact on FORTRESS working correctly and honestly. Line refs are `SKILL.md` unless noted.

### CRITICAL — the protocol cannot work as specified

**C1. Context cost and skill format.** 336,693 bytes (~85k+ tokens) are loaded on every invocation, before any user code is read, leaving the orchestrator a fraction of its window for 9 phases of work. The frontmatter `description` is **1,237 characters**; I believe the Agent Skills limit is 1,024 (to verify). No progressive disclosure: personas, standards tables, heuristics and HTML templates are all inline. L4194 claims "the full taxonomy is never loaded into a single agent's context," which is false — the orchestrator loads all of it.

**C2. Squad arithmetic is impossible.** 7 squads are always-active (1–5, 22, Red Team; L591–601, L684–694) but the cap is 8 (full/focused) and 5 (quick) (L714–718), and "small projects" get 3–5 total squads (L616). Quick mode cannot even seat its mandatory squads; full mode leaves exactly one slot for every conditional squad. Meanwhile "every source file must be assigned" (L823) with ≤20 files per squad and sub-squads exempt from the cap (L815) → a 1,000-file repo implies 50+ subagents. The cap is fiction in both directions.

**C3. The state model can't support delta / verify / diff.** `last-audit.md` stores only counts and is overwritten each run (L3279–3306). Finding IDs (`F-NNN`) are renumbered per run, with no fingerprints. So the delta report's "new / resolved / regressed" (L2566–2600), diff mode, and verify mode have nothing to match against. Quick mode stops at Phase 4 (L68–72) yet Phase 6 is what writes `last-audit.md` → a quick audit leaves no baseline at all (and L3275 "Phase 6 always runs" contradicts the quick-mode sequence).

**C4. Two of five modes are unspecified.** `verify` and `diff` exist only as one-line pipelines (L80–90). Diff mode is self-contradictory: "compare current codebase state" yet "does not run a new audit."

**C5. Git-safety bug that can leak secrets into history.** Step 5.1 runs `git stash push` (no `-u`, so untracked files stay) and then `git add -A && git commit -m "checkpoint"` (L2780–2798) — committing **every untracked file**, including un-ignored secrets, scratch files and `.fortress/reports/`. The stash is "popped after Phase 6" onto a different branch (conflict risk), and "revert all" is `git reset --hard` (L3245), which destroys any other work on the branch. None of this asks permission before touching the user's stash and branch.

**C6. Scoring math is not sound.** (a) CVSS 4.0 scores come from the spec's MacroVector lookup, not a formula — an LLM "estimating" the number from a vector will be wrong routinely; the sanity bands (L1589–1595, L4342–4347) are CVSS-3-style intuition. (b) The CVSS tree puts race conditions under AC:H (L4284), which I believe is 3.1 semantics; in 4.0 that moved to AT (to verify). (c) AIVSS: FORTRESS admits it filled in unspecified parts of the formula itself (L4479), yet labels its caveats "paraphrased from the OWASP draft" (L4542). The formula `CVSS × (1..2)` capped at 10 **saturates** — the worked example turns 8.1 into 10.0 (L4527–4533); almost any agentic finding with CVSS ≥ ~5.7 and mid factors becomes 10.0, so it can't discriminate. And it's v0.1, while OWASP is at v0.8 + v1.0-RC.

### HIGH — legitimacy and correctness

**H1. Pseudo-compliance outputs.** STIG CAT derived from CVSS, with "OR could cause loss of C/I/A" making nearly everything CAT I (L1655–1668) — real STIG categories come from specific STIG rules. "CMMC 2.0 L2 N/110 practices" (L2157–2172), "DISA STIG ASD ~N% coverage" (L2213, L2659), and a Snapshot that issues **AUTHORIZE / AUTHORIZE WITH CONDITIONS / REMEDIATE FIRST** — RMF authorization-to-operate language — from an AI static scan (L2611–2669). The disclaimers don't undo the impression these create; that's a credibility and liability risk.

**H2. Coverage metrics measure the persona list, not testing.** "CWE Top 25 coverage" = "at least one persona's techniques target it" (L1457–1465). The OWASP API Top 10 "N/10" (L1825, L2185, L2656) has no mapping step or reference table anywhere. These numbers go into hero boxes and the public page.

**H3. Standards data is stale or self-contradictory** (internal evidence; details to verify in Phase 2):
- L1614 example `A03:2025 (Injection)` contradicts FORTRESS's own table (12.3: A03 = Software Supply Chain Failures, A05 = Injection).
- CWE Top 25 "(2025)" template shows rank 1 = CWE-787, rank 2 = CWE-79 (L2205), which matches the 2023 ordering as I remember it.
- 12.1 claims to cover "all CWEs referenced by the persona library" but lacks prototype pollution, ReDoS, mass assignment, session fixation, log injection, and others; 12.3 maps to CWE *categories* (CWE-16, -937, -1035) that MITRE disallows for vulnerability mapping; `CWE-000` (L1115) isn't a CWE; "go up to the parent when ambiguous" (L1558) is the opposite of MITRE mapping guidance as I understand it.
- Two disagreeing ATT&CK tables (4.2g vs 12.7) and two disagreeing ATLAS tables (4.2h has 5 IDs, 12.8 has 16); 12.6 has SR-3 but the 4.2d menu doesn't. Poor fits: T1068 for web IDOR, T1525 for CI injection.
- SSDF mapped only to its 4 practice groups (near-useless; practices like PW.4 are the useful level). CycloneDX `specVersion 1.5`. EU AI Act Articles 9/10/12/14/15 applied to any repo, although they govern *high-risk* systems, with no classification step. "OWASP Agentic Security Initiatives" naming.

**H4. Hardcoded volatile facts, unverified, some likely wrong.** CVE table (L366–376): the Next.js CVE-2025-29927 range "11.1.4–15.2.2" ignores backported fixes; CVE-2025-55183 is attributed to Next.js Server Actions, while I believe it's a React Server Components issue. Model retirement dates (S3#17), LiteLLM/TeamPCP incident details (S1#23), "Opus 4.7 tokenizer +35%" (S14#23), "xhigh effort standard across all vendors" (S14#6), vendor stats and benchmark claims (S23#15–19, S25 context). L384 says "flag if >6 months behind latest," but the skill never looks up what "latest" is.

**H5. Validation isn't independent.** The orchestrator that wrote the context packets also judges the findings, in its own crowded context (contradicting L269 "orchestrator never holds the codebase"). "Multi-squad corroboration → HIGH confidence" (L1361) treats agreement between same-model agents as strong evidence. The confidence rules contradict each other: L1370 says don't penalize single-squad findings; L1768–1770 make single-squad findings MEDIUM/LOW, and the MEDIUM definition is logically garbled. Counter-proof 3 deletes "unreachable" findings outright (L1295) instead of downgrading them. The counter-proof example "Next.js 14+ Server Actions include CSRF tokens" (L1268) is, I believe, inaccurate (to verify).

**H6. Detection heuristics fire on almost every repo.** These are substring matches: Squad 12 on `order`, `total`, `price`, `fee`, `balance`, `sol` (which also matches `console` and `solution`); Squad 11 on `role`, `password`, `register`; Squad 13 on `SELECT`, `query(`, `execute(`; Squad 23 on `agent`; Squad 17 on any `.github/workflows/*.yml`; Squad 21 on `Serialize` (every Rust/serde project) and `JSON.parse`; Squad 15 on `**/*skill*`. "Conditional" squads are effectively always on, which then collides with C2. Squad 25 has no Section 14 entry. Two different merge rules exist: Step 1.2 says merged squads inherit *all* personas, while L5126 says keep one and add *key* personas, and lists different pairs.

**H7. Persona framing pushes fabrication.** "Apply every persona to every file" (L1064), with 15–25 personas per squad, is not feasible. Many personas need runtime or infra evidence that static code can't give (HTTP/2 HPACK, request smuggling, dangling DNS, log time-sync, rate-limit bypass by IP rotation, alerting, model jailbreak resistance, membership inference). Combined with mandatory proof-of-exploit, that invites invented proofs. Some items aren't security at all (IPv6 transition, O(n²) scaling, API versioning). The Red Team includes social-engineering and physical-proximity attackers, which the limitations header explicitly excludes.

**H8. Nondeterminism is never acknowledged.** Two runs on the same code produce different findings, yet the trend, delta and "improving/declining" logic (L2602–2605, L3577–3582) treats run-to-run count differences as real change.

**H9. Zero evaluation.** No tests, no seeded-vulnerability benchmark, no measured recall or false-positive rate, and no CI checking the skill itself. The README's "If it has a vulnerability, Fortress finds it" and "most comprehensive … available" are unbacked.

### MEDIUM

**M1. Internal inconsistencies and stale cross-references:**
- Persona counts: 92 vs 95 (L3606 vs L4187).
- Artifact count: "10-artifact" with 9 listed (L13–16); "N of 9 [or 10]" (L249).
- SBOM path: `.sbom.json` vs `-sbom.json` (L486 vs L2001/L2737).
- POA&M says Gate 2 is Step 4.12 (L2245); it's 4.13.
- Fix graph "Step 3.5" (L2822); it's 3.4.
- Overdue items "Step 0.2" (L3414); it's 0.6.
- Stale squad names "AI/ML Model Security and LLM & Prompt Injection" (L1607, L1693).
- "Conditional squads 6–21" ignores 23 and 25 (L605, L680).
- Squad 22 sits under the "Context-Triggered" header but is always-active.
- Persona cross-ref "Section 12.5" for model dates (S3#17).
- Scope block `FULL|PARTIAL|FOCUSED|DIFF` (L1806) conflicts with the scope-classification tiers.
- Batches "4 at a time" (L859) vs "3–5" (L894).
- Section numbering: no Sections 1–10 titled, no 13, no Squad 24.
- The public page invents its own 4-phase scheme.

**M2. SARIF isn't code-scanning-ready.** No `security-severity` rule property, no `partialFingerprints`, `startColumn` hardcoded to 1, no `endLine`, a bogus `informationUri`, a "limitations header in SARIF metadata section" that doesn't exist in SARIF, and `CWE-000` as a rule ID.

**M3. SBOM isn't a real SBOM.** It covers direct dependencies from manifests only, with no transitive dependencies, hashes or purls. A proper tool (syft, cdxgen) should be used when available.

**M4. Phase 5 runs untrusted code without saying so.** It executes the repo's own build and test scripts and `npx` (which may download packages) without explicit warning. Broken verifier commands: `javac -d /dev/null` (`-d` needs a directory) and `make -n` (not a syntax check). Revert logic only handles "last commit."

**M5. Artifact sprawl.** 10 artifacts (~950 template lines, including 235 lines of inline HTML/CSS). Rejected and deferred items are stored three times (POA&M, `risk-acceptances.md`, `deferred.md`). The public page leans on vanity metrics ("Attack Scenarios Tested", "Verification Layers") and an emoji, and still carries "inspired by a project's public security tab" left over from the SolScore scrub.

**M6. Fabricated timing.** Time estimates (5–40 min, "batches × 4 min") and a "phase > 30 min" diagnostic, though the model has no reliable clock.

**M7. Prompt filler.** Marketing and name-drops that cost tokens and add no instructions: "Model Agnosticism", Mythos, Mjolnir MÍMIR, Aikido, Shannon, Fenrir APS, Crosby Legal, Cognition, 11x, Serval, Alma, a16z stats, and a CFAA legal claim.

### LOW / repo hygiene

- **L1 README:** phases numbered 1–9 while SKILL.md uses 0–6 + 5b; overclaims; the `npx claudesuite install fortress` channel and claudesuite.xyz are unverified.
- **L2 CI:** both workflows are stock claude-code-action boilerplate. The PR-review prompt asks about "database queries" and "test coverage" in a markdown-only repo. Actions aren't SHA-pinned (FORTRESS's own persona S1#4 would flag this). `claude.yml` grants `contents: write`. Nothing lints the skill: frontmatter length, internal counts, cross-refs, links.
- **L3 Versioning:** none. "FORTRESS Protocol v{version}" is never defined, the SBOM tool version is hardcoded to `1.0.0`, and there's no CHANGELOG.
- **L4 History:** the whole repo was built in 10 commits between 2026-04-12 and 2026-04-29.

---

## 5. What's genuinely good — keep these

1. **Safety posture.** Never auto-fix; three approval gates; discovery in parallel, execution serial; risk-acceptance rationale captured.
2. **Grounding checks.** File exists, line valid and relevant, fix references real identifiers, with small line corrections allowed. This is the single most valuable anti-hallucination mechanism here.
3. **Counter-proof concept.** Framework mitigation, upstream sanitization, reachability, and known-pattern checks that flag but never suppress.
4. **Anti-confirmation-bias.** Zero-finding areas get *more* attention next time, and history is advisory only.
5. **Positive findings** and a **mandatory limitations header**.
6. **Scope classification.** "FORTRESS-sufficient" vs "needs professional supplement" is honest framing.
7. **Structured subagent return contract** with a completion sentinel and re-dispatch.
8. **Fix dependency graph**, bottom-up application, and an integration-verification agent.
9. **The persona corpus as checklists.** Broad coverage, with genuinely modern items: rules-file backdoors, slopsquatting, MCP tool poisoning and rug pulls, A2A, NHI, computer-use.
10. **Never reading `.env`**, and recon tiered to save context.

---

## 6. Phase 2 research agenda (derived from the findings above)

| # | Question | Feeds |
|---|---|---|
| R1 | Current Claude Code **skill spec and best practice**: description limit, size guidance, supporting files, `allowed-tools`, argument hints, subagent definitions (`.claude/agents`), hooks, plugins as a distribution channel | C1, architecture |
| R2 | **AIVSS v0.8 and v1.0-RC**: factors, formula, bands, terminology; whether a reference calculator exists | C6 |
| R3 | **CVSS 4.0** spec and calculator: AC vs AT semantics; reliable libraries for computing scores offline | C6 |
| R4 | **OWASP** Top 10:2025 final, LLM Top 10 2025, Agentic Top 10 (exact name and IDs), API Top 10 status | H3 |
| R5 | **CWE**: current version, 2025 Top 25 list, mapping guidance (prohibited/discouraged), AI-specific CWEs | H3 |
| R6 | **MITRE ATLAS** current release and technique IDs; **ATT&CK** current version and whether code-flaw mapping is even appropriate | H3 |
| R7 | **SARIF** for GitHub code scanning (required and recommended properties); **CycloneDX** current spec and generators | M2, M3 |
| R8 | **Compliance framing**: what an honest mapping to NIST 800-53 / SSDF (1.1 vs 1.2) / CMMC / STIG / EU AI Act looks like for static code review, versus what should be cut | H1 |
| R9 | **State of the art in LLM code-security review**: how strong tools structure detection, independent verification, dedupe/fingerprinting, and evaluation (benchmarks with seeded vulnerabilities) | H5, H7, H8, H9 |
| R10 | **Live vulnerability data**: OSV / GHSA / NVD access patterns so CVE checks are looked up, not hardcoded; verify every CVE in the current table | H4 |
| R11 | Verify each hardcoded volatile claim (model retirement dates, LiteLLM incident, EU AI Act dates, CRA timelines, vendor claims): keep, fix, or delete | H4, M7 |
