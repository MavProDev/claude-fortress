# Running list: limitations, unverified claims, and what I need from you

Rule for this project: **nothing below is treated as fact until verified from a primary source.** Training-data recollections are marked "I believe" and are hypotheses only.

## A. Access limitations in this cloud session (as of 2026-12-06)

| # | Limitation | Effect | What would fix it |
|---|---|---|---|
| A1 | `owasp.org`, `aivss.owasp.org` blocked (DNS fails under network policy) | Can't read OWASP Top 10s, AIVSS site/calculator | Allow these domains in the environment's network settings, **or** send PDFs/screenshots |
| A2 | Direct `WebFetch` tool has been withdrawn mid-session; only a `web-fetch` sub-agent remains | Fetching still possible but indirect; unknown which domains it can reach | Allowlist below; I'll test each domain at the start of Phase 2 |
| A3 | `gh` API scoped to `mavprodev/claude-fortress` only | Can't read OWASP GitHub repos, GHSA advisories via API | Raw files on `raw.githubusercontent.com` worked earlier; otherwise allow `api.github.com` access or send files |
| A4 | AIVSS v1.0-RC is a Google Doc | Login-walled for me | **Please export to PDF (File → Download → PDF) and attach**, or paste |
| A5 | No access to `claudesuite.xyz` / the `npx claudesuite` package checked | Can't confirm the install channel in the README works | Tell me whether ClaudeSuite is real/live and who maintains it |

**Domains I'd like allowlisted for Phase 2** (please add what you're comfortable with):
`owasp.org`, `aivss.owasp.org`, `genai.owasp.org`, `cwe.mitre.org`, `attack.mitre.org`, `atlas.mitre.org`, `first.org`, `nvd.nist.gov`, `csrc.nist.gov`, `osv.dev`, `api.osv.dev`, `cyclonedx.org`, `docs.oasis-open.org`, `docs.github.com`, `code.claude.com`, `docs.claude.com`, `eur-lex.europa.eu`, `digital-strategy.ec.europa.eu`, `dodcio.defense.gov`, `public.cyber.mil`, `nextjs.org`, `react.dev`, `nodejs.org`, `docs.litellm.ai`

## B. Claims inside FORTRESS I could not verify (must be confirmed or removed)

**Skill platform**
- B1. Skill `description` max length (I believe 1,024 chars; FORTRESS's is 1,237). Size guidance for SKILL.md.

**Scoring**
- B2. AIVSS v0.8 / v1.0-RC factors, formula, severity bands (FORTRESS uses a self-filled v0.1 formula).
- B3. CVSS 4.0: race conditions → AT (not AC)? Score computation requires MacroVector lookup? Best offline calculator library.

**Standards IDs / versions**
- B4. OWASP Top 10:2025 final category list (FORTRESS 12.3 has A03 Supply Chain, A05 Injection; example at L1614 says A03 Injection).
- B5. OWASP Top 10 for LLM Apps 2025 list; OWASP Agentic Top 10 exact title + ASI01–10 names; OWASP API Top 10 latest edition.
- B6. CWE current version; 2025 CWE Top 25 ranking (template shows 2023-like order); MITRE mapping guidance (prohibited/discouraged CWEs; "go up to parent" rule); CWE-200 current name.
- B7. MITRE ATLAS current release; every ID in 12.8 (AML.T0058, T0059, T0061, T0062, T0096, T0098, T0099, T0101 especially) and names.
- B8. MITRE ATT&CK current version; T1525 / T1068 appropriateness.
- B9. CycloneDX current spec version (FORTRESS uses 1.5). SARIF properties GitHub code scanning uses (`security-severity`, fingerprints).
- B10. NIST SSDF current version (1.1 vs 1.2 draft/final). CMMC program status and terminology. DISA ASD STIG current version and how CAT is assigned.

**Regulation**
- B11. EU AI Act: high-risk obligation dates (Aug 2 2026?) and any Digital Omnibus delay; Art. 12 scope; penalty tiers; "72-hour" incident claim. prEN 18229-1, ISO/IEC DIS 24970 status. CRA reporting dates/timelines ("24-hour").

**CVE table (L366–376)**
- B12. CVE-2025-55182 (React2Shell) affected range; CVE-2025-29927 affected/fixed versions; CVE-2025-55183 product attribution; CVE-2025-55131 / -55130 (Node); CVE-2026-26118; CVE-2026-32211; CVE-2026-33032 ("MCPwn"); LiteLLM 1.82.7/1.82.8 compromise.

**Volatile persona facts**
- B13. Claude model retirement dates (claude-3-haiku-20240307, claude-haiku-3-5, opus-4/4.1, sonnet-4).
- B14. "Opus 4.7 (Apr 16 2026) tokenizer 1.0–1.35×"; "Task Budget" beta; "xhigh effort standard across Mistral/Gemini/OpenAI/Claude".
- B15. LiteLLM/TeamPCP details and the Wiz report claims (Trivy, Checkmarx KICS, OpenVSX, Telnyx).
- B16. Vendor/benchmark claims: a16z 37% / 5-of-17 stats, GPT-5.4 Pro pricing, Cohere R7B pricing, GPT-5.4 75% OSWorld, Grok Computer / Muse Spark dates, OpenAI Agents SDK "Sandbox Agents v0.13.6".
- B17. Counter-proof example: "Next.js 14+ Server Actions include CSRF tokens by default" (I believe it's an Origin/Host check).

**CI**
- B18. `actions/checkout@v6` exists/current; claude-code-action permission model for commenters.

## C. Decisions only you can make (needed before Phase 3 planning)

1. **Who is FORTRESS for?** Solo/indie devs and vibecoders · small teams' pre-merge checks · compliance-minded orgs · all of the above. This decides whether the compliance artifacts survive.
2. **Compliance outputs** (STIG CAT, CMMC, POA&M, AUTHORIZE snapshot, public security page): cut, keep but heavily reframed, or move to an optional add-on?
3. **Branding**: keep "446 personas / 25 squads" as a headline, or reframe as checklists and lead with measured results?
4. **Tooling stance**: may FORTRESS shell out to real tools when present (semgrep, osv-scanner, syft/cdxgen, a CVSS calculator) and look up live CVE data, or must it stay pure-prompt?
5. **Distribution**: is ClaudeSuite real and should it remain the primary install path? Interest in packaging as a Claude Code **plugin** (skill + subagents + hooks)?
6. **Budget expectations**: acceptable token/time cost for a full audit vs. quick mode.
7. **Specific gripes or goals** from real use, if you've run it.

## D. Session/continuity notes
- Scratchpad notes are ephemeral; the durable record is this `audit/` folder. See `00-HANDOFF.md`.
