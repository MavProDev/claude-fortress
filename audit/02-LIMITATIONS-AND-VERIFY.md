# Running list: limitations, unverified claims, and what I need from you

Rule for this project: **nothing below is treated as fact until verified from a primary source.** Training-data recollections are marked "I believe" and are hypotheses only.

## A. Access limitations in this cloud session

### A0. Reachability test, 2026-12-06 (Phase 2 session)
Finding: the "allow all sites" change did **not** apply to this session's environment ("ReelDad + Claude 🤖", network = *limited*, empty allowlist). At session start every research domain returned a proxy `403 CONNECT tunnel failed`, except code.claude.com, docs.claude.com, nodejs.org, raw.githubusercontent.com, api.github.com, github.com, registry.npmjs.org and pypi.org. With owner approval, 60 exact hosts were added to the environment allowlist in 3 batches (see `00-HANDOFF.md`). Re-test with `curl -s -o /dev/null -w "%{http_code}" https://<host>/`:

| Host | Before | After | Note |
|---|---|---|---|
| owasp.org, aivss.owasp.org, genai.owasp.org | 000 | 200 | |
| cwe.mitre.org, attack.mitre.org, atlas.mitre.org | 000 | 200 | |
| www.first.org | 000 | 200 | |
| nvd.nist.gov | 000 | **403** | Site-side bot block (HTTP/2 403 from NVD itself, not the proxy). Use the NVD API at services.nvd.nist.gov instead (allowlisted in batch 3) |
| csrc.nist.gov | 000 | 200 | |
| osv.dev / api.osv.dev | 000 | 200 / 404 | api.osv.dev has no root page (404 is normal); API endpoints work |
| cyclonedx.org, docs.oasis-open.org | 000 | 200 | |
| docs.github.com | 000 | 302 | Redirect to localized page (reachable) |
| code.claude.com / docs.claude.com | 302 / 301 | 302 / 301 | docs.claude.com redirects to platform.claude.com/docs |
| eur-lex.europa.eu | 000 | 200 | |
| digital-strategy.ec.europa.eu | 000 | 301 | Reachable |
| dodcio.defense.gov | 000 | **403** | Site-side block on automated clients. CMMC facts may need owner screenshots/PDFs |
| public.cyber.mil | 000 | 302 | Reachable (redirect) |
| nextjs.org, react.dev, vercel.com | 000 | 200 | |
| nodejs.org | 307 | 307 | Reachable |
| docs.litellm.ai | 000 | 200 | |
| docs.google.com | 000 | 302 | Reachable, but the AIVSS v1.0-RC doc is still login-walled (see A4) |
| claudesuite.xyz | 000 | 200 | Live; see A5 |
| www.cve.org / cveawg.mitre.org | 000 | 200 / 404 | cveawg root 404 is normal; `/api/cve/<id>` works |
| www.wiz.io | 000 | 200 | |
| www.cisa.gov | 000 | **403** | Site-side block. KEV status taken from the CVE record's CISA ADP container where present |
| agentskills.io | — | 308 | Reachable (redirect) |

### A1–A5 (original list, updated)
| # | Limitation | Status 2026-12-06 |
|---|---|---|
| A1 | owasp.org / aivss.owasp.org blocked | **Resolved** (allowlisted) |
| A2 | Direct WebFetch withdrawn | Moot: curl now works for allowlisted hosts |
| A3 | `gh` API scoped to this repo only | Still true for authenticated `gh`; unauthenticated public REST at api.github.com and raw.githubusercontent.com work |
| A4 | AIVSS v1.0-RC is a login-walled Google Doc | See `03-RESEARCH.md` §R2 for the result of one unauthenticated export attempt |
| A5 | claudesuite.xyz / npm package unverified | **Resolved**: site live; npm `claudesuite` latest 1.3.2 (modified 2026-05-25), maintainer `reeldad`, repo `github.com/MavProDev/ClaudeSuite` (the owner's). Its FORTRESS card still says "AIVSS (OWASP v0.1 draft)", "446 personas, 25 squads, 9 phases", so it must be updated alongside the overhaul (separate repo) |
| A6 | nvd.nist.gov, dodcio.defense.gov, www.cisa.gov block automated clients site-side | Use APIs/alternate primary sources; owner PDFs/screenshots if a fact can only come from these sites |

## B. Claims inside FORTRESS I could not verify (must be confirmed or removed)

> **Phase 2 status (2026-12-06):** every B-claim has been researched against primary sources. The per-claim verdict table is in `03-RESEARCH.md` §2, and the remaining open items are in §E below. The original list is kept unchanged for traceability.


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

## C. Owner decisions (answered 2026-12-06)

| # | Question | Owner's answer |
|---|---|---|
| C1 | Who is FORTRESS for? | **Compliance-minded orgs** |
| C2 | Compliance outputs (STIG CAT, CMMC, POA&M, AUTHORIZE snapshot, public page) | **"FIX THEM! They should be legitimate verifiable compliance outputs."** Keep them, but every output must be legitimate and verifiable. See `03-RESEARCH.md` §R8 for what that requires and where a static AI review hits hard limits |
| C3 | Branding | **Reframe, lead with measured results.** Personas become internal checklists; no "446/25" headline |
| C4 | Tooling stance | **Use tools when present, and also flag missing essentials and give instructions for getting them** |
| C5 | Distribution | **ClaudeSuite + a Claude Code plugin** |
| C6 | Budget | **Cost no object** (thoroughness over cost in every mode) |
| C7 | Real-world use / gripes | **Hasn't run it much**, so there's no field data. The benchmark in the Phase 3 plan is the only evidence source |
| C9 | May FORTRESS ship a derived ASD STIG rule index? | **Option (a)**: ship rule IDs, DISA's CAT, CCIs and FORTRESS's own one-line summaries; link to the public download for full text. Decided by the session under the owner's "don't be overly cautious" guidance |
| C8 | Relationship to Anthropic's official Claude Security plugin (raised in Phase 2) | **Build on it**: FORTRESS becomes the compliance-evidence layer. It ingests Claude Security / scanner SARIF, adds AI/agentic checklists, verifies, maps to standards, and emits OSCAL + reports, with a lighter standalone scan when the plugin isn't installed |

## E. Still unverified after Phase 2 (owner help wanted)
See `03-RESEARCH.md` §E for detail. Summary:
- ~~E1: AIVSS v1.0-RC text~~ **Resolved 2026-12-06** (owner PDF; evidence A7). Status is *Release Candidate*, not final.
- ~~E2: DISA ASD STIG~~ **Resolved 2026-12-06** (owner authorized the cyber.mil API; ASD V6R5, 286 rules; evidence A7).
- **E3:** prEN 18229-1 / ISO/IEC DIS 24970 status (iso.org, CEN blocked). **E4:** CISA attestation / Secure-by-Design pages (cisa.gov blocked).
- **E5–E8:** minor or moot items (MCPwn exploitation claims, NVD rate limits, benchmark licences, vendor trivia, cdxgen version conflict).

## D. Session/continuity notes
- Scratchpad notes are ephemeral; the durable record is this `audit/` folder. See `00-HANDOFF.md`.
