# A2 — AIVSS (R2/B2) and CVSS v4.0 (R3/B3) verification
All sources fetched 2026-12-06 with curl -sL through the session proxy. Downloads are in /tmp/claude-0/s/654302941968/scratchpad/dl/<name>/.
Repo paths: SKILL.md = /home/user/claude-fortress/SKILL.md

## R2 / B2 — OWASP AIVSS

### R2.1 What FORTRESS claims
- SKILL.md L53, L1711, L4479, L4544: the source is "OWASP AIVSS v0.1 draft (April 2026)". FORTRESS says it filled in parts the draft left unspecified.
- L4483-4496: 10 factors AAL/TAAB/PSM/MANE/ACS/DEP/LMC/OE/IR/RC, each scored 0-3.
- L4500-4504: AARS=(sum/30)*10; ThM=1+AARS/10 (1.0-2.0); AIVSS=round(min(10, CVSS*ThM*(1-MitF)),1); MitF in {0, .25, .50}.
- L4517-4522: bands Critical 9-10 / High 7-8.9 / Medium 4-6.9 / Low 0.1-3.9.
- L4525-4533: worked example: CVSS 8.1 x 1.77 = 14.3, capped at 10.0.
- L4542: "Honesty caveats (paraphrased from the OWASP draft)".

### R2.2 Project sources
- index.md (https://raw.githubusercontent.com/OWASP/www-project-artificial-intelligence-vulnerability-scoring-system/main/index.md). It exists on both main and master (both returned 200). Quotes:
  - "New Publication: AIVSS v0.8 Released ... AIVSS Scoring System For OWASP Agentic AI Core Security Risks"
  - "Try the AIVSS 1.0 calculator: https://aivss.owasp.org/calculator/"
  - "AIVSS v1.0 Release Candidate (Google Doc): https://docs.google.com/document/d/1b_eqql9bibxxfuAQEW6GNQiulGjhUPOot8LxqX7-Fx4/edit?tab=t.0"
- Publication history, from a blob-less git clone of the repo (anonymous read):
  - `62f0f54 2025-07-28 Add AIVSS v0.5 publication`
  - `192898a 2026-03-18 Update publications: add AIVSS v0.8 as main download, archive v0.5`
  - `a8c547a 2026-10-22 Add AIVSS 1.0 reference calculator.`
  - `2026-12-01 Add AIVSS 1.0 game and v1.0 release candidate links to homepage`
  - The repo's first commit is dated 2025-04-27.
- **No "v0.1" publication exists in the repo.** The only published PDFs are v0.5 and v0.8. FORTRESS's "v0.1 draft (April 2026)" is UNVERIFIED and probably wrong. I also checked the v0.5 PDF: its formula is `AIVSS_Score = ((CVSS_Base_Score + AARS) / 2) × ThM` (v0.5 PDF, line ~2172 of the text). That formula does not match FORTRESS either.

### R2.3 AIVSS v0.8 PDF
URL: https://raw.githubusercontent.com/OWASP/www-project-artificial-intelligence-vulnerability-scoring-system/main/assets/publications/AIVSS%20Scoring%20System%20For%20OWASP%20Agentic%20AI%20Core%20Security%20Risks%20v0.8.pdf (HTTP 200, 4,596,969 bytes, 98 pages; pdfinfo Producer "Google Docs Renderer")
- Exact title: "AIVSS Scoring System For OWASP Agentic AI Core Security Risks v0.8".
- Date: the PDF itself states none (no CreationDate metadata, no date in the text). The repo commit date is 2026-03-18, and announcement commits followed on 2026-03-19.
- Factor scale: "Each factor is scored on a 3-point scale. This score (0.0, 0.5, or 1.0) is the direct input for the AARS Equation".
- The 10 factors, quoted in order: "1. Execution Autonomy (Autonomy) 2. External Tool Control Surface (Tools) 3. Natural Language Interface (Language) 4. Contextual Awareness (Context) 5. Behavioral Non-Determinism (Non-Determinism) 6. Opacity & Reflexivity (Opacity) 7. Persistent State Retention (Persistence) 8. Dynamic Identity (Identity) 9. Multi-Agent Interactions (Multi-Agent) 10. Self-Modification (Self-Mod)". Each has a 0.0/0.5/1.0 rubric in Table 2.
- Formula (Section 3.3.1 and 3.4.0), verbatim:
  - "AARS = (10 - CVSS_Base) * (Factor_Sum / 10) * ThM"
  - "AIVSS = (CVSS_Base + AARS) * Mitigation_Factor"
  - "4. Report the final score: AIVSS = RoundHalfUp(AIVSS_raw, 1)"
- ThM (Table 4a) is based on exploit maturity, not on the factors: "Attacked (A) ... 1.00 / Proof-of-Concept (P) ... 0.97 / Unreported (U) ... 0.50". The text also says "Default Value: Use 0.97 (Proof-of-Concept)."
- Mitigation_Factor (Table 4b) is multiplicative: "No/Weak Mitigation 1.00 / Partial Mitigation 0.83 / Strong Mitigation 0.67". The text also says "Default Value: Use 1.0".
- CVSS input: "AIVSS requires CVSS v4.0 as its baseline scoring input. Practitioners should not use CVSS v3.1 scores".
- Bands (Section 3.5.2): "Critical: 9.0 – 10.0 / High: 7.0 – 8.9 / Medium: 4.0 – 6.9 / Low: 0.1 – 3.9 ... adopted from CVSS severity band conventions".
- Ordinal caveat (Section 3.2): "AIVSS scores are not interval data ... Do not average scores across findings ... Interpret findings by Severity Band, not decimal precision."
- Worked examples (Section 3.6; all assume ThM 0.97 and MF 1.0):
  - 9.4 to 9.9
  - 8.7 to 9.7
  - 7.1 to 9.4
  - 9.4 to 10.0
  - 7.4 to 9.3
  - 5.8 to 8.9
  - 6.9 to 9.2
  - 9.3 to 9.7
  - 5.3 to 8.3
  - 2.1 to 7.1
  - Example: "AARS = (10 - 9.4) * 0.90 * 0.97 = 0.5238 ... AIVSS_raw = (9.4 + 0.5238) * 1.0 = 9.9238 ... 9.9".
  - I checked the CVSS vectors of the first four examples and 3.6.6 with `cvss` 3.6. All match the scores the PDF gives (9.4, 8.7, 7.1, 9.4, 5.8).
- Saturation: there is no min() cap, because the formula is bounded by construction. CVSS + (10-CVSS)*f*t is at most 10 and reaches 10 only if Factor_Sum=10 and ThM=1.0, or when the raw score is 9.95 or more and rounds up (example 3.6.4: 9.9529 rounds to 10.0). In practice, though, scores pile up in Critical: 8 of the 10 PDF examples are Critical, and 7 of those 8 are 9.2 or higher.
- Known defect: with MF=0.67 the score can drop below the CVSS base (for example 9.3*0.67=6.2). The OWASP calculator's legacy module says so: "under v0.8, MF=0.67 could return a score below the CVSS base, which is incoherent" (calculator-source/aivss_calc/legacy.py).

### R2.4 v1.0 Release Candidate (Google Doc 1b_eqql9bibxxfuAQEW6GNQiulGjhUPOot8LxqX7-Fx4)
- I made one plain fetch of https://docs.google.com/document/d/1b_eqql9bibxxfuAQEW6GNQiulGjhUPOot8LxqX7-Fx4/export?format=txt.
- docs.google.com answered with a redirect to doc-0s-9k-docstext.googleusercontent.com/export/... rather than a login page, so the doc looks publicly exportable. The session's egress proxy then refused the googleusercontent host ("connect_rejected, HTTP 403").
- **UNVERIFIED. To read it, the owner needs to export the doc as PDF, or the googleusercontent export host needs to be allowlisted.** I did not try any workarounds.
- Indirect evidence of RC content comes from the reference calculator code, which cites "AIVSS 1.0 specification, Section 6.8, Table 6", "Section 6.6" (Effect Class ladder) and "Table 5" (U). See R2.5.

### R2.5 aivss.owasp.org/calculator
- https://aivss.owasp.org/calculator/ (HTTP 200). The page reads "OWASP AIVSS 1.0 · Reference Calculator" and "AIVSS is read from a published lookup table by the CVSS-BTE band and the Agentic Effect Class, and is never lower than the unchanged CVSS-BTE shown beside it."
- https://aivss.owasp.org/calculator/py/manifest.json returns `"calculator_version": "1.3.0"` and `"packages": ["cvss==3.6"]`, with bundle py/aivss_calc.zip. The page runs the Python package in Pyodide (web/engine.js loads pyodide, then micropip-installs the packages, then unpacks the bundle). The formula is not in the JS itself; it is in the Python bundle.
- The public source is in the same OWASP repo under `calculator-source/` (Apache-2.0, pyproject `name = "aivss-calc"`, `version = "1.3.0"`, `dependencies = ["cvss>=3.6,<4", ...]`). versions.py sets: `SPEC_VERSION = "1.0"`, `RUBRIC_VERSION = "1.3.0"`, `WEIGHT_SET_ID = "v1-2026-10"`. The latest commits are 2026-12-01 to 2026-12-03 (Merge PR #47 "aivss-field-test-fixes").
- **The v1.0 model is completely different from v0.8 and from FORTRESS.** It has no arithmetic. From lookup.py:
  - "AIVSS is read from a published table keyed by the FIRST qualitative band of CVSS-BTE and the Agentic Effect Class. No arithmetic is performed: A0 and AX: AIVSS equals CVSS-BTE unchanged ... A1 and A2: AIVSS is the higher of the band's cell value and CVSS-BTE."
  - TABLE_6, A1/A2 cell by CVSS band: None 0.0/0.0; Low 5.5/7.1; Medium 7.5/8.9; High 8.7/9.5; Critical 9.7/10.0.
- Five categorical metrics (ai_metrics.py):
  - LC Language-Mediated Control: D, I, M, N, X
  - CP Context Persistence: C, S, N, X
  - AP Agentic Control Propagation: L, C, N, X
  - RH Reward Hacking: D, P, N, X
  - ES Extension Binding Surface: W, M, N, X
- "Labels are ordinal categories, never numbers: no arithmetic is performed on them."
- Effect Class ladder, quoted: A2 if `ap=="L" or (lc in D,I and cp=="C") or (lc in D,I and rh=="D")`; A1 if `lc in D,I or cp in S,C or ap=="C" or rh=="D"`; AX if any classifying metric is X; otherwise A0.
- ES feeds only the informative "Agentic Uplift U" (Table 5, values 0-10). "No decision uses U and it is never added to CVSS."
- Vector prefix: `AIVSS:1.0/LC:_/CP:_/AP:_/RH:_/ES:_`, published beside the CVSS v4.0 vector.
- The CVSS-BTE score comes from the Red Hat `cvss` library (`CVSS4(vector).scores()[0]`).
- The calculator has an optional Conformance Level 2 track, "SSVC / BOD 26-04" remediation timeline. It is labelled non-binding.
- v0.8 status: legacy.py is titled "Annex B -- the withdrawn AIVSS v0.8/v0.9 agentic uplift model. INFORMATIVE ONLY ... The construction risks double-counting, treats ordinal factors as additive, and creates severity inflation".

### R2.6 FORTRESS vs v0.8 vs v1.0: what differs
| Aspect | FORTRESS (L4477-4545) | AIVSS v0.8 (PDF) | AIVSS 1.0 (calculator 1.3.0) |
|---|---|---|---|
| Version claimed | "v0.1 draft (April 2026)" (no such publication found) | v0.8, commit 2026-03-18 | spec 1.0 RC; calc 1.3.0, Dec 2026 |
| Agentic inputs | 10 factors AAL,TAAB,PSM,MANE,ACS,DEP,LMC,OE,IR,RC, 0-3 | 10 different factors (Autonomy..Self-Mod), 0/0.5/1.0 | 5 categorical metrics LC,CP,AP,RH,ES |
| AARS | (sum/30)*10, a 0-10 risk score | (10-CVSS)*(Factor_Sum/10)*ThM, an uplift into the remaining gap | none |
| ThM | 1+AARS/10, derived from factors (1.0-2.0) | exploit maturity 0.50/0.97/1.00 | replaced by CVSS Threat metric E inside CVSS-BTE |
| Combination | CVSS x ThM x (1-MitF), min 10 | (CVSS+AARS) x MF | max(CVSS-BTE, Table6[band][class]) for A1/A2; else CVSS-BTE |
| Mitigation | MitF 0/.25/.50, subtractive | MF 1.0/0.83/0.67, multiplicative | none as a factor (assessed through CVSS environmental metrics) |
| Saturation | yes: rounds to 10.0 when CVSS x ThM >= 9.95. With ThM 1.5 (all factors mid) that is any CVSS >= 6.63; with ThM 1.77 it is >= 5.62 | bounded at 10 by construction, but clusters in Critical | by design, every Critical CVSS with A2 gives 10.0 and every High with A2 gives 9.5 (coarse, but intentional and published) |
| Floor | can go below CVSS when MitF > 0 | can go below CVSS when MF < 1 (a known defect) | never below CVSS-BTE |
| Bands | 9/7/4/0.1 | same | FIRST qualitative bands |
- FORTRESS reuses the *names* AARS, ThM and Mitigation_Factor from the OWASP drafts but gives them different meanings and values. Its factor set appears in neither published PDF (v0.5 or v0.8). The "paraphrased from the OWASP draft" label (L4542) does not hold up. The ordinal caveat does echo v0.8 Section 3.2, but the "draft v0.1" caveat has no source.
- Illustration with FORTRESS's worked example (CVSS 8.1, a High band). The v1.0 class depends on LC/CP/AP/RH, which FORTRESS does not collect, so these figures are assumptions:
  - A1 gives max(8.1, 8.7) = 8.7.
  - A2 gives 9.5.
  - v0.8 with a Factor_Sum of about 7.5 gives 8.1 + 1.9*0.75*0.97 = 9.48, which rounds to 9.5.
  - FORTRESS gives 10.0.

### R2.7 Recommended change
1. Replace Section 12.10 with the AIVSS 1.0 lookup model:
   - Collect LC, CP, AP, RH and ES per finding.
   - Derive the Effect Class with the ladder.
   - AIVSS = CVSS-BTE for A0/AX, or max(CVSS-BTE, Table 6 cell) for A1/A2.
   - Emit `AIVSS:1.0/LC:x/CP:x/AP:x/RH:x/ES:x` alongside the CVSS vector.
   - Mark the result provisional whenever any of LC/CP/AP/RH is X.
   - Cite calculator 1.3.0 / spec 1.0 RC, and note the RC text is unverified until the Google Doc is exported.
2. Better still, compute it with the OWASP `aivss_calc` package or the web calculator, so the LLM never does the arithmetic.
3. If FORTRESS must keep v0.8 for compatibility, implement it exactly as written, label it "v0.8 (withdrawn per OWASP calculator Annex B)", and drop the made-up factors, ThM and MitF.
4. Fix "v0.1 draft (April 2026)" at L53, L1711, L4479 and L4544, and fix the L4542 "paraphrased" claim.
5. Rewrite or remove the 10.0 worked example (L4525-4537) and the L1730 example.

## R3 / B3 — CVSS v4.0

### R3.1 Race conditions: AT, not AC
- FORTRESS claim at SKILL.md L4283-4285: "AC (Attack Complexity): Requires race conditions, specialized configurations, or conditions beyond attacker control? -> H". L4287-4289 describes AT only as "deployment topology/configuration".
- Verified fact: in 4.0, race conditions belong to **AT:P**, not AC:H. "Specialized configurations" belong to neither, because the Base metrics assume the vulnerable configuration.
  - Spec (https://www.first.org/cvss/v4.0/specification-document, "Document Version: 1.2"), AC: "This metric is meant to capture security mechanisms utilized by the vulnerable system, and does not relate to the amount of time or attempts it would take for an attacker to succeed, e.g. a race condition."
  - AC:H covers "Evasion of exploit mitigation techniques ... (ASLR) or data execution prevention (DEP)" and "Obtaining target-specific secrets".
  - AT:P: "A race condition must be won to successfully exploit the vulnerability ... The attack may need to be launched multiple times" and "Network injection ... (e.g. vulnerabilities requiring an on-path attacker)."
  - Spec on configuration: "if a specific configuration is required for an attack to succeed, the vulnerable system should be assessed assuming it is in that configuration."
  - FAQ (https://www.first.org/cvss/v4.0/faq): "Attack Requirements: EXTERNAL CHALLENGES: Deployment and execution conditions or variables of the vulnerable system must be overcome. Examples include: race conditions or on-path network injection".
  - User Guide (https://www.first.org/cvss/v4.0/user-guide): "CVSS v4.0 aims at addressing this by splitting the current AC definition in two metrics ... Attack Complexity ... (defensive measures) ... Attack Requirements - Reflect the prerequisite conditions of the vulnerable component".
  - Examples page (https://www.first.org/cvss/v4.0/examples), regreSSHion CVE-2024-6387: `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P` = 8.2. The rationale gives "Attack Complexity High: Attackers must be able to defeat mitigations ... ASLR" and "Attack Requirements Present: An attacker must defeat a race condition".
- Recommended change:
  - AC:H only for bypassing security-enhancing mechanisms (ASLR/DEP etc.) or obtaining target-specific secrets.
  - AT:P for a race that must be won, or for on-path/MITM positioning.
  - Remove "specialized configurations" from both. Assume the vulnerable configuration; site-specific conditions go in Environmental (MAC/MAT).

### R3.2 How the score is computed
- FORTRESS: L1563-1585 has the LLM "estimate" the score from the vector. The sanity tables at L1589-1595 and L4342-4347 imply a monotone, CVSS-3-like mapping.
- Verified fact: the score comes from a lookup table plus interpolation. There is no closed-form formula.
  - Spec Section 8.2: "The score of a MacroVector is defined by a lookup table ... The score of a vector within each MacroVector is defined by interpolation."
  - The spec defines 6 equivalence sets: EQ1 AV/PR/UI, EQ2 AC/AT, EQ3 VC/VI/VA, EQ4 SC/SI/SA, EQ5 E, EQ6 VC/VI/VA+CR/IR/AR.
  - Spec Section 8.1 on how the table was built: "gather the 15 million CVSS-BTE vectors into 270 disjoint equivalence sets".
  - Spec Section 8.3: "A complete list of all MacroVectors and associated scores can be found in the cvss_lookup.js file ... https://github.com/FIRSTdotorg/cvss-v4-calculator/blob/main/cvss_lookup.js".
  - You can compute it by algorithm: the 270-entry table plus the mean-proportional-distance interpolation. It is not practical to do by hand or mentally, so an LLM "estimate" will often be wrong.
- Proof inside SKILL.md: L1585 shows `CVSS 4.0: 7.3 (estimated) — CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`. That vector actually scores **8.7 (High)** (`cvss` 3.6, the library the official calculator came from).
- The sanity bands contradict the official algorithm (`cvss` 3.6 results):
  - "Remote + No Auth + Partial Impact | 7.0–8.9": AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N = 6.9 (Medium); the VC:L-only variant is also 6.9.
  - "Local + High Auth + No Subsequent Impact | 2.0–4.0": AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N = 8.4 (High).
  - "Physical access only | 0.1–3.9, re-evaluate if above 4.0": AV:P/.../VC:H/VI:H/VA:H/SC:N/SI:N/SA:N = 7.0 (High); with SC/SI/SA:H it is 8.6.
  - "Local + Auth + Partial | 4.0–6.0": AV:L/PR:L/VC:L/VI:L/VA:L = 4.8 (consistent).
  - So the "Mandatory cross-check" would push an LLM to "re-evaluate" correct vectors.
- Recommended change:
  - Compute scores with a library: Python `cvss` (Red Hat) `CVSS4(vector).base_score`, or the FIRST calculator URL `https://www.first.org/cvss/calculator/4.0#<vector>`.
  - Have the LLM produce only the vector.
  - Delete the score-range sanity tables, or turn them into vector-level checks, for example "AV:P implies the finding needs physical access", rather than score ranges.
  - Fix the L1585 example to 8.7, or change the vector.

### R3.3 Official calculator and reference implementation
- https://www.first.org/cvss/calculator/4.0 frames /cvss/calculator/cvsscalc40. That page loads cvss_config.js, cvss_lookup.js?v=5, cvss_score.js, max_composed.js, max_severity.js, metrics.js and app.js (Vue), and credits "Red Hat, and contributors". These are the same files as github.com/FIRSTdotorg/cvss-v4-calculator (anonymous clone; HEAD c5b0d40 2024-08-19 "Merge pull request #3 from RedHatProductSecurity/main"; an earlier fix was "bed6f2f 2024-06-11 Merge pull request #58 from pandatix/fix/eq3eq6").
- FAQ, "List of Calculator Libraries": "Origin of the official calculator RedHatSecurity : https://github.com/RedHatProductSecurity/cvss". The other ports it lists are:
  - pandatix js-cvss and go-cvss
  - akshatvaid cvss-v4-node-api
  - emo-crab nvd-cvss (Rust)
  - bjedwards cvss4py
  - cvss.typ
  - perl-CVSS
- The FAQ adds: "The CVSS SIG makes no guarantees about the accuracy of the scoring output. Validate the use of these libraries with the guidance in this FAQ entry" (reference set of about 50k vectors in the FIRST CVSS resources repo).

### R3.4 Offline libraries (registry data, checked 2026-12-06)
| Package | Registry URL | Latest | Published | 4.0? |
|---|---|---|---|---|
| cvss (PyPI, Red Hat) | https://pypi.org/pypi/cvss/json | 3.6 | 2025-08-04T10:50:12Z | yes ("CVSS2/3/4 library"); 3.0 released 2024-01-24 |
| cvss4py / cvss4 (PyPI) | https://pypi.org/pypi/cvss4py/json, https://pypi.org/pypi/cvss4/json | 404 | not on PyPI | (cvss4py is GitHub-only per FAQ) |
| ae-cvss-calculator (npm, metaeffekt) | https://registry.npmjs.org/ae-cvss-calculator | 1.0.13 | 2026-06-26T08:38:10Z | yes ("Supports CVSS versions 2.0, 3.0, 3.1 and 4.0", class Cvss4P0) |
| @pandatix/js-cvss (npm; FAQ-listed) | https://registry.npmjs.org/@pandatix%2fjs-cvss | 0.4.4 | 2024-03-01T20:39:13Z | yes ("[X] CVSS 4.0") |
| cvss4 (npm, rohitcoder) | https://registry.npmjs.org/cvss4 | 1.0.7 | 2025-01-01T10:47:37Z | claims 3.0/3.1/4.0 base scores; not FAQ-listed |
| cvss (npm, aaronmccall) | https://registry.npmjs.org/cvss | 1.0.5 | 2019-01-03 | no (pre-4.0) |
- The Red Hat repo has tags v3.6, v3.5, v3.4. Its latest commit is "2f14909 2025-08-04 Version 3.6".
- Recommendation: Python `cvss>=3.6` is the FAQ-designated origin of the official calculator, and OWASP's AIVSS 1.0 calculator pins it too (`cvss==3.6`). For JS, @pandatix/js-cvss is FAQ-listed but was last published in 2024; ae-cvss-calculator is more recently maintained but is not FAQ-listed.

### R3.5 Severity bands
- FORTRESS (L4342-4347): 9.0-10 Critical / 7.0-8.9 High / 4.0-6.9 Medium / 0.1-3.9 Low. It omits None 0.0.
- Spec Table 22, "Qualitative severity rating scale": "None 0.0 / Low 0.1 - 3.9 / Medium 4.0 - 6.9 / High 7.0 - 8.9 / Critical 9.0 - 10.0 ... The use of these qualitative severity ratings is optional".
- Recommended change: the bands are fine. Add None = 0.0, but drop the "Typical Profile" column (see R3.2).

### R3.6 Hand-check with `pip install cvss==3.6` (venv, python -I)
- CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N gives 9.3 Critical. This matches the FIRST examples page, CVE-2022-26134: "v4.0 Base 9.3".
- regreSSHion vector …/AC:H/AT:P/…/E:P gives 8.2. This matches the FIRST examples.
- The AIVSS v0.8 PDF vectors give 9.4, 8.7, 7.1 and 5.8, matching the PDF.
- Race modelled as AC:L/AT:P vs AC:H/AT:N (otherwise AV:N/PR:N/UI:N/H/H/H/N/N/N): both give 9.2, because they fall in the same EQ2 level. So the misclassification changes the vector string and its semantics, but not always the number.
