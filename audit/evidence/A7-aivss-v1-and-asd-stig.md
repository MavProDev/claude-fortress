# A7: AIVSS v1.0 (owner-supplied PDF) and DISA ASD STIG V6R5 (owner-authorized fetch)

Checked 2026-12-06 by the lead session. Resolves open items E1 and E2 from `03-RESEARCH.md`.

## 1. AIVSS v1.0: source and status

**Source document.** The owner exported the Google Doc to PDF and attached it.
- Title: "OWASP AIVSS — Agentic AI Vulnerability Scoring System V1.0"
- 40 pages, produced by the Google Docs renderer
- SHA-256 `ed102588c0028785c3e952a0fa087e1cfe00561892ca76c1fa5802a2e42a7e06`
- The PDF isn't committed (licensing); the doc is at https://docs.google.com/document/d/1b_eqql9bibxxfuAQEW6GNQiulGjhUPOot8LxqX7-Fx4/edit
- The owner also attached the v0.8 PDF (98 pages, SHA-256 `a2abbd215f0d7790d273c30a893a09c0dc37a6c109765eb0363c01af897fd9af`). It's the same document already analysed in A2.

**Status: Release Candidate, not a final release.** The project page (https://raw.githubusercontent.com/OWASP/www-project-artificial-intelligence-vulnerability-scoring-system/main/index.md, fetched 2026-12-06) says:
- "New Publication: AIVSS v0.8 Released" (still the headline release)
- "AIVSS v1.0 Release Candidate (Google Doc)"
- "Try the AIVSS 1.0 calculator"

The PDF itself carries no "draft"/"RC" label, but the project page is the authority. FORTRESS must call it **"AIVSS v1.0 (Release Candidate)"** until OWASP announces a final release. This corrects the earlier wording in `03-RESEARCH.md` and A2, which said "AIVSS 1.0" without the RC qualifier.

### Verbatim key rules (PDF section numbers)
- §1: "A scoring methodology based on CVSS v4.0, with categorical agentic metrics, Effect Class and uplift via lookup tables only (no ordinal arithmetic), plus remediation timing via SSVC/BOD."
- §1: "The reference calculator, aivss-calc 1.3.0, implements the model (Section 9.3)."
- §1 evidentiary status: Tables 5 and 6 "are policy settings, to be calibrated in use with a team of independent expert raters … Until that calibration is reported, the AIVSS value is a policy-based severity extension of CVSS."
- §3.1 "Forbidden: +, *, weighted sums, averages, or CVSS + f(U) formulas." (FORTRESS's current formula breaks this rule.)
- §3.4 Applicability: the path must meet both "Model-directed goal pursuit" and "Action selection or sequencing". The calculator "refuses to score a path that fails either one".
- §4.1: findings carry OWASP Top 10 for Agentic Applications 2026 IDs (ASI01–ASI10). §4.2: use CSA MAESTRO for threats outside ASI.
- §5.3 AC/AT for agentic paths: "Nondeterministic model output that makes repeated attempts necessary meets this condition [AT:P]" … "Score AC:H only when the attacker must evade or circumvent a security-enhancing technique, such as an input filter or guardrail … model variability alone is not AC:H." Planted content read by the agent: "score UI:N and score the dependence on that use once, as AT:P".
- §5.4 Non-overlap: anything a CVSS metric can represent must be scored there. Table 4 lists what's forbidden in uplift (tool blast radius, privileges, UI, reachability, DoS, missing logs, ethics/bias/jailbreak "safety", EPSS, etc.).
- §6.1–6.5 metric values:
  - LC ∈ {D, I, M, N, X}
  - CP ∈ {C, S, N, X}
  - AP ∈ {L, C, N, X}
  - RH ∈ {D, P, N, X}. RH:N needs `rh_evidence`, either a test or an architecture review.
  - ES ∈ {W, M, N, X}
- §6.6 ladder ("The first matching rule wins. No arithmetic."):
  - A2: AP:L; or LC∈{D,I} with CP:C; or LC∈{D,I} with RH:D
  - A1: LC∈{D,I}, or CP∈{S,C}, or AP:C, or RH:D
  - AX: any of LC/CP/AP/RH is X
  - A0: otherwise
- Table 5 (U, informative only):
  - A0/AX: 0/1/2
  - A1: 3/5/6
  - A2 and RH≠D: 7/8/9
  - A2 and RH:D: 8/9/10
  - Columns are ES:N/M/W. "implementations MUST NOT use U to adjust CVSS-BTE".
- Table 6 (AIVSS):
  - None row: 0.0
  - A1 / A2 by band: Low 5.5/7.1, Medium 7.5/8.9, High 8.7/9.5, Critical 9.7/10.0
  - A0 and AX use CVSS-BTE unchanged
  - Rule is "the higher of that cell value and CVSS-BTE"
- §6.8 domain profiles may replace A1/A2 cells. They must be named and versioned, and scores from different tables must not be compared.
- §6.9 vector: `AIVSS:1.0/LC:_/CP:_/AP:_/RH:_/ES:_`, written on its own line after the CVSS vector. When any of LC/CP/AP/RH is X, also report the min/max class and AIVSS, `x_metrics` and `reassess_by`. "A provisional result MUST NOT be the sole basis for accepting risk or approving a release."
- §7.1 exploit-maturity ladder sets CVSS E:
  - KEV → E:A
  - Other exploitation intel → E:A
  - Public PoC → E:P
  - No evidence after completing the ladder → E:U
  - Unresolved → E:X
  - "A red-team exercise run against the assessed system does not set E by itself."
- §7.2 EPSS is metadata only. §7.3 Conformance Level 2 uses SSVC with the CISA BOD 26-04 table; an A2 result advances the timeline one tier, and the BOD baseline is always reported.
- §9.1 minimum report fields (Conformance Level 1): finding_id, path_id, ASI/MAESTRO category, cve_id, agentic_applicability, cvss_vector, cvss_score, cvss_nomenclature, the E ladder rung, LC/CP/AP/RH/ES, Effect Class plus min/max, provisional, U, aivss plus min/max, x_metrics, reassess_by, aivss_table, assessor/tool/version/timestamp, evidence references, rh_evidence.
- §9.2 "When a model assigns the CVSS vector or LC, CP, AP or RH, a human assessor SHOULD confirm those values before the score is published, and the report SHOULD record in its assessor field (Section 9.1) that a model assigned them." This applies directly to FORTRESS's design: it must show that a model assigned the values and ask the human to confirm them.
- §9.4 one field test so far (Lambros 2026, 48 paths, 7 AI-model assessors). Human calibration is still pending.

### Independent reproduction (deterministic check)
`audit/evidence/scripts/aivss_check.py` re-implements §6.6, Table 5 and Table 6 straight from the PDF text. It computes CVSS with Red Hat `cvss` 3.6 and checks against OWASP's `calculator-source/examples/asi-top10-summary.json`. Result, run 2026-12-06:
- All 10 ASI fixtures match the published CVSS-BT, U and AIVSS values in PDF Table 9.
- The §6.9 conformance cases pass: (LC:N, CP:N, AP:N, RH:X) gives AX, and (LC:N, CP:N, AP:L, RH:X) gives A2.
- §8.2 (CVSS-BT 2.1 → AIVSS 7.1) and §8.3 EchoLeak (7.8 → 8.7) pass.
- MISMATCHES: 0.

Run it with: `python3 -m venv v && v/bin/pip install cvss==3.6 && curl -sO https://raw.githubusercontent.com/OWASP/www-project-artificial-intelligence-vulnerability-scoring-system/main/calculator-source/examples/asi-top10-summary.json && v/bin/python audit/evidence/scripts/aivss_check.py asi-top10-summary.json`

## 2. DISA ASD STIG V6R5

The owner authorized the session to call cyber.mil's public catalog API itself (2026-12-06).

**How the catalog was read.** The cyber.mil STIG Document Library is a Salesforce LWR site. Its component `c/cyberDocumentTable` calls an Apex method; the request format was found in the page's view bundle (`/webruntime/view/c6c5e2cf…/sTIGs_Document_Library_view`: `baseUri:"/lwr/apex/v68.0"`, `basePath:"/"+apexClass+"/"+apexMethod`).
- Request: `POST https://www.cyber.mil/lwr/apex/v68.0/CyberDocumentController/getCyberDocumentCatalogByDocumentLibrary` with body `{"documentLibrary":"STIGs"}`. It returned HTTP 200 and 414 records with fields `FileName`, `DownloadLink`, `DownloadType`, `UploadDate`, `Classification`.
- Unclassified files open their `DownloadLink` directly. The signed-URL Apex class is guest-restricted ("You do not have access to the Apex class named 'S3FileDownloadController'") and isn't needed.
- Catalog entry: "Application Security and Development STIG - Ver 6, Rel 5", UploadDate 2026-10-05, https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_ASD_V6R5_STIG.zip
- Downloaded with HTTP 200, 1,343,542 bytes, SHA-256 `b73e8a74d591982d49cdc9e0c5c0023b37ab87d91f3f3f150d6dab8baa23c435`.

**Zip contents:**
- `U_ASD_V6R5_Manual_STIG/U_ASD_STIG_V6R5_Manual-xccdf.xml`
- `U_ASD_V6R5_Overview.pdf`
- `U_ASD_V6R5_Revision_History.pdf`
- `U_ASD_STIG_V4_Release_Memo.pdf`
- `U_Readme_SRG_and_STIG.pdf`

**XCCDF facts (parsed):**
- Title "Application Security and Development Security Technical Implementation Guide"
- version 6; status "accepted" dated 2026-08-25; release-info "Release: 5 Benchmark Date: 30 Sep 2026"
- **286 rules**: severity high **34** (CAT I), medium **230** (CAT II), low **22** (CAT III)
- Each rule has a Group ID (`V-222387`), a Rule ID (`SV-222387r960735_rule`), a STIG ID in `<version>` (`APSC-DV-000010`), a severity, and `<ident>` legacy IDs plus **CCI** (e.g. `CCI-000054`). CCIs map to NIST SP 800-53 controls, so the chain is: finding → ASD rule → DISA's CAT → CCI → 800-53.

**CAT definitions** (ASD V6R5 Overview §1.3, verbatim):
> "Severity Category Codes (referred to as CAT) are a measure of vulnerabilities used to assess a facility or system security posture. Each security policy specified in this document is assigned a Severity Category Code of CAT I, II, or III."
> CAT I: "Any vulnerability, the exploitation of which will directly and immediately result in loss of Confidentiality, Availability, or Integrity."
> CAT II: "Any vulnerability, the exploitation of which has a potential to result in loss of Confidentiality, Availability, or Integrity."
> CAT III: "Any vulnerability, the existence of which degrades measures to protect against loss of Confidentiality, Availability, or Integrity."

So DISA assigns the CAT to each policy/rule in the STIG. FORTRESS's current approach, which derives CAT from CVSS using these generic definitions (SKILL.md L1655–1668), isn't how CAT works. A legitimate output cites the rule (V-ID / APSC-DV ID) and copies its published severity.

**ASD vs the new GAPP SRG.** "General Application (GAPP) SRG - Ver 1, Rel 1" (catalog UploadDate 2026-11-18; Overview dated 06 November 2026, https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_GAPP_V1R1_SRG.zip). Its Overview §1.1 says:
> "This SRG specifies security requirements for commercial-off-the-shelf (COTS) or government-off-the-shelf (GOTS) applications in networked environments." … "This SRG is for use with fully released and supported applications. For guidance concerning security practices of software in development, the Application Security and Development Security Technical Implementation Guide (STIG) must be followed."

The ASD STIG is therefore the correct DISA source for a code-review tool. GAPP is relevant only to deployed COTS/GOTS products.

**Owner-supplied STIG FAQ text (pasted in chat 2026-12-06), relevant points:**
- Q "Are all applications subject to the Application Security and Development STIG?" A "Yes … The Scope section of the STIG clarifies that it applies to all DoD developed, architected, and administered applications and systems connected to DoD networks, including custom-developed systems."
- "The future format for STIG publication is XCCDF output."
- "Does DISA certify products for use in the DoD? No."
- No STIG → use the most relevant SRG.

The FAQ text doesn't include CAT definitions; those come from the Overview PDF above.

**Redistribution.** The Overview (§1.4) says where to obtain STIGs ("Those without a common access card (CAC) … can obtain the STIG from https://public.cyber.mil/") but grants no explicit redistribution rights. Nothing from the zip is committed except identifiers, counts and short quotes; whether FORTRESS may vendor a rule index is owner decision C9.

**Still open:** which of the 286 rules a static code review can legitimately give evidence for. That's a Phase 3/4 classification task over the XCCDF check text, with each rule reviewed by a human.

## 3. Host notes
- `https://www.cyber.mil/lwr/apex/v68.0/...` works for guest Apex reads; the `/webruntime/api/lwr/...` prefix returns 501.
- `dl.dod.cyber.mil` file paths download fine (HTTP 200); only its root page returns 403.
- `s3.us-gov-west-1.amazonaws.com` (one catalog link uses it) is not allowlisted (403).
