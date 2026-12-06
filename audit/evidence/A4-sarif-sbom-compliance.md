# A4 — SARIF / SBOM / compliance framing (B9, B10, B11, R7, R8, + R8b)

Worker: A4. All facts checked 2026-12-06 by fetching with `curl -sL` through the session proxy. Downloads in
`/tmp/claude-0/s/654302941968/scratchpad/dl/` (untrusted, parsed with `python3 -I`). Line numbers are for
`/home/user/claude-fortress/SKILL.md`. "UNVERIFIED" means I could not fetch a primary source; it does not mean the claim is false.

## Hosts blocked from this session (allowlist these if verification is needed)
| Host | Result | Needed for |
|---|---|---|
| www.cyber.mil (public.cyber.mil 302-redirects here), dl.dod.cyber.mil | proxy 403 (CONNECT refused) | DISA ASD STIG version, XCCDF zip, rule IDs, CAT definitions |
| ncp.nist.gov | proxy refused | NIST National Checklist Program STIG listing (alternate source for the STIG version) |
| dodcio.defense.gov | site 403 | CMMC pages, L2 Assessment Guide |
| www.federalregister.gov full text / govinfo.gov / www.ecfr.gov | FR full text 302s to unblock.federalregister.gov; govinfo and ecfr proxy 403 | full rule text. **The FR JSON API works**, and its `excerpts` field was used to quote 32 CFR 170 |
| pages.nist.gov | proxy refused | OSCAL docs site. Worked around with a `git clone` of github.com/usnistgov/OSCAL |
| www.fedramp.gov; github.com/GSA/fedramp-automation (git asks for credentials, so it was probably moved or renamed); raw.githubusercontent for that repo returns 404 | blocked / not found | FedRAMP POA&M template and required fields |
| www.cisa.gov | site 403 | Secure by Design pledge, Secure Software Development Attestation Form |
| www.rfc-editor.org, www.ietf.org, datatracker.ietf.org | proxy refused | RFC 9116 security.txt |
| standards.cencenelec.eu | proxy 403 | JTC 21 work programme (prEN 18229-1 status) |
| www.iso.org | site 403 | ISO/IEC DIS 24970 status |
| api.github.com and github.com/*/releases (HTML) | 403: "GitHub access to this repository is not enabled for this session" | release dates. Worked around with `git ls-remote` and shallow clones (tag and commit dates) |

---

## B9 / R7 — SARIF

**FORTRESS claim** (L2014–2117): SARIF v2.1.0; rules keyed `CWE-{id}`; tags `["security","CWE-{id}"]`; `startColumn: 1`
hard-coded; no `endLine`; no `partialFingerprints`; no `security-severity`; no `help`; `informationUri: https://github.com/{repo}/FORTRESS`;
limitations header "in the metadata section of the SARIF artifact" (L1538); `CWE-000` when no CWE applies (L1115).

**Verified facts**
1. **The current OASIS Standard is SARIF 2.1.0 Plus Errata 01 (28 Aug 2023). SARIF 2.2 is only a Committee Specification Draft.**
   - https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html: "Static Analysis Results Interchange Format (SARIF) Version 2.1.0 Plus Errata 01 OASIS Standard incorporating Approved Errata 28 August 2023".
   - https://docs.oasis-open.org/sarif/sarif/v2.2/sarif-v2.2.md: "Static Analysis Results Interchange Format (SARIF) Version 2.2 … Committee Specification Draft 01 … 09 October 2026".
   - FORTRESS's `$schema` URL (raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json) resolves (HTTP 200). GitHub's example uses `https://json.schemastore.org/sarif-2.1.0.json`. Both are fine.
2. **GitHub code scanning supports only 2.1.0.** https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning: "Code scanning only supports SARIF version `2.1.0`."
3. **Properties GitHub marks "Required"** (same page, Supported properties tables):
   - sarifLog: `$schema`, `version`, `runs[]`. run: `tool.driver`, `results[]`. toolComponent: `name`, `rules[]`.
   - reportingDescriptor: `id`, `shortDescription.text`, `fullDescription.text`, **`help.text`** (FORTRESS omits this). Recommended: `help.markdown`, `properties.precision`, `properties.security-severity`.
   - result: `message.text`, `locations[]`, **`partialFingerprints`**.
   - physicalLocation: `artifactLocation.uri`, `region.startLine`, **`region.startColumn`, `region.endLine`, `region.endColumn`** (all marked Required).
   - Quote: "You must supply an explicit value for any property marked as 'required'. The empty string is not supported for required properties."
4. **`security-severity`** (rule-level, `properties.security-severity`): "(Recommended only for security rules) If you include a value for this field, results for the rule are treated as security results. A string representing a score that indicates the level of severity, a value that is greater than 0.0 up to 10.0, for security queries (`@tags` includes `security`) … Code scanning translates numerical scores as follows: over 9.0 is `critical`, from 7.0 to 8.9 is `high`, from 4.0 to 6.9 is `medium` and from 0.1 to 3.9 is `low`. A value of 0.0 or any other value outside the given range is regarded as having no security severity."
   - **Design consequence:** this is a property of the *rule*, not of the result. FORTRESS's one-rule-per-CWE design therefore forces every finding with the same CWE to share one severity. Either key rules per FORTRESS finding type or check (for example `fortress/sqli-raw-query`) with the CWE in tags, or per (CWE × severity band).
   - Note: GitHub describes "over 9.0" as critical, which leaves exactly 9.0 ambiguous between critical and high. Emit 9.1 or higher for critical to be safe.
5. **Fingerprints:** "Code scanning uses `partialFingerprints` to accurately identify which results are the same across commits and branches … If you are uploading third-party SARIF files with the `upload-action`, the action will create `partialFingerprints` for you when they are not included … **Note:** Code scanning only uses the `primaryLocationLineHash`." Also: "If you upload a SARIF file without fingerprint data using the `/code-scanning/sarifs` API endpoint … users may see duplicate alerts." And: "The filepath has to be consistent across the runs to enable a computation of a stable fingerprint."
   - Recommendation: let `upload-sarif` compute fingerprints (an LLM cannot reliably compute GitHub's rolling line hash). Never fabricate a hash. Optionally add FORTRESS's own stable key under a different `partialFingerprints` key; GitHub ignores it, but other consumers can use it.
6. **CWE tags:** CodeQL's convention is `external/cwe/cwe-079` (zero-padded to 3 digits). https://raw.githubusercontent.com/github/codeql/main/docs/query-metadata-style-guide.md: "| `@tags security` | `external/cwe/cwe-022`|" and "Add `@tags` for the most specific Base Weakness or Class Weakness in View 1000". The GitHub SARIF page does **not** require this format; tags are free-form filters ("it is possible to filter to all results that have the tag `security`"). FORTRESS's `CWE-79` tag is valid. `external/cwe/cwe-079` matches CodeQL output and is the better choice.
7. **Limits** (same page): "For each gzip-compressed SARIF file, SARIF upload supports a maximum size of 10 MB." Runs per file 20; results per run 25,000 ("Only the top 5,000 results will be included, prioritized by severity"); rules per run 25,000; locations per result 1,000 (100 shown); tags per rule 20 ("Only 10 tags will be included"); `shortDescription`/`fullDescription` "Limited to 1024 characters"; rule `name` "Limited to 255 characters". Also: "Only the first value of this array [locations] is used."
8. **upload-sarif action version:** v4. The upload doc (https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file) shows `uses: github/codeql-action/upload-sarif@v4` with `actions/checkout@v6`. `git ls-remote https://github.com/github/codeql-action.git` shows the latest tag is **v4.39.5** (tag date 2026-11-24 from a shallow clone).
9. **Severity mapping on GitHub:** https://docs.github.com/en/code-security/code-scanning/managing-code-scanning-alerts/about-code-scanning-alerts: "When an alert has a security severity level, code scanning displays and uses this level in preference to the `severity`."

**Recommended SARIF changes**
- Add `help.text` and `help.markdown` (remediation guidance, and the "AI-estimated" caveat) to each rule.
- Add `properties.security-severity` (string, "0.1"–"10.0", taken from FORTRESS's CVSS estimate) and `properties.precision` (map FORTRESS confidence HIGH/MEDIUM/LOW to `high`/`medium`/`low`). Use rules per finding type rather than per CWE.
- Emit real `startColumn`/`endLine`/`endColumn`. If the column is unknown, use `startColumn: 1` with `endColumn` = line length + 1, and say in the docs that columns are approximate. Never invent them.
- Leave `partialFingerprints` out and require upload via `upload-sarif@v4`, which computes them. Document that the API upload path needs fingerprints.
- Replace the `CWE-000` rule id with a FORTRESS rule that carries no CWE tag. Fix `informationUri` to the real project URL.
- The "limitations header in metadata" has no SARIF location. Put it in `runs[].properties` (property bags are allowed) and/or in each `help.markdown`. Set `runAutomationDetails.id` if several FORTRESS runs are uploaded per commit.
- Validate against the 2.1.0 JSON schema if a validator is available (FORTRESS's self-check covers only 5 items).

## B9 / R7 / M3 — CycloneDX SBOM

**FORTRESS claim** (L458–486): `specVersion: 1.5`, direct dependencies only, fields name/version/license/scope (`optional` for dev deps), `metadata.tools` as an array of `{vendor,name,version}`, written by the LLM itself.

**Verified facts**
1. **The current CycloneDX spec is 1.7, released 2025-10-21.** https://cyclonedx.org/specification/overview/: "Title CycloneDX Current Version 1.7 … Release Date 2025-10-21 … Developed By OWASP Foundation Ecma International Standards ECMA-424". The spec repo has tags up to `1.7.2` (commit "chore: prep v1.7.2", 2026-09-17), which look like schema patch releases. The repo also contains a `bundle_2.0_schemas.yml` workflow, so 2.0 is in development (not released; status not verified further).
2. **purl / hashes / dependency graph in the 1.7 schema** (https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/bom-1.7.schema.json):
   - purl: "Asserts the identity of the component using package-url (purl). The purl, if specified, must be valid and conform to the specification…"
   - hashes: "The hashes of the component."
   - dependency: "Defines the direct dependencies of a component … Components or services that do not have their own dependencies must be declared as empty elements within the graph."
   - The schema does not *require* any of these. In practice SBOM consumers (OSV, Dependency-Track, the VEX workflow) depend on purl and the dependency graph. Expecting transitive dependencies is industry guidance (NTIA/CISA minimum elements), which I did not fetch (cisa.gov returns 403).
3. **Scope misuse:** "optional": "Optional components are components that are not capable of being called due to them not being installed…". "excluded": "Components that are excluded provide the ability to document component usage for test and other non-runtime purposes." **Dev dependencies should be `excluded`, not `optional`.**
4. **`metadata.tools` array form is deprecated:** the 1.7 schema says "Tools (legacy) … [Deprecated]". The current form is `{"components":[…],"services":[…]}`.
5. A license value of `"unknown"` does not fit the `licenses` (licenseChoice) structure. Omit `licenses` when the license is unknown.
6. **Generators (latest tags via `git ls-remote` plus shallow-clone dates):** cdxgen **v13.9.0** (2026-11-27), syft **v1.57.2** (tag 2026-11-16). github.com release pages are 403 from here; dates come from git tag and commit metadata.

**Recommendation:** when `syft` or `cdxgen` is on PATH, run it (`syft dir:. -o cyclonedx-json@1.6` or `cdxgen -o bom.json`; check that the tool supports 1.7 output before pinning the version). Otherwise emit a clearly labeled "manifest-derived dependency inventory (not a complete SBOM)" with specVersion 1.7, purls built from the lockfile, `excluded` for dev deps, a lockfile-resolved transitive set where the lockfile allows it, and no fabricated hashes (use lockfile integrity hashes such as npm `integrity` or `Cargo.lock` checksums only where they are present). This belongs in FORTRESS only as a tool-backed artifact. An LLM hand-writing an SBOM is not trustworthy.

---

## B10 / R8 — NIST SSDF (SP 800-218)

**FORTRESS claim** (L1638–1651, L1749, L1965): maps findings to the 4 practice groups only (`PO/PS/PW/RV`).

**Verified facts**
- **The final version is SSDF 1.1 (SP 800-218, February 2022).** https://csrc.nist.gov/pubs/sp/800/218/final: "Secure Software Development Framework (SSDF) Version 1.1 … Date Published: February 2022".
- **SSDF 1.2 exists only as an Initial Public Draft.** https://csrc.nist.gov/pubs/sp/800/218/r1/ipd: "NIST SP 800-218 Rev. 1 (Initial Public Draft) Secure Software Development Framework (SSDF) Version 1.2 … Date Published: December 17, 2025 Comments Due: January 30, 2026 (public comment period is CLOSED)". `/pubs/sp/800/218/r1/final` returns 404, as does `/r1/2pd`. The project news page (https://csrc.nist.gov/projects/ssdf/news) lists nothing newer than "Draft SSDF 1.2 Available for Comment December 17, 2025". **As of 2026-12-06 there is no final 1.2.**
- 1.2 ipd adds 2 practices ("Two new practices have been added in this update: PO.6 to address the need for improvement over time and PS.4 to address the need for robust and reliable updates." — NIST.SP.800-218r1.ipd.pdf). SP 800-218A (the GenAI community profile) is final (July 26, 2024 news item).
- **Practice IDs, SSDF 1.1** (from https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf):
  - PO.1 Define Security Requirements for Software Development · PO.2 Implement Roles and Responsibilities · PO.3 Implement Supporting Toolchains · PO.4 Define and Use Criteria for Software Security Checks · PO.5 Implement and Maintain Secure Environments for Software Development
  - PS.1 Protect All Forms of Code from Unauthorized Access and Tampering · PS.2 Provide a Mechanism for Verifying Software Release Integrity · PS.3 Archive and Protect Each Software Release
  - PW.1 Design Software to Meet Security Requirements and Mitigate Security Risks · PW.2 Review the Software Design to Verify Compliance with Security Requirements and Risk Information · (PW.3 is retired: "Moved to PW.4"; PW.3.1 moved to PO.1.3, PW.3.2 moved to PW.4.4) · PW.4 Reuse Existing, Well-Secured Software When Feasible Instead of Duplicating Functionality · PW.5 Create Source Code by Adhering to Secure Coding Practices · PW.6 Configure the Compilation, Interpreter, and Build Processes to Improve Executable Security · PW.7 Analyze Human-Readable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements · PW.8 Test Executable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements · PW.9 Configure Software to Have Secure Settings by Default
  - RV.1 Identify and Confirm Vulnerabilities on an Ongoing Basis · RV.2 Assess, Prioritize, and Remediate Vulnerabilities · RV.3 Analyze Vulnerabilities to Identify Their Root Causes
  - 1.2 ipd adds: PO.6 "Define and Implement a Continuous Process Improvement Plan" and PS.4 "Ensure Software Updates Are Robust and Reliable".
- **Recommendation:** map at the practice or task level and label it "SSDF 1.1 (SP 800-218)". Typical mappings:
  - code flaw → PW.5 (secure coding)
  - insecure default → PW.9
  - vulnerable or unvetted dependency → PW.4 (PW.4.1/4.4)
  - build/CI hardening → PW.6 or PO.3/PO.5
  - secrets or repo access → PS.1
  - missing release signing or provenance → PS.2/PS.3
  - no SECURITY.md or vuln intake → RV.1
  - FORTRESS itself performs PW.7 (code review) for the user. That framing is honest: "this run is evidence toward PW.7.2".
  - Offer 1.2-draft IDs only behind an explicit "draft" label.

## B10 / R8 — NIST SP 800-53

**FORTRESS claim:** "NIST 800-53 Rev 5" (L2140, L4404). The control set in L1616–1636 and L4402–4417 matches 12.6 except SR-3, which is missing from the 4.2d menu (already noted in H3).

**Verified:** Rev. 5, **Release 5.2.0 (27 Aug 2025)**. https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final: "Planning Note (08/27/2025): On August 27, 2025, NIST issued a minor release of SP 800-53 (Release 5.2.0) that includes: New Control/Control Enhancements: SA-15(13), SA-24, SI-02(07) …". The NIST OSCAL catalog (raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json) reports `version 5.2.0`, last-modified 2026-10-22. (The CSRC "SP 800-53 Downloads" page still says "CURRENT VERSION 5.1"; that page is stale.) No Rev. 6 draft exists (`/pubs/sp/800/53/r6/ipd` returns 404). All 12 FORTRESS control titles match the OSCAL catalog exactly (AC-3, AC-6, AU-2 "Event Logging", CM-3, IA-5, RA-5, SA-11, SC-8, SC-13, SI-2, SI-7, SR-3 "Supply Chain Controls and Processes").
**Recommendation:** cite "SP 800-53 Rev. 5 (Release 5.2.0)". Consider SA-11/SA-15, and SI-2(07) is new in 5.2.0 (I did not open its text). Do not compute "controls not covered (gap)" counts (L2154). A code review cannot show that a control is or isn't implemented.

## B10 / R8 — CMMC

**FORTRESS claim:** "CMMC 2.0 Level 2 … Practices covered: {N} / 110" (L2157–2172, L2654). Detection keyword list includes CMMC (L563).

**Verified**
- **32 CFR Part 170 final rule:** published 2024-10-15, effective **2024-12-16** (FR doc 2024-22905, https://www.federalregister.gov/documents/2024/10/15/2024-22905/cybersecurity-maturity-model-certification-cmmc-program). FR API `dates`: "This rule is effective December 16, 2024."
- **48 CFR (DFARS Case 2019-D041) final rule:** published 2025-09-10, effective **2025-11-10** (FR doc 2025-17359, https://www.federalregister.gov/documents/2025/09/10/2025-17359/…). FR API: "This rule is effective November 10, 2025."
- **Phase-in (§170.3(e))**, from the FR API excerpt of 2024-22905: "Phase 1 begins on the effective date of this CMMC 32 CFR part 170 CMMC Program rule or the complementary 48 CFR part 204 CMMC Acquisition rule, whichever occurs later … Phase 2 begins one calendar year after the start date of Phase 1 … Phase 3 begins one calendar year after the start date of Phase 2 … Phase 4, or full implementation, begins one calendar year after the start date of Phase 3."
  - Derived dates (my arithmetic, not quoted): Phase 1 = 10 Nov 2025; **Phase 2 = 10 Nov 2026 (in effect as of today)**; Phase 3 = 10 Nov 2027; Phase 4 = 10 Nov 2028.
- **Terminology:** the rule uses "**security requirements**", not "practices". Excerpt: "§ 170.14(3) defines CMMC Level 2 as the 110 security requirements from the NIST SP 800-171 R2." Requirement IDs look like `AC.L2-3.1.1`, `SC.L2-3.13.11` (quoted in the scoring section). "CMMC 2.0" was the program's informal name during rulemaking; the rule itself names the "CMMC Program". Recommend dropping "2.0".
- **Level 2 is NIST SP 800-171 Revision 2**, not Rev 3, even though Rev 3 has been final since May 2024 (https://csrc.nist.gov/pubs/sp/800/171/r3/final, "Date Published: May 2024"). The rule's comment responses discuss and decline citing Revision 3.

## B10 / R8 — DISA ASD STIG  — **UNVERIFIED (host blocked)**

**FORTRESS claim** (L1653–1668): CAT I = "CVSS >= 7.0 OR could directly cause loss of C/I/A"; CAT II = CVSS 4.0–6.9; CAT III = CVSS < 4.0; "DISA STIG ASD ~{N}% coverage" (L2211–2217, L2659).

**What I tried:** https://public.cyber.mil/stigs/downloads/ returns 302 to https://www.cyber.mil/stigs/downloads/, which gets proxy CONNECT 403. dl.dod.cyber.mil was refused, ncp.nist.gov was refused, and stigviewer.com was refused (secondary source anyway). So I could not verify the current ASD STIG version/release or date, its rule count, the CAT definitions, or the XCCDF packaging.

**What can be said without the source:** every STIG rule carries its own severity (CAT I/II/III) assigned by DISA, and the CAT is not computed from CVSS. This is the audit's H1 claim and widely documented. It remains **UNVERIFIED in this session**. A formula that makes "any C/I/A loss" CAT I contradicts the idea of per-rule CAT regardless.
**Ask the owner / coordinator:** allowlist `www.cyber.mil` and `dl.dod.cyber.mil` (and optionally `ncp.nist.gov`), or send the current `U_ASD_V*R*_STIG.zip` (its XCCDF `*-xccdf.xml` contains `<Benchmark>` version/release, `<Rule severity="high|medium|low">` and the V-/SV- IDs) plus the STIG Overview PDF, which contains DISA's CAT definitions.
**Recommendation:** remove the CVSS→CAT formula and the "~N% coverage" number. See R8b-1 for the legitimate design.

---

## B11 — EU AI Act (Regulation (EU) 2024/1689) — **MAJOR UPDATE: amended by the Digital Omnibus on AI**

**FORTRESS claims:** "Enforcement begins August 2 2026; penalties up to €15M or 3%" (L3702, L4465, table L4469–4473 gives Aug 2 2026 for Arts 9/10/12/14/15); "EU AI Act 72-hour" disclosure (L4178); prEN 18229-1 and ISO/IEC DIS 24970 "draft as of April 2026" (L3702, L4475).

**Verified**
1. **The Digital Omnibus on AI was adopted and is in force.** EUR-Lex: "REGULATION (EU) 2026/1744 OF THE EUROPEAN PARLIAMENT AND OF THE COUNCIL of 8 July 2026 amending Regulations (EU) 2024/1689, (EU) 2018/1139 and (EU) 2023/1230 as regards the simplification of the implementation of harmonised rules on artificial intelligence (Digital Omnibus on AI) … OJ L, 2026/1744, 24.7.2026" (https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng). The AI Act's EUR-Lex page says "This act has been changed. Current consolidated version: 27/07/2026" (https://eur-lex.europa.eu/legal-content/EN/ALL/?uri=CELEX:32024R1689).
2. **Article 113 as amended** (consolidated text, https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:02024R1689-20260727): "It shall apply from 2 August 2026. However: (a) Chapters I and II shall apply from 2 February 2025, with the exception of Article 5(1), first subparagraph, points (ba) and (bb), and Article 5(1a) and (1b) which shall apply from 2 December 2026; (b) Chapter III Section 4, Chapter V, Chapter VII and Chapter XII and Article 78 shall apply from 2 August 2025, with the exception of Article 101; (c) Chapter III, Sections 1, 2, and 3, with the exception of Article 6(5), shall apply from: (i) **2 December 2027** as regards AI systems classified as high-risk pursuant to Article 6(2) and Annex III; and (ii) **2 August 2028** as regards AI systems classified as high-risk pursuant to Article 6(1) and Annex I; (d) Articles 102 to 110 shall apply from 27 July 2026."
   - Original text (https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng) had "(c) Article 6(1) and the corresponding obligations in this Regulation shall apply from 2 August 2027", with the general date 2 August 2026.
   - **Consequence:** Arts 9, 10, 12, 14 and 15 (Chapter III Section 2) do NOT apply from 2 Aug 2026. They apply from 2 Dec 2027 (Annex III) or 2 Aug 2028 (Annex I). **FORTRESS's "Aug 2 2026" is wrong for all five rows.**
3. **Article 6:** high-risk means (1) a safety component or product under the Annex I legislation that requires third-party conformity assessment, or (2) a use case listed in Annex III, with the (3) derogation ("shall not be considered to be high-risk where it does not pose a significant risk of harm…"). The Omnibus added 6(1a)–(1c), for example "AI systems that are solely used for non-safety related aspects of user assistance, performance optimisation, service efficiency, automation or convenience or quality control shall not qualify as safety components."
4. **Article 12 scope** (not amended): "High-risk AI systems shall technically allow for the automatic recording of events (logs) over the lifetime of the system." The specific minimum fields in 12(3) apply only to "high-risk AI systems referred to in point 1 (a), of Annex III" (remote biometric identification). FORTRESS persona 17's requirements (input/output hashes, tamper-evident storage, retention, traceability to the prompt template) are **not in Art. 12**. They are FORTRESS's interpretation.
5. **Article 99 tiers:** €35M / 7% (Art 5 prohibited practices); **€15M / 3%** (operator obligations listed in 99(4), e.g. "(a) obligations of providers pursuant to Article 16", plus new "(da) obligations of providers and operators pursuant to Article 25(2) and (4)"); €7.5M / 1% (incorrect information); SMEs: "whichever thereof is lower" (99(6)); the Omnibus added 99(6a) "In the case of SMCs, each fine referred to in paragraphs 4 and 5 shall be up to the percentages or amount referred therein, whichever is lower." Fines are imposed under Member State rules (99(1)). Arts 9–15 are reached via Art 16 provider obligations, so "€15M/3%" is defensible only as "up to", only for providers/operators of high-risk systems, and only once those obligations apply.
6. **No 72-hour deadline in the AI Act.** The string "72 hours" does not occur in the OJ text. Article 73 (unchanged by the Omnibus): report "not later than **15 days**" after awareness (73(2)); "not later than **two days**" for a widespread infringement or a serious incident under Art 3(49)(b) (73(3)); "not later than **10 days**" in the event of death (73(4)); an initial incomplete report is allowed (73(5)). The obligation falls on "Providers of high-risk AI systems placed on the Union market". **FORTRESS's "EU AI Act 72-hour" is wrong.** (72 hours is the CRA and GDPR-style figure.)
7. **Harmonised standards: UNVERIFIED.** cencenelec.eu's AI page (https://www.cencenelec.eu/areas-of-work/cen-cenelec-topics/artificial-intelligence/) confirms that JTC 21 develops harmonised standards "in support of the EU AI Act", including "logging". It does not name prEN 18229-1, and the work programme (standards.cencenelec.eu) is blocked. www.iso.org returns 403. Owner could send screenshots of the CEN work-programme entry for prEN 18229-1 and of the iso.org page for ISO/IEC 24970 (stage code). Note that the Omnibus also amended Art 40(2) and Art 42(3) on standards and presumption of conformity (not read in detail).

**Recommendation (AI Act):**
- Gate every AI Act mapping behind an explicit **classification step**: is the repo an AI system; is it plausibly Annex III or an Annex I safety component; is the user the provider or the deployer. If the answer is unknown or no, output nothing beyond "not assessed".
- Replace the dates with the amended Art 113 dates, and cite Reg. (EU) 2026/1744. Drop "72-hour" and use the Art 73 15/10/2-day deadlines, framed as an organizational process, not a code finding.
- Label persona 17's checklist "engineering good practice that supports Art. 12". Do not present it as "Art. 12 requirements".
- This belongs in a static code review tool only as advisory "evidence relevant to Art. 12/15" for systems the user has self-identified as high-risk.

## B11 — Cyber Resilience Act (Regulation (EU) 2024/2847)

**FORTRESS claim:** "CRA 24-hour" (L4178).

**Verified** (https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng):
- Art 14(1)/(2): actively exploited vulnerability notified simultaneously to the coordinator CSIRT and ENISA via the single reporting platform: "(a) an early warning notification … without undue delay and in any event within **24 hours** of the manufacturer becoming aware of it"; "(b) … a vulnerability notification, without undue delay and in any event within **72 hours** …"; "(c) … a final report, no later than **14 days after a corrective or mitigating measure is available** …".
- Art 14(3)/(4): severe incident: early warning within 24 hours; incident notification within 72 hours. The final report for incidents is in 14(4)(c) (not quoted here; it was cut off in my extract, so I don't state its timeline).
- Art 71(2): "This Regulation shall apply from **11 December 2027**. However, Article 14 shall apply from **11 September 2026** and Chapter IV (Articles 35 to 51) shall apply from 11 June 2026."
- Amendments: modified only by Reg. (EU) 2025/327 (Arts 13(4), 31(3), 32(5a), effective 26/03/2027). Art 14 and Art 71 are unchanged. A Public Procurement Act proposal COM(2026) 590 (9 Sept 2026) would amend 2024/2847 in unrelated respects.

**Recommendation:** "CRA 24-hour" is correct only as the *early warning*. State the full 24h / 72h / 14-day chain, note that it has applied since 11 Sep 2026 to manufacturers of products with digital elements, and that it is an organizational obligation. A code review can only check enablers: a SECURITY.md or vulnerability intake, an SBOM, and the ability to ship updates.

---

## H1 summary — does each belong in a static code review tool?
| Item | Keep? | Form |
|---|---|---|
| SARIF | Yes | Fix it to GitHub's required properties (above) |
| CycloneDX SBOM | Yes, only when tool-backed | syft/cdxgen. Otherwise a labeled dependency inventory |
| SSDF | Yes | Practice-level IDs; FORTRESS run = evidence for PW.7 |
| 800-53 | Yes, as a "related control" tag | Never "coverage" or "gap" counts |
| CMMC | Only as an evidence pointer to 800-171 R2 requirement IDs | Never "N/110" |
| STIG | Only by citing specific ASD rule IDs with DISA's CAT | Never derive CAT from CVSS; never "% coverage" |
| AUTHORIZE snapshot | Reword | Evidence summary for the AO (see R8b-4) |
| EU AI Act | Only after classification | Advisory, with corrected dates |

---

## R8b — What "legitimate, verifiable compliance output" looks like (owner decision C2: keep the artifacts, make them legitimate)

Common principle: FORTRESS can legitimately produce **evidence** (observations made by a stated method about specific artifacts), tied to **published identifiers** (STIG rule IDs, 800-53A objective IDs, 800-171 requirement IDs, SSDF tasks), in **machine-readable standard formats** (SARIF, CycloneDX, OSCAL). It cannot produce **determinations** (MET / NOT MET for a control, CAT for a rule it didn't check, an authorization decision, a CMMC status). Those belong to assessors and officials named in the rules quoted below.

### R8b-1. DISA ASD STIG — UNVERIFIED (www.cyber.mil and dl.dod.cyber.mil blocked)
- Could not download the ASD STIG, so I could not confirm the XCCDF format, the current V#R#, the rule count, or the per-rule CATs. **Action:** allowlist `www.cyber.mil` and `dl.dod.cyber.mil` (public.cyber.mil redirects there), or have the owner send the current ASD STIG zip. With the XCCDF in hand, a script can list every `Rule` (SV-id, V-id via `Group`, `severity`, title, check text). Each rule could then be classified as statically checkable or not, which a follow-up worker can do.
- **Recommended design (pending verification):** ship a small reviewed table, `asd-static-checkable.tsv`, of ASD rule IDs that a code review can produce evidence for: input validation, injection, XSS, hard-coded credentials, crypto use, error handling and information disclosure, session ID handling, and similar. Each row carries the CAT copied from DISA's XCCDF. Rules needing configuration, deployment, process, or organizational evidence (account management procedures, audit record storage capacity, backups, training, CM procedures) are marked "Not reviewable statically". Output per rule: `Open-evidence` (finding F-xxx), `No issue observed in reviewed code (not a determination)`, or `Not reviewed`. **Never a "Not a Finding" status**: that is the assessor's STIG Viewer/CKL status. Use STIG Viewer CKL/CKLB only if the owner wants the assessor to import it, and fill only the comments/finding-details fields, leaving status for the assessor.
- Drop "~N% coverage". Replace it with counts: "rules with evidence produced: X; reviewed with no issue observed: Y; not statically reviewable: Z (out of total N from ASD V#R#)".

### R8b-2. OSCAL (NIST machine-readable compliance) — verified via the GitHub repo (pages.nist.gov is blocked)
- **Current OSCAL release: v1.2.3** (`git ls-remote https://github.com/usnistgov/OSCAL.git`, tag date 2026-08-06).
- Models present in v1.2.3 `src/metaschema/`: catalog, profile, component, ssp, assessment-plan, **assessment-results**, **poam**, mapping.
- Assessment Results model description: "Security assessment results, such as those provided by a FedRAMP assessor in the FedRAMP Security Assessment Report." Requires `metadata` and **`import-ap` (min-occurs 1)**, so a conformant AR must reference an assessment plan. FORTRESS would have to emit a minimal assessment-plan too, or reference the organization's.
- POA&M model description: "A plan of action and milestones which identifies initial and residual risks, deviations, and disposition, such as those required by FedRAMP." Requires `metadata` and `poam-item` (min 1). `import-ssp` is optional (min-occurs 0), so **a standalone OSCAL POA&M is schema-valid without an SSP**.
- `observation` requires `method` (min-occurs 1), with allowed values "EXAMINE … An inspection was performed. INTERVIEW … TEST … A manual or automated test was performed." It also has `origin`, `subject-reference`, `relevant-evidence`. `finding` has `finding-target`, `related-observation`, `associated-risk`.
- **Recommendation:** yes, OSCAL is the "verifiable" form.
  - Emit an `assessment-results` JSON in which each FORTRESS finding becomes an `observation` with `methods:["EXAMINE"]` (static source review; use `TEST` only for executed checks in Phase 5), `origin` = FORTRESS tool component, `relevant-evidence` = file:line and the SARIF result GUID, and `types:["finding"]`.
  - Emit `risk` entries for severity and likelihood.
  - Add a `finding` only with `target-id` pointing to an 800-53A objective (e.g. `sa-11_obj.b`) and status `"not-satisfied"` reserved for clear-cut cases. Better: leave the finding target status to the assessor and supply observations only.
  - Emit an OSCAL `poam` for deferred and risk-accepted items.
  - Validate with NIST's published JSON schemas (in the OSCAL release assets; I did not download them) or oscal-cli.
- **FedRAMP POA&M template / required fields: UNVERIFIED.** fedramp.gov is blocked. `github.com/GSA/fedramp-automation` asks git for credentials, so it is probably renamed or moved (raw README returns 404). I did not find the current location. Please allowlist `www.fedramp.gov` and say where the FedRAMP automation repo now lives. DoD has no single public POA&M template that I could verify (dodcio returns 403). Note: CMMC's POA&M is defined in 32 CFR 170.21 (see R8b-3).

### R8b-3. CMMC Level 2 — what a code review may contribute
- Level 2 = "the 110 security requirements from the NIST SP 800-171 R2" (32 CFR 170.14(3), FR excerpt). Not Rev 3.
- **Who assesses:** Level 2 status is either "Level 2 (Self)" via self-assessment ("An OSA conducts a Level 2 self-assessment as detailed in paragraph (c) of this section to achieve a CMMC Status of either Conditional or Final Level 2 (Self)") or "Level 2 (C3PAO)" via certification assessment ("After a Level 2 certification assessment … the C3PAO will input the OSC's results into the CMMC instantiation of eMASS as described in § 170.17(a)(1)(i)"). FR doc 2024-22905 excerpts via the FR API, checked 2026-12-06.
- **Scoring:** "OSAs satisfy the CMMC requirements needed for contract award by successfully meeting all 110 security requirements of NIST SP 800-171 R2 or by receiving a Conditional CMMC Status when achieving the minimum passing score of 80 percent and only including permittable NOT MET requirements as described in § 170.21 on the POA&M." Point deductions are per requirement, e.g. "FIPS-validated encryption (CMMC Level 2 security requirement SC.L2-3.13.11) … If encryption is employed, but is not FIPS-validated, three (3) points are subtracted from the maximum score; if encryption is not employed; five (5) points are subtracted". Conditional status requires a "POA&M closeout … within 180 days". (The exact maximum and minimum score values and the SPRS submission text were not captured. The rule text is blocked except through API excerpts. The DoD Assessment Methodology is UNVERIFIED.)
- 800-171A assessment objectives: the rule references "NIST SP 800-171A Jun2018" (the Rev 2-era 171A). 800-171A Rev 3 (May 2024) exists but pairs with 171 Rev 3.
- **Legitimate contribution:** findings tagged with the 800-171 R2 requirement they provide *evidence about*. Code review legitimately touches, for example: 3.13.8/3.13.11 (crypto in transit and FIPS use, as visible in code), 3.13.10 (key management in code), 3.5.10 (cryptographically protected passwords), 3.1.x access enforcement logic, 3.3.1/3.3.2 audit logging in the application, 3.14.1 flaw remediation (dependency CVEs), 3.4.x secure configuration defaults. (Requirement numbers are from my knowledge of 800-171 R2 and were **not re-fetched**. Verify against the SP 800-171 R2 PDF before shipping.)
- **Cannot:** produce MET/NOT MET, a score, an SPRS entry, or a CMMC status. Remove "N/110 practices covered". Replace it with "Evidence items relevant to N of the 110 requirements (not an assessment)".

### R8b-4. Authorization language (RMF, SP 800-37 Rev 2)
- NIST glossary (https://csrc.nist.gov/glossary/term/authorizing_official): Authorizing Official = "Official with the authority to formally assume responsibility for operating an information system at an acceptable level of risk to agency operations … agency assets, or individuals." (FIPS 200 and others.) Authorization to operate (https://csrc.nist.gov/glossary/term/authorization_to_operate): "Official management decision given by a senior Federal official or officials to authorize operation of an information system and to explicitly accept the risk … based on the implementation of an agreed-upon set of security and privacy controls."
- SP 800-37 Rev 2 (December 2018) is the current RMF (https://csrc.nist.gov/pubs/sp/800/37/r2/final).
- **Recommendation:** remove "AUTHORIZE / AUTHORIZE WITH CONDITIONS / REMEDIATE FIRST" and "Should we authorize this system to operate?". Retitle the snapshot "Code Review Evidence Summary (input to the Authorizing Official's risk decision)". Use a FORTRESS-owned status with no RMF meaning, e.g. "Open critical code findings: yes/no", "Release-gate recommendation (engineering): block / proceed with tracked items". Add the statement: "Authorization decisions are made only by the Authorizing Official (NIST SP 800-37); this report is one input."

### R8b-5. SP 800-53A Rev 5 tie-in — verified
- SP 800-53A Rev 5 is final (January 2022; https://csrc.nist.gov/pubs/sp/800/53/a/r5/final): "provides a methodology and set of procedures for conducting assessments of security and privacy controls".
- NIST's OSCAL 800-53 Rev 5 catalog embeds the 800-53A **assessment objectives** (part IDs like `sa-11_obj.b`: "the developer of the system … is required at all post-design stages of the system development life cycle to perform …") and **methods** (`EXAMINE`, `INTERVIEW`, `TEST` with their objects).
- **Recommendation:** each finding can cite `800-53A objective: sa-11_obj.b (method: EXAMINE — source code)`, generated by lookup in the OSCAL catalog JSON (a stable machine source), not from model memory. FORTRESS evidence = EXAMINE of source code (and TEST only for Phase 5 executed checks). It never covers INTERVIEW.

### R8b-6. Public security page — sources UNVERIFIED (hosts blocked)
- RFC 9116 security.txt: rfc-editor.org, ietf.org and datatracker are all blocked. CISA Secure by Design pledge and the Secure Software Development Attestation Form: cisa.gov returns 403. Could not quote either. Allowlist `www.rfc-editor.org` and `www.cisa.gov` (or have the owner send PDFs).
- What I can say from verified sources: the SSDF project page states "SP 800-218 includes mappings from Executive Order (EO) 14028 Section 4e clauses to the SSDF practices and tasks". The link between the CISA attestation form and the SSDF is widely reported, but I could not verify it here.
- **Recommended design (pending source checks):** replace the vanity-metric HTML with:
  - (a) a `/.well-known/security.txt` generator, per RFC 9116 once verified (Contact, Expires, Policy, Preferred-Languages, Canonical)
  - (b) a SECURITY.md (vuln disclosure policy and supported versions), which also supports CRA Art 14 readiness and SSDF RV.1
  - (c) an optional "Security practices" page listing verifiable facts only: SBOM link, SARIF/code-scanning enabled, signing/provenance, update policy, and the date and tool version of the last FORTRESS review, with the limitations header.
  - No counts of "attack scenarios tested", no scores.

### Hard limits of a static AI review (state these in every compliance artifact)
- Evidence is from EXAMINE of source at one commit. There is no runtime, deployment, infrastructure, or organizational evidence, and no INTERVIEW.
- Results are nondeterministic across runs. Absence of a finding is not evidence that a control is implemented.
- Mappings to control and requirement IDs are suggestions for a human assessor. CAT values must be DISA's, copied from the STIG, never estimated.
- No determinations: no MET/NOT MET, no score, no CMMC status, no ATO recommendation, no conformity claim under the AI Act or CRA.

---

## Follow-up 2026-12-06 (after the coordinator allowlisted more hosts)

### F1. DISA ASD STIG — still UNVERIFIED (different reason now)
- www.cyber.mil now returns 200 (`/stigs/downloads`, `/stigs/faqs`; the sitemap at https://www.cyber.mil/sitemap-view-1.xml lists `/stigs/downloads`, `/stigs/faqs`, `/stigs/quarterly-release-schedule-and-summary`, `/stigs/stig-announcements`, `/stigs/compilations`, `/stigs/srg-stig-tools`). The site is a Salesforce Experience Cloud (LWR) app, and **the HTML contains no content**. The page text is only "Welcome to LWC Communities!".
- The view bundle `/webruntime/view/c6c5e2cf2c6df471c93e0760f0e0b0e7/prod/en-US/sTIGs_Document_Library_view` shows that the listing loads client-side from the Apex methods `CyberDocumentController.getCyberDocumentCatalogByDocumentLibrary({documentLibrary:"STIGs"})` and `getCyberDocumentCatalogByDownloadType`. Files are served through `S3FileDownloadController.getSignedUrl({s3Link})`, i.e. pre-signed S3 links rather than static dl.dod.cyber.mil URLs.
- I tried to call that Apex endpoint (`POST /webruntime/api/apex/execute`) and **the session's permission classifier denied it**. I did not try to work around that. So I still have no ASD version/release or date, no exact file name or URL, and no CAT definitions. The FAQ view bundle has no static CAT text; it is loaded the same way.
- **Owner action:** open https://www.cyber.mil/stigs/downloads in a browser, search "Application Security and Development", and attach the zip (the name usually looks like `U_ASD_V#R#_STIG.zip`; I could not confirm the current name). Also attach a screenshot or PDF of https://www.cyber.mil/stigs/faqs showing the CAT I/II/III definitions. Alternatively, the user can approve the Apex POST in this session.

### F2. RFC 9116 security.txt — verified (https://www.rfc-editor.org/rfc/rfc9116.txt, checked 2026-12-06)
- RFC 9116, "A File Format to Aid in Security Vulnerability Disclosure", Informational, April 2022.
- **Required:** `Contact` — "This field MUST always be present in a 'security.txt' file. If this field indicates a web URI, then it MUST begin with 'https://'". `Expires` — "This field MUST always be present and MUST NOT appear more than once." It uses RFC 3339 format ("It is RECOMMENDED that the value of this field be less than a year into the future").
- **Optional:** "Unless otherwise stated, all fields MUST be considered optional." The optional fields are Acknowledgments (§2.5.1), Canonical (§2.5.2), Encryption (§2.5.4; "Keys MUST NOT appear in this field" — use a URI), Hiring (§2.5.6), Policy (§2.5.7), and Preferred-Languages (§2.5.8; "MUST NOT appear more than once"). An OpenPGP cleartext signature is optional (§2.3).
- **Location and format:** "organizations MUST place the 'security.txt' file under the '/.well-known/' path"; it must be served over https; "It MUST have a Content-Type of 'text/plain' with the default charset parameter set to 'utf-8'".
- **FORTRESS use:** generate a `security.txt` with Contact + Expires (≤ 1 year) + Policy (pointing to SECURITY.md) + Canonical + Preferred-Languages, and flag a stale `Expires` as a finding. This is a concrete, verifiable "public security page" output.

### F3. FedRAMP POA&M — verified, and the landscape has changed
- **Template (legacy):** https://www.fedramp.gov/resources/templates/FedRAMP-POAM-Template.xlsx. It is linked from https://www.fedramp.gov/archive/2022-06-28-update-poam-template/, together with https://www.fedramp.gov/resources/documents/CSP_POAM_Template_Completion_Guide.pdf (not fetched). Its Record of Changes shows v2.0 2023-08-30, v2.1 2024-03-29, and **v3.0 2025-11-17** ("Added Instructions Tab, consolidated reporting fields, and simplified…"). Sheets: Instructions, Open POA&M Items, Closed POA&M Items, Configuration Findings, PL-2 Findings, Record of Changes.
- **Columns on the "Open POA&M Items" sheet, with the template's own Mandatory/Situational row:**
  - Header block: Cloud Service Provider, Cloud Service Offering, Impact Level, POA&M Date.
  - **Mandatory:** POAM ID; Controls; Weakness Name; Weakness Description; Weakness Detector Source; Asset Identifier; Point of Contact; Remediation Plan; Original Detection Date; Scheduled Completion Date; Status Date; Vendor Dependency; Original Risk Rating.
  - **Situational:** Weakness Source Identifier; Resources Required; Last Vendor Check-in Date; Vendor Dependent Product Name; Adjusted Risk Rating; Risk Adjustment; False Positive; Operational Requirement; Deviation Rationale; Supporting Documents; Comments; BOD 22-01 tracking; BOD 22-01 Due Date; CVE.
  - Guidance quotes: Controls — "Enter the 800-53 control or controls that is/are affected by the weakness"; Weakness Detector Source — "Enter the scanner name or other source that detected the weakness."
- **The status change matters for FORTRESS:** the legacy page (https://www.fedramp.gov/legacy/playbook/csp/authorization/poam/) is banner-marked: "This page contains legacy content for reference only! June 24, 2026: All materials in the FedRAMP Legacy Documentation site are intended only for reference during the transition to FedRAMP's Consolidated Rules for 2026 … Humans and AI services must be careful referencing any content in https://fedramp.gov/legacy". The current page (https://www.fedramp.gov/2026/agencies/use/ongoing/poams/) says: "Agencies should create Plans of Action and Milestones (POA&Ms) only when there are actions the agency needs to take…" and "Do not ask cloud service providers to create agency POA&Ms". Under the 2026 rules, provider vulnerability information goes through "Vulnerability Detection and Response and Vulnerability Evaluation and Reporting rules", and "That provider-maintained vulnerability information is not automatically an agency POA&M." (I did not read the VDR/VER rules.)
- **Recommendation:** FORTRESS's POA&M should be a generic remediation tracker in OSCAL `poam` JSON, plus an optional CSV/XLSX using the FedRAMP v3.0 column names above (Weakness Detector Source = "FORTRESS <version> (AI-assisted static review)", Controls = suggested 800-53 IDs, Asset Identifier = repo@commit:path). Label it "for import into your organization's POA&M process". Do not call it a FedRAMP POA&M, and never set Risk Adjustment or False Positive to "Yes" (those require 3PAO or AO validation per the legacy guidance).

### F4. NIST SP 800-171 Rev 2 and 800-171A — verified (my earlier IDs were correct)
- **Status:** https://csrc.nist.gov/pubs/sp/800/171/r2/upd1/final: "NIST SP 800-171 Rev. 2 Withdrawn on May 14, 2024. Superseded by SP 800-171 Rev. 3". The SP 800-171A (June 2018) PDF carries the notice "Withdrawn … Withdrawal Date May 14, 2024". Both are still the CMMC basis: 32 CFR 170 incorporates "NIST SP 800-171 R2" and "NIST SP 800-171A Jun2018" by reference.
- **Requirement text, verbatim from https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171r2.pdf.** These are the requirements a code review can legitimately produce evidence about, always partial:
  - 3.1.1 "Limit system access to authorized users, processes acting on behalf of authorized users, and devices (including other systems)." (application authz logic)
  - 3.1.2 "Limit system access to the types of transactions and functions that authorized users are permitted to execute." (IDOR/BOLA, function-level authz)
  - 3.1.3 "Control the flow of CUI in accordance with approved authorizations." (data-flow / egress in code; limited)
  - 3.1.5 "Employ the principle of least privilege, including for specific security functions and privileged accounts." (service tokens, IAM in IaC)
  - 3.3.1 "Create and retain system audit logs and records to the extent needed …" (whether the app emits audit events; retention is not visible)
  - 3.3.2 "Ensure that the actions of individual system users can be uniquely traced to those users …" (user ID in logs)
  - 3.3.8 "Protect audit information and audit logging tools from unauthorized access, modification, and deletion." (limited)
  - 3.4.2 "Establish and enforce security configuration settings …" (insecure defaults in config/IaC)
  - 3.4.6 / 3.4.7 least functionality / "Restrict, disable, or prevent the use of nonessential programs, functions, ports, protocols, and services." (debug endpoints, exposed ports in Dockerfiles)
  - 3.5.2 "Authenticate (or verify) the identities of users, processes, or devices …" (missing authn)
  - 3.5.3 MFA (whether code supports or enforces it; deployment config not visible)
  - 3.5.10 "Store and transmit only cryptographically-protected passwords."
  - 3.13.2 "Employ architectural designs, software development techniques, and systems engineering principles that promote effective information security …" (the closest fit for "code review was done")
  - 3.13.8 "Implement cryptographic mechanisms to prevent unauthorized disclosure of CUI during transmission …" (TLS use in code)
  - 3.13.10 "Establish and manage cryptographic keys …" (hard-coded keys)
  - 3.13.11 "Employ FIPS-validated cryptography when used to protect the confidentiality of CUI." (algorithm choice is visible; *FIPS validation* of the module is not)
  - 3.13.15 "Protect the authenticity of communications sessions." (session handling, CSRF)
  - 3.14.1 "Identify, report, and correct system flaws in a timely manner." (dependency CVEs; FORTRESS findings feed this)
  - 3.11.2 / 3.11.3 vulnerability scanning and remediation ("Scan for vulnerabilities in organizational systems and applications periodically …"; "Remediate vulnerabilities in accordance with risk assessments.")
- **800-171A (June 2018) objective IDs** (https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171A.pdf). Use these for precise evidence pointers:
  - 3.5.10[a] "passwords are cryptographically protected in storage"; 3.5.10[b] "… in transit".
  - 3.13.2[b] "software development techniques that promote effective information security are identified"; 3.13.2[e] "identified software development techniques … are employed".
  - 3.13.8[a]–[c]. 3.13.11 has a single objective ("Determine if FIPS-validated cryptography is employed to protect the confidentiality of CUI").
  - 3.14.1[a]–[f] (identify, report, correct within specified time frames; a code review touches only [b]/[f] partially).
  - 3.3.1[c] "audit records are created (generated)"; 3.3.1[d] "audit records, once created, contain the defined content".
  - 3.1.1[d]–[f] "system access is limited to authorized users / processes / devices".
- Note 32 CFR 170.24(b)(1): MET requires "All applicable objectives for the security requirement are satisfied based on evidence. All evidence must be in final form and not draft." So FORTRESS output can at most be one evidence item an assessor weighs, at the objective level.

### F5. 32 CFR Part 170 — verified via the eCFR renderer API
- Source: https://www.ecfr.gov/api/renderer/v1/content/enhanced/current/title-32?subtitle=A&chapter=I&subchapter=G&part=170 (`/current/...` HTML pages 302 to unblock.federalregister.gov, but this API returns 200). Versions API: §§170.3, .16, .17, .21, .24 are all dated 2024-12-16 (no amendments since).
- **Who assesses:**
  - "CMMC Third-Party Assessment Organization (C3PAO) means an organization that has been authorized or accredited by the Accreditation Body to conduct Level 2 certification assessments" (§170.4).
  - §170.17(a)(1): "The OSC must obtain a Level 2 certification assessment from an authorized or accredited C3PAO … The C3PAO must submit the Level 2 certification assessment results into the CMMC instantiation of eMASS, which then provides automated transmission to SPRS."
  - Self path, §170.16(c)(1): "The OSA must conduct a Level 2 self-assessment in accordance with NIST SP 800-171A Jun2018 … must be scored in accordance with the CMMC Scoring Methodology described in § 170.24 and the OSA must upload the results into SPRS."
  - DoD may override: "these DCMA DIBCAC results will take precedence over any pre-existing CMMC Status."
- **Scoring (§170.24):**
  - "(b) … Each security requirement assessed … must result in one of three possible assessment findings": Met / Not Met / N/A.
  - "(c)(2) … The maximum score achievable … is equal to the total number of CMMC Level 2 security requirements [i.e., 110] … For each requirement NOT MET, the associated value of the security requirement is subtracted from the maximum score, which may result in a negative score … each security requirement has a value (e.g., 1, 3 or 5)".
- **POA&M (§170.21(a)(2)):** Conditional status only if "(i) The assessment score divided by the total number of CMMC Level 2 security requirements is greater than or equal to 0.8; (ii) None of the security requirements included in the POA&M have a point value of greater than 1 … except SC.L2-3.13.11 CUI Encryption may be included … if encryption is employed but it is not FIPS-validated …; and (iii) None of the following …: AC.L2-3.1.20, AC.L2-3.1.22, CA.L2-3.12.4 System Security Plan, PE.L2-3.10.3, PE.L2-3.10.4, PE.L2-3.10.5." §170.21(b): "The closing of a POA&M must be confirmed by a POA&M closeout assessment within 180-days of the Conditional CMMC Status Date … For Level 2 certification assessment, the POA&M closeout certification assessment must be performed by an authorized or accredited C3PAO." "A POA&M is not permitted at any time for Level 1 self-assessments."
- **Consequence for FORTRESS:** its POA&M must not be presented as a CMMC POA&M. CMMC POA&Ms exist only for assessed NOT MET requirements within these limits. FORTRESS can say "findings F-xxx may be relevant to requirement 3.13.11 (point value per §170.24 is assigned by the assessor)". It must not emit scores, MET/NOT MET, or "eligible for Conditional status".

### What changed vs the first report
1. 800-171 R2 requirement numbers and titles are now **verified** (all the IDs I proposed were correct). I added 3.13.2, 3.13.15, 3.11.2/3.11.3 and 800-171A objective IDs. New fact: R2 and 171A (2018) were **withdrawn by NIST on 14 May 2024** but remain the CMMC legal basis by incorporation.
2. 32 CFR 170 is now quoted from eCFR: C3PAO definition, self vs C3PAO paths, the 1/3/5-point scoring with max = 110 and possible negative scores, the ≥0.8 Conditional threshold, the POA&M exclusions and the 3.13.11 exception, and the 180-day closeout. No amendments since 2024-12-16.
3. FedRAMP: the POA&M template (v3.0, 2025-11-17) was located and parsed, with its mandatory columns. New: FedRAMP's legacy materials are reference-only since **24 June 2026** under the "Consolidated Rules for 2026", and agencies, not CSPs, create POA&Ms. FORTRESS should not brand its output a FedRAMP POA&M.
4. RFC 9116 is now verified: Contact and Expires are required, everything else is optional, and the file is served at /.well-known/ as text/plain over https.
5. DISA ASD STIG is still unverified. www.cyber.mil is reachable, but content comes only from a client-side Apex API (pre-signed S3 downloads), and the classifier denied my call to it. I could not get a file name, version or CAT definitions; this needs owner action.
