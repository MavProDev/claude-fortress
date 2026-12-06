# A3 — OWASP / CWE / MITRE ATLAS / ATT&CK verification (B4–B8, R4–R6, H3)

Everything was checked on **2026-12-06**. Sources are primary: owasp.org, genai.owasp.org, cwe.mitre.org, attack.mitre.org, and the git repos of OWASP/Top10, OWASP/API-Security and mitre-atlas/atlas-data, cloned anonymously over git. api.github.com and github.com HTML/atom were refused for this session; `git clone` and `git ls-remote` worked. owasp.org/Top10/2025/ redirects to top10.owasp.org, which the proxy blocks (403), so I verified the Top 10:2025 from the OWASP/Top10 GitHub repo. atlas.mitre.org is a JS single-page app with no version string in its HTML, so the ATLAS version comes from the official atlas-data repo. Downloads are in /tmp/claude-0/s/654302941968/scratchpad/dl/.

---
## B4 / R4 — OWASP Top 10:2025

**Status: FINAL.** The release candidate was published in early Nov 2025, and the RC notices were removed on 2025-12-24.
- Source: git log of github.com/OWASP/Top10 (master):
  - `d4d000e 2025-12-24 "Remove RC notice"`; `cd2d585 2025-12-24 "Removed RC"`; `f7439d4 2025-12-24 "Remove Release Candidate CSS from 2025 site"`; `cbb7ae9 2025-12-24 "Update root redirect to point to 2025 version"`.
  - Earlier: `2a2effd 2025-12-13 "...Rename A09 ... INFO: Without redirects, as it is still a release candidate."`; content first cut `b250917 2025-10-30`, cleanup `053a9d8 2025-11-04`.
- https://owasp.org/www-project-top-ten/ — "The most current released version is the OWASP Top 10 2025." Project metadata: "Latest Version 2025".
- https://raw.githubusercontent.com/OWASP/Top10/master/2025/docs/en/0x00_2025-Introduction.md — "Welcome to the 8th installment of the OWASP Top Ten!"

**Exact list.** Source: raw.githubusercontent.com/OWASP/Top10/master/2025/docs/en/index.md and the Introduction:
| ID | Name |
|---|---|
| A01:2025 | Broken Access Control |
| A02:2025 | Security Misconfiguration |
| A03:2025 | Software Supply Chain Failures |
| A04:2025 | Cryptographic Failures |
| A05:2025 | Injection |
| A06:2025 | Insecure Design |
| A07:2025 | Authentication Failures |
| A08:2025 | Software or Data Integrity Failures |
| A09:2025 | Security Logging & Alerting Failures (index.md writes "and"; the Introduction and the page H1 use "&") |
| A10:2025 | Mishandling of Exceptional Conditions |

**FORTRESS comparison**
- SKILL.md 12.3 (L4351–4366): the IDs and names are correct (A09 is written "and", which is acceptable).
- SKILL.md **L1614** example: `OWASP Web A03:2025 (Injection)` is **WRONG**. Injection is **A05:2025**, and A03:2025 is Software Supply Chain Failures. Change it to `OWASP Web A05:2025 (Injection)`.
- The 12.3 "Common CWEs" column contains Groupings that MITRE PROHIBITS for mapping: CWE-16, CWE-937, CWE-1032 and CWE-1035 (see B6). It also contains the now-DEPRECATED CWE-391. Nuance: OWASP's own 2025 pages list CWE-16 (A02 page, line 125) and CWE-1035 (A03 page, line 166) as mapped CWEs. FORTRESS inherited these from OWASP, but MITRE's CWE pages say they "must not be used to map to real-world vulnerabilities". Recommendation: keep them out of any table used to assign a CWE to a finding. If they stay, put them in a separate "OWASP category membership (informational)" column.

---
## B5 — OWASP LLM / Agentic / API

### OWASP Top 10 for LLM Applications 2025
- https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/ — "OWASP Top 10 for LLM Applications 2025 November 17, 2024" (datePublished 2024-11-18).
- https://genai.owasp.org/llm-top-10/ — LLM01:2025 Prompt Injection; LLM02:2025 Sensitive Information Disclosure; LLM03:2025 Supply Chain; LLM04:2025 Data and Model Poisoning; LLM05:2025 Improper Output Handling; LLM06:2025 Excessive Agency; LLM07:2025 System Prompt Leakage; LLM08:2025 Vector and Embedding Weaknesses; LLM09:2025 Misinformation; LLM10:2025 Unbounded Consumption.
- FORTRESS 12.4 (L4368–4383) matches the 2025 list exactly.

**NEW and important: the OWASP Top 10 for LLM Applications 2026 exists and is the current edition.**
- https://genai.owasp.org/2026/09/01/owasp-genai-security-project-unveils-2026-top-10-for-llm-applications-new-agent-control-standard-and-sponsors-as-community-tops-30000-members/ (written Sept 1, 2026): "WILMINGTON, Del. — Sept. 2, 2026 — The OWASP GenAI Security Project ... today announced ... the 2026 Top 10 for LLM Applications" and "The OWASP GenAI Security Project's Top 10 for LLM Applications 2026 is the latest edition of the project's flagship guidance".
- https://genai.owasp.org/top-10-for-llm-applications-2026/ (page datePublished 2026-10-27, modified 2026-11-03):
  LLM01:2026 Prompt Injection; LLM02:2026 Sensitive Information Disclosure; **LLM03:2026 Excessive Agency**; **LLM04:2026 Supply Chain**; **LLM05:2026 Data and Model Poisoning**; **LLM06:2026 Unbounded Consumption**; **LLM07:2026 Misinformation**; **LLM08:2026 Hidden Context Exposure** (new; https://genai.owasp.org/llm2026/llm082026-hidden-context-exposure/ — "Hidden Context Exposure is the unauthorized extraction, inference, or reconstruction of hidden, non-user-facing system instructions or operational context placed in a model's context"); **LLM09:2026 Vector and Embedding Weaknesses**; **LLM10:2026 Improper Output Handling**.
- Nearly every ID number moved, and "System Prompt Leakage" is replaced by "Hidden Context Exposure".
- Recommendation: FORTRESS should either explicitly pin LLM:2025 and say so, or add an LLM:2026 table. It must not mix IDs across editions: LLM03 is Supply Chain in 2025 but Excessive Agency in 2026. This also affects L1608 ("OWASP Top 10 for LLM Applications:2025"), L1614 and the L2195 template.

### OWASP Top 10 for Agentic Applications
- Exact official title: **"OWASP Top 10 for Agentic Applications for 2026"**. Source: resource page https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ — "OWASP Top 10 for Agentic Applications for 2026 December 9, 2025 About The OWASP Top 10 for Agentic Applications 2026 is a globally peer-reviewed framework that identifies the most critical security risks facing autonomous and agentic AI systems." (datePublished 2025-12-10T07:55Z). The landing page https://genai.owasp.org/top-10-for-agentic-applications-2026/ uses "OWASP Top 10 for Agentic Applications 2026".
- **Release date: December 9, 2025** (date shown on the resource page).
- ASI names from https://genai.owasp.org/top-10-for-agentic-applications-2026/:
| ID | Official | FORTRESS 12.5 (L4389–4400) | Match? |
|---|---|---|---|
| ASI01 | Agent Goal Hijack | Agent Goal Hijack | yes |
| ASI02 | Tool Misuse and Exploitation | Tool Misuse and Exploitation | yes |
| ASI03 | Identity and Privilege Abuse | Agent Identity and Privilege Abuse | **no** (extra "Agent") |
| ASI04 | Agentic Supply Chain Vulnerabilities | Agentic Supply Chain Compromise | **no** |
| ASI05 | Unexpected Code Execution (RCE) | Unexpected Code Execution | minor (missing "(RCE)") |
| ASI06 | Memory & Context Poisoning | Memory and Context Poisoning | ok |
| ASI07 | Insecure Inter-Agent Communication | same | yes |
| ASI08 | Cascading Failures | Cascading Agent Failures | **no** |
| ASI09 | Human-Agent Trust Exploitation | same | yes |
| ASI10 | Rogue Agents | same | yes |
- Naming: FORTRESS L4387 says "OWASP Agentic Security Initiatives (2026 edition)", and L1611 says "OWASP Top 10 for Agentic AI Systems:2026". Both are wrong. The **Agentic Security Initiative (ASI)**, singular, is the OWASP GenAI project workstream; https://genai.owasp.org/initiatives/agentic-security-initiative/ says "As OWASP's Agentic Security Initiative (ASI) gains momentum..." and "...the OWASP Agentic Security Initiative's Top 10". The deliverable is the "OWASP Top 10 for Agentic Applications 2026". Recommendation: rename 12.5 to "OWASP Top 10 for Agentic Applications 2026 (released 2025-12-09; produced by the OWASP GenAI Security Project's Agentic Security Initiative)", fix ASI03, ASI04, ASI05 and ASI08, and change L1611 to match.

### OWASP API Security Top 10
- Latest edition: **2023**. https://owasp.org/www-project-api-security/ (redirects to owasp.org/projects/api-security-project) — "API Security Top 10 2023 ... Latest Version 2023". List: API1:2023 Broken Object Level Authorization; API2:2023 Broken Authentication; API3:2023 Broken Object Property Level Authorization; API4:2023 Unrestricted Resource Consumption; API5:2023 Broken Function Level Authorization; API6:2023 Unrestricted Access to Sensitive Business Flows; API7:2023 Server Side Request Forgery; API8:2023 Security Misconfiguration; API9:2023 Improper Inventory Management; API10:2023 Unsafe Consumption of APIs.
- Newer edition in progress? **No evidence of one.** In github.com/OWASP/API-Security, both `master` (last commit 2026-09-21) and `develop` (last commit 2026-09-21) contain only `editions/2019` and `editions/2023`. Recent commits are translations, for example "Translate API1:2023 GUID/authorization note to Portuguese (pt-PT)" from 2026-09-17. There is no 2025 or 2026 branch.
- FORTRESS L2186–2188 template "OWASP Top 10 API (2023)" with API1:2023 is correct. H2 still applies, because there is no API mapping table in Section 12.

---
## B6 / R5 — CWE

**Current version: CWE 5.0 (with Schema 8.0), released 2026-10-28.** CWE 4.21 was released the same day as a parallel 7.x-schema build.
- https://cwe.mitre.org/news/archives/news2026.html — "CWE Version 5.0 and Schema 8.0 Now Available! October 28, 2026 ... The CWE™ Program is pleased to announce the release of CWE 5.0, along with Schema 8.0" and "CWE Version 4.21 Now Available October 28, 2026 ... released to provide a parallel update to CWE 5.0/CWE Schema 8.0 content for those CWE content consumers still using CWE Schema 7.x."
- https://cwe.mitre.org/data/index.html — "CWE List Version 5.0 Total Weaknesses: 956".
- Changes in 5.0 that matter to FORTRESS: CWE-613 and CWE-391 are DEPRECATED (details below), and CWE-1462–1467 (session management) are new. Categories are now shown as "Grouping" (for example "CWE Grouping: Configuration Grouping ID: 16").

**2025 CWE Top 25** (released 2025-12-11; it is still the current list and there is no 2026 Top 25 yet).
- https://cwe.mitre.org/news/archives/news2025.html — "2025 'CWE Top 25' Now Available! December 11, 2025 ... behind the 39,080 CVE™ Records in this year's dataset"; "The 2025 CWE Top 25 leverages CVE Records for vulnerabilities published between June 1, 2024, and June 1, 2025."
- https://cwe.mitre.org/top25/index.html (last updated January 29, 2026) — "Welcome to the 2025 ... Top 25".
- https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html:
| # | CWE | Name (as on page) |
|---|---|---|
| 1 | CWE-79 | Cross-site Scripting |
| 2 | CWE-89 | SQL Injection |
| 3 | CWE-352 | Cross-Site Request Forgery (CSRF) |
| 4 | CWE-862 | Missing Authorization |
| 5 | CWE-787 | Out-of-bounds Write |
| 6 | CWE-22 | Path Traversal |
| 7 | CWE-416 | Use After Free |
| 8 | CWE-125 | Out-of-bounds Read |
| 9 | CWE-78 | OS Command Injection |
| 10 | CWE-94 | Code Injection |
| 11 | CWE-120 | Classic Buffer Overflow |
| 12 | CWE-434 | Unrestricted Upload of File with Dangerous Type |
| 13 | CWE-476 | NULL Pointer Dereference |
| 14 | CWE-121 | Stack-based Buffer Overflow |
| 15 | CWE-502 | Deserialization of Untrusted Data |
| 16 | CWE-122 | Heap-based Buffer Overflow |
| 17 | CWE-863 | Incorrect Authorization |
| 18 | CWE-20 | Improper Input Validation |
| 19 | CWE-284 | Improper Access Control |
| 20 | CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor |
| 21 | CWE-306 | Missing Authentication for Critical Function |
| 22 | CWE-918 | Server-Side Request Forgery (SSRF) |
| 23 | CWE-77 | Command Injection |
| 24 | CWE-639 | Authorization Bypass Through User-Controlled Key |
| 25 | CWE-770 | Allocation of Resources Without Limits or Throttling |
- FORTRESS L2205–2206 template ("CWE Top 25 (2025)": rank 1 = CWE-787, rank 2 = CWE-79) is **WRONG**. In 2025, CWE-79 is #1 and CWE-787 is #5. Recommendation: embed the full 25-row list with its source and date, or have the template generated from that list.
- Cross-check with 12.1: every 2025 Top 25 entry is present in 12.1. The remaining 12.1 gaps are the persona-library weaknesses below, not Top 25 entries.

**MITRE mapping guidance**
- https://cwe.mitre.org/documents/cwe_usage/guidance.html — "For root cause mapping, CWEs at the Base and Variant level should be used whenever possible to ensure providing adequate specificity, actionability, and root cause information for a vulnerability. Class level CWEs may be used for root cause mapping if there is no accurate Base or Variant level CWE."
- Same page, on the labels: "ALLOWED (this CWE ID could be used to map to real-world vulnerabilities) ALLOWED (with careful review of mapping notes) DISCOURAGED (this CWE ID should not be used to map to real-world vulnerabilities) PROHIBITED (this CWE ID must not be used to map to real-world vulnerabilities)". Also: "Remember: never map a vulnerability to a CWE Category".
- https://cwe.mitre.org/documents/cwe_usage/quick_tips.html — "CWEs at the Base and Variant level should be used for vulnerability root cause mapping whenever possible. Class level CWEs may be used for root cause mapping if there is no accurate Base or Variant level CWE." Also: "If you find an entry similar but not quite what you are looking for, then examine its relationships with other CWEs".
- CWE-16 Mapping Notes rationale: "This entry is a Grouping. Using groupings for mapping has been discouraged since 2019."
- FORTRESS **L1558** ("If the finding could reasonably map to two or more CWEs ... assign the parent category CWE that encompasses both ... go up one level") **contradicts** this guidance. "Parent category" can resolve to a Grouping (Prohibited) or a Class/Pillar (often Discouraged). Recommended wording: "Choose the most specific Base/Variant CWE whose definition fits. Use a Class only if no accurate Base/Variant exists. Never use Groupings, Categories, Views or Deprecated entries. Check the entry's 'Vulnerability Mapping' label and Mapping Notes, and do not use DISCOURAGED/PROHIBITED entries."

**Mapping status of specific IDs**, from each https://cwe.mitre.org/data/definitions/<id>.html page under CWE 5.0:
| CWE | Current name | Abstraction | Vulnerability Mapping |
|---|---|---|---|
| CWE-16 | Grouping: Configuration | Grouping | **PROHIBITED** ("Grouping, Frequent Misuse") |
| CWE-937 | Grouping: OWASP Top Ten 2013 Category A9 - Using Components with Known Vulnerabilities | Grouping | **PROHIBITED** |
| CWE-1035 | Grouping: OWASP Top Ten 2017 Category A9 - Using Components with Known Vulnerabilities | Grouping | **PROHIBITED** |
| CWE-1032 | Grouping: OWASP Top Ten 2017 Category A6 - Security Misconfiguration | Grouping | **PROHIBITED** (also in 12.3 A02) |
| CWE-200 | **Exposure of Sensitive Information to an Unauthorized Actor** | Class | **DISCOURAGED** |
| CWE-20 | Improper Input Validation | Class | **DISCOURAGED** ("Frequent Misuse, Frequent Misinterpretation, Abstraction") |
| CWE-000 / CWE-0 | — | — | **Does not exist**: https://cwe.mitre.org/data/definitions/0.html returns HTTP 404 |
| CWE-1321 | Improperly Controlled Modification of Object Prototype Attributes (= prototype pollution; my label) | Variant | ALLOWED |
| CWE-1333 | Inefficient Regular Expression Complexity (= ReDoS; my label) | Base | ALLOWED |
| CWE-915 | Improperly Controlled Modification of Dynamically-Determined Object Attributes (= mass assignment; my label) | Base | ALLOWED |
| CWE-384 | Session Fixation | Structure: Composite | ALLOWED |
| CWE-117 | Improper Output Neutralization for Logs (= log injection; my label) | Base | ALLOWED |
- FORTRESS 12.1 lists CWE-200 as "Information Exposure", which is an old name. The current name is "Exposure of Sensitive Information to an Unauthorized Actor", and the entry is DISCOURAGED.
- 12.1 lacks 1321, 1333, 915, 384 and 117, although CWE-117 does appear in 12.3. **Add them.**

Other FORTRESS-referenced CWEs that are **DISCOURAGED** under CWE 5.0: CWE-20, -200, -269, -284 (Pillar), -287, -311, -330, -345, -400, -668, -755 (and -285, -693, -74, which FORTRESS does not use).
**DEPRECATED + PROHIBITED in CWE 5.0:**
- **CWE-613** "DEPRECATED: Insufficient Session Expiration": "This entry has been deprecated because it was insufficiently clear. Consider CWE-1462 and its descendants." Suggestions: CWE-1463 Insufficient Session Timeout Value, CWE-1464 Improper Session Invalidation.
- **CWE-391** "DEPRECATED: Unchecked Error Condition". Suggestions: CWE-252, CWE-1069, CWE-248, CWE-754, CWE-755.
- FORTRESS uses CWE-613 in 12.1 and 12.3 (A07), and CWE-391 in 12.3 (A10).
- Name drift: CWE-306 is now "Missing Authentication for Critical Functionality" on its 5.0 page. The Top 25 page still says "...Function". This is cosmetic.
- Everything else FORTRESS references is ALLOWED, including 22, 77, 78, 79, 89, 94, 116, 117, 120–122, 125, 209, 223, 248, 250, 252, 256, 288, 306, 307, 319, 323, 327, 352, 362, 367, 390, 395, 416, 426, 434, 436, 470, 476, 489, 502, 521, 522, 532, 601, 602, 611, 614, 636, 639, 640, 681, 732, 754, 770, 778, 787, 798, 829, 862, 863, 918, 943, 1004 and 1104.

**AI/ML-specific CWEs.** Source: https://cwe.mitre.org/data/definitions/1446.html "Weaknesses That are Specific to AI/ML Technology". It belongs to view CWE-1448 "Weaknesses Related to AI/ML Products", which was added in CWE 4.20 (2026-04-30, per news2026: "One new view added: Weaknesses Related to AI/ML Products").
| CWE | Name | Abstraction | Mapping |
|---|---|---|---|
| CWE-1039 | Inadequate Detection or Handling of Adversarial Input Perturbations in Automated Recognition Mechanism | Class | ALLOWED |
| CWE-1426 | Improper Validation of Generative AI Output | Base | **DISCOURAGED** ("Potential Major Changes, Frequent Misinterpretation"); its suggestions point prompt-injection cases to CWE-77, code execution to CWE-94, and so on |
| CWE-1427 | Improper Neutralization of Input Used for LLM Prompting | Base | ALLOWED |
| CWE-1434 | Insecure Setting of Generative AI/ML Model Inference Parameters | Base | ALLOWED |
- FORTRESS references none of these. Recommendation: add CWE-1427 (prompt injection), CWE-1434 and CWE-1039 to 12.1. Add CWE-1426 only with a note that it is DISCOURAGED.
- **CWE-000 (L1115):** replace it with something like `"cwe": null` or "No CWE (NVD-CWE-noinfo / NVD-CWE-Other style)". Never emit a fake ID. (The NVD placeholders are an NVD convention; I did not verify them on cwe.mitre.org.)

---
## B7 / R6 — MITRE ATLAS

**Current release: ATLAS content v2026.11, released 2026-11-27** (data format 6.2.0).
- Source: github.com/mitre-atlas/atlas-data at HEAD commit `1d789c0 2026-11-27 "Release v6.2.0 / v2026.11"`.
- dist/ATLAS-latest.yaml: `collection: ... modified-date: '2026-11-27' version: '2026.11'`.
- dist/manifest.yaml: `release: '2026.11' release-date: '2026-11-27'`.
- CHANGELOG.md: "## [2026.11]() (2026-11-27) ... This version of ATLAS data contains 1 matrix, 16 tactics, 137 techniques, 98 sub-techniques, 44 mitigations, 85 case studies, 50 entities, and 39 software records."
- Since 2026.05, content uses YYYY.MM versioning (CHANGELOG L716: "Monthly ATLAS content releases will follow a YYYY.MM.N versioning scheme"). The old dist/ATLAS.yaml (v5.6.0) is marked "deprecated and is no longer being updated".

**Every AML.T ID in FORTRESS, checked against ATLAS-latest.yaml (2026.11):**
| ID | FORTRESS name (line) | Current official name | Verdict |
|---|---|---|---|
| AML.T0015 | Evade ML Model (L4446) | Evade AI Model | renamed; update |
| AML.T0018 | Backdoor ML Model (L4447) | Manipulate AI Model Artifact | renamed twice: "(previously Backdoor ML Model)" in 4.9.0 (2025-04-22), then "Previously 'Manipulate AI Model'" in 2026.11. Backdoor *triggers* are now AML.T0043.004 "Insert Backdoor Trigger" |
| AML.T0020 | Poison Training Data (L1698, L4448) | Training Data Poisoning | renamed in 2026.07 ("Previously called Poison Training Data") |
| AML.T0024 | Exfiltration via ML Inference API (L4449) / "Exfiltration via ML API" (L1700) | Exfiltration via AI Inference API | renamed; also the two FORTRESS tables disagree |
| AML.T0025 | Exfiltration via Cyber Means | Exfiltration via Cyber Means | OK. FORTRESS's description ("through side channels") is off: the official text is "via traditional cyber means. See the ATT&CK Exfiltration tactic" |
| AML.T0031 | Erode ML Model Integrity | Erode AI Model Integrity | renamed |
| AML.T0043 | Craft Adversarial Data | Craft Adversarial Data | OK |
| AML.T0048 | External Harms (L1701) | External Harms | OK |
| AML.T0051 | LLM Prompt Injection | LLM Prompt Injection | OK |
| **AML.T0058** | "AI Agent Context Poisoning" | **No longer exists.** It was "Publish Poisoned Models" and was merged in 2026.07 into AML.T0115.001 "Publish Poisoned AI Artifacts: Models" (CHANGELOG: "Previously 'Publish Poisoned Models' (AML.T0058)") | **WRONG ID.** "AI Agent Context Poisoning" is **AML.T0080** |
| **AML.T0059** | "Activation Triggers" | **Erode Dataset Integrity** | **WRONG.** "Activation Triggers" is **AML.T0084.002** (sub-technique of Discover AI Agent Configuration, a *discovery* behavior: "Adversaries may discover keywords or other triggers ... that activate an agent"), so FORTRESS's description is also wrong |
| **AML.T0061** | "AI Agent Tools" | **LLM Prompt Self-Replication** | **WRONG.** "AI Agent Tools" is AML.T0085.001 (Data from AI Services: AI Agent Tools, collection). For abusing tool calls the right ID is **AML.T0053 "AI Agent Tool Invocation"** |
| **AML.T0062** | "Exfiltration via AI Agent Tool Invocation" | **Discover LLM Hallucinations** | **WRONG.** The correct ID is **AML.T0086** |
| **AML.T0096** | "AI Service API — Exploiting AI service APIs as attack vectors" | AI Service API | Name OK, **meaning WRONG.** It is a Command and Control technique (achieves AML.TA0014): "Adversaries may communicate using the API of an AI service on the victim's system... An AI service API command and control channel is covert..." |
| AML.T0098 | AI Agent Tool Credential Harvesting | AI Agent Tool Credential Harvesting | OK |
| AML.T0099 | AI Agent Tool Data Poisoning | AI Agent Tool Data Poisoning | OK |
| AML.T0101 | Data Destruction via AI Agent Tool Invocation | Data Destruction via AI Agent Tool Invocation | OK |

The four wrong IDs (T0058, T0059, T0061, T0062) never matched FORTRESS's names, even in old data. dist/ATLAS.yaml v5.6.0 has T0058=Publish Poisoned Models, T0059=Erode Dataset Integrity, T0061=LLM Prompt Self-Replication and T0062=Discover LLM Hallucinations.

Recommendation: replace 12.8 with IDs taken from ATLAS v2026.11 and record that version. Merge 4.2h into it, since the two tables disagree. Other techniques relevant to agents: AML.T0080 AI Agent Context Poisoning, AML.T0053 AI Agent Tool Invocation, AML.T0086 Exfiltration via AI Agent Tool Invocation, AML.T0070 RAG Poisoning, AML.T0110 AI Agent Tool Poisoning, AML.T0083 Credentials from AI Agent Configuration and AML.T0081 Modify AI Agent Configuration.

---
## B8 — MITRE ATT&CK

**Current version: ATT&CK v20.1.** v20 was released October 13, 2026.
- https://attack.mitre.org/resources/versions/ — "Current Version ATT&CK v20.1 October 13, 2026 - current"; earlier "ATT&CK v19.2 April 28, 2026 - October 12, 2026", "ATT&CK v18.1 October 28, 2025 - April 27, 2026".
- https://attack.mitre.org/resources/updates/ — "The October 2026 (v20) ATT&CK release ... including ... AI-focused and AI-enabled Techniques in Enterprise".

**Every T-ID in FORTRESS** (technique pages https://attack.mitre.org/techniques/<ID>/):
| ID | FORTRESS name | Current name | Tactic(s) |
|---|---|---|---|
| T1059 | Command and Scripting Interpreter | same | Execution |
| T1068 | Exploitation for Privilege Escalation | same | Privilege Escalation |
| T1071 | Application Layer Protocol | same | Command and Control |
| T1078 | Valid Accounts | same | Stealth, Persistence, Privilege Escalation, Initial Access |
| T1110 | Brute Force | same | Credential Access |
| T1189 | Drive-by Compromise (L3935) | same | Initial Access |
| T1190 | Exploit Public-Facing Application | same | Initial Access |
| T1195 | Supply Chain Compromise | same | Initial Access |
| T1210 | Exploitation of Remote Services | same | Lateral Movement |
| T1485 | Data Destruction | same | Impact |
| T1499 | Endpoint Denial of Service | same | Impact |
| T1525 | Implant Internal Image | same | Persistence |
| T1530 | "Data from Cloud Storage Object" (L4436) | **Data from Cloud Storage** | Collection; name mismatch |
| T1552 | Unsecured Credentials | same | Credential Access |
| T1565 | Data Manipulation | same | Impact |

**Fit assessment**
- **T1068 for web IDOR (L1680): poor fit.** https://attack.mitre.org/techniques/T1068/ — "Adversaries may exploit software vulnerabilities in an attempt to elevate privileges. Exploitation of a software vulnerability occurs when an adversary takes advantage of a programming error ... to execute adversary-controlled code ... This could enable someone to move from unprivileged or user level permissions to SYSTEM or root permissions". This is about OS/process-level privilege escalation through code execution. IDOR is horizontal access to another user's object in a web app. For an externally reachable app the closest ATT&CK fit is T1190 Exploit Public-Facing Application ("The weakness in the system can be a software bug, a temporary glitch, or a misconfiguration"); otherwise use "N/A".
- **T1525 for CI injection (L4435): poor fit.** https://attack.mitre.org/techniques/T1525/ — "Adversaries may implant cloud or container images with malicious code to establish persistence after gaining access to an environment ... this technique focuses on adversaries implanting an image in a registry within a victim's environment." It is a post-access persistence technique about images. ATT&CK now has **T1677 Poisoned Pipeline Execution** (Execution; created 22 May 2025; https://attack.mitre.org/techniques/T1677/): "Adversaries may manipulate continuous integration / continuous development (CI/CD) processes by injecting malicious code into the build process... In a Direct Pipeline Execution scenario, the threat actor directly modifies the CI configuration file". Use T1677, or T1195.002 Compromise Software Supply Chain for downstream impact.
- New AI techniques in ATT&CK that FORTRESS could cite: T1698 Indirect Prompt Injection (created 18 Sep 2026), T1699 Direct Prompt Injection and T1700 AI-Enabled Exfiltration (all from the enterprise techniques list, v20).

**Is ATT&CK meant for mapping code weaknesses? Mostly no.** It describes adversary behavior, not weakness classes.
- https://attack.mitre.org/ — "MITRE ATT&CK® is a globally-accessible knowledge base of adversary tactics and techniques based on real-world observations."
- https://attack.mitre.org/resources/faq/ — "ATT&CK is a knowledge base of cyber adversary behavior and taxonomy for adversarial actions across their lifecycle." The same FAQ says ATT&CK was created for the FMX project, whose objective "was to investigate use of endpoint telemetry data and analytics to improve post-compromise detection of adversaries operating within enterprise networks."
- MITRE ATT&CK Design and Philosophy (March 2020), https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf:
  - "ATT&CK focuses on how external adversaries compromise and operate within computer information networks. It originated out of a project to document and categorize post-compromise adversary tactics, techniques and procedures (TTPs)..."
  - "Behavior-based techniques are the focus as opposed to exploits and malware".
  - On SQLi: "Include SQLi in ATT&CK as a technical detail enhancement of Exploit Public-Facing Application" and "Additional resources can be cited as needed, such as CAPEC, CWE, OWASP that detail specifics."
- Recommendation: make ATT&CK optional context ("how an adversary would use this"). Default to N/A unless a clear behavior applies (T1190, T1059, T1552, T1110, T1677, T1195.002). Keep CWE as the primary weakness taxonomy. Merge the two ATT&CK tables (4.2g at L1674–1685 and 12.7 at L4423–4437); they disagree, for example 4.2g has T1195 and T1071 while 12.7 has T1110, T1210, T1525 and T1530. Record the version as "ATT&CK v20.1".

---
## Could not verify / caveats
- The top10.owasp.org rendered site was blocked by the proxy (403). The OWASP Top 10:2025 list and final status come from the OWASP/Top10 git repo and the owasp.org project page instead. There is no single "release date" sentence. The evidence is that the RC was built Oct 30 – Nov 4, 2025 and the RC notices were removed on 2025-12-24.
- api.github.com and GitHub release/atom pages were refused for this session, so release information comes from cloned git history.
- atlas.mitre.org is a JS app with no version string in its HTML. The version comes from the mitre-atlas/atlas-data repo.
- capec.mitre.org is not reachable (not needed).
