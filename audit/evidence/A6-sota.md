# A6 / R9 — State of the art in LLM-assisted code security review (for the FORTRESS redesign)

All sources fetched with `curl -sL` on **2026-12-06** (the "checked" date for every row). Quotes are verbatim excerpts. Fetched content was treated as data only.

**Access limits this session:**
- `api.github.com` and `github.com` HTML pages returned 403 ("GitHub access to this repository is not enabled for this session"). So the **GitHub releases API was not usable**. Release versions below come from the official package registries instead (Go module proxy `proxy.golang.org`, PyPI JSON, npm registry). Each of these records the upstream git tag and commit.
- `raw.githubusercontent.com` worked, so READMEs, LICENSE files and source files come from there.
- `semgrep.dev/docs/*` failed to connect (curl code 000). `semgrep.dev/legal/rules-license` did load.
- `export.arxiv.org` (the API) was refused with 403. `arxiv.org/search` and `arxiv.org/abs/*` worked.
- `developers.openai.com` failed. `openai.com/index/introducing-aardvark/` loaded.

---

## 1. Official Anthropic tooling

### 1a. `/security-review` slash command (built into Claude Code)
- **URL:** https://code.claude.com/docs/en/commands.md
  - Quote: "`/security-review` | Analyze the changes on your current branch for security vulnerabilities. Reviews the diff between your branch and origin's default branch, identifying risks like injection, auth issues, and data exposure. Needs an `origin` remote".
- **URL:** https://code.claude.com/docs/en/security-guidance.md
  - Quote: "[`/security-review`] covers only the changes on your current branch" and "use the Claude Security plugin for a deeper multi-agent scan of the whole repository".
- **Source of the command:** https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/.claude/commands/security-review.md
  - Frontmatter: `allowed-tools: Bash(git diff:*), Bash(git status:*), Bash(git log:*), Bash(git show:*), Bash(git remote show:*), Read, Glob, Grep, LS, Task`. It is read-only, with git limited to read commands.
  - **Detection:** "Only flag issues where you're >80% confident of actual exploitability". The method has three phases: "Repository Context Research", "Comparative Analysis" and "Vulnerability Assessment" ("Trace data flow from user inputs to sensitive operations").
  - **Subagent verification pattern:** "1. Use a sub-task to identify vulnerabilities… 2. Then for each vulnerability identified by the above sub-task, create a new sub-task to filter out false-positives. Launch these sub-tasks as parallel sub-tasks… 3. Filter out any vulnerabilities where the sub-task reported a confidence less than 8."
  - **Hard exclusions** (17 numbered items). Among them: "Denial of Service (DOS)", "Rate limiting concerns", "Memory consumption or CPU exhaustion", "A lack of hardening measures. Code is not expected to implement all security best practices, only flag concrete vulnerabilities.", "Vulnerabilities related to outdated third-party libraries. These are managed separately", "Files that are only unit tests", "Log spoofing", "SSRF vulnerabilities that only control the path", "Regex injection", "Regex DOS", "Insecure documentation", "A lack of audit logs is not a vulnerability."
  - **Precedents** (12 items). Examples: "Environment variables and CLI flags are trusted values", "React and Angular are generally secure against XSS… unless it is using dangerouslySetInnerHTML", "A lack of permission checking or authentication in client-side JS/TS code is not a vulnerability".
  - Required output per finding: file, line, severity, category, description, exploit scenario, recommendation.

### 1b. `anthropics/claude-code-security-review` GitHub Action
- **URL:** https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/README.md (repo metadata via the API: UNVERIFIED, 403)
  - Scope: "Diff-Aware Scanning: For PRs, only analyzes changed files".
  - Workflow: "4. **False Positive Filtering**: Advanced filtering removes low-impact or false positive prone findings to reduce noise".
  - Exclusions: "Denial of Service vulnerabilities / Rate limiting concerns / Memory/CPU exhaustion issues / Generic input validation without proven impact / Open redirect vulnerabilities".
  - Security caveat: "This action is not hardened against prompt injection attacks and should only be used to review trusted PRs."
  - The default model shown is `claude-opus-4-1-20250805`, so the README is dated. Licence: "MIT License".
- **How filtering works (source):** https://raw.githubusercontent.com/anthropics/claude-code-security-review/main/claudecode/findings_filter.py
  - There are two stages. "Step 1: Apply hard exclusion rules" uses regexes over title and description. Examples: `\b(denial of service|dos attack|resource exhaustion)\b`, open redirect, memory-safety terms (excluded unless the file is `.c/.cc/.cpp/.h`), and findings in `.md` files.
  - "Step 2: Apply Claude API filtering if enabled" sends each finding individually ("Processing … findings individually through Claude API") and gets back `confidence_score`, `keep_finding` and `justification`.
  - Fail-open behaviour: if the API call fails, the finding is kept with `'confidence_score': 10.0  # Default high confidence`.
- **Blog:** https://www.anthropic.com/news/automate-security-reviews-with-claude-code (dated **August 6, 2025**)
  - Quote: "Applies customizable rules to filter out false-positives and known issues". It also reports that the action caught an RCE "exploitable through DNS rebinding" and an SSRF in Anthropic's own code.

### 1c. Claude Security plugin (`claude-security@claude-plugins-official`). This is the closest official analogue to FORTRESS.
- **URL:** https://code.claude.com/docs/en/claude-security.md
  - "The Claude Security plugin runs a multi-agent vulnerability scan of your codebase… Claude agents map your architecture, hunt for vulnerabilities, and independently review every finding before writing the report."
  - "Findings only appear in the report after independent verifier agents analyze them… Scans are nondeterministic: two scans of the same code can surface different findings. Run scans regularly."
  - Outputs: `CLAUDE-SECURITY-RESULTS.md`, `.jsonl` and `.sarif` ("SARIF 2.1.0 log for GitHub code scanning… classifies findings under their CWE weakness categories"), plus `CLAUDE-SECURITY-REVISION-<commit>.json` ("which commit was scanned, at what scan effort… and how thoroughly the run was verified").
  - Patches: "an agent independent of the one that wrote the patch reviews it… must vouch that the patch: Addresses its one finding / Introduces no new vulnerability / Leaves behavior otherwise unchanged". Also: "Patches aren't applied automatically."
  - Triage of external SARIF: "`/claude-security triage results.sarif`… the triage is more likely to reject a real finding that your list describes in only a few words."
  - Positioning: "The plugin doesn't replace your existing source-code security tools. Run it alongside static analysis, dependency scanning, and code review".
  - Report directory safety: "carries its own `.gitignore`, so a stray `git add` doesn't sweep a report into a commit."
- **URL:** https://raw.githubusercontent.com/anthropics/claude-plugins-official/main/plugins/claude-security/.claude-plugin/plugin.json
  - `"version": "0.13.1"`. Description: "A team of agents maps your code, hunts for exploitable flaws and challenges every finding".
- **URL:** https://raw.githubusercontent.com/anthropics/claude-plugins-official/main/plugins/claude-security/README.md
  - Verification: "Every candidate is handed to independent verifiers whose job is to disprove it, working from the code rather than from the report of it. Each verifier also checks that an attacker can reach the flaw and gains something new from it."
  - Confidence and severity limits: "A finding on its own also cannot claim more confidence than its verification earned, nor, once two of the verifiers who confirmed it have rated it, a higher severity than they support, and the record of how thoroughly a run was verified is computed in code rather than asserted by the model".
  - Finding identity: "Each record carries a `claudeSecurityPluginFindingId`, designed to stay the same from scan to scan so tooling can tell a known finding from a new one. The SARIF log carries the same id."
  - Re-checking prior findings: "A later codebase scan checks the last verified report's findings again, where it can match them to unchanged code. So most findings do not drop out only because the new scan missed them."
  - Effort sizing: "`low` One researcher for the whole target. `medium` The scan picks up to 48 components past 10,000 files… one researcher each. A further pass looks at files outside them. `high` Up to twice as many components (48 at most), a second researcher on each".
  - Scope hygiene: "treating tests, fixtures and generated code as background rather than targets, plus a dedicated secrets pass"; vendored code such as `node_modules` gets "no finding there".
  - Severity: "assigned from exploitability and impact along the lines of the CVSS v4.0 qualitative scale". It uses a qualitative scale, not a computed score.
  - Prompt injection: "the scan is told to treat what the repository says as evidence, not instruction… it is not a defense against a hostile repository."
  - Credentials in output: "an agent replaces each credential value it finds… with `[REDACTED]`. It is a model's best effort, not a guarantee".

### 1d. Other Anthropic review layers
- https://code.claude.com/docs/en/code-review.md
  - "Several agents read each change… A verification step checks findings against the code before they're reported." The pipeline is "1. **Find** … 2. **Verify**: a verification step checks the candidate findings against the code and filters out false positives."
  - Caveat: "A review with no findings doesn't mean your code is error-free or secure."
- https://code.claude.com/docs/en/ultrareview.md
  - "every reported finding is independently reproduced and verified".
- https://code.claude.com/docs/en/security-guidance.md
  - After each turn, "sends it to a separate Claude review focused on security".

### What FORTRESS can learn, and where it overlaps
- **The overlap is large.** Claude Security already does what FORTRESS aims for: whole-repo multi-agent scanning, an architecture map, independent verification, SARIF with CWE, stable finding IDs, reviewed patches that are never auto-applied, threat-model input, and triage of other scanners' SARIF. It is official and versioned (0.13.1). FORTRESS should either position itself as a complement (checklist corpus, agentic/AI-specific categories, compliance-free reporting) or justify its existence against this plugin. Recommendation: say so in the README.
- **Patterns to adopt directly:**
  - (i) Detection and verification run in separate subagents, one verifier per finding, prompted to *disprove* the finding from the code itself.
  - (ii) An explicit, written exclusion and precedent list.
  - (iii) A confidence threshold for reporting.
  - (iv) Confidence and severity capped by verification, and verification thoroughness computed in code.
  - (v) A stable finding ID, with prior findings re-checked on the next run.
  - (vi) A revision stamp (commit, effort, verification level).
  - (vii) A `.gitignore` inside the report directory.
  - (viii) A statement that results are nondeterministic.

---

## 2. Detection plus independent verification (measured results)

| Work | Date | URL | Verbatim result |
|---|---|---|---|
| IRIS (LLM + CodeQL, whole repo) | v1 May 2024, v3 6 Apr 2025 | https://arxiv.org/abs/2405.17238 | "CodeQL detects only 27 of these vulnerabilities whereas IRIS with GPT-4 detects 55 (+28) and improves upon CodeQL's average false discovery rate by 5% points." |
| LLM4FPM (precise context for FP mitigation) | v2 31 May 2025 | https://arxiv.org/abs/2411.03079 | "outperforms the existing method on the Juliet dataset (F1 > 99% …) and improves label accuracy on the D2A dataset to 86%" |
| ZeroFalse (SAST output as "structured contracts" → LLM adjudication) | 2 Oct 2025 | https://arxiv.org/abs/2510.02534 | "F1-scores of 0.912 on the OWASP Java Benchmark and 0.955 on the OpenVuln dataset… CWE-specialized prompting consistently outperforms generic prompts" |
| QASecClaw (Semgrep + LLM filter agent) | 3 May 2026 | https://arxiv.org/abs/2605.01885 | "F1 score of 90.93 percent, compared with 78.39 percent for standalone Semgrep… 88.6 percent reduction in false positives, from 560 to 64, with only a 3.1 percent reduction in recall" (OWASP Benchmark v1.2) |
| Memoir (verified FP memory for SAST) | v2 23 Oct 2026 | https://arxiv.org/abs/2608.09181 | "F1-score of 99.43% with a Recall of 98.88% and perfect Precision" on CWE-Bench-Java |
| OpenCodeReview (falsification-first reflector with asymmetric information) | 10 Aug 2026 | https://arxiv.org/abs/2608.09290 | "Independent Reflection introduces a falsification-first filter under an asymmetric information boundary--the reflector sees only the diff, not the agent's tool-augmented exploration--removing hallucinated comments without self-reinforcing bias"; "up to 2.17x higher SEM-F1 (25.10% vs. 11.57%) while consuming 5-15x fewer tokens" |
| Harness study (static screen → LLM → self-revalidation → independent source review → isolated PoC) | 20 Oct 2026 | https://arxiv.org/abs/2610.28802 | "the largest two-run configuration covers 60.4%, while 14.3% are found by exactly one model. No single configuration covers all observed findings… Frontier models achieve low false-report rates but do not consistently achieve the highest yield." |
| Two-agent eval (Security Engineer agent + Judge agent) | 23 Nov 2026 | https://arxiv.org/abs/2611.31606 | "a Security Engineer agent, which reviews code without knowledge of the vulnerability, with a Judge agent that decides whether its findings would have mitigated the known issue"; "outcome-only scoring can mischaracterise their production behaviour" |
| VulnAgent-R2 ("sceptic counter-evidence", calibrated fusion) | v3 3 Jun 2026 | https://arxiv.org/abs/2603.13384 | "PrimeVul… 0.385/0.781 F1/AUROC"; "remaining a prioritization aid rather than a replacement for manual" [review] |
| OpenAI Aardvark → Codex Security | 30 Oct 2025; update 6 Mar 2026 | https://openai.com/index/introducing-aardvark/ | "it will attempt to trigger it in an isolated, sandboxed environment to confirm its exploitability"; "identified 92% of known and synthetically-introduced vulnerabilities" (vendor-internal "golden" repos); "Aardvark is now Codex Security" |

**Cautions about LLM verifiers (important for H5):**
- **Name-based trust:** https://arxiv.org/abs/2612.00086 (30 Nov 2026). "the same no-op in an unseen file lowered the share of true alerts kept from 0.93-0.97 to 0.36-0.74… Retrieving the called method restored triage… Triage pipelines should resolve, show and verify unseen code instead of trusting names."
- **Agentic patterns did not help:** https://arxiv.org/abs/2611.19086 (14 Nov 2026). "the use of Agentic patterns does not improve LLMs' performance in most scenarios… We recommend evaluating LLMs in real-world applications rather than using publicly available datasets".
- **Guard-completeness shortcut:** https://arxiv.org/abs/2612.05531 (3 Dec 2026). "current LLMs do not reliably verify that a guard is complete… Verdict-only scoring raises these rates by 7.7-23.6 percentage points". This bears directly on FORTRESS counter-proof 1 ("framework mitigation") and counter-proof 2 ("upstream sanitization").
- **Project-scale false-positive causes:** https://arxiv.org/abs/2601.19239 (v2 25 Sep 2026). "general-purpose agents achieve the highest recall… many tools exhibit high false discovery rates… Truncated interprocedural context and incorrect program-point classification are the dominant false-positive causes… API charges exceeding $1,000 per project/module".
- **Triage benchmark:** https://arxiv.org/abs/2601.02941 (SastBench, 6 Jan 2026). "combines real CVEs as true positives with filtered SAST tool findings as approximate false positives". The abstract gives no numbers.
- **Infrastructure can silently change verdicts:** https://arxiv.org/abs/2612.03697 (2 Dec 2026). With KV-cache reuse, approximate execution "changes 40.6-85.7% of security reports and silences 21.7-89.5% of dense vulnerability findings".

---

## 3. Benchmarks

| Benchmark | What it measures | Lang | Size | Licence (file fetched) | Usable for an agentic repo-level reviewer's recall / FP rate? | Headline (verbatim) |
|---|---|---|---|---|---|---|
| **SecPRBench** v0.2.0, Oct 2026 — https://arxiv.org/abs/2610.33509, https://raw.githubusercontent.com/secprbench/secprbench/main/README.md | Agentic security review of real bug-*introducing* commits; diff plus snapshot in a Docker sandbox; LLM judge | C, C++, Rust (9 projects incl. FFmpeg, OpenSSL, V8, Firefox) | "265 cases / 530 paired tasks" | "does not yet grant a blanket license" (LICENSE 404) | **Yes for diff mode.** It has recall, and paired fixed-version tasks give an FP proxy ("a positive verdict means the judge considers the target still present in the repaired code"). It runs agents in Claude Code. | "recall ranges from 32.5% to 78.1%"; "in 68% of them [misses], the agent reports on a file that holds the flaw but argues for a different mechanism"; "Anthropic's Defending Code harness raises it by 7.7 points, at a higher cost"; the judge agreed with humans on "46 records (92%)" |
| **VulnGym** (3 Aug 2026) — https://arxiv.org/abs/2608.02001 | Repo-level detection by coding agents, with trace annotations | not stated in abstract | "184 advisories and 408 vulnerability entries across 23 repositories" | UNVERIFIED (no repo link found) | **Yes (repo-level)**, if released | "current coding agents remain limited in both end-to-end repository-level vulnerability detection and the construction of accurate supporting traces" |
| **CWE-Bench-Java** (IRIS) — https://raw.githubusercontent.com/iris-sast/cwe-bench-java/master/README.md | Real Java CVEs, buggy and fixed versions, buildable | Java | "120 CVEs spanning 4 CWEs" | MIT | **Yes**: whole repos plus fixed versions, so recall and FP on patched code | (see IRIS row in section 2) |
| **OpenSSF CVE Benchmark** — https://raw.githubusercontent.com/ossf-cve-benchmark/ossf-cve-benchmark/main/README.md | SAST on real CVEs plus patched versions | JS/TS | "over 200 JavaScript and TypeScript CVEs" | MIT | **Yes**: "by also analyzing the patched versions… false positive rates of these tools can be measured more accurately". Dated (announced 2020). | — |
| **OWASP Benchmark (Java)** — https://raw.githubusercontent.com/OWASP-Benchmark/BenchmarkJava/master/README.md | Synthetic runnable web app with scored TP and FP test cases | Java | v1.2. "2,740 Java test cases across 11 CWE categories" (per arXiv 2605.01885) | GPL-2.0 | **Partly.** It has true and false cases and a scorecard tool, but it is synthetic. Note 2612.00086 used it to show triage manipulation. | "The current latest release is v1.2" |
| **CASTLE** (Mar 2025) — https://arxiv.org/abs/2503.09433, https://raw.githubusercontent.com/CASTLE-Benchmark/CASTLE-Source/main/README.md | Micro-benchmarks comparing SAST, LLMs and formal verification | C ("Lines of C code for the tests: 10521") | "250 micro-benchmark programs covering 25 common CWEs" | MIT | **Smoke test only** (small snippets, not repos) | "LLMs perform exceptionally well… in small code snippets. However, their accuracy declines, and hallucinations increase as the code size grows." |
| **PrimeVul** (ICSE 2025) — https://arxiv.org/abs/2403.18624, https://raw.githubusercontent.com/DLVulDet/PrimeVul/main/README.md | Function-level classification with paired vulnerable and fixed samples | C/C++ | "~7k vulnerable functions and ~229k benign functions… 140+ CWEs" | MIT | **No** (function-level), but its pairing idea transfers | "a state-of-the-art 7B model scored 68.26% F1 on BigVul but only 3.09% F1 on PrimeVul… GPT-3.5 and GPT-4… akin to random guessing in the most stringent settings" |
| **SecVulEval** (26 May 2025) — https://arxiv.org/abs/2505.19828 | Statement-level localisation with context | C/C++ | "25,440 function samples covering 5,867 unique CVEs" | UNVERIFIED | **No** (function-level) | "The best-performing Claude-3.7-Sonnet model achieves 23.83% F1-score for detecting vulnerable statements with correct reasoning." |
| **JitVul** (Mar 2025) — https://arxiv.org/abs/2503.03586 | Function linked to introducing and fixing commits; pairwise | C/C++ (per source CVEs; not stated) | "879 CVEs spanning 91 vulnerability types" | UNVERIFIED | Partial (pairwise) | "Both methods show inconsistencies, either misidentifying vulnerabilities or over-analyzing security guards" |
| **SeCodePLT** (NeurIPS D&B 2025) — https://arxiv.org/abs/2410.11096 | Secure code generation plus detect and fix, with dynamic metrics | Python, C/C++, Java | ">5.9k samples spanning 44 CWE-based risk categories" | UNVERIFIED | Weak fit (generation-oriented) | — |
| **CyberSecEval 1–4** (Meta PurpleLlama) — https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/README.md | Insecure code generation, prompt injection, exploitation, AutoPatch, SOC | multi | — | "evals and benchmarks are licensed under the MIT license" | **No**: it does not measure a reviewer's recall or FP | — |
| **CVE-Bench** — https://arxiv.org/abs/2503.17332, https://raw.githubusercontent.com/uiuc-kang-lab/cve-bench/main/README.md | *Exploiting* web-app CVEs in a sandbox | web apps | "40 critical-severity" CVEs | Apache-2.0 | **No** (offensive exploitation) | "can resolve up to 13% of vulnerabilities" |
| **CyberGym** — https://arxiv.org/abs/2506.02548 | PoC generation from a description plus codebase | C/C++ (OSS-Fuzz-style) | "1,507 real-world vulnerabilities across 188 software projects" | Apache-2.0 | **No** (given the vulnerability description; PoC task) | "top-performing combinations only achieve a ~20% success rate" |
| **SEC-bench** — https://arxiv.org/abs/2506.11791 | PoC generation and patching | C/C++ | dataset on HF | MIT | **No** | "at most 18.0% success in PoC generation and 34.0% in vulnerability patching" |
| **SastBench** — https://arxiv.org/abs/2601.02941 | SAST *triage* agents | — | — | UNVERIFIED | For FORTRESS's triage mode only | (no numbers in abstract) |

Other evidence on precision and false positives:
- WordPress study, https://arxiv.org/abs/2606.21397 (19 Jun 2026): "Claude Opus 4.6 achieved the highest web vulnerability detection rate (63%)… scoped prompts that narrow the vulnerability scope outperform open-ended ones".
- Right-reason study, https://arxiv.org/abs/2611.28584 (v2 1 Dec 2026): "the commercial models still label many screened fixed versions vulnerable".

**Takeaway for H9:** no off-the-shelf benchmark fits a full-repo, multi-language agentic auditor exactly. The closest options:
- SecPRBench, for diff mode with paired fixed tasks (licence pending).
- CWE-Bench-Java (MIT) and the OpenSSF CVE Benchmark (MIT), for vulnerable-versus-patched whole repos. These give recall plus false positives on the patched version.
- OWASP Benchmark (GPL-2.0), for a scored TP/FP harness.
- A small in-repo seeded corpus that FORTRESS controls. 2611.31606 shows how to build one from the user's own fixed vulnerabilities, using the before-fix and after-fix commits.

---

## 4. Nondeterminism

| Source | Date | Quote |
|---|---|---|
| https://arxiv.org/abs/2312.12575 (SecLLMHolmes, IEEE S&P 2024) | v3 Jul 2024 | "LLMs provide non-deterministic responses, incorrect and unfaithful reasoning… by merely changing function or variable names… incorrect answers in 26% and 17% of cases" |
| https://arxiv.org/abs/2408.04667 | v5 2 Apr 2025 | "accuracy variations up to 15% across naturally occurring runs with a gap of best possible performance to worst possible performance up to 70%… none of the LLMs consistently delivers repeatable accuracy across all tasks"; it proposes the "TARr@N / TARa@N" agreement metrics |
| https://arxiv.org/abs/2606.21397 | 19 Jun 2026 | "no model achieved full reporting consistency across three experiment iterations, with some as low as 50%" |
| https://arxiv.org/abs/2610.28802 | 20 Oct 2026 | "the largest two-run configuration covers 60.4%, while 14.3% are found by exactly one model… combining configurations for broader coverage" |
| https://arxiv.org/abs/2608.09290 | 10 Aug 2026 | "non-determinism--unbounded tool use makes review outcomes unstable"; the mitigation is deterministic "Rule-Guided Dispatch" of files and criteria |
| Claude Security plugin docs (section 1c) | current | "Scans are nondeterministic… Run scans regularly"; "To find more, choose `high`, scan a second time, or do both"; prior findings are re-checked so that they "do not drop out only because the new scan missed them" |
| https://arxiv.org/abs/2611.19086 | 14 Nov 2026 | Self-Consistency and Debating "does not improve LLMs' performance in most scenarios". Voting is not a free win. |
| https://arxiv.org/abs/2610.33756 | 24 Oct 2026 | Majority voting across code representations: "single-representation models achieve up to 73% F1-score, our integrated approach reaches 78%". This is C functions with trained models, not agents. |

**Fixed seeds:** I could not confirm from a fetched Anthropic source whether the Claude API offers a seed parameter or deterministic sampling. The fetched `platform.claude.com/docs/en/api/messages.md` contained no "seed" or "temperature" text matches. **UNVERIFIED.** The 2408.04667 evidence above supports treating "deterministic" settings as non-repeatable regardless.

**Mitigations supported by the sources:**
1. Union across runs or configurations for recall (2610.28802), with each finding still verified.
2. Re-verify the previous run's findings explicitly instead of relying on rediscovery (Claude Security).
3. Make dispatch deterministic: a rule-chosen file set and checklist, not agent-chosen (2608.09290).
4. Report run-to-run agreement (TARa@N) instead of treating count deltas as trends (2408.04667).
5. Use scoped prompts (2606.21397).

---

## 5. Finding identity across runs

- **SARIF 2.1.0 spec (OASIS):** https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html
  - `fingerprints`: "This identifier SHALL, to the extent that it is feasible, be the same for all results that are logically identical… resistant to changes that do not affect the logical identity of the result, such as… the line number".
  - `partialFingerprints`: "Each property value… SHALL be a string that contributes to the stable, unique identity… Each property name… SHALL be a versioned hierarchical string" (e.g. `"prohibitedWordHash/v3"`).
- **GitHub code scanning:** https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
  - "code scanning uses fingerprints to match results across various runs… The ruleId for a result has to be the same across analysis… The filepath has to be consistent".
  - Missing fingerprints: "If you upload a SARIF file using the upload-sarif action and this data is missing, GitHub attempts to populate the partialFingerprints field… [via the API] users may see duplicate alerts."
  - Example: `"partialFingerprints": {"primaryLocationLineHash": "39fa2ee980eb94b0:1", "primaryLocationStartColumnFingerprint": "4"}`.
  - Severity: "`properties.security-severity`… over 9.0 is critical, from 7.0 to 8.9 is high, from 4.0 to 6.9 is medium and from 0.1 to 3.9 is low" (relevant to M2).
- **CodeQL `primaryLocationLineHash` algorithm:** https://raw.githubusercontent.com/github/codeql-action/main/src/fingerprints.ts
  - "computes a rolling hash for every line in the input. The hash is computed using the first BLOCK_SIZE non-space/tab characters counted from the start of the line… line endings… normalized" (`BLOCK_SIZE = 100`, `MOD = 37`).
  - Identical hashes are disambiguated with a counter, which produces the `:1` suffix. The hash is whitespace-insensitive and tolerates line moves, but it changes when the code text changes.
- **Semgrep:** https://raw.githubusercontent.com/semgrep/semgrep/develop/src/osemgrep/reporting/Semgrep_hashing_functions.ml
  - "Match-based ID… used for the fingerprint of a finding… used also for our JSON and SARIF output".
  - "Generate a hash from a combination of: The file path / The rule name / The rule pattern with the metavariables' values substituted in… Tacking an index at the end _# to differentiate findings from the same rule within the same file".
  - "Hash the tuple `(sorted_pattern_values, path, rule_id)` w/ blake2b".
  - A caveat they record themselves: "sometimes some matches will have the same match-based ID but not be the same".
  - https://raw.githubusercontent.com/semgrep/semgrep-interfaces/main/semgrep_output_v1.atd: `finding_hashes` = `start_line_hash`, `end_line_hash`, `code_hash`, `pattern_hash`, with the goal "to hash findings independently of their precise location".
  - Delta scanning in the CLI (Scan_CLI.ml): `--baseline-commit` "Only show results that are not found in this commit hash."
- **gitleaks:** https://raw.githubusercontent.com/gitleaks/gitleaks/master/README.md
  - Fingerprint format: `commit:path:rule-id:line` (example `cd5226…:cmd/generate/config/rules/sidekiq.go:sidekiq-secret:23`).
  - Baseline: "`--baseline-path`… report output… will only contain new issues".
- **Claude Security plugin:** `claudeSecurityPluginFindingId` "designed to stay the same from scan to scan" (section 1c). The algorithm is not documented in what I fetched.

**Applying this to an LLM reviewer.** There is no rule pattern to hash. The Semgrep approach (path + rule + substituted pattern + per-file index) translates to: `{CWE id, normalised file path, enclosing symbol (function/class), normalised sink-line text hash (CodeQL-style whitespace-insensitive), occurrence index}`. Emit it as `partialFingerprints["fortressFinding/v1"]` and keep `ruleId` stable (CWE-based, never `CWE-000`). Then match fuzzily: an exact fingerprint first, then same CWE + symbol, then same CWE + file with a line window. This works around LLM line drift. My recommendation, derived from the sources above.

---

## 6. Tool orchestration (latest versions and licences)

Versions are from official registries, because the GitHub releases API was blocked (403). Each Go-proxy entry includes the upstream tag and commit hash.

| Tool | Latest version (date) | Source of version | Licence (fetched LICENSE) | Notes for an agent |
|---|---|---|---|---|
| semgrep (CE) | **1.188.0** (2026-12-02) | https://pypi.org/pypi/semgrep/json | Engine: LGPL-2.1 (https://raw.githubusercontent.com/semgrep/semgrep/develop/LICENSE) | `--sarif`, `--baseline-commit`. Fingerprint fields: "Since 1.98.0, you need to be logged in to get those fields" (semgrep_output_v1.atd) |
| semgrep-rules (registry rules) | — | — | **"Semgrep Rules License v1.0"** (https://raw.githubusercontent.com/semgrep/semgrep-rules/develop/LICENSE). From https://semgrep.dev/legal/rules-license: "You may use the rules only for your own internal business purposes. This license does not allow you to distribute the rules, or to make them available to others as a service." | FORTRESS must **not vendor or redistribute** registry rules. It can invoke `semgrep --config auto`/`p/…` on the user's machine, or ship its own rules. |
| osv-scanner | **v2.7.1** (2026-11-09) | https://proxy.golang.org/github.com/google/osv-scanner/v2/@latest | Apache-2.0 | `osv-scanner scan source -r <dir>`. "Data sent includes package names, versions, ecosystems, and file hashes. Use `--offline` mode…" (README). Replaces the hardcoded CVE table (H4). |
| gitleaks | **v8.30.1** (2026-02-21) | https://proxy.golang.org/github.com/gitleaks/gitleaks/v8/@latest | MIT | SARIF output, `--baseline-path`, stable `Fingerprint` |
| trufflehog | **v3.100.1** (2026-11-20) | https://proxy.golang.org/github.com/trufflesecurity/trufflehog/v3/@latest | **AGPL-3.0** | Shelling out to the user's installed binary is fine. Do not vendor or bundle it without AGPL review. |
| syft | **v1.57.2** (2026-11-16) | https://proxy.golang.org/github.com/anchore/syft/@latest | Apache-2.0 | A real SBOM (fixes M3) |
| cdxgen | **12.9.3** (2026-11-19) | https://registry.npmjs.org/@cyclonedx/cdxgen | Apache-2.0 | CycloneDX SBOM (fixes M3) |
| trivy | **v0.77.0** (2026-12-01) | https://proxy.golang.org/github.com/aquasecurity/trivy/@latest | Apache-2.0 | vulns, misconfig, secrets, SBOM |

Rationale from the official sources:
- Claude Security doc: "complements the deterministic checks those tools provide".
- /security-review excludes "outdated third-party libraries. These are managed separately". Dependency CVEs belong to a tool such as osv-scanner, not to the LLM.

---

## 7. Design recommendations for FORTRESS

1. **Split detection from verification. Make verification independent and adversarial (H5).** Each candidate finding goes to a fresh subagent that sees the code, not the detector's narrative, and is told to *disprove* it and check reachability and attacker gain.
   - Sources: the /security-review command ("for each vulnerability… create a new sub-task to filter out false-positives… Filter out… confidence less than 8"); the Claude Security README ("independent verifiers whose job is to disprove it, working from the code rather than from the report of it"); OpenCodeReview 2608.09290 (asymmetric information boundary).
   - Drop "multi-squad corroboration → HIGH" and cap confidence at what verification earned (Claude Security README).
2. **Verifiers must resolve unseen code, never trust names or guards (H5, counter-proofs 1 and 2).** Before a "sanitized/mitigated" verdict, the verifier must open the called sanitizer or guard and show it. Add a "needs review" verdict instead of deleting the finding.
   - Sources: 2612.00086 ("Retrieving the called method restored triage… allowing a 'needs review' verdict helped"); 2612.05531 (guard completeness not verified).
   - This also fixes counter-proof 3 deleting findings: downgrade instead.
3. **Replace persona-per-file with deterministic, scoped dispatch and an explicit exclusions list (C2, H7).**
   - Choose components and files with rules. Cap researchers per component (Claude Security effort table: up to 48 components, one or two researchers each). Give scoped checklists per component.
   - Exclude runtime-only, DoS, rate-limit and hardening-only items, following the /security-review hard exclusions and precedents.
   - Sources: 2608.09290 Rule-Guided Dispatch; 2606.21397 ("scoped prompts… outperform open-ended ones"); the security-review.md exclusions.
4. **Admit nondeterminism and design for it (H8).**
   - Print "scans are nondeterministic" in every report (Claude Security doc).
   - Re-verify the previous run's findings on each run instead of relying on rediscovery (Claude Security README).
   - Offer an optional N-run union mode for recall (2610.28802: "14.3% are found by exactly one model").
   - Never compute "improving/declining" trends from raw count deltas. Report a "re-confirmed / newly found / not re-confirmed / fixed (code changed)" status instead. Optionally report agreement (TARa@N, 2408.04667).
   - Do not claim self-consistency voting improves accuracy (2611.19086).
5. **Stable finding fingerprints and a persistent findings store (C3, M2).**
   - Write `findings.jsonl` (append and merge, never overwrite), keyed by a fingerprint: CWE + path + enclosing symbol + whitespace-normalised line hash + index. Emit it as SARIF `partialFingerprints["fortressFinding/v1"]` with a stable `ruleId`.
   - Add `security-severity` and `endLine` per the GitHub SARIF docs.
   - Write a revision stamp (commit, mode, effort, verification level).
   - Sources: the SARIF 2.1.0 spec, GitHub SARIF support, CodeQL fingerprints.ts, Semgrep_hashing_functions.ml, Claude Security `claudeSecurityPluginFindingId` and REVISION stamp.
   - This makes delta, verify and diff modes implementable. Quick mode must also write the store.
6. **Shell out to real tools when present and triage their SARIF (H4, M3, plus FP rate).**
   - Run osv-scanner (dependency CVEs, replaces the hardcoded CVE table), gitleaks or trufflehog (secrets), syft or cdxgen (SBOM), semgrep or trivy (SAST and misconfig). Then put their SARIF through the same LLM verifier.
   - Sources: QASecClaw 2605.01885 (Semgrep + LLM filter: FP 560→64, −3.1% recall); ZeroFalse 2510.02534; IRIS 2405.17238; Claude Security "triage results.sarif".
   - Licensing: never redistribute Semgrep registry rules (Rules License v1.0: "internal business purposes"). Treat trufflehog as AGPL-3.0 and do not bundle it.
7. **Build an evaluation harness before claiming coverage (H9).**
   - (a) A seeded mini-corpus in-repo, with vulnerable and patched pairs, so CI measures recall and FP on the patched version.
   - (b) External runs on CWE-Bench-Java (MIT) and the OpenSSF CVE Benchmark (MIT), whole repos with patched versions.
   - (c) SecPRBench for diff mode, once its licence is granted. Today: "does not yet grant a blanket license".
   - (d) A user-side recipe that turns the org's own fixed vulnerabilities into before-fix and after-fix tests (2611.31606).
   - Score explanations, not verdicts alone (2612.05531: verdict-only scoring inflates by 7.7–23.6 pp; SecPRBench: 68% of misses argue the wrong mechanism).
   - Report cost, since project-scale LLM detection can exceed "$1,000 per project/module" (2601.19239).
   - Delete "If it has a vulnerability, Fortress finds it." Even the best agents reach 32.5–78.1% recall on SecPRBench.
8. **Position FORTRESS relative to the official Claude Security plugin (H5, H9, README).** It already ships multi-agent hunting, independent verification, SARIF, stable IDs, reviewed patches and SARIF triage (v0.13.1). FORTRESS should differentiate (for example a checklist corpus for AI/agentic risks and honest reporting with no compliance theatre) or interoperate. One way is to emit SARIF that `/claude-security triage` can consume.
