# A5: CVEs, LiteLLM/TeamPCP, vendor and benchmark claims, Next.js CSRF

All checks done on **2026-12-06** with `curl -sL` through the session proxy. Raw downloads are in `/tmp/claude-0/s/654302941968/scratchpad/dl/`.
SKILL.md line numbers refer to `/home/user/claude-fortress/SKILL.md` as it stands now.

What could and could not be reached:
- Reachable: cveawg.mitre.org (CVE JSON 5), api.osv.dev, services.nvd.nist.gov (API), the CISA KEV JSON feed, pypi.org JSON, registry.npmjs.org, proxy.golang.org, raw.githubusercontent.com, nextjs.org, react.dev, nodejs.org, docs.litellm.ai, wiz.io, a16z.com, openai.com/index, cohere.com, openai.github.io, and docs.github.com.
- Blocked: api.github.com/advisories and github.com advisory/release HTML (session proxy: "sessions are bound to their configured repositories"). Also blocked: msrc.microsoft.com / api.msrc.microsoft.com, nvd.nist.gov HTML docs (Cloudflare), x.ai (Cloudflare), docs.x.ai, ai.meta.com, about.fb.com, meta.ai, developers.openai.com, platform.openai.com, vuln.go.dev, websec.net, and os-world.github.io.
- How the gaps were covered: GHSA data was read through OSV, which mirrors GHSA records (`GHSA-*` ids, `database_specific.github_reviewed: true`). For the Microsoft CVEs, Microsoft is the CNA, so the CVE record is first-party.

---

## B12 / R10: CVE table (SKILL.md L366–376)

KEV feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json, `catalogVersion 2026.12.04`, `dateReleased 2026-12-04T18:49:17Z`, count 1814. Of the 8 CVEs, **only CVE-2025-55182 is in KEV.**

### Row 1: CVE-2025-55182 (React2Shell), L368
- **FORTRESS:** `React (Server Components) | 19.0.0–19.2.0 | CVSS 10.0 | Insecure deserialization in Flight transport (React2Shell) — RCE, no auth required`
- **Verified:** The CVE exists. The affected packages are `react-server-dom-webpack`, `react-server-dom-turbopack` and `react-server-dom-parcel`, **not the `react` package itself**.
  - Affected versions: 19.0.0, 19.1.0, 19.1.1 and 19.2.0.
  - Fixed versions: 19.0.1, 19.1.2 and 19.2.1.
  - CVSS 3.1 is 10.0 (`AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`), scored by the CNA (Meta, cve-assign@fb.com).
  - KEV: added 2025-12-05, due 2025-12-12, `knownRansomwareCampaignUse: "Known"`.
  - Downstream frameworks are also affected: next, react-router, waku, @parcel/rsc, @vitejs/plugin-rsc and rwsdk.
  - Next.js affected lines: 15.x, 16.x, and 14.3.0-canary.77+ (App Router). Next.js fixed versions: 15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, 15.5.7, 16.0.7. Next.js 13.x, 14.x stable and Pages Router are not affected. The Next.js-side CVE-2025-66478 was rejected and folded into 55182.
  - **Later RSC CVEs moved the "safe" versions on.** The React blog says 19.0.3/19.1.4/19.2.3 were incomplete fixes, and the current backports are **19.0.4, 19.1.5, 19.2.4**.
- **Sources:**
  - https://cveawg.mitre.org/api/cve/CVE-2025-55182: "A pre-authentication remote code execution vulnerability exists in React Server Components versions 19.0.0, 19.1.0, 19.1.1, and 19.2.0 including the following packages: react-server-dom-parcel, react-server-dom-turbopack, and react-server-dom-webpack." ADP: `{"type":"kev","content":{"dateAdded":"2025-12-05"}}`
  - https://api.osv.dev/v1/vulns/GHSA-fv66-9v8q-g76r: `npm react-server-dom-webpack introduced 19.0.0 fixed 19.0.1 / 19.1.0→19.1.2 / 19.2.0→19.2.1`
  - https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components: "A fix was introduced in versions 19.0.1, 19.1.2, and 19.2.1." and "The following React frameworks & bundlers are affected: next, react-router, waku, @parcel/rsc, @vitejs/plugin-rsc, and rwsdk."
  - https://nextjs.org/blog/CVE-2025-66478: "Next.js 13.x, Next.js 14.x stable, Pages Router applications, and the Edge Runtime are not affected." Also: "15.0.5 15.1.9 15.2.6 15.3.6 15.4.8 15.5.7 16.0.7".
  - KEV feed entry: `"dateAdded": "2025-12-05" ... "knownRansomwareCampaignUse": "Known"` and "Please note CVE-2025-66478 has been rejected, but it is associated with CVE-2025- 55182."
  - https://react.dev/blog/2025/12/11/denial-of-service-and-source-code-exposure-in-react-server-components: "If you updated to 19.0.3, 19.1.4, and 19.2.3, these are incomplete … Fixes were backported to versions 19.0.4, 19.1.5, and 19.2.4." (updated January 26, 2026)
- **Verdict:** Mostly right. The range "19.0.0–19.2.0" reads as covering 19.0.x–19.2.0 generally, but it should name the packages (`react-server-dom-*`) and the fixed versions. It also misses the Next.js 15/16 impact and the KEV status.

### Row 2: CVE-2025-29927, L369
- **FORTRESS:** `Next.js | 11.1.4–15.2.2 | CVSS 9.1 | Middleware authorization bypass via x-middleware-subrequest header`
- **Verified:** The CVE exists.
  - CVE affected ranges: `>=11.1.4 <12.3.5`, `>=13.0.0 <13.5.9`, `>=14.0.0 <14.2.25`, `>=15.0.0 <15.2.3`.
  - **Fixed in the backports 12.3.5, 13.5.9, 14.2.25 and 15.2.3.** There is no fix for 11.x (use the workaround).
  - CVSS 3.1 is 9.1 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`), scored by the CNA (GitHub). Not in KEV; CISA SSVC says Exploitation "none".
  - The CVE description has a typo: "Starting in version 1.11.4". The structured `affected` field says 11.1.4.
- **Sources:**
  - https://cveawg.mitre.org/api/cve/CVE-2025-29927: "This vulnerability is fixed in 12.3.5, 13.5.9, 14.2.25, and 15.2.3."
  - https://api.osv.dev/v1/vulns/GHSA-f82v-jwr5-mffw: "For Next.js 15.x, this issue is fixed in `15.2.3` * For Next.js 14.x … `14.2.25` * For Next.js 13.x … 13.5.9 * For Next.js 12.x … 12.3.5 * For Next.js 11.x, consult the below workaround."
- **Verdict: WRONG (this confirms H4).** "11.1.4–15.2.2" flags patched 12.3.5+, 13.5.9+ and 14.2.25+ as vulnerable, which creates false positives. Replace it with per-line ranges, or better, with a live lookup.

### Row 3: CVE-2025-55183, L370
- **FORTRESS:** `Next.js (Server Actions) | 14.0.0–14.2.24 | High | Source code exposure via Server Actions`
- **Verified:** The CVE exists.
  - **Product:** React Server Components (`react-server-dom-webpack/turbopack/parcel`), vendor Meta. **Not a Next.js CVE.** Next.js is downstream.
  - Affected versions: 19.0.0–19.0.1, 19.1.0–19.1.2, 19.2.0–19.2.1. GHSA fixed versions: 19.0.2, 19.1.3, 19.2.2. These are superseded by 19.0.4/19.1.5/19.2.4 because of later DoS CVEs.
  - **CVSS 3.1 is 5.3 MEDIUM** (`AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`), scored by the CNA (Meta). GHSA severity is MODERATE. Not in KEV; SSVC says "poc".
  - Next.js impact: **15.0.x–16.x App Router only; Next.js 14.x is NOT affected** by 55183 (it is affected only by the DoS CVE-2025-55184). Next.js fixed versions: 15.0.7, 15.1.11, 15.2.8, 15.3.8, 15.4.10, 15.5.9, 16.0.10.
  - The issue only applies when a Server Function "explicitly or implicitly exposes a stringified argument".
- **Sources:**
  - https://cveawg.mitre.org/api/cve/CVE-2025-55183: "An information leak vulnerability exists in specific configurations of React Server Components versions 19.0.0, 19.0.1 19.1.0, 19.1.1, 19.1.2, 19.2.0 and 19.2.1 … Exploitation requires the existence of a Server Function which explicitly or implicitly exposes a stringified argument." CVSS `baseScore: 5.3, baseSeverity: MEDIUM`.
  - https://nextjs.org/blog/security-update-2025-12-11: "These vulnerabilities originate in the upstream React implementation (CVE-2025-55183, CVE-2025-55184)." Table: "14.x ✓ — 14.2.35 15.0.x ✓ ✓ 15.0.7 … 16.0.x ✓ ✓ 16.0.10" (the columns are DoS / Source Code Exposure).
  - https://api.osv.dev/v1/vulns/GHSA-925w-6v3x-g4j4: severity MODERATE, fixed 19.0.2/19.1.3/19.2.2.
- **Verdict: WRONG on three counts:** the product, the version range (it names exactly the one Next line that is not affected), and the severity ("High" should be Medium 5.3). This confirms H4.

### Row 4: CVE-2025-55131 (Node.js), L371
- **FORTRESS:** `Node.js | Multiple | High | Buffer allocation race leaking in-process secrets`
- **Verified:** The CVE exists, published 2026-01-20.
  - Affected: Node ≤20.19.6, ≤22.21.1, ≤24.12.0, ≤25.2.1, plus EOL lines. **Fixed in 20.20.0, 22.22.0, 24.13.0 and 25.3.0** (January 13, 2026 security release).
  - The trigger is the `vm` module with the `timeout` option.
  - CVSS 3.0 is 7.1 HIGH (`AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:L`), from the CNA (HackerOne). Red Hat also gives 7.1. Not in KEV.
- **Sources:**
  - https://cveawg.mitre.org/api/cve/CVE-2025-55131: "…can expose uninitialized memory when allocations are interrupted, when using the `vm` module with the timeout option."
  - https://nodejs.org/en/blog/vulnerability/december-2025-security-releases (page title "Tuesday, January 13, 2026 Security Releases"): "Timeout-based race conditions make Uint8Array/Buffer.alloc non-zerofilled (CVE-2025-55131) - (High)" and "Downloads and release details Node.js 20.20.0 Node.js 22.22.0 Node.js 24.13.0 Node.js 25.3.0"
  - OSV `BIT-node-2025-55131`: fixed 20.20.0 / 22.22.0 / 24.13.0 / 25.3.0. OSV has no record under the bare CVE id ("Vulnerability not found, but the following aliases were: BIT-node-2025-55131").
- **Verdict:** Correct but useless as a check. "Multiple" gives no actionable range. Add the fixed versions and the `vm`+timeout precondition, or drop the row.

### Row 5: CVE-2025-55130 (Node.js), L372
- **FORTRESS:** `Node.js | Multiple | High | Filesystem permission bypass via symlinks`
- **Verified:** The CVE exists. It **only matters to users of the Permission Model** (`--permission` / `--allow-fs-read` / `--allow-fs-write`).
  - Affected: ≤20.19.6, ≤22.21.1, ≤24.12.0, ≤25.2.1. Fixed in the same releases as 55131.
  - CVSS: CNA (HackerOne) gives 3.0 7.1 (`AV:L`). **NVD (Primary) gives 9.1** (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`). Not in KEV.
- **Sources:**
  - https://cveawg.mitre.org/api/cve/CVE-2025-55130: "This vulnerability affects users of the permission model on Node.js v20, v22, v24, and v25."
  - https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-55130: `cvssMetricV31 nvd@nist.gov Primary 9.1` and `support@hackerone.com Secondary 7.1`.
- **Verdict:** Correct but missing the precondition. Without the Permission Model this is not a finding at all, so FORTRESS would generate noise.

### Row 6: CVE-2026-26118, L373
- **FORTRESS:** `Microsoft MCP server (@modelcontextprotocol/server-microsoft) | ≤ 0.6.3 | CVSS 8.8 | AI tool-invocation hijacking (Microsoft patched March 10 2026 Patch Tuesday)`
- **Verified:** The CVE exists.
  - Title: **"Azure MCP Server Tools Elevation of Privilege Vulnerability"**, CWE-918 **SSRF** ("Server-side request forgery (ssrf) in Azure MCP Server allows an authorized attacker to elevate privileges over a network").
  - Affected: npm `@azure/mcp` and NuGet `Azure.Mcp` 1.0.0 to <1.0.2, and 2.0.0-beta.1 to <2.0.0-beta.17. Also PyPI `msmcp-azure` 2.0.0b14 to <2.0.0b17.
  - CVSS 3.1 is 8.8 (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`), scored by Microsoft. Published 2026-03-10, which is consistent with March 2026 Patch Tuesday. Not in KEV.
  - **`@modelcontextprotocol/server-microsoft` does not exist on npm** (registry 404). The "≤ 0.6.3" range matches nothing in any record.
- **Sources:**
  - https://cveawg.mitre.org/api/cve/CVE-2026-26118: `"product": "Azure MCP Server Tools 1.0.0 (npm)", "version": "1.0.0", "lessThan": "1.0.2"`
  - https://api.osv.dev/v1/vulns/GHSA-hhfx-wfvq-7g9c: `npm @azure/mcp introduced 1.0.0 fixed 1.0.2; introduced 2.0.0-beta.1 fixed 2.0.0-beta.17`
  - https://registry.npmjs.org/@modelcontextprotocol%2fserver-microsoft returns `{"error":"Not found"}`.
- **Verdict: WRONG.** The package name, the version range and the description ("tool-invocation hijacking") are all wrong. Only the CVSS score and the patch date are right.

### Row 7: CVE-2026-32211, L374
- **FORTRESS:** `Azure DevOps MCP server | All versions at April 3 2026 disclosure | CVSS 9.1 | Missing-auth flaw on MCP endpoint — no patch at disclosure`
- **Verified:** The CVE exists.
  - Title: **"Azure MCP Server Information Disclosure Vulnerability"**, not Azure DevOps MCP. CWE-306.
  - The CNA's affected product is "Azure Web Apps" with version "-", which means a Microsoft-side service fix with no customer package. datePublic is 2026-04-02.
  - CVSS: Microsoft gives 9.1 (`…/E:U/RL:O/RC:C`). **RL:O = Official fix**, and the reference is tagged `vendor-advisory, patch`. That contradicts "no patch at disclosure".
  - NVD (Primary) re-scored it as **7.5** (`C:H/I:N/A:N`). Not in KEV.
- **Sources:**
  - https://cveawg.mitre.org/api/cve/CVE-2026-32211: "Missing authentication for critical function in Azure MCP Server allows an unauthorized attacker to disclose information over a network." Also `"product": "Azure Web Apps"` and `"tags": ["vendor-advisory","patch"]`.
  - https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-32211: `secure@microsoft.com Secondary 9.1`, `nvd@nist.gov Primary 7.5`.
- **Verdict: WRONG** on the product name and the patch status. It is also not checkable from a repository: it is a cloud-side service with no package version to match. Delete it.

### Row 8: CVE-2026-33032 ("MCPwn"), L375
- **FORTRESS:** `nginx-ui MCP integration | All versions | CVSS 9.8 | Unauthenticated RCE, **under active exploitation** April 2026; ~2,600 exposed instances on Shodan`
- **Verified:** The CVE exists.
  - Product: 0xJacky/nginx-ui. The `/mcp_message` endpoint lacked `AuthRequired()`, and the empty IP whitelist defaults to allow-all.
  - CVE affected range: "versions 2.3.5 and prior … At time of publication, there are no publicly available patches" (published 2026-03-30). NVD CPE uses `versionEndIncluding 2.3.5`.
  - CVSS 3.1 is 9.8, from the CNA (GitHub). It is an "nginx service takeover" (config write and reload). The CVE does not call it RCE as such.
  - **Not in CISA KEV** (catalog 2026.12.04). CISA SSVC in the CVE record says `Exploitation: poc`, not active. "Active exploitation" and "~2,600 Shodan" are **UNVERIFIED**: the websec.net write-up was proxy-blocked, and neither string appears in the GHSA text.
  - Fixed version: unclear. OSV/GHSA lists the Go module with `last_affected 1.99` (a module-path quirk). The raw source shows the fix: `mcp/router.go` at tag v2.3.3 has `r.Any("/mcp_message", middleware.IPWhiteList(),` with no auth, while tags v2.3.4, v2.3.5 and v2.3.6 have `middleware.IPWhiteList(), middleware.AuthRequired()`. That conflicts with the CVE's "≤2.3.5" range, so the patched version needs a live lookup, not hardcoding.
- **Sources:**
  - https://cveawg.mitre.org/api/cve/CVE-2026-33032: "In versions 2.3.5 and prior, the nginx-ui MCP … the /mcp_message endpoint only applies IP whitelisting - and the default IP whitelist is empty, which the middleware treats as 'allow all'." ADP SSVC `{"Exploitation": "poc"}`.
  - https://api.osv.dev/v1/vulns/GHSA-h6c2-x2m2-mwhf (aliases GO-2026-4904)
  - https://raw.githubusercontent.com/0xJacky/nginx-ui/v2.3.3/mcp/router.go vs …/v2.3.4/mcp/router.go
  - KEV feed: no entry for CVE-2026-33032.
- **Verdict: PARTLY WRONG.** "All versions" is wrong, and "under active exploitation" is not supported by KEV or CISA SSVC. The 9.8 score is right.

### Row 9: LiteLLM, L376
See B15 below. "Upgrade to ≥ 1.82.9" is **wrong**: 1.82.9 was never published. The next release after 1.82.6 was 1.83.0 (2026-03-31). A **second compromise, litellm 1.107.0 (2026-10-21)**, means the "1.82.7 and 1.82.8" row is now incomplete.

### Summary of the CVE table
Of 9 rows: 2 are acceptable, though incomplete (55182, 55131). One is correct but missing its precondition (55130). Six are wrong in material ways (29927 range; 55183 product/range/severity; 26118 package/range/type; 32211 product/patch; 33032 range/exploitation; LiteLLM fix version and the missing 1.107.0).
**Recommendation:** Delete the hardcoded table and replace it with a live lookup procedure (below), keeping at most a short list of named examples ("e.g. React2Shell CVE-2025-55182") with no version ranges. If a static fallback is kept, it must carry an "as of" date and fixed versions per release line.

### Live-lookup access patterns (for the skill to use instead of hardcoding)
1. **OSV**: the best fit for lockfile checks.
   - `POST https://api.osv.dev/v1/query` with body `{"package":{"name":"next","ecosystem":"npm"},"version":"14.2.24"}` or `{"package":{"purl":"pkg:pypi/litellm@1.82.7"}}`.
   - Batch: `POST https://api.osv.dev/v1/querybatch` with `{"queries":[...]}`. It returns only ids; fetch details with `GET https://api.osv.dev/v1/vulns/<id>`.
   - No key needed. Covers GHSA, PYSEC, Go, MAL- (malicious packages, e.g. MAL-2026-2144 for LiteLLM), Bitnami and distro records.
   - Docs quote (https://raw.githubusercontent.com/google/osv.dev/master/docs/api/index.md, checked 2026-12-06): "Is the API rate limited? Currently there are no limits on the API." and "The API has a response size limit of 32MiB when using HTTP/1.1. There is no limit when using HTTP/2." Also: "Use either the top-level `version` field or a versioned purl … but not both … return 400 Bad Request."
   - Caveats: querying by bare CVE id can 404 when only aliases exist (CVE-2025-55131 → BIT-node-…). CVE-id records may carry only GIT commit ranges, so prefer the GHSA/ecosystem records.
   - Tested live: the next@14.2.24 query returned 33 vulns including CVE-2025-29927. The litellm@1.82.7 query returned MAL-2026-2144 and PYSEC-2026-2.
2. **GitHub global advisories REST**:
   - `GET https://api.github.com/advisories?cve_id=CVE-…`, `?ecosystem=npm&affects=next@14.2.24` (up to 1000 packages), or `GET /advisories/{ghsa_id}`.
   - Headers: `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2026-03-10` (per the current docs example).
   - Docs quotes (https://docs.github.com/en/rest/security-advisories/global-advisories, checked 2026-12-06): "This endpoint can be used without authentication if only public resources are requested." and "affects … If specified, only return advisories that affect any of package or package@version. A maximum of 1000 packages can be specified."
   - Rate limits (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api): "The primary rate limit for unauthenticated requests is 60 requests per hour." and "… personal rate limit of 5,000 requests per hour."
   - In this sandbox api.github.com was proxy-blocked, so the skill needs a fallback (OSV mirrors GHSA).
3. **NVD API 2.0**:
   - `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-…`. Other parameters such as `cpeName`, `keywordSearch`, `lastModStartDate`, `hasKev` are from memory, not verified this session.
   - The response includes `cisaExploitAdd` / `cisaVulnerabilityName` when the CVE is in KEV, plus metrics labelled by source and Primary/Secondary.
   - Worked unauthenticated here: 8 calls about 7 s apart, all 200. The response advertises `access-control-allow-headers: … apiKey …`, so an API key goes in an `apiKey` header.
   - **Rate-limit numbers UNVERIFIED this session:** nvd.nist.gov/developers/* returned a Cloudflare "Attention Required" 403. From memory only, do not hardcode: about 5 req/30 s without a key and 50 with one.
4. **CVE Services (MITRE)**: `GET https://cveawg.mitre.org/api/cve/CVE-…` returns CVE JSON 5.x with CNA `affected` versions, CNA metrics and ADP containers (CISA SSVC, plus `{"type":"kev"}` when listed). No key needed; all 8 worked.
5. **CISA KEV**: `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (about 1.9 MB). Fields: `cveID, dateAdded, dueDate, knownRansomwareCampaignUse`. No key needed.

Suggested skill procedure: extract name@version from lockfiles, then OSV `querybatch`, then `GET /v1/vulns/<id>` for hits, then KEV join (KEV feed or NVD `cisaExploitAdd`). Report "fixed in" from OSV `ranges.events.fixed` for the detected release line. If the network is unavailable, say so and do NOT fall back to a hardcoded table without an "as of" date.

---

## B15: LiteLLM / TeamPCP

FORTRESS text:
- L376: "Malicious .pth files in v1.82.7/1.82.8 stole SSH/cloud/k8s credentials (March 24 2026); any project pinned to these exact versions is compromised — upgrade to ≥ 1.82.9"
- L3635: "malicious `.pth` files … (LiteLLM v1.82.7/1.82.8 March 2026 incident — `.pth` files hijacked SSH keys, cloud creds, Kubernetes secrets during ~3h PyPI window before quarantine) … (TeamPCP pattern — publish to PyPI, hide in minor version, harvest, revert within 3h) … Canonical references: Wiz TeamPCP report (March 25 2026 — same actor also hit Trivy, Checkmarx KICS, OpenVSX, Telnyx SDK); LiteLLM security post-mortem (docs.litellm.ai/blog/security-update-march-2026)."

| Sub-claim | Status | Evidence (all checked 2026-12-06) |
|---|---|---|
| 1.82.7 and 1.82.8 were malicious, March 24 2026 | **VERIFIED** | https://docs.litellm.ai/blog/security-update-march-2026: "The compromised PyPI packages were litellm==1.82.7 and litellm==1.82.8." PYSEC-2026-2 (https://api.osv.dev/v1/vulns/PYSEC-2026-2) lists versions `['1.82.7','1.82.8']`, published 2026-03-24. |
| PyPI state | **VERIFIED, with a nuance** | https://pypi.org/pypi/litellm/json: neither 1.82.7 nor 1.82.8 is in `releases` at all. They were **removed, not yanked**, so there are no yanked flags or reasons. `/pypi/litellm/1.82.7/json` returns 404 `{"message": "Not Found"}`. LiteLLM: "These versions have already been removed from PyPI." "PyPI quarantined" is also right (Wiz: "quarantined by PyPI at 11:25 UTC"). |
| "Malicious .pth files in v1.82.7/1.82.8" | **PARTLY WRONG** | LiteLLM: "v1.82.7: contained a malicious payload in the LiteLLM AI Gateway proxy_server.py; v1.82.8: contained litellm_init.pth and a malicious payload in the LiteLLM AI Gateway proxy_server.py". Only 1.82.8 had a .pth file. Wiz: "1.82.7 … executes whenever litellm –proxy is run or when litellm.proxy.proxy_server" is imported. |
| Stole SSH, cloud and k8s credentials | **VERIFIED** | PYSEC-2026-2: "…private SSH keys, credentials to Git and Docker repositories, dotenv files, tokens to Kubernetes service accounts … cloud access tokens from metadata servers … AWS Secrets Manager." |
| "~3h PyPI window" | **CONFLICTING** | Wiz (https://www.wiz.io/blog/threes-a-crowd-teampcp-trojanizes-litellm-in-continuation-of-campaign): "published at approximately 8:30 UTC and quarantined by PyPI at 11:25 UTC" (about 3 h). LiteLLM: "live on March 24, 2026 from 10:39 UTC for about 40 minutes", and elsewhere "between 10:39 UTC and 16:00 UTC". The sources disagree, so don't state a window. |
| "upgrade to ≥ 1.82.9" | **WRONG** | 1.82.9 was never published. PyPI releases go 1.82.6 (2026-03-22), then **1.83.0 (2026-03-31)**, then 1.83.1. LiteLLM's advice: "Pin LiteLLM to a known safe version such as v1.82.6 or earlier, or to a later verified release". |
| "revert within 3h" (TeamPCP pattern) | **UNVERIFIED / mischaracterized** | The packages were quarantined by PyPI, not reverted by the attacker. |
| Attribution to TeamPCP | **VERIFIED (Wiz attribution)** | Wiz title: "Three's a Crowd: TeamPCP trojanizes LiteLLM in Continuation of Campaign". The LiteLLM blog does not name TeamPCP ("TeamPCP: 0 hits"); it says "linked to the broader Trivy security compromise". PyPI advisory PYSEC-2026-2: "After an API Token exposure from an exploited Trivy dependency". |
| "Wiz TeamPCP report (March 25 2026)" | **WRONG date** | The Wiz LiteLLM post has `"datePublished":"2026-03-24T14:40:52-04:00"` and was updated 03/25 ("Update 03/25: LiteLLM has published an official … Security Update"). |
| Same actor hit Trivy | **VERIFIED** | Wiz LiteLLM post: "Previously, Wiz has covered the compromises of Aqua Security's Trivy and a set of Checkmarx GitHub Actions and OpenVSX extensions." Trivy post https://www.wiz.io/blog/trivy-compromised-teampcp-supply-chain-attack (published 2026-03-20): "On March 19, 2026, threat actors compromised Aqua Security's Trivy vulnerability scanner". |
| …Checkmarx KICS | **VERIFIED** | https://www.wiz.io/blog/teampcp-attack-kics-github-action (2026-03-23): "The KICS GitHub Action was compromised with credential-stealing malware by TeamPCP, the same group behind the Trivy attack." |
| …OpenVSX | **VERIFIED** (Checkmarx extensions on Open VSX) | KICS post: "Checkmarx OpenVSX extensions cx-dev-assist 1.7.0 and ast-results 2.53.0 have been compromised". |
| …Telnyx SDK | **VERIFIED as TeamPCP, but NOT in the cited March 24/25 report** | "Telnyx" has 0 hits in the Wiz LiteLLM post; the Telnyx compromise happened on March 27, after that post. A later Wiz post covers it: https://www.wiz.io/blog/tracking-teampcp-investigating-post-compromise-attacks-seen-in-the-wild (2026-03-30): "March 27 - Telnyx: Malicious versions of the Telnyx Python package were published to PyPI." Also PYSEC-2026-3: "The code uses the encryption key observed in previous TeamPCP actions". GHSA-955r-262c-33jc: telnyx 4.87.1 and 4.87.2. |
| LiteLLM post-mortem URL | **VERIFIED** | https://docs.litellm.ai/blog/security-update-march-2026 returns 200. |
| **NEW: a second LiteLLM compromise** | — | https://www.wiz.io/blog/litellm-compromised-steals-credentials (2026-10-21): "At 11:39 UTC on October 21, a malicious version (1.107.0) of the LiteLLM package was uploaded to PyPI … quarantined on PyPI as of 13:20 UTC … approximately 49,000 downloads … Docker containers on GHCR and Docker hub also included the trojanized version … The most recent safe version is v1.106.2." Payload: `cook.pth`, `cook.py`, `sitecustomize.py`. OSV MAL-2026-2144 now lists `['1.82.7','1.82.8','1.107.0']`. Wiz does not attribute it to TeamPCP (0 hits). |

**Recommendation:** Delete the hardcoded LiteLLM row (L376) and the incident narrative in L3635. Keep the durable guidance in generic form:
- `.pth` and `sitecustomize.py` files in site-packages run at interpreter start without any import.
- Watch for unpinned AI-middleware dependencies, missing hashes (`--require-hashes`, lockfile integrity), and Docker `latest` tags.
- Check for compromised versions by querying OSV `MAL-*` records live.

If an example is kept, cite "LiteLLM 1.82.7/1.82.8 (Mar 2026) and 1.107.0 (Oct 2026)" with OSV MAL-2026-2144, with no "upgrade to X".

---

## B16: Vendor and benchmark claims

| FORTRESS claim (line) | Status | Verified fact / source (checked 2026-12-06) | Recommendation |
|---|---|---|---|
| L4136 "37% of enterprises run ≥5 models in production (a16z, April 2026)" | **Stat VERIFIED, date WRONG, wording loose** | https://a16z.com/ai-enterprise-2025/ (published 2025-06-10): "In this year's survey, 37% of respondents are now using 5 or more models as opposed to 29% last year." It is a June 2025 survey of respondents, not April 2026. | Delete (filler). |
| L3955 "a16z data shows 5 of 17 vertical AI apps now *replace* humans" | **UNVERIFIED** | Searched about 12 a16z posts (ai-enterprise-2025, where-enterprises-are-actually-adopting-ai 2026-04-08, leaders-gainers… 2026-01-30, notes-on-ai-apps-in-2026, services-led-growth, revenue-benchmarks-ai-apps, the-rise-of-computer-use-and-agentic-coworkers, winning-the-relay-race… 2026-10-14, can-agents-use-a-computer-yet… 2026-08-10, ai-copilot-ai-agent-white-collar-roles, and others) for "of 17", "seventeen" and "replace". No match. | Delete, along with the "Crosby Legal, Cognition, 11x, Serval, Alma" name-drops. Keep persona 15's attack checklist (a)–(e); that is real guidance. |
| L4136 "GPT-5.4 Pro $30/M output" | **WRONG** | https://openai.com/index/introducing-gpt-5-4/ (March 5, 2026): "gpt-5.4-pro $30 / M tokens - $180 / M tokens" (columns are input / cached / output). So $30/M is **input**; output is **$180/M**. GPT-5.4 is no longer current: the openai.com nav now lists GPT-6.2, GPT-6.1, GPT-6 and GPT-5.6. The API pricing page itself (platform/developers.openai.com) was proxy-blocked, and openai.com/api/pricing now redirects to Business pricing. | Delete. |
| L4136 "Cohere Command R7B $0.04/M input" | **Approximately right** | https://cohere.com/pricing embedded data: `"modelName":"Command R7B" … "inputPrice":0.0375, "outputPrice":0.15` per 1M tokens. The "750×" compares R7B input with GPT-5.4 Pro "output" (really input). Input/input is 800×; output/output is 1200×. | Delete the numbers. The point "routing spans large price and safety differences, so routers are attack surface" can stay without figures. |
| L4147 "GPT-5.4 (75% OSWorld, shipped March 5)" | **VERIFIED** (the benchmark is OSWorld-*Verified*) | openai.com/index/introducing-gpt-5-4: "On OSWorld-Verified … GPT‑5.4 achieves a state-of-the-art 75.0% success rate … surpassing human performance at 72.4%." Dated "March 5, 2026". The os-world.github.io leaderboard redirect was blocked. | Delete (volatile context, no instruction). |
| L4147 "Claude (computer-use since Oct 2024, Opus 4.6 tops benchmarks)" | Not in scope / UNVERIFIED | — | Delete. |
| L4147 "Grok Computer (beta April 13)"; L4145 "`xai-sdk` Grok Computer client" | **UNVERIFIED** | x.ai returned a Cloudflare 403; docs.x.ai was proxy-blocked. The PyPI `xai-sdk` 1.21.0 description has no "computer" mention. | Delete. Activate on generic signals instead (screenshot/click tool schemas, `computer_use` tool types, MCP capability flags). |
| L4147 "Muse Spark (Meta, April 8)"; L4145 "Muse Spark SDK" | **UNVERIFIED** | ai.meta.com, about.fb.com and meta.ai were all proxy-blocked. No `muse-spark`, `musespark`, `meta-muse-spark` or `@meta/muse-spark` package exists on PyPI or npm (all 404). So the "Muse Spark SDK" activation trigger has nothing to match. | Delete. |
| L4145 "OpenAI Agents SDK Sandbox Agents v0.13.6+" | **WRONG version** | https://openai.github.io/openai-agents-python/release/: "0.14.0 This minor release does not introduce a breaking change, but it adds a major new beta feature area: Sandbox Agents". PyPI: 0.13.6 uploaded 2026-04-09, 0.14.0 uploaded 2026-04-15. raw.githubusercontent `src/agents/sandbox/__init__.py` is 404 at v0.13.6 and 200 at v0.14.0. Latest is 0.26.2. | Replace with a version-free trigger: imports of `agents.sandbox` / `SandboxAgent`. |

Overall B16 recommendation: delete all vendor stats, prices, benchmark scores and launch dates (M7). Keep only the security guidance, phrased without volatile facts:
- Model routers and fallbacks are an attack surface (L4136–4137 tests a–d).
- Long-running agents need re-authorization, drift detection and clean hand-off (L3955 a–e).
- Computer-use agents should be triggered by capability signals in code, not by product names.

---

## B17: Next.js Server Actions CSRF (SKILL.md L1268)

- **FORTRESS (L1268):** "Next.js 14+ Server Actions include CSRF tokens by default — CSRF findings need proof the protection is disabled or bypassed"
- **Verified:** **No CSRF tokens.** The protections are:
  1. Server Actions only accept POST, combined with browsers' default SameSite cookies.
  2. An **Origin vs Host (or X-Forwarded-Host) comparison**, extended by `experimental.serverActions.allowedOrigins`.

  **Requests without an Origin header bypass the comparison.** Server Actions are stable from Next.js 14. Custom Route Handlers (`route.ts`) get no automatic CSRF protection.
- **Sources (checked 2026-12-06):**
  - https://nextjs.org/blog/security-nextjs-server-components-actions (23 Oct 2023): "As an additional protection Server Actions in Next.js 14 also compares the Origin header to the Host header (or X-Forwarded-Host). If they don't match, the Action will be rejected. … Very old unsupported and outdated browsers that don't support the Origin header could be at risk. **Server Actions doesn't use CSRF tokens**, therefore HTML sanitization is crucial. When Custom Route Handlers (route.tsx) are used instead, extra auditing can be necessary since CSRF protection has to be done manually there."
  - https://nextjs.org/docs/app/guides/data-security: "Behind the scenes, Server Actions use the POST method, and only this HTTP method is allowed to invoke them. This prevents most CSRF vulnerabilities in modern browsers, particularly with SameSite cookies being the default. As an additional protection, Server Actions in Next.js also compare the Origin header to the Host header (or X-Forwarded-Host). If these don't match, the request will be aborted."
  - https://nextjs.org/docs/app/api-reference/config/next-config-js/serverActions: "To prevent cross-site request forgery (CSRF), Next.js compares the host in the request's Origin header with x-forwarded-host, or host when x-forwarded-host is absent. A mismatch is rejected unless the origin host matches an entry in allowedOrigins. **Requests without an Origin header bypass this comparison.** Good to know Server Actions are stable and enabled by default in Next.js 14 and later. The allowedOrigins and bodySizeLimit options remain experimental…"
- **Recommended replacement text:** "Next.js 14+ Server Actions are POST-only and reject requests whose Origin host does not match Host/X-Forwarded-Host (plus `serverActions.allowedOrigins`). They do not use CSRF tokens. A CSRF finding against a Server Action needs one of the following:
  - an overly broad `allowedOrigins` wildcard;
  - a proxy that rewrites or spoofs `X-Forwarded-Host`;
  - a path where no Origin header is sent;
  - a same-site attacker foothold (subdomain XSS or takeover);
  - SameSite=None session cookies.

  Route Handlers (`route.ts`) and Pages Router API routes get no built-in CSRF protection and must be checked like any other endpoint."
