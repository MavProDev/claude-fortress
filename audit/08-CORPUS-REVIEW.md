# PR8 checklist corpus: review record

The plan (§4, PR8) says the D2 lint is necessary but not sufficient: a person also reviews the pruned corpus for
volatile facts. This file records that review and what is left for the owner to sign off.

## What changed

- The legacy persona library (root `SKILL.md`, Section 11: 446 personas in 25 squads) is now 18 checklists in
  `plugins/fortress/skills/fortress/references/checklists/` plus `references/dynamic-testing.md`.
- `08-persona-migration.csv` records each persona's destination: 320 into a checklist, 46 split between a
  checklist and dynamic testing, 28 covered by an existing item, 11 dynamic only, 41 dropped with a reason.
  `tools/tests/test_pr8_checklists.py` checks that every legacy persona appears exactly once.
- The migration was written without reading `eval/`, so the evaluation corpus stays a fair test.

## Review done (2026-12-22)

| Check | How | Result |
|---|---|---|
| D2 lint (CVE/GHSA IDs, dates, prices, model names, "N% of", "as of") | `tools/fortress_lint.py` | 0 errors, 0 warnings |
| Numbers, versions and named products the lint can't see | grep for every token containing a digit, read each in context | only code examples (`?id=1&id=2`, `0.0.0.0`), algorithm names and one standards claim (below) |
| Standards claims checked against primary sources | RFC 8996 (TLS 1.0/1.1 deprecated), RFC 7465 (RC4 prohibited in TLS), NIST SP 800-131A Rev. 2 (RSA below 2048 bits disallowed for signatures; three-key TDEA disallowed for encryption after 2023), all fetched 2026-12-22 | checklist said "1024 bits or less"; corrected to "shorter than 2048 bits (NIST SP 800-131A Rev. 2)" |
| Remembered framework defaults (the class of error behind the old Next.js CSRF claim) | grep "by default", "defaults to", framework names next to "escapes/protects/sanitizes/always/never" | none; every "default" refers to the project's own configuration |
| Next.js CSRF counter-proof (03-RESEARCH B17) | text in `web-config-and-transport.md` | rewritten to the mechanism verified 2026-12-06 (Origin vs Host check, its bypass conditions), with sources |
| Verifier relying on remembered defaults | `agents/fortress-verifier.md` step 3 | a framework protection counts only if seen in the project or the framework's docs for the locked version; otherwise `needs-review` |
| Standards IDs | `standards.py check` on every ID; lint | all exist; the warn-level IDs that remain (CWE-22, 91, 327, 636, 640, 674, 862, 863, 943) are kept where no Base or Variant fits, under an allow comment that no longer hides unknown or retired IDs |

## Owner sign-off

- [ ] Skim the 41 dropped personas in `08-persona-migration.csv` (filter `dest = dropped`); say if any should come back.
- [ ] Spot-read two checklists in an area you know well and flag anything that reads as a dated fact.
