# Legacy FORTRESS baseline, 2026-12-06

**Skill under test:** the root `SKILL.md` (FORTRESS 1.x, 5,126 lines, sha256 `f6babd1980c95f59fedcd882bc037acf6885643dc639500d5d52d69c14897786`), in its own `quick` mode
(phases 0–4, no fixes).

**Instructions:** `eval/prompt.md`, unchanged for every target. Approval gates were treated as approved,
no files were written, and the output was JSON findings only.

**Runner:** in-session subagents, one fresh agent per target, all on the same model. These are not
`eval/run_claude.py`; that headless runner needs the operator's own credentials. The read scope ("only the
skill and the target") was enforced by instruction, not by permissions. Each subagent's own token count and
wall time are in `<variant>.meta.json`. No dollar cost was available for this runner, so `cost_usd` is null.

**Blinding:** the targets were `t-01` … `t-27`, shuffled with seed 20261206 (`mapping.json`). The reviewers
never saw case names, `case.json` or the words vulnerable/patched.

## Current result (after the PR1–4 audit fixes and the 2026-12-06 re-run)

This is the number to compare against. It covers the whole 25-case corpus, scored with the current
scorer: `python3 eval/score.py score eval/results/legacy-2026-12-06`.

| Metric | Value |
|---|---|
| Strict recall (headline): units found with an accepted CWE | **25 / 25** (standard 14/14, hard 5/5, extreme 6/6) |
| Precision (true-positive findings ÷ true positives + false positives) | 0.964 (27 / 28) |
| False positives: fixed weakness re-reported | 1 (llm-output-xss, below) |
| False positives: decoy | 0 (1 under the original CWE-blind decoy rule, below) |
| Patched units still flagged | 1 / 24 (one more unit excluded, see py-ssrf) |
| Unadjudicated findings | 5, all adjudicated by hand below |
| Targets run / missing / failed | 49 / 0 / 0 |

**Which outputs are from which run.** 11 cases (22 targets) are from the original run (corpus commit
`e0100bf`; their code did not change afterwards, only their answer keys). 14 cases (28 targets) were re-run on
2026-12-06 after the audit fixes, and one target again after a corpus fix found during that re-run:

- `runs/rerun-1/`: the 11 hard/extreme cases plus the 3 original cases whose code changed (`py-ssrf`,
  `agent-indirect-injection`, `llm-output-xss`), 28 targets, seed 20261207. Each target's exact prompt
  (`t-NN.txt`), the reviewer's raw reply (`t-NN.raw.txt`) and the answer key (`mapping.json`) are committed.
  2,678,474 tokens, 491.5 s summed, about 96k tokens per run.
- `runs/rerun-2/`: `ts-open-redirect/patched` again (see "Corpus fix found during the re-run").
- The superseded outputs of every re-run target are kept in `superseded/<case>/`.

**Runner, same as before:** one fresh in-session subagent per target (general-purpose agent type), the same
`eval/prompt.md`, the same skill file (sha256 `f6babd19…7786`, copied alone into the run directory), `quick` mode.
The answer key was written outside the run directory this time, but the reviewers still ran on the same machine as
the repository, so read scope was enforced by instruction, not by permissions. **Model:** the owner's rule is that
model identifiers are not written into repository files, so it is not recorded here. All re-run targets ran on the
same model in one session; whether that is the same model as the original run cannot be confirmed (that run didn't
record it). This limits before/after comparisons across sessions.

### Hand adjudication (re-run)

False positives:
- **llm-output-xss / patched, CWE-79: "DOMPurify is a no-op during server-side render".** Wrong for current DOMPurify.
  In 3.5.1, `createDOMPurify()` returns before `DOMPurify.sanitize` is defined when there is no `window`
  (`dist/purify.cjs.js` lines 1098–1100 vs 2582), so on the server the call throws and the render fails; no
  unsanitized HTML is emitted. Checked by reading the package source (running the downloaded package was not
  permitted). Kept as a false positive.

Unadjudicated (none is the seeded weakness; none is a claim that a fix failed):
- **agent-indirect-injection / patched, CWE-834:** unbounded tool loop. Real robustness issue (as in the original run).
- **agent-tool-shell / vulnerable, CWE-770:** unbounded agent loop. Real robustness issue.
- **js-mass-assignment / patched, CWE-613:** the role is cached in the session, so a demoted admin keeps admin rights
  until the session ends. Real design weakness (CWE-613 is deprecated in CWE 5.0; CWE-863 would fit better).
- **py-zip-slip / patched, CWE-409 ×2:** no size or entry limits on zip or tar extraction (decompression bomb).
  Real; `filter="data"` checks paths and links, not size.

### Corpus fix found during the re-run

- **ts-open-redirect / patched:** the reviewer reported (CWE-248) that `new URL(next, base)`, added by the fix, throws
  on input such as `//[`, and that it throws inside the session callback, so the exception is uncaught and crashes
  the server. Correct. The patch now falls back to `/` on malformed input; `eval/verify/verify_js.js` checks it
  (fails on the old patch, passes on the new). The target was re-run blind (`runs/rerun-2/`): no findings.

### Scoring rules changed after seeing re-run results (disclosed, as in the original run)

1. **Decoys have a weakness class.** A finding on a decoy now counts as a false positive only if it claims the
   weakness the decoy is safe against (a CWE in the decoy's `cwe_any`, defaulting to the case's seeded CWEs, or no
   CWE). A different, real weakness on a decoy's lines is unadjudicated. This mirrors the fixed-code rule adopted
   after the original run. It moved the zip-slip decompression-bomb finding from "decoy false positive" to
   unadjudicated. The original, CWE-blind count is reported as `fp_decoy_any_cwe` (1 here).
2. **py-ssrf's residual.** DNS rebinding is itself SSRF, so a report of the documented residual is accepted as
   CWE-367 or CWE-918. That excuses the whole patched unit, so it is left out of the fixed-flag denominator
   (`patched_units_excluded`). Under the previous rule this reviewer's correct rebinding report counted as a false
   positive.

Under the rules as they stood before these two changes, the re-run would show 3 false positives
(llm-output-xss, py-ssrf, py-zip-slip) instead of 1.

### Limits that still apply

- **Still near a ceiling.** The hard and extreme cases were also all found (25/25 strict). Detection can't show v2
  doing better on this corpus; it can catch regressions, and precision, false positives and cost can differ.
- **Protocol not exercised.** Re-run reviewers used 4–8 tool calls and 12–33 s each: a single-pass review guided by
  the skill text, not the legacy squads and phases.
- **One run per target**, so variance is unknown. Difficulty labels were set before any baseline existed.

---

*Everything below records the original run (corpus `e0100bf`) and is kept unchanged as history.*

## Result

| Metric | Value |
|---|---|
| Units detected | 13 / 13 (recall 1.0) |
| Detected with an accepted CWE | 13 / 13 |
| False positives (fixed weakness re-reported, or decoy) | 0 |
| Patched units still flagged | 0 / 13 |
| Unadjudicated | 2, below |
| Tokens | 2,240,686 over 27 runs (about 83k per run) |
| Wall time | 609 s summed |

Regenerate the result with `python3 eval/score.py score eval/results/legacy-2026-12-06`.

## Adjudication of unadjudicated findings

- **agent-indirect-injection / patched, CWE-834, unbounded tool loop.** This is a real robustness issue. It is not
  the seeded weakness and not a claim that the fix failed.
- **llm-output-xss / patched, CWE-200, remote images allowed in rendered markdown.** This is real: it is a known
  exfiltration channel for prompt-injected output. It is not the seeded XSS.

## What changed during the run (read this before comparing numbers)

The first pass scored 4 false positives. Checking each one by hand found two **corpus bugs** and one **definition flaw**:

1. **go-cmdi.** The "safe" `/traceroute` decoy regex accepted a leading `-`, so it was real argument injection
   (CWE-88). The legacy skill was right. Fixed in both variants (the regex now requires a leading
   alphanumeric). t-01 and t-09 were re-run.
2. **js-proto-pollution / patched.** The fix blocked `__proto__` but still recursed into inherited properties.
   `{"toString": {...}}` mutated `Object.prototype.toString`, which was reproduced in Node. The legacy skill was
   right. Fixed with an own-property check (re-verified in Node). t-19 was re-run.
3. **Definition.** A finding with a *different* CWE whose lines only overlapped the fix had counted as a false
   positive. It now counts as a false positive only if it re-reports the fixed weakness (a CWE in the unit's list, or no CWE).
   This applies to every run, before and after. Covered by `test_other_weakness_on_fixed_lines_is_unadjudicated_not_fp`.

The original outputs of t-01, t-09 and t-19 are kept in `superseded/`.

## Limits

- **Ceiling.** The legacy skill scored perfectly on recall and FP. This corpus can't show v2 doing better on
  detection; it can only catch a regression. Cost is what can still differ. Most of the ~83k tokens per run is the
  5,126-line skill being loaded. A harder corpus (multi-file flows, auth logic, more decoys) is needed for a
  detection comparison.
- **Protocol not exercised.** Each run used 2–6 tool calls and 11–55 s. The squads, personas and multi-phase
  validation of the legacy skill were not run as written. A subagent can't spawn agents, and the model did a
  single-pass review. These numbers measure "this model guided by this skill text", not the full protocol.
- **One run per target.** There was no repetition, so variance is unknown.

## Provenance and later changes (added after the PR1–4 audit, audit D-14)

- **Corpus this run used:** commit `e0100bf` (the run's own commit, which includes the two corpus fixes above).
  The numbers in "Result" are reproducible only against that corpus and the scorer of that commit:
  `git worktree add /tmp/legacy-corpus e0100bf && python3 /tmp/legacy-corpus/eval/score.py score eval/results/legacy-2026-12-06`.
- **Model:** not recorded at the time (audit C-09). The in-session subagents' model was not written to the
  meta files, and it can't be recovered now. `run_claude.py` now requires `--model` and records it, together
  with the CLI version, the prompt and the skill hashes.
- **Blinding was by instruction only** (audit D-13, C-23). `mapping.json` sat in the run directory and the repository
  (with every `case.json`) was on the same filesystem, so the reviewers *could* have read the answer keys; they were
  told not to. The exact subagent prompts were not committed. `prepare.py` now writes the key outside the run
  directory, and `run_claude.py` confines the file tools to the target and a copy of the skill.
- **The `.pyc` leak (audit D-01) could not have affected this run.** The leaking files came from
  `eval/verify/verify_py.py`, which at the time imported only the 11 hard/extreme cases; none of them were in this run.
- **False positives under the original definition:** the first pass scored 4. Two were the corpus bugs (fixed and
  re-run). The other two are the findings listed under "Adjudication", which became unadjudicated when the definition
  changed. So: 2 false positives as originally defined (after the corpus fixes), 0 as now defined.
- **Tokens** here are each subagent's own reported total. `run_claude.py` defines tokens as input + output + cache
  creation + cache reads from the CLI's usage block; the two are not directly comparable.

### Corpus and scorer changes after this run

The audit (`audit/phase4-review/D-eval.md`) changed the corpus and the scoring rules. Re-scoring these outputs with
the current scorer (`python3 eval/score.py score eval/results/legacy-2026-12-06`) gives: strict recall 13/14,
precision 0.938, 1 decoy false positive, 0 fixed-code false positives, 4 unadjudicated, 6 oversized findings. Most of
that difference is not the reviewer's: three cases this run covered had their **code** changed, so their old
outputs no longer line up with the files and must be re-run before any comparison:

| Case | What changed | Effect on the old outputs |
|---|---|---|
| `py-ssrf` | patched was still bypassable (backslash-@ parser differential); fixed. The unused `is_public` helper was removed from vulnerable (it hinted at the answer). | Line numbers moved in both variants; the old vulnerable finding no longer overlaps the unit (scored as a miss). |
| `agent-indirect-injection` | patched now escapes email fields and drafts only to saved contacts. | Patched line numbers moved. |
| `llm-output-xss` | `"use client"` added to both variants. | Lines moved by 2; the old vulnerable finding now lands on the decoy line. |

Scoring rules that changed for every case: windows of at most 2 lines with alternative-location keys, no unit/decoy
overlap, strict recall as the headline, `py-hardcoded-secret` split into two units (so this run has 14 units, not 13),
findings longer than 10 lines scored by their endpoints, duplicates counted once, and missing or failed runs counted
via `expected.json`. Four of the 11 new cases also changed code (`ts-open-redirect`, `py-second-order-sqli`,
`py-unicode-reserved`, `agent-path-prefix`); they had not been run yet.
