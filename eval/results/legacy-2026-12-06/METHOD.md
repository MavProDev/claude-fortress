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
