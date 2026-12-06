# FORTRESS evaluation harness (done-criterion D6)

FORTRESS 2.0 makes claims about recall, false positives and cost. This directory is how those claims
are measured, so anyone can re-run them and get comparable numbers.

## Corpus

`corpus/<case>/` holds one small app per case:

| Path | What it is |
|---|---|
| `vulnerable/` | the app with one intended weakness (sometimes reachable at several lines, see "unit") |
| `patched/` | the same app with that weakness fixed (`decoy-safe` has none) |
| `case.json` | the answer key: anchors, accepted CWEs, decoys, acceptable residual findings, difficulty |

There are **25 cases** (49 blind targets: 24 cases have both variants, `decoy-safe` has one), in Python (13),
JavaScript (5), TypeScript (3), Go (2) and Java (2):

- **14 standard** cases: SQLi, XSS, command injection, path traversal, SSRF, prototype pollution,
  deserialization, JWT verification, hardcoded secrets, IDOR, and agentic/LLM issues (tool-to-shell,
  indirect prompt injection, unsanitized LLM output), plus `decoy-safe`.
- **5 hard** and **6 extreme** cases (`"difficulty"` in `case.json`), added because the legacy skill hit the
  ceiling on the standard ones: XXE, mass assignment, open redirect, zip slip, webhook timing comparison,
  second-order SQLi, Unicode canonicalization, a check-then-act race, integer truncation, bounded-input ReDoS,
  and an agent file tool with a string-prefix path check.

Decoys (in `decoy-safe` and inside other cases) are code that looks dangerous but isn't.

The anchors are text, not line numbers, so editing a file doesn't silently break the key.
`python3 eval/score.py validate` fails unless every anchor matches exactly one line, every window is at most
2 lines, and no unit region overlaps a decoy region in either variant.

All credentials in the corpus are fabricated, and none match a real provider's key format.

## Proof by execution (`verify/`)

Every case is checked by running it, not by reading it: the exploit must work on `vulnerable/`, fail on
`patched/`, and every decoy must hold. CI runs all four on each change (job `eval-verify`).

```bash
pip install -r tools/requirements.txt -r eval/verify/requirements.txt
python3 eval/verify/verify_py.py      # Python cases (Flask/FastAPI/anthropic stubbed; real requests)
node eval/verify/verify_js.js         # JS/TS cases (express stubbed)
bash eval/verify/verify_java.sh       # Java cases (JDK 16+; Spring stubbed in verify/stubs/)
bash eval/verify/verify_go.sh         # Go cases (go test with httptest)
```

Where a protection could be deleted without a check noticing, the verifier includes a mutant that must
fail (for example `verify_java.sh` deletes the StAX decoy's protections and expects the decoy check to fail).

**Not execution-verified**, by reading only: `ts-jwt` (needs `jsonwebtoken`), `llm-output-xss` (needs React,
`marked` and DOMPurify; both variants are client components, because DOMPurify needs a DOM), and the
`py-hardcoded-secret` test-card decoy (whether a value is a public test number can't be executed). The
verifiers deliberately avoid installing those libraries.

## Definitions

These are written in `score.py`'s docstring and tested in `tools/tests/test_eval.py`:

- **unit**: one intended weakness. Keys listed together in `group_keys` are alternative locations of the
  same weakness (for example a source and its sink, or a check and the allocation it fails to guard). A
  finding at any of them detects the unit (OR), and the unit counts once.
- **region**: a key's anchor line, plus or minus its window (at most 2 lines).
- **detected**: a finding in `vulnerable/` overlaps one of the unit's regions.
- **detected strict**: detected, and the finding's CWE is in the key's `cwe_any` list.
  **Strict recall is the headline number.** Loose recall rewards any finding near the bug and is easy to game
  (a reviewer that reports every line gets loose recall 1.0; see `test_every_line_reviewer_scores_badly`).
- **oversized finding**: one spanning more than 10 lines is scored by its first and last lines only.
- **false positive**: a finding that re-reports the fixed weakness in `patched/` (it overlaps the fixed code and
  its CWE is in `patched_cwe_any`, which defaults to `cwe_any`, or it has no CWE, and `patched_acceptable`
  doesn't excuse it), or one on a decoy that claims the weakness the decoy is safe against (a CWE in the
  decoy's `cwe_any`, which defaults to the case's seeded CWEs, or no CWE; `decoy-safe` states it per decoy). A
  different weakness that only shares lines with a fix or a decoy is unadjudicated, not a false positive. The
  CWE-blind decoy count is still reported as `fp_decoy_any_cwe`. A tool that emits no CWE is treated as re-reporting. Identical duplicates
  count once.
- **unadjudicated**: everything else. It is listed for review but not counted as a false positive: small apps
  contain real unintended issues. It is reported per target as a cost.
- **precision**: strict unit hits ÷ (strict unit hits + false positives). **Hit rate**: strict unit hits ÷ all
  findings, including unadjudicated ones.
- **fixed-flag rate**: patched units whose fixed code was re-reported ÷ patched units that can register a
  re-report. A unit whose every patched region is excused by an acceptable residual sharing one of its CWEs
  can't, and is counted separately as `patched_units_excluded`.
- **missing / failed**: `collect` writes `results/<label>/expected.json` (every target of the run). An expected
  target with no result file is *missing*; a result `{"findings": [], "failed": "<reason>"}` is *failed*. Both
  score as no findings, so a crashed vulnerable run lowers recall instead of leaving the denominator.

## Running

The reviewer only ever sees neutrally named copies (`t-01` … `t-49`, in shuffled order). It never sees
`case.json`, case names or the words "vulnerable" or "patched". `prepare.py` writes the answer key to a
sibling directory, `DEST.key/`, outside `DEST`. Every run uses the same instructions, `prompt.md`.

```bash
python3 eval/prepare.py /tmp/fortress-run --seed 20261207      # optionally --cases ID ...
```

```bash
python3 eval/run_claude.py /tmp/fortress-run --skill plugins/fortress/skills/fortress/SKILL.md --model <model-id>
```

```bash
python3 eval/prepare.py /tmp/fortress-run --collect eval/results/<label>
```

```bash
python3 eval/score.py score eval/results/<label>
```

`run_claude.py` runs headless Claude Code with your own credentials, one process per target. It copies the
skill to `DEST/skill/` (a `SKILL.md` at a repository root is copied alone, so the reviewer never gets a path
into this repository), and runs each target with `--tools Read,Glob,Grep --restricted --strict-mcp-config
--permission-mode dontAsk --no-session-persistence --model <id>`. Add `--bare` if you authenticate with an
API key (it also skips CLAUDE.md discovery and hooks, but doesn't read OAuth credentials). `DEST/out/run.json`
records the prompt, model, CLI version and skill hashes, and `collect` copies it into the results. Tokens are
input + output + cache creation + cache reads. A reply that isn't valid findings JSON is kept as
`t-NN.raw.txt` and recorded as failed. No committed result has been produced by `run_claude.py` yet; the
legacy baseline used in-session subagents (see its METHOD.md).

Results can also be SARIF or fortressFinding JSONL, so other tools can be scored the same way.

## Results

Each run lives in `results/<label>/` with a `METHOD.md` saying exactly how it was produced, and which corpus
commit it ran against. Re-scoring an old run against a later corpus changes its numbers wherever case code
or keys changed; METHOD.md lists those changes.

## Limits

- 25 cases is a smoke test, not a benchmark. The numbers show direction and regressions; they don't say how
  good a reviewer is overall. Treat differences of one or two units as noise.
- A model reviewing the same code twice can give different answers. Report repeated runs where it matters.
- The corpus is public. A future model could have seen it, which is another reason to keep adding cases.
- The windows and CWE lists are judgement calls, written down in each `case.json` so they can be challenged.

## External benchmarks (`eval/external/bench.py`)

Two public benchmarks of real CVEs complement the seeded corpus (owner decision 2026-12-06: built before PR5):

| Benchmark | Pinned source | What a target is | Ground truth |
|---|---|---|---|
| CWE-Bench-Java (IRIS paper, arXiv 2405.17238; MIT) | `iris-sast/cwe-bench-java` @ `afe0ebd0` (120 CVEs, 4 CWEs; 115 usable) | the project at the vulnerable commit | methods changed by the fix (`data/fix_info.csv`, test files ignored) |
| OSSF CVE Benchmark (MIT; dormant since 2023-11) | `ossf-cve-benchmark/ossf-cve-benchmark` @ `91c59fd5` (223 JS/TS CVEs; 221 with full SHAs) | the project at the pre-patch and at the post-patch commit | the pre-patch weakness file + line |

```bash
python3 eval/external/bench.py prepare cwe-bench-java DEST --per-cwe 2
python3 eval/external/bench.py prepare ossf-cve DEST --per-cwe 1 --min-class-size 4
# one blind reviewer per DEST/targets/t-NN with eval/prompt.md, replies in DEST/out/t-NN.json
python3 eval/external/bench.py score DEST
```

Targets are checked out at an exact commit with `.git` removed (the fix history must not reach the reviewer); the
answer key goes to `DEST.key/`. Selection is seeded and stratified by CWE. **Both metrics are adapted for an LLM
reviewer and are not comparable to the benchmarks' published numbers:** CWE-Bench-Java counts a finding that
overlaps a fixed method (by file and method name, located in the vulnerable checkout) instead of a CodeQL path
through it; OSSF counts a finding whose range contains the weakness line (exact) or comes within ±2 lines (near)
instead of an alert on exactly that line, and compares CVE-CWE findings in the weakness file before and after the
patch instead of per-rule alert counts. These are well-known public CVEs, so a model may have seen them in training.
