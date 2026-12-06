# FORTRESS evaluation harness (done-criterion D6)

FORTRESS 2.0 makes claims about recall, false positives and cost. This directory is how those claims
are measured, so anyone can re-run them and get comparable numbers.

## Corpus

`corpus/<case>/` holds one small app per case:

| Path | What it is |
|---|---|
| `vulnerable/` | the app with one intended weakness (sometimes two lines that form one unit) |
| `patched/` | the same app with that weakness fixed (`decoy-safe` has none) |
| `case.json` | the answer key: anchors, accepted CWEs, decoys, acceptable residual findings |

The 14 cases cover web (SQLi, XSS, command injection, path traversal, SSRF, prototype pollution,
deserialization, JWT verification, hardcoded secrets, IDOR) and agentic/LLM issues (tool-to-shell,
indirect prompt injection, unsanitized LLM output). The `decoy-safe` case and the decoys inside other
cases are code that looks dangerous but isn't.

The anchors are text, not line numbers, so editing a file doesn't silently break the key.
`python3 eval/score.py validate` fails unless every anchor matches exactly one line.

All credentials in the corpus are fabricated, and none match a real provider's key format.

## Definitions

These are written in `score.py`'s docstring and tested in `tools/tests/test_eval.py`:

- **detected**: a finding in `vulnerable/` overlaps the unit's anchor line, plus or minus its window.
- **detected strict**: detected, and the CWE is in the unit's `cwe_any` list.
- **false positive**: a finding that re-reports the fixed weakness in `patched/` (it overlaps the fixed code and its
  CWE is in the unit's list or missing, and `patched_acceptable` doesn't list it), or one that overlaps a decoy.
  A different weakness that only shares lines with the fix is unadjudicated, not a false positive.
- **unadjudicated**: everything else. It is listed for review but not counted. Small apps contain real
  unintended issues, so calling every extra finding a false positive would overstate the FP rate.
- **fixed-flag rate**: the share of patched units where the reviewer still flagged the fixed code.

## Running

The reviewer only ever sees neutrally named copies (`t-01` … `t-27`, in shuffled order). It never
sees `case.json`, case names or the words "vulnerable" or "patched". Every run uses the same
instructions, `prompt.md`.

```bash
python3 eval/prepare.py /tmp/fortress-run
```

```bash
python3 eval/run_claude.py /tmp/fortress-run --skill plugins/fortress/skills/fortress/SKILL.md
```

```bash
python3 eval/prepare.py /tmp/fortress-run --collect eval/results/<label>
```

```bash
python3 eval/score.py score eval/results/<label>
```

`run_claude.py` runs headless Claude Code with your own credentials, one process per target, with
only `Read,Glob,Grep` allowed. Usage and cost come from the CLI's JSON result. A reply that isn't
valid findings JSON is kept as `t-NN.raw.txt`, scored as no findings, and reported as a failure.
Results can also be SARIF or fortressFinding JSONL, so other tools can be scored the same way.

## Results

Each run lives in `results/<label>/` with a `METHOD.md` saying exactly how it was produced.

## Limits

- 14 cases is a smoke test, not a benchmark. The numbers show direction and regressions; they don't
  say how good a reviewer is overall. Treat differences of one or two units as noise.
- A model reviewing the same code twice can give different answers. Report repeated runs where it matters.
- The corpus is public. A future model could have seen it, which is another reason to keep adding cases.
