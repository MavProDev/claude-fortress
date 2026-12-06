# Legacy FORTRESS on two external CVE benchmarks, 2026-12-06

**Why:** the seeded corpus is near a ceiling for the legacy skill (25/25 strict recall). Real CVEs in large, real
projects are harder and show where detection actually stands. Owner decision: build these runners before PR5.

**Skill under test:** the root legacy `SKILL.md` (sha256 `f6babd19…7786`), `quick` mode, unchanged `eval/prompt.md`.
**Runner:** one fresh in-session subagent per target (general-purpose agent type), the same as the corpus baseline.
Each target's exact prompt (`prompts/t-NN.txt`), raw reply (`t-NN.raw.txt`), token count and time (`t-NN.meta.json`)
and the answer key (`answer-key.json`) are committed. Targets were prepared with `eval/external/bench.py` (see
`eval/README.md`): exact commits, `.git` removed, key kept outside the run directory, neutral names `t-NN`.

## CWE-Bench-Java (8 CVEs, 2 per CWE, seed 20261206)

| Metric (adapted, see below) | Raw | Hand-adjudicated |
|---|---|---|
| CVE found: a finding overlaps a method the fix changed | **4 / 8** | **5 / 8** |
| …with the CVE's CWE | 3 / 8 | 4 / 8 |
| Right file at least | 5 / 8 | 6 / 8 |
| Precision (findings in a fixed method ÷ all findings) | 0.32 (9 / 28) | |
| Tokens / time | 1,079,377 tokens (≈135k per CVE), 749 s summed | |

**Adjudication: CVE-2018-1260 (t-08) is a dataset error.** The dataset's fix commit (`70e5ba84`, "DefaultOAuth2Request
Authenticator resolves Bearer syntax", 2018-05-07) changes an OAuth *client* class. The advisory (GHSA-rrpm-pj7p-7j9q,
read through OSV) says the RCE happens "when the resource owner is forwarded to the approval endpoint", and the
project's history has "Remove SpelView in WhitelabelApprovalEndpoint" on 2018-04-18. The reviewer reported exactly that
(`WhitelabelApprovalEndpoint`, SpEL, CWE-917), so it counts as found in the adjudicated column. The raw score keeps the
dataset as published.

Other notes: CVE-2023-37582 (t-03) was found in the fixed method but labelled CWE-73 (the file-write mechanism) rather
than the dataset's CWE-94. CVE-2013-7285 (t-02, XStream) is labelled CWE-78 in the dataset; the reviewer reported the
deserialization weaknesses in other XStream files (right file, not the changed methods).

## OSSF CVE Benchmark (10 CVEs, 1 per CWE class with ≥ 4 CVEs, seed 20261206; pre- and post-patch, 20 targets)

| Metric (adapted, see below) | Value |
|---|---|
| Weakness line inside a finding's range (pre-patch) | **6 / 10** (same within ±2 lines) |
| …with a CWE from the CVE's list | 1 / 10 |
| Post-patch: a CVE-CWE finding still in the weakness file | 0 / 10 |
| "Patch recognized" (CVE-CWE findings in the file dropped) | 1 / 10 |
| Tokens / time | 2,350,800 tokens (≈118k per target), 1,182 s summed |

**Why the CWE match is low:** the dataset's CWE lists are broad and sometimes describe the class rather than the
mechanism. Example: CVE-2018-3736 is listed as CWE-770; the reviewer found the exact line and called it CWE-908
(uninitialized memory from `new Buffer(number)`), which describes what that line does. The strict number is reported
but is mostly a labelling mismatch; the exact-line number is the meaningful one here.

**Post-patch findings:** several patched targets still drew findings in other places (for example t-01, path traversal
to sibling directories after the CVE-2019-5444 fix, and the OpenCV binding's memory-safety findings before and after
CVE-2019-10061's fix). They are not counted as false positives: the benchmark has no false-positive metric, and
the FAQ notes that a post-patch commit can be a partial fix. They are left unadjudicated.

## Contamination (read before trusting any of these numbers)

These are public CVEs from 2013–2023 with public fixes. Reviewers named CVE IDs in four findings across three targets: CVE-2018-1260 (Java
t-08), CVE-2019-19609 and CVE-2019-18818 (OSSF t-02), and CVE-2016-20018 (OSSF t-03). So the model has seen at least
some of these projects and advisories in training, and detection here partly measures recall of known advisories,
not only code review. The seeded corpus (`eval/corpus/`) has no such contamination and stays the main benchmark;
these runs are a sanity check on real code and a cost measurement.

## Adapted metrics (not comparable with the benchmarks' published numbers)

- **CWE-Bench-Java:** the official metric needs a CodeQL data-flow path through a fixed method (IRIS paper). Here a
  finding counts if its line range overlaps a method of that name in that file, located in the vulnerable checkout
  (overloads merged and test files ignored, as the official code does).
- **OSSF:** the official tooling counts an alert on exactly the weakness line, and "patch recognized" when a rule's
  alert count drops after the patch. Here a finding counts if its range contains the line (or comes within ±2), and
  "patch recognized" compares CVE-CWE findings in the weakness file before and after.

## Limits

- **Small samples:** 8 and 10 CVEs, one run each, so variance is unknown. Picked by seed, stratified by CWE.
- **Same runner and caveats as the corpus baseline:** single-pass reviews guided by the skill text (4–37 tool calls),
  read scope enforced by instruction, model not recorded in repository files (owner rule).
- **Cost:** about 120–135k tokens per target on large projects, versus about 96k on the small corpus apps.
