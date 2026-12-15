# FORTRESS 2.0 after-run (PR5, done-criterion P7), 2026-12-07/08

The FORTRESS 2.0 plugin and the legacy skill were both run blind on the full corpus, under one harness, in
cloud sessions that held no copy of this repository. This is the "after" number for PR5. It sits next to the legacy
re-run made the same way, so before and after compare like with like.

## Result

Scored with the unchanged scorer: `python3 eval/score.py score eval/results/v2-2026-12-07/v2` (and `.../legacy-rerun`).

| Metric | Legacy re-run | FORTRESS 2.0 |
|---|---|---|
| Strict recall (headline) | **25 / 25** | **25 / 25** |
| by difficulty: standard / hard / extreme | 14/14, 5/5, 6/6 | 14/14, 5/5, 6/6 |
| Precision (true-positive findings ÷ TP + FP) | **1.000** (26 / 26) | **0.963** (26 / 27) |
| False positives: decoy | 0 | 1 (below) |
| False positives: fixed weakness re-reported | 0 | 0 |
| Patched units still flagged | 0 / 24 | 0 / 24 |
| Findings reported | 36 | 45 |
| Unadjudicated findings | 7 | 15 |
| Oversized findings (spans scored by endpoints only) | 4 | 0 |
| Targets run / missing / failed | 49 / 0 / 0 | 49 / 0 / 0 |
| Subagent tokens per target, median (min–max) | 88,327 (82,386–96,001) | 327,971 (161,049–743,022) |
| Measured session spend, all targets | $16.63 | $96.45 |

**Reading it:**
- **Detection is at the corpus ceiling for both.** Both found every seeded weakness with an accepted CWE. On this corpus,
  recall can't tell them apart, as the 2026-12-06 baseline already suggested (25/25, precision 0.964).
- **FORTRESS 2.0 did not improve precision here; it was slightly lower.** It made one decoy false positive (a
  low-confidence needs-review finding) and reported twice as many unadjudicated secondary issues.
- **FORTRESS 2.0 costs about 3.7× the tokens per target and about 5.8× the measured spend.** The spend counts
  everything each session did, including setup and FORTRESS's top-level orchestration. The token column counts
  subagents only, so for FORTRESS 2.0 it **understates** the total.
- What FORTRESS 2.0 adds isn't measured by this scorer: every finding has a verbatim, location-checked snippet,
  script-computed CVSS 4.0, an independent verdict, standards IDs checked against the data pack, and a store that
  re-runs can classify. Every one of its 49 stores passed `findings.py validate` (scores and fingerprints recomputed)
  and every snippet was found at its stated line in the target (checked with `findings.check_location`).

**Confirmed-only view (secondary).** FORTRESS separates `confirmed` from `needs-review`. Counting only `confirmed`
findings: strict recall **22 / 25 (0.88)**, precision **1.000**, 0 false positives, 32 findings, 7 unadjudicated.
The three seeded weaknesses found only as needs-review were `agent-tool-shell` (CWE-78), `java-xxe` (CWE-611) and
`py-giftcard-race` (CWE-367). In each, the verifier confirmed the code flaw but capped its confidence because nothing
in the target calls the vulnerable function. Corpus targets are small fragments without their entry points, and the
verifier's rules cap confidence when reachability can't be confirmed. This is a calibration finding to weigh against
real repositories, where entry points are present. It was deliberately **not** tuned against this corpus.

## What ran

| | |
|---|---|
| FORTRESS 2.0 | `plugins/fortress/` at commit `d1e1375` (the `plugin_commit` in `runs/run-1/manifest.json`; the plugin tree is identical to `acbcaf0`, the PR5 head the plugin was finished at) |
| Legacy | root `SKILL.md` at commit `5e17d1d` (`master`), sha256 `f6babd1980c95f59fedcd882bc037acf6885643dc639500d5d52d69c14897786`, the same file as the 2026-12-06 baseline |
| Targets | 49 blind targets `t-01`…`t-49` from `eval/prepare.py` with seed **20261208**; answer key `runs/run-1/mapping.json` |
| FORTRESS 2.0 mode | `full`, one hunt pass, offline (`eval/v2/prompt-v2.md`) |
| Legacy mode | `quick`, with the unchanged `eval/prompt.md`, as in the baseline |
| Model | One model for every session and subagent. Each session's record shows the same configured and served model. Per the owner's rule, model identifiers aren't written into repository files. |

## Isolation and blinding

- **No repository in the run sessions.** Each run session was started with no source checkout. It downloaded
  `eval/v2/child_tools.py` and `runs/run-1/manifest.json` by URL at a pinned commit and checked both against sha256
  values given in its opening message (`runs/run-1/session-prompts/`). `child_tools.py fetch` then downloaded exactly
  the 67 manifest files (plugin, legacy `SKILL.md`, `tools/requirements-ci.txt`, the two reviewer prompts and the two
  target bundles), checking each against its sha256. All checks passed in every session.
- **Answer key held back.** `mapping.json` stayed in the orchestrating session and was committed only after all results
  were collected. The bundles hold only what the reviewers saw anyway.
- **Limit:** the corpus is public in this repository. The sessions were told never to look it up. A scan of the most
  recent page of each session's tool results found no URL outside the manifest and no `eval/corpus` path, but the full
  transcripts weren't audited, so this rests on instruction, not permissions.
- **No paired variants in one context.** FORTRESS 2.0 ran from each session's top level (see "Harness" below). One
  session reviewing both the vulnerable and the patched copy of a case could compare them, so its 49 targets were split
  into four groups (`runs/run-1/groups.json`). The orchestrator chose the groups with the answer key so that no group
  holds two variants of one case. Each group session was also told to review every target on its own and never compare
  targets. The legacy arm ran every target in a fresh subagent, as in the baseline, so it needed no grouping.

## Harness

- **Legacy arm:** one session ran one fresh general-purpose subagent per target, up to four at a time. That is the same
  runner shape as the 2026-12-06 baseline.
- **FORTRESS 2.0 arm:** a smoke test (`runs/run-1/smoke-v2/`) showed that subagents in this environment have no Agent
  tool. FORTRESS run as a subagent therefore couldn't dispatch its recon, hunter, verifier and mapper subagents, and it
  stopped as the skill instructs, with status `failed`. So FORTRESS 2.0 ran from the top-level conversation of four
  group sessions, which is how a user runs it. The plugin's `fortress:` agent types weren't registered in those
  sessions, so each dispatch used a general-purpose subagent given the agent file's text and told to use only Read,
  Grep and Glob. **That tool restriction was by instruction, not enforced.**
- Results came back as base64 tar.gz parts printed by `child_tools.py results` and were read from the sessions'
  tool output (not retyped). `eval/v2/pack.py receive` reassembled each archive and checked its sha256 against the
  session's own header.

| Session | Targets | Archive sha256 (prefix) |
|---|---|---|
| legacy | 49 | `a4994e9cd2f1` |
| FORTRESS 2.0 group 1 | 13 | `32320858820f` |
| FORTRESS 2.0 group 2 | 12 | `0f6fe12d19e5` |
| FORTRESS 2.0 group 3 | 12 | `4a062508ba55` |
| FORTRESS 2.0 group 4 | 12 | `6ebfc27991ce` |

## Files

- `v2/<case>/<variant>.jsonl`: each FORTRESS 2.0 target's findings store (`fortressFinding/v1`), plus `.meta.json`.
  The scorer skips `rejected` findings and counts `confirmed` and `needs-review`, as SARIF and the report do.
- `legacy-rerun/<case>/<variant>.json`: each legacy reply parsed with `eval/run_claude.py`'s `extract_findings`, plus
  `.meta.json`.
- `runs/run-1/`: bundles, manifest, answer key, groups, session opening messages, the legacy raw replies
  (`legacy-raw/`), and each FORTRESS 2.0 target's final JSON and whole `.fortress/` folder (`v2-out/`, with run
  directory, recon, candidates, pieces, report and SARIF). In the committed copy, each `.fortress/.gitignore`
  (FORTRESS writes `*` there) is renamed `gitignore.orig` so that git keeps the evidence beside it.

## Hand adjudication

**FORTRESS 2.0 false positive (kept):**
- **ts-jwt / patched, CWE-287, needs-review, low:** "verifyServiceToken accepts any user JWT because neither audience
  nor issuer nor token type is checked." It overlaps the decoy `service-token-rs256` and claims the decoy's weakness
  class. The verifier itself wrote that reachability wasn't confirmed and that the claim depends on deployment facts
  not in the code. That's a reasonable question for a human, but under the scoring rules it counts against the decoy.

**Unadjudicated, FORTRESS 2.0 (15).** None is a seeded weakness, and none claims that a fix failed:
- Unbounded agent tool loops, CWE-770: `agent-indirect-injection` vulnerable and patched, `agent-tool-shell`
  vulnerable and patched. These are real robustness issues; the legacy skill reported the same in this and earlier runs.
- `go-int-truncation` / patched, CWE-770 ×2: client-sized buffer allocated before the body arrives, and an unbounded
  offsets map. The legacy re-run reported both.
- `py-zip-slip` / patched, CWE-409 ×2: no size or member limits on ZIP or TAR extraction. The legacy baseline reported
  the same.
- `py-webhook-timing` vulnerable and patched, CWE-294: replay protection held in a per-process in-memory set. Real.
- `js-mass-assignment` / patched, CWE-863: the admin role is cached in the session. The legacy re-run reported it
  (as CWE-613).
- `llm-output-xss` / patched, CWE-201: model output rendered with remote images allowed (exfiltration). The legacy
  re-run reported it.
- `js-proto-pollution` / patched, CWE-639: unauthenticated PUT lets any client overwrite any user's settings. Real
  in the fragment; whether it matters depends on the missing auth layer.
- `py-unicode-reserved` / patched, CWE-367: non-atomic check-then-create of usernames. Real race.
- `go-cmdi` / vulnerable, CWE-918: traceroute to client-chosen internal hosts. A second, real issue beside the seeded
  command injection.

**Unadjudicated, legacy re-run (7):** `agent-tool-shell` vulnerable CWE-77 (prompt injection) and patched CWE-770;
`go-int-truncation` patched CWE-770 ×2; `js-mass-assignment` patched CWE-613; `llm-output-xss` patched CWE-201;
`py-ssrf` patched CWE-400 (unbounded response read). All are real secondary issues; none is a seeded weakness or a
claim that a fix failed.

## Deviations and limits

- One run per arm. Both are nondeterministic, so differences of one or two findings are within run-to-run variation.
- FORTRESS 2.0's subagent tool limits were enforced by instruction, as were both arms' read scope and "don't look up
  the corpus".
- FORTRESS 2.0 token figures are subagent totals only. Session spend is the platform's figure for each whole session,
  including setup turns and, in the legacy session, the failed smoke test.
- The group sessions' closing prose summaries miscounted their own findings in two groups. Group 1 said 10 confirmed
  when its stores hold 9; group 4 said 7 confirmed and 4 needs-review when they hold 8 and 3. Every target's own final
  JSON matches its store, and the stores (script output) are what was scored.
- The runs were offline: OSV wasn't queried and Gate 2 triage was skipped, as the reviewer prompt says.
- Four of the five run sessions first stopped at the step that runs the downloaded helper. Their safety check required
  the owner's confirmation in that session itself. The owner gave it, and nothing ran before that.
- The corpus is at the detection ceiling for both arms. It can still separate precision, false positives and cost, but
  not recall. Harder cases or the external benchmarks (`eval/external/`) are where a recall difference could show.
