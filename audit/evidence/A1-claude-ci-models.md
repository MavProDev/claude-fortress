# A1 — Claude Skills spec, CI actions, model dates, Opus 4.7 claims
All sources fetched with `curl -sL` on **2026-12-06**. Raw copies in /tmp/claude-0/s/654302941968/scratchpad/dl/.

---------------------------------------------------------------------------
## R1/B1 — Skills spec & best practices

### 1. `description` length
- FORTRESS: SKILL.md lines 3–17, folded `description:` = **1,237 chars** (measured via yaml.safe_load: 1,238 incl. trailing newline from `>`). `name: fortress`. Only `name` + `description` in frontmatter.
- Verified:
  - agentskills.io spec — https://agentskills.io/specification.md : "`description` | Yes | Max 1024 characters. Non-empty." ; "`name` | Yes | Max 64 characters. Lowercase letters, numbers, and hyphens only. Must not start or end with a hyphen." ; name "Must match the parent directory name"; "Must not contain consecutive hyphens".
  - platform.claude.com best practices — https://platform.claude.com/docs/en/agents-and-tools/agent-skills/best-practices.md : "`description`: Maximum 1,024 characters, non-empty, no XML tags" ; "`name`: Maximum 64 characters, lowercase letters/numbers/hyphens only, no XML tags, no reserved words" (reserved: `anthropic`, `claude`). Also "**Always write in third person**."
  - platform.claude.com overview — https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview.md : same 64 / 1,024 limits.
  - code.claude.com — https://code.claude.com/docs/en/skills.md : `description` is "Recommended"; "the combined `description` and `when_to_use` text is truncated at 1,536 characters in the skill listing to reduce context usage." `name` is optional ("Defaults to the directory name"). No 1,024 hard cap stated for Claude Code.
  - code.claude.com on portability: for "claude.ai skill uploads, the Skills API, and packaging with `package_skill.py`" only `name, description, license, compatibility, metadata, allowed-tools` are allowed; "If you include any field the spec doesn't allow, packaging or upload fails with a hard error". It defers other validation to the spec ("The Agent Skills spec ... and the Skills API requirements define everything else those paths validate").
- DISAGREEMENT: Claude Code tolerates up to 1,536 (listing truncation, not rejection); spec + platform docs say max 1,024. FORTRESS (1,237) is fine in Claude Code but **violates the open spec and platform limit** — would fail spec validation / claude.ai upload / Skills API (inferred from "Max 1024" + code.claude.com saying those paths validate per spec; not tested).
- Recommendation: cut description to ≤1,024 chars (ideally much shorter, key use case first, third person, include "when to use" triggers). Move the artifact list / standards list into body.

### 2. SKILL.md size
- FORTRESS: SKILL.md is **5,126 lines**, single file, no supporting files.
- Verified:
  - code.claude.com/docs/en/skills.md: "Keep `SKILL.md` under 500 lines. Move detailed reference material to separate files."
  - platform best-practices: "Keep the `SKILL.md` body under 500 lines for optimal performance." ; "**Keep references one level deep from `SKILL.md`**."
  - agentskills.io spec: "Instructions (< 5000 tokens recommended): The full `SKILL.md` body is loaded when the skill is activated" ; "Keep your main `SKILL.md` under 500 lines."
- All three sources agree (500 lines). FORTRESS is ~10x over.
- Recommendation: restructure — SKILL.md as protocol overview/navigation (<500 lines), personas per squad in `references/squad-XX.md`, standards mappings in `references/`, templates in `assets/`; link each one level deep from SKILL.md with "when to load" notes.

### 3. Progressive disclosure
- code.claude.com: "Skills can include multiple files in their directory... Large reference docs ... don't need to load into context every time"; example tree SKILL.md / reference.md / examples.md / scripts/helper.py ("executed, not loaded"); "Reference supporting files from `SKILL.md` so Claude knows what each file contains and when to load it".
- spec: three levels "Metadata (~100 tokens)... Instructions (< 5000 tokens recommended)... Resources (as needed)"; optional dirs `scripts/`, `references/`, `assets/`.
- platform overview: "This filesystem-based architecture allows **progressive disclosure:** Claude loads information in stages as needed".

### 4. Frontmatter fields
- code.claude.com frontmatter reference lists: `name`, `description`, `when_to_use`, `argument-hint`, `arguments`, `disable-model-invocation`, `user-invocable`, `allowed-tools`, `disallowed-tools`, `model`, `effort`, `context` (`fork`), `agent`, `background`, `hooks`, `paths`, `shell`, `metadata`, `license`, `compatibility`.
  - `disable-model-invocation`: "Set to `true` to prevent Claude from automatically loading this skill. Use for workflows you want to trigger manually with `/name`."
  - `allowed-tools`: "Tools Claude can temporarily use without asking permission once this skill is invoked."
  - `model`: "Model for the turn when you run this skill with `/name`... or `inherit`".
- spec fields: `name`, `description` (required), `license`, `compatibility` ("Max 500 characters"), `metadata`, `allowed-tools` ("Space-separated string... (Experimental)").
- DISAGREEMENT/nuance: Claude Code-only fields (e.g. `argument-hint`, `disable-model-invocation`, `context`) cause a hard error on claude.ai/Skills API upload: "Unexpected key(s) in SKILL.md frontmatter: argument-hint. Allowed properties are: allowed-tools, compatibility, description, license, metadata, name".
- Recommendation for FORTRESS: consider `disable-model-invocation: true` (it is a heavy, side-effect-capable workflow users should start explicitly with `/fortress`), `argument-hint` (e.g. `[path] [--phase N]`), maybe `allowed-tools: Read Grep Glob` for read-only phases — but note these break claude.ai upload portability; if portability matters keep to six spec fields, and ship Claude Code extras via a plugin.

### 5. Slash-command invocation
- code.claude.com: "The directory name, or the frontmatter `name` when you set one, becomes the command"; table: `.claude/skills/deploy-staging/SKILL.md` → `/deploy-staging`; plugin skill `my-plugin/skills/review/SKILL.md` → `/my-plugin:review`. "By default, both you and Claude can invoke any skill."
- README install puts file at `~/.claude/skills/fortress/SKILL.md` → `/fortress`; matches spec rule "Must match the parent directory name" (repo dir is `claude-fortress`, but install dir is `fortress` — OK).

### 6. Subagents & skills launching them
- code.claude.com/docs/en/sub-agents.md: project subagents in `.claude/agents/`, user in `~/.claude/agents/`; frontmatter `name` (required, "at most 256 characters", no `:`), `description` (required), `tools`, `model`, `skills` ("Skills to preload into the subagent's context at startup"), etc. Plugin subagents ignore `hooks`, `mcpServers`, `permissionMode` "For security reasons".
- Skills launching subagents: skills.md "Add `context: fork` ... Claude Code starts a new subagent of the type set in the `agent` field and gives it the skill content as its prompt. The subagent doesn't see your conversation history". Forked skill runs in background by default ("Set `background: false`... to wait").
- Nesting: sub-agents.md "By default, a subagent can spawn subagents of its own, up to three layers below the main conversation."
- Recommendation: FORTRESS squads could be shipped as `agents/*.md` subagents (via plugin) with read-only `tools`, launched by the orchestrating skill; mind the 3-layer depth limit.

### 7. Hooks
- code.claude.com/docs/en/hooks.md "Hooks in skills and agents": "hooks can be defined directly in skills and subagents using frontmatter... Skill hooks: these don't run before you or Claude invoke the skill. They're removed when you exit or leave the conversation". Plugins use `hooks/hooks.json`.

### 8. Plugins as distribution channel
- code.claude.com/docs/en/plugins.md: "The manifest, a JSON file at `.claude-plugin/plugin.json`, gives the plugin its name"; layout diagram: `.claude-plugin/plugin.json`, `skills/review/SKILL.md`, `agents/reviewer.md`, `hooks/hooks.json`, `.mcp.json`. "A marketplace is a repository or directory with a `.claude-plugin/marketplace.json` file that lists plugins and where to fetch each one... install plugins from it by name, such as `commit-commands@claude-plugins-official`."
- plugins-reference.md: "Save the manifest at `.claude-plugin/plugin.json` under the plugin root. Put every other plugin file at the plugin root, not inside `.claude-plugin/`." Manifest table: "Manifest | `.claude-plugin/plugin.json` | Plugin metadata and configuration. Optional".
- plugin-marketplaces.md: "The file requires a `name`, an `owner`, and a `plugins` array."; "`/plugin marketplace add ./my-marketplace`... `/plugin install my-first-plugin@my-marketplace`"; validate with `claude plugin validate`.
- Recommendation: package FORTRESS as a plugin (repo = marketplace with `.claude-plugin/marketplace.json` + plugin dir with `skills/fortress/SKILL.md`, `skills/fortress/references/...`, optional `agents/`), command becomes `/fortress:fortress` (or plugin-root SKILL.md → `/fortress:<name>`). README's `npx claudesuite install fortress` is not an Anthropic channel (not verified here).

---------------------------------------------------------------------------
## B18 — GitHub Actions

### actions/checkout
- FORTRESS: `.github/workflows/claude.yml` and `pr-review.yml` use `actions/checkout@v6` (tag, not SHA).
- Verified (git ls-remote https://github.com/actions/checkout, 2026-12-06): tags `v6` (= `v6.1.0`, d23441a48e516b6c34aea4fa41551a30e30af803), `v6.0.0..v6.0.3`, **`v7` = `v7.0.1` (3d3c42e5aac5ba805825da76410c181273ba90b1)**, `v7.0.0` (9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0). Commit dates (shallow fetch): v7.0.0 commit 2026-06-17; v7.0.1 commit 2026-07-17 "prep v7.0.1 release (#2531)"; v6.1.0 commit 2026-07-16 "backport fixes to releases-v6 (#2527)".
- CHANGELOG https://raw.githubusercontent.com/actions/checkout/main/CHANGELOG.md : "## v7.0.1 ... ## v7.0.0 * Block checking out fork PR for pull_request_target and workflow_run".
- README https://raw.githubusercontent.com/actions/checkout/main/README.md : "# Checkout v7 ... checkout now refuses to check out fork pull request code by default when the workflow is triggered by `pull_request_target` or `workflow_run`"; examples use `actions/checkout@v7`.
- api.github.com was NOT usable (returned "GitHub access to this repository is not enabled for this session"); github.com/.../releases/latest returned 403 — so "latest release" is inferred from tags + CHANGELOG, not the Releases API.
- Conclusion: v6 exists and is still maintained (v6.1.0 backport), but **current major is v7 (latest v7.0.1)**. Note code.claude.com github-actions doc example still shows `actions/checkout@v6` (line ~217).
- Recommendation: move to `actions/checkout@v7` pinned by SHA, e.g. `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`; set `persist-credentials: false` where pushes aren't needed.

### anthropics/claude-code-action
- FORTRESS: `anthropics/claude-code-action@v1`, `claude_code_oauth_token`, claude.yml permissions `contents: write, pull-requests: write, issues: write, id-token: write, actions: read`.
- Verified: tags `v0`, `v1` (v1^{} = d305b0f28abc435c6c13fb5a49abec683fbfc74f = main HEAD on 2026-12-06). README: "Upgrading from v0.x? ... updating your workflows to v1.0". Current major = **v1**. Quickstart: "run `/install-github-app`"; "You must be a repository admin to install the GitHub app and add secrets".
- Permission model, https://raw.githubusercontent.com/anthropics/claude-code-action/main/docs/security.md :
  - "**Repository Access**: The action can only be triggered by users with write access to the repository. This is checked for issue, pull request, comment, and review events, and for `workflow_run` events".
  - "**Bot User Control**: By default, GitHub Apps and bots cannot trigger this action... Use the `allowed_bots` parameter" ; "⚠️ Allowed bots are not checked for repository permissions."
  - "**⚠️ Non-Write User Access (RISKY)**: The `allowed_non_write_users` parameter allows bypassing the write permission requirement. **This is a significant security risk and should only be used for workflows with extremely limited permissions**"; "When using `allowed_non_write_users`, always pass `github_token: ${{ secrets.GITHUB_TOKEN }}`... **Do not use a personal access token**".
  - Forks: "By default, the action skips pull requests from forks" (opt-in `allow_fork_prs: "true"`). "On a pull request whose author does not have write access ... the action denies commands that commonly run repository code".
  - Prompt injection: "Beware of potential hidden markdown when tagging Claude on untrusted content."
- code.claude.com/docs/en/github-actions.md "Who can trigger runs": "**Write access**: on issue and pull request events, the triggering user must have write access... To allow specific users without write access, set `allowed_non_write_users` and pass your own `github_token` input." ; "**Human actor**: ... rejects a bot actor unless you list it in `allowed_bots`".
- Recommendation: keep v1 but pin to SHA (`anthropics/claude-code-action@d305b0f28abc435c6c13fb5a49abec683fbfc74f # v1`); never set `allowed_non_write_users` on the write-permissioned claude.yml; minimize claude.yml permissions (drop `contents: write` if not needed). Note neither README nor code.claude.com docs explicitly recommend SHA pinning for this action (grep for "pin"/"sha" found nothing relevant).

### GitHub guidance on SHA pinning
- https://docs.github.com/en/actions/reference/security/secure-use (old URL .../security-hardening-for-github-actions serves the same page): "The best measure is to lock your workflow dependencies with a lockfile. This records the exact commit for every action your workflows depend on, including transitive dependencies... This is the strongest protection available, and supersedes SHA pinning for repositories that adopt it." ; "For repositories that cannot adopt a lockfile, you can: Pin actions to a full-length commit SHA ... This helps mitigate the risk of a bad actor adding a backdoor to the action's repository" ; "Pin actions to a tag only if you trust the creator ... a tag can be moved or deleted if a bad actor gains access".
- NEW FACT: GitHub now ranks **workflow dependency lockfiles** above SHA pinning. Recommendation: FORTRESS's supply-chain personas / guidance should mention lockfiles first, SHA pinning as fallback. (Lockfile feature details not researched further.)

---------------------------------------------------------------------------
## B13 — Model retirement dates
FORTRESS SKILL.md line 3681 (persona 17 "Model deprecation timeline enforcer"):
> `claude-3-haiku-20240307` (retires April 19 2026), `claude-haiku-3-5` (retired Feb 19 2026), `claude-opus-4` + `claude-opus-4-1` (pulled from selector April 2026, hard retire June 15 2026), `claude-sonnet-4` (retires June 15 2026)
(Also says "cross-ref Section 12.5" but §12.5 at line 4385 is "OWASP Top 10 Agentic:2026 Mapping" — broken cross-reference.)

Source: https://platform.claude.com/docs/en/about-claude/model-deprecations.md (table: model | state | deprecated | retirement):
- "| claude-3-haiku-20240307 | Retired | February 19, 2026 | April 20, 2026 |" → FORTRESS says **April 19 — WRONG, it's April 20, 2026** (replacement `claude-haiku-4-5-20251001`).
- "| claude-3-5-haiku-20241022 | Retired | December 19, 2025 | February 19, 2026 |" → date CORRECT, but **ID `claude-haiku-3-5` is not a real model ID**; real ID `claude-3-5-haiku-20241022`.
- "| claude-opus-4-20250514 | Retired | April 14, 2026 | June 15, 2026 |" → Opus 4 June 15 CORRECT.
- "| claude-opus-4-1-20250805 | Retired | June 5, 2026 | August 5, 2026 |" → **Opus 4.1 WRONG: retired August 5, 2026, not June 15** (deprecated June 5, replacement `claude-opus-4-8`).
- "| claude-sonnet-4-20250514 | Retired | April 14, 2026 | June 15, 2026 |" → CORRECT (replacement `claude-sonnet-5-5`).
- "pulled from selector April 2026" — UNVERIFIED (claude.ai app claim; not on the API deprecation page; not searched on support site).
- Note page caveat: "If you use a cloud platform, even one that Anthropic operates, check which retirement dates apply to you" — dates are Claude API dates.
- As of 2026-12-06 ALL of these are already retired, so the "within 90 days" framing is stale. Other now-relevant entries: `claude-opus-4-5-20251101` Deprecated Nov 23 2026 → retires **January 22, 2027**; `claude-sonnet-4-5-20250929` retired Nov 30 2026; `claude-3-7-sonnet-20250219` retired Feb 19 2026; `claude-mythos-preview` deprecated June 9 2026, retirement "To be announced".
- Recommendation: replace hardcoded table with a pointer to the deprecations page (fetch at audit time), fix IDs/dates, label as "as of <date>", and treat retired IDs as already-broken (404) rather than countdown items. Fix the §12.5 cross-ref.

---------------------------------------------------------------------------
## B14 — Opus 4.7, tokenizer, Task Budgets, xhigh

### Opus 4.7 release date & tokenizer (SKILL.md line 3934)
FORTRESS: "Anthropic's Opus 4.7 (April 16 2026) shipped with a new tokenizer producing 1.0×–1.35× more tokens for identical text at identical list price".
- https://platform.claude.com/docs/en/models/opus-4-7/overview.md : "**Legacy.** Released April 16, 2026." ; "| Retirement | Not sooner than April 16, 2027 |" ; "the current tokenizer (introduced with Claude Opus 4.7)".
- https://www.anthropic.com/news/claude-opus-4-7 ("Published Apr 16, 2026"): "Opus 4.7 uses an updated tokenizer ... the same input can map to more tokens—roughly 1.0–1.35× depending on the content type."
- https://platform.claude.com/docs/en/release-notes/overview.md (April 16, 2026): "launched Claude Opus 4.7 ... at the same $5 / $25 USD per MTok pricing as Claude Opus 4.6 ... Opus 4.7 includes an updated tokenizer and API breaking changes".
- VERIFIED. Nuance: the vendor says "depending on the content type" (FORTRESS "identical text" is fine); later release note for Fable 5/Mythos 5 says "Compared to models before Claude Opus 4.7, the same text produces roughly 30% more tokens". Opus 4.7 is now labelled **Legacy**; fast mode for Opus 4.7 has been removed. Recommendation: keep, add "per Anthropic launch post", note subsequent models (Opus 4.8, 5, 5.5, Fable/Mythos 5.x) use same tokenizer.

### Task Budget beta (SKILL.md line 3953)
FORTRESS: "Task Budget behavior (Anthropic Opus 4.7 public beta, April 2026) ... Is the budget enforced server-side or only advisory?"
- Release notes April 16, 2026: "We've launched task budgets in beta on Claude Opus 4.7. Give Claude an advisory token budget for a full agentic loop... Include the `task-budgets-2026-03-13` beta header".
- Anthropic news: "launching task budgets in public beta".
- https://platform.claude.com/docs/en/build-with-claude/task-budgets.md : "status: beta", "betaHeader: task-budgets-2026-03-13"; supported models now include Opus 4.7, 4.8, 5, 5.5, Sonnet 5.5, Haiku 5.5, Fable/Mythos 5.x; "## Task budgets are advisory, not enforced ... a **soft hint, not a hard cap** ... The enforced limit on total output tokens is still `max_tokens`"; "The API does not stop Claude at the budget." Set via `output_config.task_budget`.
- VERIFIED. Recommendation: name it "task budgets (beta, `task-budgets-2026-03-13`)"; answer the persona's own question: it is advisory by design — test should check that the app enforces its own hard limits (`max_tokens`, loop caps) rather than relying on task_budget.

### xhigh effort (SKILL.md line 3917)
FORTRESS: "Claude's `xhigh` effort level — standard across Mistral, Gemini, OpenAI, Claude as of April 2026".
- Claude: release notes April 16, 2026 "We've added the `xhigh` effort level on Claude Opus 4.7. `xhigh` sits between `high` and `max`"; https://platform.claude.com/docs/en/build-with-claude/effort.md : "`xhigh` | Extended capability for long-horizon work. Available on Claude Fable 5.2, ... Claude Opus 4.8, Claude Opus 4.7, Claude Sonnet 5.5, Claude Sonnet 5, and Claude Haiku 5..." ; "Not every model that supports `max` supports `xhigh`." VERIFIED for Claude (model-dependent).
- Mistral: https://docs.mistral.ai/capabilities/reasoning/ (and /llms/inference/conversations/reasoning/llms.txt): "Mistral Large 4 does not accept `none`, `minimal`, `xhigh`, or `max` ... The API-wide enum and SDKs include values used by other models, so a value appearing in the enum does not mean every model accepts it." Listed Mistral-hosted models: Large 4 low/medium/high; zai-glm-5-3 low/high/max; no model documented as accepting xhigh. SDK enum (raw.githubusercontent.com/mistralai/client-python/main/src/mistralai/client/models/reasoningeffort.py) does include "xhigh". → Claim **NOT supported** for Mistral.
- OpenAI: platform.openai.com and developers.openai.com blocked by proxy (CONNECT 403) → docs UNVERIFIED. Official SDK https://raw.githubusercontent.com/openai/openai-python/main/src/openai/types/shared/reasoning_effort.py : `ReasoningEffort: TypeAlias = Optional[Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"]]` — the API enum includes xhigh (per-model support unverified). The Opus 4.7 launch post quotes a customer mentioning "GPT-5.4 xhigh" (secondary).
- Google: ai.google.dev blocked by proxy (403) → docs UNVERIFIED. Official SDK https://raw.githubusercontent.com/googleapis/python-genai/main/google/genai/types.py `class ThinkingLevel`: MINIMAL, LOW, MEDIUM, HIGH, `XHIGH = 'XHIGH'` — enum includes it (per-model support and parameter name `thinking_level` differ from `effort`/`reasoning_effort`).
- "as of April 2026": UNVERIFIED for any vendor other than Anthropic (SDK enums are current main, not dated).
- Recommendation: rewrite to: "effort/reasoning controls differ per vendor and per model (Anthropic `output_config.effort` incl. `xhigh`/`max` on some models; OpenAI `reasoning_effort`; Gemini `thinking_level`; Mistral `reasoning_effort`). Do not assume a level is accepted — validate against an allowlist per model." Drop "standard across".
