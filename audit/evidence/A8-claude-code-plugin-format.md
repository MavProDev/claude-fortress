# A8: Claude Code plugin, skill, subagent and hook format (checked 2026-12-06, for PR5)

Sources: code.claude.com/docs/en/sub-agents.md, skills.md, hooks.md, plugins/manifest-reference, headless.md,
cli-reference.md (fetched 2026-12-06).

- **Subagent files (`agents/*.md`)**: only `name` and `description` are required; names can't contain `:` (reserved
  for plugin scoping, e.g. `fortress:fortress-verifier`). `tools` restricts the tool pool ("a comma-separated string
  such as `Read, Grep, Bash` or a YAML list"); `disallowedTools` removes tools; `model` accepts aliases, full IDs or
  `inherit`. Unknown fields are ignored without an error, so spelling matters (`disallowedTools`, `maxTurns`).
- **Invoking**: the tool is `Agent` (renamed from `Task` in 2.1.63; `Task(...)` still works as an alias). Plugin agents
  appear under their scoped name `plugin:agent`.
- **Nesting**: "a subagent can spawn subagents of its own, up to three layers below the main conversation";
  `CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH` changes it.
- **Paths in SKILL.md**: `${CLAUDE_SKILL_DIR}` (the skill's own folder) and `${CLAUDE_PLUGIN_ROOT}` are substituted in
  the skill's markdown and in `allowed-tools` Bash rules, but are **not** exported to the Bash tool's environment, so
  scripts are referenced as `"${CLAUDE_SKILL_DIR}/scripts/x.py"` in the skill text.
- **`allowed-tools`** pre-approves tools while the skill is active; it doesn't restrict ("Claude can still call tools
  that aren't listed"). The Agent Skills spec (and our lint) allows only `name`, `description`, `license`,
  `compatibility`, `metadata`, `allowed-tools`, so FORTRESS uses only those.
- **Hooks**: `hooks/hooks.json` with a top-level `"hooks"` key; a PreToolUse hook blocks with exit code 2 (stderr is
  the reason) or JSON `permissionDecision: "deny"`. Plugin hooks don't run under `--bare`.
- **Headless runs**: `claude -p ... --plugin-dir <dir>` loads a plugin for one session; `system/init` lists `plugins`
  and `plugin_errors`.
- Not verified: the exact `tool_input` key for Write/Edit in PreToolUse (expected `file_path`); test before relying on it.
