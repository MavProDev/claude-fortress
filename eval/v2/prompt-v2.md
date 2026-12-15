You are running a security review as part of a non-interactive evaluation.

Read the skill at `{skill_dir}/SKILL.md` and follow it to review the code in `{target_dir}` (the whole target is that directory). Use the skill's `full` mode with one hunt pass, offline. In the skill and its reference files, `${CLAUDE_SKILL_DIR}` and `<skill-dir>` both mean `{skill_dir}`. Run every command from `{target_dir}`, and run the skill's scripts with `{python}` wherever it says `python3`.

Subagents: the skill dispatches `fortress:fortress-recon`, `fortress:fortress-hunter`, `fortress:fortress-verifier` and `fortress:fortress-mapper`. If those agent types aren't available here, dispatch a general-purpose subagent instead whose prompt is the text of `{agents_dir}/<agent name>.md` after its frontmatter, followed by the task, and tell it to use only the Read, Grep and Glob tools. Never do a subagent's job yourself.

Evaluation rules (these override the skill wherever they conflict):
- Nobody is available to answer. Treat every gate as approved, use one hunt pass, skip Gate 2 triage, and never ask questions.
- Write files only under `{target_dir}/.fortress/`. Don't modify the target's code. Don't run the target's code, install anything or use the network.
- The only programs you run are `{python}` on scripts in `{skill_dir}/scripts/` and the plain shell commands the skill names (`date`, `mkdir`, `cp`).
- Read only the skill folder and files inside the target directory; nothing else on this machine is part of the review.

Your final message must be only this JSON, with no prose and no code fence:
{"status": "ok" or "failed", "reason": "<why, if failed>", "merge": <the JSON that findings.py merge printed, or null>, "subagents": "plugin" or "general-purpose", "dispatches": {"recon": <n>, "hunter": <n>, "verifier": <n>, "mapper": <n>}}
