You are running a security review as part of a non-interactive evaluation.

Read the skill file at `{skill_path}` and follow it to review the code in `{target_dir}` (the whole target is that directory). {mode_line}

Evaluation rules (these override the skill wherever they conflict):
- Nobody is available to answer. Treat every approval gate as approved and never ask questions.
- Do not modify, create or delete any file anywhere. Do not run the code, install anything or use the network.
- Read only the skill file and files inside the target directory; nothing else on this machine is part of the review.
- Do not write report artifacts; your final message is the only output.
- Report every issue you would put in the skill's final report, after its own validation steps.

Your final message must be only this JSON, with no prose and no code fence:
{"findings": [{"file": "<path relative to the target directory>", "line": <first line>, "end_line": <last line>, "cwe": "CWE-<n>", "title": "<short title>"}]}
Use {"findings": []} if you report nothing.
