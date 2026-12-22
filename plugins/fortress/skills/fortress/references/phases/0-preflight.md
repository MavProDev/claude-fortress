# Phase 0: Preflight

Goal: know what can run, what will leave the machine, and what the user agreed to, before anything else happens.

## Steps

1. **Run directory.** Create the run ID from the system clock, never from your own estimate:
   `date -u +%Y%m%dT%H%M%SZ`. Make `.fortress/runs/<RUN_ID>/` in the repository root. If `.fortress/.gitignore` doesn't
   exist, write it with the single line `*` and tell the user: findings can quote code and secrets, so the folder is
   kept out of git unless they choose to commit it. Then record the run's facts:
   `python3 "<skill-dir>/scripts/context.py" start --repo . --run-id <RUN_ID> --mode <MODE> [--offline] [--scope PATH ...] --out .fortress/runs/<RUN_ID>/context.json`.
2. **Tool inventory.** Run
   `python3 "<skill-dir>/scripts/preflight.py" --repo . [--offline] > .fortress/runs/<RUN_ID>/preflight.json`.
   It never installs anything. Show the user a short table: each tool present or missing, and for missing tools the
   install commands exactly as the script printed them. Don't add commands of your own.
3. **Claude Security.** The script can't see installed plugins. Tell the user that if they use the Claude Security
   plugin, its SARIF export can be ingested in phase 1, and ask for the file path if they have one.
4. **What leaves the machine.** Read `network` from the preflight output. Today the only outbound call is the OSV
   lookup in phase 1, which sends package name, ecosystem and version (never code). With `--offline`, nothing is sent
   and the results are marked incomplete.
5. **Scope and exclusions.** Record the scope in `.fortress/runs/<RUN_ID>/scope.txt`: the paths or diff range the user
   asked for, and what is excluded by default: vendored and generated code, `node_modules/`, build output, test
   fixtures, `.git/`, `.fortress/`.
6. **Secrets.** Never open `.env` files, private keys, credential stores or files the user names as secret. A
   finding about a committed secret quotes the line from a scanner's SARIF; reports never repeat the secret value.
7. **Consent.** FORTRESS doesn't build, test, install or run anything from the repository. If a step would need that,
   stop and ask, and record the answer in the report.
8. **Prior findings.** If `.fortress/findings.jsonl` exists, run
   `python3 "<skill-dir>/scripts/findings.py" validate .fortress/findings.jsonl`. If it fails, stop and show the
   errors: never repair the store by hand.

## Output
`preflight.json`, `scope.txt`, and a short message to the user: tools present and missing, what will be sent where,
the scope, and the mode's steps.
