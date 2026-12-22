# Mode: quick

For a diff or a small set of paths. Runs: 0 preflight → 1 ingest → 2 hunt (scope only, no recon) → 3 verify →
4 score/map → 8 persist → 5 evidence → 6 report.

1. **Scope.** Use the paths the user named, or the changed files of a diff range they gave
   (`git diff --name-only <base>...HEAD`). If neither was given, ask; don't pick a scope yourself. If the scope is
   more than about 20 files, suggest `full` mode instead and let the user choose.
2. **Preflight** (phase 0) as written.
3. **Ingest** (phase 1): SARIF files the user gave, and OSV unless `--offline`. Keep only candidates inside the scope.
4. **Hunt:** no recon. Dispatch one `fortress-hunter` per scope (a single component made of the scoped files), with
   the checklists whose file names fit the code (when unsure, give all of them). One pass.
5. **Verify** (phase 3), including prior findings located in the scoped files.
6. **Score and map** (phase 4), **persist** (phase 8), **evidence** (phase 5), **report** (phase 6).

The report says this was a quick run over the named scope, and that code outside it wasn't reviewed.
