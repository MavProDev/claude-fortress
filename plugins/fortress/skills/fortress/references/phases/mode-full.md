# Mode: full

The whole repository. Runs every phase in order: 0 preflight → 1 ingest → 2 hunt (recon, then one hunter per
component, one or more passes) → 3 verify → 4 score/map → 8 persist → 5 evidence → 6 report.

1. **Preflight** (phase 0). The default scope is the repository root minus the default exclusions.
2. **Ingest** (phase 1).
3. **Plan the hunt.** Run recon (phase 2). Then tell the user the number of components, the number of hunter
   dispatches (components x passes) and that each candidate gets its own verifier. Ask how many passes to run
   (default 1). More passes find more of what a single pass misses, at proportional cost.
4. **Hunt** (phase 2) with the chosen passes.
5. **Verify** (phase 3): prior findings first, then all candidates.
6. **Score and map** (phase 4), **persist** (phase 8), **evidence** (phase 5), **report** (phase 6).
