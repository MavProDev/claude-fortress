# Real SARIF samples for the ingest adapter

- `semgrep-1.136.0-corpus.sarif`: unmodified output of Semgrep OSS 1.136.0
  (`semgrep scan --metrics=off --config semgrep-rules.yml --sarif`) over copies of
  `eval/corpus/{py-sqli,py-deserialization,decoy-safe}` (case.json removed), run 2026-12-06.
  Paths are relative to `eval/corpus/`. One result (decoy-safe) is a real false positive of the rule.
- `../claude-security-sample/`: output of the Claude Security plugin, once captured (see audit/00-HANDOFF.md).
