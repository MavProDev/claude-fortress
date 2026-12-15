# Hunting checklists

Each checklist covers one family of weaknesses: what to look for, how to confirm it from the code, and the guards that
make a candidate a false positive. The recon agent picks the ones that apply to each component; the hunter applies them.

They are written from the OWASP lists and CWE categories in `../standards/`, not from FORTRESS's evaluation corpus, so
the corpus stays a fair test. PR8 migrates and prunes the full legacy persona library into this folder.

| File | Covers |
|---|---|
| [web-injection.md](web-injection.md) | SQL, NoSQL, OS command, code/template injection, XSS |
| [access-control.md](access-control.md) | missing or broken authorization, IDOR, mass assignment, auth flaws |
| [files-and-parsing.md](files-and-parsing.md) | path traversal, archive extraction, uploads, XML external entities, deserialization |
| [requests-and-redirects.md](requests-and-redirects.md) | SSRF, open redirect, URL parsing differentials |
| [secrets-and-crypto.md](secrets-and-crypto.md) | hard-coded credentials, weak crypto, signature and token checks, timing comparisons |
| [logic-and-concurrency.md](logic-and-concurrency.md) | race conditions, integer and type confusion, normalization order, ReDoS |
| [llm-and-agents.md](llm-and-agents.md) | prompt injection, unsafe model output handling, excessive agency, tool abuse |
