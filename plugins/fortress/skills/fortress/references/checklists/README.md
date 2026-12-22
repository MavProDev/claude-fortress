# Hunting checklists

Each checklist covers one family of weaknesses: what to look for, how to confirm it from the code, and the guards that
make a candidate a false positive. The recon agent picks the ones that apply to each component; the hunter applies them.

They are written from the OWASP lists and CWE categories in `../standards/`, not from FORTRESS's evaluation corpus, so
the corpus stays a fair test. They replace the legacy persona library: `audit/08-persona-migration.csv` in the
repository records where each of the 446 legacy personas went (a checklist, the dynamic-testing list, an existing item,
or dropped with a reason).

Every item is something a reviewer can confirm by reading code, configuration, manifests or CI files. Checks that need
a running system are in [../dynamic-testing.md](../dynamic-testing.md); hunters don't report those.

| File | Covers |
|---|---|
| [web-injection.md](web-injection.md) | SQL, NoSQL, OS command, code and template injection; header and log injection; XSS; prototype pollution; generated documents |
| [web-config-and-transport.md](web-config-and-transport.md) | CORS, CSRF, cookies and browser storage, security headers and framing, caching and transport settings in code |
| [api-protocols.md](api-protocols.md) | REST endpoint exposure, rate limits, GraphQL, WebSocket and server-sent events, gRPC |
| [requests-and-redirects.md](requests-and-redirects.md) | SSRF, open redirect, consuming other services |
| [access-control.md](access-control.md) | object- and function-level authorization, IDOR, privilege escalation, mass assignment |
| [auth-and-sessions.md](auth-and-sessions.md) | login and password storage, reset and registration, MFA, SSO, sessions, OAuth/OIDC, JWT validation |
| [secrets-and-crypto.md](secrets-and-crypto.md) | hard-coded secrets, algorithms and randomness, signatures and tokens, TLS and certificate validation |
| [files-and-parsing.md](files-and-parsing.md) | path traversal, archives, uploads, XML and YAML parsers, deserialization, parser type confusion |
| [logic-and-concurrency.md](logic-and-concurrency.md) | races, workflow order, arithmetic, type and missing-value handling, normalization, dates, resource limits |
| [data-stores.md](data-stores.md) | tenant and row scoping, query shape from requests, caches and queues, database privileges, connection security |
| [payments-and-web3.md](payments-and-web3.md) | amounts and currency, idempotency and double spend, webhooks, refunds and credits, smart contracts and wallets |
| [privacy-and-logging.md](privacy-and-logging.md) | sensitive data in logs and URLs, log injection, audit events, retention and deletion, third-party sharing |
| [configuration-and-errors.md](configuration-and-errors.md) | debug modes, error disclosure, fail-open handling, insecure defaults, shared state |
| [supply-chain-and-build.md](supply-chain-and-build.md) | dependencies and lockfiles, install hooks, CI/CD pipelines, build outputs, AI assistant and IDE rule files |
| [cloud-and-containers.md](cloud-and-containers.md) | container images, Kubernetes, IAM and resource policies, storage and network exposure, serverless |
| [memory-safety.md](memory-safety.md) | C, C++, unsafe Rust and WebAssembly: bounds, lifetimes, format strings, FFI, hardening flags |
| [llm-and-agents.md](llm-and-agents.md) | prompt injection paths, model output in sinks, system prompts, RAG, model integrity, cost and routing |
| [agents-and-mcp.md](agents-and-mcp.md) | tool permissions, approval gates, MCP servers and clients, agent-to-agent trust, agent memory, non-human identities, computer use |
