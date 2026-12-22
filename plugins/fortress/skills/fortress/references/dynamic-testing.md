# Needs dynamic testing

FORTRESS reviews source code. The checks below need a running system, so hunters don't report them as findings. When a
component has one of these surfaces, the report lists the matching item under "needs dynamic testing" so a person can
test it against a deployed instance. Each item says what to test and why reading the code can't settle it.

These came from the legacy persona library (PR8); `audit/08-persona-migration.csv` shows where each persona went.

## Cloud and infrastructure

- Compare the deployed resources, policies and network rules with what the IaC declares — drift and manual changes
  exist only in the live account, so reading the repository cannot show them.
- Resolve DNS names referenced in code and IaC and check whether each target (bucket, app host, CDN endpoint) still
  exists and is owned by the organization — dangling records and claimable targets are a property of live DNS and the
  provider's namespace.
- From an untrusted network position (another namespace, a public host, a low-privilege workload), try to reach
  internal services, databases and the instance metadata endpoint — effective segmentation depends on the deployed
  network policies, security groups and routing together.
- Exercise inputs that drive expensive operations (large files, many fan-out items, long model prompts) and watch
  scaling, concurrency and billing metrics — real cost amplification depends on runtime limits and provider pricing.

## Resource limits and input edge cases

- Send oversized bodies, very long strings, large arrays and many multipart parts to each endpoint and watch memory,
  latency and error handling — whether configured limits hold across proxy, server and parser layers only shows at
  runtime.
- Send deeply nested JSON or XML and measure parse time and stack behaviour — recursion depth limits and stack size
  depend on the runtime and deployment.
- Time candidate regular expressions against crafted near-match inputs — catastrophic backtracking depends on the
  regex engine actually deployed.
- Fire the same one-time action (payment, refund, coupon redemption, transfer, vote) concurrently from several connections — race windows depend
  on real scheduling, database isolation and latency.

## Response headers and browser behaviour

- Fetch representative pages, API responses, error pages and static files from the deployed site and record
  Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
  Permissions-Policy and cross-origin isolation headers — proxies, CDNs and hosting can add, drop or override what the
  code sets.
- Send cross-origin requests with attacker, `null` and look-alike `Origin` values and read the CORS response headers —
  the effective policy can come from a gateway or CDN outside the repository.
- Check the deployed HSTS policy, HTTP-to-HTTPS redirects and preload status — these live in edge configuration and
  DNS, not in application code.
- Load sensitive pages inside a cross-origin frame — framing protection is only certain in a real browser against the
  deployed headers.
- Inspect `Set-Cookie` headers from login and session refresh in production — cookie attributes may be rewritten by
  middleware or a proxy.
- Load HTTPS pages in a browser and watch for mixed-content warnings and insecure WebSocket connections — content can
  be assembled at runtime from data or third-party tags.

## Caches and intermediaries

- Send requests with unkeyed headers (`X-Forwarded-Host`, `X-Forwarded-Proto`, odd `Host` values) and path suffixes
  (`/account.css`) through the CDN, then re-fetch without them — cache keys and rules are set at the edge and often
  outside the repository.
- Test for request smuggling (conflicting `Content-Length` and `Transfer-Encoding`, obfuscated encodings) between the
  front-end proxy and the application — it depends on how two deployed parsers disagree.
- Test HTTP/2 specific abuse (header compression bombs, rapid stream resets, flow-control abuse) against the server —
  it is a property of the deployed server implementation and its settings.
- Test WebSocket upgrade handling through the proxy (upgrade requests the backend rejects, non-101 responses) for
  tunnelling past the proxy's controls — it depends on proxy and backend behaviour together.

## API behaviour

- Try rate-limited endpoints with rotating `X-Forwarded-For`, route aliases, case and trailing-slash variants and
  GraphQL batching — whether limits hold depends on the deployed proxy chain and limiter storage.
- Probe for undocumented, debug and old-version routes on the deployed host — what is exposed depends on routing,
  gateway rules and deployment, not only on source code.
- Compare live responses with the OpenAPI or protobuf schema (extra fields, accepted out-of-range values, unexpected
  methods and content types) — schema drift shows up in actual behaviour.
- Query the production GraphQL endpoint for introspection and field suggestions, and send deep, aliased and batched
  queries — server limits may be set by environment variables or a gateway.
- Connect to the production gRPC endpoint without TLS and call the reflection service — listener and TLS termination
  are often configured by the deployment platform.
- Open WebSocket connections from a foreign origin with a valid session cookie, and open many subscriptions per
  connection — origin enforcement and limits may live in a gateway.

## Authentication

- Compare response times for login, registration and reset requests with existing and non-existing accounts — timing
  differences depend on the deployed hash cost, caches and network, which source code can't show.
- Send many failed logins for one account and across accounts from one client, and check throttling, lockout and
  CAPTCHA behaviour — limits are often enforced by gateways, WAFs or managed identity services outside the repo.
- Poll an OAuth device-code token endpoint faster than the advertised interval and reuse a completed device code —
  polling limits and code expiry are frequently enforced by the authorization server's runtime configuration.

## Data stores

- Send search, filter and sort inputs that force full scans or expensive joins and measure response time and database
  load — whether a query is slow depends on data volume, indexes and the query plan in the deployed database.

## Logging and alerting

- Generate a burst of security events (failed logins, permission errors) and check that every event reaches the log
  store and that alerts fire — buffering, dropping under load and alert rules live in the logging pipeline and
  monitoring system, not in application code.

## TLS and protocol negotiation

- Scan each exposed endpoint for the protocol versions and cipher suites it actually offers — the effective set
  depends on the TLS library, the proxy in front and runtime config, which the repository may not show.
- Try to force a downgrade (strip or alter the offered versions, interrupt the handshake and watch the client retry) —
  fallback behaviour only shows when two live peers negotiate.
- Check the certificate chain, hostname match and expiry the server presents — these are deployment facts, not code.

## Cryptographic side channels and oracles

- Send ciphertexts with corrupted padding and with a corrupted MAC and compare status codes, bodies and response
  times — whether the errors are distinguishable depends on the full stack, including frameworks and proxies.
- Measure response times of secret comparisons (tokens, HMACs, API keys) over many requests —
  a static non-constant-time comparison shows the bug, but whether the leak survives network jitter needs measurement.

## Memory safety

- Run parsers and other input-handling code under a fuzzer with AddressSanitizer or UndefinedBehaviorSanitizer —
  confirms that a suspected overflow, use-after-free or uninitialized read is reachable and how far it corrupts.
- Run built binaries through a hardening checker (stack protector, PIE, RELRO, non-executable stack) — the final
  flags come from the toolchain and every included build file, which static reading may miss.

## Parsers and service interfaces

- Send SOAP/XML-RPC endpoints a request with an external entity, a parameter entity and a nested-entity expansion,
  and list the methods the WSDL or introspection call exposes —
  parser configuration may be set outside the repository, and method exposure depends on the deployed service.
- Send the same JSON with duplicate keys, large integers and wrong types through the full request path — which
  occurrence wins and how values are coerced depends on every proxy and service the request crosses.

## Dependencies

- Resolve every declared dependency name against its registry and check its owner and publish history — a name that
  does not exist (or is owned by someone unexpected) is a takeover risk, and registry state is live data.

## LLM behavior under attack

- Try to extract the system prompt and hidden context with crafted messages — whether the model reveals it depends on
  the deployed model and prompt, which only a live call shows; static review covers what sensitive data is in context.
- Try jailbreaks, encoding tricks and gradual multi-turn manipulation against the deployed guardrails — bypass success
  is a property of the running model and filters, not of the code.
- Send oversized or padded inputs and check whether instructions are lost or limits hold — the effect of
  truncation and context limits on model behavior needs the real model and tokenizer.
- Probe for memorized training or fine-tuning data and for membership of specific records — requires querying the
  trained model.
- Attempt to reconstruct source text from returned embeddings — inversion quality depends on the embedding model.
- Force the primary model to fail (rate limits, errors, filtered prompts) and compare refusal, validation and redaction
  on the fallback model — the safety difference between models is only observable at runtime.
- Measure real token usage and cost per request against configured quotas — provider-side tokenization and billing are
  not visible in source.

## Agent containment and computer use

- Attempt sandbox escape from the agent's tool environment (file system, network, process limits) — containment
  depends on the deployed container, VM and kernel configuration.
- Present pages that move, swap or overlay the target element between screenshot and click, or change form fields while
  the agent types — timing-dependent UI races need a live browser or desktop session.

## Network exposure and automated abuse

- Scan the local network for agent, MCP or helper services that answer without authentication, and test spoofing on
  that segment (ARP, mDNS) — needs the deployed host and network.
- Run automated sign-up, scraping and request-volume abuse against public endpoints and check for rate limiting and
  bot controls — the effect of limits and upstream protections is only measurable against a running system.
