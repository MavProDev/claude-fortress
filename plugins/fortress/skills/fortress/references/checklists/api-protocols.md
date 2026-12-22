# API endpoints and protocols: REST, GraphQL, WebSocket, gRPC

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP API4:2023 Unrestricted Resource Consumption, API5:2023 Broken Function Level Authorization,
API8:2023 Security Misconfiguration and API9:2023 Improper Inventory Management; CWE-306, CWE-862, CWE-770, CWE-1385,
CWE-489, CWE-288, CWE-213, CWE-650, CWE-348, CWE-319.

Object-level and function-level authorization and mass assignment are in access-control.md; this file covers the
places those checks go missing because of how an API is exposed.

## REST endpoint exposure

Maps to OWASP API9:2023 and API8:2023; CWE-489, CWE-650, CWE-288, CWE-213.

**Look for** routes registered in production code but meant for development (debug, test, seed, admin consoles,
health or status endpoints that dump configuration, environment or dependency details; API documentation and schema
endpoints that list internal routes); older API versions or deprecated routes still mounted without the
authentication, authorization, validation or rate-limit middleware the current version uses; the same data or action
reachable through two paths (REST and GraphQL, a mobile and a web API, a bulk and a single endpoint) with different
checks; authorization applied per HTTP method so `HEAD`, `OPTIONS` or an unlisted method reaches the handler
unchecked, or method-override headers and parameters (`X-HTTP-Method-Override`, `_method`) honoured after the check;
endpoints that pick a body parser from `Content-Type` so one type skips the validation another gets; handlers that
serialize whole models or internal records (password hashes, tokens, internal flags, other users' fields) and rely on
the client to hide them; list endpoints whose page size has no maximum or whose filter and sort fields go into the query
unchecked; bulk endpoints that authorize the batch once instead of each item; API keys checked for existence but not
for scope or owner.

**Confirm** by naming the route as registered (router file, decorator, generated code), the middleware chain it
actually gets compared with its siblings, and the data or action exposed.

**False positives:** debug routes registered only when a development flag is set and production configuration in
this repository leaves it off; documentation endpoints that are intentionally public and list only public routes;
response DTOs or serializers with explicit field lists; page sizes clamped on the server; per-item checks inside bulk
loops.

## Rate limits

Maps to OWASP API4:2023; CWE-770, CWE-348.

**Look for** rate limits on login, OTP, password reset, signup, messaging, payment and expensive search endpoints
that are missing, keyed on a client-controlled value (`X-Forwarded-For` or similar headers trusted without a fixed
proxy list, a user-chosen account identifier, a session the client can drop), applied to one route spelling but not
its aliases (trailing slash, case, version prefix, GraphQL), or stored per process so each instance counts separately.

**Confirm** by naming the limiter configuration, the key it uses, and the route or header that avoids it. Whether a
limit holds under real traffic is a dynamic question.

**False positives:** limits keyed on the authenticated user or on the client IP taken from a trusted-proxy setting;
limits enforced at a gateway whose configuration is in this repository.

## GraphQL

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-862, CWE-770.

**Look for** schemas where authentication happens at the HTTP layer but authorization is missing in resolvers for
sensitive types, fields, mutations and nested connections (a field reachable through a relation that skips the check
its top-level query has); no configured query depth, complexity, alias or cost limit; batched operations (arrays of
queries or many aliases of one mutation) accepted without a cap, which also multiplies login or OTP attempts past
per-request rate limits; introspection and field suggestions enabled in production configuration where the schema
includes non-public operations; persisted-query or allowlist modes that still accept arbitrary query text; federated
subgraphs reachable directly (not only through the gateway) or entity resolvers (`_entities`, reference resolvers)
that skip the authorization the gateway applies; subscriptions that check access only when they start.

**Confirm** by naming the resolver and the missing check, or the server configuration and the missing limit.

**False positives:** authorization enforced in a shared layer that every resolver passes through (directives,
middleware, data-loader scoping) — read it; depth and cost limits configured in the server setup; introspection on
for a public API whose whole schema is public.

## WebSocket and server-sent events

Maps to CWE-1385, CWE-306.

**Look for** WebSocket handshakes authenticated by cookies with no `Origin` check (cross-site WebSocket hijacking);
authentication at connect only, with no per-message authorization for actions or channel subscriptions, and no
re-check when the session is revoked or the user's role changes; channel or room names taken from the client and
joined without checking membership; no limit on connections, subscriptions or message size per client; SSE or
long-poll streams that skip the auth middleware other routes get, or broadcast events to all listeners and filter on
the client.

**Confirm** by naming the handshake or message handler and the check it lacks.

**False positives:** token-based handshake auth the browser does not attach cross-site; an origin allowlist checked
on upgrade; per-message authorization through a shared dispatcher; server-side filtering of events per subscriber.

## gRPC and protobuf

Maps to CWE-306, CWE-348, CWE-319.

**Look for** servers started with insecure (plaintext) credentials outside local development, or clients that dial
other services without TLS across a network boundary; server reflection registered unconditionally in production;
auth interceptors with an exclusion list that skips methods by name prefix, or that are added to unary but not
streaming handlers; identity taken from metadata a client can set (`x-user-id`, `x-roles`) rather than from a verified
token, or such metadata forwarded unchanged to downstream services; messages forwarded or stored whole, including
unknown fields or `Any` payloads, to a backend that trusts them; request validation declared in the schema or
`.proto` options but never enforced in code.

**Confirm** by naming the server setup, the interceptor chain and the method that runs without the check.

**False positives:** plaintext only inside a service mesh that provides mutual TLS (configuration in this repository);
reflection behind a development flag; interceptors registered for both unary and stream handlers with no exclusions;
identity metadata stripped at the edge and set only by a trusted proxy.
