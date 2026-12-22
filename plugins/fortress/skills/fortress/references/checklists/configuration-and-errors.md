# Configuration, error handling and fail-open logic

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A02:2025 Security Misconfiguration and A10:2025 Mishandling of Exceptional Conditions; CWE-489, CWE-209,
CWE-636, CWE-390, CWE-1188, CWE-1392, CWE-488.

## Debug modes and production readiness

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A02:2025; CWE-489, CWE-1269, CWE-1188.

**Look for** debug flags, interactive debuggers, profilers and verbose modes that the production configuration turns
on or never turns off (check how the value is set in each environment's config, not only the default); development or
test routes, seed and reset endpoints, admin consoles, health or metrics endpoints that dump configuration, and mock
authentication left registered when the environment is production or when an environment variable is merely absent;
security controls (CSRF, rate limits, signature checks, TLS verification, secure cookies) gated on an environment
check such as "not development" written so that an unset or misspelled value disables them; per-environment config
files where production lacks a hardening setting that staging has; feature flags that expose unfinished or
unauthenticated features and default to on; commented-out or `if False`-style guards around authentication or
validation, and TODOs promising to re-enable them.

**Confirm** by showing the production value of the setting (or that nothing sets it) and what an outside user can
reach or skip as a result.

**False positives:** debug tooling registered only inside a block that checks for an explicit development value;
endpoints bound to localhost or behind authentication in production; flags whose default is off and whose production
value is checked in the repository.

## Error messages and initialization output

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A02:2025; CWE-209, CWE-497, CWE-532.

**Look for** error handlers and API responses that return exception messages, stack traces, SQL or driver errors,
file paths, internal host names or dependency versions to the client; global handlers missing so the framework's
detailed error page is the fallback (check its production setting in this project); login and lookup errors that
differ between "no such user" and "wrong password"; startup and cold-start code that logs the full environment,
configuration objects or connection strings.

**Confirm** by naming the handler and the field that reaches the response or log, and what it reveals.

**False positives:** generic messages with a correlation ID while details go to server-side logs that hold no secrets;
validation errors that echo only the caller's own input.

## Fail-open error handling

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A10:2025; CWE-636, CWE-390, CWE-396, CWE-252, CWE-476.

**Look for** authorization, authentication, signature, quota or validation code whose `catch`/`except`/error branch
returns allow, calls `next()`, returns an empty error, or falls through to the protected action; broad catches that
swallow the failure of a security step (token verify, policy lookup, audit write) and continue; checks that call a
remote policy, license or feature-flag service and treat a timeout as "permitted"; unchecked return values from
functions that report failure by return code; comparisons written as "deny if X" where a missing, null or wrongly typed
X (an absent claim, a failed parse, optional chaining yielding undefined) skips the deny; null dereferences on external
data that crash a worker shared by other users.

**Confirm** by naming the failure the attacker can cause (malformed token, oversized input, unreachable dependency,
missing field) and showing that the code then proceeds as if the check passed.

**False positives:** catches that rethrow, return a 4xx/5xx or deny; "allow" written as "require X equals the expected
value", so a missing value fails; fallbacks that only affect non-security features.

## Insecure defaults and default credentials

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A02:2025 and A07:2025 Authentication Failures; CWE-1188, CWE-1392, CWE-1393, CWE-1327.

Hard-coded secrets in general are in secrets-and-crypto.md; this section is about defaults that apply when
configuration is missing.

**Look for** fallbacks such as `os.getenv("SECRET", "changeme")` or `process.env.KEY || "dev-key"` for signing keys,
admin passwords and API tokens, which silently run production with a known value if the variable is unset; seed or
migration code that creates an admin account with a fixed password and nothing that forces a change; services bound to
all interfaces by default; TLS verification, CORS restrictions or authentication turned off unless a setting enables
them; hard-coded `http://` URLs, internal IPs and hosts for services that carry credentials or sensitive data.

**Confirm** by showing the fallback is reachable in production (nothing fails at startup when the variable is missing)
and what the known value unlocks.

**False positives:** defaults in test or local-only config files; code that refuses to start without the variable;
seed accounts created only in development seeds.

## Shared state and resource lifetime

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-488, CWE-772, CWE-479.

Data races on balances and similar check-then-act bugs are in logic-and-concurrency.md.

**Look for** request- or user-specific data (current user, tenant, auth token, response buffers) stored in singletons,
module globals, class attributes or dependency-injection registrations with application scope, so one request can see
or overwrite another's; per-request connections, file handles or transactions not released on error paths, which an
attacker can exhaust by sending requests that fail; signal handlers that call non-reentrant functions (allocation,
locking, logging) or touch shared state.

**Confirm** by naming the shared object, the two requests that interleave, and what leaks or which pool runs out.

**False positives:** request-scoped containers, context-local storage designed for concurrency, resources released in
`finally`/`with`/`using`/`defer`; caches keyed by user or tenant that store no per-request secrets.
