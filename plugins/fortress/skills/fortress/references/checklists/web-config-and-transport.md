# Browser-facing configuration and transport

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A02:2025 Security Misconfiguration and A01:2025 Broken Access Control; CWE-942, CWE-352, CWE-614,
CWE-1004, CWE-1275, CWE-1021, CWE-524, CWE-525, CWE-598, CWE-319, CWE-829, CWE-353, CWE-312.

This file covers what the code and configuration *set*. Whether a header actually reaches the browser on a deployed
site depends on proxies and hosting; list that for dynamic testing rather than reporting it from code alone.

## Cross-origin resource sharing

Maps to CWE-942.

**Look for** CORS configuration (middleware options, framework settings, proxy config, handlers that set
`Access-Control-Allow-Origin` by hand) that reflects the request's `Origin` header back, or matches it with a regex or
substring that accepts attacker domains (`endsWith("example.com")` accepts `evilexample.com`; an unescaped `.`), or
allows the `null` origin, *together with* `Access-Control-Allow-Credentials: true`. Also look for allowlists that
include wildcard subdomains where any subdomain can host user content.

**Confirm** by naming the configuration, an origin it would accept, and an authenticated response (cookie or other
ambient credential) that origin could then read.

**False positives:** a fixed list of exact origins; `*` without credentials on public, unauthenticated data; APIs
authenticated only by a bearer token the browser does not attach automatically.

## Cross-site request forgery

Maps to CWE-352.

**Look for** state-changing endpoints authenticated by cookies (or HTTP auth) with no CSRF token, no Origin/Referer
check, and session cookies not restricted by `SameSite`; CSRF middleware that is disabled, exempts routes, or checks
only some methods while state changes happen on `GET`; endpoints that accept a form-encoded or `text/plain` body where
JSON is expected (a cross-site form can send these without a preflight); method override parameters or headers that
turn a `POST` into another method after the CSRF check.

Next.js Server Actions do not use CSRF tokens. They accept only `POST` and compare the request's `Origin` header with
`Host` (or `X-Forwarded-Host`), with extra origins allowed via `serverActions.allowedOrigins`. Requests without an
`Origin` header bypass this comparison, and Route Handlers get no built-in CSRF protection. Treat a Server Action as
CSRF-exposed when `allowedOrigins` uses wildcards, when a proxy lets clients set `X-Forwarded-Host`, when clients can
send requests without `Origin`, when an attacker holds a same-site foothold, or when session cookies are
`SameSite=None`. Review Route Handlers that change state like any other cookie-authenticated endpoint.

**Confirm** by naming the endpoint, the state change, the credential the browser attaches automatically, and the
missing or bypassable check.

**False positives:** synchronizer or double-submit tokens verified on every state-changing method; strict Origin
checks that reject a missing Origin; endpoints authenticated only by a header the browser does not add cross-site;
`SameSite=Lax` or `Strict` session cookies when no state change happens on `GET` and no same-site origin is
attacker-controlled.

## Cookies and browser storage

Maps to CWE-614, CWE-1004, CWE-1275, CWE-312.

**Look for** session or auth cookies set without `Secure`, without `HttpOnly` (when scripts don't need them), with
`SameSite=None` or no explicit `SameSite`, or with a `Domain` attribute broader than needed (shared with sibling
subdomains that host other apps or user content); sensitive cookies without the `__Host-` or `__Secure-` prefix where
a subdomain could plant a cookie of the same name; tokens, personal data or secrets written to `localStorage`,
`sessionStorage` or IndexedDB, where any XSS can read them and they survive logout.

**Confirm** by naming where the cookie is set (or the storage write) and the value it holds.

**False positives:** non-sensitive preference cookies; cookies that scripts must read by design and that carry no
authority; short-lived non-secret state in storage cleared on logout.

## Security headers and framing

Maps to CWE-1021, CWE-829, CWE-353.

**Look for** header configuration in code or server config: a Content-Security-Policy with `unsafe-inline` or
`unsafe-eval` for scripts, wildcard or broad host sources, `data:` in `script-src`, or missing `object-src`,
`base-uri` and `frame-ancestors`; pages with sensitive one-click actions that can be framed (no `frame-ancestors` and
no `X-Frame-Options` configured); HSTS configured with a very short `max-age` or not at all for an HTTPS-only app;
security header middleware applied only to HTML routes while API or file routes skip it (missing `nosniff` on user
files matters most); permissive `Permissions-Policy` or cross-origin opener/embedder settings only where the app
embeds third-party content. Also look for third-party scripts and stylesheets, and WebAssembly or other code modules,
loaded from external hosts without an integrity hash or other integrity check.

**Confirm** by quoting the configured value and naming the attack it permits (an injection the CSP would not stop, a
sensitive page that can be framed, a script whose host could change it).

**False positives:** a missing header with no attack that it would have stopped (report only when a concrete
injection, framing target or downgrade path exists); headers set by a proxy or platform whose configuration is in this
repository; nonce- or hash-based CSPs; first-party assets served from the app's own origin.

## Caching, referrers and transport

Maps to CWE-524, CWE-525, CWE-598, CWE-319.

**Look for** authenticated or per-user responses marked cacheable by a shared cache (`public`, long `max-age`, CDN
rules that cache by path only); responses built from request headers that are not part of the cache key
(`X-Forwarded-Host`, `X-Forwarded-Proto`, `Host` used to build absolute URLs, script tags or redirects) behind a cache;
cache rules that treat paths by extension, so `/account/settings.css` caches a private page; service workers that cache
authenticated responses or are registered from a script path a user can influence, or with a scope wider than needed;
tokens, reset codes or API keys passed in URLs (they leak through logs, history and the `Referer` header to
third-party resources, especially without a restrictive `Referrer-Policy`); hard-coded `http://` or `ws://` URLs for
APIs, forms, scripts or sockets in an HTTPS app; password reset or email links built from the request's `Host` header.

**Confirm** by naming the cache rule and the response it stores, or the URL and where it is sent.

**False positives:** `private`/`no-store` on personal responses; cache keys that include every header the response
varies on (`Vary` set correctly); absolute URLs built from configured base URLs; `http://` only for localhost in
development configuration.
