# Outbound requests and redirects

<!-- fortress-lint: allow std-id -- family pointers; the mapper picks the most specific child and standards.py checks it -->
Maps to OWASP API7:2023 Server Side Request Forgery (the Top 10:2025 list has no separate SSRF entry); CWE-918, CWE-601.

**Look for** servers fetching URLs that a client supplies or influences (previews, webhooks, importers, image
proxies); allowlists or IP checks done on a URL parsed by a different library than the one that makes the request
(parser differentials such as `\`, `@`, and encoded characters in the authority); checks that resolve a host once and
connect again later (DNS rebinding); followed redirects; redirect targets taken from a `next`/`returnTo` parameter and
validated with string checks that miss protocol-relative forms (`//host`, `/\host`, dot segments that normalize to
them).

**Confirm** by naming the parameter, the check, and an input that passes the check but reaches an internal address or
an off-site redirect.

**False positives:** the request uses the same parsed result that was checked, all resolved addresses are checked,
redirects are off; redirects only to fixed paths or to an allowlist of full origins.
