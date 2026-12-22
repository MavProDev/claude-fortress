# Outbound requests and redirects

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP API7:2023 Server Side Request Forgery (the Top 10:2025 list has no separate SSRF entry) and API10:2023
Unsafe Consumption of APIs; CWE-918, CWE-601, CWE-295.

## Server-side request forgery

Maps to OWASP API7:2023; CWE-918.

**Look for** servers fetching URLs that a client supplies or influences (link previews, webhooks and callback URLs,
importers, image proxies, avatar-by-URL, HTML-to-PDF and screenshot renderers that load sub-resources, XML or SVG
processors that fetch external references); allowlists or IP checks done on a URL parsed by a different library than
the one that makes the request (parser differentials such as `\`, `@`, and encoded characters in the authority); IP
checks that miss alternative forms (decimal or octal integers, IPv6-mapped IPv4, `0.0.0.0`, link-local metadata
addresses); checks that resolve a host once and connect again later (DNS rebinding); followed redirects; and URL
schemes other than `http`/`https` left enabled (`file:`, `gopher:`, `ftp:`). Webhooks registered once and fired later
are still SSRF: check the URL at registration *and* at delivery.

**Confirm** by naming the parameter, the check, and an input that passes the check but reaches an internal address.

**False positives:** the request uses the same parsed result that was checked; all resolved addresses are checked and
the connection is pinned to them; redirects are off or each hop is re-checked; outbound traffic goes through an
egress proxy whose allowlist is in this repository's configuration.

## Open redirects

Maps to CWE-601.

**Look for** redirect targets taken from a `next`/`returnTo`/`redirect_uri`/`continue` parameter, a header, or a stored
value, and validated with string checks (`startsWith("/")`, `includes(domain)`, a suffix match without a leading dot)
that miss protocol-relative forms (`//host`, `/\host`, dot segments that normalize to them), userinfo (`trusted@evil`),
encoded slashes, or a different scheme. Redirects from login, logout and OAuth flows matter most, since they can carry
tokens or codes to the target.

**Confirm** by naming the parameter, the check, and an input that passes the check but sends the browser off-site.

**False positives:** redirects only to fixed paths or route names; targets parsed and compared against an allowlist of
full origins; relative paths rebuilt from parsed components rather than passed through.

## Consuming other services

Maps to OWASP API10:2023; CWE-295.

**Look for** outbound HTTP or gRPC clients with certificate or hostname verification turned off (a `verify=False`,
`rejectUnauthorized: false`, `InsecureSkipVerify`, trust-all trust manager, or an environment flag that does the same
outside tests); data from a third-party or partner API trusted as if it came from the application's own code (used in
queries, shell commands, HTML, file paths or redirects without the validation applied to user input); clients that
follow redirects from a third party to arbitrary hosts while sending credentials; and calls with no timeout or response
size limit.

**Confirm** by naming the client call, the disabled check or the trusted field, and the sink it reaches.

**False positives:** verification disabled only in test code or behind a flag that production configuration in this
repository sets to off; responses validated against a schema before use; credentials sent only to a fixed host with
redirects disabled.
