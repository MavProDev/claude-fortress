# Authentication, sessions and tokens

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A07:2025 Authentication Failures; API2:2023; CWE-916, CWE-307, CWE-640, CWE-308, CWE-288, CWE-384,
CWE-347, CWE-601, CWE-352.

Algorithm confusion (`alg: none`, algorithm taken from the token) and constant-time comparison are in
[secrets-and-crypto.md](secrets-and-crypto.md); response-timing and rate-limit checks need a running system
(see dynamic.md).

## Login and password storage

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A07:2025; CWE-256, CWE-257, CWE-916, CWE-759, CWE-521, CWE-307, CWE-204, CWE-1287.

**Look for** passwords stored in plaintext, encrypted (recoverable), encoded, or hashed with a fast unsalted hash
instead of a slow password KDF with a per-user salt and a work factor set in this project's code or config; login and
reset handlers that accept non-string values (objects or arrays in JSON) where a string is expected; minimum length
or strength rules enforced only in the client, or on registration but not on password change, reset or admin-set
paths; login, registration and reset handlers that return different messages, status codes or redirects for "no
such user" and "wrong password", or skip the hash on the no-such-user branch; login endpoints with no attempt
counter, throttle or lockout in code or in middleware config.

**Confirm** by naming the storage call and the hash or encryption used, the input type the handler accepts, or the two
branches that respond differently.

**False positives:** password hashing delegated to an identity provider; legacy hashes upgraded on next login with a
slow KDF; uniform responses with a dummy hash on the unknown-user branch; throttling configured in a gateway or WAF
that the repo itself configures.

## Password reset, magic links and registration

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A07:2025; CWE-640, CWE-620, CWE-598, CWE-341, CWE-294.

**Look for** reset or magic-link URLs built from the request's `Host` or `X-Forwarded-Host` header instead of a
configured base URL (so the emailed link points at the attacker); tokens from a non-cryptographic generator, derived
from user ID, email or time, or short enough to guess; tokens that are not single-use, never expire, survive a
password change, or are stored in plaintext so a database read gives working links; tokens sent in query strings to
pages that load third-party resources (leaks through `Referer`); reset endpoints that take the account from a body
field instead of from the token; password or email change without the current password or a fresh login;
registration that trusts an email address before it is verified (auto-joining an organization by email domain,
linking to an existing SSO identity, granting invites addressed to that email).

**Confirm** by naming where the link's host comes from, how the token is generated, stored and invalidated, or the
privilege granted to an unverified email.

**False positives:** base URL from configuration; tokens from a CSPRNG stored hashed, single-use and short-lived;
`Referrer-Policy` set on the landing page; verification required before the email is used for any trust decision.

## MFA and step-up

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A07:2025; CWE-308, CWE-288, CWE-304, CWE-307.

**Look for** a full session issued after the password step, with MFA enforced only by a front-end redirect; API,
mobile, legacy or token-exchange login paths that skip the second factor; an "MFA pending" flag in a client-controlled
cookie or token; OTP and backup-code checks with no attempt limit, codes that stay valid after use, or backup codes
stored in plaintext; disabling MFA, changing the MFA phone or email, or adding a weaker factor without re-verifying an
existing factor; "remember this device" tokens that are predictable or not bound to the user.

**Confirm** by naming the login path that reaches an authenticated session without the factor check, or the factor
management action that lacks re-verification.

**False positives:** MFA enforced in a shared middleware on every session-issuing path; partial sessions that the
server refuses for everything but the factor endpoints.

## SSO, SAML and WebAuthn

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A07:2025; CWE-347, CWE-288, CWE-290, CWE-294.

**Look for** SAML handling that verifies a signature on one element but reads the user from another (any assertion,
the first one, or one found by an unanchored XPath), accepts unsigned assertions, skips audience, recipient,
destination or `NotOnOrAfter` checks, or does not record assertion IDs to reject replays; accounts matched on an
attribute the identity provider lets users edit (display name, unverified email); organizations that require SSO but
still accept password, magic-link or API-token login for their users; WebAuthn verification that does not compare the
challenge with the one issued for this session, skips origin or relying-party ID checks, ignores the signature
counter, or accepts a credential ID registered to another user.

**Confirm** by naming the signature-checked element and the element actually used, the skipped check, or the
alternate login path open to an SSO-only organization.

**False positives:** a maintained SAML or WebAuthn library called with the expected audience, origin and challenge
(check the call's arguments in this project); SSO enforcement applied in the shared login service.

## Sessions and cookies

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A07:2025; CWE-384, CWE-614, CWE-1004, CWE-1275, CWE-319, CWE-565.

**Look for** session IDs kept across login or privilege change instead of regenerated (fixation), or accepted from a
URL parameter; session or auth cookies set without `Secure`, `HttpOnly` or a deliberate `SameSite` value; access or
refresh tokens stored in `localStorage`, `sessionStorage` or non-`HttpOnly` cookies where any script on the origin can
read them; no idle or absolute timeout enforced on the server (expiry only in the client); logout, password change,
MFA reset and account disable that do not invalidate other sessions and refresh tokens; auth endpoints, token
redirects or callback URLs configured with `http://`; cookies trusted for identity or role without a signature check.

**Confirm** by naming the cookie-setting call and its flags, the login handler that keeps the old session, or the
credential change that leaves existing sessions valid.

**False positives:** session regenerated by framework configuration that this project enables (check it); short-lived
in-memory access tokens with refresh in an `HttpOnly` cookie; local development configs not used in deployment.

## OAuth and OIDC flows

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A07:2025; CWE-601, CWE-352, CWE-347, CWE-294.

**Look for** authorization servers that match `redirect_uri` by prefix, substring, regex or host suffix instead of
exact registered values, or that ignore it at the token endpoint; clients that omit `state` (or `nonce` for OIDC), use
a constant or predictable value, or never compare it on callback; public clients without PKCE, servers that accept
`plain` or let a client skip PKCE when it was used at authorization; authorization codes that are reusable or not
bound to the client and redirect URI; refresh tokens that are not rotated, or whose reuse does not revoke the family;
ID tokens accepted without checking issuer, audience, expiry and signature against keys from a configured issuer;
discovery documents or JWKS fetched from an issuer URL taken from the request or token; device-code flows whose codes
are not single-use, never expire, or are not bound to the polling client.

**Confirm** by naming the comparison on `redirect_uri`, `state` or the PKCE verifier, or the token field that is
never checked.

**False positives:** exact-match redirect allowlists from configuration; a maintained client library configured with
the issuer and client ID (check the configuration in this project); confidential server-side clients where PKCE is
optional by design and `state` is checked.

## JWT validation

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A07:2025; CWE-347, CWE-1394, CWE-829, CWE-89.

**Look for** decode calls that skip verification (`decode` instead of `verify`, `verify=False`, verification only on
some routes); keys chosen by the token's `kid` and used in a file path, SQL query or command, or fetched from a `jku`
or `x5u` URL or embedded `jwk` that the token supplies; HMAC secrets that are short, default, copied from examples, or
shared across environments; missing or unchecked `exp`, `nbf`, `iss` and `aud`, or very long lifetimes with no
revocation path; tokens from one service or tenant accepted by another because audience is not checked; encrypted
tokens (JWE) decrypted with the key-management algorithm taken from the header without an allowlist.

**Confirm** by naming the verify call and the option or header field that weakens it, or the secret's source.

**False positives:** a fixed algorithm and a key from configuration or a JWKS URL pinned in configuration; `kid`
looked up in a fixed map; claims checked by library options passed in this project's call.
