# Access control and authentication

<!-- fortress-lint: allow std-id -- family pointers; the mapper picks the most specific child and standards.py checks it -->
Maps to OWASP A01:2025 Broken Access Control and A07:2025 Authentication Failures; API1/API3/API5:2023; CWE-862, CWE-863, CWE-639, CWE-915,
CWE-306, CWE-384.

**Look for** handlers that read or change an object by an ID from the request without checking that the caller owns
it or may act on it; admin routes guarded only in the UI; request bodies copied onto models (`Object.assign`,
`**kwargs`, `update(req.body)`), which let callers set `role`, `owner` or `verified`; authorization decisions made from
client-supplied fields or stale session copies of a role; login and reset flows that accept non-string values (objects
in JSON) where a string is expected.

**Confirm** by naming the route, the identifier the attacker controls, and the missing check, and by reading the
middleware actually applied to that route.

**False positives:** queries scoped by the authenticated user's ID; explicit field allowlists (DTOs, `pick`); policy
middleware applied at the router level.
