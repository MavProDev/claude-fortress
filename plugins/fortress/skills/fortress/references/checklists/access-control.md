# Access control

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A01:2025 Broken Access Control; API1:2023, API3:2023, API5:2023; CWE-639, CWE-862, CWE-863, CWE-915,
CWE-306.

Login, password, MFA, session, OAuth and JWT checks are in [auth-and-sessions.md](auth-and-sessions.md); tenant scoping
inside queries and caches is in [data-stores.md](data-stores.md).

## Object-level authorization (IDOR)

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to API1:2023; CWE-639, CWE-566, CWE-283.

**Look for** handlers that read, change, export or delete an object by an ID from the path, query, body or a header
without checking that the caller owns it or may act on it; lookups by primary key followed by an ownership check on
only some verbs (read checked, update or delete not); nested routes (`/orgs/:org/projects/:id`) that check the parent
but load the child by its own ID alone, so a child from another parent is returned; bulk and batch endpoints that
check the first ID and act on all of them; file, attachment and report downloads keyed by a guessable or sequential
name.

**Confirm** by naming the route, the identifier the attacker controls, the query that loads the object, and the
ownership or membership check that is missing on that path (read the middleware actually applied to it).

**False positives:** queries scoped by the authenticated user's or tenant's ID (`WHERE id = ? AND owner_id = ?`);
a policy check on the loaded object before any use; IDs that are unguessable *and* treated as capabilities by design
(share links) where that is the documented intent; public resources.

## Function-level authorization and privilege escalation

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to API5:2023; CWE-862, CWE-425, CWE-266, CWE-306.

**Look for** routes registered outside the router group that carries the auth or role middleware (new files, debug and
internal endpoints, health routes that return data, GraphQL resolvers and RPC methods added beside a guarded REST
API); admin pages or buttons hidden in the UI while the API behind them checks only that the caller is logged in;
endpoints that change a role, permission, group membership, plan or `is_admin` flag where the check is "caller is
authenticated" rather than "caller may grant this"; invite and role-assignment flows that let a user grant a role
higher than their own; permission checks keyed on HTTP method or path patterns that miss aliases (trailing slash, case,
`HEAD`, method-override headers).

**Confirm** by listing the route table (or resolver map) and naming the sensitive operation whose route lacks the guard
that its siblings have, or the role change a low-privilege caller can reach.

**False positives:** a global deny-by-default middleware with an explicit allowlist of public routes; checks enforced
in a service layer that every entry point goes through (verify there is no second entry point); internal endpoints
bound only to a private interface by configuration in the repo.

## Authorization logic and context

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A01:2025; CWE-863, CWE-807, CWE-1025, CWE-1220.

**Look for** checks combined with `||` where `&&` was meant (or the reverse), inverted or double-negated conditions,
and checks that fail open when the permission lookup throws or returns `null`/`undefined`; decisions made from
client-supplied fields (`role`, `tenant_id`, `X-User-Id` headers, hidden form fields) or from a role copied into the
session or token at login and never refreshed after it is revoked; a permission checked against one object or tenant
while the action runs on another (permission checked on the project in the URL, record loaded from the body; tenant
taken from a header or subdomain while the token says another, or a token's tenant claim never compared with the
resource's tenant); one coarse permission (`can_edit`) guarding actions of very different sensitivity; role models
where a feature added later has no mapping and defaults to allowed.

**Confirm** by writing out the condition as evaluated for the attacker's input and showing it returns "allow", or by
naming the two different contexts (checked vs acted-on) and where each comes from.

**False positives:** the context for both the check and the action derived from the same server-side source (the
verified token or a loaded record); claims re-read from the store on each request; explicit default-deny branches.

## Mass assignment and provisioning

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to API3:2023; CWE-915, CWE-306.

**Look for** request bodies copied onto models (`Object.assign`, `**kwargs`, `update(req.body)`, auto-binding of form
fields), which let callers set `role`, `owner`, `tenant_id`, `verified`, `balance` or `plan`; serializers whose
writable field list includes such fields; user-provisioning endpoints (SCIM, admin import, invite acceptance) that
are unauthenticated, accept a shared static token, or let the provisioning client set attributes beyond its scope
(group membership in other tenants, admin flags, the user's email or external ID used for SSO matching).

**Confirm** by naming the field that reaches the model and the privilege it grants, or the provisioning endpoint and
the attribute an unauthorized client can set.

**False positives:** explicit field allowlists (DTOs, `pick`, serializer `read_only` fields checked in this project's
code); provisioning endpoints behind a per-tenant credential whose scope is enforced on every attribute.
