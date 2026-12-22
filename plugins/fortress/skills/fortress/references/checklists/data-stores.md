# Databases, caches and queues

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A01:2025 Broken Access Control and A02:2025 Security Misconfiguration; API8:2023; CWE-639, CWE-202,
CWE-524, CWE-250, CWE-1327, CWE-312, CWE-530.

Injection into SQL, NoSQL and ORM raw queries is in [web-injection.md](web-injection.md); check-then-act races on rows
are in [logic-and-concurrency.md](logic-and-concurrency.md); deserializing cached objects is in
[files-and-parsing.md](files-and-parsing.md).

## Tenant and row-level scoping

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A01:2025, API1:2023; CWE-639, CWE-566, CWE-1220.

**Look for** multi-tenant models where most queries add `tenant_id` but some do not (search, export, reports, admin
lists, background jobs, aggregate counts); a shared base query or default scope that one code path bypasses (raw SQL,
`unscoped`, a second repository); row-level security policies defined in migrations but not enabled on every table,
or the application connecting as a role that bypasses them; tenant taken from request input when building the scope;
per-tenant schemas or databases chosen by a name from the request without matching it to the caller.

**Confirm** by naming the query and the tenant predicate it lacks, or the role or path that skips the row policy.

**False positives:** tables that are global by design (plans, feature flags); scopes enforced by a single repository
layer with no other entry point; row policies enabled and forced for the application's role.

## Query shape taken from the request

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to API4:2023; CWE-202, CWE-770, CWE-772.

**Look for** filter, sort, include or expand keys passed from the request into ORM filter builders without an
allowlist, so a caller can filter or sort on related fields (`owner__password_hash__startswith`, `include: {secrets}`)
and learn values one character at a time or load relations they should not see; page sizes, limits and `IN` lists
without an upper bound; leading-wildcard or regex search on large tables driven by user input; database connections,
cursors or transactions opened on a path that does not release them on error, and pools with no size or timeout.

**Confirm** by naming the request key that reaches the filter or include, and the field it exposes, or the path that
leaks a connection.

**False positives:** filter keys checked against a fixed allowlist of columns; capped limits; connections managed by a
context manager, `finally` or pool wrapper.

## Caches and queues

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A02:2025; CWE-524, CWE-1327, CWE-306, CWE-319.

**Look for** cache keys built without the user, tenant, role or locale that the cached value depends on, so one
user's response is served to another; keys built from raw request strings that a caller can make collide with
another entry or with an internal key namespace; shared HTTP or CDN cache rules that cache authenticated responses;
Redis, Memcached, message brokers or search engines in compose files, manifests or config bound to all interfaces or
published ports with no password or TLS; queue consumers that act on messages without checking who produced them
when the queue is reachable from less trusted components.

**Confirm** by naming the cache key and the attribute it omits, or the service definition and its exposed port and
missing auth setting.

**False positives:** caches holding only public data; services on an internal network with no published ports;
message payloads signed or produced only by trusted services on a private broker.

## Database privileges, features and migrations

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A02:2025; CWE-250, CWE-266, CWE-1188.

**Look for** the application connecting as a superuser, database owner or the default administrative account;
migrations or init scripts that grant broad rights to public or to the app role, enable extensions or features that
reach the filesystem, run programs, schedule jobs, send mail or open connections to other databases (check what each
enabled feature can do), or create links to other databases with stored credentials; functions or stored procedures
that run with their definer's rights and build dynamic SQL or take a table name from arguments; migrations that drop
constraints, disable row policies, seed default admin users with fixed passwords, or delete or rewrite data without a
reversible path where the data is security-relevant (audit tables, permissions).

**Confirm** by naming the connection role or the migration statement and the capability it gives the application or
an attacker who reaches the database through it.

**False positives:** privileged roles used only by migration tooling, not at runtime; definer-rights functions with a
fixed search path and no dynamic SQL; local development seeds clearly excluded from deployment.

## Connection security, encryption at rest and backups

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A04:2025; CWE-319, CWE-295, CWE-312, CWE-530, CWE-552.

**Look for** database and cache connection strings that disable TLS or certificate verification for remote hosts;
passwords, tokens, national IDs, health or financial fields stored in plain columns where the project encrypts other
fields of the same class; SQL dumps, database files, fixtures copied from production, or backup archives committed to
the repository or written under a web root; backup scripts and jobs that write to world-readable paths or public
buckets, or skip encryption the rest of the project uses.

**Confirm** by naming the file, the column, or the setting, and what an attacker who reads it gets.

**False positives:** connections to localhost or a sidecar over a socket; synthetic fixture data; columns encrypted
at the storage layer by configuration in the repo.
