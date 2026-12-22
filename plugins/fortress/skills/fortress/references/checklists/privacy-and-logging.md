# Logging, audit trails and personal data

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A09:2025 Security Logging & Alerting Failures; API3:2023; CWE-532, CWE-117, CWE-778, CWE-359, CWE-212.

This file covers weaknesses visible in code. It does not decide whether a project meets a law or regulation; report
the code fact (what is logged, kept, sent or exposed) and leave compliance to the people who own it.

## Sensitive data in logs, errors and URLs

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A09:2025; CWE-532, CWE-209, CWE-598, CWE-215, CWE-489.

**Look for** log statements that write passwords, tokens, session IDs, API keys, card data, full request bodies or
headers, or personal fields (email, phone, address, health, government IDs); error handlers that return stack traces,
SQL, internal paths or config to clients; tokens, emails or other personal data placed in URL paths or query strings
(they end up in access logs, browser history and `Referer`); debug flags, verbose log levels, debug toolbars or
development error pages enabled in production config files or by default when an environment variable is unset.

**Confirm** by naming the log or response call and the sensitive field that reaches it, or the production config
value that turns debug on.

**False positives:** redaction filters or structured loggers with a deny-list applied to that logger (check it is
wired in); debug settings in files used only for local development or tests; IDs that are not personal or secret.

## Log injection and log handling

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A09:2025; CWE-117, CWE-150, CWE-770.

**Look for** user input written to text logs without escaping CR, LF or other control characters, so a caller can forge
entries; values concatenated into a hand-built JSON or key=value log line instead of passed as structured fields;
log viewers or admin pages that render log content as HTML; logged fields truncated so a caller can pad a value and
push the security-relevant part out; request-driven logging with no size cap per entry or rate limit (one request
can write megabytes), or file handlers with no rotation.

**Confirm** by naming the input, the log call, and the format that lets it break the line or field.

**False positives:** structured logging libraries that encode fields (check the formatter in use); input validated to
a safe character set before logging.

## Audit events for security actions

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A09:2025; CWE-778, CWE-223.

**Look for** security-relevant actions that write no audit record where the project audits comparable actions:
login success and failure, MFA and password changes, role and permission changes, admin actions, configuration
changes, data exports and deletions, API-key creation, impersonation, and actions taken by AI agents or tools on a
user's behalf (including which model configuration and prompt template produced them, and human overrides); audit
records missing the actor, target, time or outcome, or recording the actor from a request field instead of the
authenticated identity; audit tables or files that the application role can update or delete, or audit writes that
silently drop on error while the action proceeds.

**Confirm** by naming the action handler and showing that no audit call is made on its path, or the field that is
missing or attacker-controlled.

**False positives:** auditing done in shared middleware or database triggers that cover the route (read them);
actions with no security effect.

## Data minimization, retention and deletion

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to API3:2023; CWE-359, CWE-212, CWE-459, CWE-201.

**Look for** API responses that serialize whole user or record objects (hashes, internal flags, other users' contact
details) where the client uses a few fields; personal data collected by forms or SDKs and never used by the code;
account deletion that removes the main row but leaves related tables, uploaded files, search indexes, caches or
analytics copies; data the project's own configuration or comments say expires but that no job deletes, or
soft-deleted records kept and still queryable; data-export (access request) endpoints that take the subject from a
request parameter, skip re-authentication, or include other people's data (the other side of messages, shared
documents); "anonymized" exports that keep quasi-identifiers or replace emails and phone numbers with an unkeyed hash
that can be reversed by hashing candidate values.

**Confirm** by naming the response, deletion path, export endpoint or hashing call, and the personal data it exposes
or leaves behind.

**False positives:** response DTOs or serializers with explicit field lists; deletion cascades or cleanup jobs that
cover the related stores; keyed hashes (HMAC with a secret) or real aggregation.

## Tracking, third-party sharing and file metadata

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-359, CWE-201, CWE-1230.

**Look for** analytics, advertising or session-replay scripts initialized before the consent check the project itself
implements, consent flags that default to granted, and identifiers that persist after the user clears cookies
(fingerprinting, values stored in several browser stores and restored from each other); personal or sensitive
fields sent to third-party APIs, SDKs, error trackers or model providers beyond what the feature needs; analytics
events that carry raw user IDs, emails or free text where aggregates would do; uploaded images and documents stored
or served with their embedded metadata (location, device, author) intact.

**Confirm** by naming the script or SDK call and the data it receives, or the upload path that keeps metadata.

**False positives:** consent gating applied by a tag manager configured in the repo; scrubbing hooks on the error
tracker; metadata stripped on upload or on serving.
