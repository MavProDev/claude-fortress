# Logic, concurrency, input validation and resource handling

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A06:2025 Insecure Design and API4:2023 Unrestricted Resource Consumption; CWE-367, CWE-820, CWE-841,
CWE-190, CWE-197, CWE-193, CWE-839, CWE-1339, CWE-1287, CWE-476, CWE-235, CWE-180, CWE-178, CWE-176, CWE-158,
CWE-1333, CWE-770, CWE-674.

## Races and workflow order

Maps to CWE-367, CWE-820, CWE-841.

**Look for** check-then-act sequences on shared state (balance or stock checks followed by a separate update, coupon or
invite "used" flags read then written, file existence checks followed by use) that are not atomic or locked; shared
in-memory state mutated from concurrent requests or workers without synchronization; multi-step flows (checkout,
signup, password reset, approval) where a later step does not verify that earlier steps completed for *this* object,
so a client can skip, reorder or repeat a step; one-time actions with no idempotency key or unique constraint.

**Confirm** by naming the interleaving (two requests and the line each reaches) or the step that can be called
directly, and the state the server fails to check.

**False positives:** single conditional updates (`UPDATE ... WHERE balance >= x`), transactions with the right
isolation, row locks or unique constraints that make the second action fail; state machines enforced on the server
from stored state rather than from client-sent step numbers.

## Numbers and arithmetic

Maps to CWE-190, CWE-197, CWE-193, CWE-839, CWE-1339.

**Look for** integer narrowing or overflow on sizes and offsets before an allocation or bounds check (`count * size`,
`offset + length`); off-by-one bounds (`<=` against a length, inclusive ranges, empty input); quantities, prices,
amounts, indices or durations accepted without a minimum check, so a negative value reverses a transfer, refunds
instead of charges, or indexes from the end; zero where a divisor or page size is expected; money held in binary
floating point and compared for equality or rounded per item so totals drift; values parsed from strings with
functions that accept partial input (`parseInt("10abc")`), exponent notation, `NaN` or `Infinity`.

**Confirm** by naming the value, the arithmetic or comparison it reaches, and the result it produces (wrap, sign flip,
bypassed check).

**False positives:** explicit width checks before narrowing; checked or arbitrary-precision arithmetic; schemas that
enforce minimum and maximum; decimal or integer minor-unit types for money; values computed only from trusted
configuration.

## Types, missing values and duplicates

Maps to CWE-1287, CWE-476, CWE-235.

**Look for** comparisons using loose equality or implicit coercion on security decisions (`==` in JavaScript or PHP,
truthiness checks on a value that may be `0`, `""`, `"false"` or an empty list); handlers that assume a field is a
string but receive an array, object, number or boolean from JSON or a query parser; missing or `null` fields that skip
a check (`if (user.role && user.role !== "admin")`) or crash a handler in a way that fails open; duplicate parameters
(`?id=1&id=2`) where the validator reads one occurrence and the handler, another layer or a downstream service reads
another, or where duplicates become an array.

**Confirm** by naming the field, the unexpected type or value, and the branch it takes.

**False positives:** schema validation that enforces types and required fields before the handler runs; strict
equality; frameworks configured to reject or collapse duplicate parameters consistently (check the parser setting);
checks written to fail closed when a value is missing.

## Encoding, normalization and canonical forms

Maps to CWE-180, CWE-178, CWE-176, CWE-158.

**Look for** validation done before normalization (Unicode NFKC, case folding, URL decoding, path normalization), so
the normalized value escapes the check; values decoded twice; case-sensitive checks in front of case-insensitive
storage or routing (usernames, email addresses, file systems, route matching); allowlists compared on a different
form than the one used later; NUL bytes, control characters or newlines accepted in fields passed to C-backed APIs,
file paths or line-based formats; identifiers (usernames, domains, display names) that allow mixed scripts,
confusable characters or bidirectional control characters where users judge trust by appearance; text decoded with
one character set and validated or stored in another.

**Confirm** by naming the check, the transform that runs after it, and an input whose transformed form differs.

**False positives:** normalization and decoding performed once, before validation, with the result used downstream;
canonical identifiers (lower-cased, NFKC) stored and compared; NUL and control characters rejected at input.

## Dates, times and locales

**Look for** expiry, rate-limit windows or scheduling computed in local time or from naive timestamps (DST shifts can
repeat or skip an hour); token or session expiry compared across services with different clocks or time zones;
locale-dependent parsing or case conversion of security-relevant strings (numbers with `,` decimal separators, the
Turkish dotted/dotless `i` in lower/upper-casing of identifiers).

**Confirm** by naming the comparison and the time or locale condition that makes it wrong.

**False positives:** UTC timestamps throughout; locale-independent case mapping and parsing for identifiers.

## Resource limits

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP API4:2023; CWE-770, CWE-674, CWE-1333.

**Look for** regular expressions with nested or overlapping quantifiers applied to attacker-controlled input with no
length bound; request bodies, uploads, multipart parts, JSON arrays and strings with no configured size limit (or a
limit set on one parser but not another, or raised far above need); parsers that recurse on nesting depth with no
depth limit; unbounded loops or allocations driven by request data (a `count` or `limit` parameter used directly);
connection, worker or queue pools that grow without bound per client.

**Confirm** by naming the input, the missing or oversized limit (read the server, proxy and parser configuration in
the repository), and what grows with it. Whether a limit is reached in practice is a runtime question: note it for
dynamic testing.

**False positives:** bounded input length that makes backtracking cheap, or a linear-time regex engine; size and depth
limits configured on every parser in the request path; limits enforced by a proxy whose configuration is in this
repository.
