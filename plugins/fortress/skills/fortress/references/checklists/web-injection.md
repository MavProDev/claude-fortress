# Injection and cross-site scripting

<!-- fortress-lint: allow std-id -- family pointers; the mapper picks the most specific child and standards.py checks it -->
Maps to OWASP A05:2025 Injection; CWE-89, CWE-943, CWE-78, CWE-88, CWE-94, CWE-1336, CWE-79.

**Look for** untrusted data reaching an interpreter: SQL built by concatenation or format strings (including
`ORDER BY`, table and column names, which can't be bound as parameters), NoSQL query objects built from request
bodies, shell commands (`shell=True`, `sh -c`, `exec` with a string), argument lists where a value can start with `-`,
`eval`/`Function`/template rendering of user text, and HTML built from user or model text
(`innerHTML`, `dangerouslySetInnerHTML`, `|safe`, unescaped template blocks).

**Confirm** by tracing the value from its entry point to the sink, including values that are *stored* first and used
later (second-order injection: a profile field saved in one request and interpolated in another).

**False positives:** parameterized queries; identifiers checked against a fixed allowlist; argv-style process calls
with no shell and a `--` separator or a validated first character; auto-escaping templates; a sanitizer that runs on
the server as well as the client.
