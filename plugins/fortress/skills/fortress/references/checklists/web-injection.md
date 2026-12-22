# Injection and cross-site scripting

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A05:2025 Injection; CWE-89, CWE-943, CWE-78, CWE-88, CWE-95, CWE-1336, CWE-90, CWE-643, CWE-134, CWE-454,
CWE-113, CWE-93, CWE-117, CWE-79, CWE-80, CWE-1321, CWE-1236.

## Server-side interpreters

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-89, CWE-943, CWE-78, CWE-88, CWE-95, CWE-1336, CWE-90, CWE-643, CWE-134, CWE-454.

**Look for** untrusted data reaching an interpreter: SQL built by concatenation or format strings (including
`ORDER BY`, table and column names, which can't be bound as parameters), NoSQL query objects built from request
bodies (an object such as `{"$ne": null}` where a string was expected), shell commands (`shell=True`, `sh -c`, `exec`
with a string), argument lists where a value can start with `-`, `eval`/`Function`/`exec` on user text, user text
used *as* a template (compiled or rendered as template source, not passed in as a variable), LDAP filters and
distinguished names built from unescaped input (`*`, `(`, `)`, `\`, NUL), XPath/XQuery expressions built by string
concatenation, and user text used as a format string (Python `str.format`/`%` with a user-supplied format, which can
reach object attributes; C `printf`-family calls with a non-literal format; logging calls whose message, not
argument, is user text). Also look for child processes started with an environment built from request data (variables
such as library preload paths, interpreter options or `PATH` change what runs), and for configuration keys a client can
set that later select a command, module or file.

**Confirm** by tracing the value from its entry point to the sink, including values that are *stored* first and used
later (second-order injection: a profile field saved in one request and interpolated in another). Name the sink, the
value, and the character or structure that changes the query or command's meaning.

**False positives:** parameterized queries; identifiers checked against a fixed allowlist; argv-style process calls
with no shell and a `--` separator or a validated first character; values type-checked as strings before reaching a
NoSQL query; LDAP/XPath values passed through the library's escaping function for that exact context (filter vs DN) or
bound as variables; template source that is fixed and only data is user-supplied; constant format strings; child
process environments built from an allowlist of names.

## Response headers, logs and line-based protocols

Maps to CWE-113, CWE-93, CWE-117.

**Look for** user input written into response headers (`Location`, `Set-Cookie`, `Content-Disposition` file names,
custom headers), into SMTP headers or other CRLF-delimited protocols, and into log lines, without stripping `\r` and
`\n` (and, for logs, other control characters that forge entries or terminal escape sequences).

**Confirm** by naming the header or log call and showing that no layer between input and write rejects or encodes
line breaks. Check whether the HTTP library in use rejects CR/LF in header values (read its code or documentation for
the version pinned in this project) before reporting response splitting.

**False positives:** header values that pass through a setter that rejects control characters; structured (JSON)
logging that encodes each field; file names reduced to an allowlisted character set or encoded per the header's rules.

## Cross-site scripting and HTML injection

Maps to CWE-79, CWE-80.

**Look for** HTML built from user or model text: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
`dangerouslySetInnerHTML`, `v-html`, `|safe`, `mark_safe`, raw/unescaped template blocks, and templates where
auto-escaping was turned off. Check the *context*, not only the sink: values placed in an attribute without quotes, in
an event handler, in a `<script>` block or inline JSON (where `</script>` breaks out), in a URL attribute (`href`,
`src`, `action`, which accept `javascript:` and `data:` schemes), or in a `style` attribute or stylesheet (CSS
injection can restyle a page for phishing or leak attribute values through selector-driven requests). HTML escaping
does not make a value safe in a JavaScript, URL or CSS context. Also look for:
- markup injection where scripts are blocked but tags are not: injected forms, links, or an unclosed attribute or tag
  (`<img src='...`) that captures the rest of the page, including tokens, and sends it off-site (dangling markup);
- sanitizer output that is modified, re-parsed or re-serialized afterwards (string replacement after sanitizing, or
  sanitizing one string and inserting a different one), which allows mutation XSS;
- user-uploaded SVG or HTML served from the application's own origin with an active content type;
- DOM clobbering: security-relevant code that reads globals or `document.<name>` properties that an injected element
  with a matching `id` or `name` could define, typically where sanitized HTML still allows those attributes;
- client-side routing or fragments (`location.hash`, `postMessage` data without an origin check) feeding a sink.

**Confirm** by naming the source, the sink, its context, and the escaping (or lack of it) that applies between them.
For stored XSS, find where the value is written and every place it is rendered.

**False positives:** auto-escaping templates with the right escaping for the context (check that it is enabled in
this project's configuration); text set with `textContent` or equivalent; a sanitizer that runs on the server (or on
the final string inserted in the DOM) with an allowlist that excludes scripts, event handlers and dangerous URL
schemes; URLs checked against an allowlist of schemes after parsing; uploads served from a separate origin or with
`Content-Disposition: attachment` and a non-active content type; a Content-Security-Policy configured in code that
blocks inline script lowers severity but does not remove the injection.

## Prototype pollution

Maps to CWE-1321.

**Look for** JavaScript code that merges, clones, or sets nested properties from user-controlled keys: deep-merge
helpers, `obj[a][b] = value` with `a`/`b` from a request, query-string or form parsers that build nested objects, and
path-setting utilities fed with request paths. A key of `__proto__` or `constructor.prototype` writes to the shared
prototype, which can then switch on options elsewhere (for example an `isAdmin` or template option read from an object
that never set it).

**Confirm** by naming the merge or set call, showing that keys come from input without filtering, and naming a
property read elsewhere whose default the pollution would change.

**False positives:** objects created with a null prototype or `Map`; key filters that reject `__proto__`,
`constructor` and `prototype` at every level; schema validation that strips unknown keys before the merge; frozen
prototypes.

## Generated files and documents

Maps to CWE-1236.

**Look for** CSV or spreadsheet exports that write user-controlled cells starting with `=`, `+`, `-`, `@`, tab or
carriage return (formula injection when opened in a spreadsheet); HTML-to-PDF or image renderers fed user HTML (which
can run script, read local files via `file:` URLs or fetch internal URLs: see requests-and-redirects.md); and generated
PDFs or office documents that embed user-supplied scripts or links.

**Confirm** by naming the export or render call and the field that reaches it unescaped.

**False positives:** cells prefixed with a quote or otherwise neutralized; renderers that disable script and local or
network access (check their configured options); exports only of data the downloading user authored themselves.
