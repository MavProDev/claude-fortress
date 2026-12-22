# Files, archives and parsers

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A01:2025 Broken Access Control and A08:2025 Software or Data Integrity Failures; CWE-22, CWE-23, CWE-59,
CWE-434, CWE-409, CWE-611, CWE-502.

## Paths, archives and uploads

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A01:2025; CWE-23, CWE-36, CWE-59, CWE-434, CWE-409, CWE-646.

**Look for** paths joined from user input; prefix checks done with `startsWith` on strings (which accept sibling
directories such as `/data/app-secrets` for root `/data/app`) instead of resolved-path containment; archive entries
written without checking that the resolved target stays inside the destination (zip slip), and without size or count
limits; uploads stored under user-chosen names or served with their declared type; file type decided by extension or
declared MIME type while a different component parses the content (a polyglot that passes an image check but is
served or processed as HTML, SVG, PDF or an archive); a type sniffed from magic bytes in one place and from the
extension in another.

**Confirm** by naming the input, the join or parse call, and the missing or bypassable check; for type confusion,
name the check and the component that later interprets the file differently.

**False positives:** `realpath`/`commonpath` (or `Path.resolve` plus `is_relative_to`) containment checks; tar
extraction with a filter that rejects links and absolute paths (path safety only: size limits are a separate issue);
uploads re-encoded (images decoded and re-written) and served from a separate origin with `Content-Disposition:
attachment` and a fixed content type.

## XML, XSLT, SOAP and YAML parsers

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A05:2025, A08:2025; CWE-611, CWE-776, CWE-91, CWE-409.

**Look for** XML parsers with DTDs, external entities or parameter entities enabled, or with no limit on entity
expansion, applied to uploads, SOAP or XML-RPC bodies, SAML messages, office documents or feeds; parser settings
that differ between the validating and the consuming parse; XSLT stylesheets that a user can supply or select, run by
a processor with extension functions, script blocks, `document()` or includes enabled; SOAP or XML request bodies
built by string concatenation, so a value can close an element and inject another; YAML loaders fed untrusted input
with no limit on alias expansion or document size (anchor/alias bombs).

**Confirm** by naming the parser call, the configuration that leaves the feature on (read it in this project; don't
assume the library default), and the input that reaches it.

**False positives:** parsers with DTDs disabled or a secure-processing mode set in this code; stylesheets loaded only
from the application's own files; XML built with a DOM or writer API that escapes values; YAML read only from the
repository's own configuration files.

## Deserialization of untrusted data

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A08:2025; CWE-502, CWE-470.

**Look for** native object deserializers fed with data a client can influence (request bodies, cookies, hidden form
fields, message queues, cache entries an attacker can write, uploaded files): Java `ObjectInputStream` without a
class allowlist filter, or `XMLDecoder`; .NET `BinaryFormatter`, `NetDataContractSerializer`, `SoapFormatter`,
`LosFormatter`, or JSON/XML serializers configured to read the type name from the payload; Python `pickle`,
`marshal`, `shelve`, and file loaders whose format is pickle (model checkpoints, cached objects); Ruby `Marshal.load`
and YAML or JSON loaders in a mode that builds arbitrary objects; PHP `unserialize` on user data; JavaScript
serializers that revive functions or class instances named in the data (they end in `eval` or a constructor lookup);
YAML full or unsafe loaders in any language; template engines or expression languages that rebuild objects from the
template data; polymorphic JSON where a `@class`, `$type` or similar field selects the class; data that is "signed"
with a key that is weak, hard-coded or exposed.

**Confirm** by naming the input, the deserialize call, and that no type allowlist or safe mode applies on that path;
a gadget chain is not needed to report the finding, but name any class the payload could instantiate if one is
visible.

**False positives:** safe loaders and data-only formats (plain JSON into dicts or declared DTOs, `yaml.safe_load`-style
calls); a strict allowlist filter on accepted classes; payloads authenticated with a strong, secret, rotated key before
deserializing; data that only the server itself writes to storage that clients cannot reach.

## Type confusion between parsers and validators

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A08:2025; CWE-843, CWE-1287, CWE-1288.

**Look for** a value validated in one parsed form and used in another: JSON with duplicate keys where the validator
and the consumer (or a proxy and a backend) take different occurrences; large integers that lose precision in one
language and not another (IDs or amounts beyond the safe float range); a string expected but an array, object, number
or boolean accepted (`?id[]=1`, `{"amount": "1e9"}`, `true` for a password); schema or GraphQL validation that
coerces types while the business logic reads the raw input, or custom scalars that accept any type; protobuf or
other schema-versioned messages where a field number was reused or its type changed, so old and new code read the
same bytes differently; unknown fields passed through to another service unchecked; MessagePack/CBOR extension types
mapped to objects; missing fields that decode to a zero value that means "unlimited" or "allowed".

**Confirm** by naming the field, the form the check sees, the form the use sees, and the input that passes one and
changes the other.

**False positives:** a single parse whose typed result is both validated and used; strict schemas that reject unknown
fields and wrong types (check the setting in this project); reserved field numbers for removed protobuf fields;
explicit presence checks for optional fields.
