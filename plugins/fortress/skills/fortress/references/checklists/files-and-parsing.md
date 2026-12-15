# Files, archives and parsers

<!-- fortress-lint: allow std-id -- family pointers; the mapper picks the most specific child and standards.py checks it -->
Maps to OWASP A01:2025 Broken Access Control and A08:2025 Software or Data Integrity Failures; CWE-22, CWE-23, CWE-59, CWE-434, CWE-409, CWE-611, CWE-502.

**Look for** paths joined from user input; prefix checks done with `startsWith` on strings (which accept sibling
directories such as `/data/app-secrets` for root `/data/app`) instead of resolved-path containment; archive entries
written without checking that the resolved target stays inside the destination (zip slip), and without size or count
limits; uploads stored under user-chosen names or served with their declared type; XML parsers with DTDs or external
entities enabled; deserializers (`pickle`, Java serialization, YAML full loaders, polymorphic JSON) fed with data a
client can influence, even when "signed" with a key that is weak or exposed.

**Confirm** by naming the input, the join or parse call, and the missing or bypassable check.

**False positives:** `realpath`/`commonpath` (or `Path.resolve` plus `is_relative_to`) containment checks; parsers with
DTDs disabled; safe loaders; tar extraction with a filter that rejects links and absolute paths (path safety only:
size limits are a separate issue).
