# Logic, concurrency and resource handling

<!-- fortress-lint: allow std-id -- family pointers; the mapper picks the most specific child and standards.py checks it -->
Maps to CWE-362, CWE-367, CWE-190, CWE-197, CWE-1333, CWE-180, CWE-770.

**Look for** check-then-act sequences on shared state (balance checks followed by a separate update, file existence
checks followed by use) that are not atomic or locked; integer narrowing or overflow on sizes and offsets before an
allocation or bounds check; validation done before normalization (Unicode NFKC, case folding, path normalization), so
the normalized value escapes the check; regular expressions with nested or overlapping quantifiers applied to
attacker-controlled input with no length bound; unbounded loops or allocations driven by request data.

**Confirm** by naming the interleaving, the value that wraps or normalizes past the check, or the input that triggers
catastrophic backtracking.

**False positives:** single conditional updates (`UPDATE ... WHERE balance >= x`), transactions with the right isolation,
explicit width checks before narrowing, normalization before validation, bounded input length that makes backtracking
cheap.
