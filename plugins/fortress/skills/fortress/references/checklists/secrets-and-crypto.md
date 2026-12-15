# Secrets, cryptography and integrity checks

<!-- fortress-lint: allow std-id -- family pointers; the mapper picks the most specific child and standards.py checks it -->
Maps to OWASP A04:2025 Cryptographic Failures and A07:2025 Authentication Failures; CWE-798, CWE-321, CWE-327, CWE-328, CWE-347, CWE-208,
CWE-338.

**Look for** credentials, API keys and private keys committed in source or config (not test values documented as
public); JWT or signature verification that accepts `alg: none`, trusts the algorithm from the token, or skips
verification on some path; HMAC or token comparison with `==` instead of a constant-time comparison; random values for
tokens from non-cryptographic generators; password hashing without a slow KDF.

**Confirm** by showing the secret's use (what it unlocks) or the verification path that can be bypassed.

**False positives:** documented public test values (payment test card numbers, example keys in docs); fast hashes used
for non-security purposes such as cache keys or de-duplication.
