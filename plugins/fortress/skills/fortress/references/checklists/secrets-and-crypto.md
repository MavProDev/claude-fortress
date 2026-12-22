# Secrets, cryptography and integrity checks

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A04:2025 Cryptographic Failures and A07:2025 Authentication Failures; CWE-259, CWE-321, CWE-327,
CWE-328, CWE-347, CWE-208, CWE-338, CWE-295.

## Secrets and key material

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A04:2025, A07:2025; CWE-259, CWE-321, CWE-1394, CWE-312.

**Look for** credentials, API keys and private keys committed in source or config (not test values documented as
public); placeholder or example secrets that reach production code paths (`changeme`, `your-secret-here`, `secret`,
an all-zero key), especially as a fallback such as `process.env.JWT_SECRET || 'dev-secret'` or a config default that
is used when the variable is unset; keys or tokens shipped to the client (front-end bundles, mobile apps, public
config endpoints); session tokens, refresh tokens or personal data kept in `localStorage`/`sessionStorage`, in
plaintext files, or in cookies readable by script; private keys stored as plaintext files or environment values when
the project already has a key store for them; one key used for several purposes (encryption and signing, several
tenants, staging and production); signing keys, API keys or tokens issued with no expiry and no code path that can
rotate or revoke them.

**Confirm** by showing the secret's use (what it unlocks), that the fallback or placeholder is reachable in a
production configuration, or the place where the stored value can be read by script or another tenant.

**False positives:** documented public test values (payment test card numbers, example keys in docs); placeholders in
`.env.example`, fixtures or tests that the app refuses to start with (check for a startup guard); publishable keys
meant for clients (check the provider's key type in the project's own config); non-sensitive UI state in browser
storage; short-lived tokens with a working refresh and revocation path.

## Algorithms, modes, keys and randomness

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A04:2025; CWE-327, CWE-328, CWE-916, CWE-759, CWE-760, CWE-323, CWE-329, CWE-338, CWE-337, CWE-649.

**Look for** broken or weak primitives in a security role: MD5 or SHA-1 for signatures, integrity, password storage or
identity of attacker-supplied content (where a collision lets one object stand in for another); DES, 3DES, RC4,
Blowfish; ECB mode; RSA or finite-field DH keys shorter than 2048 bits (NIST SP 800-131A Rev. 2); RSA encryption
without OAEP; hashes truncated to a few bytes for tokens or IDs. Password hashing with a fast hash, a missing or constant salt, or a cost far below
what the project's own policy sets. Keys taken directly from a password or a plain hash instead of a KDF; one KDF
output split or reused for encryption and MAC without separate context/info labels; derived keys shorter than the
cipher needs. A fixed, counter-reset or reused nonce/IV (a constant IV, an IV derived from the key, a random nonce
too short for the number of messages under one key, a counter that restarts on process start); CBC or CTR encryption
with no MAC, or a MAC checked after decryption and padding removal with different errors for each failure (a padding
oracle). Tokens, reset codes, session IDs, nonces or salts from a non-cryptographic generator (`Math.random`,
`random.random`, `rand()`, `java.util.Random`) or a CSPRNG seeded with time, PID or a constant. Algorithm names,
OIDs or key sizes hard-coded at many call sites with no algorithm tag stored beside ciphertext, hashes or signatures,
so a weak choice cannot be migrated without breaking stored data (report as hardening unless the algorithm is also
weak).

**Confirm** by naming the primitive, the value it protects, and what an attacker gains: a forged signature, a cracked
password store, a recovered plaintext, or a predicted token.

**False positives:** fast hashes for non-security purposes such as cache keys, ETags or de-duplication of a user's
own data; MD5/SHA-1 required by an external protocol and not relied on for security; random IVs of full block size
for CBC with encrypt-then-MAC; AEAD with a counter nonce that is persisted; `Math.random` for UI jitter or sampling;
legacy hashes that are upgraded on next login.

## Signatures, tokens and verification

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A04:2025, A07:2025; CWE-347, CWE-208, CWE-385, CWE-390.

**Look for** JWT or signature verification that accepts `alg: none`, trusts the algorithm or key ID from the token,
lets an HMAC secret double as an RSA public key, or skips verification on some path (a decode-only call, a debug
flag); verify functions stubbed or left as TODO (`return true`, `pass`, an empty check) in security paths;
exceptions from verification caught and logged but treated as success (fail-open); verifiers that skip a step (not
binding public inputs or context to a proof, not checking that a point is on the curve, accepting several encodings
of one signature where uniqueness matters); HMAC, token, password or API-key comparison with `==`, `equals` or an
early-exit loop instead of a constant-time comparison; secret-dependent branches or table lookups inside hand-written
crypto code.

**Confirm** by showing the verification path that can be bypassed or the forged input it accepts; for timing, show
that the compared value is a secret the attacker can guess byte by byte.

**False positives:** constant-time helpers (`hmac.compare_digest`, `crypto.timingSafeEqual`, `MessageDigest.isEqual`);
comparisons of public values; comparing hashes of both inputs; vetted library crypto rather than hand-written code;
catch blocks that reject the input.

## TLS and certificate validation

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A04:2025; CWE-295, CWE-297, CWE-757, CWE-319.

**Look for** certificate verification turned off (`verify=False`, `InsecureSkipVerify: true`,
`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, trust-all trust managers, `CURLOPT_SSL_VERIFYPEER`
off) or hostname checking disabled; a custom verify callback that returns success on error; pinning code that falls
back to accepting the connection on a pin mismatch, or a single hard-coded pin with no backup pin or update path;
TLS settings in code or config that allow SSL or TLS versions below 1.2, null, export or RC4 cipher suites; clients
that retry over plaintext or a weaker protocol after a TLS failure; secrets or tokens sent over `http://` or
unencrypted internal protocols.

**Confirm** by naming the client or server, the setting, and the traffic it carries; check whether the code runs in
production or only behind a dev-only flag.

**False positives:** verification disabled only in tests or behind a flag that production config cannot set; local
loopback or Unix-socket connections; TLS terminated by a proxy whose own config (if in the repo) is strict.
