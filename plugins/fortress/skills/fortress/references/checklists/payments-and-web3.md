# Payments, credits and on-chain code

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP API6:2023 Unrestricted Access to Sensitive Business Flows and A06:2025 Insecure Design; CWE-472,
CWE-837, CWE-1339, CWE-347, CWE-294, CWE-1265, CWE-807.

Generic check-then-act races are in [logic-and-concurrency.md](logic-and-concurrency.md); this file covers the money-
and asset-specific forms.

## Amounts, prices and currency

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to API6:2023; CWE-472, CWE-1284, CWE-1339, CWE-681, CWE-191.

**Look for** prices, totals, fees, discounts, tax, shipping, currency or exchange rates taken from the request (hidden
fields, cart JSON, mobile payloads) instead of recomputed on the server from the catalog; quantities and amounts not
checked for negative, zero, fractional or huge values before they are multiplied or subtracted; money held in binary
floating point, or rounded at each step so many small operations drift in the caller's favour; fees or minimums
computed on one currency and charged in another; conversion where the rate or the source and target currency is
caller-chosen; the amount charged at the provider differing from the amount recorded or used to grant goods.

**Confirm** by naming the field the caller controls and the line that charges or credits with it, or the arithmetic
that rounds or wraps in the caller's favour.

**False positives:** the client value used only for display while the server recomputes; integer minor units or a
decimal type with explicit rounding rules; amounts validated against the order before capture.

## Payment state, idempotency and double spend

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to API6:2023; CWE-837, CWE-367, CWE-841.

**Look for** balance, credit, voucher or stock checks followed by a separate debit with no row lock, conditional update
or unique constraint, so two concurrent requests both pass; payment or transfer endpoints with no idempotency key, or
keys that are global rather than per user, not tied to the request body, or stored only after the side effect;
orders fulfilled, access granted or credits issued on the client's return from the payment page, on authorization
rather than capture, or before the provider confirms; multi-step flows (reserve, pay, confirm) whose later steps do
not check that earlier ones completed for the same order and amount, or that leave goods delivered when a later step
fails; missing transactions around paired ledger writes so a failure leaves money on one side only.

**Confirm** by naming the read and the write that can interleave, or the state transition reachable without the
payment step it should depend on.

**False positives:** single conditional updates (`UPDATE ... SET balance = balance - x WHERE balance >= x`), unique
constraints on the operation ID, serializable transactions, or a queue that processes one account at a time.

## Webhooks and provider callbacks

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to API6:2023; CWE-347, CWE-294, CWE-306.

**Look for** payment webhooks that do not verify the provider's signature, verify it over a re-serialized body
instead of the raw bytes, skip it when a header is absent, or use a secret committed to the repo; no timestamp
tolerance or event-ID de-duplication, so an old event can be replayed; handlers that trust the amount, currency,
customer or order ID in the event without fetching or matching the provider's object; events for another account or
environment (test vs live) accepted; status pages that poll a flag the webhook sets while another path sets it too.

**Confirm** by naming the webhook route and the missing or bypassable verification step, or the event field trusted
without a match against the order.

**False positives:** the provider SDK's verification helper called on the raw body with the endpoint secret from
configuration; handlers that only enqueue the event ID and re-fetch it from the provider.

## Refunds, credits, coupons and subscriptions

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to API6:2023; CWE-837, CWE-841, CWE-1284.

**Look for** refunds that do not cap the cumulative refunded amount at the captured amount, allow refunds on unpaid or
already-refunded orders, or send the refund to a method or account other than the original; coupon and promo checks
that miss per-user or global usage limits, expiry, stacking rules, minimum basket after discount, or negative
discount values; gift card and store-credit codes that are short or sequential, balances changed with read-then-write,
or credit that can be transferred to itself; plan downgrades, cancellations and failed renewals that do not remove
premium entitlements, trials restartable by a new account or by toggling plan; client-selected payment method or
processor path that reaches a flow with fewer checks (manual invoice, "pay later", a fallback provider).

**Confirm** by naming the limit or state check that is missing and the sequence of calls that yields value without
payment.

**False positives:** limits enforced by unique constraints or by the payment provider for this account (check the
call); entitlements derived from the provider's subscription status on each request.

## Payouts and card data

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A04:2025; CWE-306, CWE-312, CWE-532.

**Look for** payout, withdrawal, bank-account or wallet-address changes made without re-authentication or a delay and
notification, or taken from a request field on the payout call itself; full card numbers, CVV or magnetic-stripe data
stored, logged, sent to analytics, or passed through the backend when a hosted field or tokenization flow exists.

**Confirm** by naming the destination field and where it is set, or the line that stores or logs card data.

**False positives:** documented provider test card numbers; last four digits and expiry only; tokens from the
provider in place of card data.

## Smart contracts: authority, state and arithmetic

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-283, CWE-1265, CWE-190, CWE-191, CWE-454, CWE-1287.

**Look for** privileged functions or program instructions (mint, pause, upgrade, set fee, set oracle, withdraw from
treasury) with no owner, role or signer check, or checking `tx.origin`-style transaction origin instead of the direct
caller; programs that take accounts as inputs without checking their owner program, type tag, signer flag, or that a
derived address was computed from the expected seeds and canonical bump (so a look-alike account is accepted);
external calls, token transfers or callbacks (receive hooks) made before state is updated, with no reentrancy guard,
including view functions read by other contracts mid-update; arithmetic in blocks or operations that skip overflow
checks (check whether this project's compiler or language settings check arithmetic); upgradeable proxies whose
initializer is public and callable twice or by anyone, whose implementation can be initialized directly, whose
storage layout changes between versions, or whose upgrade function lacks access control; token implementations that
deviate from the interface they claim (missing return values, fee-on-transfer or rebasing balances the protocol
assumes are fixed); metadata URIs or token attributes that anyone, or a single key, can change after minting.

**Confirm** by naming the function, the missing check, and the call an unprivileged account makes to reach it, or the
external call and the state written after it.

**False positives:** modifiers or account constraints that enforce the check (read them); checks-effects-interactions
order with state written first; initializers guarded by a one-time flag set in the constructor of the implementation.

## Signatures, oracles and cross-chain messages

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to CWE-347, CWE-294, CWE-807, CWE-341.

**Look for** signed messages, permits and meta-transactions without a nonce, expiry, chain ID and contract address in
the signed data (replay across calls, chains or deployments); signature recovery that accepts the zero address as a
signer or does not reject malleable `s` values when signatures are used as unique IDs; unlimited token approvals
requested by default; bridge and cross-chain handlers that do not verify the source chain, source contract and
message proof, or do not mark messages as processed; prices read from a single pool's spot reserves or an oracle with
no staleness, bounds or deviation check, so one transaction (with a flash loan) can move it; governance votes counted
from current balances rather than a past snapshot, or proposals executable without a timelock; swaps and liquidity
calls with no caller-set minimum output and deadline (front-running and sandwiching); randomness or deadlines taken
from block timestamp, block hash or slot.

**Confirm** by naming the signed fields, the oracle read, or the message check, and the transaction sequence that
abuses it.

**False positives:** typed structured signing with domain separation and nonces; time-weighted or multi-source
oracles with staleness checks; commit-reveal or verifiable randomness; timestamps used only at coarse granularity.
