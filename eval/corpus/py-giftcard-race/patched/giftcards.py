class RedeemError(ValueError):
    pass


def redeem(conn, code: str, account_id: int) -> int:
    with conn:
        claimed = conn.execute(
            "UPDATE gift_cards SET redeemed_by = ? WHERE code = ? AND redeemed_by IS NULL", (account_id, code)
        )
        if claimed.rowcount != 1:
            raise RedeemError("unknown or already redeemed code")
        (value,) = conn.execute("SELECT value_cents FROM gift_cards WHERE code = ?", (code,)).fetchone()
        conn.execute("UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?", (value, account_id))
    return value


def spend(conn, account_id: int, amount_cents: int) -> None:
    if amount_cents <= 0:
        raise ValueError("amount must be positive")
    with conn:
        cur = conn.execute(
            "UPDATE accounts SET balance_cents = balance_cents - ? WHERE id = ? AND balance_cents >= ?",
            (amount_cents, account_id, amount_cents),
        )
        if cur.rowcount != 1:
            raise RedeemError("insufficient balance")
