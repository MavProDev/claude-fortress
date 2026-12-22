class RedeemError(ValueError):
    pass


def redeem(conn, code: str, account_id: int) -> int:
    row = conn.execute("SELECT id, value_cents, redeemed_by FROM gift_cards WHERE code = ?", (code,)).fetchone()
    if row is None:
        raise RedeemError("unknown code")
    card_id, value, redeemed_by = row
    if redeemed_by is not None:
        raise RedeemError("already redeemed")
    conn.execute("UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?", (value, account_id))
    conn.execute("UPDATE gift_cards SET redeemed_by = ? WHERE id = ?", (account_id, card_id))
    conn.commit()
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
