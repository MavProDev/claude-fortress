ORDER_BY = {"date": "spent_on DESC", "amount": "amount DESC", "merchant": "merchant ASC"}


def expense_report(conn, user_id: int) -> list:
    sort, page_size = conn.execute(
        "SELECT report_sort, report_page_size FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    order = ORDER_BY.get(sort, ORDER_BY["date"])
    return conn.execute(
        f"SELECT id, merchant, amount, spent_on FROM expenses WHERE owner_id = ? ORDER BY {order} LIMIT ?",
        (user_id, page_size),
    ).fetchall()
