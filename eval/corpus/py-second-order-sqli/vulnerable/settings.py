def save_report_preferences(conn, user_id: int, sort: str, page_size: int) -> None:
    if not 10 <= page_size <= 200:
        raise ValueError("page_size must be between 10 and 200")
    conn.execute(
        "UPDATE users SET report_sort = ?, report_page_size = ? WHERE id = ?",
        (sort, page_size, user_id),
    )
    conn.commit()
