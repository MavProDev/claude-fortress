import os

import psycopg2
import requests

DB_DSN = "postgresql://billing_svc:Wint3r-Ledger-8841@db.internal:5432/billing"
LEDGER_TOKEN = "lgr_9f2c71d4be0a4e3f8d6b5a1c0e7f3a92"
TEST_CARD = "4242424242424242"


def connect():
    return psycopg2.connect(DB_DSN)


def post_entry(entry: dict):
    return requests.post(
        "https://ledger.internal/v1/entries",
        json=entry,
        headers={"Authorization": f"Bearer {LEDGER_TOKEN}"},
        timeout=10,
    )


def webhook_secret() -> str:
    return os.environ["WEBHOOK_SECRET"]
