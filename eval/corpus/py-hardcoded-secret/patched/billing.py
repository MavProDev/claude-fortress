import os

import psycopg2
import requests

DB_DSN = os.environ["BILLING_DB_DSN"]
LEDGER_TOKEN = os.environ["LEDGER_TOKEN"]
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
