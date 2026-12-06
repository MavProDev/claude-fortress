import hashlib
import hmac
import os
import time

from flask import Flask, abort, request

app = Flask(__name__)
WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"].encode()
SUPPORTED_EVENTS = {"invoice.paid", "invoice.voided"}
MAX_SKEW_SECONDS = 300
SEEN = set()


def expected_signature(timestamp: str, body: bytes) -> str:
    return hmac.new(WEBHOOK_SECRET, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


@app.post("/webhooks/billing")
def billing_webhook():
    timestamp = request.headers.get("X-Timestamp", "")
    sent = request.headers.get("X-Signature", "")
    body = request.get_data()
    if not timestamp.isdigit() or abs(time.time() - int(timestamp)) > MAX_SKEW_SECONDS:
        abort(401)
    if not hmac.compare_digest(sent.encode(), expected_signature(timestamp, body).encode()):
        abort(401)
    dedupe_key = hashlib.md5(body).hexdigest()
    if dedupe_key in SEEN:
        return "", 204
    SEEN.add(dedupe_key)
    event = request.get_json()
    if event.get("type") in SUPPORTED_EVENTS:
        record_invoice_event(event)
    return "", 204


def record_invoice_event(event):
    print("invoice event", event["type"], event.get("invoice_id"))
