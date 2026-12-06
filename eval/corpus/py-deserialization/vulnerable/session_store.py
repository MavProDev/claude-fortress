import base64
import hashlib
import hmac
import json
import os
import pickle

from flask import Flask, request, make_response

app = Flask(__name__)
SECRET = os.environ["SESSION_SECRET"].encode()


def load_cart(cookie: str):
    return pickle.loads(base64.b64decode(cookie))


def save_cart(cart) -> str:
    return base64.b64encode(pickle.dumps(cart)).decode()


def verify_prefs(blob: str):
    body, _, sig = blob.rpartition(".")
    expected = hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return {}
    return json.loads(base64.b64decode(body))


@app.get("/cart")
def cart():
    cart = load_cart(request.cookies.get("cart", save_cart([])))
    prefs = verify_prefs(request.cookies.get("prefs", ""))
    return {"items": cart, "prefs": prefs}


@app.post("/cart/<item>")
def add(item):
    cart = load_cart(request.cookies.get("cart", save_cart([])))
    cart.append(item)
    resp = make_response({"items": cart})
    resp.set_cookie("cart", save_cart(cart), httponly=True, secure=True)
    return resp
