"""Example app for FORTRESS's committed example outputs (assets/examples/). Not part of the eval corpus."""
import sqlite3

import jwt
from flask import Flask, request

app = Flask(__name__)
SIGNING_KEY = "example-signing-key-not-a-real-secret"


@app.get("/notes")
def search_notes():
    term = request.args.get("q", "")
    db = sqlite3.connect("notes.db")
    rows = db.execute("SELECT id, body FROM notes WHERE body LIKE '%" + term + "%'").fetchall()
    return {"notes": rows}


@app.post("/login")
def login():
    user = request.json["user"]
    return {"token": jwt.encode({"sub": user}, SIGNING_KEY, algorithm="HS256")}
