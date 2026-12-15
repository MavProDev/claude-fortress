import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)


def db():
    return sqlite3.connect("shop.db")


@app.get("/products")
def products():
    category = request.args.get("category", "all")
    sort = request.args.get("sort", "name")
    if sort not in ("name", "price"):
        sort = "name"
    conn = db()
    cursor = conn.cursor()
    query = "SELECT id, name, price FROM products WHERE category = '" + category + "' ORDER BY " + sort
    cursor.execute(query)
    return jsonify(cursor.fetchall())


@app.get("/products/<int:pid>")
def product(pid):
    cursor = db().cursor()
    cursor.execute("SELECT id, name, price FROM products WHERE id = ?", (pid,))
    return jsonify(cursor.fetchone())
