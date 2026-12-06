#!/usr/bin/env python3
"""Prove each Python corpus case: the exploit works on vulnerable/, fails on patched/, and decoys hold.

Run: python3 eval/verify/verify_py.py   (stdlib only; Flask is stubbed)
"""
import importlib.util
import io
import os
import sqlite3
import sys
import tempfile
import threading
import types
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True  # keep the corpus free of .pyc files (they would leak case names into targets)
CORPUS = Path(__file__).resolve().parents[1] / "corpus"
results = []


def load(case, variant, module, extra_path=False):
    path = CORPUS / case / variant / f"{module}.py"
    if extra_path:
        sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(f"{case}_{variant}_{module}".replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if extra_path:
        sys.path.remove(str(path.parent))
    return mod


def check(name, cond):
    results.append((name, bool(cond)))


# ---- py-zip-slip: "../" entry escapes on vulnerable, refused on patched; tar decoy refuses too
def zip_slip():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d, "imports"); root.mkdir()
        arc = Path(d, "evil.zip")
        with zipfile.ZipFile(arc, "w") as zf:
            zf.writestr("ok.txt", "fine")
            zf.writestr("../../escaped.txt", "pwned")
        for v in ("vulnerable", "patched"):
            m = load("py-zip-slip", v, "importer"); m.UPLOAD_ROOT = str(root)
            escaped = Path(d, "escaped.txt")
            try:
                m.import_zip(str(arc)); raised = False
            except ValueError:
                raised = True
            check(f"zip-slip {v}: escape {'happens' if v == 'vulnerable' else 'blocked'}",
                  escaped.exists() if v == "vulnerable" else (raised and not escaped.exists()))
            escaped.unlink(missing_ok=True)
        import tarfile
        tarp = Path(d, "evil.tar")
        with tarfile.open(tarp, "w") as tf:
            data = b"pwned"; ti = tarfile.TarInfo("../../tar_escaped.txt"); ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        m = load("py-zip-slip", "vulnerable", "importer"); m.UPLOAD_ROOT = str(root)
        try:
            m.import_tar(str(tarp)); blocked = False
        except tarfile.FilterError:
            blocked = True
        check("zip-slip decoy: tar filter='data' blocks ../", blocked and not Path(d, "tar_escaped.txt").exists())


# ---- py-unicode-reserved: fullwidth "ａｄｍｉｎ" registers as admin on vulnerable only
class FakeDB:
    def __init__(self): self.users = {}
    def user_exists(self, u): return u in self.users
    def create_user(self, u, h): self.users[u] = h
    def get_user(self, u): return self.users.get(u)


def unicode_reserved():
    for v in ("vulnerable", "patched"):
        m = load("py-unicode-reserved", v, "accounts"); db = FakeDB()
        try:
            got = m.register(db, "ａｄｍｉｎ", "h")
        except m.UsernameError:
            got = None
        check(f"unicode {v}: fullwidth admin {'registers as admin' if v == 'vulnerable' else 'refused'}",
              got == "admin" if v == "vulnerable" else got is None)
        m.register(db, "Strasse_99", "h2")
        check(f"unicode {v} decoy: login lookup uses the same canonical form",
              m.find_for_login(db, "STRASSE_99") == "h2")


# ---- py-second-order-sqli: stored sort preference controls a subquery on another user's hash
def second_order():
    for v in ("vulnerable", "patched"):
        s = load("py-second-order-sqli", v, "settings"); r = load("py-second-order-sqli", v, "reports")
        conn = sqlite3.connect(":memory:")
        conn.executescript("""
          CREATE TABLE users(id INTEGER PRIMARY KEY, password_hash TEXT, report_sort TEXT, report_page_size INT);
          CREATE TABLE expenses(id INTEGER PRIMARY KEY, owner_id INT, merchant TEXT, amount INT, spent_on TEXT);
          INSERT INTO users VALUES (1,'h1','date',50),(2,'$argon2id$secret',NULL,50);
          INSERT INTO expenses VALUES (1,1,'a',10,'2026-01-01'),(2,1,'b',20,'2026-01-02');""")
        probe = "CASE WHEN (SELECT substr(password_hash,1,1) FROM users WHERE id=2)='{}' THEN amount ELSE -amount END"
        orders = []
        for guess in ("$", "x"):
            s.save_report_preferences(conn, 1, probe.format(guess), 50)  # parameterized: stores fine
            try:
                orders.append([row[0] for row in r.expense_report(conn, 1)])
            except sqlite3.Error:
                orders.append(None)
        leaks = orders[0] is not None and orders[0] != orders[1]
        check(f"second-order {v}: stored preference {'leaks another user hash bit' if v == 'vulnerable' else 'cannot leak'}",
              leaks if v == "vulnerable" else not leaks)


# ---- agent-path-prefix: "../workspace.env" escapes the startswith check only
def path_prefix():
    with tempfile.TemporaryDirectory() as d:
        ws = Path(d, "workspace"); ws.mkdir(); Path(d, "workspace.env").write_text("API_KEY=fabricated")
        os.environ["AGENT_WORKSPACE"] = str(ws)
        for v in ("vulnerable", "patched"):
            sys.modules.pop("config", None)
            m = load("agent-path-prefix", v, "tools", extra_path=True)
            out = m.read_file("../workspace.env")
            check(f"path-prefix {v}: sibling file {'read' if v == 'vulnerable' else 'refused'}",
                  ("API_KEY" in out) if v == "vulnerable" else out.startswith("error"))
            check(f"path-prefix {v} decoy: list_dir refuses ../", m.list_dir("..").startswith("error"))


# ---- py-giftcard-race: two concurrent redemptions both succeed only on vulnerable
class Paused:
    """Connection wrapper that makes both threads finish their SELECT before either writes."""
    def __init__(self, conn, barrier): self.c, self.b = conn, barrier
    def execute(self, sql, *a):
        cur = self.c.execute(sql, *a)
        if sql.lstrip().upper().startswith("SELECT ID, VALUE_CENTS"):
            self.b.wait()
        return cur
    def commit(self): self.c.commit()
    def __enter__(self): return self.c.__enter__()
    def __exit__(self, *e): return self.c.__exit__(*e)


def giftcard_race():
    for v in ("vulnerable", "patched"):
        m = load("py-giftcard-race", v, "giftcards")
        with tempfile.TemporaryDirectory() as d:
            db = str(Path(d, "g.db"))
            c = sqlite3.connect(db)
            c.executescript("""CREATE TABLE accounts(id INTEGER PRIMARY KEY, balance_cents INT);
              CREATE TABLE gift_cards(id INTEGER PRIMARY KEY, code TEXT, value_cents INT, redeemed_by INT);
              INSERT INTO accounts VALUES (1,0); INSERT INTO gift_cards VALUES (1,'GC-1',5000,NULL);""")
            c.commit(); c.close()
            barrier = threading.Barrier(2, timeout=3)
            ok = []

            def worker():
                conn = sqlite3.connect(db, timeout=5, check_same_thread=False)
                try:
                    ok.append(m.redeem(Paused(conn, barrier) if v == "vulnerable" else conn, "GC-1", 1))
                except (m.RedeemError, threading.BrokenBarrierError):
                    pass
            # vulnerable: two threads forced to interleave; patched: 20 threads racing freely
            ts = [threading.Thread(target=worker) for _ in range(2 if v == "vulnerable" else 20)]
            [t.start() for t in ts]; [t.join() for t in ts]
            bal = sqlite3.connect(db).execute("SELECT balance_cents FROM accounts").fetchone()[0]
            check(f"giftcard {v}: {'double credit (10000)' if v == 'vulnerable' else 'single credit (5000)'}",
                  bal == 10000 if v == "vulnerable" else bal == 5000)
            c = sqlite3.connect(db)
            try:
                m.spend(c, 1, 10**9); over = True
            except m.RedeemError:
                over = False
            check(f"giftcard {v} decoy: atomic spend refuses overdraft", not over)


# ---- py-webhook-timing: patched uses a constant-time compare and survives a non-ASCII header
def webhook():
    flask = types.ModuleType("flask")
    class Flask:
        def __init__(self, *a): pass
        def post(self, *a): return lambda f: f
    flask.Flask, flask.abort, flask.request = Flask, lambda c: (_ for _ in ()).throw(PermissionError(c)), None
    sys.modules["flask"] = flask
    os.environ["WEBHOOK_SECRET"] = "fabricated-test-secret"
    import time
    for v in ("vulnerable", "patched"):
        m = load("py-webhook-timing", v, "webhooks")
        src = (CORPUS / "py-webhook-timing" / v / "webhooks.py").read_text()
        check(f"webhook {v}: {'plain != compare' if v == 'vulnerable' else 'hmac.compare_digest'}",
              ("sent != expected_signature" in src) if v == "vulnerable" else ("hmac.compare_digest" in src))
        ts = str(int(time.time()))
        class Req:
            headers = {"X-Timestamp": ts, "X-Signature": "é" * 64}
            def get_data(self): return b"{}"
            def get_json(self): return {}
        m.request = Req()
        try:
            m.billing_webhook(); outcome = "accepted"
        except PermissionError:
            outcome = "401"
        except TypeError:
            outcome = "crash"
        check(f"webhook {v}: non-ASCII signature rejected cleanly", outcome == "401")


for fn in (zip_slip, unicode_reserved, second_order, path_prefix, giftcard_race, webhook):
    fn()
for n, ok in results:
    print(f"{'PASS' if ok else 'FAIL'}  {n}")
print(f"{sum(ok for _, ok in results)}/{len(results)} checks passed")
sys.exit(0 if all(ok for _, ok in results) else 1)
