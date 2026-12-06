import hashlib
import os
import re
import subprocess
import sqlite3

import yaml

SAFE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
TABLES = {"users", "teams"}


def file_history(repo_root: str, rel_path: str) -> str:
    full = os.path.realpath(os.path.join(repo_root, rel_path))
    if not full.startswith(os.path.realpath(repo_root) + os.sep):
        raise ValueError("path outside repo")
    out = subprocess.run(["git", "-C", repo_root, "log", "--oneline", "--", full],
                         capture_output=True, text=True, check=True)
    return out.stdout


def count_rows(conn: sqlite3.Connection, table: str) -> int:
    if table not in TABLES:
        raise ValueError("unknown table")
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def cache_key(name: str) -> str:
    if not SAFE_NAME.match(name):
        raise ValueError("bad name")
    return hashlib.md5(name.encode(), usedforsecurity=False).hexdigest()
