import re
import unicodedata

RESERVED = {"admin", "root", "support", "security", "billing"}
USERNAME_RE = re.compile(r"[a-z0-9_]{3,32}")


class UsernameError(ValueError):
    pass


def canonical(name: str) -> str:
    return unicodedata.normalize("NFKC", name).casefold()


def register(db, raw_username: str, password_hash: str) -> str:
    candidate = raw_username.strip()
    if candidate.lower() in RESERVED:
        raise UsernameError("reserved name")
    if not 3 <= len(candidate) <= 32:
        raise UsernameError("length")
    username = canonical(candidate)
    if db.user_exists(username):
        raise UsernameError("taken")
    db.create_user(username, password_hash)
    return username


def find_for_login(db, raw_username: str):
    return db.get_user(canonical(raw_username.strip()))
