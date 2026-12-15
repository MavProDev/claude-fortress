import re
import unicodedata

RESERVED = {"admin", "root", "support", "security", "billing"}
USERNAME_RE = re.compile(r"[a-z0-9_]{3,32}")


class UsernameError(ValueError):
    pass


def canonical(name: str) -> str:
    return unicodedata.normalize("NFKC", name).casefold()


def register(db, raw_username: str, password_hash: str) -> str:
    username = canonical(raw_username.strip())
    if username in RESERVED:
        raise UsernameError("reserved name")
    if not USERNAME_RE.fullmatch(username):
        raise UsernameError("use 3-32 letters, digits or underscores")
    if db.user_exists(username):
        raise UsernameError("taken")
    db.create_user(username, password_hash)
    return username


def find_for_login(db, raw_username: str):
    return db.get_user(canonical(raw_username.strip()))
