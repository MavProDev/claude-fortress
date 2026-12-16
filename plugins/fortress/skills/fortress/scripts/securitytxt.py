#!/usr/bin/env python3
"""security.txt (RFC 9116) suggestions and checks (PR6).

  python3 securitytxt.py check --repo .                 # check every security.txt in the repository
  python3 securitytxt.py generate --contact URI [--contact URI ...] --policy URI --canonical URI
                                  [--preferred-languages en] [--expires-days 180] [--out FILE]

Rules, from RFC 9116 (rfc-editor.org/rfc/rfc9116, checked 2026-12-06; audit/evidence/A4 §F2):
- Contact: "MUST always be present"; a web URI "MUST begin with 'https://'".
- Expires: "MUST always be present and MUST NOT appear more than once"; RFC 3339 date-time; "RECOMMENDED"
  to be less than a year in the future. A past Expires means the file is stale.
- Preferred-Languages: "MUST NOT appear more than once". Encryption: a URI ("Keys MUST NOT appear in this field").
- Location: "organizations MUST place the 'security.txt' file under the '/.well-known/' path".
`generate` writes a suggestion for the user to review, never into the repository on its own.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "vendor", ".fortress"}
FIELD_RE = re.compile(r"^([A-Za-z0-9-]+):\s*(.*?)\s*$")


def _parse_time(v: str):
    try:
        t = datetime.fromisoformat(v.strip().replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None  # RFC 3339 requires an offset


def check_text(text: str, now: datetime | None = None) -> dict:
    """Return {"errors": [...], "warnings": [...], "fields": {name: [values]}}."""
    now = now or datetime.now(timezone.utc)
    fields, errs, warns = {}, [], []
    in_sig = False
    for n, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if ln.startswith("-----BEGIN PGP SIGNATURE"):
            in_sig = True
        if in_sig or not ln or ln.startswith("#") or ln.startswith("-----"):
            continue
        m = FIELD_RE.match(ln)
        if not m:
            warns.append(f"line {n}: not a 'Field: value' line")
            continue
        fields.setdefault(m.group(1).lower(), []).append(m.group(2))
    contacts = fields.get("contact", [])
    if not contacts:
        errs.append("Contact is missing (RFC 9116: MUST always be present)")
    for c in contacts:
        if c.lower().startswith("http:"):
            errs.append(f"Contact {c!r}: a web URI MUST begin with https://")
    exp = fields.get("expires", [])
    if not exp:
        errs.append("Expires is missing (RFC 9116: MUST always be present)")
    elif len(exp) > 1:
        errs.append("Expires appears more than once (RFC 9116: MUST NOT)")
    else:
        t = _parse_time(exp[0])
        if t is None:
            errs.append(f"Expires {exp[0]!r} is not an RFC 3339 date-time with an offset")
        elif t <= now:
            errs.append(f"Expires {exp[0]} has passed: the file is stale")
        elif t - now > timedelta(days=366):
            warns.append(f"Expires {exp[0]} is more than a year away (RFC 9116 recommends less)")
    if len(fields.get("preferred-languages", [])) > 1:
        errs.append("Preferred-Languages appears more than once (RFC 9116: MUST NOT)")
    for e in fields.get("encryption", []):
        if "BEGIN PGP" in e or not re.match(r"^[a-z][a-z0-9+.-]*:", e, re.I):
            errs.append(f"Encryption {e[:40]!r} must be a URI to the key, never the key itself")
    return {"errors": errs, "warnings": warns, "fields": fields}


def check_repo(repo: Path, now: datetime | None = None) -> list:
    out = []
    for p in sorted(Path(repo).rglob("security.txt")):
        rel = p.relative_to(repo)
        if not p.is_file() or set(rel.parts) & SKIP_DIRS:
            continue
        r = check_text(p.read_text(encoding="utf-8", errors="replace"), now)
        if ".well-known" not in rel.parts:
            r["warnings"].append("not under a /.well-known/ path (RFC 9116: organizations MUST place it there "
                                 "when served; a source copy elsewhere is fine if it is published there)")
        out.append({"path": rel.as_posix(), "errors": r["errors"], "warnings": r["warnings"]})
    return out


def generate(contacts: list, policy: str | None, canonical: str | None, langs: str | None,
             expires_days: int = 180, now: datetime | None = None) -> str:
    if not contacts:
        raise ValueError("at least one --contact is required")
    if not 1 <= expires_days <= 365:
        raise ValueError("--expires-days must be 1..365 (RFC 9116 recommends less than a year)")
    now = now or datetime.now(timezone.utc)
    expires = (now + timedelta(days=expires_days)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    lines = ["# Suggested by FORTRESS. Review every value, then publish at https://<your-site>/.well-known/security.txt",
             *(f"Contact: {c}" for c in contacts), f"Expires: {expires}"]
    if policy:
        lines.append(f"Policy: {policy}")
    if canonical:
        lines.append(f"Canonical: {canonical}")
    if langs:
        lines.append(f"Preferred-Languages: {langs}")
    text = "\n".join(lines) + "\n"
    problems = check_text(text, now)["errors"]
    if problems:
        raise ValueError("; ".join(problems))
    return text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--repo", default=".")
    g = sub.add_parser("generate")
    g.add_argument("--contact", action="append", default=[])
    g.add_argument("--policy")
    g.add_argument("--canonical")
    g.add_argument("--preferred-languages")
    g.add_argument("--expires-days", type=int, default=180)
    g.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "check":
            res = check_repo(Path(a.repo))
            print(json.dumps({"files": res, "found": len(res)}))
            return 1 if any(r["errors"] for r in res) else 0
        text = generate(a.contact, a.policy, a.canonical, a.preferred_languages, a.expires_days)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
