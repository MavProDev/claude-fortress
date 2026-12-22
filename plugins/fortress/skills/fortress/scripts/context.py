#!/usr/bin/env python3
"""Record the facts about one FORTRESS run that every output cites (PR6).

  python3 context.py start --repo . --run-id RUN_ID --mode full [--offline] [--scope PATH ...] --out context.json
  python3 context.py finish context.json

`start` records the repository name, the commit and whether the working tree had uncommitted changes
(read with `git`, read-only; null when the folder isn't a git repository), the FORTRESS version (from the
plugin's .claude-plugin/plugin.json), the mode and the start time from the system clock. `finish` adds the
end time. Reports, OSCAL and evidence tables read this file, so these facts are typed once, by a script.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

PLUGIN_JSON = Path(__file__).resolve().parents[3] / ".claude-plugin" / "plugin.json"
SCHEMA = "fortressRunContext/v1"
MODES = ("quick", "full", "verify", "diff")


def now() -> str:
    """UTC timestamp in RFC 3339 form, from the system clock (never estimated)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _git(repo: Path, *args):
    try:
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def tool_version() -> str | None:
    try:
        return json.loads(PLUGIN_JSON.read_text(encoding="utf-8")).get("version")
    except (OSError, ValueError):
        return None


def start(repo, run_id: str, mode: str, offline: bool = False, scope=None, clock=now) -> dict:
    repo = Path(repo).resolve()
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    top = _git(repo, "rev-parse", "--show-toplevel")
    commit = _git(repo, "rev-parse", "HEAD") if top else None
    status = _git(repo, "status", "--porcelain", "--untracked-files=no") if top else None
    return {"schema": SCHEMA, "run_id": run_id, "mode": mode, "offline": bool(offline),
            "repo_name": Path(top).name if top else repo.name, "commit": commit,
            "uncommitted_changes": (bool(status) if status is not None else None),
            "scope": list(scope or ["."]), "tool": "FORTRESS", "tool_version": tool_version(),
            "started": clock(), "ended": None}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start")
    s.add_argument("--repo", default=".")
    s.add_argument("--run-id", required=True)
    s.add_argument("--mode", required=True, choices=MODES)
    s.add_argument("--offline", action="store_true")
    s.add_argument("--scope", nargs="*")
    s.add_argument("--out", required=True)
    f = sub.add_parser("finish")
    f.add_argument("context")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "start":
            ctx = start(a.repo, a.run_id, a.mode, a.offline, a.scope)
            Path(a.out).write_text(json.dumps(ctx, indent=1) + "\n", encoding="utf-8")
        else:
            p = Path(a.context)
            ctx = json.loads(p.read_text(encoding="utf-8"))
            if ctx.get("schema") != SCHEMA:
                raise ValueError(f"{p} is not a {SCHEMA} file")
            ctx["ended"] = now()
            p.write_text(json.dumps(ctx, indent=1) + "\n", encoding="utf-8")
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(json.dumps(ctx))
    return 0


if __name__ == "__main__":
    sys.exit(main())
