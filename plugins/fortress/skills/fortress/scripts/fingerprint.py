#!/usr/bin/env python3
"""Stable finding fingerprints (fortressFinding/v1) and re-run classification (done-criterion D7).

A fingerprint identifies "the same issue" across runs even when lines move:
  sha256("fortressFinding/v1" NUL rule_id NUL normalized_path NUL normalized_snippet NUL occurrence)
Line numbers are deliberately excluded. `occurrence` (0-based) separates identical snippets
in the same file.

Re-run statuses for a prior finding vs. the current run:
  re-confirmed      same fingerprint found again
  new               only in the current run
  fixed             only in the prior run, and its code is gone (file deleted or snippet no longer present)
  not-re-confirmed  only in the prior run, but its code is still there: the hunt missed it this
                    time (LLM runs are nondeterministic), so it must be re-verified, not dropped
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path, PurePosixPath

SCHEME = "fortressFinding/v1"
_WS = re.compile(r"\s+")


def normalize_path(path: str) -> str:
    p = str(path).replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    pp = PurePosixPath(p)
    norm = str(pp)
    if norm.startswith("/") or ".." in pp.parts or norm in ("", ".") or re.match(r"^[A-Za-z]:", norm):
        raise ValueError(f"finding path must be repo-relative, got '{path}'")
    return norm


def normalize_snippet(snippet: str) -> str:
    lines = (_WS.sub(" ", ln).strip() for ln in str(snippet).splitlines())
    return "\n".join(ln for ln in lines if ln)


def fingerprint(rule_id: str, path: str, snippet: str, occurrence: int = 0) -> str:
    if not rule_id:
        raise ValueError("rule_id is required")
    snip = normalize_snippet(snippet)
    if not snip:
        raise ValueError("snippet must contain non-whitespace code")
    if occurrence < 0:
        raise ValueError("occurrence must be >= 0")
    payload = "\0".join([SCHEME, rule_id, normalize_path(path), snip, str(occurrence)])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _normalized_file(repo_root: Path, path: str):
    f = Path(repo_root) / normalize_path(path)
    try:
        text = f.read_text(encoding="utf-8", errors="replace")
    except (FileNotFoundError, IsADirectoryError):
        return None
    return normalize_snippet(text)


def occurrence_index(repo_root: Path, path: str, snippet: str, start_line: int) -> int:
    """How many earlier copies of `snippet` appear in the file before `start_line` (1-based)."""
    f = Path(repo_root) / normalize_path(path)
    try:
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return 0
    before = normalize_snippet("\n".join(lines[: max(start_line - 1, 0)]))
    snip = normalize_snippet(snippet)
    return before.count(snip) if snip else 0


def code_still_present(repo_root: Path, path: str, snippet: str, occurrence: int = 0) -> bool:
    """True if the file still holds more than `occurrence` copies of the snippet.

    Known limit: when an earlier of several identical copies is fixed, later copies shift
    down one occurrence, so the surviving copy inherits the earlier copy's fingerprint and ID.
    The counts stay right (one fixed, one re-confirmed); only the ID-to-line pairing moves.
    """
    content = _normalized_file(repo_root, path)
    snip = normalize_snippet(snippet)
    return bool(content is not None and snip and content.count(snip) > occurrence)


def classify(prior: list, current: list, repo_root: Path) -> list:
    """Return the merged list of findings, each with a 're_run_status' key.

    `prior` and `current` are lists of finding dicts with 'fingerprint' and 'location'.
    Current findings win for content; prior-only findings are carried forward with status
    'fixed' or 'not-re-confirmed' (never silently deleted).
    """
    prior_by = {f["fingerprint"]: f for f in prior}
    seen = set()
    out = []
    for f in current:
        g = dict(f)
        g["re_run_status"] = "re-confirmed" if f["fingerprint"] in prior_by else "new"
        seen.add(f["fingerprint"])
        out.append(g)
    for fp, f in prior_by.items():
        if fp in seen:
            continue
        g = dict(f)
        loc = f.get("location", {})
        present = code_still_present(repo_root, loc.get("path", ""), loc.get("snippet", ""),
                                     int(loc.get("occurrence", 0)))
        g["re_run_status"] = "not-re-confirmed" if present else "fixed"
        out.append(g)
    return out
