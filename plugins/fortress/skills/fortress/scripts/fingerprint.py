#!/usr/bin/env python3
"""Stable finding fingerprints (fortressFinding/v1) and re-run classification (done-criterion D7).

A fingerprint identifies "the same issue" across runs even when lines move:
  sha256("fortressFinding/v1" NUL rule_id NUL normalized_path NUL normalized_snippet NUL occurrence)
Line numbers are deliberately excluded. `occurrence` (0-based) separates identical snippets
in the same file. No component may contain NUL, so the joined payload is unambiguous.

Snippet matching (audit A1/A15): a snippet must be verbatim code from the file, compared after
whitespace normalization, and is matched line-aligned: a one-line snippet must occur inside one
file line; a multi-line snippet's first line must end a file line, its middle lines must equal
file lines, and its last line must start a file line. A snippet that isn't found where the
finding says it is gets rejected; it is never silently treated as occurrence 0, because a
paraphrased snippet would later make an unchanged finding look "fixed".

Re-run statuses for a prior finding vs. the current run:
  re-confirmed      same fingerprint found again
  new               only in the current run
  fixed             only in the prior run, and its code is gone: the snippet no longer occurs in
                    its file, or the file is gone and the snippet occurs nowhere else in the repo
  not-re-confirmed  only in the prior run, but its code is still there (or the file was moved
                    and the snippet appears elsewhere): the hunt missed it this time (LLM runs are
                    nondeterministic), so it must be re-verified, not dropped
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path, PurePosixPath

SCHEME = "fortressFinding/v1"
MIN_SNIPPET_CHARS = 8          # non-whitespace chars; shorter snippets match too much (audit A15)
LINE_TOLERANCE = 3             # a snippet may start this many lines from the reported start_line
MAX_SCAN_BYTES = 2_000_000     # skip larger files when looking for moved code
_WS = re.compile(r"\s+")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _no_nul(name: str, value: str) -> str:
    if "\0" in value:
        raise ValueError(f"{name} must not contain NUL")
    return value


def normalize_path(path: str) -> str:
    p = _no_nul("path", str(path)).replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    pp = PurePosixPath(p)
    norm = str(pp)
    if (norm.startswith("/") or ".." in pp.parts or norm in ("", ".")
            or _SCHEME_RE.match(norm)):  # drive letters (C:) and URIs (file:) alike
        raise ValueError(f"finding path must be repo-relative, got '{path}'")
    return norm


def _norm_line(line: str) -> str:
    return _WS.sub(" ", line).strip()


def normalize_snippet(snippet: str) -> str:
    lines = (_norm_line(ln) for ln in _no_nul("snippet", str(snippet)).splitlines())
    return "\n".join(ln for ln in lines if ln)


def fingerprint(rule_id: str, path: str, snippet: str, occurrence: int = 0) -> str:
    if not rule_id:
        raise ValueError("rule_id is required")
    _no_nul("rule_id", str(rule_id))
    snip = normalize_snippet(snippet)
    if not snip:
        raise ValueError("snippet must contain non-whitespace code")
    if isinstance(occurrence, bool) or not isinstance(occurrence, int) or occurrence < 0:
        raise ValueError("occurrence must be an integer >= 0")
    payload = "\0".join([SCHEME, rule_id, normalize_path(path), snip, str(occurrence)])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _read_lines(repo_root: Path, path: str):
    """Return [(line_no, normalized_line)] for non-blank lines, or None if not a regular file."""
    f = Path(repo_root) / normalize_path(path)
    if not f.is_file():
        return None
    text = f.read_text(encoding="utf-8", errors="replace")
    return [(n, _norm_line(ln)) for n, ln in enumerate(text.splitlines(), 1) if _norm_line(ln)]


def _matches(lines, snip_lines) -> list:
    """Start line numbers of every line-aligned match (one-line snippets: once per copy in a line)."""
    k = len(snip_lines)
    out = []
    for i in range(len(lines) - k + 1):
        n, first = lines[i]
        if k == 1:
            out.extend([n] * first.count(snip_lines[0]))
            continue
        if not first.endswith(snip_lines[0]):
            continue
        if any(lines[i + j][1] != snip_lines[j] for j in range(1, k - 1)):
            continue
        if lines[i + k - 1][1].startswith(snip_lines[-1]):
            out.append(n)
    return out


def _snip_lines(snippet: str) -> list:
    snip = normalize_snippet(snippet)
    if len(snip.replace(" ", "").replace("\n", "")) < MIN_SNIPPET_CHARS:
        raise ValueError(f"snippet must have at least {MIN_SNIPPET_CHARS} non-whitespace characters")
    return snip.split("\n")


def locate(repo_root: Path, path: str, snippet: str, start_line: int) -> tuple:
    """Find the snippet at (or within LINE_TOLERANCE lines of) start_line.

    Returns (actual_start_line, occurrence). Raises ValueError when the path isn't a regular
    file or the snippet isn't there: the finding's evidence doesn't match the code.
    """
    lines = _read_lines(repo_root, path)
    if lines is None:
        raise ValueError(f"'{path}' is not a regular file in the repository")
    starts = _matches(lines, _snip_lines(snippet))
    near = [s for s in starts if abs(s - start_line) <= LINE_TOLERANCE]
    if not near:
        where = f"; it occurs at line(s) {sorted(set(starts))[:5]}" if starts else ""
        raise ValueError(f"snippet not found in '{path}' at line {start_line} "
                         f"(±{LINE_TOLERANCE}){where}. Quote the code verbatim.")
    best = min(near, key=lambda s: (abs(s - start_line), s))
    return best, starts.index(best)


def end_line(repo_root: Path, path: str, snippet: str, start_line: int) -> int:
    """File line number of the snippet's last line, for a snippet that `locate` found at
    start_line. Blank lines inside the snippet are skipped when matching, so the end comes from
    the file, not from the snippet's own line count."""
    lines = _read_lines(repo_root, path)
    k = len(_snip_lines(snippet))
    idx = next((i for i, (n, _) in enumerate(lines or []) if n == start_line), None)
    if idx is None or idx + k > len(lines):
        raise ValueError(f"no snippet starts at line {start_line} of '{path}'")
    return lines[idx + k - 1][0]


def occurrence_index(repo_root: Path, path: str, snippet: str, start_line: int) -> int:
    """0-based index of the copy of `snippet` found at start_line. Raises ValueError if absent."""
    return locate(repo_root, path, snippet, start_line)[1]


def _count(repo_root: Path, path: str, snip_lines: list):
    lines = _read_lines(repo_root, path)
    return None if lines is None else len(_matches(lines, snip_lines))


def _found_elsewhere(repo_root: Path, snip_lines: list) -> bool:
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in (".git", ".fortress", "node_modules")]
        for name in filenames:
            full = Path(dirpath) / name
            try:
                if full.stat().st_size > MAX_SCAN_BYTES:
                    continue
                rel = full.relative_to(repo_root).as_posix()
                if _count(repo_root, rel, snip_lines):
                    return True
            except (OSError, ValueError):
                continue
    return False


def code_still_present(repo_root: Path, path: str, snippet: str, occurrence: int = 0) -> bool:
    """True if the code may still be there: the file holds more than `occurrence` copies, or
    the file is gone but the snippet appears elsewhere in the repo (moved or renamed).

    Known limit: when an earlier of several identical copies is fixed, later copies shift
    down one occurrence, so the surviving copy inherits the earlier copy's fingerprint and ID.
    The counts stay right (one fixed, one re-confirmed); only the ID-to-line pairing moves.
    """
    try:
        snip_lines = _snip_lines(snippet)
        n = _count(repo_root, path, snip_lines)
    except ValueError:
        return True  # unusable stored evidence: never claim "fixed" on it
    if n is None:
        return _found_elsewhere(Path(repo_root), snip_lines)
    return n > occurrence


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
