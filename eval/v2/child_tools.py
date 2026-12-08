#!/usr/bin/env python3
"""Helpers for the isolated eval session (PR5 P7). Standard library only, Python 3.9+.

The eval session holds no repository. It receives this file's text, a plugin manifest and the blind
targets as messages, and uses these commands:

  python3 child_tools.py fetch MANIFEST.json DEST
      Download every file in the manifest (raw.githubusercontent.com at a pinned commit) into DEST and
      check each against its sha256. Any mismatch or failed download stops with exit 1.
  python3 child_tools.py unpack BUNDLE.txt [BUNDLE2.txt ...] DEST
      Write the files of a targets bundle into DEST. Each file is checked against its exact sha256; a
      file that differs only in whitespace within lines (same line count, same non-space text) is
      accepted and reported, because line numbers and code are what scoring uses. Anything else stops.
  python3 child_tools.py results OUTDIR --part N [--chunk BYTES]
      Print part N of a base64 tar.gz of OUTDIR, with a header naming the part count and the archive's
      sha256, so the results can be read back exactly from the session's tool output.

Bundle format (text, one or more parts):
  FORTRESS-BUNDLE v1 part K/N
  === FILE <relative path> sha256=<hex> norm=<hex> eol=<0|1> lines=<n> ===
  <the file's lines>
  === END FILE ===
  ... more files ...
  FORTRESS-BUNDLE-END part K/N files=<count>
Every part 1..N must be given, each with its trailer and file count, so a cut-off or missing part stops.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
import urllib.request
from pathlib import Path, PurePosixPath

HEADER_RE = re.compile(r"^=== FILE (\S+) sha256=([0-9a-f]{64}) norm=([0-9a-f]{64}) eol=([01]) lines=(\d+) ===$")
END = "=== END FILE ==="
PART_RE = re.compile(r"^FORTRESS-BUNDLE v1 part (\d+)/(\d+)$")
TRAILER_RE = re.compile(r"^FORTRESS-BUNDLE-END part (\d+)/(\d+) files=(\d+)$")


def norm_hash(text: str) -> str:
    """Hash of the file with all whitespace removed inside each line; line count is preserved."""
    lines = [re.sub(r"\s+", "", ln) for ln in text.split("\n")]
    if lines and lines[-1] == "":
        lines.pop()
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def safe_rel(rel: str) -> PurePosixPath:
    p = PurePosixPath(rel)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise ValueError(f"unsafe path {rel!r}")
    return p


def fetch(manifest: Path, dest: Path, opener=urllib.request.urlopen) -> int:
    items = json.loads(manifest.read_text(encoding="utf-8"))["files"]
    for it in items:
        rel = safe_rel(it["path"])
        with opener(it["url"], timeout=60) as r:
            data = r.read()
        got = hashlib.sha256(data).hexdigest()
        if got != it["sha256"]:
            raise ValueError(f"{rel}: sha256 {got} != manifest {it['sha256']}")
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    return len(items)


def parse_bundles(texts: list) -> list:
    files, seen, total = [], set(), None
    for text in texts:
        lines = text.split("\n")
        while lines and lines[-1].strip() == "":
            lines.pop()
        head = PART_RE.match(lines[0].rstrip("\r")) if lines else None
        tail = TRAILER_RE.match(lines[-1].rstrip("\r")) if len(lines) > 1 else None
        if not head:
            raise ValueError("a bundle part must start with 'FORTRESS-BUNDLE v1 part K/N'")
        k, n = int(head.group(1)), int(head.group(2))
        if not tail or (int(tail.group(1)), int(tail.group(2))) != (k, n):
            raise ValueError(f"bundle part {k}/{n} has no matching trailer: it was cut off")
        if total not in (None, n) or k in seen or not 1 <= k <= n:
            raise ValueError(f"bundle part {k}/{n} doesn't fit the other parts")
        total = n
        seen.add(k)
        part, cur = [], None
        for ln in lines[1:-1]:
            bare = ln.rstrip("\r")
            if cur is None:
                m = HEADER_RE.match(bare)
                if m:
                    cur = {"path": m.group(1), "sha256": m.group(2), "norm": m.group(3), "eol": m.group(4) == "1",
                           "lines": int(m.group(5)), "body": []}
                elif bare.strip():
                    raise ValueError(f"part {k}: unexpected line outside a file: {bare[:60]!r}")
                continue
            if bare == END:
                part.append(cur)
                cur = None
            else:
                cur["body"].append(ln)
        if cur is not None:
            raise ValueError(f"{cur['path']}: part {k} ends before '{END}'")
        if len(part) != int(tail.group(3)):
            raise ValueError(f"part {k}: {len(part)} files, trailer says {tail.group(3)}")
        files += part
    if total is None or seen != set(range(1, total + 1)):
        raise ValueError(f"missing bundle parts {sorted(set(range(1, (total or 0) + 1)) - seen)}")
    return files


def unpack(bundles: list, dest: Path) -> dict:
    report = {"files": 0, "whitespace_only": [], "errors": []}
    seen = set()
    for f in parse_bundles([Path(b).read_text(encoding="utf-8") for b in bundles]):
        rel = safe_rel(f["path"])
        if str(rel) in seen:  # a second copy would silently replace the first
            report["errors"].append(f"{rel} (duplicate)")
            continue
        seen.add(str(rel))
        text = "\n".join(f["body"]) + ("\n" if f["eol"] else "")
        exact = hashlib.sha256(text.encode("utf-8")).hexdigest() == f["sha256"]
        if not exact:
            if len(f["body"]) != f["lines"] or norm_hash(text) != f["norm"]:
                report["errors"].append(str(rel))
                continue
            report["whitespace_only"].append(str(rel))
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(text.encode("utf-8"))
        report["files"] += 1
    return report


def results(outdir: Path, part: int, chunk: int) -> str:
    # Every part is a separate call that rebuilds the archive, so it must be byte-identical each time:
    # an uncompressed tar with fixed metadata, then gzip with its header timestamp fixed at 0.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for p in sorted(outdir.rglob("*")):
            if p.is_file():
                info = tar.gettarinfo(str(p), arcname=str(p.relative_to(outdir)))
                info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, "", ""
                with p.open("rb") as fh:
                    tar.addfile(info, fh)
    data = gzip.compress(buf.getvalue(), mtime=0)
    b64 = base64.b64encode(data).decode("ascii")
    parts = max(1, -(-len(b64) // chunk))
    if not 1 <= part <= parts:
        raise ValueError(f"part must be 1..{parts}")
    body = b64[(part - 1) * chunk:part * chunk]
    return f"FORTRESS-RESULTS part {part}/{parts} sha256={hashlib.sha256(data).hexdigest()}\n{body}\nFORTRESS-RESULTS-END"


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    try:
        if argv[:1] == ["fetch"] and len(argv) == 3:
            print(json.dumps({"fetched": fetch(Path(argv[1]), Path(argv[2]))}))
            return 0
        if argv[:1] == ["unpack"] and len(argv) >= 3:
            rep = unpack(argv[1:-1], Path(argv[-1]))
            print(json.dumps(rep))
            return 1 if rep["errors"] else 0
        if argv[:1] == ["results"] and len(argv) >= 4 and argv[2] == "--part":
            chunk = int(argv[argv.index("--chunk") + 1]) if "--chunk" in argv else 20000
            print(results(Path(argv[1]), int(argv[3]), chunk))
            return 0
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
