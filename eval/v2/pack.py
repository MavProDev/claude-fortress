#!/usr/bin/env python3
"""Build what the isolated eval session receives, and read back what it returns (PR5 P7).

The eval session holds no repository and never sees the answer key. It gets:
  - a plugin manifest: every file of plugins/fortress/ at a pushed commit (plus tools/requirements-ci.txt
    for the `cvss` library, and the legacy root SKILL.md at its own commit), each with its raw GitHub URL
    and sha256, so it downloads exactly those bytes and nothing from eval/;
  - the blind targets, as text bundles small enough for one message each.

  python3 eval/v2/pack.py targets DEST [--seed N] [--parts K]
      prepare.py DEST (targets t-NN, answer key in DEST.key/) and write DEST/bundle-1.txt ... bundle-K.txt
  python3 eval/v2/pack.py manifest --rev REV --legacy-rev REV --out MANIFEST.json [--repo OWNER/NAME]
  python3 eval/v2/pack.py session MANIFEST.json --out SESSION.txt
      The eval session's opening message (SESSION.md with the helper, manifest and both prompts).
  python3 eval/v2/pack.py receive DUMP.txt [DUMP2.txt ...] --out DIR
      Find the FORTRESS-RESULTS parts printed by child_tools.py in text dumps of the session's tool
      output, check the archive's sha256, and extract it safely into DIR.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import child_tools  # noqa: E402
import prepare  # noqa: E402

ROOT = HERE.parents[1]
RAW = "https://raw.githubusercontent.com/{repo}/{sha}/{path}"
FORBIDDEN = ("eval/", "corpus", "case.json", "mapping.json")


# --- targets -----------------------------------------------------------------------------------

def bundle_entry(rel: str, data: bytes) -> str:
    text = data.decode("utf-8")  # targets are source code; a non-UTF-8 file stops the pack
    if "\r" in text:
        raise ValueError(f"{rel}: CR line endings aren't supported by the bundle format")
    body = text[:-1] if text.endswith("\n") else text
    if any(x == child_tools.END or child_tools.HEADER_RE.match(x) or x.startswith("FORTRESS-BUNDLE")
           for x in body.split("\n")):
        raise ValueError(f"{rel}: contains a bundle delimiter line")
    lines = body.split("\n") if text else []
    header = (f"=== FILE {rel} sha256={hashlib.sha256(data).hexdigest()} norm={child_tools.norm_hash(text)} "
              f"eol={int(text.endswith(chr(10)))} lines={len(lines)} ===")
    return header + "\n" + ("\n".join(lines) + "\n" if lines else "") + child_tools.END + "\n"


def bundles(targets_dir: Path, parts: int) -> list:
    """Split the target files into `parts` text bundles of similar size, whole targets per part."""
    entries = {}
    for t in sorted(p for p in targets_dir.iterdir() if p.is_dir()):
        entries[t.name] = "".join(bundle_entry(str(PurePosixPath(t.name, *f.relative_to(t).parts)), f.read_bytes())
                                  for f in sorted(t.rglob("*")) if f.is_file())
    groups = [[] for _ in range(parts)]
    sizes = [0] * parts
    for name, text in sorted(entries.items(), key=lambda kv: -len(kv[1])):
        i = sizes.index(min(sizes))
        groups[i].append((name, text))
        sizes[i] += len(text)
    out = []
    for k, g in enumerate(groups, 1):
        body = "".join(t for _, t in sorted(g))
        out.append(f"FORTRESS-BUNDLE v1 part {k}/{parts}\n{body}"
                   f"FORTRESS-BUNDLE-END part {k}/{parts} files={body.count(child_tools.END + chr(10))}\n")
    return out


# --- manifest ----------------------------------------------------------------------------------

def _git(*args) -> bytes:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True).stdout


def manifest(rev: str, legacy_rev: str, repo: str) -> dict:
    sha, legacy = (_git("rev-parse", "--verify", f"{r}^{{commit}}").decode().strip() for r in (rev, legacy_rev))
    for r in (sha, legacy):
        if not _git("branch", "-r", "--contains", r).strip():
            raise ValueError(f"{r} is not on any pushed branch; raw.githubusercontent.com can't serve it")
    picks = [(sha, p, "plugin/" + p[len("plugins/fortress/"):])
             for p in _git("ls-tree", "-r", "--name-only", sha, "plugins/fortress").decode().splitlines()]
    picks += [(sha, "tools/requirements-ci.txt", "requirements-ci.txt"), (legacy, "SKILL.md", "legacy/SKILL.md")]
    files = []
    for commit, path, local in picks:
        if any(x in path for x in FORBIDDEN):
            raise ValueError(f"refusing to ship eval material: {path}")
        data = _git("cat-file", "blob", f"{commit}:{path}")
        files.append({"path": local, "url": RAW.format(repo=repo, sha=commit, path=path),
                      "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    return {"repo": repo, "plugin_commit": sha, "legacy_commit": legacy, "files": files}


# --- results -----------------------------------------------------------------------------------

PART_RE = re.compile(r"FORTRESS-RESULTS part (\d+)/(\d+) sha256=([0-9a-f]{64})\s*\n([A-Za-z0-9+/=\s]*?)\n?FORTRESS-RESULTS-END")


def receive(texts: list, out: Path) -> dict:
    parts, total, digest = {}, None, None
    for text in texts:
        for m in PART_RE.finditer(text):
            k, n, d = int(m.group(1)), int(m.group(2)), m.group(3)
            if (total, digest) not in ((None, None), (n, d)):
                raise ValueError("parts from two different result archives")
            total, digest = n, d
            parts[k] = re.sub(r"\s+", "", m.group(4))
    if total is None:
        raise ValueError("no FORTRESS-RESULTS parts found")
    missing = sorted(set(range(1, total + 1)) - set(parts))
    if missing:
        raise ValueError(f"missing result parts {missing} of {total}")
    data = base64.b64decode("".join(parts[k] for k in range(1, total + 1)), validate=True)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("result archive sha256 mismatch")
    out.mkdir(parents=True, exist_ok=True)
    names = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for m in tar.getmembers():
            child_tools.safe_rel(m.name)
            if not m.isfile():
                raise ValueError(f"unexpected archive member type: {m.name}")
            dest = out / m.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(tar.extractfile(m).read())
            names.append(m.name)
    return {"files": len(names), "sha256": digest}


def session(man: dict) -> str:
    """The eval session's opening message: SESSION.md with the helper, manifest and prompts filled in."""
    text = (HERE / "SESSION.md").read_text(encoding="utf-8")
    raw = {"<<<CHILD_TOOLS>>>": ("python", (HERE / "child_tools.py").read_text(encoding="utf-8")),
           "<<<MANIFEST>>>": (None, json.dumps(man, indent=1) + "\n"),
           "<<<PROMPT_V2>>>": ("text", (HERE / "prompt-v2.md").read_text(encoding="utf-8")),
           "<<<PROMPT_LEGACY>>>": ("text", (HERE.parent / "prompt.md").read_text(encoding="utf-8"))}
    for key, (lang, content) in raw.items():
        if text.count(key) != 1:
            raise ValueError(f"SESSION.md must contain {key} exactly once")
        if "```" in content:
            raise ValueError(f"{key}: content contains a code fence")
        text = text.replace(key, content.rstrip("\n") if lang is None else f"```{lang}\n{content}```")
    return text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("targets")
    t.add_argument("dest", type=Path)
    t.add_argument("--seed", type=int, default=0)
    t.add_argument("--parts", type=int, default=2)
    m = sub.add_parser("manifest")
    m.add_argument("--rev", required=True)
    m.add_argument("--legacy-rev", required=True)
    m.add_argument("--repo", default="MavProDev/claude-fortress")
    m.add_argument("--out", type=Path, required=True)
    s = sub.add_parser("session")
    s.add_argument("manifest", type=Path)
    s.add_argument("--out", type=Path, required=True)
    r = sub.add_parser("receive")
    r.add_argument("dumps", nargs="+", type=Path)
    r.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "targets":
            mapping = prepare.prepare(a.dest, a.seed)
            for k, text in enumerate(bundles(a.dest / "targets", a.parts), 1):
                (a.dest / f"bundle-{k}.txt").write_text(text, encoding="utf-8")
            print(json.dumps({"targets": len(mapping), "parts": a.parts,
                              "bytes": [(a.dest / f"bundle-{k}.txt").stat().st_size for k in range(1, a.parts + 1)]}))
        elif a.cmd == "manifest":
            man = manifest(a.rev, a.legacy_rev, a.repo)
            a.out.write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8")
            print(json.dumps({"files": len(man["files"]), "plugin_commit": man["plugin_commit"],
                              "legacy_commit": man["legacy_commit"]}))
        elif a.cmd == "session":
            a.out.write_text(session(json.loads(a.manifest.read_text(encoding="utf-8"))), encoding="utf-8")
            print(json.dumps({"bytes": a.out.stat().st_size}))
        else:
            print(json.dumps(receive([p.read_text(encoding="utf-8") for p in a.dumps], a.out)))
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
