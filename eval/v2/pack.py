#!/usr/bin/env python3
"""Build what the isolated eval session receives, and read back what it returns (PR5 P7).

The eval session holds no repository and never sees the answer key. It gets:
  - a plugin manifest: every file of plugins/fortress/ at a pushed commit (plus tools/requirements-ci.txt
    for the `cvss` library, and the legacy root SKILL.md at its own commit), each with its raw GitHub URL
    and sha256, so it downloads exactly those bytes and nothing from eval/;
  - the blind targets, as text bundles committed beside the run's record (they hold only what the session
    sees anyway; the answer key stays in DEST.key/ and is committed only after the run).

  python3 eval/v2/pack.py targets DEST [--seed N] [--parts K]
      prepare.py DEST (targets t-NN, answer key in DEST.key/) and write DEST/bundle-1.txt ... bundle-K.txt
  python3 eval/v2/pack.py manifest --rev REV --legacy-rev REV [--bundles REPO_DIR] --out MANIFEST.json
      Plugin files, requirements, legacy SKILL.md, the two reviewer prompts and (with --bundles) the
      committed target bundles, each with its raw URL at REV and sha256.
  python3 eval/v2/pack.py session --rev REV --manifest-path REPO_PATH --out SESSION.txt
      The eval session's opening message: SESSION.md with the URL and sha256 of child_tools.py and of
      the committed manifest. The session downloads everything else itself and checks every hash, so
      nothing has to be retyped into a message.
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


PROMPTS = (("eval/v2/prompt-v2.md", "prompts/prompt-v2.md"), ("eval/prompt.md", "prompts/prompt-legacy.md"))


def manifest(rev: str, legacy_rev: str, repo: str, bundle_dir: str | None = None) -> dict:
    """Files the eval session downloads. Nothing from eval/ except the two reviewer prompts and, if
    given, the committed target bundles (checked to be bundles); never a case file or answer key."""
    sha, legacy = (_git("rev-parse", "--verify", f"{r}^{{commit}}").decode().strip() for r in (rev, legacy_rev))
    for r in (sha, legacy):
        if not _git("branch", "-r", "--contains", r).strip():
            raise ValueError(f"{r} is not on any pushed branch; raw.githubusercontent.com can't serve it")
    picks = [(sha, p, "plugin/" + p[len("plugins/fortress/"):])
             for p in _git("ls-tree", "-r", "--name-only", sha, "plugins/fortress").decode().splitlines()]
    picks += [(sha, "tools/requirements-ci.txt", "requirements-ci.txt"), (legacy, "SKILL.md", "legacy/SKILL.md")]
    for p in picks:
        if any(x in p[1] for x in FORBIDDEN):
            raise ValueError(f"refusing to ship eval material: {p[1]}")
    allowed = [(sha, path, local) for path, local in PROMPTS]
    if bundle_dir:
        names = _git("ls-tree", "--name-only", sha, bundle_dir.rstrip("/") + "/").decode().splitlines()
        bundles = sorted(n for n in names if re.match(r".*/bundle-\d+\.txt$", n))
        if not bundles:
            raise ValueError(f"no bundle-K.txt files in {bundle_dir} at {sha}")
        allowed += [(sha, b, "bundles/" + b.rsplit("/", 1)[1]) for b in bundles]
    files = []
    for commit, path, local in picks + allowed:
        data = _git("cat-file", "blob", f"{commit}:{path}")
        if local.startswith("bundles/") and not data.startswith(b"FORTRESS-BUNDLE v1 part "):
            raise ValueError(f"{path} is not a targets bundle")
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


def session(tools_url: str, tools_sha: str, manifest_url: str, manifest_sha: str,
            group: str | None = None, targets: list | None = None) -> str:
    """The eval session's opening message: SESSION.md (or, for one v2 group, SESSION-v2-group.md with
    its target list) with the two bootstrap URLs and their hashes."""
    if (group is None) != (targets is None):
        raise ValueError("a v2 group needs both a name and its targets")
    text = (HERE / ("SESSION.md" if group is None else "SESSION-v2-group.md")).read_text(encoding="utf-8")
    fills = {"<<<TOOLS_URL>>>": tools_url, "<<<TOOLS_SHA256>>>": tools_sha,
             "<<<MANIFEST_URL>>>": manifest_url, "<<<MANIFEST_SHA256>>>": manifest_sha}
    if group is not None:
        if not targets or not all(re.match(r"^t-\d{2,}$", x) for x in targets):
            raise ValueError("targets must be t-NN names")
        fills.update({"<<<GROUP>>>": group, "<<<TARGETS>>>": ", ".join(f"`{x}`" for x in targets)})
    for k, v in fills.items():
        if text.count(k) != 1:
            raise ValueError(f"SESSION.md must contain {k} exactly once")
        text = text.replace(k, v)
    return text


def bootstrap(rev: str, manifest_path: str, repo: str) -> dict:
    """URLs and sha256 of child_tools.py and the committed manifest at a pushed commit."""
    sha = _git("rev-parse", "--verify", f"{rev}^{{commit}}").decode().strip()
    if not _git("branch", "-r", "--contains", sha).strip():
        raise ValueError(f"{sha} is not on any pushed branch")
    out = {}
    for key, path in (("tools", "eval/v2/child_tools.py"), ("manifest", manifest_path)):
        data = _git("cat-file", "blob", f"{sha}:{path}")
        out[key] = (RAW.format(repo=repo, sha=sha, path=path), hashlib.sha256(data).hexdigest())
    json.loads(_git("cat-file", "blob", f"{sha}:{manifest_path}"))  # must be the JSON manifest
    return out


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
    m.add_argument("--bundles", help="repo path of committed bundle-K.txt files to include")
    m.add_argument("--out", type=Path, required=True)
    s = sub.add_parser("session")
    s.add_argument("--rev", required=True, help="pushed commit holding the manifest")
    s.add_argument("--manifest-path", required=True, help="repo path of the committed manifest")
    s.add_argument("--repo", default="MavProDev/claude-fortress")
    s.add_argument("--group", help="render the v2 group template for this group name")
    s.add_argument("--targets", help="comma-separated t-NN list for --group")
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
            man = manifest(a.rev, a.legacy_rev, a.repo, a.bundles)
            a.out.write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8")
            print(json.dumps({"files": len(man["files"]), "plugin_commit": man["plugin_commit"],
                              "legacy_commit": man["legacy_commit"]}))
        elif a.cmd == "session":
            b = bootstrap(a.rev, a.manifest_path, a.repo)
            tg = a.targets.split(",") if a.targets else None
            a.out.write_text(session(*b["tools"], *b["manifest"], group=a.group, targets=tg), encoding="utf-8")
            print(json.dumps({"bytes": a.out.stat().st_size}))
        else:
            print(json.dumps(receive([p.read_text(encoding="utf-8") for p in a.dumps], a.out)))
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
