#!/usr/bin/env python3
"""The only way FORTRESS's remediation phase touches git (PR7, done-criterion D8).

  python3 gitsafe.py propose --repo . --path src/app.py --edited .fortress/runs/RUN/work/src/app.py --out FTR-0001.diff
  python3 gitsafe.py propose --repo . --path src/new.py --edited WORK/src/new.py --new --out FTR-0002.diff
  python3 gitsafe.py check  --repo .
  python3 gitsafe.py start  --repo . --branch fortress/fix-RUN_ID
  python3 gitsafe.py apply  --repo . --patch FTR-0001.diff --finding FTR-0001 --title "SQL injection in /notes"
  python3 gitsafe.py revert --repo . --commit SHA
  python3 gitsafe.py log    --repo . --base SHA

Guarantees, each enforced here and tested on a scripted fixture repository:
- **Never commits a file the patch didn't change.** `apply` uses `git apply --index`, which stages exactly the
  patch's paths, then checks that the staged set equals the patch's path list before committing. No
  `git add -A`, `git add .` or `commit -a`, ever. Untracked files stay untracked.
- **Never discards work.** No `reset`, `checkout -- <path>`, `restore` or `clean` anywhere in this file, and the
  stash is only counted (`git stash list`), never created, applied, popped or dropped. `check` refuses to start while tracked files have uncommitted changes: the user commits or stashes their own
  work. A failed commit is undone with `git apply --index -R` on the same patch, which touches only those paths.
- **Only on a FORTRESS branch.** `start` creates a new `fortress/...` branch from HEAD (refusing an existing name);
  `apply` and `revert` refuse any other branch. Other branches are never moved, and nothing is pushed.
- **Revert by adding a commit.** `revert` runs `git revert --no-edit` on a FORTRESS fix commit that is on the
  current branch; history is never rewritten.
- **Refused paths:** anything under `.git/` or `.fortress/`, paths git ignores, symlinks, paths outside the
  repository, renames, copies and mode changes (a fix edits, creates or deletes files; nothing else).

`propose` reads only: it diffs the repository file against an edited copy (made under .fortress/, never in place)
with `git diff --no-index` and rewrites the headers so the patch applies to the real path. Several proposals for
one finding can be concatenated into one patch file.

Repository git hooks run as on any commit (the user's own configuration); the phase-7 procedure tells the user
before the first commit. Every command prints JSON; exit 1 on refusal or failure.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

BRANCH_PREFIX = "fortress/"
MSG_PREFIX = "fortress: fix "
FINDING_RE = re.compile(r"^FTR-\d{4,}$")


class Refused(Exception):
    """The operation isn't safe to do; nothing was changed."""


def git(repo, *args, check=True, input_=None) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, input=input_)
    if check and r.returncode != 0:
        raise Refused(f"git {' '.join(args[:3])} failed: {(r.stderr or r.stdout).strip()[:400]}")
    return r.stdout


def state(repo) -> dict:
    top = git(repo, "rev-parse", "--show-toplevel", check=False).strip()
    if not top:
        raise Refused("not a git repository")
    gitdir = Path(git(repo, "rev-parse", "--absolute-git-dir").strip())
    branch = git(repo, "symbolic-ref", "--quiet", "--short", "HEAD", check=False).strip() or None
    head = git(repo, "rev-parse", "--verify", "--quiet", "HEAD", check=False).strip() or None
    ops = [n for n, f in (("merge", "MERGE_HEAD"), ("rebase", "rebase-merge"), ("rebase", "rebase-apply"),
                          ("cherry-pick", "CHERRY_PICK_HEAD"), ("revert", "REVERT_HEAD"), ("bisect", "BISECT_LOG"))
           if (gitdir / f).exists()]
    changes = [ln[3:] for ln in git(repo, "status", "--porcelain=v1", "--untracked-files=no").splitlines() if ln.strip()]
    untracked = git(repo, "ls-files", "--others", "--exclude-standard").splitlines()
    stashes = git(repo, "stash", "list").splitlines()  # read-only count, so the report can show it untouched
    return {"top": top, "branch": branch, "head": head, "detached": branch is None,
            "operations_in_progress": sorted(set(ops)), "tracked_changes": changes,
            "untracked_files": len(untracked), "stash_entries": len(stashes)}


def propose(repo, path: str, edited, out, new: bool = False) -> dict:
    """Write a git-applyable patch that turns repo file `path` into `edited` (or creates it with --new)."""
    top = Path(git(repo, "rev-parse", "--show-toplevel").strip()).resolve()
    rel = PurePosixPath(path)
    if rel.is_absolute() or ".." in rel.parts or rel.parts[0] in (".git", ".fortress"):
        raise Refused(f"refused path {path!r}")
    target, edited = top / path, Path(edited).resolve()
    if not edited.is_file():
        raise Refused(f"edited copy {edited} doesn't exist")
    if new == target.exists():
        raise Refused(f"{path} {'already exists; drop --new' if new else 'does not exist; use --new to create it'}")
    if target.is_symlink():
        raise Refused(f"{path} is a symlink")
    src = "/dev/null" if new else str(target)
    r = subprocess.run(["git", "-C", str(top), "diff", "--no-index", "--no-color", "--no-ext-diff", "--", src, str(edited)],
                       capture_output=True, text=True)
    if r.returncode == 0:
        raise Refused("the edited copy is identical to the file: nothing to propose")
    if r.returncode != 1:
        raise Refused(f"git diff failed: {r.stderr.strip()[:300]}")
    out_lines = []
    for ln in r.stdout.splitlines(keepends=True):
        if ln.startswith("diff --git "):
            ln = f"diff --git a/{path} b/{path}\n"
        elif ln.startswith("--- ") and not ln.startswith("--- /dev/null"):
            ln = f"--- a/{path}\n"
        elif ln.startswith("+++ "):
            ln = f"+++ b/{path}\n"
        elif ln.startswith("index ") or ln.startswith("old mode") or ln.startswith("new mode"):
            continue  # hashes/modes of the copy are meaningless for the target
        elif ln.startswith("new file mode"):
            ln = "new file mode 100644\n"
        out_lines.append(ln)
    Path(out).write_text("".join(out_lines), encoding="utf-8")
    git(repo, "apply", "--check", str(Path(out).resolve()))  # the patch must apply to the current tree
    return {"patch": str(out), "path": path, "new": new}


def check(repo) -> dict:
    s = state(repo)
    problems = []
    if s["detached"]:
        problems.append("HEAD is detached; check out a branch first")
    if not s["head"]:
        problems.append("the branch has no commits yet")
    if s["operations_in_progress"]:
        problems.append(f"a {', '.join(s['operations_in_progress'])} is in progress; finish or abort it first")
    if s["tracked_changes"]:
        problems.append(f"{len(s['tracked_changes'])} tracked file(s) have uncommitted changes; commit or stash "
                        "them yourself first (FORTRESS never stashes or discards your work)")
    return dict(s, ok=not problems, problems=problems)


def _require_clean(repo, on_fortress_branch: bool):
    c = check(repo)
    if not c["ok"]:
        raise Refused("; ".join(c["problems"]))
    if on_fortress_branch and not c["branch"].startswith(BRANCH_PREFIX):
        raise Refused(f"current branch '{c['branch']}' isn't a FORTRESS branch ({BRANCH_PREFIX}...); run start first")
    return c


def start(repo, branch: str) -> dict:
    if not branch.startswith(BRANCH_PREFIX) or not re.match(r"^[A-Za-z0-9._/-]+$", branch) or ".." in branch:
        raise Refused(f"branch name must start with '{BRANCH_PREFIX}' and use letters, digits, . _ / - only")
    git(repo, "check-ref-format", "--branch", branch)
    c = _require_clean(repo, on_fortress_branch=False)
    if git(repo, "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}", check=False).strip():
        raise Refused(f"branch '{branch}' already exists; FORTRESS never reuses or moves a branch")
    git(repo, "switch", "--create", branch)
    return {"branch": branch, "base_branch": c["branch"], "base": c["head"]}


def _patch_paths(repo, patch: Path) -> list:
    """Paths the patch touches, after refusing renames, copies, mode changes and binary edits."""
    summary = git(repo, "apply", "--summary", str(patch))
    for ln in summary.splitlines():
        ln = ln.strip()
        if ln.startswith(("rename ", "copy ", "mode change ")):
            raise Refused(f"patch does more than edit, create or delete files: {ln}")
        if ln.startswith(("create mode 12", "delete mode 12")):
            raise Refused(f"patch creates or deletes a symlink: {ln}")
    paths = []
    for ln in git(repo, "apply", "--numstat", str(patch)).splitlines():
        added, deleted, path = ln.split("\t", 2)
        if added == "-" or deleted == "-":
            raise Refused(f"binary change in {path}")
        paths.append(path)
    if not paths:
        raise Refused("the patch changes no files")
    top = Path(git(repo, "rev-parse", "--show-toplevel").strip()).resolve()
    for p in paths:
        pp = PurePosixPath(p)
        if pp.is_absolute() or ".." in pp.parts or pp.parts[0] in (".git", ".fortress"):
            raise Refused(f"refused path {p!r} (outside the repository, or under .git/ or .fortress/)")
        full = top / p
        if full.is_symlink() or not str(full.resolve()).startswith(str(top) + "/"):
            raise Refused(f"refused path {p!r} (symlink or resolves outside the repository)")
        # Without --no-index, a tracked file is never "ignored", so only untracked ignored paths are refused.
        if subprocess.run(["git", "-C", str(repo), "check-ignore", "-q", p], capture_output=True).returncode == 0:
            raise Refused(f"refused path {p!r}: git ignores it")
    return sorted(set(paths))


def apply(repo, patch, finding: str, title: str) -> dict:
    if not FINDING_RE.match(finding):
        raise Refused("finding must be an ID like FTR-0001")
    title = " ".join(str(title).split())[:120]
    if not title:
        raise Refused("title is required")
    patch = Path(patch).resolve()
    c = _require_clean(repo, on_fortress_branch=True)
    paths = _patch_paths(repo, patch)
    git(repo, "apply", "--check", "--index", str(patch))
    git(repo, "apply", "--index", str(patch))
    staged = sorted(git(repo, "diff", "--cached", "--name-only", "--no-renames").splitlines())
    if staged != paths:
        git(repo, "apply", "--index", "-R", str(patch))
        raise Refused(f"staged files {staged} differ from the patch's files {paths}; patch undone")
    r = subprocess.run(["git", "-C", str(repo), "commit", "-m", f"{MSG_PREFIX}{finding}: {title}"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        git(repo, "apply", "--index", "-R", str(patch))
        raise Refused(f"commit failed (a hook or missing git identity?): {(r.stderr or r.stdout).strip()[:400]}; patch undone")
    return {"finding": finding, "commit": git(repo, "rev-parse", "HEAD").strip(), "files": paths,
            "branch": c["branch"]}


def revert(repo, commit: str) -> dict:
    _require_clean(repo, on_fortress_branch=True)
    sha = git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").strip()
    if subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", sha, "HEAD"]).returncode != 0:
        raise Refused(f"{sha[:12]} isn't on the current branch")
    msg = git(repo, "log", "-1", "--format=%s", sha).strip()
    if not msg.startswith(MSG_PREFIX):
        raise Refused(f"{sha[:12]} isn't a FORTRESS fix commit ('{msg[:60]}'); FORTRESS reverts only its own commits")
    git(repo, "revert", "--no-edit", sha)
    return {"reverted": sha, "commit": git(repo, "rev-parse", "HEAD").strip()}


def log(repo, base: str) -> dict:
    out = git(repo, "log", "--format=%H%x00%s", f"{base}..HEAD")
    commits = [dict(zip(("commit", "subject"), ln.split("\x00", 1))) for ln in out.splitlines() if ln]
    return {"base": base, "commits": [c for c in commits if c["subject"].startswith(MSG_PREFIX)
                                      or c["subject"].startswith('Revert "' + MSG_PREFIX)]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("propose", "check", "start", "apply", "revert", "log"):
        p = sub.add_parser(name)
        p.add_argument("--repo", default=".")
        if name == "start":
            p.add_argument("--branch", required=True)
        if name == "propose":
            p.add_argument("--path", required=True)
            p.add_argument("--edited", required=True)
            p.add_argument("--out", required=True)
            p.add_argument("--new", action="store_true")
        if name == "apply":
            p.add_argument("--patch", required=True)
            p.add_argument("--finding", required=True)
            p.add_argument("--title", required=True)
        if name == "revert":
            p.add_argument("--commit", required=True)
        if name == "log":
            p.add_argument("--base", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "check":
            res = check(a.repo)
        elif a.cmd == "propose":
            res = propose(a.repo, a.path, a.edited, a.out, a.new)
        elif a.cmd == "start":
            res = start(a.repo, a.branch)
        elif a.cmd == "apply":
            res = apply(a.repo, a.patch, a.finding, a.title)
        elif a.cmd == "revert":
            res = revert(a.repo, a.commit)
        else:
            res = log(a.repo, a.base)
    except (Refused, OSError, ValueError) as e:
        print(json.dumps({"ok": False, "refused": str(e)}))
        return 1
    print(json.dumps(dict({"ok": True}, **res) if a.cmd != "check" else res))
    return 0 if a.cmd != "check" or res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
