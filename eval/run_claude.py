#!/usr/bin/env python3
"""Run a skill over prepared eval targets with headless Claude Code, using your own credentials.

  python3 eval/prepare.py /tmp/run1
  python3 eval/run_claude.py /tmp/run1 --skill SKILL.md --model <model-id> --mode quick
  python3 eval/prepare.py /tmp/run1 --collect eval/results/<label>
  python3 eval/score.py score eval/results/<label>

Isolation (audit D-06): the skill is copied to DEST/skill/ first, so the reviewer never gets a path
into this repository (whose eval/ holds the answer keys). Each target runs in its own `claude -p`
process in the target directory with:
  --tools Read,Glob,Grep      only these built-in tools exist (--allowedTools alone doesn't limit)
  --restricted                file tools confined to the working directories (cwd + --add-dir);
                              user/project/local settings files ignored
  --strict-mcp-config         no MCP servers
  --permission-mode dontAsk   anything not pre-approved is denied, never prompted
  --no-session-persistence    nothing saved for later sessions
  --model MODEL               pinned, and recorded with the CLI version and skill hash
Pass --bare as well if you authenticate with ANTHROPIC_API_KEY (it also skips CLAUDE.md discovery
and hooks; it doesn't read OAuth credentials, so it isn't the default).

Each target's findings go to DEST/out/t-NN.json and usage to t-NN.meta.json. A failed run (crash,
timeout, error result, unparseable reply) still writes t-NN.json, as {"findings": [], "failed":
"<reason>"}, so score.py counts it instead of dropping it (audit D-07); failures are listed at the end
and the exit code is 1. DEST/out/run.json records the exact prompt, model, CLI version and skill hash.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOLS = "Read,Glob,Grep"
FORBIDDEN_IN_SKILL_COPY = ("case.json", "mapping.json")


def build_prompt(skill: Path, target: Path, mode: str | None) -> str:
    mode_line = f"Use the skill's `{mode}` mode." if mode else ""
    return ((HERE / "prompt.md").read_text().replace("{skill_path}", str(skill))
            .replace("{target_dir}", str(target)).replace("{mode_line}", mode_line))


def copy_skill(skill_md: Path, dest: Path) -> Path:
    """Copy the skill under test to DEST/skill/ and return the copied SKILL.md.

    A skill folder (SKILL.md plus scripts/, data/ ...) is copied whole. A SKILL.md that sits at the
    root of a repository (like the legacy FORTRESS file) is copied alone: copying its folder would hand
    the reviewer the eval answer keys.
    """
    src_dir = skill_md.parent
    out = dest / "skill"
    if out.exists():
        shutil.rmtree(out)
    if (src_dir / ".git").exists() or (src_dir / "eval").exists():
        out.mkdir(parents=True)
        shutil.copyfile(skill_md, out / "SKILL.md")
    else:
        shutil.copytree(src_dir, out, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"))
    leaks = [p for p in out.rglob("*") if p.name in FORBIDDEN_IN_SKILL_COPY or "corpus" in p.parts]
    if leaks:
        raise SystemExit(f"refusing to run: the skill copy contains eval material: {leaks[:3]}")
    return out / skill_md.name


def tree_sha256(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(x for x in root.rglob("*") if x.is_file()):
        h.update(str(p.relative_to(root)).encode() + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def extract_findings(text: str) -> dict:
    """The final message should be bare JSON; tolerate a code fence or prose around the object."""
    t = text.strip()
    data = None
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", t, re.S)
    candidates = [m.group(1)] if m else []
    candidates.append(t)
    i = t.find('{"findings"')
    if i >= 0:
        candidates.append(t[i:])
    for c in candidates:
        try:
            data, _ = json.JSONDecoder().raw_decode(c.lstrip())
            break
        except json.JSONDecodeError:
            continue
    if data is None:
        raise ValueError("no JSON object found")
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("no findings list")
    for f in data["findings"]:
        if not isinstance(f, dict) or not isinstance(f.get("file"), str):
            raise ValueError(f"finding lacks a file path: {f!r}")
        for k in ("line", "end_line"):
            v = f.get(k)
            if (k == "line" or v is not None) and (not isinstance(v, int) or isinstance(v, bool) or v < 1):
                raise ValueError(f"finding {k} must be a positive integer: {f!r}")
        if f.get("cwe") is not None and not isinstance(f["cwe"], str):
            raise ValueError(f"finding cwe must be a string: {f!r}")
    return data


def relativize(findings: dict, target: Path) -> dict:
    """Rewrite absolute paths inside the target to target-relative ones (audit D-08)."""
    prefix = str(target).rstrip("/") + "/"
    for f in findings["findings"]:
        if f["file"].startswith(prefix):
            f["file"] = f["file"][len(prefix):]
    return findings


def build_cmd(claude: str, prompt: str, skill_dir: Path, model: str, budget: float | None, bare: bool) -> list:
    cmd = [claude, "-p", prompt, "--output-format", "json",
           "--tools", TOOLS, "--allowedTools", TOOLS, "--restricted", "--strict-mcp-config",
           "--permission-mode", "dontAsk", "--no-session-persistence", "--model", model,
           "--add-dir", str(skill_dir)]
    if bare:
        cmd.append("--bare")
    if budget:
        cmd += ["--max-budget-usd", str(budget)]
    return cmd


def run_one(cmd: list, target: Path, timeout: int) -> dict:
    proc = subprocess.run(cmd, cwd=target, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"claude exited {proc.returncode}: {proc.stderr.strip()[:500]}")
    res = json.loads(proc.stdout)
    if res.get("is_error"):
        raise RuntimeError(f"run reported an error: {str(res.get('result'))[:500]}")
    return res


def usage_meta(res: dict) -> dict:
    """Tokens = input + output + cache creation + cache reads (every token the model processed)."""
    usage = res.get("usage") or {}
    parts = {k: v for k, v in usage.items() if k.endswith("tokens") and isinstance(v, int)}
    served = sorted((res.get("modelUsage") or {}).keys()) or None
    return {"tokens": sum(parts.values()) or None, "token_parts": parts,
            "seconds": round(res.get("duration_ms", 0) / 1000, 1), "cost_usd": res.get("total_cost_usd"),
            "num_turns": res.get("num_turns"), "served_models": served, "runner": "run_claude.py"}


def cli_version(claude: str) -> str | None:
    try:
        return subprocess.run([claude, "--version"], capture_output=True, text=True, timeout=60).stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run a skill over prepared eval targets")
    ap.add_argument("dest", type=Path, help="directory made by prepare.py")
    ap.add_argument("--skill", type=Path, required=True, help="path to the SKILL.md under test")
    ap.add_argument("--model", required=True, help="model id to pin; recorded in run.json and meta files")
    ap.add_argument("--mode", help="skill mode to request, e.g. quick")
    ap.add_argument("--claude", default="claude", help="claude executable")
    ap.add_argument("--bare", action="store_true", help="also pass --bare (needs ANTHROPIC_API_KEY auth)")
    ap.add_argument("--timeout", type=int, default=1800, help="seconds per target")
    ap.add_argument("--max-budget-usd", type=float, help="per-target spend cap passed to claude")
    ap.add_argument("--only", nargs="*", help="run only these target ids")
    a = ap.parse_args(argv)
    if shutil.which(a.claude) is None:
        print(f"claude executable not found: {a.claude}", file=sys.stderr)
        return 2
    dest = a.dest.resolve()
    skill = copy_skill(a.skill.resolve(), dest)
    out = dest / "out"
    out.mkdir(exist_ok=True)
    template = (HERE / "prompt.md").read_text()
    run_record = {"model": a.model, "cli_version": cli_version(a.claude), "mode": a.mode, "bare": a.bare,
                  "skill_source": str(a.skill), "skill_md_sha256": hashlib.sha256(skill.read_bytes()).hexdigest(),
                  "skill_tree_sha256": tree_sha256(skill.parent), "prompt_template": template,
                  "prompt_template_sha256": hashlib.sha256(template.encode()).hexdigest(),
                  "argv_template": build_cmd(a.claude, "<prompt>", skill.parent, a.model, a.max_budget_usd, a.bare)}
    (out / "run.json").write_text(json.dumps(run_record, indent=1) + "\n")
    failed = []
    for target in sorted((dest / "targets").iterdir()):
        tid = target.name
        if a.only and tid not in a.only:
            continue
        cmd = build_cmd(a.claude, build_prompt(skill, target, a.mode), skill.parent, a.model, a.max_budget_usd, a.bare)
        reason, findings = None, {"findings": []}
        try:
            res = run_one(cmd, target, a.timeout)
        except (RuntimeError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
            reason = f"{type(e).__name__}: {e}"[:500]
        else:
            meta = usage_meta(res) | {"model": a.model}
            (out / f"{tid}.meta.json").write_text(json.dumps(meta) + "\n")
            try:
                findings = relativize(extract_findings(res.get("result", "")), target)
            except (ValueError, json.JSONDecodeError) as e:
                (out / f"{tid}.raw.txt").write_text(res.get("result", ""))
                reason = f"unparseable reply ({e})"
        if reason:
            findings = {"findings": [], "failed": reason}
            failed.append(f"{tid}: {reason}")
        (out / f"{tid}.json").write_text(json.dumps(findings, indent=1) + "\n")
        print(f"{tid}: {len(findings['findings'])} findings" + (f" (FAILED: {reason})" if reason else ""), flush=True)
    for f in failed:
        print("FAILED", f, file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
