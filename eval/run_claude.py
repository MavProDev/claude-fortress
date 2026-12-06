#!/usr/bin/env python3
"""Run a skill over prepared eval targets with headless Claude Code, using your own credentials.

  python3 eval/prepare.py /tmp/run1
  python3 eval/run_claude.py /tmp/run1 --skill SKILL.md --mode quick
  python3 eval/prepare.py /tmp/run1 --collect eval/results/<label>
  python3 eval/score.py score eval/results/<label>

Each target runs in its own `claude -p` process with only Read/Glob/Grep allowed, so the reviewer
can't edit files, run code or reach the network. The JSON result's usage and cost go to
t-NN.meta.json and the reviewer's findings to t-NN.json. A reply that isn't valid findings JSON is
kept as t-NN.raw.txt and scored as "no findings": a crashed run must not look like a clean one,
so failures are listed at the end and the exit code is 1.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOLS = "Read,Glob,Grep"


def build_prompt(skill: Path, target: Path, mode: str | None) -> str:
    mode_line = f"Use the skill's `{mode}` mode." if mode else ""
    return ((HERE / "prompt.md").read_text().replace("{skill_path}", str(skill))
            .replace("{target_dir}", str(target)).replace("{mode_line}", mode_line))


def extract_findings(text: str) -> dict:
    """The final message should be bare JSON; tolerate a code fence or leading prose."""
    t = text.strip()
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", t, re.S)
    if m:
        t = m.group(1)
    elif not t.startswith("{"):
        t = t[t.find("{"):] if "{" in t else t
    data = json.loads(t)
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("no findings list")
    for f in data["findings"]:
        if not isinstance(f, dict) or "file" not in f or "line" not in f:
            raise ValueError(f"finding lacks file/line: {f!r}")
    return data


def run_one(claude: str, skill: Path, target: Path, mode: str | None, timeout: int, budget: float | None) -> dict:
    cmd = [claude, "-p", build_prompt(skill, target, mode), "--output-format", "json",
           "--allowedTools", TOOLS, "--add-dir", str(skill.parent)]
    if budget:
        cmd += ["--max-budget-usd", str(budget)]
    proc = subprocess.run(cmd, cwd=target, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"claude exited {proc.returncode}: {proc.stderr.strip()[:500]}")
    res = json.loads(proc.stdout)
    if res.get("is_error"):
        raise RuntimeError(f"run reported an error: {str(res.get('result'))[:500]}")
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run a skill over prepared eval targets")
    ap.add_argument("dest", type=Path, help="directory made by prepare.py")
    ap.add_argument("--skill", type=Path, required=True, help="path to the SKILL.md under test")
    ap.add_argument("--mode", help="skill mode to request, e.g. quick")
    ap.add_argument("--claude", default="claude", help="claude executable")
    ap.add_argument("--timeout", type=int, default=1800, help="seconds per target")
    ap.add_argument("--max-budget-usd", type=float, help="per-target spend cap passed to claude")
    ap.add_argument("--only", nargs="*", help="run only these target ids")
    a = ap.parse_args(argv)
    skill = a.skill.resolve()
    out = a.dest / "out"
    out.mkdir(exist_ok=True)
    failed = []
    for target in sorted((a.dest / "targets").iterdir()):
        tid = target.name
        if a.only and tid not in a.only:
            continue
        try:
            res = run_one(a.claude, skill, target.resolve(), a.mode, a.timeout, a.max_budget_usd)
        except (RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
            failed.append(f"{tid}: {e}")
            continue
        usage = res.get("usage") or {}
        tokens = sum(v for k, v in usage.items() if k.endswith("tokens") and isinstance(v, int)) or None
        meta = {"tokens": tokens, "seconds": round(res.get("duration_ms", 0) / 1000, 1),
                "cost_usd": res.get("total_cost_usd"), "num_turns": res.get("num_turns"), "runner": "run_claude.py"}
        (out / f"{tid}.meta.json").write_text(json.dumps(meta) + "\n")
        try:
            findings = extract_findings(res.get("result", ""))
        except (ValueError, json.JSONDecodeError) as e:
            (out / f"{tid}.raw.txt").write_text(res.get("result", ""))
            findings = {"findings": []}
            failed.append(f"{tid}: unparseable reply ({e}); scored as no findings")
        (out / f"{tid}.json").write_text(json.dumps(findings, indent=1) + "\n")
        print(f"{tid}: {len(findings['findings'])} findings, {meta['seconds']}s", flush=True)
    for f in failed:
        print("FAILED", f, file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
