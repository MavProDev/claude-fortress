#!/usr/bin/env python3
"""FORTRESS repository lint (CI gate for done-criteria D1, D2 and D4-provenance).

Checks, with stable error codes:
  SKILL_FM     SKILL.md has no parseable YAML frontmatter
  SKILL_KEY    frontmatter key outside the Agent Skills spec, or a bad value
  SKILL_NAME   name breaks the spec (charset, length, hyphens, reserved word, dir match)
  SKILL_DESC   description missing, over 1,024 chars, or contains XML tags
  SKILL_LINES  SKILL.md longer than 500 lines
  AGENT_FM     plugin subagent file missing name/description, or name has ':'
  VOLATILE     hardcoded volatile fact (CVE/GHSA IDs, prices, model IDs and version
               names, calendar dates, "as of", "N% of" statistics)
  LINK         relative Markdown link that doesn't resolve inside its plugin
  JSON         JSON file that doesn't parse
  MANIFEST     marketplace/plugin manifest inconsistency
  PROVENANCE   data/ file without valid provenance block
  STALE        (warning) data/ file older than its refresh_days
  VIEWS        references/standards/*.md differ from a fresh `scripts/render_views.py` render
  STD_ID       standards ID in shipped Markdown/examples that the data pack rejects (D4);
               IDs the data pack only warns about are reported as warnings
  MODES        a mode in SKILL.md's "## Modes" table (or its description's "Modes:" list) has
               no references/phases/mode-<name>.md, or a mode file isn't in the table (PR5 P1)
  COUNTS       a stated count ("four subagents", "7 checklists", "two modes") differs from the
               files in the plugin (audit C-15 / M1)
  TIMING       a duration or time estimate in shipped Markdown ("5-10 min", "takes about 3
               hours"); the model has no reliable clock (audit M6). Real settings such as a
               timeout need `<!-- fortress-lint: allow timing -- reason -->`

Sources for the rules (fetched 2026-12; see audit/evidence/A1-claude-ci-models.md):
  agentskills.io/specification: name <=64, lowercase/digits/hyphens, no leading,
  trailing or consecutive hyphens, matches parent dir; description 1..1024;
  compatibility <=500; allowed keys name, description, license, compatibility,
  metadata, allowed-tools. platform.claude.com best practices: no XML tags,
  reserved words "anthropic"/"claude", SKILL.md body under 500 lines.

The legacy root SKILL.md (v1) is frozen and deliberately not linted.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import List, Optional
from urllib.parse import unquote

try:
    import yaml
except ImportError:  # pragma: no cover - CI installs it
    sys.exit("fortress_lint needs PyYAML: pip install -r tools/requirements.txt")

SPEC_KEYS = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
RESERVED_NAME_WORDS = {"anthropic", "claude"}
NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
XML_TAG_RE = re.compile(r"</?[A-Za-z][^>]*>")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_SKILL_LINES = 500
MAX_DESC = 1024
MAX_COMPAT = 500

_MONTH = (r"(Jan(uary)?|Feb(ruary)?|Mar(ch)?|Apr(il)?|May|June?|July?|Aug(ust)?|"
          r"Sep(t(ember)?)?|Oct(ober)?|Nov(ember)?|Dec(ember)?)")

# Volatile facts that go stale and must come from live lookups or data/ instead.
VOLATILE_PATTERNS = [
    ("CVE ID (use live OSV/NVD lookups)", re.compile(r"\bCVE-\d{4}-\d{4,}\b")),
    ("GHSA ID (use live lookups)", re.compile(r"\bGHSA(-[a-z0-9]{4}){3}\b")),
    ("price", re.compile(r"\$\s?\d+(\.\d+)?\s*(/|per)\s*(1?M\b|million|MTok|1K|thousand)", re.I)),
    ("dated model snapshot ID", re.compile(r"\bclaude-[a-z0-9.-]*-20\d{6}\b")),
    ("'as of <date>' claim", re.compile(
        r"\bas of\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{4}\b|\bas of\s+(19|20)\d{2}\b", re.I)),
    # Audit C-02: the legacy skill's stale facts were mostly dated events, deadlines,
    # vendor model versions and market statistics, none of which the first patterns caught.
    ("model ID (use the platform's current model list)", re.compile(
        r"\bclaude-(opus|sonnet|haiku|instant|fable)\b[a-z0-9.-]*|\bclaude-\d[a-z0-9.-]*", re.I)),
    ("vendor model version name", re.compile(
        r"\b(Opus|Sonnet|Haiku|Fable|Gemini|Llama|Mistral)\s+\d+(\.\d+)*\b|\bGPT-\d+(\.\d+)*\b|\bo[1-9]-(mini|pro)\b")),
    ("calendar date (dated events and deadlines go stale)", re.compile(
        r"\b" + _MONTH + r"\.?\s+\d{1,2}(st|nd|rd|th)?,?\s+(19|20)\d{2}\b"
        r"|\b\d{1,2}\s+" + _MONTH + r"\.?,?\s+(19|20)\d{2}\b"
        r"|\b" + _MONTH + r"\.?\s+(19|20)\d{2}\b")),
    ("'N% of' statistic (cite data/ or a live source)", re.compile(r"\b\d+(\.\d+)?\s?%\s+of\b", re.I)),
]
ALLOW_RE = re.compile(r"<!--\s*fortress-lint:\s*allow volatile\s*--\s*(\S.*?)\s*-->")
# `allow std-id` accepts warn-level IDs (reviewed: no better Base/Variant fits) in the paragraph below it; unknown or
# retired IDs are still errors. `allow retired-id` is for prose that names a retired ID on purpose.
STD_ALLOW_RE = re.compile(r"<!--\s*fortress-lint:\s*allow std-id\s*--\s*(\S.*?)\s*-->")
RETIRED_ALLOW_RE = re.compile(r"<!--\s*fortress-lint:\s*allow retired-id\s*--\s*(\S.*?)\s*-->")
ALLOW_NO_REASON_RE = re.compile(r"<!--\s*fortress-lint:\s*allow volatile\s*-->")
COUNT_ALLOW_RE = re.compile(r"<!--\s*fortress-lint:\s*allow count\s*--\s*(\S.*?)\s*-->")
TIMING_ALLOW_RE = re.compile(r"<!--\s*fortress-lint:\s*allow timing\s*--\s*(\S.*?)\s*-->")

# Audit M6: durations and time estimates. A number (or range) followed by a time unit, or a
# "takes about N" style estimate. Days and longer aren't included: those are review cadences
# and deadlines, which the VOLATILE dates rule and the data pack cover.
TIMING_RE = re.compile(
    r"\b\d+(\.\d+)?\s*(?:(?:[-\u2013]|to)\s*\d+(\.\d+)?\s*)?-?\s*"
    r"(seconds?|secs?|minutes?|mins?|hours?|hrs?)\b"
    r"|\b(takes?|took|will take|should take)\s+(about|around|roughly|approximately|~)\s*\d"
    r"|\bETA\b", re.I)

# Audit C-15: counts stated in prose must match the files. Number words from two up ("one" is
# too often not a count: "one component per dispatch"), or digits, then an optional modifier word.
NUMBER_WORDS = {w: n for n, w in enumerate(
    "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen "
    "sixteen seventeen eighteen nineteen twenty".split()) if n >= 2}
COUNT_RE = re.compile(
    r"\b(" + "|".join(NUMBER_WORDS) + r"|\d+)\s+(?:[A-Za-z][\w-]*\s+)?"
    r"(subagents?|agents?|checklists?|modes?)\b", re.I)
COUNTED = {"subagent": "agents", "agent": "agents", "checklist": "checklists", "mode": "modes"}
MODES_HEADING_RE = re.compile(r"^##\s+Modes\s*$")
MODE_ROW_RE = re.compile(r"^\|\s*`([a-z][a-z0-9-]*)`\s*\|")
DESC_MODES_RE = re.compile(r"\bModes:\s*([a-z0-9, -]+?)\.", re.I)

# Inline links and images ([t](x), ![alt](x)) plus reference definitions ([ref]: x). Audit A13.
LINK_RE = re.compile(r"!?\[[^\]]*\]\(<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\)")
REF_DEF_RE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+[\"'(].*)?$")
PROVENANCE_FIELDS = {
    "source_url": str, "source_title": str, "version": str, "fetched": str,
    "sha256": str, "license": str, "refresh_days": int, "generator": str,
}


@dataclass
class Issue:
    code: str
    path: str
    msg: str
    line: Optional[int] = None

    def __str__(self):
        loc = f"{self.path}:{self.line}" if self.line else self.path
        return f"{self.code} {loc}: {self.msg}"


@dataclass
class Result:
    errors: List[Issue] = field(default_factory=list)
    warnings: List[Issue] = field(default_factory=list)


def rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()


def split_frontmatter(text: str):
    """Return (frontmatter_dict, error_message). Frontmatter must open on line 1."""
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        return None, "file must start with '---' frontmatter"
    lines = text.splitlines()
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            try:
                data = yaml.safe_load("\n".join(lines[1:i])) or {}
            except yaml.YAMLError as e:
                return None, f"frontmatter is not valid YAML: {e}"
            if not isinstance(data, dict):
                return None, "frontmatter must be a mapping"
            return data, None
    return None, "frontmatter is not closed with '---'"


def check_skill(root: Path, path: Path, res: Result):
    r = rel(root, path)
    text = path.read_text(encoding="utf-8")
    n_lines = len(text.splitlines())
    if n_lines > MAX_SKILL_LINES:
        res.errors.append(Issue("SKILL_LINES", r, f"{n_lines} lines > {MAX_SKILL_LINES}"))
    fm, err = split_frontmatter(text)
    if err:
        res.errors.append(Issue("SKILL_FM", r, err))
        return
    for k in fm:
        if k not in SPEC_KEYS:
            res.errors.append(Issue("SKILL_KEY", r, f"key '{k}' is not in the Agent Skills spec"))
    comp = fm.get("compatibility")
    if comp is not None and (not isinstance(comp, str) or len(comp) > MAX_COMPAT):
        res.errors.append(Issue("SKILL_KEY", r, "compatibility must be a string <= 500 chars"))
    meta = fm.get("metadata")
    if meta is not None and not isinstance(meta, dict):
        res.errors.append(Issue("SKILL_KEY", r, "metadata must be a mapping"))
    at = fm.get("allowed-tools")
    if at is not None and not isinstance(at, str):
        res.errors.append(Issue("SKILL_KEY", r, "allowed-tools must be a space-separated string"))

    name = fm.get("name")
    if not isinstance(name, str) or not name:
        res.errors.append(Issue("SKILL_NAME", r, "name is required"))
    else:
        if len(name) > 64 or not NAME_RE.match(name):
            res.errors.append(Issue("SKILL_NAME", r,
                                    f"name '{name}' must be <=64 chars of a-z, 0-9 and single inner hyphens"))
        # Substring match (audit A26): the cited rule says only "no reserved words",
        # so the conservative reading also rejects e.g. "claudefortress".
        if any(w in name for w in RESERVED_NAME_WORDS):
            res.errors.append(Issue("SKILL_NAME", r, f"name '{name}' contains a reserved word"))
        if name != path.parent.name:
            res.errors.append(Issue("SKILL_NAME", r,
                                    f"name '{name}' must match directory '{path.parent.name}'"))

    desc = fm.get("description")
    if not isinstance(desc, str) or not desc.strip():
        res.errors.append(Issue("SKILL_DESC", r, "description is required"))
    else:
        if len(desc) > MAX_DESC:
            res.errors.append(Issue("SKILL_DESC", r, f"description is {len(desc)} chars > {MAX_DESC}"))
        if XML_TAG_RE.search(desc):
            res.errors.append(Issue("SKILL_DESC", r, "description must not contain XML tags"))


def check_agent(root: Path, path: Path, res: Result):
    r = rel(root, path)
    fm, err = split_frontmatter(path.read_text(encoding="utf-8"))
    if err:
        res.errors.append(Issue("AGENT_FM", r, err))
        return
    name, desc = fm.get("name"), fm.get("description")
    if not isinstance(name, str) or not name or len(name) > 256 or ":" in name:
        res.errors.append(Issue("AGENT_FM", r, "name is required, <=256 chars, no ':'"))
    if not isinstance(desc, str) or not desc.strip():
        res.errors.append(Issue("AGENT_FM", r, "description is required"))


FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")


def iter_lines_outside_fences(text: str):
    """Yield (line_no, line, in_fence). A fence closes only on the same marker
    character with at least the opening length (CommonMark), so ``` inside a
    ~~~ block doesn't end it (audit A13)."""
    fence = None
    for i, line in enumerate(text.splitlines(), 1):
        m = FENCE_RE.match(line)
        if m:
            mark = m.group(1)
            if fence is None:
                fence = mark
                continue
            if mark[0] == fence[0] and len(mark) >= len(fence) and not line.strip()[len(mark):].strip():
                fence = None
                continue
        yield i, line, fence is not None


def check_volatile(root: Path, path: Path, res: Result):
    r = rel(root, path)
    lines = path.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines, 1):
        hits = [label for label, rx in VOLATILE_PATTERNS if rx.search(line)]
        if not hits:
            continue
        prev = lines[i - 2] if i >= 2 else ""
        if ALLOW_RE.search(line) or ALLOW_RE.search(prev):
            continue
        hint = " (allow comment needs '-- reason')" if ALLOW_NO_REASON_RE.search(line + prev) else ""
        res.errors.append(Issue("VOLATILE", r, f"{', '.join(hits)}{hint}", i))


def check_links(root: Path, path: Path, boundary: Path, res: Result):
    r = rel(root, path)
    text = path.read_text(encoding="utf-8")
    for i, line, in_fence in iter_lines_outside_fences(text):
        if in_fence:
            continue
        line = re.sub(r"`[^`]*`", "", line)  # ignore inline code
        targets = LINK_RE.findall(line)
        m = REF_DEF_RE.match(line)
        if m:
            targets.append(m.group(1))
        for target in targets:
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I) or target.startswith("#"):
                continue
            t = unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not t:
                continue
            dest = (path.parent / t).resolve()
            try:
                dest.relative_to(boundary.resolve())
            except ValueError:
                res.errors.append(Issue("LINK", r, f"link '{target}' leaves {rel(root, boundary)}", i))
                continue
            if not dest.exists():
                res.errors.append(Issue("LINK", r, f"link '{target}' does not resolve", i))


def load_json(root: Path, path: Path, res: Result):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        res.errors.append(Issue("JSON", rel(root, path), f"invalid JSON: {e}"))
        return None


def check_manifests(root: Path, res: Result, parsed: dict):
    mp_path = root / ".claude-plugin" / "marketplace.json"
    mp = parsed.get(mp_path)
    if mp_path.exists() and mp is not None:
        r = rel(root, mp_path)
        is_obj = isinstance(mp, dict)
        if not is_obj:
            res.errors.append(Issue("MANIFEST", r, "marketplace.json must be a JSON object"))
            mp = {}
        for k in ("name", "owner", "plugins"):
            if is_obj and k not in mp:
                res.errors.append(Issue("MANIFEST", r, f"marketplace.json missing '{k}'"))
        plugins = mp.get("plugins", []) or []
        if not isinstance(plugins, list):
            res.errors.append(Issue("MANIFEST", r, "'plugins' must be a list"))
            plugins = []
        for entry in plugins:
            if not isinstance(entry, dict):
                res.errors.append(Issue("MANIFEST", r, f"plugin entry {entry!r} must be an object"))
                continue
            src = entry.get("source")
            if isinstance(src, str):
                if ".." in src or not src.startswith("./"):
                    res.errors.append(Issue("MANIFEST", r, f"source '{src}' must be ./relative without '..'"))
                    continue
                pdir = root / src
                if not pdir.is_dir():
                    res.errors.append(Issue("MANIFEST", r, f"source '{src}' does not exist"))
                    continue
                pj_path = pdir / ".claude-plugin" / "plugin.json"
                if not pj_path.is_file():
                    res.errors.append(Issue("MANIFEST", r, f"source '{src}' has no .claude-plugin/plugin.json"))
                    continue
                if pj_path in parsed:
                    pj = parsed[pj_path]
                else:  # plugin outside plugins/: parse it here so its checks still run
                    pj = parsed[pj_path] = load_json(root, pj_path, res)
                if not isinstance(pj, dict):
                    continue  # unparseable or non-object: reported by the plugin.json loop below
                if pj and "version" in entry and pj.get("version") != entry["version"]:
                    res.errors.append(Issue("MANIFEST", r,
                                            f"entry version {entry['version']} != plugin.json {pj.get('version')}"))
                if pj and pj.get("name") != entry.get("name"):
                    res.errors.append(Issue("MANIFEST", r, "entry name differs from plugin.json name"))
    for p, data in parsed.items():
        if p.name == "plugin.json" and p.parent.name == ".claude-plugin" and data is not None:
            if not isinstance(data, dict):
                res.errors.append(Issue("MANIFEST", rel(root, p), "plugin.json must be a JSON object"))
                continue
            r = rel(root, p)
            if not data.get("name"):
                res.errors.append(Issue("MANIFEST", r, "plugin.json needs 'name'"))
            v = data.get("version")
            if v is not None and not (isinstance(v, str) and SEMVER_RE.match(v)):
                res.errors.append(Issue("MANIFEST", r, f"version '{v}' is not semver"))


def check_provenance(root: Path, path: Path, data, today: date, res: Result):
    r = rel(root, path)
    prov = data.get("provenance") if isinstance(data, dict) else None
    if not isinstance(prov, dict):
        res.errors.append(Issue("PROVENANCE", r, "top-level 'provenance' object required"))
        return
    for k, typ in PROVENANCE_FIELDS.items():
        if not isinstance(prov.get(k), typ) or (typ is str and not prov[k].strip()):
            res.errors.append(Issue("PROVENANCE", r, f"provenance.{k} must be a non-empty {typ.__name__}"))
    url = prov.get("source_url")
    if isinstance(url, str) and not url.startswith("https://"):
        res.errors.append(Issue("PROVENANCE", r, "source_url must be https"))
    sha = prov.get("sha256")
    if isinstance(sha, str) and not SHA256_RE.match(sha):
        res.errors.append(Issue("PROVENANCE", r, "sha256 must be 64 lowercase hex chars"))
    fetched = prov.get("fetched")
    if isinstance(fetched, str):
        try:
            d = datetime.strptime(fetched, "%Y-%m-%d").date()
        except ValueError:
            res.errors.append(Issue("PROVENANCE", r, "fetched must be YYYY-MM-DD"))
            return
        if d > today:
            res.errors.append(Issue("PROVENANCE", r, f"fetched {fetched} is in the future"))
        rd = prov.get("refresh_days")
        if isinstance(rd, int) and (today - d).days > rd:
            res.warnings.append(Issue("STALE", r, f"fetched {fetched}, older than refresh_days={rd}"))


def _standards_module(skill_dir: Path):
    """Import a skill's scripts/standards.py if it has a data pack; else None."""
    mod_path = skill_dir / "scripts" / "standards.py"
    if not mod_path.exists() or not (skill_dir / "data").is_dir():
        return None
    import importlib.util
    spec = importlib.util.spec_from_file_location(f"_std_{abs(hash(str(skill_dir)))}", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_views(root: Path, skill_dir: Path, res: Result):
    mod_path = skill_dir / "scripts" / "render_views.py"
    if not mod_path.exists():
        return
    import importlib.util
    spec = importlib.util.spec_from_file_location(f"_views_{abs(hash(str(skill_dir)))}", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for name in mod.stale(skill_dir / "references" / "standards"):
        res.errors.append(Issue("VIEWS", rel(root, skill_dir / "references" / "standards" / name),
                                "out of date or missing; run scripts/render_views.py"))


def check_std_ids(root: Path, skill_dir: Path, res: Result):
    std = _standards_module(skill_dir)
    if std is None:
        return
    # Generated views mirror data/ (already validated there) and list Discouraged CWEs on purpose.
    gen = skill_dir / "references" / "standards"
    targets = [p for p in skill_dir.rglob("*.md")
               if "data" not in p.relative_to(skill_dir).parts and gen not in p.parents]
    targets += list((skill_dir / "assets" / "examples").rglob("*.json")) if (skill_dir / "assets" / "examples").is_dir() else []
    for p in sorted(targets):
        lines = p.read_text(encoding="utf-8").splitlines()
        allow_warn = allow_error = False  # set by a comment, held until the paragraph ends (a blank line)
        for i, line in enumerate(lines, 1):
            if not line.strip():
                allow_warn = allow_error = False
                continue
            if STD_ALLOW_RE.search(line):
                allow_warn = True
                continue
            if RETIRED_ALLOW_RE.search(line):
                allow_error = allow_warn = True
                continue
            for sid in std.find_ids(line):
                try:
                    r = std.check(sid)
                except FileNotFoundError:
                    continue  # that data file isn't in this pack
                if r["level"] == "error" and not allow_error:
                    res.errors.append(Issue("STD_ID", rel(root, p), f"{sid}: {r['message']}", i))
                elif r["level"] == "warn" and not allow_warn:
                    res.warnings.append(Issue("STD_ID", rel(root, p), f"{sid}: {r['message']}", i))


def _allowed(lines: list, i: int, rx) -> bool:
    prev = lines[i - 2] if i >= 2 else ""
    return bool(rx.search(lines[i - 1]) or rx.search(prev))


def check_timing(root: Path, path: Path, res: Result):
    """Audit M6: no fabricated timing. Fenced code is checked too (commands can carry estimates)."""
    r = rel(root, path)
    lines = path.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines, 1):
        m = TIMING_RE.search(line)
        if m and not _allowed(lines, i, TIMING_ALLOW_RE):
            res.errors.append(Issue("TIMING", r, f"'{m.group(0)}': don't state durations or time estimates "
                                                 "(state counts instead)", i))


def plugin_counts(plugin: Path) -> dict:
    skills = sorted(plugin.glob("skills/*"))
    def per_skill(pattern, exclude=()):
        n = {len([p for p in s.glob(pattern) if p.name not in exclude]) for s in skills if s.is_dir()}
        return n.pop() if len(n) == 1 else None  # ambiguous across skills: don't check
    return {"agents": len(list(plugin.glob("agents/*.md"))),
            "checklists": per_skill("references/checklists/*.md", exclude=("README.md",)),
            "modes": per_skill("references/phases/mode-*.md")}


def check_counts(root: Path, path: Path, counts: dict, res: Result):
    r = rel(root, path)
    lines = path.read_text(encoding="utf-8").splitlines()
    for i, line, in_fence in iter_lines_outside_fences(path.read_text(encoding="utf-8")):
        if in_fence:
            continue
        for m in COUNT_RE.finditer(line):
            word, noun = m.group(1).lower(), m.group(2).lower().rstrip("s")
            stated = int(word) if word.isdigit() else NUMBER_WORDS[word]
            actual = counts.get(COUNTED[noun])
            if actual is not None and stated != actual and not _allowed(lines, i, COUNT_ALLOW_RE):
                res.errors.append(Issue("COUNTS", r, f"'{m.group(0)}' but the plugin has {actual} "
                                                     f"{COUNTED[noun]}", i))


def check_modes(root: Path, skill: Path, desc, res: Result):
    """PR5 P1: every mode SKILL.md names has a written procedure, and every procedure is named."""
    r = rel(root, skill)
    text = skill.read_text(encoding="utf-8")
    table, in_section = {}, False
    for i, line, in_fence in iter_lines_outside_fences(text):
        if in_fence:
            continue
        if line.startswith("## "):
            in_section = bool(MODES_HEADING_RE.match(line))
            continue
        m = MODE_ROW_RE.match(line) if in_section else None
        if m:
            table[m.group(1)] = i
    phases = skill.parent / "references" / "phases"
    files = {p.name[len("mode-"):-len(".md")] for p in phases.glob("mode-*.md")} if phases.is_dir() else set()
    for mode, line in sorted(table.items()):
        if mode not in files:
            res.errors.append(Issue("MODES", r, f"mode '{mode}' has no references/phases/mode-{mode}.md", line))
    for mode in sorted(files - set(table)):
        res.errors.append(Issue("MODES", r, f"references/phases/mode-{mode}.md isn't in the '## Modes' table"))
    m = DESC_MODES_RE.search(desc) if isinstance(desc, str) else None
    if m:
        named = {x.strip() for x in m.group(1).split(",") if x.strip()}
        if named != set(table):
            res.errors.append(Issue("MODES", r, f"description names modes {sorted(named)} but the table has "
                                                 f"{sorted(table)}"))


def lint(root: Path, today: Optional[date] = None) -> Result:
    today = today or date.today()
    root = root.resolve()
    res = Result()
    plugins_dir = root / "plugins"

    json_files = sorted(set((root / ".claude-plugin").glob("*.json")) | set(plugins_dir.rglob("*.json")))
    parsed = {p: load_json(root, p, res) for p in json_files}
    check_manifests(root, res, parsed)

    for skill in sorted(plugins_dir.glob("*/skills/*/SKILL.md")):
        check_skill(root, skill, res)
        fm, _ = split_frontmatter(skill.read_text(encoding="utf-8"))
        check_modes(root, skill, (fm or {}).get("description"), res)
        check_std_ids(root, skill.parent, res)
        check_views(root, skill.parent, res)
    for agent in sorted(plugins_dir.glob("*/agents/**/*.md")):
        check_agent(root, agent, res)

    for md in sorted(plugins_dir.rglob("*.md")):
        parts = md.relative_to(plugins_dir).parts
        boundary = plugins_dir / parts[0]
        check_links(root, md, boundary, res)
        if "data" not in parts and "fixtures" not in parts:
            check_volatile(root, md, res)
            # Generated standards views mirror the data pack (requirement values such as a STIG
            # session timeout); VIEWS keeps them identical to a fresh render.
            if not any(a == "references" and b == "standards" for a, b in zip(parts, parts[1:])):
                check_timing(root, md, res)
                check_counts(root, md, plugin_counts(boundary), res)

    for p, data in parsed.items():
        parts = p.relative_to(root).parts
        if "data" in parts and "_schema" not in parts and data is not None and p.parts[-2] != "fixtures":
            check_provenance(root, p, data, today, res)
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--today", help="override today's date (YYYY-MM-DD), for tests")
    args = ap.parse_args(argv)
    today = datetime.strptime(args.today, "%Y-%m-%d").date() if args.today else None
    res = lint(Path(args.root), today)
    for w in res.warnings:
        print(f"warning: {w}")
    for e in res.errors:
        print(f"error: {e}")
    print(f"fortress-lint: {len(res.errors)} error(s), {len(res.warnings)} warning(s)")
    return 1 if res.errors else 0


if __name__ == "__main__":
    sys.exit(main())
