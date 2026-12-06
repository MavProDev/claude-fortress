"""Tests for tools/fortress_lint.py.

Each test builds a tiny repo tree in a temp dir and checks that the lint
reports (or does not report) the expected error code. Codes are stable so
tests don't break when message wording changes.
"""
import json
import os
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fortress_lint as fl  # noqa: E402

GOOD_SKILL = """---
name: fortress
description: Audits a repository and produces verifiable compliance evidence.
license: MIT
---
# FORTRESS

See [phases](references/phases/overview.md).
"""


def make_tree(root: Path, files: dict):
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, (dict, list)):
            content = json.dumps(content)
        p.write_text(content, encoding="utf-8")


def base_files():
    return {
        ".claude-plugin/marketplace.json": {
            "name": "fortress", "owner": {"name": "o"},
            "plugins": [{"name": "fortress", "source": "./plugins/fortress"}],
        },
        "plugins/fortress/.claude-plugin/plugin.json": {"name": "fortress", "version": "2.0.0"},
        "plugins/fortress/skills/fortress/SKILL.md": GOOD_SKILL,
        "plugins/fortress/skills/fortress/references/phases/overview.md": "# Phases\n",
    }


def good_provenance(**over):
    p = {
        "source_url": "https://example.org/cwe.zip",
        "source_title": "Example",
        "version": "5.0",
        "fetched": "2026-12-01",
        "sha256": "a" * 64,
        "license": "Example terms",
        "refresh_days": 90,
        "generator": "scripts/refresh_data.py cwe",
    }
    p.update(over)
    return p


class LintCase(unittest.TestCase):
    def run_lint(self, files, today=date(2026, 12, 6)):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            make_tree(root, files)
            return fl.lint(root, today=today)

    def codes(self, result):
        return {i.code for i in result.errors}

    def warn_codes(self, result):
        return {i.code for i in result.warnings}


class TestBaseline(LintCase):
    def test_clean_tree_passes(self):
        r = self.run_lint(base_files())
        self.assertEqual(r.errors, [], [str(e) for e in r.errors])


class TestSkillFrontmatter(LintCase):
    def with_skill(self, text, dirname="fortress"):
        f = base_files()
        del f["plugins/fortress/skills/fortress/SKILL.md"]
        f[f"plugins/fortress/skills/{dirname}/SKILL.md"] = text
        f[f"plugins/fortress/skills/{dirname}/references/phases/overview.md"] = "x\n"
        return f

    def test_unknown_key_rejected(self):
        t = GOOD_SKILL.replace("license: MIT", "license: MIT\ncontext: fork")
        self.assertIn("SKILL_KEY", self.codes(self.run_lint(self.with_skill(t))))

    def test_missing_description(self):
        t = "---\nname: fortress\n---\nbody\n"
        self.assertIn("SKILL_DESC", self.codes(self.run_lint(self.with_skill(t))))

    def test_description_1024_ok_1025_fails(self):
        ok = GOOD_SKILL.replace(
            "Audits a repository and produces verifiable compliance evidence.", "a" * 1024)
        bad = GOOD_SKILL.replace(
            "Audits a repository and produces verifiable compliance evidence.", "a" * 1025)
        self.assertNotIn("SKILL_DESC", self.codes(self.run_lint(self.with_skill(ok))))
        self.assertIn("SKILL_DESC", self.codes(self.run_lint(self.with_skill(bad))))

    def test_description_xml_tag_rejected(self):
        t = GOOD_SKILL.replace("Audits a repository", "Audits <b>a</b> repository")
        self.assertIn("SKILL_DESC", self.codes(self.run_lint(self.with_skill(t))))

    def test_name_rules(self):
        for bad in ["Fortress", "-fortress", "fortress-", "for--tress", "a" * 65, "for_tress"]:
            t = GOOD_SKILL.replace("name: fortress", f"name: {bad}")
            with self.subTest(name=bad):
                self.assertIn("SKILL_NAME", self.codes(self.run_lint(self.with_skill(t))))

    def test_name_must_match_dir(self):
        self.assertIn("SKILL_NAME", self.codes(self.run_lint(self.with_skill(GOOD_SKILL, "other"))))

    def test_reserved_word_in_name(self):
        t = GOOD_SKILL.replace("name: fortress", "name: claude-fortress")
        r = self.run_lint(self.with_skill(t, "claude-fortress"))
        self.assertIn("SKILL_NAME", self.codes(r))

    def test_line_budget_500(self):
        head = GOOD_SKILL
        n = len(head.splitlines())
        ok = head + "x\n" * (500 - n)
        bad = head + "x\n" * (501 - n)
        self.assertNotIn("SKILL_LINES", self.codes(self.run_lint(self.with_skill(ok))))
        self.assertIn("SKILL_LINES", self.codes(self.run_lint(self.with_skill(bad))))

    def test_no_frontmatter(self):
        self.assertIn("SKILL_FM", self.codes(self.run_lint(self.with_skill("# no fm\n"))))

    def test_compatibility_max_500(self):
        t = GOOD_SKILL.replace("license: MIT", "license: MIT\ncompatibility: " + "c" * 501)
        self.assertIn("SKILL_KEY", self.codes(self.run_lint(self.with_skill(t))))


class TestAgents(LintCase):
    def test_agent_needs_name_and_description(self):
        f = base_files()
        f["plugins/fortress/agents/fortress-verifier.md"] = "---\nname: fortress-verifier\n---\nx\n"
        self.assertIn("AGENT_FM", self.codes(self.run_lint(f)))

    def test_agent_name_no_colon(self):
        f = base_files()
        f["plugins/fortress/agents/v.md"] = "---\nname: a:b\ndescription: d\n---\nx\n"
        self.assertIn("AGENT_FM", self.codes(self.run_lint(f)))

    def test_good_agent(self):
        f = base_files()
        f["plugins/fortress/agents/v.md"] = "---\nname: fortress-verifier\ndescription: d\ntools: Read, Grep\n---\nx\n"
        self.assertEqual(self.codes(self.run_lint(f)), set())


class TestVolatile(LintCase):
    def add_ref(self, text):
        f = base_files()
        f["plugins/fortress/skills/fortress/references/x.md"] = text
        return f

    def test_cve_id_flagged(self):
        self.assertIn("VOLATILE", self.codes(self.run_lint(self.add_ref("Check CVE-2025-12345 now\n"))))

    def test_ghsa_flagged(self):
        self.assertIn("VOLATILE", self.codes(self.run_lint(self.add_ref("GHSA-abcd-efgh-ijkl\n"))))

    def test_price_flagged(self):
        self.assertIn("VOLATILE", self.codes(self.run_lint(self.add_ref("costs $3 per million tokens\n"))))

    def test_dated_model_flagged(self):
        self.assertIn("VOLATILE", self.codes(self.run_lint(self.add_ref("use claude-sonnet-4-20250514\n"))))

    def test_as_of_flagged(self):
        self.assertIn("VOLATILE", self.codes(self.run_lint(self.add_ref("As of March 2026 the tool\n"))))

    def test_allow_comment_with_reason(self):
        t = "Example: CVE-2021-44228 <!-- fortress-lint: allow volatile -- illustrative ID in a format example -->\n"
        self.assertNotIn("VOLATILE", self.codes(self.run_lint(self.add_ref(t))))

    def test_allow_comment_needs_reason(self):
        t = "CVE-2021-44228 <!-- fortress-lint: allow volatile -->\n"
        self.assertIn("VOLATILE", self.codes(self.run_lint(self.add_ref(t))))

    def test_allow_on_previous_line(self):
        t = "<!-- fortress-lint: allow volatile -- format example -->\nCVE-2021-44228\n"
        self.assertNotIn("VOLATILE", self.codes(self.run_lint(self.add_ref(t))))

    def test_data_dir_exempt(self):
        f = base_files()
        f["plugins/fortress/skills/fortress/data/README.md"] = "CVE-2021-44228\n"
        self.assertNotIn("VOLATILE", self.codes(self.run_lint(f)))

    def test_legacy_root_skill_not_linted(self):
        f = base_files()
        f["SKILL.md"] = "---\nname: x\ncontext: fork\n---\nCVE-2021-44228\n"
        self.assertEqual(self.codes(self.run_lint(f)), set())


class TestLinks(LintCase):
    def test_broken_relative_link(self):
        f = base_files()
        f["plugins/fortress/skills/fortress/references/phases/overview.md"] = "[x](missing.md)\n"
        self.assertIn("LINK", self.codes(self.run_lint(f)))

    def test_anchor_and_external_ignored(self):
        f = base_files()
        f["plugins/fortress/skills/fortress/references/phases/overview.md"] = (
            "[a](#top) [b](https://example.org) [c](../phases/overview.md#sec) [d](mailto:x@y.z)\n")
        self.assertNotIn("LINK", self.codes(self.run_lint(f)))

    def test_link_in_code_fence_ignored(self):
        f = base_files()
        f["plugins/fortress/skills/fortress/references/phases/overview.md"] = "```\n[x](missing.md)\n```\n"
        self.assertNotIn("LINK", self.codes(self.run_lint(f)))

    def test_link_outside_plugin_flagged(self):
        f = base_files()
        f["README.md"] = "x"
        f["plugins/fortress/skills/fortress/references/phases/overview.md"] = "[x](../../../../../README.md)\n"
        self.assertIn("LINK", self.codes(self.run_lint(f)))


class TestJsonAndManifests(LintCase):
    def test_bad_json(self):
        f = base_files()
        f["plugins/fortress/.claude-plugin/plugin.json"] = "{not json"
        self.assertIn("JSON", self.codes(self.run_lint(f)))

    def test_marketplace_source_must_exist(self):
        f = base_files()
        f[".claude-plugin/marketplace.json"]["plugins"][0]["source"] = "./plugins/nope"
        self.assertIn("MANIFEST", self.codes(self.run_lint(f)))

    def test_versions_must_agree(self):
        f = base_files()
        f[".claude-plugin/marketplace.json"]["plugins"][0]["version"] = "1.0.0"
        self.assertIn("MANIFEST", self.codes(self.run_lint(f)))

    def test_plugin_version_semver(self):
        f = base_files()
        f["plugins/fortress/.claude-plugin/plugin.json"]["version"] = "two"
        self.assertIn("MANIFEST", self.codes(self.run_lint(f)))


class TestProvenance(LintCase):
    def add_data(self, prov, name="cwe.json"):
        f = base_files()
        body = {"provenance": prov, "items": []} if prov is not None else {"items": []}
        f[f"plugins/fortress/skills/fortress/data/{name}"] = body
        return f

    def test_good_provenance(self):
        r = self.run_lint(self.add_data(good_provenance()))
        self.assertEqual(self.codes(r), set())
        self.assertEqual(self.warn_codes(r), set())

    def test_missing_provenance(self):
        self.assertIn("PROVENANCE", self.codes(self.run_lint(self.add_data(None))))

    def test_missing_field(self):
        p = good_provenance()
        del p["sha256"]
        self.assertIn("PROVENANCE", self.codes(self.run_lint(self.add_data(p))))

    def test_bad_sha(self):
        self.assertIn("PROVENANCE", self.codes(self.run_lint(self.add_data(good_provenance(sha256="xyz")))))

    def test_http_url_rejected(self):
        self.assertIn("PROVENANCE", self.codes(self.run_lint(
            self.add_data(good_provenance(source_url="http://example.org/x")))))

    def test_future_fetch_date(self):
        self.assertIn("PROVENANCE", self.codes(self.run_lint(
            self.add_data(good_provenance(fetched="2027-01-01")))))

    def test_bad_date_format(self):
        self.assertIn("PROVENANCE", self.codes(self.run_lint(
            self.add_data(good_provenance(fetched="12/01/2026")))))

    def test_stale_is_warning_not_error(self):
        r = self.run_lint(self.add_data(good_provenance(fetched="2026-01-01", refresh_days=30)))
        self.assertNotIn("PROVENANCE", self.codes(r))
        self.assertIn("STALE", self.warn_codes(r))

    def test_schema_dir_exempt(self):
        f = base_files()
        f["plugins/fortress/skills/fortress/data/_schema/x.schema.json"] = {"type": "object"}
        self.assertEqual(self.codes(self.run_lint(f)), set())


class TestVolatileC02(LintCase):
    """Audit C-02: the first denylist caught 3 of 11 legacy volatile lines."""
    FIXTURE = Path(__file__).resolve().parent / "fixtures" / "legacy_volatile_lines.txt"

    def test_every_legacy_line_flagged(self):
        lines = [l for l in self.FIXTURE.read_text(encoding="utf-8").splitlines()
                 if l.strip() and not l.startswith("#")]
        self.assertEqual(len(lines), 11)
        for line in lines:
            with self.subTest(line=line[:60]):
                f = base_files()
                f["plugins/fortress/skills/fortress/references/x.md"] = line + "\n"
                self.assertIn("VOLATILE", self.codes(self.run_lint(f)))

    def test_each_new_pattern(self):
        for text in ["Opus 4.7 shipped", "GPT-5.4 Pro", "use claude-haiku-3-5", "claude-opus-4 retired",
                     "deadline Aug 2 2026", "on 16 April 2026", "the March 2026 incident",
                     "December 15, 2025", "37% of enterprises", "12.5 % of users"]:
            with self.subTest(text=text):
                f = base_files()
                f["plugins/fortress/skills/fortress/references/x.md"] = text + "\n"
                self.assertIn("VOLATILE", self.codes(self.run_lint(f)))

    def test_ordinary_prose_not_flagged(self):
        for text in ["Requires Python 3.9 or later", "CVSS 4.0 vector", "AIVSS v1.0-RC", "fetched 2026-12-06",
                     "SP 800-53 Rev 5", "you may 2x the budget", "the 2026 edition", "100%", "claude code skill"]:
            with self.subTest(text=text):
                f = base_files()
                f["plugins/fortress/skills/fortress/references/x.md"] = text + "\n"
                self.assertNotIn("VOLATILE", self.codes(self.run_lint(f)))


class TestLinksA13(LintCase):
    def set_ref(self, text, extra=None):
        f = base_files()
        f["plugins/fortress/skills/fortress/references/phases/overview.md"] = text
        f.update(extra or {})
        return f

    def test_broken_image_flagged(self):
        self.assertIn("LINK", self.codes(self.run_lint(self.set_ref("![diagram](missing.png)\n"))))

    def test_broken_reference_definition_flagged(self):
        self.assertIn("LINK", self.codes(self.run_lint(self.set_ref("See [ref].\n\n[ref]: missing.md\n"))))

    def test_good_reference_definition_ok(self):
        self.assertNotIn("LINK", self.codes(self.run_lint(self.set_ref("[ref]: overview.md \"t\"\n"))))

    def test_percent_encoded_target_resolves(self):
        f = self.set_ref("[sp](my%20file.md)\n",
                         {"plugins/fortress/skills/fortress/references/phases/my file.md": "x\n"})
        self.assertNotIn("LINK", self.codes(self.run_lint(f)))

    def test_backtick_fence_inside_tilde_fence(self):
        t = "~~~\n```\n[a](missing.md)\n~~~\n"
        self.assertNotIn("LINK", self.codes(self.run_lint(self.set_ref(t))))

    def test_link_after_closed_fence_checked(self):
        t = "~~~\nx\n~~~\n[a](missing.md)\n"
        self.assertIn("LINK", self.codes(self.run_lint(self.set_ref(t))))

    def test_inline_code_link_ignored(self):
        self.assertNotIn("LINK", self.codes(self.run_lint(self.set_ref("Write `[x](missing.md)` like this\n"))))


class TestManifestsA12A17(LintCase):
    def test_marketplace_required_keys(self):
        for k in ("name", "owner", "plugins"):
            with self.subTest(key=k):
                f = base_files()
                del f[".claude-plugin/marketplace.json"][k]
                self.assertIn("MANIFEST", self.codes(self.run_lint(f)))

    def test_entry_name_must_match_plugin_json(self):
        f = base_files()
        f[".claude-plugin/marketplace.json"]["plugins"][0]["name"] = "other"
        self.assertIn("MANIFEST", self.codes(self.run_lint(f)))

    def test_plugin_json_needs_name(self):
        f = base_files()
        f["plugins/fortress/.claude-plugin/plugin.json"] = {"version": "2.0.0"}
        f[".claude-plugin/marketplace.json"]["plugins"][0].pop("name")
        r = self.run_lint(f)
        self.assertTrue(any("needs 'name'" in i.msg for i in r.errors), r.errors)

    def test_source_must_be_dot_relative_without_dotdot(self):
        for src in ["plugins/fortress", "./plugins/../plugins/fortress"]:
            with self.subTest(src=src):
                f = base_files()
                f[".claude-plugin/marketplace.json"]["plugins"][0]["source"] = src
                self.assertIn("MANIFEST", self.codes(self.run_lint(f)))

    def test_non_object_entry_reported_not_crash(self):
        f = base_files()
        f[".claude-plugin/marketplace.json"]["plugins"] = ["./plugins/fortress"]
        self.assertIn("MANIFEST", self.codes(self.run_lint(f)))

    def test_non_object_marketplace_reported_not_crash(self):
        f = base_files()
        f[".claude-plugin/marketplace.json"] = ["x"]
        self.assertIn("MANIFEST", self.codes(self.run_lint(f)))

    def test_plugins_not_a_list(self):
        f = base_files()
        f[".claude-plugin/marketplace.json"]["plugins"] = {"a": 1}
        self.assertIn("MANIFEST", self.codes(self.run_lint(f)))

    def test_missing_plugin_json_reported(self):
        f = base_files()
        del f["plugins/fortress/.claude-plugin/plugin.json"]
        self.assertIn("MANIFEST", self.codes(self.run_lint(f)))

    def test_non_object_plugin_json(self):
        f = base_files()
        f["plugins/fortress/.claude-plugin/plugin.json"] = ["x"]
        self.assertIn("MANIFEST", self.codes(self.run_lint(f)))

    def test_plugin_outside_plugins_dir_still_checked(self):
        f = base_files()
        f["extra/p/.claude-plugin/plugin.json"] = {"name": "p", "version": "9.9.9"}
        f[".claude-plugin/marketplace.json"]["plugins"].append(
            {"name": "p", "source": "./extra/p", "version": "1.0.0"})
        self.assertIn("MANIFEST", self.codes(self.run_lint(f)))


class TestSkillKeysA17(TestSkillFrontmatter):
    def test_metadata_must_be_mapping(self):
        t = GOOD_SKILL.replace("license: MIT", "license: MIT\nmetadata: text")
        self.assertIn("SKILL_KEY", self.codes(self.run_lint(self.with_skill(t))))

    def test_allowed_tools_must_be_string(self):
        t = GOOD_SKILL.replace("license: MIT", "license: MIT\nallowed-tools: [Read, Grep]")
        self.assertIn("SKILL_KEY", self.codes(self.run_lint(self.with_skill(t))))

    def test_good_metadata_and_tools(self):
        t = GOOD_SKILL.replace("license: MIT", "license: MIT\nmetadata:\n  a: b\nallowed-tools: Read Grep")
        self.assertEqual(self.codes(self.run_lint(self.with_skill(t))), set())

    def test_reserved_word_substring(self):
        t = GOOD_SKILL.replace("name: fortress", "name: claudefortress")
        self.assertIn("SKILL_NAME", self.codes(self.run_lint(self.with_skill(t, "claudefortress"))))


class TestProvenanceA17(TestProvenance):
    def test_stale_boundary(self):
        # fetched 2026-11-06 is exactly 30 days before 2026-12-06: not stale; 31 days is.
        r = self.run_lint(self.add_data(good_provenance(fetched="2026-11-06", refresh_days=30)))
        self.assertNotIn("STALE", self.warn_codes(r))
        r = self.run_lint(self.add_data(good_provenance(fetched="2026-11-05", refresh_days=30)))
        self.assertIn("STALE", self.warn_codes(r))

    def test_wrong_types_rejected(self):
        for k, v in [("refresh_days", "90"), ("source_url", 5), ("version", 5.0), ("license", "  ")]:
            with self.subTest(field=k):
                self.assertIn("PROVENANCE", self.codes(self.run_lint(self.add_data(good_provenance(**{k: v})))))


class TestCli(unittest.TestCase):
    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            make_tree(root, base_files())
            self.assertEqual(fl.main(["--root", str(root), "--today", "2026-12-06"]), 0)
            (root / "plugins/fortress/skills/fortress/SKILL.md").write_text("# none\n")
            self.assertEqual(fl.main(["--root", str(root), "--today", "2026-12-06"]), 1)


if __name__ == "__main__":
    unittest.main()


SKILL_DIR = "plugins/fortress/skills/fortress"
MODES_SKILL = """---
name: fortress
description: >-
  Audits a repository. Modes: quick, full.
license: MIT
---
# FORTRESS

## Modes

| Mode | Use for | Procedure |
|---|---|---|
| `quick` | a diff | [q](references/phases/mode-quick.md) |
| `full` | everything | [f](references/phases/mode-full.md) |

## Phases

| `notamode` | rows outside the Modes section are ignored |
"""


class TestModesP1(LintCase):
    def files(self, skill=MODES_SKILL, modes=("quick", "full")):
        f = base_files()
        f[f"{SKILL_DIR}/SKILL.md"] = skill
        for m in modes:
            f[f"{SKILL_DIR}/references/phases/mode-{m}.md"] = f"# {m}\n"
        return f

    def test_every_mode_has_a_procedure(self):
        r = self.run_lint(self.files())
        self.assertEqual(r.errors, [], [str(e) for e in r.errors])

    def test_missing_procedure_flagged(self):
        f = self.files(modes=("quick",))
        f[f"{SKILL_DIR}/SKILL.md"] = MODES_SKILL.replace("[f](references/phases/mode-full.md)", "f")
        r = self.run_lint(f)
        self.assertEqual(self.codes(r), {"MODES"})
        self.assertIn("mode 'full' has no", str(r.errors[0]))

    def test_unlisted_procedure_flagged(self):
        r = self.run_lint(self.files(modes=("quick", "full", "deep")))
        self.assertEqual(self.codes(r), {"MODES"})
        self.assertIn("mode-deep.md isn't in", str(r.errors[0]))

    def test_description_must_match_table(self):
        skill = MODES_SKILL.replace("Modes: quick, full.", "Modes: quick, full, verify.")
        r = self.run_lint(self.files(skill=skill))
        self.assertEqual(self.codes(r), {"MODES"})

    def test_no_modes_section_and_no_files_is_fine(self):
        r = self.run_lint(base_files())
        self.assertNotIn("MODES", self.codes(r))


class TestCountsC15(LintCase):
    def files(self, text, agents=2):
        f = base_files()
        f[f"{SKILL_DIR}/references/phases/overview.md"] = text
        for n in range(agents):
            f[f"plugins/fortress/agents/a{n}.md"] = f"---\nname: a{n}\ndescription: d\n---\nx\n"
        f[f"{SKILL_DIR}/references/checklists/README.md"] = "# Checklists\n"
        f[f"{SKILL_DIR}/references/checklists/web.md"] = "# Web\n"
        f[f"{SKILL_DIR}/references/checklists/llm.md"] = "# LLM\n"
        return f

    def test_correct_counts_pass(self):
        r = self.run_lint(self.files("FORTRESS ships two subagents and 2 checklists.\n"))
        self.assertEqual(r.errors, [], [str(e) for e in r.errors])

    def test_wrong_counts_flagged(self):
        for text in ("FORTRESS ships four subagents.\n", "It has 3 checklists.\n",
                     "Two read-only agents and seven hunting checklists.\n"):
            with self.subTest(text=text):
                self.assertEqual(self.codes(self.run_lint(self.files(text))), {"COUNTS"})

    def test_modifier_word_allowed_between(self):
        r = self.run_lint(self.files("FORTRESS ships three read-only subagents.\n"))
        self.assertEqual(self.codes(r), {"COUNTS"})

    def test_one_and_fences_and_allow_ignored(self):
        text = ("Dispatch one agent per candidate.\n```\nfive agents\n```\n"
                "<!-- fortress-lint: allow count -- legacy figure quoted for comparison -->\nnine agents\n")
        r = self.run_lint(self.files(text))
        self.assertNotIn("COUNTS", self.codes(r), [str(e) for e in r.errors])

    def test_generated_views_exempt(self):
        f = self.files("ok\n")
        f[f"{SKILL_DIR}/references/standards/x.md"] = "Lists five modes of failure.\n"
        self.assertNotIn("COUNTS", self.codes(self.run_lint(f)))


class TestTimingM6(LintCase):
    def files(self, text):
        f = base_files()
        f[f"{SKILL_DIR}/references/phases/overview.md"] = text
        return f

    def test_legacy_estimates_flagged(self):
        # Shapes taken from the legacy SKILL.md (audit M6).
        for text in ("estimated time bracket (small: 5-10 min, medium: 10-20 min)",
                     "| Estimated time per batch | 3–5 minutes |",
                     "| Estimated total time | `batches * 4 minutes` |",
                     "WARN: Phase X took > 30 minutes",
                     "A full run takes about 2 hours.",
                     "ETA for the hunt phase: soon",
                     "wait 90s then 2 hrs"):
            with self.subTest(text=text):
                self.assertEqual(self.codes(self.run_lint(self.files(text + "\n"))), {"TIMING"})

    def test_ordinary_text_not_flagged(self):
        text = ("Phase 4 runs after phase 3. Cap at 12 components. Reassess within 90 days.\n"
                "Use the system clock (`date -u`). Takes about a third of the cost.\n")
        r = self.run_lint(self.files(text))
        self.assertEqual(r.errors, [], [str(e) for e in r.errors])

    def test_allow_with_reason(self):
        text = "<!-- fortress-lint: allow timing -- the scanner's own documented timeout -->\nTimeout: 120 seconds.\n"
        self.assertNotIn("TIMING", self.codes(self.run_lint(self.files(text))))

    def test_generated_views_exempt(self):
        f = self.files("ok\n")
        f[f"{SKILL_DIR}/references/standards/x.md"] = "Sessions end after 15 minutes of inactivity.\n"
        self.assertNotIn("TIMING", self.codes(self.run_lint(f)))
