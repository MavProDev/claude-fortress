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
