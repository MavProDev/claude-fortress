"""PR8: the legacy persona library is fully accounted for, and the checklists are well formed."""
import csv
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKILL = ROOT / "plugins/fortress/skills/fortress"
CL = SKILL / "references/checklists"
LEDGER = ROOT / "audit/08-persona-migration.csv"
DEST_RE = re.compile(r"^(checklist|covered):([a-z0-9-]+\.md)$|^split:([a-z0-9-]+\.md)\+dynamic$|^dynamic$|^dropped$")


def legacy_personas():
    """(squad, n) for every persona in Section 11 of the legacy root SKILL.md."""
    text = (ROOT / "SKILL.md").read_text(encoding="utf-8")
    section = text[text.index("## Section 11: Persona Taxonomy"):text.index("## Section 12:")]
    out, squad = [], None
    for line in section.splitlines():
        m = re.match(r"^### (?:Squad (\d+):.*|Red Team) \(\d+ personas\)", line)
        if m:
            squad = m.group(1) or "RT"
            continue
        m = re.match(r"^(\d+)\. \*\*", line)
        if m and squad:
            out.append((squad, int(m.group(1))))
    return out


def checklists():
    return sorted(p for p in CL.glob("*.md") if p.name != "README.md")


class TestLedger(unittest.TestCase):
    def setUp(self):
        with open(LEDGER, newline="", encoding="utf-8") as fh:
            self.rows = list(csv.DictReader(fh))

    def test_every_legacy_persona_exactly_once(self):
        legacy = legacy_personas()
        self.assertEqual(len(legacy), 446)
        self.assertEqual(len(set(legacy)), len(legacy))
        self.assertEqual(sorted((r["squad"], int(r["n"])) for r in self.rows), sorted(legacy))

    def test_destinations_are_real(self):
        names = {p.name for p in checklists()}
        for r in self.rows:
            with self.subTest(persona=f"{r['squad']}/{r['n']}"):
                m = DEST_RE.match(r["dest"])
                self.assertTrue(m, r["dest"])
                f = m.group(2) or m.group(3)
                if f:
                    self.assertIn(f, names)
                if r["dest"] in ("dropped", "dynamic") or r["dest"].startswith("covered"):
                    self.assertTrue(r["note"].strip(), "a persona that gets no new item needs a reason")


class TestChecklists(unittest.TestCase):
    def test_readme_lists_exactly_the_checklists(self):
        readme = (CL / "README.md").read_text(encoding="utf-8")
        listed = set(re.findall(r"^\| \[([a-z0-9-]+\.md)\]", readme, re.M))
        self.assertEqual(listed, {p.name for p in checklists()})

    def test_each_section_has_look_confirm_false_positives(self):
        for p in checklists():
            text = p.read_text(encoding="utf-8")
            parts = re.split(r"^## ", text, flags=re.M)
            sections = parts[1:] if len(parts) > 1 else parts
            for s in sections:
                with self.subTest(f"{p.name}: {s.splitlines()[0][:40]}"):
                    for label in ("**Look for**", "**Confirm**", "**False positives"):
                        self.assertIn(label, s)

    def test_no_persona_leftovers(self):
        for p in checklists():
            text = p.read_text(encoding="utf-8")
            with self.subTest(p.name):
                self.assertNotRegex(text, r"\bSuccess:|\bSquad \d+|\bpersona\b")

    def test_dynamic_appendix_is_outside_checklists_and_referenced(self):
        dyn = SKILL / "references/dynamic-testing.md"
        self.assertTrue(dyn.is_file())
        self.assertFalse((CL / "dynamic-testing.md").exists())  # recon must never pick it as a checklist
        self.assertIn("references/dynamic-testing.md", (SKILL / "references/phases/2-hunt.md").read_text())


if __name__ == "__main__":
    unittest.main()
