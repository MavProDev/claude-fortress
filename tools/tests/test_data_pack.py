"""D4: standards data pack integrity, ID validation, and offline parser tests."""
import json
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parents[1] / "plugins/fortress/skills/fortress"
sys.path.insert(0, str(SKILL / "scripts"))
sys.path.insert(0, str(HERE.parents[0]))
import aivss  # noqa: E402
import fortress_lint as fl  # noqa: E402
import refresh_data as rd  # noqa: E402
import standards as std  # noqa: E402

DATA = SKILL / "data"


def load(n):
    return json.loads((DATA / f"{n}.json").read_text())


class TestPackIntegrity(unittest.TestCase):
    def test_every_target_has_a_file_with_matching_generator(self):
        for name in rd.TARGETS:
            with self.subTest(target=name):
                d = load(name)
                self.assertEqual(d["provenance"]["generator"], f"scripts/refresh_data.py {name}")

    def test_pinned_versions(self):
        self.assertEqual(load("cwe")["provenance"]["version"], "5.0")
        self.assertEqual(load("atlas")["provenance"]["version"], "2026.11")
        self.assertEqual(load("attack")["provenance"]["version"], "20.1")
        self.assertEqual(load("sp800_53")["provenance"]["version"], "5.2.0")
        self.assertEqual(load("sp800_53")["provenance"]["oscal_version"], "1.2.3")
        self.assertEqual(load("asd_stig")["provenance"]["version"], "V6R5")

    def test_known_counts(self):
        st = load("asd_stig")["items"]
        cats = [r["cat"] for r in st.values()]
        self.assertEqual((len(st), cats.count("CAT I"), cats.count("CAT II"), cats.count("CAT III")), (286, 34, 230, 22))
        self.assertEqual(len(load("sp800_171")["items"]), 110)
        self.assertEqual(len(load("sp800_171a")["items"]), 320)
        self.assertEqual(len(load("ssdf")["items"]), 42)
        self.assertEqual([i["cwe"] for i in load("cwe_top25")["items"][:5]],
                         ["CWE-79", "CWE-89", "CWE-352", "CWE-862", "CWE-787"])

    def test_cross_references_resolve(self):
        cci = load("cci")["items"]
        c53 = load("sp800_53")["items"]
        for vid, r in load("asd_stig")["items"].items():
            for c in r["ccis"]:
                self.assertIn(c, cci, f"{vid} cites unknown {c}")
            for ctl in std.stig_controls(vid)["controls"]:
                self.assertIn(ctl, c53, f"{vid} -> {ctl} not in 800-53")
        reqs = load("sp800_171")["items"]
        for oid, o in load("sp800_171a")["items"].items():
            self.assertIn(o["requirement"], reqs, oid)
        objs = load("sp800_53")["objectives"]
        for oid, o in objs.items():
            self.assertIn(o["control"], c53, oid)
        cwe = load("cwe")["items"]
        for t in load("cwe_top25")["items"]:
            self.assertEqual(cwe[t["cwe"]]["kind"], "weakness")

    def test_summaries_are_fortress_wording_and_complete(self):
        src = load("sources/asd_summaries")["rules"]
        self.assertEqual(set(src), set(load("asd_stig")["items"]))
        for v, s in src.items():
            self.assertLessEqual(len(s["summary"]), 140, v)
            self.assertIn(s["static_review"], ("code", "code+config", "runtime", "process"), v)
            self.assertEqual(s["status"], "proposed", v)  # flips to "reviewed" only after human review

    def test_aivss_script_matches_data_tables(self):
        t = load("aivss_tables")
        self.assertEqual({k: tuple(v) for k, v in t["table_5_u"]["rows"].items()}, aivss.TABLE_U)
        self.assertEqual({k: tuple(v) for k, v in t["table_6_baseline"]["rows"].items()}, aivss.TABLE_6)

    def test_lint_passes_on_real_pack(self):
        r = fl.lint(HERE.parents[1], today=date(2026, 12, 6))
        self.assertEqual([str(e) for e in r.errors], [])


class TestStandardsCheck(unittest.TestCase):
    CASES = {
        "CWE-89": "ok", "CWE-79": "ok", "CWE-20": "warn", "CWE-1446": "error", "CWE-99999": "error",
        "AC-2": "ok", "AC-2(1)": "ok", "AC-13": "error", "SI-10": "ok", "ZZ-1": "error",
        "ac-2_obj.a-1": "ok", "ac-2_obj.zz": "error",
        "3.1.1": "ok", "3.1.1[a]": "ok", "3.1.99": "error", "3.1.1[z]": "error",
        "PO.1.1": "ok", "PW.4": "ok", "PO.9.9": "error",
        "V-222642": "ok", "SV-222642r961863_rule": "ok", "APSC-DV-003110": "ok", "V-999999": "error",
        "CCI-000054": "ok", "CCI-999999": "error",
        "A05:2025": "ok", "A11:2025": "error", "API7:2023": "ok", "LLM08:2026": "ok", "LLM07:2025": "ok",
        "LLM11:2026": "error", "ASI05": "ok", "ASI11": "error",
        "AML.T0051": "ok", "AML.TA0000": "ok", "AML.T0058": "error", "T1677": "ok", "T9999": "error",
        "not-an-id": "error",
    }

    def test_levels(self):
        for i, want in self.CASES.items():
            with self.subTest(id=i):
                self.assertEqual(std.check(i)["level"], want)

    def test_stig_lookup_returns_disa_cat_and_ccis(self):
        d = std.check("APSC-DV-003110")["data"]
        self.assertEqual((d["vuln_id"], d["cat"], d["ccis"]), ("V-222642", "CAT I", ["CCI-002367"]))

    def test_stig_controls_reports_unmapped_ccis(self):
        self.assertEqual(std.stig_controls("V-222642"), {"controls": [], "unmapped_ccis": ["CCI-002367"]})
        self.assertEqual(std.stig_controls("V-222387")["controls"], ["AC-10"])

    def test_find_ids(self):
        t = "CWE-89, AC-2(1), SI-10, 3.1.1[a], ASI01, AML.T0051.000, T1059.004, A05:2025. Not SAC-2 or CWE-89x"
        self.assertEqual(std.find_ids(t), ["CWE-89", "AC-2(1)", "SI-10", "3.1.1[a]", "ASI01", "AML.T0051.000",
                                           "T1059.004", "A05:2025"])

    def test_cli_exit_codes(self):
        self.assertEqual(std.main(["check", "CWE-89"]), 0)
        self.assertEqual(std.main(["check", "CWE-89", "AML.T0058"]), 1)
        self.assertEqual(std.main([]), 1)


class TestLintStdIds(unittest.TestCase):
    def test_bad_id_in_reference_fails_lint(self):
        import shutil
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            shutil.copytree(HERE.parents[1] / "plugins", root / "plugins")
            shutil.copytree(HERE.parents[1] / ".claude-plugin", root / ".claude-plugin")
            ref = root / "plugins/fortress/skills/fortress/references/x.md"
            ref.write_text("Maps to AML.T0058 and CWE-20 and CWE-89.\n")
            r = fl.lint(root, today=date(2026, 12, 6))
            self.assertEqual([e.code for e in r.errors], ["STD_ID"])
            self.assertIn("AML.T0058", str(r.errors[0]))
            self.assertIn("CWE-20", " ".join(str(w) for w in r.warnings))


class TestParsersOffline(unittest.TestCase):
    """Parsers must fail loudly on changed sources instead of writing partial data."""

    def test_top10_parser(self):
        md = "".join(f"* [A{i:02d}:2025 - Name {i}](x.md)\n" for i in range(1, 11)).encode()
        self.assertEqual(rd.parse_owasp_top10_2025(md)["A05:2025"], "Name 5")
        with self.assertRaises(rd.SourceChanged):
            rd.parse_owasp_top10_2025(md.replace(b"A10:2025", b"A11:2025"))

    def test_api_parser(self):
        md = "".join(f"| [API{i}:2023 - Risk {i}][api{i}] | d |\n" for i in range(1, 11)).encode()
        self.assertEqual(rd.parse_owasp_api_2023(md)["API10:2023"], "Risk 10")
        with self.assertRaises(rd.SourceChanged):
            rd.parse_owasp_api_2023(md.split(b"\n", 1)[1])

    def test_genai_heading_parser(self):
        page = "".join(f"<h3 class='x'>ASI{i:02d}: Risk &amp; {i}</h3><p>ASI{i:02d}: noise</p>" for i in range(1, 11)).encode()
        self.assertEqual(rd.parse_genai_list(page, "ASI", None)["ASI03"], "Risk & 3")
        llm = "".join(f"<h2>LLM{i:02d}:2026 Thing {i}</h2>" for i in range(1, 11)).encode()
        self.assertEqual(rd.parse_genai_list(llm, "LLM", "2026")["LLM10:2026"], "Thing 10")
        with self.assertRaises(rd.SourceChanged):
            rd.parse_genai_list(llm, "LLM", "2025")

    def test_top25_parser(self):
        page = ("<p>" + " ".join(f"CWE-{n}" for n in range(1, 26)) + " CWE-1</p>").encode()
        self.assertEqual(len(rd.parse_top25(page)), 25)
        with self.assertRaises(rd.SourceChanged):
            rd.parse_top25(b"<p>CWE-1 CWE-2</p>")

    def test_cwe_parser_handles_groupings_and_categories(self):
        def xml(weak, groups, tag="Groupings", child="Grouping"):
            w = "".join(f'<Weakness ID="{i}" Name="w{i}" Abstraction="Base" Status="Draft"><Mapping_Notes><Usage>Allowed</Usage></Mapping_Notes></Weakness>' for i in range(weak))
            g = "".join(f'<{child} ID="{5000+i}" Name="g" Status="Draft"><Mapping_Notes><Usage>Prohibited</Usage></Mapping_Notes></{child}>' for i in range(groups))
            return (f'<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8" Version="9.9" Date="2027-01-01">'
                    f'<Weaknesses>{w}</Weaknesses><{tag}>{g}</{tag}><Views/></Weakness_Catalog>').encode()
        v, _, items = rd.parse_cwe(xml(901, 301))
        self.assertEqual((v, items["CWE-5000"]["kind"], items["CWE-5000"]["mapping_usage"]), ("9.9", "grouping", "Prohibited"))
        _, _, items = rd.parse_cwe(xml(901, 301, "Categories", "Category"))  # older schema name
        self.assertEqual(items["CWE-5000"]["kind"], "grouping")
        with self.assertRaises(rd.SourceChanged):
            rd.parse_cwe(xml(901, 0))  # groupings vanished: refuse

    def test_cprt_count_guards(self):
        def cprt(n):
            els = [{"element_type": "determination", "element_identifier": f"DS-3.1.{i}[a]", "text": "t"} for i in range(n)]
            return json.dumps({"response": {"elements": {"documents": [{"version": "1"}], "elements": els}}}).encode()
        self.assertEqual(len(rd.parse_sp800_171a(cprt(320))[1]), 320)
        with self.assertRaises(rd.SourceChanged):
            rd.parse_sp800_171a(cprt(319))


if __name__ == "__main__":
    unittest.main()
