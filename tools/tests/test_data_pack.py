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



def pack_today():
    """Newest `fetched` date in the real data pack: linting the real pack "as of" that day never sees a
    future fetch date, and doesn't rot when the pack is refreshed (a fixed date did, in PR6)."""
    import json as _json
    from datetime import date as _date
    data = Path(__file__).resolve().parents[2] / "plugins/fortress/skills/fortress/data"
    return max(_date.fromisoformat(_json.loads(p.read_text())["provenance"]["fetched"])
               for p in data.glob("*.json"))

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
        r = fl.lint(HERE.parents[1], today=pack_today())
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
        t = "CWE-89, AC-2(1), SI-10, 3.1.1[a], ASI01, AML.T0051.000, ATT&CK T1059.004, A05:2025. Not SAC-2 or CWE-89x"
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
            r = fl.lint(root, today=pack_today())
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

    @staticmethod
    def top25_page(rows, prefix="<nav>See CWE-1000</nav>"):
        trs = "".join(f"<tr><td><b>{r}</b></td><td><a href='x'>{c}</a></td><td>name</td></tr>" for r, c in rows)
        return (f"{prefix}<table id='x'><tr><td>1</td><td>CWE-5</td></tr></table>"
                f'<table id="Detail" border="2"><thead><tr><th>Rank</th><th>ID</th></tr></thead>{trs}</table>').encode()

    def test_top25_parser(self):
        rows = [(n, f"CWE-{100 + n}") for n in range(1, 26)]
        got = rd.parse_top25(self.top25_page(rows))
        self.assertEqual((got[0], got[24]), ({"rank": 1, "cwe": "CWE-101"}, {"rank": 25, "cwe": "CWE-125"}))
        for bad in (rows[:24], rows[:3] + rows[4:] + [(26, "CWE-999")], rows[:24] + [(25, "CWE-101")]):
            with self.assertRaises(rd.SourceChanged):
                rd.parse_top25(self.top25_page(bad))
        with self.assertRaises(rd.SourceChanged):
            rd.parse_top25(b"<p>CWE-1 CWE-2</p>")

    def test_top25_committed_file_matches_parser_shape(self):
        items = load("cwe_top25")["items"]
        self.assertEqual([i["rank"] for i in items], list(range(1, 26)))
        self.assertEqual((items[0]["cwe"], items[24]["cwe"]), ("CWE-79", "CWE-770"))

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

    def test_171a_ids_trimmed_and_checked(self):
        # PR6: NIST's CPRT export had trailing spaces on three IDs ("DS-3.1.1[b] "), so standards.check
        # rejected the correct ID. The parser strips them and refuses malformed IDs.
        def cprt(ids):
            els = [{"element_type": "determination", "element_identifier": i, "text": "t"} for i in ids]
            els += [{"element_type": "determination", "element_identifier": f"DS-3.2.{n}[a]", "text": "t"}
                    for n in range(320 - len(ids))]
            return json.dumps({"response": {"elements": {"documents": [{"version": "1"}], "elements": els}}}).encode()
        objs = rd.parse_sp800_171a(cprt(["DS-3.1.1[b] ", "DS-3.14.4"]))[1]
        self.assertIn("3.1.1[b]", objs)
        self.assertEqual(objs["3.14.4"]["requirement"], "3.14.4")  # single-objective requirements have no suffix
        with self.assertRaises(rd.SourceChanged):
            rd.parse_sp800_171a(cprt(["DS-3.1.1 [b]"]))

    def test_committed_171a_ids_all_pass_standards_check(self):
        bad = [k for k in load("sp800_171a")["items"]
               if k != k.strip() or ("[" in k and std.check(k)["level"] == "error")]
        self.assertEqual(bad, [])


class TestAuditFixesPR3(unittest.TestCase):
    def test_find_ids_needs_context_for_bare_numeric_families_a11(self):
        self.assertEqual(std.find_ids("Requires Python 3.11.4 or later"), [])
        self.assertEqual(std.find_ids("the T1000 model"), [])
        self.assertEqual(std.find_ids("SP 800-171 requirement 3.1.1 applies"), ["3.1.1"])
        self.assertEqual(std.find_ids("ATT&CK technique T1059 and T1677"), ["T1059", "T1677"])
        self.assertEqual(std.find_ids("objective 3.1.1[a]"), ["3.1.1[a]"])  # bracket form is unambiguous

    def test_lint_std_id_allow_comment(self):
        import shutil
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            shutil.copytree(HERE.parents[1] / "plugins", root / "plugins")
            shutil.copytree(HERE.parents[1] / ".claude-plugin", root / ".claude-plugin")
            ref = root / "plugins/fortress/skills/fortress/references/x.md"
            ref.write_text("<!-- fortress-lint: allow retired-id -- example of a retired ID -->\nAML.T0058 was removed.\n")
            self.assertEqual(fl.lint(root, today=pack_today()).errors, [])
            # allow std-id only accepts warn-level IDs: a retired or unknown ID is still an error
            ref.write_text("<!-- fortress-lint: allow std-id -- reviewed -->\nMaps to CWE-862,\nAML.T0058, CWE-99999.\n")
            r = fl.lint(root, today=pack_today())
            self.assertEqual(sorted(e.msg.split(":")[0] for e in r.errors if e.code == "STD_ID"), ["AML.T0058", "CWE-99999"])
            self.assertFalse([w for w in r.warnings if w.path.endswith("x.md")])  # CWE-862 (warn) accepted
            # the comment covers its paragraph only
            ref.write_text("<!-- fortress-lint: allow std-id -- reviewed -->\nMaps to CWE-862.\n\nCWE-862 again.\n")
            r = fl.lint(root, today=pack_today())
            self.assertEqual([w.line for w in r.warnings if w.path.endswith("x.md")], [4])

    def test_deprecated_cci_is_error_a7(self):
        dep = next(k for k, v in load("cci")["items"].items() if v["status"] == "deprecated")
        self.assertEqual(std.check(dep)["level"], "error")

    def test_deprecated_weakness_branch_and_grouping_usage_message_a24(self):
        real = std.load
        fake = {"items": {"CWE-1": {"kind": "weakness", "name": "old", "abstraction": "Base", "status": "Deprecated",
                                    "mapping_usage": "Allowed"},
                          "CWE-2": {"kind": "view", "name": "v", "status": "Draft", "mapping_usage": "Prohibited"}},
                "provenance": real("cwe")["provenance"]}
        std.load = lambda n: fake if n == "cwe" else real(n)
        try:
            self.assertEqual(std.check("CWE-1")["message"], "deprecated CWE entry")
            self.assertIn("usage: Prohibited", std.check("CWE-2")["message"])
        finally:
            std.load = real

    def test_atlas_parents_and_tactics_b1(self):
        items = load("atlas")["items"]
        subs = {k: v for k, v in items.items() if k.count(".") == 2}
        self.assertEqual(len(subs), 98)
        for k, v in items.items():
            with self.subTest(id=k):
                self.assertEqual(v["subtechnique_of"], k.rsplit(".", 1)[0] if k in subs else None)
                self.assertTrue(v["tactics"])
        r = std.check("AML.T0115.001")
        self.assertEqual(r["message"], "Publish Poisoned AI Artifacts: Models")
        self.assertEqual(r["data"]["subtechnique_of"], "AML.T0115")

    def test_atlas_parser_requires_parent_relationship_b1(self):
        import yaml
        doc = {"collection": {"version": "1"}, "format-version": "6", "tactics": {"AML.TA0001": {"name": "t"}},
               "techniques": {f"AML.T{n:04d}": {"name": "x"} for n in range(101)},
               "relationships": {f"AML.T{n:04d}": {"achieves": [{"source": f"AML.T{n:04d}", "target": "AML.TA0001",
                                                                  "relationship-type": "achieves"}]} for n in range(101)}}
        rd.parse_atlas(yaml.safe_dump(doc).encode())
        doc["techniques"]["AML.T0001.001"] = {"name": "orphan"}
        with self.assertRaises(rd.SourceChanged):
            rd.parse_atlas(yaml.safe_dump(doc).encode())

    def test_stig_summary_labelled_b2(self):
        for vid in list(load("asd_stig")["items"])[:286]:
            r = std.check(vid)
            with self.subTest(id=vid):
                self.assertIn("not DISA text", r["message"])
                self.assertIn(r["data"]["static_review_status"], ("proposed", "reviewed"))
                self.assertIn("FORTRESS", r["data"]["summary_author"])

    def test_b3_unmapped_cci_count(self):
        s, c = load("asd_stig")["items"], load("cci")["items"]
        un = {x for r in s.values() for x in r["ccis"] if not c[x]["nist_800_53_rev5"]}
        rules = {v for v, r in s.items() if any(x in un for x in r["ccis"])}
        self.assertEqual((len(un), len(rules)), (33, 34))
        self.assertIn("33 distinct CCIs", (DATA / "README.md").read_text())

    def test_pinned_urls_b7(self):
        self.assertTrue(load("cwe")["provenance"]["source_url"].endswith("/cwec_v5.0.xml.zip"))
        self.assertNotIn("/main/", load("sp800_53")["provenance"]["source_url"])

    def test_html_sources_have_content_hash_b6(self):
        for n in ("owasp_llm_2026", "owasp_llm_2025", "owasp_agentic"):
            d = load(n)
            self.assertEqual(d["provenance"]["content_sha256"], rd.content_sha256(d["items"]))

    def test_cache_keeps_download_date_a8(self):
        import os
        import time
        url = "https://example.invalid/x"
        with tempfile.TemporaryDirectory() as d:
            c = Path(d)
            f = c / __import__("hashlib").sha256(url.encode()).hexdigest()[:24]
            f.write_bytes(b"cached")
            old = time.time() - 3 * 86400
            os.utime(f, (old, old))
            self.assertEqual(rd.fetch(url, c), b"cached")
            want = date.fromtimestamp(old).isoformat()
            self.assertEqual(rd.prov(url, "t", "1", b"cached", "l", 1, "x", "2099-01-01")["fetched"], want)
            ancient = time.time() - 30 * 86400
            os.utime(f, (ancient, ancient))
            import urllib.request
            real = urllib.request.urlopen

            class R:
                def __enter__(s): return s
                def __exit__(s, *a): return False
                def read(s): return b"fresh"
            urllib.request.urlopen = lambda *a, **k: R()
            try:
                rd.FETCHED.pop(url, None)
                self.assertEqual(rd.fetch(url, c), b"fresh")  # stale cache re-downloaded
                self.assertNotIn(url, rd.FETCHED)
            finally:
                urllib.request.urlopen = real

    def test_main_survives_corrupt_sources_a10(self):
        import hashlib
        import io
        from contextlib import redirect_stderr, redirect_stdout
        with tempfile.TemporaryDirectory() as d:
            c = Path(d)
            urls = {"cwe": "https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip",
                    "cwe_top25": "https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html"}
            (c / hashlib.sha256(urls["cwe"].encode()).hexdigest()[:24]).write_bytes(b"not a zip")
            (c / hashlib.sha256(urls["cwe_top25"].encode()).hexdigest()[:24]).write_bytes(b"<html></html>")
            before = {n: (DATA / f"{n}.json").read_bytes() for n in urls}
            err = io.StringIO()
            with redirect_stderr(err), redirect_stdout(io.StringIO()):
                rc = rd.main(["cwe", "cwe_top25", "--cache", str(c)])
            self.assertEqual(rc, 1)
            self.assertIn("BadZipFile", err.getvalue())
            self.assertIn("cwe_top25", err.getvalue())  # second target still attempted
            self.assertEqual({n: (DATA / f"{n}.json").read_bytes() for n in urls}, before)  # nothing overwritten


class TestFindingIdsA4(unittest.TestCase):
    def setUp(self):
        import test_findings_sarif as tfs
        self.tfs = tfs
        self.r = tfs.Repo()
        self.r.write("app.py", tfs.APP)
        import findings
        self.store = findings

    def tearDown(self):
        self.r.close()

    def test_grouping_cwe_and_unknown_mappings_rejected(self):
        f = self.tfs.make_finding(self.r.root)
        f["cwe"] = "CWE-1003"
        f["mappings"] = {"nist_800_53": ["ZZ-99"], "owasp": "A11:2025"}
        for errs in (self.store.validate(f), self.store.validate(f, use_jsonschema=False)):
            joined = " | ".join(errs)
            for sid in ("CWE-1003", "ZZ-99", "A11:2025"):
                self.assertIn(sid, joined)

    def test_valid_mappings_and_warnings(self):
        f = self.tfs.make_finding(self.r.root)
        f["cwe"] = "CWE-20"
        # No STIG rule here: every rule is still `proposed`, which the static-review gate rejects
        # (PR5 P3; covered by test_findings_sarif.TestAsdStaticReviewGate).
        f["mappings"] = {"nist_800_53": ["SI-10"], "owasp": "A05:2025", "ssdf": ["PW.5.1"]}
        self.assertEqual(self.store.validate(f), [])
        errs, warns = self.store.standards_issues(f)
        self.assertEqual(errs, [])
        self.assertTrue(any("CWE-20" in w for w in warns))


if __name__ == "__main__":
    unittest.main()
