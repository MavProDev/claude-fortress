"""PR5 ingest: SARIF 2.1.0 from other tools -> FORTRESS candidates (scripts/ingest_sarif.py)."""
import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "plugins/fortress/skills/fortress/scripts"))
import fingerprint as fp  # noqa: E402
import ingest_sarif as ing  # noqa: E402

CORPUS = ROOT / "eval" / "corpus"
SEMGREP = json.loads((HERE / "fixtures/sarif-samples/semgrep-1.136.0-corpus.sarif").read_text())


def log(results, rules=None, driver=None, **run_extra):
    run = {"tool": {"driver": {"name": "ToolX", "version": "1.0", "rules": rules or [], **(driver or {})}},
           "results": results, **run_extra}
    return {"version": "2.1.0", "runs": [run]}


def result(uri="a.py", line=2, end=None, rule="r1", snippet=None, **extra):
    region = {"startLine": line}
    if end:
        region["endLine"] = end
    if snippet is not None:
        region["snippet"] = {"text": snippet}
    return {"ruleId": rule, "message": {"text": "Something bad\nmore detail"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": region}}], **extra}


class Repo:
    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "a.py").write_text("import os\nos.system('ping ' + host)\nprint('done')\n")
        return self.root

    def __exit__(self, *a):
        self.tmp.cleanup()


class TestRealSemgrepSample(unittest.TestCase):
    def setUp(self):
        self.cands, self.summ = ing.ingest(SEMGREP, CORPUS)

    def test_counts_and_tool(self):
        self.assertEqual(self.summ["runs"], [{"tool": "Semgrep OSS", "version": "1.136.0", "adapter": "generic"}])
        self.assertEqual((self.summ["results"], self.summ["candidates"], self.summ["skipped"]), (3, 3, {}))

    def test_fields(self):
        by = {(c["location"]["path"], c["location"]["start_line"]): c for c in self.cands}
        sqli = by[("py-sqli/vulnerable/app.py", 19)]
        self.assertEqual((sqli["cwe"], sqli["rule_id"]), ("CWE-89", "semgrep-oss.python-sql-string-concat"))
        self.assertEqual(sqli["source"]["external_rule"], "python-sql-string-concat")
        self.assertEqual(sqli["location"]["snippet_from"], "sarif")
        self.assertEqual(by[("py-deserialization/vulnerable/session_store.py", 15)]["cwe"], "CWE-502")

    def test_every_candidate_passes_the_a1_snippet_check(self):
        # The pipeline later fingerprints candidates with findings.py, which rejects snippets that
        # aren't in the file at their line (audit A1). Ingested snippets must survive that.
        for c in self.cands:
            loc = c["location"]
            with self.subTest(path=loc["path"]):
                line, occ = fp.locate(CORPUS, loc["path"], loc["snippet"], loc["start_line"])
                self.assertEqual(line, loc["start_line"])


class TestGenericReader(unittest.TestCase):
    def test_snippet_read_from_file_when_absent(self):
        with Repo() as r:
            c, _ = ing.ingest(log([result(line=2)]), r)
            self.assertEqual((c[0]["location"]["snippet"], c[0]["location"]["snippet_from"]),
                             ("os.system('ping ' + host)", "file"))
            self.assertEqual((c[0]["title"], c[0]["description"]), ("Something bad", "Something bad\nmore detail"))

    def test_unreadable_snippet_is_skipped_and_counted(self):
        with Repo() as r:
            c, summ = ing.ingest(log([result(line=400)]), r)  # region past the end of the file
            self.assertEqual((c, summ["skipped"]), ([], {"no-snippet": 1}))

    def test_cwe_styles(self):
        cases = [
            ({"properties": {"tags": ["security", "external/cwe/cwe-078"]}}, {}, "CWE-78"),
            ({"properties": {"tags": ["CWE-89: SQL Injection"]}}, {}, "CWE-89"),
            ({}, {"properties": {"cwe": "CWE-22"}}, "CWE-22"),
            ({"relationships": [{"target": {"id": "918", "toolComponent": {"name": "CWE"}}}]}, {}, "CWE-918"),
            ({"properties": {"tags": ["security"]}}, {}, None),
        ]
        with Repo() as r:
            for rule_extra, res_extra, want in cases:
                with self.subTest(want=want, rule=rule_extra):
                    c, _ = ing.ingest(log([result(**res_extra)], rules=[{"id": "r1", **rule_extra}]), r)
                    self.assertEqual(c[0]["cwe"], want)

    def test_rule_found_by_index(self):
        with Repo() as r:
            res = result()
            del res["ruleId"]
            res["ruleIndex"] = 0
            c, _ = ing.ingest(log([res], rules=[{"id": "by-index", "properties": {"tags": ["CWE-77"]}}]), r)
            self.assertEqual((c[0]["source"]["external_rule"], c[0]["cwe"]), ("by-index", "CWE-77"))

    def test_paths(self):
        with Repo() as r:
            bases = {"SRC": {"uri": "src/"}, "ROOT": {"uri": "file://" + str(r) + "/"}}
            (r / "src").mkdir()
            (r / "src" / "b.py").write_text("x = 1\nos.system('rm -rf ' + p)\n")
            ok = [result(uri="b.py", **{}), result(uri=f"file://{r}/a.py"), result(uri="my%20file.py")]
            ok[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] = "SRC"
            ok[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "b.py"
            (r / "my file.py").write_text("a\nos.system('x' + y)\n")
            c, s = ing.ingest(log(ok, originalUriBaseIds=bases), r)
            self.assertEqual([x["location"]["path"] for x in c], ["src/b.py", "a.py", "my file.py"])
            bad = [result(uri="file:///etc/passwd"), result(uri="../a.py"), result(uri="https://x/y.py"),
                   result(uri="/etc/passwd")]
            c, s = ing.ingest(log(bad), r)
            self.assertEqual((c, s["skipped"]), ([], {"outside-repository": 4}))

    def test_base_id_chain(self):
        with Repo() as r:
            (r / "pkg").mkdir()
            (r / "pkg" / "m.py").write_text("eval(user_input_value)\n")
            res = result(uri="m.py", line=1)
            res["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] = "PKG"
            c, _ = ing.ingest(log([res], originalUriBaseIds={"PKG": {"uri": "pkg/", "uriBaseId": "ROOTB"},
                                                             "ROOTB": {"uri": ""}}), r)
            self.assertEqual(c[0]["location"]["path"], "pkg/m.py")

    def test_skips(self):
        with Repo() as r:
            sup = result(suppressions=[{"kind": "inSource"}])
            gone = result(baselineState="absent")
            noloc = {"ruleId": "r1", "message": {"text": "m"}, "locations": [{"logicalLocations": [{"name": "f"}]}]}
            noline = result()
            del noline["locations"][0]["physicalLocation"]["region"]["startLine"]
            c, s = ing.ingest(log([sup, gone, noloc, noline]), r)
            self.assertEqual((c, s["skipped"]), ([], {"suppressed": 1, "baseline-absent": 1,
                                                      "no-physical-location": 1, "no-line": 1}))
            c, _ = ing.ingest(log([sup]), r, include_suppressed=True)
            self.assertEqual(len(c), 1)

    def test_secret_like_flag(self):
        with Repo() as r:
            c, _ = ing.ingest(log([result()], rules=[{"id": "r1", "properties": {"tags": ["external/cwe/cwe-798"]}}]), r)
            self.assertTrue(c[0]["secret_like"])

    def test_rule_id_fits_finding_schema(self):
        import re
        with Repo() as r:
            c, _ = ing.ingest(log([result(rule="Weird Rule/ID!!")], driver={"name": "My Tool++"}), r)
            self.assertRegex(c[0]["rule_id"], r"^[a-z0-9]+([._-][a-z0-9]+)*$")
            self.assertEqual(c[0]["rule_id"], "my-tool.weird-rule-id")

    def test_not_sarif(self):
        for bad in ({}, {"version": "2.0.0", "runs": []}, {"version": "2.1.0"}, []):
            with self.assertRaises(ing.IngestError):
                ing.ingest(bad, ".")


class TestKnownToolAdapters(unittest.TestCase):
    def setUp(self):
        self.saved = copy.deepcopy(ing.KNOWN_TOOLS)
        ing.KNOWN_TOOLS["toolx"] = {"versions": ["1.0"], "adapter": "toolx-v1", "finding_id": "toolxId"}

    def tearDown(self):
        ing.KNOWN_TOOLS.clear()
        ing.KNOWN_TOOLS.update(self.saved)

    def test_supported_version_uses_adapter_and_stable_id(self):
        with Repo() as r:
            c, s = ing.ingest(log([result(properties={"toolxId": "abc-123"})]), r)
            self.assertEqual((s["runs"][0]["adapter"], c[0]["source"]["external_id"]), ("toolx-v1", "abc-123"))

    def test_unknown_version_of_known_tool_is_refused(self):
        with Repo() as r:
            with self.assertRaisesRegex(ing.IngestError, "no tested adapter"):
                ing.ingest(log([result()], driver={"version": "2.0"}), r)


class TestCli(unittest.TestCase):
    def test_writes_jsonl_and_summary(self):
        with tempfile.TemporaryDirectory() as d:
            src, out = Path(d) / "in.sarif", Path(d) / "c.jsonl"
            src.write_text(json.dumps(SEMGREP))
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ing.main([str(src), "--repo", str(CORPUS), "--out", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["candidates"], 3)
            self.assertEqual(len(out.read_text().splitlines()), 3)
            src.write_text("{not json")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(ing.main([str(src), "--repo", d, "--out", str(out)]), 1)


if __name__ == "__main__":
    unittest.main()
