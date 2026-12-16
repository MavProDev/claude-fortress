"""PR6 compliance outputs: OSCAL (D5), POA&M CSV, evidence tables, AO summary, report, security.txt, SBOM
check, run context, and the committed examples."""
import copy
import csv
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPTS = ROOT / "plugins/fortress/skills/fortress/scripts"
EXAMPLES = ROOT / "plugins/fortress/skills/fortress/assets/examples"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(HERE.parents[0]))
import context  # noqa: E402
import evidence  # noqa: E402
import findings as store  # noqa: E402
import make_examples  # noqa: E402
import oscal  # noqa: E402
import report  # noqa: E402
import sbom  # noqa: E402
import securitytxt  # noqa: E402

CTX = dict(make_examples.CONTEXT)


def example_findings():
    return store.load(EXAMPLES / "findings.jsonl")


class TestOscal(unittest.TestCase):
    def setUp(self):
        self.f = example_findings()
        self.docs = oscal.build(self.f, CTX)

    def test_all_three_validate_against_nist_schemas(self):
        for name, doc in self.docs.items():
            with self.subTest(name):
                self.assertEqual(oscal.validate(doc), [])

    def test_observations_only_examine_and_no_determinations(self):
        ar = self.docs["assessment-results"]["assessment-results"]
        res = ar["results"][0]
        self.assertNotIn("findings", res)  # an OSCAL finding needs satisfied/not-satisfied: a determination
        obs = res["observations"]
        self.assertEqual({tuple(o["methods"]) for o in obs}, {("EXAMINE",)})
        self.assertEqual(ar["metadata"]["oscal-version"], "1.2.3")
        self.assertEqual(len(obs), 3)  # 2 confirmed + 1 needs-review; the rejected one is left out
        text = json.dumps(self.docs)
        for word in ("not-satisfied", '"satisfied"', "compliant"):
            self.assertNotIn(word, text)

    def test_poam_has_confirmed_only_and_links_observations(self):
        po = self.docs["poam"]["plan-of-action-and-milestones"]
        self.assertEqual(len(po["poam-items"]), 2)
        obs_ids = {o["uuid"] for o in po["observations"]}
        for item in po["poam-items"]:
            self.assertTrue({r["observation-uuid"] for r in item["related-observations"]} <= obs_ids)

    def test_ssp_not_invented(self):
        ap = self.docs["assessment-plan"]["assessment-plan"]
        res = ap["back-matter"]["resources"][0]
        self.assertEqual(ap["import-ssp"]["href"], "#" + res["uuid"])
        self.assertIn("not provided", res["title"])
        with_ssp = oscal.build(self.f, CTX, "https://example.org/ssp.json")["assessment-plan"]["assessment-plan"]
        self.assertEqual(with_ssp["import-ssp"]["href"], "https://example.org/ssp.json")
        self.assertNotIn("back-matter", with_ssp)
        self.assertEqual(oscal.validate({"assessment-plan": with_ssp}), [])

    def test_reviewed_controls_include_sa11_and_mapped(self):
        sel = self.docs["assessment-plan"]["assessment-plan"]["reviewed-controls"]["control-selections"][0]
        self.assertEqual([c["control-id"] for c in sel["include-controls"]], ["cm-7", "ia-5", "sa-11", "si-10"])

    def test_deterministic(self):
        self.assertEqual(json.dumps(oscal.build(self.f, CTX)), json.dumps(self.docs))

    def test_no_poam_without_confirmed_and_fixed_excluded(self):
        nr = [f for f in self.f if f["verification"]["verdict"] != "confirmed"]
        self.assertIsNone(oscal.build(nr, CTX)["poam"])
        fixed = [dict(f, re_run_status="fixed") for f in self.f]
        docs = oscal.build(fixed, CTX)
        self.assertNotIn("observations", docs["assessment-results"]["assessment-results"]["results"][0])
        self.assertEqual(oscal.validate(docs["assessment-results"]), [])

    def test_validator_catches_breakage_and_reports_missing_packages(self):
        bad = copy.deepcopy(self.docs["assessment-results"])
        bad["assessment-results"]["results"][0]["observations"][0]["props"][0]["name"] = "has space"
        self.assertTrue(oscal.validate(bad))
        with mock.patch.dict(sys.modules, {"regex": None}):
            self.assertIsNone(oscal.validate(self.docs["assessment-results"]))

    def test_cli_writes_and_validates(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "c.json").write_text(json.dumps(CTX))
            p = subprocess.run([sys.executable, str(SCRIPTS / "oscal.py"), "--store", str(EXAMPLES / "findings.jsonl"),
                                "--context", str(Path(d) / "c.json"), "--out-dir", str(Path(d) / "o")],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(p.stdout)["written"], ["assessment-plan.json", "assessment-results.json", "poam.json"])


class TestEvidence(unittest.TestCase):
    def setUp(self):
        self.f = example_findings()

    def test_poam_csv_columns_and_rules(self):
        rows = list(csv.DictReader(io.StringIO(evidence.poam_csv(self.f, CTX))))
        self.assertEqual(list(rows[0]), evidence.POAM_COLUMNS)
        self.assertEqual(len(evidence.POAM_COLUMNS), 27)  # 13 mandatory + 14 situational (FedRAMP v3.0)
        self.assertEqual(len(rows), 2)  # confirmed only
        for r in rows:
            self.assertEqual((r["Risk Adjustment"], r["False Positive"]), ("No", "No"))
            self.assertEqual((r["Point of Contact"], r["Scheduled Completion Date"], r["Vendor Dependency"]), ("", "", ""))
            self.assertIn("AI-assisted static review", r["Weakness Detector Source"])
            self.assertEqual(r["Original Detection Date"], "2026-12-16")
        self.assertNotIn("FedRAMP", evidence.poam_csv(self.f, CTX))

    def test_stig_not_reviewed_by_default_and_gated(self):
        rows = evidence.stig_rows(self.f)
        self.assertEqual(len(rows), 286)
        self.assertEqual({r["Status"] for r in rows}, {"not reviewed"})
        import standards
        data = copy.deepcopy(standards.load("asd_stig"))
        for vid in ("V-222387", "V-222388"):
            data["items"][vid]["static_review_status"] = "reviewed"
        cited = [dict(self.f[0], mappings={"asd_stig": ["V-222387"]})]
        real = standards.load
        with mock.patch.object(standards, "load", side_effect=lambda n: data if n == "asd_stig" else real(n)):
            rows = {r["Vuln ID"]: r for r in evidence.stig_rows(cited)}
        self.assertEqual((rows["V-222387"]["Status"], rows["V-222387"]["Findings"]), ("evidence of issue", self.f[0]["id"]))
        self.assertEqual(rows["V-222388"]["Status"], "no issue observed (static review)")

    def test_800_171_statuses(self):
        rows = {r["Requirement"]: r for r in evidence.sp800171_rows(self.f)}
        self.assertEqual(len(rows), 110)
        self.assertEqual(rows["3.13.10"]["Status"], "evidence relevant to this requirement")
        self.assertEqual(rows["3.1.1"]["Status"], "no evidence collected by this review")
        self.assertIn("3.1.1[b]", rows["3.1.1"]["800-171A objectives"])
        self.assertEqual(rows["3.14.4"]["800-171A objectives"], "3.14.4")

    def test_no_determinations_or_percentages_in_any_output(self):
        stig, sp = evidence.stig_rows(self.f), evidence.sp800171_rows(self.f)
        # Tables: only the allowed statuses (rule summaries quote the rules, so they aren't scanned for words).
        self.assertLessEqual({r["Status"] for r in stig},
                             {"evidence of issue", "no issue observed (static review)", "not reviewed"})
        self.assertLessEqual({r["Status"] for r in sp},
                             {"evidence relevant to this requirement", "no evidence collected by this review"})
        tables = [evidence.stig_md(stig, CTX), evidence.sp800171_md(sp, CTX)]
        prose = [evidence.ao_summary(self.f, CTX, stig, sp), report.render(self.f, Path("/nonexistent-run"))]
        for t in tables + prose:
            self.assertIsNone(re.search(r"\d\s?%", t.replace("LIKE '%", "")), t[:80])  # no coverage percentages
        for t in prose:
            # The standard disclaimers deny determinations ("... is met or not met"); scan everything else.
            t = t.replace(evidence.NOT_DETERMINATION, "").replace(report.LIMITS[1], "")
            self.assertIsNone(re.search(r"\b(Not Met|is met|are met|compliant)\b", t), t[:80])


class TestReport(unittest.TestCase):
    def test_secret_snippets_withheld_and_missing_inputs_named(self):
        f = example_findings()
        with tempfile.TemporaryDirectory() as d:
            text = report.render(f, Path(d))
        self.assertIn("snippet withheld", text)
        self.assertNotIn("example-signing-key-not-a-real-secret", text)
        self.assertIn("merge.json missing", text)
        self.assertIn("preflight.json missing", text)
        self.assertIn("Decide needs-review findings: FTR-0003", text)

    def test_committed_example_report_matches_store(self):
        text = (EXAMPLES / "report.md").read_text()
        self.assertIn("Store by verdict: confirmed 2, needs-review 1, rejected 1", text)
        self.assertIn("No SBOM: no generator present", text)


class TestSecurityTxt(unittest.TestCase):
    NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)

    def errs(self, text):
        return securitytxt.check_text(text, self.NOW)

    def test_rfc_9116_rules(self):
        ok = "Contact: mailto:security@example.org\nExpires: 2027-06-01T00:00:00Z\n"
        self.assertEqual(self.errs(ok)["errors"], [])
        cases = {"": "Contact is missing",
                 "Contact: http://example.org/x\nExpires: 2027-06-01T00:00:00Z\n": "MUST begin with https",
                 "Contact: mailto:a@b.c\n": "Expires is missing",
                 ok + "Expires: 2027-07-01T00:00:00Z\n": "more than once",
                 "Contact: mailto:a@b.c\nExpires: 2026-01-01T00:00:00Z\n": "stale",
                 "Contact: mailto:a@b.c\nExpires: 2027-06-01\n": "RFC 3339",
                 ok + "Preferred-Languages: en\nPreferred-Languages: fr\n": "Preferred-Languages",
                 ok + "Encryption: -----BEGIN PGP PUBLIC KEY BLOCK-----\n": "never the key"}
        for text, msg in cases.items():
            with self.subTest(msg):
                self.assertTrue(any(msg in e for e in self.errs(text)["errors"]), self.errs(text))
        far = "Contact: mailto:a@b.c\nExpires: 2028-12-16T00:00:00Z\n"
        self.assertTrue(self.errs(far)["warnings"])

    def test_generate_valid_and_bounded(self):
        text = securitytxt.generate(["mailto:security@example.org"], "https://example.org/policy", None, "en", 180, self.NOW)
        self.assertIn("Expires: 2027-06-14T00:00:00Z", text)
        self.assertEqual(self.errs(text)["errors"], [])
        for bad in (dict(contacts=[]), dict(contacts=["mailto:a@b.c"], expires_days=400)):
            with self.subTest(bad), self.assertRaises(ValueError):
                securitytxt.generate(bad["contacts"], None, None, None, bad.get("expires_days", 180), self.NOW)

    def test_repo_check_location_warning(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "public").mkdir()
            (Path(d) / "public" / "security.txt").write_text("Contact: mailto:a@b.c\nExpires: 2099-01-01T00:00:00Z\n")
            res = securitytxt.check_repo(Path(d), self.NOW)
        self.assertEqual(res[0]["path"], "public/security.txt")
        self.assertTrue(any(".well-known" in w for w in res[0]["warnings"]))


class TestSbom(unittest.TestCase):
    def test_generator_made_only(self):
        good = {"bomFormat": "CycloneDX", "specVersion": "1.7",
                "metadata": {"tools": {"components": [{"type": "application", "name": "syft", "version": "1.0"}]}},
                "components": [{"type": "library", "name": "x"}]}
        self.assertEqual(sbom.check(good), {"ok": True, "spec_version": "1.7", "generators": ["syft 1.0"],
                                            "components": 1, "errors": []})
        legacy = dict(good, metadata={"tools": [{"vendor": "a", "name": "cdxgen", "version": "2"}]})
        self.assertTrue(sbom.check(legacy)["ok"])
        self.assertFalse(sbom.check(dict(good, metadata={}))["ok"])
        self.assertFalse(sbom.check({"bomFormat": "SPDX"})["ok"])


class TestContext(unittest.TestCase):
    def test_git_and_non_git(self):
        with tempfile.TemporaryDirectory() as d:
            ctx = context.start(d, "R1", "quick", clock=lambda: "2026-12-16T00:00:00Z")
            self.assertEqual((ctx["commit"], ctx["uncommitted_changes"], ctx["repo_name"]), (None, None, Path(d).name))
            subprocess.run(["git", "init", "-q", d], check=True)
            subprocess.run(["git", "-C", d, "-c", "user.email=t@e", "-c", "user.name=t", "commit", "-q",
                            "--allow-empty", "-m", "x"], check=True)
            ctx = context.start(d, "R1", "full")
            self.assertRegex(ctx["commit"], r"^[0-9a-f]{40}$")
            self.assertFalse(ctx["uncommitted_changes"])
        with self.assertRaises(ValueError):
            context.start(".", "R1", "everything")


class TestExamples(unittest.TestCase):
    def test_committed_examples_are_current(self):
        self.assertEqual(make_examples.main(["--check"]), 0)


if __name__ == "__main__":
    unittest.main()
