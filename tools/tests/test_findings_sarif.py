"""Fingerprints, re-run classification (D7 core), findings store, SARIF 2.1.0 output (D5)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "plugins/fortress/skills/fortress/scripts"))
import cvss4  # noqa: E402
import findings as store  # noqa: E402
import fingerprint as fp  # noqa: E402
import sarif  # noqa: E402

import jsonschema  # noqa: E402  (CI dependency, tools/requirements.txt)

SARIF_SCHEMA = json.loads((HERE.parents[0] / "schemas/sarif-schema-2.1.0.json").read_text())

APP = """import sqlite3

def get_user(conn, name):
    q = "SELECT * FROM users WHERE name = '" + name + "'"
    return conn.execute(q).fetchall()

def get_admin(conn, name):
    q = "SELECT * FROM users WHERE name = '" + name + "'"
    return conn.execute(q).fetchall()
"""
SNIP = "q = \"SELECT * FROM users WHERE name = '\" + name + \"'\""


def make_finding(repo, path="app.py", line=4, snippet=SNIP, rule="fortress.injection.sql", verdict="confirmed",
                 vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", conf="high"):
    occ = fp.occurrence_index(repo, path, snippet, line)
    return {
        "schema": "fortressFinding/v1",
        "id": "FTR-0000",
        "fingerprint": fp.fingerprint(rule, path, snippet, occ),
        "rule_id": rule,
        "title": "SQL injection via string concatenation",
        "description": "User input is concatenated into a SQL query.",
        "cwe": "CWE-89",
        "location": {"path": path, "start_line": line, "end_line": line, "snippet": snippet, "occurrence": occ},
        "source": {"tool": "fortress-hunter", "tool_version": "2.0.0", "external_id": None},
        "verification": {"verdict": verdict, "confidence": conf, "rationale": "Traced name from request to execute().",
                         "verifier": "fortress-verifier"},
        "scores": {"cvss": cvss4.score(vector) if vector else None, "aivss": None},
        "mappings": {},
        "remediation": "Use a parameterized query.",
    }


class Repo:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def close(self):
        self.tmp.cleanup()


class TestFingerprint(unittest.TestCase):
    def test_stable_across_whitespace_and_line_moves(self):
        a = fp.fingerprint("r", "src/a.py", "x = f(  y )\n   return x")
        b = fp.fingerprint("r", "./src/a.py", "x = f( y )\nreturn x\n\n")
        self.assertEqual(a, b)

    def test_differs_by_rule_path_snippet_occurrence(self):
        base = fp.fingerprint("r", "a.py", "x")
        self.assertNotEqual(base, fp.fingerprint("r2", "a.py", "x"))
        self.assertNotEqual(base, fp.fingerprint("r", "b.py", "x"))
        self.assertNotEqual(base, fp.fingerprint("r", "a.py", "y"))
        self.assertNotEqual(base, fp.fingerprint("r", "a.py", "x", 1))

    def test_windows_separators_normalized(self):
        self.assertEqual(fp.fingerprint("r", "src\\a.py", "x"), fp.fingerprint("r", "src/a.py", "x"))

    def test_rejects_bad_paths_and_empty_snippets(self):
        for p in ["/etc/passwd", "../x.py", "src/../../x", "", ".", "C:/x.py"]:
            with self.subTest(p=p):
                with self.assertRaises(ValueError):
                    fp.fingerprint("r", p, "x")
        with self.assertRaises(ValueError):
            fp.fingerprint("r", "a.py", "   \n  ")
        with self.assertRaises(ValueError):
            fp.fingerprint("", "a.py", "x")

    def test_occurrence_index_separates_duplicates(self):
        r = Repo()
        try:
            r.write("app.py", APP)
            self.assertEqual(fp.occurrence_index(r.root, "app.py", SNIP, 4), 0)
            self.assertEqual(fp.occurrence_index(r.root, "app.py", SNIP, 8), 1)
            a, b = make_finding(r.root, line=4), make_finding(r.root, line=8)
            self.assertNotEqual(a["fingerprint"], b["fingerprint"])
        finally:
            r.close()


class TestReRunClassification(unittest.TestCase):
    """Two scripted runs with a code change in between (D7)."""

    def test_four_statuses(self):
        r = Repo()
        try:
            r.write("app.py", APP)
            r.write("other.py", "token = request.args['t']\nos.system('ping ' + token)\n")
            f_user = make_finding(r.root, line=4)
            f_admin = make_finding(r.root, line=8)
            f_cmd = make_finding(r.root, path="other.py", line=2, snippet="os.system('ping ' + token)",
                                 rule="fortress.injection.os-command")
            run1 = store.merge_run([], [f_user, f_admin, f_cmd], r.root, "run-1")
            self.assertEqual(store.summary(run1), {"new": 3, "re-confirmed": 0, "not-re-confirmed": 0, "fixed": 0})
            ids1 = {f["fingerprint"]: f["id"] for f in run1}

            # Code change: fix get_admin (parameterize) and shift lines with a new header comment.
            fixed_app = "# header\n# more\n" + APP.replace(
                "def get_admin(conn, name):\n    q = \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n    return conn.execute(q).fetchall()",
                "def get_admin(conn, name):\n    return conn.execute('SELECT * FROM users WHERE name = ?', (name,)).fetchall()")
            r.write("app.py", fixed_app)
            # Run 2 re-finds get_user (now line 6) and a new issue; misses other.py (nondeterminism).
            f_user2 = make_finding(r.root, line=6)
            f_new = make_finding(r.root, line=6, snippet="return conn.execute(q).fetchall()", rule="fortress.db.unbounded-query",
                                 conf="low", verdict="needs-review")
            run2 = store.merge_run(run1, [f_user2, f_new], r.root, "run-2")
            status = {f["fingerprint"]: f["re_run_status"] for f in run2}
            self.assertEqual(status[f_user2["fingerprint"]], "re-confirmed")
            self.assertEqual(f_user2["fingerprint"], f_user["fingerprint"])  # stable across line shift
            self.assertEqual(status[f_admin["fingerprint"]], "fixed")
            self.assertEqual(status[f_cmd["fingerprint"]], "not-re-confirmed")
            self.assertEqual(status[f_new["fingerprint"]], "new")
            by = {f["fingerprint"]: f for f in run2}
            self.assertEqual(by[f_user["fingerprint"]]["id"], ids1[f_user["fingerprint"]])  # ID kept
            self.assertEqual(by[f_user["fingerprint"]]["first_seen"], "run-1")
            self.assertEqual(by[f_user["fingerprint"]]["last_seen"], "run-2")
            self.assertEqual(by[f_new["fingerprint"]]["id"], "FTR-0004")  # no ID reuse
            self.assertEqual(len(run2), 4)  # nothing silently dropped
        finally:
            r.close()

    def test_fixing_earlier_duplicate_never_claims_fixed_wrongly(self):
        # Documented limit: fixing copy 0 shifts copy 1 down to occurrence 0. Counts must stay right.
        r = Repo()
        try:
            r.write("app.py", APP)
            a, b = make_finding(r.root, line=4), make_finding(r.root, line=8)
            run1 = store.merge_run([], [a, b], r.root, "run-1")
            r.write("app.py", APP.replace(SNIP, "q = 'SELECT 1'", 1))
            c = make_finding(r.root, line=8)  # remaining copy, now occurrence 0
            run2 = store.merge_run(run1, [c], r.root, "run-2")
            statuses = sorted(f["re_run_status"] for f in run2)
            self.assertEqual(statuses, ["fixed", "re-confirmed"])  # c == a's fingerprint; b's copy count dropped
        finally:
            r.close()

    def test_fingerprint_cli_reports_occurrence(self):
        r = Repo()
        try:
            r.write("app.py", APP)
            sn = r.root / "s.txt"
            sn.write_text(SNIP)
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                store.main(["fingerprint", "--rule-id", "fortress.injection.sql", "--path", "./app.py",
                            "--start-line", "8", "--snippet-file", str(sn), "--repo", str(r.root)])
            out = json.loads(buf.getvalue())
            self.assertEqual((out["occurrence"], out["path"]), (1, "app.py"))
            self.assertEqual(out["fingerprint"], make_finding(r.root, line=8)["fingerprint"])
        finally:
            r.close()

    def test_deleted_file_counts_as_fixed(self):
        r = Repo()
        try:
            r.write("app.py", APP)
            run1 = store.merge_run([], [make_finding(r.root)], r.root, "run-1")
            (r.root / "app.py").unlink()
            run2 = store.merge_run(run1, [], r.root, "run-2")
            self.assertEqual(run2[0]["re_run_status"], "fixed")
        finally:
            r.close()

    def test_duplicate_fingerprints_rejected(self):
        r = Repo()
        try:
            r.write("app.py", APP)
            f = make_finding(r.root)
            with self.assertRaises(ValueError):
                store.merge_run([], [f, dict(f)], r.root, "run-1")
        finally:
            r.close()


class TestStore(unittest.TestCase):
    def setUp(self):
        self.r = Repo()
        self.r.write("app.py", APP)

    def tearDown(self):
        self.r.close()

    def test_valid_finding(self):
        f = make_finding(self.r.root)
        self.assertEqual(store.validate(f), [])
        self.assertEqual(store.validate(f, use_jsonschema=False), [])

    def test_invalid_findings_caught_by_both_validators(self):
        cases = {
            "bad verdict": lambda f: f["verification"].update(verdict="maybe"),
            "bad cwe": lambda f: f.update(cwe="CWE-000"),
            "no location": lambda f: f.pop("location"),
            "abs path": lambda f: f["location"].update(path="/etc/passwd"),
            "end before start": lambda f: f["location"].update(start_line=9, end_line=3),
            "bad fp": lambda f: f.update(fingerprint="abc"),
            "zero line": lambda f: f["location"].update(start_line=0),
            "high conf no rationale": lambda f: f["verification"].update(rationale=" "),
        }
        for name, mutate in cases.items():
            f = make_finding(self.r.root)
            mutate(f)
            with self.subTest(case=name):
                self.assertNotEqual(store.validate(f), [], "jsonschema path")
                self.assertNotEqual(store.validate(f, use_jsonschema=False), [], "builtin path")

    def test_save_load_roundtrip_atomic(self):
        p = self.r.root / ".fortress" / "findings.jsonl"
        fs = store.merge_run([], [make_finding(self.r.root)], self.r.root, "run-1")
        store.save(p, fs)
        self.assertEqual(store.load(p), fs)
        self.assertEqual([x.name for x in p.parent.iterdir()], ["findings.jsonl"])  # no temp leftovers

    def test_load_reports_bad_line(self):
        p = self.r.root / "bad.jsonl"
        p.write_text('{"a": 1}\n{oops\n')
        with self.assertRaisesRegex(ValueError, "bad.jsonl:2"):
            store.load(p)

    def test_cli_merge_and_validate(self):
        cur = self.r.root / "run.jsonl"
        f = make_finding(self.r.root)
        del f["id"]
        cur.write_text(json.dumps(f) + "\n")
        st = self.r.root / ".fortress/findings.jsonl"
        self.assertEqual(store.main(["merge", "--store", str(st), "--current", str(cur),
                                     "--repo", str(self.r.root), "--run-id", "r1"]), 0)
        self.assertEqual(store.main(["validate", str(st)]), 0)
        bad = self.r.root / "bad.jsonl"
        f["verification"]["verdict"] = "nah"
        bad.write_text(json.dumps(f) + "\n")
        self.assertEqual(store.main(["merge", "--store", str(st), "--current", str(bad),
                                     "--repo", str(self.r.root), "--run-id", "r2"]), 1)


GITHUB_REQUIRED_RULE = ("id", "shortDescription", "fullDescription", "help")
GITHUB_REQUIRED_RESULT = ("message", "locations", "partialFingerprints")


class TestSarif(unittest.TestCase):
    def setUp(self):
        self.r = Repo()
        self.r.write("app.py", APP)
        self.r.write("other.py", "token = request.args['t']\nos.system('ping ' + token)\n")

    def tearDown(self):
        self.r.close()

    def sample(self):
        fs = [
            make_finding(self.r.root, line=4),
            make_finding(self.r.root, line=8, vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
                         conf="medium"),
            make_finding(self.r.root, path="other.py", line=2, snippet="os.system('ping ' + token)",
                         rule="fortress.injection.os-command", verdict="needs-review", conf="low", vector=None),
            make_finding(self.r.root, path="other.py", line=1, snippet="token = request.args['t']",
                         rule="fortress.input.unvalidated", verdict="rejected"),
        ]
        return store.merge_run([], fs, self.r.root, "run-1")

    def test_validates_against_oasis_schema(self):
        log = sarif.build(self.sample(), "2.0.0", repo_root=self.r.root, automation_id="fortress/full/run-1")
        jsonschema.Draft4Validator(SARIF_SCHEMA).validate(log)

    def test_github_required_properties(self):
        log = sarif.build(self.sample(), "2.0.0", repo_root=self.r.root)
        self.assertTrue(log["$schema"] and log["version"] == "2.1.0" and log["runs"])
        run = log["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "FORTRESS")
        for rule in run["tool"]["driver"]["rules"]:
            for k in GITHUB_REQUIRED_RULE:
                self.assertIn(k, rule)
            self.assertTrue(rule["shortDescription"]["text"] and rule["fullDescription"]["text"] and rule["help"]["text"])
            self.assertLessEqual(len(rule["properties"]["tags"]), 10)
        for res in run["results"]:
            for k in GITHUB_REQUIRED_RESULT:
                self.assertIn(k, res)
            region = res["locations"][0]["physicalLocation"]["region"]
            for k in ("startLine", "startColumn", "endLine", "endColumn"):  # all Required on GitHub (C-01)
                self.assertIsInstance(region[k], int)

    def test_content_choices(self):
        log = sarif.build(self.sample(), "2.0.0", repo_root=self.r.root)
        run = log["runs"][0]
        rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
        self.assertNotIn("fortress.input.unvalidated", rules)  # rejected excluded
        sql = rules["fortress.injection.sql"]
        self.assertEqual(sql["properties"]["security-severity"], "9.3")  # max of 9.3 and lower
        self.assertIn("external/cwe/cwe-089", sql["properties"]["tags"])
        self.assertEqual(sql["properties"]["precision"], "high")
        self.assertNotIn("security-severity", rules["fortress.injection.os-command"]["properties"])  # no score
        levels = {res["ruleId"] + str(res["locations"][0]["physicalLocation"]["region"]["startLine"]): res["level"]
                  for res in run["results"]}
        self.assertEqual(levels["fortress.injection.os-command2"], "note")
        self.assertEqual(levels["fortress.injection.sql4"], "error")
        self.assertEqual(len(run["results"]), 3)
        self.assertIn("fortress/limitations", run["properties"])

    def test_fixed_findings_not_reported(self):
        fs = self.sample()
        fs[0]["re_run_status"] = "fixed"
        self.assertEqual(len(sarif.build(fs, "2.0.0", repo_root=self.r.root)["runs"][0]["results"]), 2)

    def test_long_descriptions_clipped(self):
        fs = self.sample()
        fs[0]["title"] = "t" * 3000
        rule = sarif.build(fs, "2.0.0", repo_root=self.r.root)["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertLessEqual(len(rule["shortDescription"]["text"]), 1024)

    def test_empty_findings_valid(self):
        log = sarif.build([], "2.0.0")
        jsonschema.Draft4Validator(SARIF_SCHEMA).validate(log)
        self.assertEqual(log["runs"][0]["results"], [])

    def test_cli(self):
        p = self.r.root / "f.jsonl"
        store.save(p, self.sample())
        out = self.r.root / "out.sarif"
        self.assertEqual(sarif.main([str(p), "--repo", str(self.r.root), "--out", str(out), "--tool-version", "2.0.0"]), 0)
        jsonschema.Draft4Validator(SARIF_SCHEMA).validate(json.loads(out.read_text()))


class TestSnippetEvidenceA1(unittest.TestCase):
    """Audit A1: a snippet that isn't in the file must be rejected, never treated as occurrence 0."""

    def setUp(self):
        self.r = Repo()
        self.r.write("app.py", APP)

    def tearDown(self):
        self.r.close()

    def test_occurrence_index_raises_for_absent_missing_or_directory(self):
        with self.assertRaisesRegex(ValueError, "snippet not found"):
            fp.occurrence_index(self.r.root, "app.py", 'q = "SELECT ... name ..."', 4)
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            fp.occurrence_index(self.r.root, "missing.py", SNIP, 4)
        (self.r.root / "sub").mkdir()
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            fp.occurrence_index(self.r.root, "sub", SNIP, 1)

    def test_snippet_must_be_near_start_line(self):
        self.assertEqual(fp.locate(self.r.root, "app.py", SNIP, 6), (4, 0))  # within 3 lines
        with self.assertRaisesRegex(ValueError, "occurs at line"):
            fp.locate(self.r.root, "app.py", "import sqlite3", 9)

    def test_short_snippet_rejected(self):
        with self.assertRaisesRegex(ValueError, "at least"):
            fp.locate(self.r.root, "app.py", "name", 4)

    def test_line_aligned_matching(self):
        self.r.write("m.py", "a = 1\nresult = compute(x)\nreturn result\n")
        multi = "compute(x)\nreturn result"
        self.assertEqual(fp.locate(self.r.root, "m.py", multi, 2), (2, 0))
        with self.assertRaises(ValueError):  # middle of a line can't start a multi-line snippet
            fp.locate(self.r.root, "m.py", "result = compute\nreturn result", 2)

    def test_merge_rejects_paraphrased_snippet(self):
        f = make_finding(self.r.root)
        f["location"]["snippet"] = 'q = "SELECT * FROM users WHERE name = ..."'
        f["fingerprint"] = fp.fingerprint(f["rule_id"], "app.py", f["location"]["snippet"], 0)
        with self.assertRaisesRegex(ValueError, "snippet not found"):
            store.merge_run([], [f], self.r.root, "run-1")

    def test_merge_rejects_wrong_occurrence(self):
        f = make_finding(self.r.root, line=8)  # occurrence 1
        f["location"]["occurrence"] = 0
        f["fingerprint"] = fp.fingerprint(f["rule_id"], "app.py", SNIP, 0)
        with self.assertRaisesRegex(ValueError, "occurrence"):
            store.merge_run([], [f], self.r.root, "run-1")

    def test_reviewer_scenario_no_false_fixed(self):
        # Review A's reproduction: elided snippet, code unchanged, hunter misses it on run 2.
        f = make_finding(self.r.root)
        run1 = store.merge_run([], [f], self.r.root, "run-1")
        run2 = store.merge_run(run1, [], self.r.root, "run-2")
        self.assertEqual(run2[0]["re_run_status"], "not-re-confirmed")
        log = sarif.build(run2, "2.0.0", repo_root=self.r.root)
        self.assertEqual(len(log["runs"][0]["results"]), 1)

    def test_moved_file_is_not_fixed(self):
        run1 = store.merge_run([], [make_finding(self.r.root)], self.r.root, "run-1")
        (self.r.root / "app.py").rename(self.r.root / "renamed.py")
        run2 = store.merge_run(run1, [], self.r.root, "run-2")
        self.assertEqual(run2[0]["re_run_status"], "not-re-confirmed")

    def test_fingerprint_cli_rejects_absent_snippet(self):
        sn = self.r.root / "s.txt"
        sn.write_text("q = something_else(name)")
        import io
        from contextlib import redirect_stderr
        with redirect_stderr(io.StringIO()):
            rc = store.main(["fingerprint", "--rule-id", "r.x", "--path", "app.py", "--start-line", "4",
                             "--snippet-file", str(sn), "--repo", str(self.r.root)])
        self.assertEqual(rc, 1)


class TestValidationA2toA6(unittest.TestCase):
    def setUp(self):
        self.r = Repo()
        self.r.write("app.py", APP)

    def tearDown(self):
        self.r.close()

    def both(self, f):
        return store.validate(f), store.validate(f, use_jsonschema=False)

    def test_fingerprint_recomputed_a2(self):
        f = make_finding(self.r.root)
        f["fingerprint"] = "0" * 64
        for errs in self.both(f):
            self.assertTrue(any(e.startswith("fingerprint:") for e in errs), errs)

    def test_cvss_score_recomputed_a3(self):
        for k, v in [("score", 10.0), ("severity", "Low"), ("nomenclature", "CVSS-BTE"),
                     ("vector", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N")]:
            f = make_finding(self.r.root)
            f["scores"]["cvss"][k] = v
            for errs in self.both(f):
                with self.subTest(field=k):
                    self.assertTrue(any(e.startswith(f"scores/cvss/") for e in errs), errs)

    def test_cvss_free_form_rejected_by_schema_a3(self):
        f = make_finding(self.r.root)
        f["scores"]["cvss"] = {"score": 9.9}
        for errs in self.both(f):
            self.assertNotEqual(errs, [])

    def aivss_finding(self, **over):
        import aivss
        f = make_finding(self.r.root)
        rec = aivss.assess(f["scores"]["cvss"]["vector"], "AIVSS:1.0/LC:X/CP:N/AP:N/RH:N/ES:M", goal_pursuit=True,
                           action_selection=True, reassess_by="2027-06-01", today=__import__("datetime").date(2026, 12, 6))
        rec.update(over)
        f["scores"]["aivss"] = rec
        return f

    def test_aivss_recomputed_a3(self):
        self.assertEqual(self.both(self.aivss_finding()), ([], []))
        for k, v in [("aivss", 10.0), ("agentic_effect_class", "A2"), ("aivss_max", 0.0), ("provisional", False)]:
            for errs in self.both(self.aivss_finding(**{k: v})):
                with self.subTest(field=k):
                    self.assertTrue(any(e.startswith("scores/aivss/") for e in errs), errs)

    def test_builtin_validator_matches_schema_a5(self):
        # Review A's case: schema finds 5 problems; the old builtin found 1.
        f = make_finding(self.r.root)
        f["rule_id"] = "Bad Rule!"
        f["location"] = "app.py:4"
        del f["verification"]["rationale"]
        f["extra"] = 1
        js, bi = self.both(f)
        self.assertGreaterEqual(len(bi), 4, bi)
        paths = lambda errs: sorted({e.split(":")[0] for e in errs})
        self.assertEqual(paths(js), paths(bi))

    def test_builtin_parity_over_mutations_a5(self):
        cases = {
            "re_run_status": lambda f: f.update(re_run_status="gone"),
            "id": lambda f: f.update(id="X-1"),
            "bool start_line": lambda f: f["location"].update(start_line=True),
            "title too long": lambda f: f.update(title="t" * 256),
            "empty title": lambda f: f.update(title=""),
            "source.tool missing": lambda f: f["source"].pop("tool"),
            "extra location key": lambda f: f["location"].update(col=3),
            "string occurrence": lambda f: f["location"].update(occurrence="0"),
            "verdict": lambda f: f["verification"].update(verdict="ok"),
            "mappings not object": lambda f: f.update(mappings=[]),
        }
        for name, mutate in cases.items():
            f = make_finding(self.r.root)
            mutate(f)
            js, bi = self.both(f)
            with self.subTest(case=name):
                self.assertNotEqual(js, [])
                self.assertNotEqual(bi, [])
                self.assertEqual(sorted({e.split(":")[0] for e in js}), sorted({e.split(":")[0] for e in bi}))

    def test_builtin_refuses_unknown_keywords(self):
        with self.assertRaises(NotImplementedError):
            store.schema_errors({"type": "string", "format": "uri"}, "x")

    def test_paths_a6(self):
        for bad in ["file:///etc/passwd", "http://x/y.py", "a\x00b.py"]:
            with self.subTest(p=bad):
                with self.assertRaises(ValueError):
                    fp.normalize_path(bad)
        f = make_finding(self.r.root)
        f["location"]["path"] = "./app.py"
        for errs in self.both(f):
            self.assertTrue(any("normalized" in e for e in errs), errs)

    def test_sarif_uri_percent_encoded_a6(self):
        self.r.write("src/my app.py", APP)
        f = make_finding(self.r.root, path="src/my app.py")
        log = sarif.build(store.merge_run([], [f], self.r.root, "r1"), "2.0.0", repo_root=self.r.root)
        self.assertEqual(log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                         "src/my%20app.py")

    def test_nul_rejected_a27(self):
        for args in [("r\x00", "a.py", "x = 1"), ("r", "a.py", "x\x00 = 1")]:
            with self.assertRaises(ValueError):
                fp.fingerprint(*args)


class TestStoreRobustnessA14A16(unittest.TestCase):
    def setUp(self):
        self.r = Repo()
        self.r.write("app.py", APP)

    def tearDown(self):
        self.r.close()

    def test_malformed_store_is_value_error(self):
        prior = store.merge_run([], [make_finding(self.r.root)], self.r.root, "r1")
        del prior[0]["fingerprint"]
        with self.assertRaisesRegex(ValueError, "store#1"):
            store.merge_run(prior, [], self.r.root, "r2")

    def test_non_object_line_and_bom(self):
        p = self.r.root / "x.jsonl"
        p.write_text('["not", "an", "object"]\n')
        with self.assertRaisesRegex(ValueError, "JSON object"):
            store.load(p)
        p.write_bytes(b"\xef\xbb\xbf" + b'{"a": 1}\n')
        self.assertEqual(store.load(p), [{"a": 1}])

    def test_summary_unknown_status(self):
        with self.assertRaises(ValueError):
            store.summary([{"re_run_status": "weird"}])

    def test_save_keeps_mode(self):
        import os
        import stat
        p = self.r.root / ".fortress" / "findings.jsonl"
        store.save(p, [])
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o644)
        os.chmod(p, 0o640)
        store.save(p, [])
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o640)

    def test_next_id_after_gap_a17(self):
        prior = store.merge_run([], [make_finding(self.r.root)], self.r.root, "r1")
        prior[0]["id"] = "FTR-0005"
        cur = make_finding(self.r.root, line=8)
        merged = store.merge_run(prior, [cur], self.r.root, "r2")
        self.assertEqual(sorted(f["id"] for f in merged), ["FTR-0005", "FTR-0006"])


class TestSarifA17C01(unittest.TestCase):
    def setUp(self):
        self.r = Repo()
        self.r.write("app.py", APP)

    def tearDown(self):
        self.r.close()

    def build(self, fs, **kw):
        return sarif.build(store.merge_run([], fs, self.r.root, "r1"), kw.pop("version", "2.0.0"),
                           repo_root=self.r.root, **kw)

    def test_levels_by_severity(self):
        med = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
        self.assertEqual(cvss4.score(med)["severity"], "Medium")
        log = self.build([make_finding(self.r.root, line=4), make_finding(self.r.root, line=8, vector=med)])
        levels = {r["locations"][0]["physicalLocation"]["region"]["startLine"]: r["level"]
                  for r in log["runs"][0]["results"]}
        self.assertEqual(levels, {4: "error", 8: "warning"})

    def test_unverified_excluded(self):
        log = self.build([make_finding(self.r.root, verdict="unverified", conf="low")])
        self.assertEqual(log["runs"][0]["results"], [])

    def test_zero_score_has_no_security_severity(self):
        zero = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
        self.assertEqual(cvss4.score(zero)["score"], 0.0)
        rule = self.build([make_finding(self.r.root, vector=zero)])["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertNotIn("security-severity", rule["properties"])

    def test_region_columns_from_file(self):
        res = self.build([make_finding(self.r.root, line=4)])["runs"][0]["results"][0]
        line4 = APP.splitlines()[3]
        self.assertEqual(res["locations"][0]["physicalLocation"]["region"],
                         {"startLine": 4, "startColumn": 5, "endLine": 4, "endColumn": len(line4) + 1})

    def test_full_description_clipped(self):
        f = make_finding(self.r.root)
        f["description"] = "d" * 3000
        rule = self.build([f])["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(len(rule["fullDescription"]["text"]), 1024)

    def test_automation_details(self):
        self.assertEqual(self.build([make_finding(self.r.root)], automation_id="a/b")["runs"][0]["automationDetails"],
                         {"id": "a/b"})
        self.assertNotIn("automationDetails", self.build([make_finding(self.r.root)])["runs"][0])

    def test_semantic_version_only_when_semver_a21(self):
        d = self.build([make_finding(self.r.root)], version="2")["runs"][0]["tool"]["driver"]
        self.assertNotIn("semanticVersion", d)
        d = self.build([make_finding(self.r.root)], version="2.0.0-alpha.1")["runs"][0]["tool"]["driver"]
        self.assertEqual(d["semanticVersion"], "2.0.0-alpha.1")

    def test_region_beyond_file_is_error(self):
        f = make_finding(self.r.root)
        merged = store.merge_run([], [f], self.r.root, "r1")
        merged[0]["location"]["end_line"] = 99
        with self.assertRaises(ValueError):
            sarif.build(merged, "2.0.0", repo_root=self.r.root)



if __name__ == "__main__":
    unittest.main()


class TestAsdStaticReviewGate(unittest.TestCase):
    """PR5 P3 / audit C-19: no ASD STIG rule is cited unless its static_review_status is `reviewed`."""

    def setUp(self):
        self.repo = Repo()
        self.repo.write("app.py", APP)

    def tearDown(self):
        self.repo.close()

    def _finding(self, mappings):
        f = make_finding(self.repo.root)
        f["mappings"] = mappings
        return f

    def test_proposed_rule_is_rejected(self):
        import standards
        self.assertEqual(standards.check("V-222387")["data"]["static_review_status"], "proposed")
        errs = store.validate(self._finding({"asd_stig": ["V-222387"]}))
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("mappings/asd_stig/0: V-222387: static_review_status is 'proposed'", errs[0])

    def test_rule_cited_by_other_id_forms_is_gated(self):
        import standards
        item = standards.check("V-222387")["data"]
        for sid in (item["rule_id"], item["stig_id"]):
            errs = store.validate(self._finding({"asd_stig": [sid]}))
            self.assertTrue(errs and "static_review_status is 'proposed'" in errs[0], (sid, errs))

    def test_gate_applies_wherever_the_id_appears(self):
        errs = store.validate(self._finding({"other": {"nested": ["V-222387"]}}))
        self.assertTrue(errs and errs[0].startswith("mappings/other/nested/0: V-222387"), errs)

    def test_reviewed_rule_passes(self):
        import standards
        from unittest import mock
        real = standards.check

        def reviewed(sid):
            r = real(sid)
            if r.get("type") == "disa-asd-stig":
                r = dict(r, data=dict(r["data"], static_review_status="reviewed"))
            return r
        with mock.patch.object(standards, "check", side_effect=reviewed):
            self.assertEqual(store.validate(self._finding({"asd_stig": ["V-222387"]})), [])

    def test_missing_status_is_rejected(self):
        import standards
        from unittest import mock
        real = standards.check

        def missing(sid):
            r = real(sid)
            if r.get("type") == "disa-asd-stig":
                d = dict(r["data"])
                d.pop("static_review_status")
                r = dict(r, data=d)
            return r
        with mock.patch.object(standards, "check", side_effect=missing):
            errs = store.validate(self._finding({"asd_stig": ["V-222387"]}))
        self.assertTrue(errs and "static_review_status is 'missing'" in errs[0], errs)

    def test_non_stig_ids_unaffected(self):
        self.assertEqual(store.validate(self._finding({"owasp": ["A05:2025"], "nist_800_53": ["SI-10"]})), [])
