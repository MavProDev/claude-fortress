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
        self.assertEqual(store._validate_builtin(f), [])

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
                self.assertNotEqual(store._validate_builtin(f), [], "builtin path")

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
        log = sarif.build(self.sample(), "2.0.0", automation_id="fortress/full/run-1")
        jsonschema.Draft4Validator(SARIF_SCHEMA).validate(log)

    def test_github_required_properties(self):
        log = sarif.build(self.sample(), "2.0.0")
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
            self.assertNotIn("startColumn", res["locations"][0]["physicalLocation"]["region"])

    def test_content_choices(self):
        log = sarif.build(self.sample(), "2.0.0")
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
        self.assertEqual(len(sarif.build(fs, "2.0.0")["runs"][0]["results"]), 2)

    def test_long_descriptions_clipped(self):
        fs = self.sample()
        fs[0]["title"] = "t" * 3000
        rule = sarif.build(fs, "2.0.0")["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertLessEqual(len(rule["shortDescription"]["text"]), 1024)

    def test_empty_findings_valid(self):
        log = sarif.build([], "2.0.0")
        jsonschema.Draft4Validator(SARIF_SCHEMA).validate(log)
        self.assertEqual(log["runs"][0]["results"], [])

    def test_cli(self):
        p = self.r.root / "f.jsonl"
        store.save(p, self.sample())
        out = self.r.root / "out.sarif"
        self.assertEqual(sarif.main([str(p), "--out", str(out), "--tool-version", "2.0.0"]), 0)
        jsonschema.Draft4Validator(SARIF_SCHEMA).validate(json.loads(out.read_text()))


if __name__ == "__main__":
    unittest.main()
