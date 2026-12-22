"""assemble.py (candidates, build), findings.py diff, and the PR5 P4 end-to-end two-run test:
hunter/verifier/mapper outputs -> assemble -> findings merge -> SARIF, then a scripted code change
and a second run that must classify findings new / re-confirmed / not-re-confirmed / fixed."""
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parents[1] / "plugins/fortress/skills/fortress/scripts"
sys.path.insert(0, str(SCRIPTS))
import assemble  # noqa: E402
import cvss4  # noqa: E402
import findings as store  # noqa: E402
import fingerprint as fp  # noqa: E402

import jsonschema  # noqa: E402

SARIF_SCHEMA = json.loads((HERE.parents[0] / "schemas/sarif-schema-2.1.0.json").read_text())
TODAY = date(2026, 12, 6)
V_HIGH = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
V_LOW = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"

APP_V1 = '''import os
import sqlite3
import subprocess


def get_user(conn, name):
    q = "SELECT * FROM users WHERE name = '" + name + "'"
    return conn.execute(q).fetchall()


def ping(host):
    return subprocess.run("ping -c 1 " + host, shell=True)


def read_note(base, name):
    path = os.path.join(base, name)

    with open(path) as fh:
        return fh.read()


def greet(name):
    return "hello " + name
'''

SQL = "q = \"SELECT * FROM users WHERE name = '\" + name + \"'\""
CMD = 'return subprocess.run("ping -c 1 " + host, shell=True)'
# Multi-line snippet with a blank line inside: end_line must come from the file.
PATH_SNIP = "path = os.path.join(base, name)\n    with open(path) as fh:"
GREET = 'return "hello " + name'


def cand(rule, path, line, snippet, title="t", cwe=None, **extra):
    c = {"rule_id": rule, "title": title, "description": f"{title}: source -> sink", "cwe": cwe,
         "location": {"path": path, "start_line": line, "end_line": line, "snippet": snippet},
         "source": {"tool": "fortress-hunter"}}
    c.update(extra)
    return c


def verdict(v="confirmed", conf="high", rationale="Traced the input from the caller to the sink.", corrected=None):
    return {"verdict": v, "confidence": conf, "rationale": rationale, "guards_checked": [], "entry_point": None,
            "corrected_location": corrected}


def mapping(vector=V_HIGH, cwe=None, aivss=None, mappings=None):
    return {"cwe": cwe, "cvss_vector": vector, "aivss": aivss, "mappings": mappings or {}, "reasoning": "r"}


class RepoCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.write("app.py", APP_V1)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def jsonl(self, name, rows):
        p = self.root / name
        p.write_text("".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in rows), encoding="utf-8")
        return p

    def read_jsonl(self, p):
        return [json.loads(x) for x in Path(p).read_text(encoding="utf-8").splitlines() if x.strip()]


class TestCandidates(RepoCase):
    def test_locates_fingerprints_and_dedupes(self):
        rows = [cand("fortress.injection.sql", "app.py", 7, SQL, cwe="CWE-89"),
                cand("fortress.injection.sql", "./app.py", 6, SQL),  # same issue, path and line off by one
                cand("fortress.injection.cmd", "app.py", 12, CMD)]
        summ = assemble.run_candidates(self.jsonl("c.jsonl", rows), self.root / "u.jsonl", self.root)
        self.assertEqual((summ["candidates"], summ["unique"]), (3, 2))
        self.assertEqual(summ["duplicates"], [{"line": 2, "same_as_line": 1}])
        out = self.read_jsonl(self.root / "u.jsonl")
        self.assertEqual(out[0]["location"]["start_line"], 7)
        self.assertEqual(out[0]["fingerprint"], fp.fingerprint("fortress.injection.sql", "app.py", SQL, 0))
        self.assertEqual(out[0]["cwe"], "CWE-89")  # other candidate fields are kept

    def test_end_line_from_file_with_blank_line_inside(self):
        summ = assemble.run_candidates(self.jsonl("c.jsonl", [cand("fortress.files.path", "app.py", 14, PATH_SNIP)]),
                                       self.root / "u.jsonl", self.root)
        self.assertEqual(summ["not_found"], [])
        loc = self.read_jsonl(self.root / "u.jsonl")[0]["location"]
        # Cited at line 14; the snippet starts at 16 and, across the blank line, ends at 18.
        self.assertEqual((loc["start_line"], loc["end_line"]), (16, 18))

    def test_not_found_and_bad_input_listed(self):
        rows = [cand("fortress.injection.sql", "app.py", 7, "q = 'paraphrased query' + name"),
                cand("Bad Rule", "app.py", 7, SQL),
                cand("fortress.x", "../etc/passwd", 1, "root:x:0:0:root"),
                cand("fortress.x", "missing.py", 1, "import os.path"),
                "{not json"]
        summ = assemble.run_candidates(self.jsonl("c.jsonl", rows), self.root / "u.jsonl", self.root)
        self.assertEqual(summ["unique"], 0)
        self.assertEqual([e["line"] for e in summ["not_found"]], [1, 2, 3, 4, 5])
        self.assertIn("Quote the code verbatim", summ["not_found"][0]["error"])
        self.assertIn("lower-case", summ["not_found"][1]["error"])

    def test_cli_exit_codes(self):
        good = self.jsonl("g.jsonl", [cand("fortress.injection.sql", "app.py", 7, SQL)] * 2)
        self.assertEqual(assemble.main(["candidates", "--repo", str(self.root), "--in", str(good),
                                        "--out", str(self.root / "o.jsonl")]), 0)  # a duplicate isn't a failure
        bad = self.jsonl("b.jsonl", [cand("fortress.injection.sql", "app.py", 7, "nope = not_in_the_file()")])
        self.assertEqual(assemble.main(["candidates", "--repo", str(self.root), "--in", str(bad),
                                        "--out", str(self.root / "o.jsonl")]), 1)


class TestBuild(RepoCase):
    def build(self, pieces):
        return assemble.build(pieces, self.root, TODAY)

    def piece(self, **over):
        p = {"candidate": cand("fortress.injection.sql", "app.py", 7, SQL, title="SQL injection", cwe="CWE-89"),
             "verdict": verdict(), "mapping": mapping(cwe="CWE-89", mappings={"owasp": ["A05:2025"]}),
             "assigned_by": "model"}
        p.update(over)
        return p

    def test_confirmed_finding_is_scored_by_script(self):
        f, unscored = self.build(self.piece())
        self.assertIsNone(unscored)
        self.assertEqual(f["scores"]["cvss"], cvss4.score(V_HIGH))
        self.assertIsNone(f["scores"]["aivss"])
        self.assertEqual(f["mappings"], {"owasp": ["A05:2025"]})
        self.assertEqual(f["location"], {"path": "app.py", "start_line": 7, "end_line": 7, "snippet": SQL,
                                         "occurrence": 0})
        self.assertEqual(store.validate(f), [])

    def test_model_written_scores_and_fingerprint_ignored(self):
        c = cand("fortress.injection.sql", "app.py", 7, SQL, cwe="CWE-89",
                 scores={"cvss": {"score": 10.0}}, fingerprint="0" * 64)
        f, _ = self.build(self.piece(candidate=c, mapping=mapping(vector=V_LOW)))
        self.assertEqual(f["scores"]["cvss"]["score"], cvss4.score(V_LOW)["score"])
        self.assertEqual(f["fingerprint"], fp.fingerprint("fortress.injection.sql", "app.py", SQL, 0))

    def test_rejected_kept_without_scores_or_mappings(self):
        f, _ = self.build(self.piece(verdict=verdict("rejected", "high", "The ORM parameterizes this query.")))
        self.assertEqual(f["verification"]["verdict"], "rejected")
        self.assertEqual((f["scores"], f["mappings"], f["remediation"]), ({"cvss": None, "aivss": None}, {}, None))

    def test_corrected_location_used(self):
        corrected = {"path": "app.py", "start_line": 12, "end_line": 12, "snippet": CMD}
        f, _ = self.build(self.piece(verdict=verdict(corrected=corrected)))
        self.assertEqual((f["location"]["start_line"], f["location"]["snippet"]), (12, CMD))

    def test_invalid_inputs_raise_with_reason(self):
        cases = {
            "invalid vector": (dict(mapping=mapping(vector="CVSS:4.0/AV:Q")), "AV"),
            "free-form score": (dict(mapping=mapping(vector="9.8")), ""),
            "unknown mapping key": (dict(mapping=mapping(mappings={"pci": ["1.1"]})), "unknown mapping keys"),
            "bad mapping value": (dict(mapping=mapping(mappings={"owasp": [7]})), "list of ID strings"),
            "unknown ID": (dict(mapping=mapping(mappings={"owasp": ["A11:2025"]})), "A11:2025"),
            "STIG not reviewed": (dict(mapping=mapping(mappings={"asd_stig": ["V-222387"]})), "static_review_status"),
            "bad verdict": (dict(verdict=verdict("maybe")), "verdict.verdict"),
            "bad confidence": (dict(verdict=verdict(conf="certain")), "verdict.confidence"),
            "snippet moved away": (dict(verdict=verdict(corrected={"path": "app.py", "start_line": 1,
                                                                   "snippet": SQL})), "not found"),
            "bad assigned_by": (dict(assigned_by="ai"), "assigned_by"),
            "mapping not object": (dict(mapping=["CWE-89"]), "mapping must be a JSON object"),
        }
        for name, (over, msg) in cases.items():
            with self.subTest(name), self.assertRaises(assemble.PieceError) as cm:
                self.build(self.piece(**over))
            self.assertIn(msg, str(cm.exception))

    def test_aivss_only_when_both_gate_answers_are_yes(self):
        gate = {"goal_pursuit": True, "action_selection": True, "vector": "AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M"}
        f, _ = self.build(self.piece(mapping=mapping(aivss=gate)))
        av = f["scores"]["aivss"]
        self.assertTrue(av["provisional"])
        self.assertEqual(av["reassess_by"], "2027-03-06")  # TODAY + REASSESS_DAYS
        self.assertEqual((av["values_assigned_by"], av["human_confirmed"]), ("model", False))
        self.assertEqual(store.validate(f), [])
        f, _ = self.build(self.piece(mapping=mapping(aivss=dict(gate, action_selection=False))))
        self.assertIsNone(f["scores"]["aivss"])
        with self.assertRaises(assemble.PieceError):
            self.build(self.piece(mapping=mapping(aivss=dict(gate, vector=None))))
        with self.assertRaises(assemble.PieceError):
            self.build(self.piece(mapping=mapping(vector=None, aivss=gate)))

    def test_missing_cvss_library_keeps_finding_unscored(self):
        with mock.patch.object(cvss4, "score", side_effect=cvss4.CvssUnavailable("the `cvss` package is missing")):
            f, unscored = self.build(self.piece())
        self.assertEqual(f["scores"], {"cvss": None, "aivss": None})
        self.assertIn("not scored", unscored)

    def test_non_rejected_without_vector_is_listed_unscored(self):
        f, unscored = self.build(self.piece(mapping=None))
        self.assertEqual(f["scores"], {"cvss": None, "aivss": None})
        self.assertIn("no mapping", unscored)
        f, unscored = self.build(self.piece(mapping=mapping(vector=None)))
        self.assertIn("no CVSS 4.0 vector", unscored)
        _, unscored = self.build(self.piece(verdict=verdict("rejected", "high", "Guarded."), mapping=None))
        self.assertIsNone(unscored)  # rejected findings are never scored, by design

    def test_non_string_description_is_a_line_error_not_a_crash(self):
        bad = self.piece(candidate=cand("fortress.injection.sql", "app.py", 7, SQL, description=["a", "b"]))
        summ = assemble.run_build(self.jsonl("p.jsonl", [bad, self.piece()]), self.root / "o.jsonl", self.root, TODAY)
        self.assertEqual((summ["assembled"], [e["line"] for e in summ["errors"]]), (1, [1]))
        self.assertIn("description must be a string", summ["errors"][0]["error"])

    def test_run_build_summary_duplicates_and_exit_code(self):
        rows = [self.piece(), self.piece(), self.piece(verdict=verdict("maybe")), "{oops",
                self.piece(candidate=cand("fortress.injection.cmd", "app.py", 12, CMD, title="Command injection"),
                           verdict=verdict("needs-review", "medium", "Depends on who can call ping()."))]
        inp, out = self.jsonl("p.jsonl", rows), self.root / "run.jsonl"
        code = assemble.main(["build", "--repo", str(self.root), "--in", str(inp), "--out", str(out),
                              "--today", "2026-12-06"])
        self.assertEqual(code, 1)
        recs = self.read_jsonl(out)
        self.assertEqual([r["rule_id"] for r in recs], ["fortress.injection.sql", "fortress.injection.cmd"])
        summ = assemble.run_build(inp, out, self.root, TODAY)
        self.assertEqual(summ["by_verdict"], {"confirmed": 1, "needs-review": 1, "rejected": 0})
        self.assertEqual(summ["duplicates"], [{"line": 2, "same_as_line": 1}])
        self.assertEqual([e["line"] for e in summ["errors"]], [3, 4])


class TestDiff(unittest.TestCase):
    def rec(self, n, verdict="confirmed", status="new", score=None):
        return {"id": f"FTR-{n:04d}", "fingerprint": f"{n:064x}", "title": f"f{n}",
                "location": {"path": "a.py", "start_line": n}, "verification": {"verdict": verdict},
                "scores": {"cvss": {"score": score} if score is not None else None}, "re_run_status": status}

    def test_diff_by_fingerprint(self):
        old = [self.rec(1), self.rec(2), self.rec(3, score=5.0)]
        new = [self.rec(1, status="re-confirmed"), self.rec(3, score=5.0, status="re-confirmed"), self.rec(4)]
        d = store.diff(old, new)
        self.assertEqual([x["id"] for x in d["only_new"]], ["FTR-0004"])
        self.assertEqual([x["id"] for x in d["only_old"]], ["FTR-0002"])
        self.assertEqual([(x["id"], x["changes"]) for x in d["changed"]],
                         [("FTR-0001", {"re_run_status": {"old": "new", "new": "re-confirmed"}}),
                          ("FTR-0003", {"re_run_status": {"old": "new", "new": "re-confirmed"}})])
        self.assertEqual(d["unchanged"], 0)
        d = store.diff(old, old)
        self.assertEqual((d["only_new"], d["only_old"], d["changed"], d["unchanged"]), ([], [], [], 3))


def run(*args, ok=(0,)):
    p = subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True)
    if p.returncode not in ok:
        raise AssertionError(f"{args[0]} exited {p.returncode}: {p.stderr}{p.stdout}")
    return p


class TestDiffSnapshots(RepoCase):
    def test_diff_ignores_data_pack_drift_but_checks_fingerprints(self):
        f, _ = assemble.build({"candidate": cand("fortress.injection.sql", "app.py", 7, SQL, title="SQL injection"),
                               "verdict": verdict(), "mapping": mapping()}, self.root, TODAY)
        f["id"] = "FTR-0001"
        f["mappings"] = {"asd_stig": ["V-222387"]}  # fails today's STIG gate, as an old snapshot might
        a = self.jsonl("a.jsonl", [f])
        self.assertEqual(store.main(["diff", str(a), str(a)]), 0)
        g = dict(f, fingerprint="0" * 64)
        b = self.jsonl("b.jsonl", [g])
        self.assertEqual(store.main(["diff", str(a), str(b)]), 1)


class TestTwoRunsEndToEndP4(RepoCase):
    """PR5 P4 / D7: two runs over a fixture repo through the real commands, with a scripted change."""

    def one_run(self, run_id, candidates, verdicts, mappings):
        rd = self.root / ".fortress" / "runs" / run_id
        rd.mkdir(parents=True)
        c = self.jsonl(f".fortress/runs/{run_id}/candidates.jsonl", candidates)
        run(SCRIPTS / "assemble.py", "candidates", "--repo", self.root, "--in", c, "--out", rd / "unique.jsonl")
        unique = self.read_jsonl(rd / "unique.jsonl")
        pieces = [{"candidate": u, "verdict": verdicts[u["rule_id"]], "mapping": mappings.get(u["rule_id"]),
                   "assigned_by": "model"} for u in unique]
        self.jsonl(f".fortress/runs/{run_id}/pieces.jsonl", pieces)
        b = run(SCRIPTS / "assemble.py", "build", "--repo", self.root, "--in", rd / "pieces.jsonl",
                "--out", rd / "run.jsonl", "--today", "2026-12-06")
        m = run(SCRIPTS / "findings.py", "merge", "--store", self.root / ".fortress/findings.jsonl",
                "--current", rd / "run.jsonl", "--repo", self.root, "--run-id", run_id)
        (rd / "store.jsonl").write_bytes((self.root / ".fortress/findings.jsonl").read_bytes())
        run(SCRIPTS / "sarif.py", self.root / ".fortress/findings.jsonl", "--repo", self.root,
            "--out", rd / "results.sarif", "--tool-version", "2.0.0-alpha.1")
        return json.loads(b.stdout), json.loads(m.stdout), json.loads((rd / "results.sarif").read_text())

    def test_new_reconfirmed_not_reconfirmed_fixed(self):
        sql = cand("fortress.injection.sql", "app.py", 7, SQL, title="SQL injection", cwe="CWE-89")
        cmd = cand("fortress.injection.cmd", "app.py", 12, CMD, title="Command injection", cwe="CWE-78")
        trav = cand("fortress.files.traversal", "app.py", 16, PATH_SNIP, title="Path traversal", cwe="CWE-22")
        greet = cand("fortress.xss.greet", "app.py", 23, GREET, title="Reflected XSS", cwe="CWE-79")
        verdicts = {"fortress.injection.sql": verdict(), "fortress.injection.cmd": verdict(),
                    "fortress.files.traversal": verdict("needs-review", "medium", "Depends on callers of read_note."),
                    "fortress.xss.greet": verdict("rejected", "high", "Plain text, never rendered as HTML."),
                    "fortress.injection.eval": verdict()}
        maps = {"fortress.injection.sql": mapping(cwe="CWE-89", mappings={"owasp": ["A05:2025"]}),
                "fortress.injection.cmd": mapping(cwe="CWE-78"),
                "fortress.files.traversal": mapping(vector=V_LOW, cwe="CWE-22"),
                "fortress.injection.eval": mapping(cwe="CWE-95")}

        # Run 1: four candidates, one of them reported twice (a second hunt pass).
        b1, m1, s1 = self.one_run("20261206T000001Z", [sql, cmd, trav, greet, dict(sql)], verdicts, maps)
        self.assertEqual(b1["by_verdict"], {"confirmed": 2, "needs-review": 1, "rejected": 1})
        self.assertEqual(m1, {"new": 4, "re-confirmed": 0, "not-re-confirmed": 0, "fixed": 0})
        jsonschema.validate(s1, SARIF_SCHEMA)
        self.assertEqual(len(s1["runs"][0]["results"]), 3)  # the rejected finding isn't in SARIF
        ids1 = {f["rule_id"]: f["id"] for f in store.load(self.root / ".fortress/findings.jsonl")}

        # Scripted change: fix the command injection, move everything down, add an eval() sink.
        v2 = APP_V1.replace("import subprocess\n", "import subprocess\n\nDEBUG = False\n\n")
        v2 = v2.replace('    return subprocess.run("ping -c 1 " + host, shell=True)',
                        '    return subprocess.run(["ping", "-c", "1", host])')
        v2 += '\n\ndef calc(expr):\n    return eval(expr)  # user supplied\n'
        self.write("app.py", v2)
        lines = v2.splitlines()
        sql_line = lines.index("    " + SQL) + 1
        ev = cand("fortress.injection.eval", "app.py", len(lines), "return eval(expr)  # user supplied",
                  title="Code injection", cwe="CWE-95")

        # Run 2: SQL found again at its new line, eval is new, the traversal is missed this time,
        # the command injection is gone, the rejected XSS isn't reported.
        b2, m2, s2 = self.one_run("20261206T000002Z", [dict(sql, location=dict(sql["location"], start_line=sql_line)),
                                                       ev], verdicts, maps)
        self.assertEqual(b2["assembled"], 2)
        self.assertEqual(m2, {"new": 1, "re-confirmed": 1, "not-re-confirmed": 2, "fixed": 1})
        final = {f["rule_id"]: f for f in store.load(self.root / ".fortress/findings.jsonl")}
        self.assertEqual({k: f["re_run_status"] for k, f in final.items()},
                         {"fortress.injection.sql": "re-confirmed", "fortress.injection.cmd": "fixed",
                          "fortress.files.traversal": "not-re-confirmed", "fortress.xss.greet": "not-re-confirmed",
                          "fortress.injection.eval": "new"})
        self.assertEqual(final["fortress.injection.sql"]["id"], ids1["fortress.injection.sql"])  # ID kept
        self.assertEqual(final["fortress.injection.sql"]["location"]["start_line"], sql_line)
        self.assertEqual(final["fortress.injection.eval"]["id"], "FTR-0005")
        self.assertEqual(final["fortress.injection.sql"]["first_seen"], "20261206T000001Z")
        self.assertEqual(final["fortress.injection.sql"]["last_seen"], "20261206T000002Z")
        for f in final.values():
            self.assertEqual(store.validate(f), [], f["rule_id"])

        jsonschema.validate(s2, SARIF_SCHEMA)
        in_sarif = {r["ruleId"] for r in s2["runs"][0]["results"]}
        self.assertEqual(in_sarif, {"fortress.injection.sql", "fortress.files.traversal", "fortress.injection.eval"})

        # Diff mode over the two snapshots.
        d = json.loads(run(SCRIPTS / "findings.py", "diff", self.root / ".fortress/runs/20261206T000001Z/store.jsonl",
                           self.root / ".fortress/runs/20261206T000002Z/store.jsonl").stdout)
        self.assertEqual([x["title"] for x in d["only_new"]], ["Code injection"])
        self.assertEqual(d["only_old"], [])
        self.assertEqual({x["title"]: x["changes"]["re_run_status"]["new"] for x in d["changed"]},
                         {"SQL injection": "re-confirmed", "Command injection": "fixed",
                          "Path traversal": "not-re-confirmed", "Reflected XSS": "not-re-confirmed"})

    def test_merge_refuses_a_hand_edited_score(self):
        b, m, _ = self.one_run("20261206T000001Z", [cand("fortress.injection.sql", "app.py", 7, SQL, cwe="CWE-89")],
                               {"fortress.injection.sql": verdict()},
                               {"fortress.injection.sql": mapping(cwe="CWE-89")})
        rd = self.root / ".fortress/runs/20261206T000001Z"
        rec = self.read_jsonl(rd / "run.jsonl")[0]
        rec["scores"]["cvss"]["score"] = 10.0
        self.jsonl(".fortress/runs/20261206T000001Z/edited.jsonl", [rec])
        p = run(SCRIPTS / "findings.py", "merge", "--store", self.root / ".fortress/findings.jsonl",
                "--current", rd / "edited.jsonl", "--repo", self.root, "--run-id", "x", ok=(1,))
        self.assertIn("scores/cvss/score", p.stderr)


if __name__ == "__main__":
    unittest.main()
