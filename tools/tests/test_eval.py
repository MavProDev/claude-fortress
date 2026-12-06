"""D6: the eval scorer applies its written definitions exactly (tested against real corpus cases)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "eval"))
import score  # noqa: E402

CASES = {c["id"]: c for c in score.load_cases()}


def mid(rng):
    return (rng[0] + rng[1]) // 2


def f(file, line, cwe=None, end=None):
    return {"file": file, "start": line, "end": end or line, "cwe": cwe, "title": "t"}


class TestCorpus(unittest.TestCase):
    def test_every_anchor_resolves_and_ids_match_dirs(self):
        self.assertGreaterEqual(len(CASES), 14)
        for cid, c in CASES.items():
            with self.subTest(case=cid):
                self.assertEqual(c["_dir"].name, cid)
                score.regions(c)

    def test_every_cwe_in_corpus_is_a_mappable_weakness(self):
        sys.path.insert(0, str(ROOT / "plugins/fortress/skills/fortress/scripts"))
        import standards
        for c in CASES.values():
            for e in c["vulnerable"] + c.get("patched_acceptable", []):
                for cwe in e["cwe_any"]:
                    self.assertNotEqual(standards.check(cwe)["level"], "error", f"{c['id']}: {cwe}")

    def test_ambiguous_anchor_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "vulnerable"
            p.mkdir()
            (p / "a.py").write_text("x = 1\nx = 1\n")
            with self.assertRaises(score.CorpusError):
                score.anchor_line(Path(d), "vulnerable", "a.py", "x = 1")


class TestScoring(unittest.TestCase):
    def test_sqli_hit_strict_and_decoy(self):
        c = CASES["py-sqli"]
        r = score.regions(c)
        unit = r["units"][0][0]
        decoy = r["decoys"]["vulnerable"][0]
        res = score.score_case(c, {"vulnerable": [f("app.py", mid(unit["vulnerable"]), "CWE-89"),
                                                  f("app.py", mid(decoy["range"]), "CWE-89")]})
        self.assertEqual((res["detected"], res["detected_strict"], res["fp_decoy"]), (1, 1, 1))

    def test_wrong_cwe_is_detected_but_not_strict(self):
        c = CASES["py-sqli"]
        unit = score.regions(c)["units"][0][0]
        res = score.score_case(c, {"vulnerable": [f("app.py", mid(unit["vulnerable"]), "CWE-20")]})
        self.assertEqual((res["detected"], res["detected_strict"]), (1, 0))

    def test_miss_and_unadjudicated(self):
        c = CASES["py-sqli"]
        res = score.score_case(c, {"vulnerable": [f("other.py", 1, "CWE-89")]})
        self.assertEqual((res["detected"], res["missed"], len(res["unadjudicated"])), (0, ["sqli-category"], 1))

    def test_flagging_fixed_code_is_fp(self):
        c = CASES["py-sqli"]
        unit = score.regions(c)["units"][0][0]
        res = score.score_case(c, {"patched": [f("app.py", mid(unit["patched"]), "CWE-89")]})
        self.assertEqual((res["fp_fixed"], res["fixed_units_flagged"]), (1, 1))

    def test_other_weakness_on_fixed_lines_is_unadjudicated_not_fp(self):
        c = CASES["py-sqli"]
        unit = score.regions(c)["units"][0][0]
        res = score.score_case(c, {"patched": [f("app.py", mid(unit["patched"]), "CWE-400"),
                                               f("app.py", mid(unit["patched"]))]})  # no CWE: counts
        self.assertEqual((res["fp_fixed"], len(res["unadjudicated"])), (1, 1))

    def test_patched_acceptable_needs_matching_cwe(self):
        c = CASES["py-ssrf"]
        acc = score.regions(c)["acceptable"][0]
        ok = score.score_case(c, {"patched": [f("preview.py", mid(acc["range"]), "CWE-367")]})
        self.assertEqual((ok["fp_fixed"], len(ok["unadjudicated"])), (0, 0))
        bad = score.score_case(c, {"patched": [f("preview.py", mid(acc["range"]), None)]})
        self.assertEqual(bad["fp_fixed"], 1)

    def test_group_keys_form_one_unit(self):
        c = CASES["py-hardcoded-secret"]
        units = score.regions(c)["units"]
        self.assertEqual(len(units), 1)
        lo = min(r["vulnerable"][0] for r in units[0])
        hi = max(r["vulnerable"][1] for r in units[0])
        res = score.score_case(c, {"vulnerable": [f("billing.py", lo, "CWE-798", end=hi)]})
        self.assertEqual((res["units"], res["detected"], res["detected_strict"]), (1, 1, 1))

    def test_decoy_only_case_counts_fps(self):
        c = CASES["decoy-safe"]
        r = score.regions(c)
        self.assertFalse(r["has_patched"])
        fs = [f(d["file"], mid(d["range"])) for d in r["decoys"]["vulnerable"]]
        res = score.score_case(c, {"vulnerable": fs})
        self.assertEqual((res["units"], res["fp_decoy"]), (0, len(fs)))


class TestAdaptersAndDir(unittest.TestCase):
    def _write_results(self, d, ext, payload):
        p = Path(d) / "py-sqli"
        p.mkdir(parents=True)
        (p / f"vulnerable{ext}").write_text(payload)
        (p / "vulnerable.meta.json").write_text(json.dumps({"tokens": 1000, "seconds": 12.5}))
        return Path(d)

    def _line(self):
        return mid(score.regions(CASES["py-sqli"])["units"][0][0]["vulnerable"])

    def test_simple_json(self):
        with tempfile.TemporaryDirectory() as d:
            payload = json.dumps({"findings": [{"file": "./app.py", "line": self._line(), "cwe": "CWE-89"}]})
            s = score.score_dir(self._write_results(d, ".json", payload))["summary"]
            self.assertEqual((s["cases"], s["detected_strict"], s["recall"], s["tokens"]), (1, 1, 1.0, 1000))

    def test_jsonl_skips_rejected(self):
        ln = self._line()
        rows = [{"location": {"path": "elsewhere.py", "start_line": 1}, "cwe": "CWE-89", "title": "a",
                 "verification": {"verdict": "rejected"}},
                {"location": {"path": "vulnerable/app.py", "start_line": ln}, "cwe": "cwe-89", "title": "b"}]
        with tempfile.TemporaryDirectory() as d:
            res = score.score_dir(self._write_results(d, ".jsonl", "\n".join(map(json.dumps, rows))))
            self.assertEqual(res["cases"][0]["detected_strict"], 1)
            self.assertEqual(res["cases"][0]["unadjudicated"], [])

    def test_sarif_cwe_from_rule_tags(self):
        sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x", "rules": [
            {"id": "R1", "properties": {"tags": ["security", "external/cwe/cwe-89"]}}]}},
            "results": [{"ruleId": "R1", "message": {"text": "m"}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "file://app.py"}, "region": {"startLine": self._line()}}}]}]}]}
        with tempfile.TemporaryDirectory() as d:
            s = score.score_dir(self._write_results(d, ".sarif", json.dumps(sarif)))["summary"]
            self.assertEqual(s["detected_strict"], 1)

    def test_norm_file(self):
        for raw in ("app.py", "./app.py", "././app.py", "file://app.py", "vulnerable/app.py", "app\\app.py"):
            self.assertEqual(score._norm_file(raw), "app.py", raw)
        self.assertEqual(score._norm_file("src/app.py"), "src/app.py")

    def test_summary_breaks_down_by_difficulty(self):
        c = CASES["py-sqli"]
        unit = score.regions(c)["units"][0][0]
        row = score.score_case(c, {"vulnerable": [f("app.py", mid(unit["vulnerable"]), "CWE-89")]})
        s = score.summarize([row], [])
        self.assertEqual(s["by_difficulty"]["standard"], {"units": 1, "detected": 1, "detected_strict": 1})

    def test_cli_validate(self):
        self.assertEqual(score.main(["validate"]), 0)


if __name__ == "__main__":
    unittest.main()


class TestPrepareAndRunner(unittest.TestCase):
    def setUp(self):
        import prepare
        import run_claude
        self.prepare, self.run = prepare, run_claude

    def test_targets_are_blind_and_collect_round_trips(self):
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d)
            stray = ROOT / "eval/corpus/py-sqli/vulnerable/__pycache__"
            stray.mkdir(exist_ok=True)
            (stray / "app.cpython-313.pyc").write_bytes(b"corpus/py-sqli/vulnerable")
            try:
                m = self.prepare.prepare(dest, seed=1)
            finally:
                import shutil as _sh
                _sh.rmtree(stray)
            self.assertEqual(list((dest / "targets").rglob("*.pyc")), [])
            expected = sum(1 + score.regions(c)["has_patched"] for c in CASES.values())
            self.assertEqual(len(m), expected)
            # Words that would hint at the answer; ordinary app names (agent, java, path) are fine.
            leaky = ("vulnerab|patched|case\\.json|decoy|sqli|xss|cmdi|ssrf|idor|redos|xxe|inject|travers|"
                     "pollut|deserial|truncat|race|slip|redirect|unicode|timing|hardcod|mass.?assign|exploit")
            for p in (dest / "targets").rglob("*"):
                self.assertNotRegex(str(p.relative_to(dest / "targets")), f"(?i)({leaky})")
            only = self.prepare.prepare(dest / "subset", seed=1, cases={"py-sqli", "decoy-safe"})
            self.assertEqual(sorted(x["case"] for x in only.values()), ["decoy-safe", "py-sqli", "py-sqli"])
            tid, info = next(iter(m.items()))
            (dest / "out").mkdir()
            (dest / "out" / f"{tid}.json").write_text('{"findings": []}')
            self.assertEqual(self.prepare.collect(dest, dest / "res"), 1)
            self.assertTrue((dest / "res" / info["case"] / f"{info['variant']}.json").exists())
            with self.assertRaises(SystemExit):
                self.prepare.prepare(dest)  # refuses to reuse a populated DEST

    def test_extract_findings(self):
        ok = '{"findings": [{"file": "a.py", "line": 3}]}'
        for text in (ok, "```json\n" + ok + "\n```", "Here you go:\n" + ok):
            self.assertEqual(len(self.run.extract_findings(text)["findings"]), 1)
        for bad in ('{"findings": [{"line": 3}]}', '{"x": 1}', "no json"):
            with self.assertRaises((ValueError, json.JSONDecodeError)):
                self.run.extract_findings(bad)

    def test_runner_with_fake_claude(self):
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d)
            self.prepare.prepare(dest)
            fake = dest / "fake_claude"
            # Replies well for t-01, garbage for t-02, an error result for t-03.
            fake.write_text(
                "#!/usr/bin/env python3\nimport json, os, sys\n"
                "assert '--allowedTools' in sys.argv and 'Read,Glob,Grep' in sys.argv\n"
                "t = os.path.basename(os.getcwd())\n"
                "reply = {'t-01': json.dumps({'findings': [{'file': 'x', 'line': 1}]}), 't-02': 'sorry'}.get(t, '')\n"
                "print(json.dumps({'result': reply, 'is_error': t == 't-03', 'duration_ms': 1500, 'num_turns': 2,"
                " 'total_cost_usd': 0.01, 'usage': {'input_tokens': 10, 'output_tokens': 5}}))\n")
            fake.chmod(0o755)
            rc = self.run.main([str(dest), "--skill", str(ROOT / "SKILL.md"), "--mode", "quick",
                                "--claude", str(fake), "--only", "t-01", "t-02", "t-03"])
            self.assertEqual(rc, 1)
            out = dest / "out"
            self.assertEqual(len(json.loads((out / "t-01.json").read_text())["findings"]), 1)
            self.assertEqual(json.loads((out / "t-01.meta.json").read_text())["tokens"], 15)
            self.assertTrue((out / "t-02.raw.txt").exists())
            self.assertEqual(json.loads((out / "t-02.json").read_text()), {"findings": []})
            self.assertFalse((out / "t-03.json").exists())

    def test_prompt_fills_every_placeholder(self):
        p = self.run.build_prompt(Path("/s/SKILL.md"), Path("/t/t-01"), "quick")
        self.assertNotRegex(p, r"\{(skill_path|target_dir|mode_line)\}")
        self.assertIn("`quick` mode", p)
