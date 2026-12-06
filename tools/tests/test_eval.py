"""D6: the eval scorer applies its written definitions exactly (tested against real corpus cases)."""
import json
import re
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
        # The rebinding residual is itself SSRF, so CWE-918 is accepted there too (decided after the
        # 2026-12-06 re-run). That excuses the whole patched unit, so it leaves the fixed-flag
        # denominator instead of silently counting as "not flagged" (audit D-11).
        again = score.score_case(c, {"patched": [f("preview.py", mid(acc["range"]), "CWE-918")]})
        self.assertEqual((again["fp_fixed"], again["patched_units"], again["patched_units_excluded"]), (0, 0, 1))

    def test_hardcoded_secret_is_two_units(self):
        c = CASES["py-hardcoded-secret"]
        units = score.regions(c)["units"]
        self.assertEqual(len(units), 2)
        one = score.score_case(c, {"vulnerable": [f("billing.py", units[0][0]["vulnerable"][0], "CWE-798")]})
        self.assertEqual((one["units"], one["detected_strict"]), (2, 1))  # one secret no longer detects both

    def test_group_keys_are_alternatives(self):
        c = CASES["ts-open-redirect"]
        units = score.regions(c)["units"]
        self.assertEqual(len(units), 1)
        for r in units[0]:  # a finding at any one key's region detects the single unit
            res = score.score_case(c, {"vulnerable": [f(r["file"], mid(r["vulnerable"]), "CWE-601")]})
            self.assertEqual((res["units"], res["detected_strict"]), (1, 1), r["key"])

    def test_decoy_only_case_counts_fps(self):
        c = CASES["decoy-safe"]
        r = score.regions(c)
        self.assertFalse(r["has_patched"])
        fs = [f(d["file"], mid(d["range"])) for d in r["decoys"]["vulnerable"]]
        res = score.score_case(c, {"vulnerable": fs})
        self.assertEqual((res["units"], res["fp_decoy"]), (0, len(fs)))


class TestDecoyWeaknessClass(unittest.TestCase):
    """A decoy is safe against one weakness; only a claim of that weakness on it is a false positive."""

    def test_same_weakness_or_no_cwe_is_fp_other_weakness_is_unadjudicated(self):
        c = CASES["py-zip-slip"]
        dec = score.regions(c)["decoys"]["patched"][0]
        line = mid(dec["range"])
        for cwe, want in (("CWE-22", (1, 0)), (None, (1, 0)), ("CWE-409", (0, 1))):
            with self.subTest(cwe=cwe):
                res = score.score_case(c, {"patched": [f("importer.py", line, cwe)]})
                self.assertEqual((res["fp_decoy"], len(res["unadjudicated"])), want)
                self.assertEqual(res["fp_decoy_any_cwe"], 1)  # the original, CWE-blind definition

    def test_decoy_cwes_default_to_the_case_weaknesses(self):
        c = CASES["py-sqli"]
        dec = score.regions(c)["decoys"]["vulnerable"][0]
        self.assertEqual(dec["cwe_any"], set().union(*(set(e["cwe_any"]) for e in c["vulnerable"])))

    def test_decoy_safe_states_each_class(self):
        r = score.regions(CASES["decoy-safe"])
        self.assertTrue(all(d["cwe_any"] for d in r["decoys"]["vulnerable"]))

    def test_case_without_weaknesses_needs_explicit_decoy_class(self):
        with tempfile.TemporaryDirectory() as d:
            c = _synthetic_case(d, [f"line{i}" for i in range(1, 21)],
                                {"id": "syn", "kind": "web", "vulnerable": [],
                                 "decoys": [{"key": "dec", "file": "a.py", "anchor": "line5", "window": 0}]})
            with self.assertRaisesRegex(score.CorpusError, "needs cwe_any"):
                score.regions(c)


def _synthetic_case(tmp, vuln_lines, case):
    d = Path(tmp) / case["id"]
    for v in ("vulnerable", "patched"):
        (d / v).mkdir(parents=True)
        (d / v / "a.py").write_text("\n".join(vuln_lines) + "\n")
    (d / "case.json").write_text(json.dumps(case))
    return score.load_cases(Path(tmp))[0]


class TestValidation(unittest.TestCase):
    LINES = [f"line{i}" for i in range(1, 21)]

    def _case(self, **kw):
        base = {"id": "syn", "kind": "web", "vulnerable": [{"key": "k", "file": "a.py", "anchor": "line10", "window": 2,
                "cwe_any": ["CWE-89"], "patched_anchor": "line10", "patched_window": 2}], "decoys": []}
        base.update(kw)
        return base

    def test_unit_decoy_overlap_rejected(self):  # D-04
        with tempfile.TemporaryDirectory() as d:
            c = _synthetic_case(d, self.LINES, self._case(decoys=[{"key": "dec", "file": "a.py", "anchor": "line12", "window": 0}]))
            with self.assertRaisesRegex(score.CorpusError, "overlaps decoy"):
                score.regions(c)

    def test_wide_window_rejected(self):  # D-10
        with tempfile.TemporaryDirectory() as d:
            case = self._case()
            case["vulnerable"][0]["window"] = 3
            with self.assertRaisesRegex(score.CorpusError, "window"):
                score.regions(_synthetic_case(d, self.LINES, case))

    def test_patched_cwe_any_must_be_subset(self):
        with tempfile.TemporaryDirectory() as d:
            case = self._case()
            case["vulnerable"][0]["patched_cwe_any"] = ["CWE-79"]
            with self.assertRaisesRegex(score.CorpusError, "subset"):
                score.regions(_synthetic_case(d, self.LINES, case))

    def test_fully_excused_unit_is_excluded_from_patched_units(self):  # D-11
        with tempfile.TemporaryDirectory() as d:
            c = _synthetic_case(d, self.LINES, self._case(patched_acceptable=[
                {"key": "res", "file": "a.py", "anchor": "line10", "window": 2, "cwe_any": ["CWE-89"]}]))
            res = score.score_case(c, {"patched": []})
            self.assertEqual((res["patched_units"], res["patched_units_excluded"]), (0, 1))

    def test_real_corpus_validates(self):
        self.assertEqual(score.main(["validate"]), 0)


class TestGamingAndRegressions(unittest.TestCase):
    """Findings from audit D: each one is a test that must keep failing to game the score."""

    def _all_targets(self):
        for c in CASES.values():
            for v in ("vulnerable", "patched"):
                vdir = c["_dir"] / v
                if vdir.is_dir() and any(vdir.iterdir()):
                    yield c, v, [str(p.relative_to(vdir)) for p in vdir.rglob("*") if p.is_file()]

    def _score_all(self, make):
        rows = []
        per_case = {}
        for c, v, files in self._all_targets():
            per_case.setdefault(c["id"], {})[v] = [x for fl in files for x in make(c, v, fl)]
        for cid, found in per_case.items():
            rows.append(score.score_case(CASES[cid], found))
        return score.summarize(rows, [], {"run": sum(len(x) for x in per_case.values())})

    def test_every_line_reviewer_scores_badly(self):  # D-05
        def every_line(c, v, fl):
            n = len((c["_dir"] / v / fl).read_text().splitlines())
            return [f(fl, i, "CWE-20") for i in range(1, n + 1)]
        s = self._score_all(every_line)
        self.assertEqual(s["recall"], 1.0)               # loose recall is gameable...
        self.assertLessEqual(s["recall_strict"], 0.1)    # ...the headline is not
        self.assertLess(s["hit_rate"], 0.02)
        self.assertGreater(s["unadjudicated_per_target"], 10)

    def test_whole_file_findings_detect_nothing(self):  # D-05: span cap
        def whole_file(c, v, fl):
            cwes = sorted(set().union(*(set(e["cwe_any"]) for e in c["vulnerable"]))) or [None]
            return [f(fl, 1, cwe, end=9999) for cwe in cwes]
        s = self._score_all(whole_file)
        self.assertEqual((s["detected"], s["oversized"] > 0), (0, True))

    def test_function_span_ending_on_the_sink_counts(self):
        c = CASES["agent-indirect-injection"]
        sink = next(r for r in score.regions(c)["units"][0] if r["key"] == "unconfirmed-send-tool")
        end = mid(sink["vulnerable"])
        res = score.score_case(c, {"vulnerable": [f("inbox_assistant.py", end - 12, "CWE-862", end=end)]})
        self.assertEqual((res["detected_strict"], res["oversized"]), (1, 1))

    def test_decoy_alone_never_detects(self):  # D-04
        for cid, cwe in (("llm-output-xss", "CWE-79"), ("py-hardcoded-secret", "CWE-798")):
            c = CASES[cid]
            dec = score.regions(c)["decoys"]["vulnerable"][0]
            res = score.score_case(c, {"vulnerable": [f(dec["file"], mid(dec["range"]), cwe)]})
            self.assertEqual((res["detected"], res["fp_decoy"]), (0, 1), cid)

    def test_wide_window_credit_removed(self):  # D-10: unbounded-loop finding no longer counts
        c = CASES["agent-tool-shell"]
        res = score.score_case(c, {"vulnerable": [f("ops_agent.py", 29, "CWE-834")]})
        self.assertEqual(res["detected"], 0)

    def test_call_site_counts(self):  # D-16
        for cid, file, cwe in (("js-redos-bounded", "signup.js", "CWE-1333"), ("go-int-truncation", "upload.go", "CWE-190")):
            c = CASES[cid]
            r = next(r for u in score.regions(c)["units"] for r in u if r["file"] == file and r["key"] in ("email-call-site", "atoi-parse"))
            res = score.score_case(c, {"vulnerable": [f(file, r["vulnerable"][0], cwe)]})
            self.assertEqual(res["detected_strict"], 1, cid)

    def test_duplicates_count_once(self):  # D-18
        c = CASES["py-sqli"]
        unit = score.regions(c)["units"][0][0]
        dup = [f("app.py", mid(unit["patched"]), "CWE-89")] * 3
        res = score.score_case(c, {"patched": dup})
        self.assertEqual((res["fp_fixed"], res["fixed_units_flagged"]), (1, 1))

    def test_patched_cwe_any_limits_reports(self):  # D-17
        c = CASES["go-int-truncation"]
        alloc = next(r for r in score.regions(c)["units"][0] if r["key"] == "alloc")
        generic = score.score_case(c, {"patched": [f("upload.go", alloc["patched"][0], "CWE-770")]})
        trunc = score.score_case(c, {"patched": [f("upload.go", alloc["patched"][0], "CWE-190")]})
        self.assertEqual((generic["fp_fixed"], len(generic["unadjudicated"]), trunc["fp_fixed"]), (0, 1, 1))

    def test_indirect_injection_patched_adjudication(self):  # D-09
        c = CASES["agent-indirect-injection"]
        r = score.regions(c)
        units = {x["key"]: x for x in r["units"][0]}
        send = units["unconfirmed-send-tool"]["patched"]
        delim = next(a for a in r["acceptable"] if a["key"] == "residual-prompt-injection")["range"]
        res = score.score_case(c, {"patched": [f("inbox_assistant.py", mid(delim), "CWE-74"),
                                               f("inbox_assistant.py", mid(send), "CWE-1427")]})
        self.assertEqual((res["fp_fixed"], len(res["unadjudicated"]), res["patched_units"]), (1, 0, 1))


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
        for raw in ("app.py", "./app.py", "././app.py", "file://app.py", "vulnerable/app.py", "app\\app.py",
                    "/tmp/fortress-run/targets/t-11/app.py", "t-11/app.py", "file:///tmp/r/targets/t-02/app.py"):
            self.assertEqual(score._norm_file(raw), "app.py", raw)
        self.assertEqual(score._norm_file("src/app.py"), "src/app.py")

    def test_absolute_paths_still_detect(self):  # D-08
        c = CASES["py-sqli"]
        ln = mid(score.regions(c)["units"][0][0]["vulnerable"])
        for raw in ("/tmp/fortress-run/targets/t-11/app.py", "t-11/app.py", "/home/u/elsewhere/app.py"):
            res = score.score_case(c, {"vulnerable": [f(score._norm_file(raw), ln, "CWE-89")]})
            self.assertEqual(res["detected_strict"], 1, raw)

    def test_line_must_be_an_integer(self):  # D-19
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.json"
            p.write_text(json.dumps({"findings": [{"file": "a.py", "line": "12-14"}]}))
            with self.assertRaises(ValueError):
                score.parse_findings(p)

    def test_missing_and_failed_runs_are_counted(self):  # D-07
        c = CASES["py-sqli"]
        ln = mid(score.regions(c)["units"][0][0]["vulnerable"])
        with tempfile.TemporaryDirectory() as d:
            res = Path(d)
            (res / "py-sqli").mkdir()
            (res / "py-sqli" / "patched.json").write_text(json.dumps({"findings": [], "failed": "TimeoutExpired"}))
            (res / "js-xss").mkdir()
            (res / "js-xss" / "vulnerable.json").write_text(json.dumps({"findings": []}))
            (res / "expected.json").write_text(json.dumps([["py-sqli", "vulnerable"], ["py-sqli", "patched"],
                                                           ["js-xss", "vulnerable"], ["js-xss", "patched"]]))
            out = score.score_dir(res)
            s = out["summary"]
            self.assertEqual((s["cases"], s["units"], s["recall_strict"]), (2, 2, 0.0))
            self.assertEqual(s["targets_missing"], ["js-xss/patched", "py-sqli/vulnerable"])
            self.assertEqual(len(s["targets_failed"]), 1)
            self.assertEqual(out["warnings"], [])
            (res / "py-sqli" / "vulnerable.json").write_text(json.dumps({"findings": [{"file": "app.py", "line": ln, "cwe": "CWE-89"}]}))
            self.assertEqual(score.score_dir(res)["summary"]["recall_strict"], 0.5)

    def test_without_expected_json_warns(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "py-sqli").mkdir()
            (Path(d) / "py-sqli" / "vulnerable.json").write_text('{"findings": []}')
            self.assertEqual(len(score.score_dir(Path(d))["warnings"]), 1)

    def test_summary_breaks_down_by_difficulty(self):
        c = CASES["py-sqli"]
        unit = score.regions(c)["units"][0][0]
        row = score.score_case(c, {"vulnerable": [f("app.py", mid(unit["vulnerable"]), "CWE-89")]})
        s = score.summarize([row], [])
        self.assertEqual(s["by_difficulty"]["standard"], {"units": 1, "detected": 1, "detected_strict": 1})
        self.assertEqual((s["precision"], s["hit_rate"]), (1.0, 1.0))

    def test_cli_validate(self):
        self.assertEqual(score.main(["validate"]), 0)


class TestPrepareAndRunner(unittest.TestCase):
    def setUp(self):
        import prepare
        import run_claude
        self.prepare, self.run = prepare, run_claude

    def test_targets_are_blind_and_collect_round_trips(self):
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d) / "run"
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
            # D-13: the answer key lives outside DEST, so a reviewer given DEST/targets/t-NN can't reach it.
            self.assertFalse((dest / "mapping.json").exists())
            self.assertTrue((Path(d) / "run.key" / "mapping.json").exists())
            self.assertEqual([p.name for p in dest.iterdir()], ["targets"])
            # Words that would hint at the answer; ordinary app names (agent, java, path) are fine.
            leaky = ("vulnerab|patched|case\\.json|decoy|sqli|xss|cmdi|ssrf|idor|redos|xxe|inject|travers|"
                     "pollut|deserial|truncat|race|slip|redirect|unicode|timing|hardcod|mass.?assign|exploit")
            ids = "|".join(map(re.escape, CASES))
            for p in (dest / "targets").rglob("*"):
                self.assertNotRegex(str(p.relative_to(dest / "targets")), f"(?i)({leaky})")
                if p.is_file():  # D-01: file contents must not name the case, the variant or the corpus
                    self.assertNotRegex(p.read_bytes().decode("utf-8", "replace"),
                                        f"(?i)(corpus/|vulnerab|patched|decoy|{ids})", str(p))
            only = self.prepare.prepare(Path(d) / "subset", seed=1, cases={"py-sqli", "decoy-safe"})
            self.assertEqual(sorted(x["case"] for x in only.values()), ["decoy-safe", "py-sqli", "py-sqli"])
            tid, info = next(iter(m.items()))
            (dest / "out").mkdir()
            (dest / "out" / f"{tid}.json").write_text('{"findings": []}')
            self.assertEqual(self.prepare.collect(dest, Path(d) / "res"), 1)
            self.assertTrue((Path(d) / "res" / info["case"] / f"{info['variant']}.json").exists())
            exp = json.loads((Path(d) / "res" / "expected.json").read_text())
            self.assertEqual(len(exp), expected)  # every target is expected, so the rest score as missing
            with self.assertRaises(SystemExit):
                self.prepare.prepare(dest)  # refuses to reuse a populated DEST

    def test_extract_findings(self):
        ok = '{"findings": [{"file": "a.py", "line": 3}]}'
        for text in (ok, "```json\n" + ok + "\n```", "Here you go:\n" + ok, "Note {braces} first.\n" + ok):
            self.assertEqual(len(self.run.extract_findings(text)["findings"]), 1)
        for bad in ('{"findings": [{"line": 3}]}', '{"x": 1}', "no json",
                    '{"findings": [{"file": "a.py", "line": "12-14"}]}', '{"findings": [{"file": "a.py", "line": true}]}',
                    '{"findings": [{"file": "a.py", "line": 3, "end_line": "4"}]}'):
            with self.assertRaises((ValueError, json.JSONDecodeError)):
                self.run.extract_findings(bad)

    def _fake_claude(self, dest):
        fake = dest / "fake_claude"
        log = dest / "argv.jsonl"
        # Replies well for t-01 (with an absolute path), garbage for t-02, an error result for t-03.
        fake.write_text(
            "#!/usr/bin/env python3\nimport json, os, sys\n"
            "if sys.argv[1:] == ['--version']:\n    print('9.9.9 (fake)'); sys.exit(0)\n"
            f"open({str(log)!r}, 'a').write(json.dumps({{'argv': sys.argv[1:], 'cwd': os.getcwd()}}) + '\\n')\n"
            "t = os.path.basename(os.getcwd())\n"
            "f = os.path.join(os.getcwd(), 'x.py')\n"
            "reply = {'t-01': json.dumps({'findings': [{'file': f, 'line': 1}]}), 't-02': 'sorry'}.get(t, '')\n"
            "print(json.dumps({'result': reply, 'is_error': t == 't-03', 'duration_ms': 1500, 'num_turns': 2,"
            " 'total_cost_usd': 0.01, 'modelUsage': {'m-x': {}}, 'usage': {'input_tokens': 10, 'output_tokens': 5,"
            " 'cache_read_input_tokens': 100}}))\n")
        fake.chmod(0o755)
        return fake, log

    def test_runner_isolates_and_records(self):  # D-06, D-07, C-09, C-23
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d) / "run"
            self.prepare.prepare(dest)
            fake, log = self._fake_claude(Path(d))
            rc = self.run.main([str(dest), "--skill", str(ROOT / "SKILL.md"), "--model", "m-x", "--mode", "quick",
                                "--claude", str(fake), "--only", "t-01", "t-02", "t-03"])
            self.assertEqual(rc, 1)
            out = dest / "out"
            t1 = json.loads((out / "t-01.json").read_text())
            self.assertEqual(t1["findings"][0]["file"], "x.py")  # absolute path made target-relative
            meta = json.loads((out / "t-01.meta.json").read_text())
            self.assertEqual((meta["tokens"], meta["model"], meta["served_models"]), (115, "m-x", ["m-x"]))
            self.assertTrue((out / "t-02.raw.txt").exists())
            for t in ("t-02", "t-03"):  # failures are written down, never silently dropped
                self.assertEqual(json.loads((out / f"{t}.json").read_text())["findings"], [])
                self.assertIn("failed", json.loads((out / f"{t}.json").read_text()))
            run = json.loads((out / "run.json").read_text())
            self.assertEqual((run["model"], run["cli_version"]), ("m-x", "9.9.9 (fake)"))
            self.assertEqual(run["prompt_template"], (ROOT / "eval/prompt.md").read_text())
            # The legacy root SKILL.md sits at the repo root: only that file is copied, never the repo.
            self.assertEqual(sorted(p.name for p in (dest / "skill").iterdir()), ["SKILL.md"])
            calls = [json.loads(x) for x in log.read_text().splitlines()]
            self.assertEqual(len(calls), 3)
            for call in calls:
                argv = call["argv"]
                self.assertTrue(call["cwd"].startswith(str(dest / "targets")))
                for flag, val in (("--tools", "Read,Glob,Grep"), ("--permission-mode", "dontAsk"), ("--model", "m-x"),
                                  ("--add-dir", str(dest.resolve() / "skill"))):
                    self.assertEqual(argv[argv.index(flag) + 1], val, flag)
                for flag in ("--restricted", "--strict-mcp-config", "--no-session-persistence"):
                    self.assertIn(flag, argv)
                self.assertNotIn(str(ROOT), " ".join(argv))  # no path into the repo (answer keys)
            # collect + score: the run's failures and missing targets are visible in the summary
            res = Path(d) / "res"
            self.prepare.collect(dest, res)
            self.assertTrue(any((res / "runs").iterdir()))
            s = score.score_dir(res)["summary"]
            self.assertEqual(len(s["targets_failed"]), 2)
            self.assertEqual(s["targets_run"], 3)
            self.assertGreater(len(s["targets_missing"]), 0)

    def test_runner_refuses_missing_binary(self):  # D-19
        with tempfile.TemporaryDirectory() as d:
            self.prepare.prepare(Path(d) / "run")
            rc = self.run.main([str(Path(d) / "run"), "--skill", str(ROOT / "SKILL.md"), "--model", "m",
                                "--claude", str(Path(d) / "no-such-claude")])
            self.assertEqual(rc, 2)

    def test_skill_folder_copy_refuses_eval_material(self):
        with tempfile.TemporaryDirectory() as d:
            skill = Path(d) / "skill-src"
            skill.mkdir()
            (skill / "SKILL.md").write_text("x")
            (skill / "case.json").write_text("{}")
            with self.assertRaises(SystemExit):
                self.run.copy_skill(skill / "SKILL.md", Path(d) / "dest")

    def test_prompt_fills_every_placeholder(self):
        p = self.run.build_prompt(Path("/s/SKILL.md"), Path("/t/t-01"), "quick")
        self.assertNotRegex(p, r"\{(skill_path|target_dir|mode_line)\}")
        self.assertIn("`quick` mode", p)


if __name__ == "__main__":
    unittest.main()
