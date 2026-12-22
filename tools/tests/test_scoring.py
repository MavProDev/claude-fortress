"""D3: CVSS 4.0 and AIVSS scores come from scripts, checked against published examples."""
import json
from datetime import date
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "plugins/fortress/skills/fortress/scripts"))
import aivss  # noqa: E402
import cvss4  # noqa: E402

FIX = HERE / "fixtures"


class TestCvss4(unittest.TestCase):
    def test_first_published_examples(self):
        data = json.loads((FIX / "first_cvss4_examples.json").read_text())
        clean = [e for e in data["examples"] if not e.get("disputed")]
        self.assertEqual(len(clean), 40)  # independent evidence: FIRST's page agrees with itself
        for ex in clean:
            with self.subTest(vector=ex["vector"]):
                self.assertEqual(cvss4.score(ex["vector"])["score"], ex["score"])

    def test_first_disputed_examples_c20(self):
        # FIRST prints two values for these; not independent evidence, only a sanity bound.
        data = json.loads((FIX / "first_cvss4_examples.json").read_text())
        disputed = [e for e in data["examples"] if e.get("disputed")]
        self.assertEqual(len(disputed), 4)
        for ex in disputed:
            with self.subTest(vector=ex["vector"]):
                self.assertIn(cvss4.score(ex["vector"])["score"], (ex["score"], ex["header_score"]))

    def test_hand_checked_legacy_bug(self):
        # Legacy SKILL.md printed 7.3 for this vector; FIRST's examples page scores it 8.7.
        r = cvss4.score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N")
        self.assertEqual((r["score"], r["severity"], r["nomenclature"]), (8.7, "High", "CVSS-B"))

    def test_nomenclature(self):
        base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        self.assertEqual(cvss4.score(base + "/E:P")["nomenclature"], "CVSS-BT")
        self.assertEqual(cvss4.score(base + "/CR:H")["nomenclature"], "CVSS-BE")
        self.assertEqual(cvss4.score(base + "/E:U/MAV:L")["nomenclature"], "CVSS-BTE")
        self.assertEqual(cvss4.score(base + "/E:X")["nomenclature"], "CVSS-B")
        self.assertEqual(cvss4.score(base + "/S:P")["nomenclature"], "CVSS-B")  # supplemental

    def test_canonical_order(self):
        r = cvss4.score("CVSS:4.0/SA:N/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N")
        self.assertEqual(r["vector"], "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N")

    def test_bands(self):
        cases = [(0.0, "None"), (0.1, "Low"), (3.9, "Low"), (4.0, "Medium"), (6.9, "Medium"),
                 (7.0, "High"), (8.9, "High"), (9.0, "Critical"), (10.0, "Critical")]
        for s, b in cases:
            self.assertEqual(cvss4.severity_band(s), b)

    def test_zero_impact_scores_zero(self):
        r = cvss4.score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N")
        self.assertEqual((r["score"], r["severity"]), (0.0, "None"))

    def test_invalid_vectors(self):
        bad = ["", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
               "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N",  # missing SA
               "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:Q",
               "CVSS:4.0/AV:N/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", None]
        for v in bad:
            with self.subTest(v=v):
                with self.assertRaises(ValueError):
                    cvss4.score(v)

    def test_cli(self):
        self.assertEqual(cvss4.main(["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"]), 0)
        self.assertEqual(cvss4.main(["nope"]), 1)
        self.assertEqual(cvss4.main([]), 1)


AGENTIC = dict(goal_pursuit=True, action_selection=True, today=date(2026, 12, 6))  # fixed "today" so dated tests never rot


class TestAivss(unittest.TestCase):
    def test_owasp_asi_reference_fixtures(self):
        data = json.loads((FIX / "aivss_asi_fixtures.json").read_text())
        self.assertEqual(len(data["fixtures"]), 10)
        for f in data["fixtures"]:
            with self.subTest(asi=f["asi"]):
                r = aivss.assess(f["cvss_vector"], f["aivss_vector"], reassess_by="2027-01-01", **AGENTIC)
                self.assertEqual(r["cvss_score"], f["cvss_score"])
                self.assertEqual(r["cvss_nomenclature"], f["cvss_nomenclature"])
                self.assertEqual(r["agentic_effect_class"], f["agentic_effect_class"])
                self.assertEqual(r["aivss_u"], f["agentic_uplift_u"])
                self.assertEqual(r["aivss"], f["aivss"])

    def test_section_6_9_conformance_cases(self):
        r = aivss.class_range(dict(LC="N", CP="N", AP="N", RH="X"))
        self.assertEqual(aivss.effect_class(dict(LC="N", CP="N", AP="N", RH="X")), "AX")
        self.assertEqual(r[:2], ("A0", "A1"))
        m = dict(LC="N", CP="N", AP="L", RH="X")
        self.assertEqual(aivss.effect_class(m), "A2")
        self.assertEqual(aivss.class_range(m)[:2], ("A2", "A2"))
        m = dict(LC="D", CP="N", AP="N", RH="X")
        self.assertEqual((aivss.effect_class(m),) + aivss.class_range(m)[:2], ("A1", "A1", "A2"))

    def test_section_8_3_worked_example(self):
        # §8.3: CVSS-BT 7.8, A1 provisional, U 5, AIVSS 8.7 (range 8.7-9.5).
        r = aivss.assess("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N/E:P",
                         "AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M", reassess_by="2027-03-01", **AGENTIC)
        self.assertEqual((r["cvss_score"], r["agentic_effect_class"], r["provisional"], r["aivss_u"],
                          r["aivss"], r["aivss_min"], r["aivss_max"]),
                         (7.8, "A1", True, 5, 8.7, 8.7, 9.5))
        self.assertEqual(r["x_metrics"], ["RH"])

    def test_section_8_2_low_band_a2(self):
        r = aivss.assess("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P",
                         "AIVSS:1.0/LC:N/CP:N/AP:L/RH:N/ES:N", **AGENTIC)
        self.assertEqual((r["cvss_score"], r["agentic_effect_class"], r["aivss"]), (2.1, "A2", 7.1))

    def test_ladder_exhaustive_invariants(self):
        # Every metric combination: class within [min, max]; AIVSS never below CVSS; A0 never provisional.
        import itertools
        for lc, cp, ap, rh in itertools.product(*(aivss.ALLOWED[k] for k in ("LC", "CP", "AP", "RH"))):
            m = dict(LC=lc, CP=cp, AP=ap, RH=rh, ES="M")
            c = aivss.effect_class(m)
            lo, hi, _, _ = aivss.class_range(m)
            o = aivss.CLASS_ORDER
            if c == "AX":  # audit A25: AX has no rank of its own; check the range itself
                self.assertLessEqual(o[lo], o[hi])
                self.assertIn(lo, ("A0", "AX"))
            else:
                self.assertLessEqual(o[lo], o[c])
            self.assertLessEqual(o[c], o[hi])
            if "X" not in (lc, cp, ap, rh):
                self.assertEqual(lo, hi)
                self.assertEqual(lo, c)
            for s in (0.0, 2.0, 5.0, 8.0, 9.5):
                self.assertGreaterEqual(aivss.aivss_value(s, c), s)

    def test_u_table_edges(self):
        self.assertEqual(aivss.uplift_u("A2", dict(LC="I", CP="C", AP="N", RH="D", ES="W")), 10)
        self.assertEqual(aivss.uplift_u("A2", dict(LC="I", CP="C", AP="N", RH="X", ES="W")), 9)
        self.assertEqual(aivss.uplift_u("AX", dict(LC="X", CP="N", AP="N", RH="N", ES="W")), 2)
        self.assertIsNone(aivss.uplift_u("A1", dict(LC="I", CP="N", AP="N", RH="N", ES="X")))

    def test_none_band_stays_zero(self):
        self.assertEqual(aivss.aivss_value(0.0, "A2"), 0.0)

    def test_table6_cells(self):
        for band_score, a1, a2 in [(2.0, 5.5, 7.1), (5.0, 7.5, 8.9), (8.0, 8.7, 9.5), (9.2, 9.7, 10.0)]:
            self.assertEqual(aivss.aivss_value(band_score, "A1"), a1)
            self.assertEqual(aivss.aivss_value(band_score, "A2"), a2)
            self.assertEqual(aivss.aivss_value(band_score, "A0"), band_score)
        self.assertEqual(aivss.aivss_value(9.9, "A1"), 9.9)  # cell 9.7 < CVSS, keep CVSS

    def test_gate_refuses(self):
        v = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
        for gp, asel in [(False, True), (True, False), (False, False)]:
            with self.assertRaises(aivss.AivssError):
                aivss.assess(v, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M", goal_pursuit=gp, action_selection=asel)

    def test_provisional_requires_reassess_date(self):
        v = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
        with self.assertRaises(aivss.AivssError):
            aivss.assess(v, "AIVSS:1.0/LC:X/CP:N/AP:N/RH:N/ES:M", **AGENTIC)
        with self.assertRaises(aivss.AivssError):
            aivss.assess(v, "AIVSS:1.0/LC:X/CP:N/AP:N/RH:N/ES:M", reassess_by="soon", **AGENTIC)

    def test_human_confirmation_flag(self):
        v = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
        r = aivss.assess(v, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:P/ES:M", **AGENTIC)
        self.assertEqual((r["values_assigned_by"], r["human_confirmed"]), ("model", False))
        self.assertTrue(any("§9.2" in n for n in r["notes"]))
        r = aivss.assess(v, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:P/ES:M", assigned_by="human",
                         human_confirmed=True, **AGENTIC)
        self.assertFalse(any("§9.2" in n for n in r["notes"]))

    def test_bad_vectors(self):
        for v in ["AIVSS:0.8/LC:I/CP:N/AP:N/RH:N/ES:M", "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N",
                  "AIVSS:1.0/CP:N/LC:I/AP:N/RH:N/ES:M", "AIVSS:1.0/LC:Q/CP:N/AP:N/RH:N/ES:M",
                  "AIVSS:1.0/LC:I/LC:I/CP:N/AP:N/RH:N/ES:M", "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M/ZZ:1"]:
            with self.subTest(v=v):
                with self.assertRaises(aivss.AivssError):
                    aivss.parse_vector(v)

    def test_reassess_by_rules_a23(self):
        v = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
        with self.assertRaisesRegex(aivss.AivssError, "future"):
            aivss.assess(v, "AIVSS:1.0/LC:X/CP:N/AP:N/RH:N/ES:M", reassess_by="2000-01-01", **AGENTIC)
        with self.assertRaisesRegex(aivss.AivssError, "future"):
            aivss.assess(v, "AIVSS:1.0/LC:X/CP:N/AP:N/RH:N/ES:M", reassess_by="2026-12-06", **AGENTIC)
        with self.assertRaisesRegex(aivss.AivssError, "YYYY-MM-DD"):  # malformed, not provisional
            aivss.assess(v, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M", reassess_by="garbage", **AGENTIC)
        r = aivss.assess(v, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M", reassess_by="2027-01-01", **AGENTIC)
        self.assertIsNone(r["reassess_by"])  # dropped when not provisional
        r = aivss.assess(v, "AIVSS:1.0/LC:X/CP:N/AP:N/RH:N/ES:M", reassess_by="2026-12-07", **AGENTIC)
        self.assertEqual(r["reassess_by"], "2026-12-07")

    def test_rh_n_note_and_human_note_a17(self):
        v = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
        r = aivss.assess(v, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M", **AGENTIC)
        self.assertTrue(any("rh_evidence" in n for n in r["notes"]))
        r = aivss.assess(v, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:P/ES:M", **AGENTIC)
        self.assertFalse(any("rh_evidence" in n for n in r["notes"]))
        r = aivss.assess(v, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:P/ES:M", assigned_by="human", **AGENTIC)
        self.assertFalse(any("§9.2" in n for n in r["notes"]))  # human-assigned, even unconfirmed

    def test_whitespace_stripped_before_prefix_check_a22(self):
        v = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
        self.assertEqual(cvss4.score("  " + v + " \n")["score"], 8.7)
        self.assertEqual(cvss4.score("  " + v)["vector"], v)
        self.assertEqual(aivss.parse_vector(" AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M ")["LC"], "I")
        r = aivss.assess(v, " AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M ", **AGENTIC)
        self.assertEqual(r["aivss_vector"], "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M")

    def test_cli(self):
        base = ["--cvss", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                "--aivss", "AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M"]
        self.assertEqual(aivss.main(base + ["--goal-pursuit", "yes", "--action-selection", "yes"]), 0)
        self.assertEqual(aivss.main(base + ["--goal-pursuit", "no", "--action-selection", "yes"]), 1)


if __name__ == "__main__":
    unittest.main()
