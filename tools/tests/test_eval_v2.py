"""PR5 P7 harness: what the isolated eval session receives (targets bundle, plugin manifest, its
opening message) and how its results come back."""
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
EVAL = HERE.parents[1] / "eval"
sys.path.insert(0, str(EVAL))
sys.path.insert(0, str(EVAL / "v2"))
import child_tools  # noqa: E402
import pack  # noqa: E402
import prepare  # noqa: E402


def tree(root: Path) -> dict:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


class Tmp(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = Path(self._t.name)

    def tearDown(self):
        self._t.cleanup()


class TestTargetsBundle(Tmp):
    def setUp(self):
        super().setUp()
        self.mapping = prepare.prepare(self.d / "run", seed=7)
        self.targets = self.d / "run" / "targets"

    def write_parts(self, texts):
        paths = []
        for k, t in enumerate(texts, 1):
            p = self.d / f"bundle-{k}.txt"
            p.write_text(t, encoding="utf-8")
            paths.append(p)
        return paths

    def test_round_trip_is_byte_exact_and_blind(self):
        texts = pack.bundles(self.targets, 2)
        self.assertEqual([t.splitlines()[0] for t in texts], ["FORTRESS-BUNDLE v1 part 1/2", "FORTRESS-BUNDLE v1 part 2/2"])
        rep = child_tools.unpack(self.write_parts(texts), self.d / "out")
        self.assertEqual((rep["errors"], rep["whitespace_only"]), ([], []))
        self.assertEqual(tree(self.d / "out"), tree(self.targets))
        self.assertEqual(rep["files"], len(tree(self.targets)))
        joined = "".join(texts)
        for word in ("vulnerable", "patched", "case.json"):
            self.assertNotIn(f"/{word}/", joined)
        for case in {m["case"] for m in self.mapping.values()}:
            self.assertNotIn(case, "\n".join(ln for ln in joined.splitlines() if ln.startswith("=== FILE")))

    def test_each_target_in_exactly_one_part_and_parts_balanced(self):
        texts = pack.bundles(self.targets, 2)
        owners = {}
        for k, t in enumerate(texts):
            for ln in t.splitlines():
                if ln.startswith("=== FILE "):
                    owners.setdefault(ln.split()[2].split("/")[0], set()).add(k)
        self.assertEqual(set(owners), set(self.mapping))
        self.assertTrue(all(len(v) == 1 for v in owners.values()))
        a, b = map(len, texts)
        self.assertLess(abs(a - b) / max(a, b), 0.2)
        self.assertLess(max(a, b), 60000)  # each part fits one message (64 KiB limit) with room to spare

    def test_whitespace_only_change_accepted_and_reported(self):
        texts = pack.bundles(self.targets, 1)
        go = next(ln for ln in texts[0].splitlines() if ln.startswith("=== FILE ") and ln.split()[2].endswith(".go"))
        go_path = go.split()[2]
        start = texts[0].index(go)
        tab = texts[0].index("\t", start)
        changed = texts[0][:tab] + "    " + texts[0][tab + 1:]
        rep = child_tools.unpack(self.write_parts([changed]), self.d / "out")
        self.assertEqual((rep["errors"], rep["whitespace_only"]), ([], [go_path]))

    def test_code_change_and_truncation_rejected(self):
        text = pack.bundles(self.targets, 1)[0]
        i = text.index("def ")
        rep = child_tools.unpack(self.write_parts([text[:i] + "deff" + text[i + 3:]]), self.d / "out")
        self.assertEqual(len(rep["errors"]), 1)
        with self.assertRaises(ValueError):
            child_tools.unpack(self.write_parts([text[:len(text) // 2]]), self.d / "out2")

    def test_cut_between_files_and_missing_part_rejected(self):
        texts = pack.bundles(self.targets, 2)
        cut = texts[0][:texts[0].index("=== FILE ", len(texts[0]) // 2)] + "=== FILE t-"
        with self.assertRaisesRegex(ValueError, "cut off"):
            child_tools.unpack(self.write_parts([cut, texts[1]]), self.d / "o1")
        whole_file_dropped = texts[0].replace(texts[0][texts[0].index("=== FILE "):texts[0].index("=== END FILE ===\n") + 17], "", 1)
        with self.assertRaisesRegex(ValueError, "trailer says"):
            child_tools.unpack(self.write_parts([whole_file_dropped, texts[1]]), self.d / "o2")
        with self.assertRaisesRegex(ValueError, "missing bundle parts \\[2\\]"):
            child_tools.unpack(self.write_parts([texts[0]]), self.d / "o3")
        with self.assertRaisesRegex(ValueError, "doesn't fit"):
            child_tools.unpack(self.write_parts([texts[0], texts[0]]), self.d / "o4")

    def test_duplicate_path_across_parts_rejected(self):
        e1 = pack.bundle_entry("t-01/a.py", b"x = 1\n")
        e2 = pack.bundle_entry("t-01/a.py", b"x = 2\n")
        parts = [f"FORTRESS-BUNDLE v1 part 1/2\n{e1}FORTRESS-BUNDLE-END part 1/2 files=1\n",
                 f"FORTRESS-BUNDLE v1 part 2/2\n{e2}FORTRESS-BUNDLE-END part 2/2 files=1\n"]
        rep = child_tools.unpack(self.write_parts(parts), self.d / "dup")
        self.assertEqual(rep["errors"], ["t-01/a.py (duplicate)"])
        self.assertEqual((self.d / "dup" / "t-01" / "a.py").read_text(), "x = 1\n")

    def test_dropped_line_rejected(self):
        text = pack.bundles(self.targets, 1)[0]
        lines = text.split("\n")
        k = next(i for i, ln in enumerate(lines) if ln.strip() == "" and not lines[i - 1].startswith("==="))
        rep = child_tools.unpack(self.write_parts(["\n".join(lines[:k] + lines[k + 1:])]), self.d / "out")
        self.assertEqual(len(rep["errors"]), 1)

    def test_pack_refuses_delimiters_cr_and_unsafe_paths(self):
        for data in (b"x\n=== END FILE ===\ny\n", b"a\r\nb\r\n", b"FORTRESS-BUNDLE-END part 1/1 files=0\n"):
            with self.assertRaises(ValueError):
                pack.bundle_entry("t-01/a.py", data)
        evil = ("FORTRESS-BUNDLE v1 part 1/1\n" + pack.bundle_entry("t-01/a.py", b"print(1)\n").replace("t-01/a.py", "../escape.py")
                + "FORTRESS-BUNDLE-END part 1/1 files=1\n")
        with self.assertRaises(ValueError):
            child_tools.unpack(self.write_parts([evil]), self.d / "out")

    def test_files_without_final_newline_and_empty_files(self):
        t = self.d / "mini" / "t-01"
        t.mkdir(parents=True)
        (t / "a.py").write_bytes(b"x = 1")
        (t / "empty.txt").write_bytes(b"")
        (t / "b.py").write_bytes(b"\n\ny = 2\n\n")
        rep = child_tools.unpack(self.write_parts(pack.bundles(self.d / "mini", 1)), self.d / "out")
        self.assertEqual(rep["errors"], [])
        self.assertEqual(tree(self.d / "out"), tree(self.d / "mini"))


class TestResultsTransport(Tmp):
    def make_out(self):
        out = self.d / "out"
        (out / "v2" / "t-01.fortress" / "runs").mkdir(parents=True)
        (out / "v2" / "t-01.jsonl").write_text('{"a": 1}\n')
        (out / "legacy" / "t-01.raw.txt").parent.mkdir(parents=True)
        import random
        rnd = random.Random(5)
        (out / "legacy" / "t-01.raw.txt").write_bytes(bytes(rnd.getrandbits(8) for _ in range(30000)))  # many parts
        return out

    def dump_all(self, out, chunk):
        first = child_tools.results(out, 1, chunk)
        n = int(first.split()[2].split("/")[1])
        return [first] + [child_tools.results(out, k, chunk) for k in range(2, n + 1)]

    def test_round_trip_in_any_order_with_noise(self):
        out = self.make_out()
        parts = self.dump_all(out, 4000)
        self.assertGreater(len(parts), 3)
        dump = "tool output:\n" + "\n\nsome prose\n".join(reversed(parts)) + "\n"
        rep = pack.receive([dump], self.d / "back")
        self.assertEqual(rep["files"], 2)  # files only; the empty runs/ folder isn't archived
        self.assertEqual(tree(self.d / "back"), tree(out))

    def test_deterministic_archive_across_time(self):
        # Parts are printed by separate calls minutes apart; the archive must not depend on the clock
        # (a gzip header timestamp made parts from different seconds unjoinable).
        out = self.make_out()
        first = child_tools.results(out, 1, 10 ** 9)
        with mock.patch("time.time", return_value=4102444800.0):  # a different second
            self.assertEqual(child_tools.results(out, 1, 10 ** 9), first)

    def test_missing_part_and_corruption_detected(self):
        out = self.make_out()
        parts = self.dump_all(out, 4000)
        with self.assertRaisesRegex(ValueError, "missing result parts"):
            pack.receive(["\n".join(parts[:-1])], self.d / "b1")
        body = parts[1].split("\n")
        body[1] = ("A" if body[1][0] != "A" else "B") + body[1][1:]
        with self.assertRaisesRegex(ValueError, "sha256 mismatch"):
            pack.receive(["\n".join([parts[0], "\n".join(body)] + parts[2:])], self.d / "b2")
        with self.assertRaises(ValueError):
            pack.receive(["nothing here"], self.d / "b3")


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TestManifestAndFetch(Tmp):
    def test_manifest_from_git_lists_only_plugin_requirements_and_legacy(self):
        man = pack.manifest("HEAD", "HEAD", "MavProDev/claude-fortress") if self._pushed() else None
        if man is None:
            self.skipTest("HEAD is not on a pushed branch in this checkout")
        paths = [f["path"] for f in man["files"]]
        self.assertIn("plugin/skills/fortress/SKILL.md", paths)
        self.assertIn("plugin/agents/fortress-verifier.md", paths)
        self.assertEqual(paths[-4:], ["requirements-ci.txt", "legacy/SKILL.md", "prompts/prompt-v2.md",
                                      "prompts/prompt-legacy.md"])
        self.assertFalse([f for f in man["files"] if "/eval/" in f["url"] and not f["path"].startswith("prompts/")])
        f = next(x for x in man["files"] if x["path"] == "plugin/skills/fortress/SKILL.md")
        self.assertEqual(f["url"], f"https://raw.githubusercontent.com/MavProDev/claude-fortress/{man['plugin_commit']}"
                                   "/plugins/fortress/skills/fortress/SKILL.md")
        self.assertEqual(f["sha256"], hashlib.sha256(pack._git("cat-file", "blob",
                                                               f"{man['plugin_commit']}:plugins/fortress/skills/fortress/SKILL.md")).hexdigest())

    def _pushed(self):
        try:
            return bool(pack._git("branch", "-r", "--contains", "HEAD").strip())
        except Exception:
            return False

    def test_manifest_refuses_eval_material_and_unpushed_commits(self):
        def fake(*args):
            if args[0] == "rev-parse":
                return b"a" * 40 + b"\n"
            if args[0] == "branch":
                return b"  origin/x\n"
            if args[0] == "ls-tree":
                return b"plugins/fortress/eval/corpus/case.json\n"
            return b"data"
        with mock.patch.object(pack, "_git", side_effect=fake), self.assertRaisesRegex(ValueError, "eval material"):
            pack.manifest("x", "y", "o/r")
        with mock.patch.object(pack, "_git", side_effect=lambda *a: b"" if a[0] == "branch" else fake(*a)), \
                self.assertRaisesRegex(ValueError, "not on any pushed branch"):
            pack.manifest("x", "y", "o/r")

    def test_bundles_included_only_if_they_are_bundles(self):
        def fake(bundle_body):
            def g(*args):
                if args[0] == "rev-parse":
                    return b"a" * 40 + b"\n"
                if args[0] == "branch":
                    return b"  origin/x\n"
                if args[0] == "ls-tree" and args[-1] == "plugins/fortress":
                    return b"plugins/fortress/skills/fortress/SKILL.md\n"
                if args[0] == "ls-tree":
                    return b"eval/results/r/bundle-1.txt\neval/results/r/bundle-2.txt\neval/results/r/notes.md\n"
                return bundle_body if "bundle-" in args[-1] else b"data"
            return g
        with mock.patch.object(pack, "_git", side_effect=fake(b"FORTRESS-BUNDLE v1 part 1/2\n")):
            man = pack.manifest("x", "y", "o/r", "eval/results/r")
        self.assertEqual([f["path"] for f in man["files"]][-2:], ["bundles/bundle-1.txt", "bundles/bundle-2.txt"])
        with mock.patch.object(pack, "_git", side_effect=fake(b'{"t-01": {"case": "x"}}')), \
                self.assertRaisesRegex(ValueError, "not a targets bundle"):
            pack.manifest("x", "y", "o/r", "eval/results/r")

    def test_fetch_checks_every_hash(self):
        files = {"https://x/a": b"alpha", "https://x/b": b"beta"}
        man = {"files": [{"path": "plugin/a.py", "url": "https://x/a", "sha256": hashlib.sha256(b"alpha").hexdigest()},
                         {"path": "legacy/SKILL.md", "url": "https://x/b", "sha256": hashlib.sha256(b"beta").hexdigest()}]}
        mp = self.d / "m.json"
        mp.write_text(json.dumps(man))
        opener = lambda url, timeout: FakeResponse(files[url])  # noqa: E731
        self.assertEqual(child_tools.fetch(mp, self.d / "dl", opener), 2)
        self.assertEqual((self.d / "dl" / "legacy" / "SKILL.md").read_bytes(), b"beta")
        files["https://x/b"] = b"tampered"
        with self.assertRaisesRegex(ValueError, "sha256"):
            child_tools.fetch(mp, self.d / "dl2", opener)
        man["files"][0]["path"] = "../../etc/x"
        mp.write_text(json.dumps(man))
        with self.assertRaisesRegex(ValueError, "unsafe path"):
            child_tools.fetch(mp, self.d / "dl3", opener)


class TestSessionMessage(unittest.TestCase):
    def test_render_fills_every_placeholder(self):
        text = pack.session("https://raw.example/t.py", "a" * 64, "https://raw.example/m.json", "b" * 64)
        self.assertNotIn("<<<", text)
        self.assertIn("curl -fsSL -o child_tools.py 'https://raw.example/t.py'", text)
        self.assertIn("printf '%s  child_tools.py\\n%s  manifest.json\\n' " + "a" * 64 + " " + "b" * 64, text)
        self.assertLess(len(text.encode()), 12000)  # short enough to send without retyping anything large

    def test_group_template(self):
        text = pack.session("u1", "a" * 64, "u2", "b" * 64, group="2", targets=["t-03", "t-17"])
        self.assertNotIn("<<<", text)
        self.assertIn("group 2", text)
        self.assertIn("Your targets, in this order: `t-03`, `t-17`.", text)
        for bad in (dict(group="1"), dict(targets=["t-01"]), dict(group="1", targets=["../x"]), dict(group="1", targets=[])):
            with self.assertRaises(ValueError):
                pack.session("u1", "a" * 64, "u2", "b" * 64, **bad)

    def test_bootstrap_hashes_committed_files(self):
        def fake(*args):
            if args[0] == "rev-parse":
                return b"c" * 40 + b"\n"
            if args[0] == "branch":
                return b"  origin/x\n"
            return b'{"files": []}' if args[2].endswith("manifest.json") else b"tools source"
        with mock.patch.object(pack, "_git", side_effect=fake):
            b = pack.bootstrap("x", "eval/results/r/manifest.json", "o/r")
        self.assertEqual(b["tools"], ("https://raw.githubusercontent.com/o/r/" + "c" * 40 + "/eval/v2/child_tools.py",
                                      hashlib.sha256(b"tools source").hexdigest()))
        self.assertEqual(b["manifest"][1], hashlib.sha256(b'{"files": []}').hexdigest())


class TestCollectJsonl(Tmp):
    def test_collect_copies_stores(self):
        dest = self.d / "run"
        mapping = prepare.prepare(dest, seed=1, cases={"py-sqli"})
        out = dest / "out"
        out.mkdir()
        for tid in mapping:
            (out / f"{tid}.jsonl").write_text("")
            (out / f"{tid}.meta.json").write_text('{"tokens": null}')
        n = prepare.collect(dest, self.d / "res")
        self.assertEqual(n, 2)
        for m in mapping.values():
            self.assertTrue((self.d / "res" / m["case"] / f"{m['variant']}.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
