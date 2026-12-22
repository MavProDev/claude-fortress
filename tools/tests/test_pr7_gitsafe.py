"""PR7 remediation git safety (done-criterion D8), on scripted fixture repositories:
never commits untracked files, never resets, never touches the stash, never moves other branches."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parents[1] / "plugins/fortress/skills/fortress/scripts"
sys.path.insert(0, str(SCRIPTS))
import findings as store  # noqa: E402
import gitsafe  # noqa: E402

APP = 'import sqlite3\n\n\ndef q(db, term):\n    return db.execute("SELECT * FROM t WHERE x = \'" + term + "\'")\n'
FIXED = 'import sqlite3\n\n\ndef q(db, term):\n    return db.execute("SELECT * FROM t WHERE x = ?", (term,))\n'


def sh(repo, *args, check=True):
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise AssertionError(f"git {args}: {r.stderr}")
    return r.stdout


class Fixture(unittest.TestCase):
    """A repo with a commit on main, a branch `other`, one stash entry, an untracked secret, and a
    .fortress/ work area git ignores."""

    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.repo = Path(self._t.name) / "repo"
        sh(self._t.name, "init", "-q", "-b", "main", str(self.repo))
        sh(self.repo, "config", "user.email", "t@example.org")
        sh(self.repo, "config", "user.name", "t")
        sh(self.repo, "config", "commit.gpgsign", "false")
        (self.repo / "app.py").write_text(APP)
        (self.repo / "README.md").write_text("notes\n")
        sh(self.repo, "add", "app.py", "README.md")
        sh(self.repo, "commit", "-qm", "init")
        sh(self.repo, "branch", "other")
        (self.repo / "README.md").write_text("notes\nwork in progress\n")
        sh(self.repo, "stash", "push", "-q", "-m", "user work")
        (self.repo / ".env.local").write_text("SECRET=hunter2\n")
        (self.repo / ".git" / "info" / "exclude").write_text(".fortress/\nbuild/\n")
        self.work = self.repo / ".fortress" / "work"
        self.work.mkdir(parents=True)
        self.before = self.snapshot()

    def tearDown(self):
        self._t.cleanup()

    def snapshot(self):
        return {"main": sh(self.repo, "rev-parse", "main").strip(), "other": sh(self.repo, "rev-parse", "other").strip(),
                "stash": sh(self.repo, "stash", "list", "--format=%H %gs"),
                "reflog": len(sh(self.repo, "reflog", "HEAD", "--format=%gs").splitlines())}

    def propose(self, path, text, new=False, name="p.diff"):
        (self.work / path).parent.mkdir(parents=True, exist_ok=True)
        (self.work / path).write_text(text)
        out = self.repo / ".fortress" / name
        gitsafe.propose(self.repo, path, self.work / path, out, new=new)
        return out

    def assert_invariants(self):
        after = self.snapshot()
        self.assertEqual((after["main"], after["other"], after["stash"]),
                         (self.before["main"], self.before["other"], self.before["stash"]))
        self.assertEqual(sh(self.repo, "log", "--all", "--format=%H", "--", ".env.local"), "")  # never committed
        self.assertIn(".env.local", sh(self.repo, "ls-files", "--others", "--exclude-standard"))
        # only HEAD reflog entries written after setup (the fixture's own `git stash push` logs a reset)
        new = sh(self.repo, "reflog", "HEAD", "--format=%gs").splitlines()[: after["reflog"] - self.before["reflog"]]
        self.assertTrue(all(not e.startswith("reset") for e in new), new)


class TestFixFlow(Fixture):
    def test_fix_commit_revert_keep_everything_else(self):
        self.assertTrue(gitsafe.check(self.repo)["ok"])
        patch = self.propose("app.py", FIXED)
        self.assertIn("+++ b/app.py", patch.read_text())
        st = gitsafe.start(self.repo, "fortress/fix-1")
        self.assertEqual((st["base_branch"], st["base"]), ("main", self.before["main"]))
        res = gitsafe.apply(self.repo, patch, "FTR-0001", "SQL injection in q")
        self.assertEqual(res["files"], ["app.py"])
        self.assertEqual(sh(self.repo, "show", "--name-only", "--format=", "HEAD").split(), ["app.py"])
        self.assertEqual(sh(self.repo, "log", "-1", "--format=%s"), "fortress: fix FTR-0001: SQL injection in q\n")
        self.assertEqual((self.repo / "app.py").read_text(), FIXED)
        self.assert_invariants()
        # integration check: the finding's quoted code is gone
        f = {"id": "FTR-0001", "location": {"path": "app.py", "start_line": 5, "occurrence": 0,
                                            "snippet": "return db.execute(\"SELECT * FROM t WHERE x = '\" + term + \"'\")"}}
        self.assertEqual(store.presence([f], self.repo), [{"id": "FTR-0001", "path": "app.py", "status": "gone"}])
        rv = gitsafe.revert(self.repo, res["commit"])
        self.assertEqual((self.repo / "app.py").read_text(), APP)
        self.assertEqual(sh(self.repo, "rev-parse", "HEAD~1").strip(), res["commit"])  # revert added a commit
        self.assertEqual(gitsafe.log(self.repo, st["base"])["commits"][0]["commit"], rv["commit"])
        self.assert_invariants()

    def test_new_file_patch(self):
        gitsafe.start(self.repo, "fortress/fix-2")
        patch = self.propose("lib/safe_sql.py", "def bind(x):\n    return (x,)\n", new=True)
        res = gitsafe.apply(self.repo, patch, "FTR-0002", "add helper")
        self.assertEqual(res["files"], ["lib/safe_sql.py"])
        self.assert_invariants()

    def test_failing_hook_undoes_the_patch(self):
        hook = self.repo / ".git" / "hooks" / "pre-commit"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        gitsafe.start(self.repo, "fortress/fix-3")
        patch = self.propose("app.py", FIXED)
        with self.assertRaisesRegex(gitsafe.Refused, "patch undone"):
            gitsafe.apply(self.repo, patch, "FTR-0001", "x")
        self.assertEqual((self.repo / "app.py").read_text(), APP)
        self.assertEqual(sh(self.repo, "status", "--porcelain", "--untracked-files=no"), "")
        self.assert_invariants()


class TestRefusals(Fixture):
    def test_check_refuses_unsafe_states(self):
        (self.repo / "README.md").write_text("changed\n")
        c = gitsafe.check(self.repo)
        self.assertFalse(c["ok"])
        self.assertIn("commit or stash them yourself", c["problems"][0])
        with self.assertRaises(gitsafe.Refused):
            gitsafe.start(self.repo, "fortress/x")
        sh(self.repo, "checkout", "-q", "--", "README.md")  # test cleanup only
        sh(self.repo, "checkout", "-q", "--detach")
        self.assertIn("detached", gitsafe.check(self.repo)["problems"][0])

    def test_start_refuses_bad_or_existing_names(self):
        for name in ("fix-1", "fortress/../main", "fortress/a b"):
            with self.subTest(name), self.assertRaises(gitsafe.Refused):
                gitsafe.start(self.repo, name)
        gitsafe.start(self.repo, "fortress/fix-1")
        sh(self.repo, "switch", "-q", "main")
        with self.assertRaisesRegex(gitsafe.Refused, "already exists"):
            gitsafe.start(self.repo, "fortress/fix-1")

    def test_apply_refuses_off_branch_and_unsafe_paths(self):
        patch = self.propose("app.py", FIXED)
        with self.assertRaisesRegex(gitsafe.Refused, "isn't a FORTRESS branch"):
            gitsafe.apply(self.repo, patch, "FTR-0001", "x")
        gitsafe.start(self.repo, "fortress/fix-1")
        bad = {
            ".fortress/x.txt": "diff --git a/.fortress/x.txt b/.fortress/x.txt\nnew file mode 100644\n--- /dev/null\n+++ b/.fortress/x.txt\n@@ -0,0 +1 @@\n+x\n",
            "build/out.txt": "diff --git a/build/out.txt b/build/out.txt\nnew file mode 100644\n--- /dev/null\n+++ b/build/out.txt\n@@ -0,0 +1 @@\n+x\n",
            "rename": "diff --git a/app.py b/app2.py\nsimilarity index 100%\nrename from app.py\nrename to app2.py\n",
            "mode": "diff --git a/app.py b/app.py\nold mode 100644\nnew mode 100755\n",
        }
        for label, text in bad.items():
            p = self.repo / ".fortress" / "bad.diff"
            p.write_text(text)
            with self.subTest(label), self.assertRaises(gitsafe.Refused):
                gitsafe.apply(self.repo, p, "FTR-0009", "bad")
        self.assertEqual(sh(self.repo, "status", "--porcelain", "--untracked-files=no"), "")
        with self.assertRaises(gitsafe.Refused):
            gitsafe.apply(self.repo, patch, "not-an-id", "x")
        self.assert_invariants()

    def test_revert_refuses_foreign_or_off_branch_commits(self):
        gitsafe.start(self.repo, "fortress/fix-1")
        with self.assertRaisesRegex(gitsafe.Refused, "isn't a FORTRESS fix commit"):
            gitsafe.revert(self.repo, self.before["main"])
        sh(self.repo, "switch", "-q", "other")
        (self.repo / "o.txt").write_text("o\n")
        sh(self.repo, "add", "o.txt")
        sh(self.repo, "commit", "-qm", "fortress: fix FTR-0005: elsewhere")
        off = sh(self.repo, "rev-parse", "HEAD").strip()
        sh(self.repo, "switch", "-q", "fortress/fix-1")
        with self.assertRaisesRegex(gitsafe.Refused, "isn't on the current branch"):
            gitsafe.revert(self.repo, off)

    def test_propose_refusals(self):
        with self.assertRaises(gitsafe.Refused):
            self.propose("app.py", APP)  # identical
        with self.assertRaises(gitsafe.Refused):
            self.propose("missing.py", "x\n")  # needs --new
        with self.assertRaises(gitsafe.Refused):
            gitsafe.propose(self.repo, "../escape.py", self.repo / "app.py", self.repo / ".fortress/x.diff")


class TestReportAndPresenceCli(unittest.TestCase):
    def test_fixes_section_from_script_outputs(self):
        import report
        section = "\n".join(report._fixes_section(
            {"branch": "fortress/fix-R1", "base_branch": "main"},
            {"base": "a" * 40, "commits": [{"commit": "c" * 40, "subject": 'Revert "fortress: fix FTR-0002: y"'},
                                           {"commit": "b" * 40, "subject": "fortress: fix FTR-0001: x"},
                                           {"commit": "d" * 40, "subject": "someone else's commit"}]},
            [{"id": "FTR-0001", "path": "app.py", "status": "gone"}],
            {"FTR-0001": {"verdict": "approve"}}))
        self.assertIn("| FTR-0001 | `bbbbbbbbbbbb` | fix | approve | gone |", section)
        self.assertIn("| FTR-0002 | `cccccccccccc` | revert | not recorded | not checked |", section)
        self.assertNotIn("someone", section)
        self.assertIn("isn't proof of a fix", section)
        self.assertNotIn("fixed |", section)

    def test_presence_cli(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            (repo / "a.py").write_text("x = 1\nos.system(cmd)\n")
            st = repo / "s.jsonl"
            rec = {"id": "FTR-0001", "location": {"path": "a.py", "start_line": 2, "occurrence": 0, "snippet": "os.system(cmd)"}}
            st.write_text(json.dumps(rec) + "\n")
            def run():
                return subprocess.run([sys.executable, str(SCRIPTS / "findings.py"), "presence", "--store", str(st),
                                       "--repo", d], capture_output=True, text=True)
            p = run()
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn('"present"', p.stdout)
            (repo / "a.py").write_text("x = 1\nsubprocess.run(cmd_list)\n")
            self.assertIn('"gone"', run().stdout)


class TestSourceHasNoDestructiveGit(unittest.TestCase):
    def test_no_reset_clean_restore_push_add_or_stash_mutation(self):
        src = (SCRIPTS / "gitsafe.py").read_text()
        calls = re.findall(r'git\(repo, "([a-z-]+)"(?:, "([a-z-]+)")?', src) + \
            re.findall(r'\["git", "-C", str\((?:repo|top)\), "([a-z-]+)"', src)
        subcommands = {c[0] if isinstance(c, tuple) else c for c in calls}
        self.assertTrue(subcommands)
        self.assertFalse(subcommands & {"reset", "clean", "restore", "push", "add", "checkout", "rm", "update-ref",
                                        "branch", "rebase", "filter-branch"}, subcommands)
        stash_uses = re.findall(r'"stash", "([a-z]+)"', src)
        self.assertEqual(stash_uses, ["list"])
        self.assertNotIn("--no-verify", src)

    def test_cli_reports_refusal_as_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, str(SCRIPTS / "gitsafe.py"), "check", "--repo", d],
                               capture_output=True, text=True, env=dict(os.environ, GIT_CEILING_DIRECTORIES=d))
        self.assertEqual(p.returncode, 1)
        self.assertEqual(json.loads(p.stdout)["ok"], False)


if __name__ == "__main__":
    unittest.main()
