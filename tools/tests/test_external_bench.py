"""External benchmark runners (eval/external/bench.py): offline tests with synthetic data."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "eval" / "external"))
import bench  # noqa: E402

JAVA = '''package x;
// a comment with process(  and {  braces }
public class Handler {
    private String s = "process( { not code";
    public Handler() { }

    @Override
    public Response process(Request r) throws IOException {
        if (r == null) { return null; }
        char c = '{';
        String t = """
            text block process( {
            """;
        return helper.process(r);
    }

    void process(int a,
                 int b) {
        other.process(a);
    }

    abstract void process(String s);
    static void caller() { process(1, 2); }
}
'''


class TestJavaSpans(unittest.TestCase):
    def test_declarations_only_overloads_merged(self):
        self.assertEqual(bench.java_method_spans(JAVA, "process"), [(8, 15), (17, 20)])

    def test_constructor(self):
        self.assertEqual(bench.java_method_spans(JAVA, "Handler"), [(5, 5)])

    def test_unknown_method(self):
        self.assertEqual(bench.java_method_spans(JAVA, "missing"), [])

    def test_strip_keeps_lines(self):
        self.assertEqual(bench._strip_java(JAVA).count("\n"), JAVA.count("\n"))


def git_repo(d: Path, files: dict) -> tuple:
    d.mkdir(parents=True)
    run = lambda *a: subprocess.run(["git", *a], cwd=d, check=True, capture_output=True, text=True)
    run("init", "-q")
    for k, v in files.items():
        (d / k).parent.mkdir(parents=True, exist_ok=True)
        (d / k).write_text(v)
    run("add", "-A")
    run("-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-qm", "c")
    return d.as_uri(), run("rev-parse", "HEAD").stdout.strip()


class TestCheckout(unittest.TestCase):
    def test_exact_commit_without_git_dir(self):
        with tempfile.TemporaryDirectory() as t:
            url, sha = git_repo(Path(t) / "up", {"a.txt": "hi\n"})
            dest = Path(t) / "co"
            bench.git_checkout(url, sha, dest)
            self.assertEqual((dest / "a.txt").read_text(), "hi\n")
            self.assertFalse((dest / ".git").exists())  # fix history must not reach the reviewer

    def test_missing_commit_raises(self):
        with tempfile.TemporaryDirectory() as t:
            url, _ = git_repo(Path(t) / "up", {"a.txt": "hi\n"})
            with self.assertRaises(RuntimeError):
                bench.git_checkout(url, "0" * 40, Path(t) / "co")


class TestLoadersAndSelect(unittest.TestCase):
    def test_cwe_bench_java_loader(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "data"
            d.mkdir()
            (d / "project_info.csv").write_text(
                "id,project_slug,cve_id,cwe_id,cwe_name,github_username,github_repository_name,github_tag,github_url,"
                "advisory_id,buggy_commit_id,fix_commit_ids\n"
                "1,s1,CVE-1,CWE-022,n,u,r,t,https://github.com/u/r,A,abc,def\n"
                "2,s2,CVE-2,CWE-079,n,u,r,t,https://github.com/u/r,A,,def\n"      # no buggy commit: dropped
                "3,s3,CVE-3,CWE-094,n,u,r,t,https://github.com/u/r,A,abc,def\n")  # no fix rows: dropped
            (d / "fix_info.csv").write_text(
                "project_slug,cve_id,github_username,github_repository_name,commit,file,class,class_start,class_end,"
                "method,method_start,method_end,signature\n"
                "s1,CVE-1,u,r,def,src/main/A.java,A,1,9,go,2,3,go()\n"
                "s1,CVE-1,u,r,def,src/test/ATest.java,ATest,1,9,t,2,3,t()\n")
            e = bench.load_cwe_bench_java(Path(t))
            self.assertEqual(len(e), 1)
            self.assertEqual((e[0]["cwe"], e[0]["repo"], e[0]["fixed_methods"]),
                             ("CWE-22", "https://github.com/u/r.git", [{"file": "src/main/A.java", "class": "A", "method": "go"}]))

    def test_ossf_loader_drops_truncated_shas(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "CVEs"
            d.mkdir()
            ok = {"CVE": "CVE-A", "state": "PUBLISHED", "repository": "https://github.com/u/r.git",
                  "prePatch": {"commit": "a" * 40, "weaknesses": [{"location": {"file": "x.js", "line": 4},
                                                                   "explanation": "e"}]},
                  "postPatch": {"commit": "b" * 40}, "CWEs": ["CWE-079", "CWE-116"]}
            short = dict(ok, CVE="CVE-B", postPatch={"commit": "8cb782e"})
            (d / "CVE-A.json").write_text(json.dumps(ok))
            (d / "CVE-B.json").write_text(json.dumps(short))
            e = bench.load_ossf(Path(t))
            self.assertEqual([x["cve"] for x in e], ["CVE-A"])
            self.assertEqual((e[0]["cwes"], e[0]["weaknesses"]), (["CWE-79", "CWE-116"], [{"file": "x.js", "line": 4}]))

    def test_select_is_stratified_and_deterministic(self):
        es = [{"cve": f"CVE-{c}-{i}", "cwe": c} for c in ("CWE-22", "CWE-79") for i in range(5)]
        a, b = bench.select(es, 2, 7), bench.select(es, 2, 7)
        self.assertEqual(a, b)
        self.assertEqual(sorted(x["cwe"] for x in a), ["CWE-22", "CWE-22", "CWE-79", "CWE-79"])
        self.assertEqual(bench.select(es, 2, 7, ["CVE-CWE-22-3"]), [es[3]])

    def test_min_class_size(self):
        es = [{"cve": f"CVE-{c}-{i}", "cwe": c} for c, n in (("CWE-22", 5), ("CWE-1", 1), (None, 6)) for i in range(n)]
        got = bench.select(es, 1, 3, min_class_size=4)
        self.assertEqual([x["cwe"] for x in got], ["CWE-22"])


class TestPrepareAndScore(unittest.TestCase):
    def test_cwe_bench_java_end_to_end(self):
        with tempfile.TemporaryDirectory() as t:
            url, sha = git_repo(Path(t) / "up", {"src/main/A.java": JAVA.replace("class Handler", "class A")})
            entry = {"cve": "CVE-1", "cwe": "CWE-22", "repo": url, "vulnerable": sha,
                     "fixed_methods": [{"file": "src/main/A.java", "class": "A", "method": "process"}]}
            dest = Path(t) / "run"
            bench.prepare("cwe-bench-java", dest, [entry], seed=1, log=lambda *_: None)
            key = json.loads((bench.key_dir(dest) / "mapping.json").read_text())
            self.assertEqual(key["targets"]["t-01"]["fixed_methods"][0]["spans"], [[8, 15], [17, 20]])
            out = dest / "out"
            out.mkdir()
            (out / "t-01.json").write_text(json.dumps({"findings": [
                {"file": str(dest / "targets/t-01/src/main/A.java"), "line": 12, "end_line": 13, "cwe": "CWE-022"},
                {"file": "src/main/A.java", "line": 3, "cwe": "CWE-79"}]}))
            s = bench.score(dest)["summary"]
            self.assertEqual((s["method_hits"], s["strict_method_hits"], s["file_hits"], s["precision"]), (1, 1, 1, 0.5))

    def test_ossf_end_to_end_and_missing(self):
        with tempfile.TemporaryDirectory() as t:
            url, pre = git_repo(Path(t) / "up", {"x.js": "a\nb\nc\nsink(input)\n"})
            entry = {"cve": "CVE-A", "cwes": ["CWE-79"], "cwe": "CWE-79", "repo": url, "vulnerable": pre,
                     "patched": pre, "weaknesses": [{"file": "x.js", "line": 4}]}
            dest = Path(t) / "run"
            bench.prepare("ossf-cve", dest, [entry], seed=3, log=lambda *_: None)
            key = json.loads((bench.key_dir(dest) / "mapping.json").read_text())
            vt = next(k for k, v in key["targets"].items() if v["variant"] == "vulnerable")
            pt = next(k for k, v in key["targets"].items() if v["variant"] == "patched")
            (dest / "out").mkdir()
            (dest / "out" / f"{vt}.json").write_text(json.dumps({"findings": [{"file": "x.js", "line": 2, "cwe": "CWE-79"}]}))
            s = bench.score(dest)["summary"]
            self.assertEqual((s["exact_hits"], s["near_hits"], s["strict_near_hits"]), (0, 1, 1))
            self.assertEqual(s["missing"], [pt])
            (dest / "out" / f"{pt}.json").write_text(json.dumps({"findings": []}))
            s = bench.score(dest)["summary"]
            self.assertEqual((s["patched_still_flagged"], s["patch_recognized"]), (0, 1))

    def test_unfetchable_commit_is_skipped_and_recorded(self):
        with tempfile.TemporaryDirectory() as t:
            url, _ = git_repo(Path(t) / "up", {"x.js": "a\n"})
            entry = {"cve": "CVE-Z", "cwe": "CWE-22", "repo": url, "vulnerable": "0" * 40, "fixed_methods": []}
            dest = Path(t) / "run"
            m = bench.prepare("cwe-bench-java", dest, [entry], seed=1, log=lambda *_: None)
            key = json.loads((bench.key_dir(dest) / "mapping.json").read_text())
            self.assertEqual((m, key["skipped"][0]["cve"]), ({}, "CVE-Z"))

    def test_path_normalization(self):
        for p in ("/tmp/r/targets/t-07/src/A.java", "t-07/src/A.java", "./src/A.java", "src\\A.java"):
            self.assertEqual(bench._norm_path(p), "src/A.java")


if __name__ == "__main__":
    unittest.main()
