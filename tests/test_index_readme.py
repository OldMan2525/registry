import json
import os
import tempfile
import unittest

import indexgen
import readmegen
import entry
from common import RegError, repo_slug
from tests.fixtures import entry_text

TOOLS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools")


def ents(*texts):
    out = []
    for t in texts:
        d, errs = entry.validate(t, "cores/%s.toml" % entry.parse(t, "")[0]["id"])
        assert not errs, errs
        out.append(d)
    return out


class IndexTest(unittest.TestCase):
    def test_s2_a_core_with_only_a_50t_file_is_only_in_the_t50_index(self):
        idx = indexgen.build(ents(entry_text(cid="a"), entry_text(cid="b", parts={"t50": {}, "t100": {}})))
        self.assertEqual([e["id"] for e in idx["t50"]["entries"]], ["a", "b"])
        self.assertEqual([e["id"] for e in idx["t100"]["entries"]], ["b"])
        row = idx["t50"]["entries"][0]
        self.assertEqual(row["sha256"], "a" * 64)
        self.assertEqual(row["idcode"], "0362c093")
        self.assertEqual(idx["t100"]["entries"][0]["idcode"], "03631093")

    def test_s3_every_row_carries_listed_and_a_missing_field_says_stable(self):
        idx = indexgen.build(ents(entry_text(cid="a"), entry_text(cid="b", listed="hidden", parts={"t50": {}, "t100": {}}), entry_text(cid="c", listed="test")))
        got = {p: {e["id"]: e["listed"] for e in idx[p]["entries"]} for p in idx}
        self.assertEqual(got, {"t50": {"a": "stable", "b": "hidden", "c": "test"}, "t100": {"b": "hidden"}})
        self.assertEqual((idx["t50"]["format"], idx["t100"]["format"]), (1, 1))
        print("PASS T239.4.6 S3: every row of both index files carries listed (stable when the entry has none), a hidden entry stays, format 1")

    def test_s2_no_100t_core_means_an_empty_t100_index(self):
        idx = indexgen.build(ents(entry_text(cid="a")))
        self.assertEqual(idx["t100"], {"format": 1, "part": "t100", "entries": []})

    def test_s2_files_are_written_as_json_and_stable(self):
        with tempfile.TemporaryDirectory() as d:
            c = os.path.join(d, "cores")
            os.mkdir(c)
            with open(os.path.join(c, "a.toml"), "w") as f:
                f.write(entry_text(cid="a"))
            es, errs = indexgen.load_entries(c)
            self.assertEqual(errs, [])
            paths = indexgen.write(es, os.path.join(d, "out"))
            self.assertEqual([os.path.basename(p) for p in paths], ["index-t50.json", "index-t100.json"])
            with open(paths[0]) as f:
                a = f.read()
            self.assertEqual(json.loads(a)["entries"][0]["id"], "a")
            indexgen.write(es, os.path.join(d, "out"))
            with open(paths[0]) as f:
                self.assertEqual(f.read(), a)

    def test_t53_a_t100_table_changes_no_byte_of_the_t50_index(self):
        """The hosts from 0.3.5 to 0.3.9 read index-t50.json: today's entries with a [t100] table added to every one of them give the same file."""
        es, errs = indexgen.load_entries(os.path.join(os.path.dirname(TOOLS), "cores"))
        self.assertEqual(errs, [])
        hist = {e["id"]: {"t50": [("0.0.%d" % i, 1000 + i, "%064x" % i) for i in range(1, 4)]} for e in es if "t50" in e}
        t50 = [{k: v for k, v in e.items() if k != "t100"} for e in es]
        both = [dict(e, t100=dict(e["t50"], idcode="03631093", sha256="b" * 64)) for e in t50 if "t50" in e]
        before = indexgen.build([e for e in t50 if "t50" in e], hist)
        after = indexgen.build(both, {k: dict(v, t100=[("0.0.1", 9, "c" * 64)]) for k, v in hist.items()})
        self.assertEqual(indexgen.dumps(after["t50"]), indexgen.dumps(before["t50"]))
        self.assertEqual([r["id"] for r in after["t100"]["entries"]], [r["id"] for r in before["t50"]["entries"]])      # the host and every core
        self.assertTrue(all(r["idcode"] == "03631093" for r in after["t100"]["entries"]))
        print("PASS T53: %d entries with a [t100] table added: index-t50.json is the same bytes, index-t100.json lists each of them" % len(both))

    def test_s2_a_broken_entry_stops_the_build(self):
        with tempfile.TemporaryDirectory() as d:
            c = os.path.join(d, "cores")
            os.mkdir(c)
            with open(os.path.join(c, "a.toml"), "w") as f:
                f.write(entry_text(cid="a", state="x"))
            self.assertTrue(indexgen.load_entries(c)[1])

    def test_the_repository_example_entry_is_valid(self):
        es, errs = indexgen.load_entries(os.path.join(os.path.dirname(TOOLS), "cores"))
        self.assertEqual(errs, [])
        self.assertIn("example", [e["id"] for e in es])


class ReadmeTest(unittest.TestCase):
    def test_s11_every_core_with_name_maintainer_state_and_versions(self):
        es = ents(entry_text(cid="a", state="orphaned", maintainer="bob"), entry_text(cid="b", parts={"t50": {"version": "2.0.1"}, "t100": {"version": "2.0.2"}}))
        out = readmegen.render(es)
        self.assertIn("| Demo core | `a` | [bob](https://github.com/bob) | orphaned |", out)
        self.assertIn("| 2.0.1 | 2.0.2 |", out)
        self.assertIn("| 1.0.0 | - |", out)
        self.assertEqual(out.count("\n| Demo core"), 2)

    def test_the_table_is_sorted_by_the_name_people_read(self):
        es = ents(entry_text(cid="a"), entry_text(cid="b"), entry_text(cid="c"))
        for e, name in zip(es, ("Super Nintendo", "atari Lynx", "Commander X16")):
            e["name"] = name
        out = readmegen.render(es)
        self.assertEqual(sorted(("`a`", "`b`", "`c`"), key=out.index), ["`b`", "`c`", "`a`"])

    def test_s11_markdown_cannot_be_injected_through_a_name(self):
        e = ents(entry_text(cid="a"))
        e[0]["name"] = "x | y\n# h"
        self.assertNotIn("\n# h", readmegen.render(e))

    def test_s11_angle_brackets_in_a_name_are_escaped(self):
        e = ents(entry_text(cid="a"))
        e[0]["name"] = "<script>x</script>"
        out = readmegen.render(e)
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;", out)

    def test_s11_update_replaces_only_the_block_and_is_idempotent(self):
        es = ents(entry_text(cid="a"))
        readme = "# T\nbefore\n%s\nold\n%s\nafter\n" % (readmegen.BEGIN, readmegen.END)
        new = readmegen.update(readme, es, "o/r")
        self.assertTrue(new.startswith("# T\nbefore\n") and new.endswith("\nafter\n"))
        self.assertNotIn("old", new)
        self.assertIn("https://github.com/o/r/releases/download/index/index-t50.json", new)
        self.assertEqual(readmegen.update(new, es, "o/r"), new)
        with self.assertRaises(RegError):
            readmegen.update("no markers", es)

    def test_s11_the_committed_readme_has_the_markers(self):
        with open(os.path.join(os.path.dirname(TOOLS), "README.md")) as f:
            t = f.read()
        self.assertIn(readmegen.BEGIN, t)


class NoOwnNameTest(unittest.TestCase):
    """S13: no script of the repository holds its own name; owner/name comes from GITHUB_REPOSITORY."""
    def test_s13_no_script_names_the_repository_or_its_owner(self):
        root = os.path.dirname(TOOLS)
        names = ["Jon" + "dalar", "TRX64U-MC-" + "CoreRegistry"]
        hits = []
        for base in ("tools", ".github", "tests"):
            for dp, _, fs in os.walk(os.path.join(root, base)):
                for f in fs:
                    p = os.path.join(dp, f)
                    if f.endswith((".py", ".yml", ".yaml", ".sh", ".txt")) or f == "SOURCE":
                        with open(p, encoding="utf-8", errors="replace") as fh:
                            t = fh.read().lower()
                        hits += [p for n in names if n.lower() in t]
        self.assertEqual(hits, [])

    def test_s13_the_name_comes_from_the_environment(self):
        self.assertEqual(repo_slug({"GITHUB_REPOSITORY": "someone/fork"}), "someone/fork")
        with self.assertRaises(RegError):
            repo_slug({})
        with self.assertRaises(RegError):
            repo_slug({"GITHUB_REPOSITORY": "noslash"})

    def test_s13_a_copy_under_another_owner_builds_its_own_index(self):
        import subprocess
        import shutil
        import sys
        root = os.path.dirname(TOOLS)
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(TOOLS, os.path.join(d, "tools"), ignore=shutil.ignore_patterns("__pycache__"))
            os.mkdir(os.path.join(d, "cores"))
            with open(os.path.join(d, "cores", "mine.toml"), "w") as f:
                f.write(entry_text(cid="mine", maintainer="carol", repo="carol/mine"))
            shutil.copy(os.path.join(root, "README.md"), d)
            env = {"GITHUB_REPOSITORY": "carol/registry", "PATH": os.environ.get("PATH", "")}
            r = subprocess.run([sys.executable, "-I", os.path.join(d, "tools", "buildindex.py")], cwd=d, env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(os.path.join(d, "out", "index-t50.json")) as f:
                self.assertEqual([e["id"] for e in json.load(f)["entries"]], ["mine"])
            with open(os.path.join(d, "README.md")) as f:
                t = f.read()
            self.assertIn("carol/registry/releases/download/index", t)
            self.assertIn("`mine`", t)
            self.assertNotIn("`example`", t)


if __name__ == "__main__":
    unittest.main()
