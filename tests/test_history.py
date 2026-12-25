"""T512 S6: the earlier files of a core in the index (tools/history.py, tools/indexgen.py), on a made-up git history of cores/. No network, no real release."""
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

import history
import indexgen
from tests.fixtures import entry_text


def git(d, *a):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", d] + list(a), check=True, capture_output=True)


def sha(n):
    return ("%x" % n).rjust(64, "0")


def release(d, cid, version, n, size=None, parts=("t50",)):
    """One release of a core: a commit that changes cores/<cid>.toml."""
    os.makedirs(os.path.join(d, "cores"), exist_ok=True)
    with open(os.path.join(d, "cores", cid + ".toml"), "w") as f:
        f.write(entry_text(cid=cid, parts={p: {"version": version, "sha256": sha(n), "size": size or 1000 + n} for p in parts}))
    git(d, "add", "cores/%s.toml" % cid)
    git(d, "commit", "-q", "-m", "%s %s" % (cid, version))


def ents_of(d):
    es, errs = indexgen.load_entries(os.path.join(d, "cores"))
    assert not errs, errs
    return es


class HistoryTest(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name
        git(self.d, "init", "-q")

    def tearDown(self):
        self.t.cleanup()

    def test_s6_the_earlier_files_newest_first_without_the_current_one(self):
        for i, v in enumerate(["0.1.0", "0.2.0", "0.3.0"]):
            release(self.d, "a", v, i + 1)
        h = history.from_git(self.d)
        self.assertEqual([r[0] for r in h["a"]["t50"]], ["0.3.0", "0.2.0", "0.1.0"])
        idx = indexgen.build(ents_of(self.d), h)
        row = idx["t50"]["entries"][0]
        self.assertEqual([o["version"] for o in row["older"]], ["0.2.0", "0.1.0"])
        self.assertEqual(row["older"][0], {"version": "0.2.0", "size": 1002, "sha256": sha(2)})
        self.assertEqual(row["sha256"], sha(3))
        self.assertEqual(idx["t100"]["entries"], [])

    def test_s6_a_rebuild_of_one_version_is_a_file_of_its_own_and_a_repeat_is_listed_once(self):
        release(self.d, "a", "0.3.0", 1)
        release(self.d, "a", "0.3.0", 2)             # same version, other bytes (a rebuild)
        release(self.d, "a", "0.4.0", 3)
        release(self.d, "a", "0.3.0", 1)             # the first file again: it is listed once
        release(self.d, "a", "0.5.0", 5)
        idx = indexgen.build(ents_of(self.d), history.from_git(self.d))
        self.assertEqual([(o["version"], o["sha256"]) for o in idx["t50"]["entries"][0]["older"]],
                         [("0.3.0", sha(1)), ("0.4.0", sha(3)), ("0.3.0", sha(2))])

    def test_s6_at_most_eight_a_core_none_without_history_none_for_a_host(self):
        for i in range(12):
            release(self.d, "a", "0.%d.0" % i, i + 1)
        release(self.d, "b", "1.0.0", 100)
        h = history.from_git(self.d)
        idx = indexgen.build(ents_of(self.d), h)
        rows = {r["id"]: r for r in idx["t50"]["entries"]}
        self.assertEqual(len(rows["a"]["older"]), history.MAX_OLDER)
        self.assertEqual(rows["a"]["older"][0]["version"], "0.10.0")
        self.assertNotIn("older", rows["b"])
        self.assertNotIn("older", indexgen.build(ents_of(self.d))["t50"]["entries"][0])        # no history given: the index of before
        self.assertEqual(history.older([("1", 5, sha(5))], sha(5)), [])

    def test_s6_t100_has_its_own_history(self):
        release(self.d, "a", "0.1.0", 1, parts=("t50", "t100"))
        release(self.d, "a", "0.2.0", 2, parts=("t100",))
        release(self.d, "a", "0.3.0", 3, parts=("t50", "t100"))
        idx = indexgen.build(ents_of(self.d), history.from_git(self.d))
        self.assertEqual([o["version"] for o in idx["t50"]["entries"][0]["older"]], ["0.1.0"])
        self.assertEqual([o["version"] for o in idx["t100"]["entries"][0]["older"]], ["0.2.0", "0.1.0"])

    def test_s6_bad_old_entries_are_skipped(self):
        release(self.d, "a", "0.1.0", 1)
        with open(os.path.join(self.d, "cores", "a.toml"), "w") as f:
            f.write("this is [not toml")
        git(self.d, "commit", "-q", "-am", "broken")
        with open(os.path.join(self.d, "cores", "a.toml"), "w") as f:
            f.write(entry_text(cid="a", parts={"t50": {"version": '0.2"x', "sha256": sha(2), "size": 5}}))
        git(self.d, "commit", "-q", "-am", "quote in the version")
        release(self.d, "a", "0.3.0", 3)
        idx = indexgen.build(ents_of(self.d), history.from_git(self.d))
        self.assertEqual([o["version"] for o in idx["t50"]["entries"][0]["older"]], ["0.1.0"])

    def test_s6_the_file_stays_under_the_limit_the_oldest_of_the_biggest_list_goes_first(self):
        self.assertEqual(history.MAX_BYTES, 64 * 1024)         # the released hosts read 96 KiB
        for c in range(12):
            for i in range(8):
                release(self.d, "c%02d" % c, "0.%d.0" % i, c * 10 + i + 1)
            release(self.d, "c%02d" % c, "1.0.0", c * 10 + 9)
        es = ents_of(self.d)
        h = history.from_git(self.d)
        whole = len(indexgen.dumps(indexgen.build(es, h)["t50"]).encode())
        limit = whole - 1500                                   # a limit the whole list does not fit under
        with mock.patch.object(history, "MAX_BYTES", limit):
            out = indexgen.build(es, h)["t50"]
        text = indexgen.dumps(out)
        self.assertLessEqual(len(text.encode()), limit)
        self.assertGreater(len(text.encode()), limit - 300)    # only as much as needed went
        counts = [len(r.get("older", [])) for r in out["entries"]]
        self.assertLess(sum(counts), 12 * 8)                   # something was taken off
        self.assertGreater(sum(counts), 0)
        self.assertLessEqual(max(counts) - min(counts), 1)     # the longest lists gave first: the lists stay even
        for r in out["entries"]:                                # what stays is the newest
            for k, o in enumerate(r.get("older", [])):
                self.assertEqual(o["version"], "0.%d.0" % (7 - k))

    def test_s6_the_text_is_json_one_row_to_a_line_and_stable(self):
        for i in range(3):
            release(self.d, "a", "0.%d.0" % i, i + 1)
        idx = indexgen.build(ents_of(self.d), history.from_git(self.d))
        text = indexgen.dumps(idx["t50"])
        self.assertEqual(json.loads(text), idx["t50"])
        rows = [ln for ln in text.splitlines() if '"sha256":"' in ln]
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(ln.strip().startswith('{"sha256"') for ln in rows))
        self.assertEqual(text, indexgen.dumps(idx["t50"]))

    def test_s6_without_a_checkout_there_is_no_history(self):
        with tempfile.TemporaryDirectory() as nogit:
            self.assertFalse(history.in_repo(nogit))
        self.assertTrue(history.in_repo(self.d))


class RepositoryTest(unittest.TestCase):
    def test_s6_the_committed_entries_still_give_an_index_the_released_hosts_read(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        es, errs = indexgen.load_entries(os.path.join(root, "cores"))
        self.assertEqual(errs, [])
        text = indexgen.dumps(indexgen.build(es)["t50"])
        self.assertLess(len(text.encode()), 96 * 1024)


if __name__ == "__main__":
    unittest.main()
