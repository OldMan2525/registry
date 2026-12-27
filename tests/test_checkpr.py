"""The pull request check end to end on a temporary checkout; the download is replaced by the bytes of a synthetic .cor (S3's real download: registry CI)."""
import hashlib
import os
import struct
import tempfile
import unittest
import zlib

import checkpr
import common
import txucheck
from common import PARTS
from tests.fixtures import entry_text, fake_sdk, full_bit, make_cor, make_txu, using_sdk

HOOK_BAD = '[[step]]\ndo = "write"\npath = "../x"\ntext = "x"\n'


FULL = {"draft": False, "prerelease": False}


class CheckPrTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.head, self.base = os.path.join(self.tmp.name, "head"), os.path.join(self.tmp.name, "base")
        for d in (self.head, self.base):
            os.makedirs(os.path.join(d, "cores"))
        with open(os.path.join(self.base, "free-sources.toml"), "w") as f:
            f.write("# empty\n")

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, rel, data):
        with open(os.path.join(self.head, rel), "wb" if isinstance(data, bytes) else "w") as f:
            f.write(data)

    def run_pr(self, cor, mutate=None, part="t50", files=None, **kw):
        sha = hashlib.sha256(cor).hexdigest()
        t = {"size": len(cor), "sha256": sha}
        t.update(mutate or {})
        self.put("cores/demo.toml", entry_text(parts={part: t}))
        files = files or [("cores/demo.toml", "added")]
        return checkpr.check(self.head, self.base, files, fetch=lambda u: cor, **dict({"release": lambda o, r, t: FULL}, **kw))

    def test_pass(self):
        self.assertEqual(self.run_pr(make_cor()), [])
        self.assertEqual(self.run_pr(make_cor(part="t100", version="1.0.0"), part="t100"), [])

    def test_t53_an_entry_with_both_parts_downloads_and_checks_both_files(self):
        cors = {"demo.cor": make_cor(version="0.4.0"), "demo_100T.cor": make_cor(version="0.4.0", part="t100")}

        def entry(f50, f100):
            u = "https://github.com/alice/demo/releases/download/v1/"
            return entry_text(parts={p: {"version": "0.4.0", "url": u + n, "size": len(cors[n]), "sha256": hashlib.sha256(cors[n]).hexdigest()} for p, n in (("t50", f50), ("t100", f100))})

        def check():
            got = []
            return checkpr.check(self.head, self.base, [("cores/demo.toml", "modified")], fetch=lambda u: got.append(u) or cors[u.rsplit("/", 1)[1]], release=lambda o, r, t: FULL), got
        self.put("cores/demo.toml", entry("demo.cor", "demo_100T.cor"))
        errs, got = check()
        self.assertEqual((errs, len(got)), ([], 2))
        self.put("cores/demo.toml", entry("demo_100T.cor", "demo.cor"))
        errs, _ = check()
        self.assertTrue(any("[t50]" in e and "IDCODE 03631093 is not" in e for e in errs) and any("[t100]" in e and "IDCODE 0362c093 is not" in e for e in errs), errs)
        print("PASS T53: the pull request check reads both files of an entry; the two files swapped are red for both parts")

    def test_t53_a_table_that_did_not_change_is_a_warning_a_changed_one_is_an_error(self):
        cors = {"demo.cor": make_cor(version="0.4.0"), "demo_100T.cor": make_cor(version="0.4.0", part="t100")}
        u = "https://github.com/alice/demo/releases/download/v1/"

        def table(n, v="0.4.0"):
            return {"version": v, "url": u + n, "size": len(cors[n]), "sha256": hashlib.sha256(cors[n]).hexdigest()}

        def put(root, p100):
            with open(os.path.join(root, "cores", "demo.toml"), "w") as f:
                f.write(entry_text(parts={"t50": table("demo.cor"), "t100": p100}))
        gone = dict(table("demo_100T.cor"), url=u + "gone_100T.cor")          # its old file is no longer there
        put(self.base, gone)
        put(self.head, gone)
        old = self.head + "/cores/demo.toml"
        self.assertTrue(os.path.exists(old))

        def fetch(url):
            if url.endswith("gone_100T.cor"):
                raise common.RegError("download failed: 404")
            return cors[url.rsplit("/", 1)[1]]
        warn = []
        errs = checkpr.check(self.head, self.base, [("cores/demo.toml", "modified")], fetch=fetch, release=lambda o, r, t: FULL, warn=warn)
        self.assertEqual(errs, [])
        self.assertTrue(any("[t100]" in w and "404" in w for w in warn), warn)
        put(self.head, dict(gone, version="0.4.1"))                              # the table changed: checked fully, red
        warn = []
        errs = checkpr.check(self.head, self.base, [("cores/demo.toml", "modified")], fetch=fetch, release=lambda o, r, t: FULL, warn=warn)
        self.assertTrue(any("[t100]" in e and "404" in e for e in errs) and warn == [], (errs, warn))
        print("PASS T53: an unchanged table whose file is gone is a warning; a changed one is red")

    def test_t53_a_host_entry_s_txu_is_read_with_its_part_and_application_address(self):
        app = struct.pack("<III", 0x30000, 4096, 0x30000) + bytes(4096)
        for part in ("t50", "t100"):
            blob = make_txu(full_bit(PARTS[part]["idcode"]), "0.4.0", app=app)
            self.assertEqual(txucheck.check(blob, "0.4.0", part), [])
            m, _ = txucheck.read(blob)
            self.assertEqual(m["app_addr"], PARTS[part]["app"])
            other = {"t50": "t100", "t100": "t50"}[part]
            errs = txucheck.check(blob, "0.4.1", other)
            self.assertEqual(len(errs), 3, errs)                 # IDCODE, application address, version
            bad = bytearray(blob)
            at = 76 + 48 + 12                                     # the flash address of the second part record: the other board's
            bad[at:at + 4] = struct.pack("<I", PARTS[other]["app"])
            n = struct.unpack_from("<I", bad, 4)[0]
            bad[n - 4:n] = struct.pack("<I", zlib.crc32(bytes(bad[:n - 4])) & 0xFFFFFFFF)
            self.assertIn("different FPGAs", txucheck.check(bytes(bad), "0.4.0", part)[0])
        u = "https://github.com/alice/demo/releases/download/v1/h_100T.txu"
        blob = make_txu(full_bit(PARTS["t100"]["idcode"]), "0.4.0", app=app)
        self.put("cores/host-x.toml", entry_text(cid="host-x", kind="host", parts={"t100": {"version": "0.4.0", "url": u, "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}}))
        run = lambda b: checkpr.check(self.head, self.base, [("cores/host-x.toml", "added")], fetch=lambda _: b, release=lambda o, r, t: FULL)      # noqa: E731
        self.assertEqual(run(blob), [])
        print("PASS T53: a host update is read for either part; a .txu whose application goes to the other board's flash address is refused")

    def test_s2_an_unknown_listed_value_is_red_and_named(self):
        cor = make_cor()
        t = {"size": len(cor), "sha256": hashlib.sha256(cor).hexdigest()}
        for v in ("hidden", "test", "stable"):
            self.put("cores/demo.toml", entry_text(listed=v, parts={"t50": t}))
            self.assertEqual(checkpr.check(self.head, self.base, [("cores/demo.toml", "added")], fetch=lambda u: cor, release=lambda o, r, tg: FULL), [])
        self.put("cores/demo.toml", entry_text(listed="beta", parts={"t50": t}))
        errs = checkpr.check(self.head, self.base, [("cores/demo.toml", "added")], fetch=lambda u: cor, release=lambda o, r, tg: FULL)
        self.assertEqual(len(errs), 1)
        self.assertIn("cores/demo.toml: field 'listed'", errs[0])
        print("PASS T239.4.6 S2: a pull request entry with an unknown listed value fails the check naming file and field")

    def test_s3_wrong_sha_and_size_show_both_values(self):
        errs = self.run_pr(make_cor(), {"sha256": "0" * 64, "size": 5})
        self.assertEqual(len(errs), 2)
        self.assertIn("the entry says %s" % ("0" * 64), errs[1])
        self.assertIn("the entry says 5, the file has", errs[0])

    def test_s4_cfw_url_is_refused_before_any_download(self):
        errs = self.run_pr(make_cor(), {"url": "https://github.com/evil/repo/releases/download/v1/x.cfw"})
        self.assertIn("not in the registry", errs[0])

    def test_s5_part_mismatch(self):
        errs = self.run_pr(make_cor(part="t50"), part="t100")
        self.assertIn("IDCODE", "\n".join(errs))

    def test_s6_bad_hook_reaches_the_report(self):
        errs = self.run_pr(make_cor(pre=HOOK_BAD))
        self.assertEqual(len(errs), 1)
        self.assertIn("record 9 (pre hook), line 1", errs[0])

    def test_s6_fetch_url_refused_with_the_empty_free_list(self):
        h = '[[step]]\ndo = "fetch"\nrom = "R"\npage = "https://example.org/p"\nurl = "https://free.example/x"\nsha256 = "%s"\n' % ("a" * 64)
        self.assertIn("free-sources", self.run_pr(make_cor(post=h))[0])

    def test_s7_binary_file_in_the_pull_request(self):
        self.put("cores/demo.cor", b"\0\1\2")
        errs = self.run_pr(make_cor(), files=[("cores/demo.toml", "added"), ("cores/demo.cor", "added")])
        self.assertTrue(any("cores/demo.cor: binary file" in e for e in errs), errs)

    def test_s1_duplicate_id_of_a_changed_entry(self):
        self.put("cores/other.toml", entry_text())             # id demo in other.toml
        errs = self.run_pr(make_cor(), files=[("cores/demo.toml", "added"), ("cores/other.toml", "added")])
        self.assertTrue(any("already used" in e for e in errs), errs)

    def test_offline_skips_the_download(self):
        self.put("cores/demo.toml", entry_text())
        self.assertEqual(checkpr.check(self.head, self.base, [("cores/demo.toml", "added")], fetch=None, offline=True), [])

    def test_d6_a_changed_maintainers_or_core_ids_file_must_parse(self):
        self.put("maintainers.toml", '[[maintainer]]\nlogin = "a"\ncores = ["x"]\nkey = "k"\n')
        errs = checkpr.check(self.head, self.base, [("maintainers.toml", "modified")], offline=True)
        self.assertTrue(any(e.startswith("maintainers.toml: maintainer 1: unknown key cores") for e in errs), errs)
        self.put("maintainers.toml", '# none yet\n')
        self.assertEqual(checkpr.check(self.head, self.base, [("maintainers.toml", "modified")], offline=True), [])
        self.put("core-ids.toml", 'x = "a"\nhost-y = "a"\n')
        errs = checkpr.check(self.head, self.base, [("core-ids.toml", "modified")], offline=True)
        self.assertTrue(any(e.startswith("core-ids.toml: 'host-y'") for e in errs), errs)
        self.put("core-ids.toml", 'x = "a"\n')
        self.assertEqual(checkpr.check(self.head, self.base, [("core-ids.toml", "modified")], offline=True), [])
        self.put("core-ids.toml", "#" * 70000 + "\n")
        self.assertIn("core-ids.toml: over 65536 bytes", checkpr.check(self.head, self.base, [("core-ids.toml", "modified")], offline=True))

    def test_empty_file_list_is_not_green(self):
        self.assertIn("lists no changed file", checkpr.check(self.head, self.base, [], offline=True)[0])

    def test_more_than_ten_entries_refused(self):
        files = []
        for i in range(11):
            self.put("cores/e%d.toml" % i, entry_text(cid="e%d" % i))
            files.append(("cores/e%d.toml" % i, "added"))
        self.assertIn("11 entries in one pull request", checkpr.check(self.head, self.base, files, offline=True)[0])

    def test_control_characters_in_a_file_name_are_refused_and_escaped(self):
        errs = checkpr.check(self.head, self.base, [("cores/x\n::error::y.toml", "added")], offline=True)
        self.assertTrue(any("control character" in e for e in errs), errs)
        self.assertTrue(all("\n" not in common.safe(e) for e in errs))
        self.assertEqual(common.safe("a\nb\tc\x1b"), "a\\x0ab\\x09c\\x1b")

    def test_a_directory_named_like_an_entry_is_a_finding_not_a_crash(self):
        os.mkdir(os.path.join(self.head, "cores", "dir.toml"))
        errs = checkpr.check(self.head, self.base, [("cores/dir.toml", "added")], offline=True)
        self.assertTrue(any("not a regular file" in e for e in errs), errs)

    def test_a_crash_in_a_reader_is_a_finding(self):
        cor = make_cor()
        root = fake_sdk(os.path.join(self.tmp.name, "sdk"), "import struct\nclass CorError(Exception):\n    pass\n"
                        "def parse(blob):\n    raise struct.error('boom')\n")
        with using_sdk(root):           # the SDK's reader raises in the child: its exception comes back by name
            errs = self.run_pr(cor)
        self.assertIn("unreadable file (error: boom)", errs[0])

    def test_unreadable_garbage_is_a_finding(self):
        self.assertTrue(self.run_pr(b"TRXCOR01" + b"\xff" * 40))

    def test_symlink_in_the_pull_request_is_refused(self):
        os.symlink("/etc/passwd", os.path.join(self.head, "cores", "link.toml"))
        errs = checkpr.check(self.head, self.base, [("cores/link.toml", "added")], offline=True)
        self.assertTrue(any("symbolic link" in e for e in errs), errs)

    def test_pre_release_refused(self):
        errs = self.run_pr(make_cor(), release=lambda o, r, t: {"draft": False, "prerelease": True})
        self.assertEqual(len(errs), 1)
        self.assertIn("demo: v1 is a pre-release (or draft); the registry takes full releases only", errs[0])

    def test_draft_refused(self):
        errs = self.run_pr(make_cor(), release=lambda o, r, t: {"draft": True, "prerelease": False})
        self.assertIn("is a pre-release (or draft)", errs[0])

    def test_missing_release_refused(self):
        errs = self.run_pr(make_cor(), release=lambda o, r, t: None)
        self.assertIn("no published release", errs[0])

    def test_full_release_asked_with_owner_repo_tag(self):
        seen = []
        self.assertEqual(self.run_pr(make_cor(), release=lambda o, r, t: seen.append((o, r, t)) or FULL), [])
        self.assertEqual(seen, [("alice", "demo", "v1")])

    def test_untouched_entry_not_looked_up(self):
        self.put("cores/other.toml", entry_text(cid="other", repo="alice/other", parts={"t50": {}}))
        seen = []
        cor = make_cor()
        self.run_pr(cor, release=lambda o, r, t: seen.append(r) or FULL)
        self.assertEqual(seen, ["demo"])
