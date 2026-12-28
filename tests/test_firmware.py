"""T374: the list of the makers' firmware. Every page and file here is made up."""
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib

import entry
import firmware
import history
import indexgen
from common import RegError
from tests.fixtures import entry_text, make_bit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ID50, ID100 = make_bit("t50"), make_bit("t100")
CB, GB = "https://downloads.commodore.net/firmware/c64u_v%s.zip", "https://github.com/GideonZ/ultimate_releases/raw/master/ultimate_%s.zip"


def made(parts=ID50 + ID100, extra=(), method=zipfile.ZIP_DEFLATED):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as z:
        z.writestr("notes.txt", "made up")
        z.writestr("update.u64", b"another machine" * 50)
        z.writestr("update.cfw", b"made up firmware " * 400 + parts + bytes(range(256)) * 8)
        for n, d in extra:
            z.writestr(n, d)
    return b.getvalue()


class Web:
    def __init__(self, cv=("1.2.1", "1.1.0"), gv=("3.16", "3.15a", "3.14d"), data=None):
        self.data, self.asked, self.down = data or made(), [], set()
        self.page = {"https://commodore.net/downloads/": "".join('<a href="%s">Link</a>' % (CB % v) for v in cv) + '<a href="https://downloads.commodore.net/fun/Demo_2026.zip">',
                     "https://ultimate64.com/Firmware": "".join('<a href="%s">here</a>' % (GB % v) for v in gv) + '<a href="%s">' % (GB % "3.99-test")}

    def get(self, url, limit, etag=None):
        self.asked.append(url)
        if url in self.down:
            raise RegError("%s: HTTP 500" % url)
        if url in self.page:
            return 200, self.page[url].encode(), ""
        return (304, b"", etag) if etag == '"e"' else (200, self.data, '"e"')


class FirmwareTest(unittest.TestCase):
    def test_s1_the_version_on_top_of_each_page_and_where_its_file_lies(self):
        w = Web()
        obj, errs = firmware.refresh(None, w.get)
        self.assertEqual(errs, [])
        self.assertEqual([(e["id"], e["version"]) for e in obj["firmware"]], [("fw-commodore", "1.2.1"), ("fw-gideon", "3.16")])
        t = obj["firmware"][0]["parts"]["t50"]
        body = zlib.decompressobj(-15).decompress(w.data[t["offset"]:t["offset"] + t["packed"]])
        self.assertEqual(len(body), t["unpacked"])
        self.assertTrue(body.startswith(b"made up firmware "))
        self.assertEqual(set(obj["firmware"][0]["parts"]), {"t50", "t100"})

    def test_s1_a_second_read_downloads_nothing_and_changes_nothing(self):
        obj, _ = firmware.refresh(None, Web().get)
        self.assertEqual(firmware.refresh(obj, Web().get), (obj, []))

    def test_s6_a_page_that_is_down_or_changed_keeps_the_old_entry_and_says_so(self):
        obj, _ = firmware.refresh(None, Web().get)
        w = Web(gv=("3.17",))
        w.down.add("https://commodore.net/downloads/")
        new, errs = firmware.refresh(obj, w.get)
        self.assertEqual([e["version"] for e in new["firmware"]], ["1.2.1", "3.17"])
        self.assertEqual(len(errs), 1)
        new, errs = firmware.refresh(obj, Web(cv=()).get)           # no link of the known form
        self.assertEqual((new, len(errs)), (obj, 1))

    def test_s1_a_version_that_the_maker_takes_back_is_followed(self):
        obj, _ = firmware.refresh(None, Web().get)
        new, errs = firmware.refresh(obj, Web(gv=("3.15a", "3.14d")).get)      # 3.16 is gone, 3.15a is on top again
        self.assertEqual((errs, [e["version"] for e in new["firmware"]]), ([], ["1.2.1", "3.15a"]))
        new, errs = firmware.refresh(obj, Web(gv=("3.15b", "3.16")).get)       # the order of the page counts, not the number
        self.assertEqual((errs, [e["version"] for e in new["firmware"]]), ([], ["1.2.1", "3.15b"]))

    def test_a_zip_without_a_file_for_the_machine_is_refused(self):
        for data in (made(parts=b""), b"no zip", made(method=zipfile.ZIP_STORED), made(extra=(("b.cfw", ID50 * 9),))):
            with self.assertRaises(RegError):
                firmware.members(data)

    def test_the_list_takes_only_its_known_form(self):
        obj, _ = firmware.refresh(None, Web().get)
        self.assertEqual(firmware.validate(obj), [])
        for k, v in (("url", "https://example.com/x.zip"), ("sha256", "x"), ("size", 0), ("name", "y"), ("parts", {}), ("id", "fw-x")):
            bad = json.loads(json.dumps(obj))
            bad["firmware"][0][k] = v
            self.assertTrue(firmware.validate(bad), k)

    def test_s5_the_index_carries_it_beside_the_entries(self):
        obj, _ = firmware.refresh(None, Web(data=made(parts=ID50)).get)
        e, errs = entry.validate(entry_text(cid="a", parts={"t50": {}, "t100": {}}), "cores/a.toml")
        self.assertEqual(errs, [])
        plain, idx = indexgen.build([e]), indexgen.build([e], None, obj)
        self.assertEqual([r["id"] for r in idx["t50"]["firmware"]], ["fw-commodore", "fw-gideon"])
        self.assertNotIn("firmware", idx["t100"])
        self.assertEqual(idx["t50"]["entries"], plain["t50"]["entries"])
        self.assertNotIn("etag", idx["t50"]["firmware"][0])
        self.assertTrue(history.fits(indexgen.dumps(idx["t50"])))

    def test_t379_the_bitstreams_name_a_firmware_also_after_the_maker_moved_on(self):
        old, errs = firmware.refresh(None, Web().get)
        self.assertEqual((errs, firmware.validate(old)), ([], []))
        b50, b100 = (hashlib.sha256(b).hexdigest() for b in (ID50, ID100))
        self.assertEqual(old["firmware"][0]["parts"]["t50"]["bitstream"], b50)
        w = Web(cv=("1.3.0", "1.2.1"), data=made(parts=make_bit("t50", 5) + make_bit("t100", 5)))
        new, errs = firmware.refresh(old, w.get)
        self.assertEqual((errs, firmware.validate(new)), ([], []))
        commodore = [k["version"] for k in new["known"] if k["id"] == "fw-commodore"]
        self.assertEqual((new["firmware"][0]["version"], commodore), ("1.3.0", ["1.2.1", "1.3.0"]))
        only = {"known": [k for k in new["known"] if k["id"] == "fw-commodore"]}
        self.assertEqual(firmware.belongs(firmware.known_of(only), {"t50": b50, "t100": b100})["version"], "1.2.1")
        self.assertIsNone(firmware.belongs(firmware.known_of(only), {"t50": "0" * 64}))
        bare = json.loads(json.dumps(old))                    # firmware.json as it was before T379: read once more, ETag or not
        del bare["known"]
        for e in bare["firmware"]:
            for t in e["parts"].values():
                del t["bitstream"]
        self.assertEqual(firmware.validate(bare), [])
        self.assertEqual(firmware.refresh(bare, Web().get)[0], old)

    def test_no_core_takes_a_reserved_id(self):
        self.assertTrue(entry.validate(entry_text(cid="fw-x"), "cores/fw-x.toml")[1])

    def test_the_committed_list_is_valid_and_a_broken_one_does_not_stop_the_index(self):
        self.assertTrue(firmware.load(os.path.join(ROOT, "firmware.json")))
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "cores"))
            for n, t in (("cores/a.toml", entry_text(cid="a")), ("firmware.json", "{"), ("README.md", open(os.path.join(ROOT, "README.md")).read())):
                with open(os.path.join(d, n), "w") as f:
                    f.write(t)
            r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "buildindex.py")], cwd=d, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(os.path.join(d, "out", "index-t50.json")) as f:
                self.assertNotIn("firmware", json.load(f))


if __name__ == "__main__":
    unittest.main()
