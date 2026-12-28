"""T379: app patches (.txp) as entries of the kind patch. Releases, files, firmware and keys are made up."""
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import unittest
from unittest import mock

import checkpr
import entry
import firmware
import indexgen
import mergepolicy
import patchver
import publish_entry as P
import readmegen
import sdktools
import txpcheck
from tests.fixtures import entry_text, make_bit, make_txp
from tests.test_merge import keygen, sign
from tests.test_publish_entry import FakeApi

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B50, B100 = (hashlib.sha256(make_bit(p)).hexdigest() for p in ("t50", "t100"))
N50 = hashlib.sha256(make_bit("t50", 9)).hexdigest()
KNOWN = [{"id": "fw-commodore", "version": "1.2.1", "t50": B50, "t100": B100}, {"id": "fw-commodore", "version": "1.3.0", "t50": N50}]
URL = "https://github.com/alice/demo/releases/download/v1/Demo.txp"


def patch_text(blob, parts=("t50", "t100"), version="1.2.1s2p24", cid="demo", **over):
    t = {"version": version, "url": URL, "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}
    return entry_text(cid=cid, kind="patch", firmware=over.pop("firmware", "fw-commodore"), firmware_version=over.pop("firmware_version", "1.2.1"),
                      parts={p: dict(t, bitstream={"t50": B50, "t100": B100}[p], **over) for p in parts})


class VersionTest(unittest.TestCase):
    def test_s5_the_number_after_p_decides_and_the_next_line_counts_after_n(self):
        order = ["1.2.1", "1.2.1s2p9", "1.2.1s1p10", "1.2.1s2p10", "1.2.1s2p23n3", "1.2.1s2p24", "1.2.1s2p24n1", "1.2.1s2p24n10", "1.3.0s1p1", "2.0.0"]
        self.assertEqual(sorted(reversed(order), key=patchver.key), order)
        self.assertTrue(patchver.newer("1.2.1s2p24", "1.2.1s2p9"))
        self.assertEqual([patchver.line(v) for v in ("1.2.1", "1.2.1s2p24", "1.2.1s2p24n1")], ["stable", "stable", "next"])
        for bad in ("1.2.1s2p24n", "1.2.1n1", "1.2.1s2p24n1n2", "1.2.1s2", "v1.2.1s2p24", "1.2.1s2p24-dev", "1.2", "", None, "1.2.1s2p24\n", "1.2.1s123456789p123456789"):
            self.assertFalse(patchver.ok(bad), bad)


class FileTest(unittest.TestCase):
    def test_s3_the_file_names_its_firmware_by_the_bitstream(self):
        blob = make_txp(bits={"t50": B50, "t100": B100})
        d, errs = entry.validate(patch_text(blob), "cores/demo.toml")
        self.assertEqual(errs, [])
        self.assertEqual(txpcheck.check(blob, d, "t50", KNOWN) + txpcheck.check(blob, d, "t100", KNOWN), [])
        self.assertTrue(txpcheck.check(blob, d, "t50", []))
        self.assertTrue(txpcheck.check(blob, dict(d, firmware_version="1.3.0"), "t50", KNOWN))
        self.assertTrue(txpcheck.check(make_txp(bits={"t50": N50}), d, "t50", KNOWN))
        self.assertTrue(txpcheck.check(make_txp("1.2.1s2p25", bits={"t50": B50}), d, "t50", KNOWN))

    def test_a_file_the_host_would_refuse_is_refused(self):
        good = make_txp()
        self.assertEqual(txpcheck.read(good)["parts"], {"t50": B50})
        for bad in (b"", good[:-1], good + b"x", b"X" + good[1:], good[:-1] + b"X", make_txp(edit=lambda m: m.update(format=2)), make_txp(edit=lambda m: m.update(app_load=0)),
                    make_txp(edit=lambda m: m.update(bits=[])), make_txp(edit=lambda m: m.update(bits=m["bits"] * 2)), make_txp(edit=lambda m: m.pop("base")),
                    make_txp(edit=lambda m: m.update(esp_version="x"))):
            with self.assertRaises(txpcheck.TxpError):
                txpcheck.read(bad)


class EntryTest(unittest.TestCase):
    def test_the_form_of_a_patch_entry(self):
        b = make_txp()
        self.assertEqual(entry.validate(patch_text(b), "cores/demo.toml")[1], [])
        for text in (patch_text(b, version="1.2.1s2p24n"), patch_text(b, firmware="commodore"), patch_text(b, firmware_version=""), patch_text(b, cid="a" * 28),
                     patch_text(b, parts=("t50",)).replace("bitstream", "bits"), patch_text(b).replace("size = %d" % len(b), "size = 5", 1),
                     entry_text(cid="demo", firmware="fw-commodore")):
            cid = "a" * 28 if "a" * 28 in text else "demo"
            self.assertTrue(entry.validate(text, "cores/%s.toml" % cid)[1], text)

    def test_s4_the_index_has_them_in_a_list_of_their_own(self):
        core = entry.validate(entry_text(cid="a"), "cores/a.toml")[0]
        patch = entry.validate(patch_text(make_txp(), parts=("t50",)), "cores/demo.toml")[0]
        plain, idx = indexgen.build([core]), indexgen.build([core, patch])
        self.assertEqual((idx["t50"]["entries"], idx["t100"]), (plain["t50"]["entries"], plain["t100"]))
        self.assertNotIn("patches", plain["t50"])
        r = idx["t50"]["patches"][0]
        self.assertEqual((r["id"], r["kind"], r["fw"], r["fwname"], r["fwver"], r["bits"]), ("demo", "patch", "fw-commodore", "Commodore firmware", "1.2.1", B50))
        self.assertTrue(all(len(k) < 16 for k in r))          # the board's reader keeps 15 characters of a key
        table = readmegen.render([core, patch], "reg/r")
        self.assertIn("### Patches", table)
        self.assertIn("Commodore firmware 1.2.1", table)


class PullRequestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.head, self.base = (os.path.join(self.tmp.name, d) for d in ("head", "base"))
        for d in (self.head, self.base):
            os.makedirs(os.path.join(d, "cores"))
        for n, t in (("free-sources.toml", ""), ("firmware.json", json.dumps({"format": 1, "firmware": [], "known": KNOWN}))):
            with open(os.path.join(self.base, n), "w") as f:
                f.write(t)

    def test_the_check_reads_the_file_once_and_compares_it(self):
        blob, got = make_txp(bits={"t50": B50, "t100": B100}), []

        def run(text):
            with open(os.path.join(self.head, "cores", "demo.toml"), "w") as f:
                f.write(text)
            return checkpr.check(self.head, self.base, [("cores/demo.toml", "added")], fetch=lambda u: got.append(u) or blob,
                                 release=lambda o, r, t: {"draft": False, "prerelease": False})
        self.assertEqual(run(patch_text(blob)), [])
        self.assertEqual(got, [URL])
        self.assertTrue(any("version" in e for e in run(patch_text(blob, version="1.2.1s2p25"))))
        self.assertTrue(run(patch_text(blob, firmware_version="1.3.0")))

    def test_a_signed_patch_of_its_author_merges_and_never_turns_into_a_core(self):
        key, pub = keygen(self.tmp.name, "k")
        maint = mergepolicy.parse_maintainers('[[maintainer]]\nlogin = "alice"\nkey = "%s"\n' % pub)[0]
        text = patch_text(make_txp())
        files = [("cores/demo.toml", "modified"), ("cores/demo.toml.sig", "modified")]

        def ok(base):
            return mergepolicy.decide("alice", files, maint, {"demo": base}, {"demo": (text.encode(), sign(key, text.encode()))}, True, core_ids={}, core_ids_texts=("", None))
        self.assertTrue(ok(None)[0], ok(None)[1])
        self.assertTrue(ok(text)[0], ok(text)[1])
        self.assertFalse(ok(entry_text())[0])


class PublishTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.registry, self.api = {}, FakeApi()
        for a, v in (("reader", lambda cfg, env: self.registry.get), ("Api", lambda *a: self.api), ("known_firmware", lambda env: KNOWN)):
            p = mock.patch.object(P, a, v)
            p.start()
            self.addCleanup(p.stop)
        self.n = 0

    def run_stage(self, stage, tag, **kw):
        self.n += 1
        self.out, gho = os.path.join(self.tmp.name, "out%d" % self.n), os.path.join(self.tmp.name, "gho%d" % self.n)
        env = {"PE_STAGE": stage, "PE_RELEASE": tag, "PE_RELEASE_REPOSITORY": "alice/demo", "PE_PROJECT": "alice/demo", "PE_MAINTAINER": "alice", "REGISTRY": "reg/r",
               "PE_PATCH_ID": "demo", "PE_MAINTAINED": "demo", "PE_DRY_RUN": "true", "OUT_DIR": self.out, "GITHUB_OUTPUT": gho}
        with mock.patch.dict(sdktools._loaded):               # the job send forbids the SDK's code in its process for good
            self.assertEqual(P.main(dict(env, **kw)), 0)
        with open(gho) as f:
            return dict(x.rstrip("\n").split("=", 1) for x in f)

    def publish(self, tag, **kw):
        j = os.path.join(self.run_stage("check", tag, **kw)["entries-dir"], "entries.json")
        self.run_stage("send", tag, PE_ENTRIES=j, **kw)
        with open(os.path.join(self.out, "cores", "demo.toml")) as f:
            return f.read(), j

    def test_s5_a_release_becomes_an_entry_for_both_parts(self):
        blob = make_txp(bits={"t50": B50, "t100": B100})
        self.api.add("v24", {"Demo_1.2.1s2p24.txp": blob, "FlashPatch.cfw": b"not ours"})
        text, j = self.publish("v24")
        d, errs = entry.validate(text, "cores/demo.toml")
        self.assertEqual(errs, [])
        self.assertEqual((d["kind"], d["name"], d["state"], d["firmware"], d["firmware_version"]), ("patch", "Demo patch", "maintained", "fw-commodore", "1.2.1"))
        self.assertEqual((d["t50"]["bitstream"], d["t100"]["bitstream"]), (B50, B100))
        self.assertEqual(d["t50"]["url"], "https://github.com/alice/demo/releases/download/v24/Demo_1.2.1s2p24.txp")
        for k, v in (("firmware_version", "1.3.0"), ("bitstream", N50), ("sha256", "0" * 64)):      # what the job check hands over is compared again
            with open(j) as f:
                e = json.load(f)
            e["entries"][0][k] = v
            with open(j + k, "w") as f:
                json.dump(e, f)
            with self.assertRaises(SystemExit):
                self.run_stage("send", "v24", PE_ENTRIES=j + k)

    def test_s5_what_never_becomes_an_entry(self):
        t = make_txp
        self.api.add("pre", {"a.txp": t()}, prerelease=True)
        self.api.add("two", {"a.txp": t(), "b.txp": t()})
        self.api.add("unknown", {"a.txp": t(bits={"t50": "0" * 64})})
        self.api.add("nosums", {"a.txp": t()}, sums=False)
        self.api.add("nofile", {"a.cfw": b"x"})
        for tag, why in (("pre", "pre-release"), ("two", ""), ("unknown", "no firmware the registry knows"), ("nosums", "SHA256SUMS"), ("nofile", "no .txp")):
            with self.assertRaises(SystemExit, msg=tag) as c:
                self.run_stage("check", tag)
            self.assertIn(why, str(c.exception), tag)

    def test_s5_a_newer_release_replaces_the_entry_and_an_older_one_never(self):
        for n in (9, 24):
            self.api.add("v%d" % n, {"a.txp": make_txp("1.2.1s2p%d" % n, bits={"t50": B50})})
        self.registry["demo"] = self.publish("v9")[0]
        new = self.publish("v24")[0]
        self.assertIn('version = "1.2.1s2p24"', new)
        self.registry["demo"] = new
        with self.assertRaises(SystemExit) as c:
            self.publish("v9")
        self.assertIn("newer than", str(c.exception))

    def test_the_two_lines_of_an_author_never_take_each_others_entry(self):
        for v in ("1.2.1s2p24", "1.2.1s2p24n1", "1.2.1s2p24n2", "1.2.1s2p25"):
            self.api.add(v, {"a.txp": make_txp(v, bits={"t50": B50})})
        for first, good, other in (("1.2.1s2p24", "1.2.1s2p25", "1.2.1s2p24n1"), ("1.2.1s2p24n1", "1.2.1s2p24n2", "1.2.1s2p25")):
            self.registry.pop("demo", None)
            self.registry["demo"] = self.publish(first)[0]
            self.assertIn('version = "%s"' % good, self.publish(good)[0])
            with self.assertRaises(SystemExit) as c:
                self.publish(other)
            self.assertIn("other line", str(c.exception))

    def test_a_core_caller_sees_no_txp(self):
        self.api.add("v1", {"a.txp": make_txp()})
        with self.assertRaises(SystemExit) as c:
            self.run_stage("check", "v1", PE_PATCH_ID="")
        self.assertIn("no entry results", str(c.exception).lower())


class ReadyTest(unittest.TestCase):
    def test_the_known_firmware_comes_from_the_registrys_default_branch(self):
        body = {"content": base64.b64encode(json.dumps({"format": 1, "firmware": [], "known": KNOWN}).encode()).decode()}
        with mock.patch.object(P.Gh, "call", lambda self, m, path, body_=None: body if path == "repos/reg/r/contents/firmware.json" else None):
            self.assertEqual(P.known_firmware({"REGISTRY": "reg/r"}), KNOWN)

    def test_the_example_entry_the_authors_workflow_and_the_list_agree(self):
        with open(os.path.join(ROOT, "docs", "patch-authors.md")) as f:
            d, errs = entry.validate(f.read().split("```toml\n")[1].split("```")[0], "cores/prkl.toml")
        self.assertEqual(errs, [])
        k = firmware.belongs(firmware.known_of(firmware.load(os.path.join(ROOT, "firmware.json"))), {p: d[p]["bitstream"] for p in entry.parts_of(d)})
        self.assertEqual((k["id"], k["version"]), (d["firmware"], d["firmware_version"]))
        with open(os.path.join(ROOT, "docs", "patch-registry.yml")) as f:
            wf = f.read()
        with open(os.path.join(ROOT, ".github", "workflows", "publish-entry.yml")) as f:
            called = f.read().split("\njobs:")[0]
        used = re.findall(r"^      ([A-Za-z_-]+): ", wf.split("    with:")[1], re.M)
        self.assertIn("patch-id", used)
        for k in used:
            self.assertRegex(called, r"(?m)^      %s:$" % k)
        self.assertIn("!github.event.release.prerelease", wf)


if __name__ == "__main__":
    unittest.main()
