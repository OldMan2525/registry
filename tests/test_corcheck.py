import contextlib
import hashlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import corcheck
import sdktools
from tests.fixtures import desc_with_windows, make_cor


class CorCheckTest(unittest.TestCase):
    def test_s5_both_parts_pass(self):
        for part in ("t50", "t100"):
            hooks, errs = corcheck.check(make_cor(part=part), "demo", "1.0.0", part)
            self.assertEqual(errs, [], part)
            self.assertEqual(hooks, {})

    def test_s5_a_50t_cor_in_the_t100_table_is_refused(self):
        _, errs = corcheck.check(make_cor(part="t50"), "demo", "1.0.0", "t100")
        self.assertTrue(errs)
        self.assertIn("IDCODE", "\n".join(errs))
        _, errs = corcheck.check(make_cor(part="t100"), "demo", "1.0.0", "t50")
        self.assertTrue(errs)

    def test_s5_manifest_part_and_bitstream_must_agree(self):
        # the manifest says 100T, the bitstream inside is a 50T one
        _, errs = corcheck.check(make_cor(part="t100", bit_part="t50"), "demo", "1.0.0", "t100")
        self.assertIn("IDCODE", "\n".join(errs))

    def test_s5_id_and_version_must_equal_the_entry(self):
        _, errs = corcheck.check(make_cor(), "other", "1.0.0", "t50")
        self.assertIn("manifest id 'demo' differs from the entry's id 'other'", "\n".join(errs))
        _, errs = corcheck.check(make_cor(), "demo", "1.0.1", "t50")
        self.assertIn("manifest version '1.0.0' differs from the entry's version '1.0.1'", "\n".join(errs))

    def test_s5_cor_pack_check_refuses_a_damaged_file(self):
        b = bytearray(make_cor())
        b[-5] ^= 0xFF
        _, errs = corcheck.check(bytes(b), "demo", "1.0.0", "t50")
        self.assertTrue(errs[0].startswith("cor_pack check:"), errs)
        _, errs = corcheck.check(b"not a cor", "demo", "1.0.0", "t50")
        self.assertIn("magic", errs[0])

    def test_s5_wrong_fpga_field(self):
        c = make_cor(manifest_edit=lambda m: m.update(fpga="xc7a100t"))
        _, errs = corcheck.check(c, "demo", "1.0.0", "t50")
        self.assertRegex("\n".join(errs), "fpga|XC7A100T")      # an SDK with cor_pack.PARTS names the part itself

    def test_s5_a_description_with_windows_reads_the_sdks_host_toml(self):
        c = make_cor(desc=desc_with_windows())
        _, errs = corcheck.check(c, "demo", "1.0.0", "t50")
        self.assertEqual(errs, [])
        host = sdktools.facts()["host_toml"]           # what the child's descrec reads (op facts)
        self.assertTrue(os.path.exists(host))
        self.assertEqual(os.path.realpath(host), os.path.realpath(os.path.join(sdktools.facts()["root"], "gateware", "host.toml")))

    def test_hooks_records_are_read_and_announced(self):
        c = make_cor(pre='[[step]]\ndo = "mkdir"\npath = "roms"\n', post='[[step]]\ndo = "ask"\ntext = "x"\n')
        hooks, errs = corcheck.check(c, "demo", "1.0.0", "t50")
        self.assertEqual(errs, [])
        self.assertEqual(sorted(hooks), ["post", "pre"])
        self.assertIn("mkdir", hooks["pre"])

    def test_hooks_record_not_matching_the_manifest_is_refused(self):
        c = make_cor(pre='[[step]]\ndo = "mkdir"\npath = "roms"\n', manifest_edit=lambda m: m.update(pre_sha256="0" * 64))
        _, errs = corcheck.check(c, "demo", "1.0.0", "t50")
        self.assertIn("record 9 (pre hook)", "\n".join(errs))
        c = make_cor(manifest_edit=lambda m: m.update(post_size=5, post_sha256="0" * 64))
        _, errs = corcheck.check(c, "demo", "1.0.0", "t50")
        self.assertIn("announces the post hook", "\n".join(errs))


class CommandLineTest(unittest.TestCase):
    """T321 P10 (registry #21, items 3 and 4): python3 -I tools/corcheck.py FILE.cor, the check the pull request runs, and the entry's lines."""

    def test_a_file_that_passes_gives_its_entry_lines_and_a_bad_one_its_findings(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        good, bad = os.path.join(tmp, "demo.cor"), os.path.join(tmp, "broken.cor")
        blob = make_cor(part="t100")
        with open(good, "wb") as f:
            f.write(blob)
        b = bytearray(make_cor())
        b[-5] ^= 0xFF
        with open(bad, "wb") as f:
            f.write(bytes(b))
        out = io.StringIO()
        with mock.patch.object(sys, "path", list(sys.path)), contextlib.redirect_stdout(out):
            self.assertEqual(corcheck.main([good]), 0)
        text = out.getvalue()
        for line in ('id = "demo"', "[t100]", 'version = "1.0.0"', "size = %d" % len(blob), 'sha256 = "%s"' % hashlib.sha256(blob).hexdigest(),
                     'idcode = "03631093"', "/releases/download/<tag>/demo.cor"):
            self.assertIn(line, text)
        out = io.StringIO()
        with mock.patch.object(sys, "path", list(sys.path)), contextlib.redirect_stdout(out):
            self.assertEqual(corcheck.main([good, bad]), 1)
        self.assertIn("FAIL broken.cor: cor_pack check:", out.getvalue())
        print("PASS T321 P10: tools/corcheck.py FILE.cor runs the pull request's .cor check and prints the entry's lines (id, name, part, version, size, sha256, idcode)")


if __name__ == "__main__":
    unittest.main()
