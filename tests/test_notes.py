"""notes/<id>.toml (T394 D3, D11): the rules of the file, and the warning for a .cor without ROM rows. Made-up cores."""
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import checkpr
import notes
from tests.fixtures import desc_with_windows, entry_text, make_cor

FULL = {"draft": False, "prerelease": False}


def desc_with_a_rom():
    """MultiCore's descrec on [core] (name Demo) and one [[rom]] KERNAL."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "desc_rom.hex")) as f:
        return bytes.fromhex(f.read().strip())


class NotesFileTest(unittest.TestCase):
    def test_s3_a_full_file_passes(self):
        text = ('works = "Boots, [manual](https://github.com/alice/demo#readme)"\nmissing = "No tape, no printer"\nroms = "none"\n'
                'docs = "https://github.com/alice/demo/blob/main/docs/manual.md"\n')
        self.assertEqual(notes.check("notes/demo.toml", text.encode(), True), [])
        self.assertEqual(notes.check("notes/demo.toml", ('works = "%s"\n' % ("x" * 600)).encode(), True), [])

    def test_s4_what_is_refused_is_named(self):
        for text, want in (
                ('work = "x"\n', "field 'work': unknown key"),
                ('works = "%s"\n' % ("x" * 601), "601 characters, at most 600"),
                ('roms = "%s"\n' % ("x" * 201), "201 characters, at most 200"),
                ('works = """a\nb"""\n', "one line"),
                ('missing = "a | b"\n', "field 'missing': one line"),
                ('works = "<!-- wiki:end -->"\n', "one line"),
                ('works = "a\\u2028b"\n', "one line"),
                ('works = ""\n', "must be a text"),
                ('works = 3\n', "must be a text"),
                ('docs = "http://example.org/x"\n', "https://"),
                ('docs = "https://example.org/a b"\n', "https://"),
                ('', "no key"),
                ('works = \n', "not valid TOML"),
                ('works = "%s"\nmissing = "%s"\n# %s\n' % ("x" * 600, "x" * 600, "c" * 3000), "more than 4096 bytes"),
        ):
            errs = notes.check("notes/demo.toml", text.encode(), True)
            self.assertEqual(len(errs), 1, (text[:60], errs))
            self.assertIn(want, errs[0])
            self.assertTrue(errs[0].startswith("notes/demo.toml: "), errs)
        self.assertIn("there is no entry cores/demo.toml", notes.check("notes/demo.toml", b'works = "x"\n', False)[0])
        self.assertIn("a notes file is notes/<id>.toml", notes.check("notes/sub/demo.toml", b'works = "x"\n', True)[0])


class NotesPullRequestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.head, self.base = os.path.join(self.tmp.name, "head"), os.path.join(self.tmp.name, "base")
        for d in (self.head, self.base):
            os.makedirs(os.path.join(d, "cores"))
            os.makedirs(os.path.join(d, "notes"))
        self.put(self.base, "free-sources.toml", "# empty\n")

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, root, rel, text):
        with open(os.path.join(root, rel), "w") as f:
            f.write(text)

    def entry(self, cor, root=None):
        self.put(root or self.head, "cores/demo.toml", entry_text(parts={"t50": {"size": len(cor), "sha256": hashlib.sha256(cor).hexdigest()}}))

    def run_pr(self, cor, files=(("cores/demo.toml", "modified"),)):
        warn = []
        errs = checkpr.check(self.head, self.base, list(files), fetch=lambda u: cor, release=lambda o, r, t: FULL, warn=warn)
        return errs, warn

    def test_s4_a_bad_notes_file_makes_the_check_red(self):
        self.put(self.head, "notes/demo.toml", 'works = "x"\n')
        errs, _ = self.run_pr(b"", [("notes/demo.toml", "added")])
        self.assertEqual(errs, ["notes/demo.toml: there is no entry cores/demo.toml"])
        self.entry(make_cor())
        self.assertEqual(self.run_pr(b"", [("notes/demo.toml", "added")])[0], [])
        self.put(self.head, "notes/demo.toml", 'colour = "red"\n')
        self.assertIn("field 'colour': unknown key", self.run_pr(b"", [("notes/demo.toml", "modified")])[0][0])
        self.assertEqual(self.run_pr(b"", [("notes/demo.toml", "removed")])[0], [])

    def test_s5_a_cor_without_rom_rows_and_no_statement_warns_and_stays_green(self):
        for cor in (make_cor(), make_cor(desc=desc_with_windows())):          # no description; a description without a ROM
            self.entry(cor)
            errs, warn = self.run_pr(cor)
            self.assertEqual(errs, [])
            self.assertEqual(len(warn), 1, warn)
            self.assertIn("cores/demo.toml: the .cor of [t50] lists no ROM file", warn[0])
            self.assertIn('notes/demo.toml, with the line roms = "none"', warn[0])
        self.put(self.head, "notes/demo.toml", 'works = "x"\n')                # notes without `roms`: still a warning
        self.assertEqual(len(self.run_pr(cor)[1]), 1)
        self.put(self.head, "notes/demo.toml", 'roms = "none"\n')
        self.assertEqual(self.run_pr(cor), ([], []))

    def test_s5_a_cor_with_a_rom_row_or_an_unchanged_table_does_not_warn(self):
        cor = make_cor(desc=desc_with_a_rom())
        self.entry(cor)
        self.assertEqual(self.run_pr(cor), ([], []))
        cor = make_cor()
        self.entry(cor)
        self.entry(cor, self.base)
        self.assertEqual(self.run_pr(cor), ([], []))

    def test_s5_the_command_prints_the_warning_and_ends_with_0(self):
        cor = make_cor()
        self.entry(cor)
        files = os.path.join(self.tmp.name, "changed.json")
        with open(files, "w") as f:
            json.dump([{"filename": "cores/demo.toml", "status": "added"}], f)
        real, out = checkpr.check, io.StringIO()

        def check(head, base, fl, offline=False, warn=None):
            return real(head, base, fl, fetch=lambda u: cor, release=lambda o, r, t: FULL, warn=warn)
        with mock.patch.object(checkpr, "check", check), contextlib.redirect_stdout(out):
            self.assertEqual(checkpr.main(["--head", self.head, "--base", self.base, "--files", files]), 0)
        self.assertIn("WARN cores/demo.toml: the .cor of [t50] lists no ROM file", out.getvalue())


if __name__ == "__main__":
    unittest.main()
