"""S8-S10, S12: the merge decision, one case each; the signature with a real test key (ssh-keygen)."""
import os
import subprocess
import tempfile
import unittest

import mergepolicy
import sigverify
from tests.fixtures import entry_text

NS = "trx64u-mc-registry"


def keygen(d, name):
    p = os.path.join(d, name)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", p], check=True)
    with open(p + ".pub") as h:
        return p, h.read().strip()


def sign(path, data, ns=NS):
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "entry")
        with open(f, "wb") as h:
            h.write(data)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", path, "-n", ns, f], check=True)
        with open(f + ".sig", "rb") as h:
            return h.read()


class SigTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.k1, cls.pub1 = keygen(cls.tmp.name, "k1")
        cls.k2, cls.pub2 = keygen(cls.tmp.name, "k2")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_valid_signature_verifies(self):
        e = entry_text().encode()
        self.assertTrue(sigverify.verify(e, sign(self.k1, e), "alice", self.pub1))

    def test_changed_entry_wrong_key_wrong_namespace_fail(self):
        e = entry_text().encode()
        s = sign(self.k1, e)
        self.assertFalse(sigverify.verify(e + b"#", s, "alice", self.pub1))
        self.assertFalse(sigverify.verify(e, s, "alice", self.pub2))
        self.assertFalse(sigverify.verify(e, sign(self.k1, e, ns="other"), "alice", self.pub1))
        self.assertFalse(sigverify.verify(e, b"garbage", "alice", self.pub1))
        self.assertFalse(sigverify.verify(e, s, "al ice", self.pub1))
        self.assertFalse(sigverify.verify(e, s, "alice", 'cert-authority ssh-ed25519 AAAA'))


class MergeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.k1, cls.pub1 = keygen(cls.tmp.name, "k1")
        cls.k2, cls.pub2 = keygen(cls.tmp.name, "k2")
        cls.maint, errs = mergepolicy.parse_maintainers('[[maintainer]]\nlogin = "Alice"\nkey = "%s"\n' % cls.pub1)
        assert not errs, errs
        cls.ids = {"demo2": "alice", "taken": "bob"}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def case(self, author="alice", files=None, entry=None, base="same", key=None, maint=None, green=True, cid="demo", sig_over=None, ids=None):
        e = (entry_text(cid=cid) if entry is None else entry).encode()
        s = sig_over if sig_over is not None else sign(key or self.k1, e)
        files = files if files is not None else [("cores/%s.toml" % cid, "modified"), ("cores/%s.toml.sig" % cid, "modified")]
        base_text = entry_text(cid=cid) if base == "same" else base
        return mergepolicy.decide(author, files, maint if maint is not None else self.maint, {cid: base_text}, {cid: (e, s)}, green,
                                  core_ids=self.ids if ids is None else ids)

    def test_s9_signed_entry_of_his_core_with_green_checks_merges(self):
        ok, why = self.case()
        self.assertEqual((ok, why), (True, []))

    def test_t53_a_signed_entry_that_drops_a_part_waits_one_that_adds_or_updates_a_part_merges(self):
        both, one = entry_text(parts={"t50": {}, "t100": {}}), entry_text()
        ok, why = self.case(base=both, entry=one)
        self.assertFalse(ok)
        self.assertTrue(any("drops the table [t100]" in w for w in why), why)
        self.assertEqual(self.case(base=one, entry=both), (True, []))
        self.assertEqual(self.case(base=both, entry=entry_text(parts={"t50": {"version": "1.0.1"}, "t100": {}})), (True, []))

    def test_d6_a_free_id_is_taken_by_the_first_signed_entry(self):
        """demo is not in core-ids.toml and has no entry: a trusted maintainer's signed entry takes it, nobody approves it."""
        ok, why = self.case(base=None, files=[("cores/demo.toml", "added"), ("cores/demo.toml.sig", "added")])
        self.assertEqual((ok, why), (True, []))

    def test_d6_an_id_core_ids_gives_him_merges(self):
        ok, why = self.case(cid="demo2", base=None, files=[("cores/demo2.toml", "added"), ("cores/demo2.toml.sig", "added")])
        self.assertEqual((ok, why), (True, []))

    def test_s8_author_not_in_maintainers_waits(self):
        ok, why = self.case(author="mallory", entry=entry_text(maintainer="mallory"))
        self.assertFalse(ok)
        self.assertIn("author mallory is not in maintainers.toml", "\n".join(why))

    def test_s10_signature_does_not_verify(self):
        ok, why = self.case(key=self.k2)
        self.assertFalse(ok)
        self.assertIn("signature does not verify", "\n".join(why))
        ok, why = self.case(sig_over=b"")
        self.assertFalse(ok)

    def test_s10_d6_an_id_core_ids_gives_another_person_waits(self):
        ok, why = self.case(cid="taken", base=None, files=[("cores/taken.toml", "added"), ("cores/taken.toml.sig", "added")])
        self.assertFalse(ok)
        self.assertIn("core-ids.toml gives this core to bob, not Alice", "\n".join(why))

    def test_s10_takeover_of_another_persons_entry_waits(self):
        ok, why = self.case(base=entry_text(maintainer="bob"))
        self.assertFalse(ok)
        self.assertIn("the entry's maintainer is bob", "\n".join(why))

    def test_s10_entry_naming_another_maintainer_waits(self):
        ok, why = self.case(entry=entry_text(maintainer="bob"))
        self.assertFalse(ok)

    def test_s10_s12_host_entry_never_merges(self):
        hosts = entry_text(cid="host-x", kind="host", repo="a/b")
        ok, why = self.case(cid="host-x", entry=hosts)
        self.assertFalse(ok)
        self.assertIn("kind host", "\n".join(why))
        # the kind flipped in the entry of an id without the prefix
        ok, why = self.case(entry=entry_text(kind="host"))
        self.assertFalse(ok)
        self.assertIn("only the kinds core and patch", "\n".join(why))
        # a core entry on the default branch that is of the kind host
        ok, why = self.case(base=entry_text(kind="host"))
        self.assertFalse(ok)

    def test_s10_maintainers_and_free_sources_change_waits(self):
        for f in ("maintainers.toml", "free-sources.toml"):
            ok, why = self.case(files=[("cores/demo.toml", "modified"), ("cores/demo.toml.sig", "modified"), (f, "modified")])
            self.assertFalse(ok, f)
            self.assertIn(f + " changes", "\n".join(why))
        for f in ("tools/checkpr.py", ".github/workflows/check.yml", "CODEOWNERS"):
            ok, _ = self.case(files=[("cores/demo.toml", "modified"), ("cores/demo.toml.sig", "modified"), (f, "modified")])
            self.assertFalse(ok, f)

    def test_s10_key_taken_out_of_maintainers_waits(self):
        ok, why = self.case(maint={})
        self.assertFalse(ok)
        self.assertIn("not in maintainers.toml", "\n".join(why))

    def test_s10_red_checks_removal_unsigned_wait(self):
        self.assertFalse(self.case(green=False)[0])
        self.assertFalse(self.case(files=[("cores/demo.toml", "removed"), ("cores/demo.toml.sig", "removed")])[0])
        ok, why = self.case(files=[("cores/demo.toml", "modified")])
        self.assertFalse(ok)
        self.assertIn("entry and signature must both be", "\n".join(why))

    def test_a_signature_file_that_is_not_one_armored_block_waits(self):
        e = entry_text().encode()
        good = sign(self.k1, e)
        for bad in (good + good, b"junk\n" + good, good + b"junk\n", good + b"A" * 3000):
            ok, why = self.case(sig_over=bad)
            self.assertFalse(ok)
            self.assertIn("armored signature", "\n".join(why))

    def test_oversized_entry_waits(self):
        ok, why = self.case(entry=entry_text() + "# " + "x" * 5000 + "\n")
        self.assertFalse(ok)

    def test_more_than_ten_entries_wait(self):
        files = []
        for i in range(11):
            files += [("cores/e%d.toml" % i, "added"), ("cores/e%d.toml.sig" % i, "added")]
        ok, why = mergepolicy.decide("alice", files, self.maint, {}, {}, True)
        self.assertIn("11 entries in one pull request", "\n".join(why))
        self.assertFalse(ok)

    def test_a_path_with_a_trailing_newline_is_not_an_entry(self):
        ok, why = self.case(files=[("cores/demo.toml\n", "modified"), ("cores/demo.toml.sig", "modified")])
        self.assertFalse(ok)

    def test_maintainers_file_is_parsed_strictly(self):
        P = mergepolicy.parse_maintainers
        self.assertTrue(P('[[maintainer]]\nlogin = "a"\nkey = "no key"\n')[1])
        self.assertTrue(P("[[maintainer\n")[1])
        self.assertTrue(P('maintainer = "a"\n')[1])
        self.assertEqual(P("# empty\n"), ({}, []))
        # the old form, the core ids in the maintainer's table: refused (T239.4.1 D6 moved them into core-ids.toml)
        m, errs = P('[[maintainer]]\nlogin = "a"\ncores = ["x"]\nkey = "%s"\n' % self.pub1)
        self.assertEqual(m, {})
        self.assertIn("unknown key cores", "\n".join(errs))

    def test_d6_core_ids_file_is_parsed_strictly(self):
        P = mergepolicy.parse_core_ids
        self.assertEqual(P('# c\nx = "Bob"\ny-2 = "a"\n'), ({"x": "Bob", "y-2": "a"}, []))
        self.assertEqual(P(""), ({}, []))
        for bad in ('x = "a"\nx = "b"\n', 'X = "a"\n', '"x y" = "a"\n', 'x = "a[bot]"\n', 'x = "-a"\n', 'x = 1\n', 'x = ["a"]\n',
                    '[x]\na = "b"\n', 'x.y = "a"\n', 'host-x = "a"\n', '%s = "a"\n' % ("x" * 41), 'x = "a\n'):
            self.assertTrue(P(bad)[1], bad)


class BotLoginTest(unittest.TestCase):
    """A GitHub App publishes: its login `<slug>[bot]` stands in maintainers.toml; the entries name the human."""
    BOT = "trx64-mc-publisher[bot]"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.k, cls.pub = keygen(cls.tmp.name, "k")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_a_person_table_names_no_other_person(self):
        """A human login's table with person = someone else would let one maintainer merge another's core: refused."""
        good = '[[maintainer]]\nlogin = "alice"\nperson = "alice"\nkey = "%s"\n' % self.pub
        bad = '[[maintainer]]\nlogin = "alice"\nperson = "bob"\nkey = "%s"\n' % self.pub
        m, errs = mergepolicy.parse_maintainers(good)
        self.assertEqual((errs, m["alice"]["person"]), ([], "alice"))
        m, errs = mergepolicy.parse_maintainers(bad)
        self.assertEqual(m, {})
        self.assertTrue(any("person belongs to a bot login only" in e for e in errs), errs)

    def table(self, login, person=None):
        return '[[maintainer]]\nlogin = "%s"\n%skey = "%s"\n' % (login, 'person = "%s"\n' % person if person else "", self.pub)

    def test_bot_login_is_accepted_with_a_person(self):
        m, errs = mergepolicy.parse_maintainers(self.table(self.BOT, "alice"))
        self.assertEqual(errs, [])
        self.assertEqual(m[self.BOT]["person"], "alice")

    def test_bot_login_without_a_person_is_refused(self):
        self.assertTrue(mergepolicy.parse_maintainers(self.table(self.BOT))[1])
        self.assertTrue(mergepolicy.parse_maintainers(self.table(self.BOT, "x[bot]"))[1])

    def test_malformed_bot_logins_are_refused(self):
        for login in ("Foo[bot]", "a--b[bot]", "x[bot]y", "[bot]", "-a[bot]", "a-[bot]", "a[BOT]", "a[bot", "a[bot][bot]", "a_b[bot]", "a b[bot]",
                      "a" * 40 + "[bot]", "a[bot]\n"):
            self.assertTrue(mergepolicy.parse_maintainers(self.table(login, "alice"))[1], repr(login))
            self.assertFalse(sigverify.LOGIN_RE.fullmatch(login), repr(login))
        for login in ("foo[bot]", "a-b[bot]", "a1[bot]", "trx64-mc-publisher[bot]"):
            self.assertEqual(mergepolicy.parse_maintainers(self.table(login, "alice"))[1], [], login)

    def test_the_entry_maintainer_stays_a_person(self):
        import entry
        self.assertIn("maintainer", "\n".join(entry.validate(entry_text(maintainer=self.BOT), "cores/demo.toml")[1]))

    def test_the_principal_with_brackets_signs_and_verifies(self):
        e = entry_text().encode()
        s = sign(self.k, e)
        self.assertTrue(sigverify.verify(e, s, self.BOT, self.pub))
        self.assertFalse(sigverify.verify(e + b"#", s, self.BOT, self.pub))

    def test_bot_author_merges_the_persons_entry(self):
        m, _ = mergepolicy.parse_maintainers(self.table(self.BOT, "alice"))
        e = entry_text().encode()
        files = [("cores/demo.toml", "modified"), ("cores/demo.toml.sig", "modified")]
        ok, why = mergepolicy.decide(self.BOT, files, m, {"demo": entry_text()}, {"demo": (e, sign(self.k, e))}, True, core_ids={})
        self.assertEqual((ok, why), (True, []))
        ok, why = mergepolicy.decide(self.BOT, files, m, {"demo": entry_text(maintainer="bob")}, {"demo": (e, sign(self.k, e))}, True, core_ids={})
        self.assertFalse(ok)
        e2 = entry_text(maintainer=self.BOT.replace("[bot]", "")).encode()
        ok, why = mergepolicy.decide(self.BOT, files, m, {"demo": entry_text()}, {"demo": (e2, sign(self.k, e2))}, True, core_ids={})
        self.assertFalse(ok)


class CoreIdsTest(unittest.TestCase):
    """T239.4.1 D6: a trusted maintainer appends his own lines to core-ids.toml by himself; anything else there waits for review."""
    BASE = '# whose core\nold = "bob"\nmine = "alice"\n'

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.k, cls.pub = keygen(cls.tmp.name, "k")
        cls.maint, _ = mergepolicy.parse_maintainers('[[maintainer]]\nlogin = "Alice"\nkey = "%s"\n\n[[maintainer]]\nlogin = "pub[bot]"\nperson = "carol"\nkey = "%s"\n'
                                                     % (cls.pub, cls.pub))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def change(self, head, author="alice", base_entries=None, status="modified", more_files=(), head_entries=None, base=None):
        base = self.BASE if base is None else base
        files = [("core-ids.toml", status)] + list(more_files)
        be = {}
        if head is not None:
            be = {c: None for c in set(mergepolicy.parse_core_ids(head)[0]) - set(mergepolicy.parse_core_ids(base)[0])}
        be.update(base_entries or {})
        return mergepolicy.decide(author, files, self.maint, be, head_entries or {}, True, core_ids=mergepolicy.parse_core_ids(base)[0],
                                  core_ids_texts=(base, head))

    def test_his_own_appended_lines_for_free_ids_merge(self):
        self.assertEqual(self.change(self.BASE + 'new1 = "alice"\nnew2 = "Alice"\n'), (True, []))
        self.assertEqual(self.change('new1 = "alice"\n', base=""), (True, []))

    def test_a_line_naming_another_person_waits(self):
        ok, why = self.change(self.BASE + 'new1 = "bob"\n')
        self.assertFalse(ok)
        self.assertIn("the added line new1 names bob, not Alice", "\n".join(why))

    def test_an_id_with_an_entry_of_another_person_waits_and_of_his_own_merges(self):
        ok, why = self.change(self.BASE + 'x = "alice"\n', base_entries={"x": entry_text(cid="x", maintainer="bob")})
        self.assertFalse(ok)
        self.assertIn("x has an entry of bob", "\n".join(why))
        self.assertEqual(self.change(self.BASE + 'x = "alice"\n', base_entries={"x": entry_text(cid="x", maintainer="alice")}), (True, []))

    def test_an_id_whose_entry_was_not_read_waits(self):
        ok, why = mergepolicy.decide("alice", [("core-ids.toml", "modified")], self.maint, {}, {}, True, core_ids={}, core_ids_texts=(self.BASE, self.BASE + 'x = "alice"\n'))
        self.assertFalse(ok)
        self.assertIn("was not read", "\n".join(why))

    def test_only_appending_merges(self):
        """A changed, removed, moved line, a line inserted in the middle, a comment or a line in another form waits; so does a line taken twice."""
        for head in ('# whose core\nold = "alice"\nmine = "alice"\n', '# whose core\nmine = "alice"\n', '# whose core\nmine = "alice"\nold = "bob"\n',
                     '# whose core\nold = "bob"\nnew1 = "alice"\nmine = "alice"\n', self.BASE + '# mine\n', self.BASE + 'new1   = "alice"\n',
                     self.BASE + '"new1" = "alice"\n', self.BASE + 'new1 = "alice"', self.BASE + 'new1 = "alice"\n\n', self.BASE + 'old = "alice"\n',
                     self.BASE + 'mine = "alice"\n', self.BASE + 'new1 = "alice" # c\n', self.BASE + 'host-x = "alice"\n'):
            ok, why = self.change(head)
            self.assertFalse(ok, head)
        ok, why = self.change('# whose core\nmine = "alice"\n')
        self.assertIn("only whole lines appended at the end", "\n".join(why))

    def test_two_racing_appends_conflict_instead_of_breaking_the_file(self):
        """Both pull requests change the same end of the file: git refuses the second merge, and main never holds the id twice."""
        d = self.tmp.name
        paths = {}
        for name, text in (("base", self.BASE), ("one", self.BASE + 'msx = "alice"\n'), ("two", self.BASE + 'msx = "bob"\n')):
            paths[name] = os.path.join(d, "race-" + name)
            with open(paths[name], "w") as f:
                f.write(text)
        r = subprocess.run(["git", "merge-file", "-p", paths["one"], paths["base"], paths["two"]], capture_output=True)
        self.assertNotEqual(r.returncode, 0)

    def test_a_file_that_is_missing_or_removed_waits(self):
        self.assertFalse(self.change(None)[0])
        ok, why = mergepolicy.decide("alice", [("core-ids.toml", "modified")], self.maint, {}, {}, True, core_ids={}, core_ids_texts=(None, self.BASE))
        self.assertFalse(ok)
        self.assertIn("missing or unreadable on the default branch", "\n".join(why))
        ok, why = self.change(self.BASE + 'new1 = "alice"\n', status="removed")
        self.assertFalse(ok)
        self.assertIn("core-ids.toml is removed", "\n".join(why))

    def test_an_author_who_is_not_trusted_waits(self):
        ok, why = self.change(self.BASE + 'new1 = "mallory"\n', author="mallory")
        self.assertFalse(ok)
        self.assertIn("author mallory is not in maintainers.toml", "\n".join(why))

    def test_the_bot_appends_its_persons_lines(self):
        self.assertEqual(self.change(self.BASE + 'new1 = "carol"\n', author="pub[bot]"), (True, []))
        self.assertFalse(self.change(self.BASE + 'new1 = "pub"\n', author="pub[bot]")[0])

    def test_a_line_and_the_signed_entry_in_one_pull_request_merge(self):
        e = entry_text(cid="new1").encode()
        files = [("cores/new1.toml", "added"), ("cores/new1.toml.sig", "added")]
        head = self.BASE + 'new1 = "alice"\n'
        self.assertEqual(self.change(head, more_files=files, head_entries={"new1": (e, sign(self.k, e))}), (True, []))
        self.assertFalse(self.change(head, more_files=files + [("maintainers.toml", "modified")], head_entries={"new1": (e, sign(self.k, e))})[0])

    def test_core_ids_not_read_on_the_default_branch_hold_every_merge(self):
        e = entry_text().encode()
        files = [("cores/demo.toml", "modified"), ("cores/demo.toml.sig", "modified")]
        ok, why = mergepolicy.decide("alice", files, self.maint, {"demo": entry_text()}, {"demo": (e, sign(self.k, e))}, True)
        self.assertFalse(ok)
        self.assertIn("core-ids.toml was not read", "\n".join(why))
        self.assertTrue(mergepolicy.decide("alice", files, self.maint, {"demo": entry_text()}, {"demo": (e, sign(self.k, e))}, True, core_ids={})[0])

    def test_deep_nesting_is_an_error_line_not_a_crash(self):
        deep = "x = " + "[" * 100000 + "\n"
        self.assertTrue(mergepolicy.parse_core_ids(deep)[1])
        self.assertTrue(mergepolicy.parse_maintainers(deep)[1])


if __name__ == "__main__":
    unittest.main()


class MergePrTest(unittest.TestCase):
    """tools/mergepr.py: the facts from two checkouts, then the decision."""
    def setUp(self):
        import mergepr
        self.mp = mergepr
        self.tmp = tempfile.TemporaryDirectory()
        self.k, self.pub = keygen(self.tmp.name, "k")
        self.head, self.base = os.path.join(self.tmp.name, "head"), os.path.join(self.tmp.name, "base")
        for d in (self.head, self.base):
            os.makedirs(os.path.join(d, "cores"))
        with open(os.path.join(self.base, "maintainers.toml"), "w") as f:
            f.write('[[maintainer]]\nlogin = "alice"\nkey = "%s"\n' % self.pub)
        with open(os.path.join(self.base, "core-ids.toml"), "w") as f:
            f.write("# whose core\n")
        e = entry_text().encode()
        with open(os.path.join(self.head, "cores", "demo.toml"), "wb") as f:
            f.write(e)
        with open(os.path.join(self.head, "cores", "demo.toml.sig"), "wb") as f:
            f.write(sign(self.k, e))
        self.files = [("cores/demo.toml", "added"), ("cores/demo.toml.sig", "added")]

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def read(p):
        with open(p) as f:
            return f.read()

    def test_gather_reads_head_and_base(self):
        be, he = self.mp.gather(self.head, self.base, self.files)
        self.assertEqual(be, {"demo": None})
        self.assertEqual(sorted(he), ["demo"])
        self.assertTrue(he["demo"][1].startswith(b"-----BEGIN SSH SIGNATURE-----"))

    def test_decision_merge_and_the_base_branch_rule(self):
        self.assertEqual(self.mp.decide(self.head, self.base, self.files, "alice", "main", "main"), (True, []))
        ok, why = self.mp.decide(self.head, self.base, self.files, "alice", "feature", "main")
        self.assertFalse(ok)
        self.assertIn("not the default branch", "\n".join(why))

    def test_maintainers_toml_comes_from_the_base_not_the_pull_request(self):
        os.remove(os.path.join(self.base, "maintainers.toml"))
        with open(os.path.join(self.head, "maintainers.toml"), "w") as f:
            f.write('[[maintainer]]\nlogin = "alice"\nkey = "%s"\n' % self.pub)
        ok, why = self.mp.decide(self.head, self.base, self.files, "alice", "main", "main")
        self.assertFalse(ok)

    def test_d6_the_base_core_ids_hold_the_id(self):
        with open(os.path.join(self.base, "core-ids.toml"), "w") as f:
            f.write('demo = "bob"\n')
        ok, why = self.mp.decide(self.head, self.base, self.files, "alice", "main", "main")
        self.assertFalse(ok)
        self.assertIn("gives this core to bob", "\n".join(why))

    def test_d6_a_missing_or_oversized_core_ids_file_holds_every_merge(self):
        os.remove(os.path.join(self.base, "core-ids.toml"))
        ok, why = self.mp.decide(self.head, self.base, self.files, "alice", "main", "main")
        self.assertFalse(ok)
        self.assertIn("core-ids.toml: missing on the default branch", "\n".join(why))
        with open(os.path.join(self.base, "core-ids.toml"), "w") as f:
            f.write("#" * 70000 + "\n")
        ok, why = self.mp.decide(self.head, self.base, self.files, "alice", "main", "main")
        self.assertFalse(ok)
        self.assertIn("core-ids.toml: over 65536 bytes", "\n".join(why))
        with open(os.path.join(self.base, "core-ids.toml"), "w") as f:
            f.write("x = [\n")
        self.assertFalse(self.mp.decide(self.head, self.base, self.files, "alice", "main", "main")[0])

    def test_d6_an_added_line_is_read_from_the_head_and_its_entry_from_the_base(self):
        with open(os.path.join(self.base, "core-ids.toml"), "w") as f:
            f.write('old = "bob"\n')
        with open(os.path.join(self.head, "core-ids.toml"), "w") as f:
            f.write('old = "bob"\nnew1 = "alice"\n')
        files = [("core-ids.toml", "modified")]
        self.assertEqual(self.mp.decide(self.head, self.base, files, "alice", "main", "main"), (True, []))
        with open(os.path.join(self.base, "cores", "new1.toml"), "w") as f:
            f.write(entry_text(cid="new1", maintainer="bob"))
        ok, why = self.mp.decide(self.head, self.base, files, "alice", "main", "main")
        self.assertFalse(ok)
        self.assertIn("new1 has an entry of bob", "\n".join(why))

    def test_main_writes_the_output_line(self):
        import json as j
        fl = os.path.join(self.tmp.name, "files.json")
        with open(fl, "w") as f:
            j.dump([{"filename": p, "status": s} for p, s in self.files], f)
        out = os.path.join(self.tmp.name, "out")
        args = ["--head", self.head, "--base", self.base, "--files", fl, "--author", "alice", "--base-ref", "main", "--default-branch", "main", "--output", out]
        self.assertEqual(self.mp.main(args), 0)
        self.assertEqual(self.read(out), "merge=true\n")
        self.assertEqual(self.mp.main(args + ["--checks-red"]), 0)
        self.assertTrue(self.read(out).endswith("merge=false\n"))
        with open(fl, "w") as f:
            f.write("[]")
        self.mp.main(args)
        self.assertTrue(self.read(out).endswith("merge=false\n"))
