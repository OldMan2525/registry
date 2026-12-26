"""publish-entry (T239.4.5 D13): entries from a release's files and the pull requests. Synthetic .cor and .txu files, a fake releases API, a fake registry API,
throw-away keys made by ssh-keygen and openssl; no network."""
import base64
import copy
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import publish_entry as P
import sdktools
import sigverify
from common import PARTS
from tests.fixtures import full_bit, make_cor, make_txu

HAVE_SSH = shutil.which("ssh-keygen") is not None
HAVE_SSL = shutil.which("openssl") is not None
needs_ssh = unittest.skipUnless(HAVE_SSH, "no ssh-keygen")
needs_ssl = unittest.skipUnless(HAVE_SSL, "no openssl")
TAG = "v1.0.0"
BUILDS = "alice/builds"
APP = b"".join(x.to_bytes(4, "little") for x in (0x30000, 4096, 0x30000)) + bytes((i * 7 + 3) & 0xFF for i in range(4096))      # a host application record


def sha(b):
    return hashlib.sha256(b).hexdigest()


def sums_text(files):
    return "".join("%s  %s\n" % (sha(b), n) for n, b in sorted(files.items())).encode()


class FakeApi:
    def __init__(self):
        self.files, self.rels, self.gets = {}, {}, []

    def add(self, tag, files, draft=False, prerelease=False, digests=None, sums=True):
        files = dict(files)
        if sums:
            files["SHA256SUMS"] = sums_text({n: b for n, b in files.items()})
        assets = []
        for n, b in files.items():
            url = "https://x/%s/%s" % (tag, n)
            self.files[url] = b
            assets.append({"name": n, "digest": "sha256:" + (digests or {}).get(n, sha(b)), "browser_download_url": url})
        self.rels[tag] = {"tag_name": tag, "draft": draft, "prerelease": prerelease, "assets": assets}

    def release(self, tag):
        if tag not in self.rels:
            raise P.FetchError("no published release %s" % tag)
        self.gets.append(tag)
        return self.rels[tag]

    def download(self, url, dest, limit=0):
        open(dest, "wb").write(self.files[url])
        return sha(self.files[url])


def cfg(**kw):
    a = dict(release=TAG, release_repository=BUILDS, project="alice/proj", maintainer="me", registry="reg/r")
    a.update(kw)
    return P.Cfg(**a)


def quiet(*_):
    pass


class FakeGh:
    """The registry's API for pull_request(): who and what was called."""

    def __init__(self, open_pr=False, fork_exists=True):
        self.calls, self.open_pr, self.fork_exists = [], open_pr, fork_exists

    def call(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path == "user":
            return {"login": "me"}
        if path == "repos/reg/r":
            return {"default_branch": "main"}
        if path == "repos/me/r":
            return {"x": 1} if self.fork_exists else None
        if path.startswith("repos/reg/r/git/ref/heads/main"):
            return {"object": {"sha": "abc"}}
        if path.startswith("repos/me/r/git/ref/heads/main"):
            return {"object": {"sha": "abc"}}
        if method == "GET" and "/pulls?" in path:
            return [{"number": 7, "html_url": "https://pr/7"}] if self.open_pr else []
        if method == "POST" and path.endswith("/pulls"):
            return {"html_url": "https://pr/new"}
        if method == "GET":
            return None
        return {}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.registry = {}               # the registry's entries on its default branch, {id: text}: what reader() gives a run without a sender
        p = mock.patch.object(P, "reader", lambda cfg, env: self.registry.get)
        p.start()
        self.addCleanup(p.stop)
        self.files = {"alpha.cor": make_cor("alpha", "0.1.0"), "beta.cor": make_cor("beta", "1.2.0"), "gamma.cor": make_cor("gamma", "0.0.1", "t100")}

    def gather(self, c, api, work=None):
        work = work or os.path.join(self.tmp, "w%d" % len(os.listdir(self.tmp)))
        return P.gather(c, api, work, set(), say=quiet)

    def release(self, files=None, tag=TAG, **kw):
        api = kw.pop("api", None) or FakeApi()
        api.add(tag, files if files is not None else self.files, **kw)
        return api

    def key(self):
        k = os.path.join(self.tmp, "key")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", k], check=True)
        return k


class Entries(Base):
    def test_entries_from_the_files_with_the_part_of_the_idcode(self):
        es = self.gather(cfg(maintained="beta"), self.release())
        by = {e["id"]: e for e in es}
        a = by["alpha"]
        self.assertEqual((a["part"], a["idcode"], a["version"], a["name"], a["kind"]), ("t50", "0362c093", "0.1.0", "Demo", "core"))
        self.assertEqual((by["gamma"]["part"], by["gamma"]["idcode"]), ("t100", "03631093"))
        self.assertEqual(a["url"], "https://github.com/%s/releases/download/%s/alpha.cor" % (BUILDS, TAG))
        self.assertEqual((a["size"], a["sha256"]), (len(self.files["alpha.cor"]), sha(self.files["alpha.cor"])))
        self.assertEqual((a["repository"], a["maintainer"]), ("alice/proj", "me"))
        self.assertEqual((a["state"], by["beta"]["state"]), ("experimental", "maintained"))
        self.assertIn("[t100]", P.toml(es, "gamma"))

    def test_s5_listed_input_goes_into_the_entry(self):
        es = self.gather(cfg(listed="alpha=hidden beta=test"), self.release())
        by = {e["id"]: e for e in es}
        self.assertEqual({k: v["listed"] for k, v in by.items()}, {"alpha": "hidden", "beta": "test", "gamma": "stable"})
        self.assertIn('state = "experimental"\nlisted = "hidden"\n', P.toml(es, "alpha"))
        self.assertIn('listed = "test"', P.toml(es, "beta"))
        self.assertNotIn("listed", P.toml(es, "gamma"))
        _, errs = P.entrymod.validate_set({"cores/%s.toml" % i: P.toml(es, i) for i in P.ids_of(es)})
        self.assertEqual(errs, [])
        say = []
        P.unused(cfg(listed="alpha=hidden nope=test"), es, say.append)
        self.assertEqual(len(say), 1)
        self.assertIn("nope", say[0])
        print("PASS T239.4.6 S5: the input <id>=<value> gives the entry its listed field; an id not named is stable; an id without entry gets a log line")

    def test_s6_bad_listed_inputs_stop_before_any_entry(self):
        for bad in ("alpha=beta", "alpha", "alpha=", "=hidden", "alpha=hidden alpha=test", "alpha=Hidden"):
            with self.assertRaises(SystemExit, msg=bad) as c:
                cfg(listed=bad)
            self.assertIn("listed:", str(c.exception))
        with self.assertRaises(SystemExit) as c:
            P.main({"PE_RELEASE": TAG, "PE_RELEASE_REPOSITORY": BUILDS, "PE_PROJECT": "alice/proj", "PE_MAINTAINER": "me", "REGISTRY": "reg/r", "PE_LISTED": "alpha=x",
                    "PE_STAGE": "check", "OUT_DIR": os.path.join(self.tmp, "o")})
        self.assertIn("listed:", str(c.exception))
        print("PASS T239.4.6 S6: an unknown value, an id named twice and a malformed pair stop the job check")

    def test_s7_no_listed_input_writes_the_entry_text_as_before(self):
        es = self.gather(cfg(maintained="beta"), self.release())
        for e in es:
            old = "\n".join(["id = %s" % P.q(e["id"])] + ["%s = %s" % (k, P.q(e[k])) for k in ("name", "kind", "state", "maintainer", "repository")]
                            + ["", "[%s]" % e["part"], "version = %s" % P.q(e["version"]), "url = %s" % P.q(e["url"]), "size = %d" % e["size"],
                               "sha256 = %s" % P.q(e["sha256"]), "idcode = %s" % P.q(e["idcode"])]) + "\n"
            self.assertEqual(P.toml(es, e["id"]), old)
        print("PASS T239.4.6 S7: without the input every entry text equals the text of before the field")

    def test_the_toml_passes_the_registrys_entry_rules(self):
        es = self.gather(cfg(), self.release())
        _, errs = P.entrymod.validate_set({"cores/%s.toml" % i: P.toml(es, i) for i in P.ids_of(es)})
        self.assertEqual(errs, [])

    def test_a_cor_per_part_of_one_id_gives_both_tables(self):
        files = {"a50.cor": make_cor("alpha", "0.1.0"), "a100.cor": make_cor("alpha", "0.1.0", "t100")}
        es = self.gather(cfg(), self.release(files))
        t = P.toml(es, "alpha")
        self.assertLess(t.index("[t50]"), t.index("[t100]"))

    def test_t53_the_two_files_of_a_core_release_and_the_two_of_a_host(self):
        files = {"alpha.cor": make_cor("alpha", "0.4.0"), "alpha_100T.cor": make_cor("alpha", "0.4.0", "t100"),
                 "trx64host_update_0.4.0_50T.txu": make_txu(full_bit(0x0362C093), "0.4.0", app=APP), "trx64host_update_0.4.0_100T.txu": make_txu(full_bit(0x03631093), "0.4.0", app=APP)}
        es = self.gather(cfg(host_id="host-mc", host_name="H"), self.release(files))
        self.assertEqual({(e["id"], e["part"]): e["file"] for e in es},
                         {("alpha", "t50"): "alpha.cor", ("alpha", "t100"): "alpha_100T.cor",
                          ("host-mc", "t50"): "trx64host_update_0.4.0_50T.txu", ("host-mc", "t100"): "trx64host_update_0.4.0_100T.txu"})
        self.assertEqual([(s["name"], s["ids"]) for s in P.plan(es, "token", "k")], [("cores-1", ["alpha"]), ("host-mc", ["host-mc"])])
        ents, errs = P.entrymod.validate_set({"cores/%s.toml" % i: P.toml(es, i) for i in P.ids_of(es)})
        self.assertEqual(errs, [])
        self.assertTrue(all(P.entrymod.parts_of(d) == ["t50", "t100"] for d in ents.values()))
        print("PASS T53: a release with <id>.cor and <id>_100T.cor, and one with two .txu, gives one entry with [t50] and [t100] each")

    def test_t53_two_parts_of_one_release_with_different_versions_are_refused(self):
        files = {"alpha.cor": make_cor("alpha", "0.4.0"), "alpha_100T.cor": make_cor("alpha", "0.4.1", "t100")}
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(), self.release(files))
        self.assertIn("the two parts of release", str(c.exception))
        self.assertIn("different versions", str(c.exception))

    def test_skip_leaves_ids_out_with_a_log_line(self):
        said = []
        c = cfg(skip="alpha  beta")
        api = self.release()
        P.gather(c, api, os.path.join(self.tmp, "w"), set(), say=said.append)
        self.assertTrue(any("alpha.cor" in s and "skip" in s for s in said), said)

    def test_every_asset_that_is_not_a_cor_is_ignored_and_never_downloaded(self):
        files = dict(self.files, **{"trex_crt.u2a": b"\xff" * 10, "manifest.json": b"{}", "INSTALL.md": b"x"})
        api = self.release(files)
        self.gather(cfg(), api)
        # only .cor files and SHA256SUMS are fetched; a corrupt unwanted asset cannot stop the run
        api.files["https://x/%s/trex_crt.u2a" % TAG] = b"changed"
        self.gather(cfg(), api)

    def test_a_partial_cor_without_id_or_idcode_gets_no_entry(self):
        said = []
        blob = make_cor("alpha", "0.1.0", manifest_edit=lambda m: (m.pop("id"), m.pop("idcode")))
        api = self.release(dict(self.files, **{"partial.cor": blob}))
        es = P.gather(cfg(), api, os.path.join(self.tmp, "w"), set(), say=said.append)
        self.assertTrue(any("partial.cor" in s and "no id or idcode" in s for s in said), said)
        self.assertNotIn("partial.cor", [e["file"] for e in es])

    def test_a_version_that_is_not_semver_is_an_error_naming_file_version_and_rule(self):
        for bad in ("main-1a2b3c4d", "1.0", "v1.0.0", "1.0.0.0"):
            with self.assertRaises(SystemExit, msg=bad) as c:
                self.gather(cfg(), self.release(dict(self.files, **{"main.cor": make_cor("mainc", bad)})))
            m = str(c.exception)
            self.assertIn("main.cor", m)
            self.assertIn("'%s'" % bad, m)
            self.assertIn("every .cor carries a SemVer version: x.y.z on a release tag, else x.y.z-dev+<sha8>", m)

    def test_semver_with_pre_release_and_build_parts_is_accepted(self):
        es = self.gather(cfg(), self.release({"d.cor": make_cor("dev", "1.2.3-dev+1a2b3c4d"), "r.cor": make_cor("rc", "1.2.3-rc.1")}))
        self.assertEqual({e["version"] for e in es}, {"1.2.3-dev+1a2b3c4d", "1.2.3-rc.1"})

    def test_no_entry_at_all_is_red(self):
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(skip="alpha beta gamma"), self.release())
        self.assertIn("no entry results", str(c.exception))
        with self.assertRaises(SystemExit):
            self.gather(cfg(), self.release({"manifest.json": b"{}"}))

    def test_a_manifest_idcode_that_the_bitstream_does_not_write_is_refused(self):
        files = {"liar.cor": make_cor("liar", "1.0.0", manifest_edit=lambda m: m.__setitem__("idcode", "03631093"))}      # the bitstream inside is the 50T's
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(), self.release(files))
        self.assertIn("the bitstream has 0362c093", str(c.exception))
        self.assertIn("liar.cor", str(c.exception))

    def test_a_broken_hook_fails_the_registrys_cor_check(self):
        files = {"h.cor": make_cor("hook", "1.0.0", pre='[[step]]\nop = "fetch"\nurl = "https://evil.example/x"\n')}
        with self.assertRaises(SystemExit):
            self.gather(cfg(), self.release(files))

    def test_a_file_that_is_not_a_cor_is_refused(self):
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(), self.release({"bad.cor": b"hello"}))
        self.assertIn("not a core file", str(c.exception))

    def test_two_files_of_one_id_and_part_are_refused(self):
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(), self.release({"a.cor": make_cor("alpha", "1.0.0"), "b.cor": make_cor("alpha", "1.1.0")}))
        self.assertIn("both alpha", str(c.exception))

    def test_a_url_the_registry_would_refuse_is_never_sent(self):
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(release_repository="not a repo"), self.release())
        self.assertIn("registry's rules", str(c.exception))

    def txu(self, version="0.3.3", idcode=0x0362C093):
        return make_txu(full_bit(idcode), version)

    def test_host_entry_from_the_txu(self):
        files = dict(self.files, **{"host.txu": self.txu()})
        es = self.gather(cfg(host_id="host-mc", host_name="MC host"), self.release(files))
        h = [e for e in es if e["kind"] == "host"][0]
        self.assertEqual((h["id"], h["name"], h["part"], h["version"], h["idcode"], h["state"]), ("host-mc", "MC host", "t50", "0.3.3", "0362c093", "maintained"))
        self.assertTrue(h["url"].endswith("/host.txu"))

    def test_a_txu_is_ignored_without_host_id(self):
        es = self.gather(cfg(), self.release(dict(self.files, **{"host.txu": self.txu()})))
        self.assertEqual([e for e in es if e["kind"] == "host"], [])

    def test_a_host_version_that_is_not_semver_gets_no_host_entry(self):
        said = []
        files = dict(self.files, **{"host.txu": self.txu("main-1a2b3c4d")})
        es = P.gather(cfg(host_id="host-mc", host_name="H"), self.release(files), os.path.join(self.tmp, "w"), set(), say=said.append)
        self.assertEqual([e for e in es if e["kind"] == "host"], [])
        self.assertTrue(any("not SemVer" in s for s in said))

    def test_a_host_id_without_the_prefix_is_refused(self):
        with self.assertRaises(SystemExit):
            cfg(host_id="multicore", host_name="H")

    def test_several_releases_make_one_set_of_entries(self):
        api = self.release({"gb.cor": make_cor("gb", "1.0.0")}, tag="gb-v1.0.0")
        self.release({"gba.cor": make_cor("gba", "2.0.0")}, tag="gba-v2.0.0", api=api)
        es = self.gather(cfg(release="gb-v1.0.0 gba-v2.0.0"), api)
        self.assertEqual({e["id"]: e["tag"] for e in es}, {"gb": "gb-v1.0.0", "gba": "gba-v2.0.0"})
        self.assertIn("/gba-v2.0.0/gba.cor", [e for e in es if e["id"] == "gba"][0]["url"])


class Verify(Base):
    def test_a_draft_stops(self):
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(), self.release(draft=True))
        self.assertIn("pre-release (or draft)", str(c.exception))

    def test_a_pre_release_stops(self):
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(), self.release(prerelease=True))
        self.assertIn("the registry takes full releases only", str(c.exception))

    def test_a_release_that_does_not_exist_stops(self):
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(release="nope"), FakeApi())
        self.assertIn("no published release", str(c.exception))

    def test_a_missing_sha256sums_stops(self):
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(), self.release(sums=False))
        self.assertIn("no SHA256SUMS", str(c.exception))

    def test_a_download_that_differs_from_githubs_digest_stops(self):
        api = self.release()
        api.files["https://x/%s/alpha.cor" % TAG] += b"x"
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(), api)
        self.assertIn("GitHub lists", str(c.exception))

    def test_a_file_that_sha256sums_names_differently_stops(self):
        api = self.release()
        url = "https://x/%s/SHA256SUMS" % TAG
        api.files[url] = api.files[url].replace(sha(self.files["alpha.cor"]).encode(), b"0" * 64)
        for a in api.rels[TAG]["assets"]:
            if a["name"] == "SHA256SUMS":
                a["digest"] = "sha256:" + sha(api.files[url])
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(), api)
        self.assertIn("SHA256SUMS says", str(c.exception))

    def test_a_file_that_sha256sums_does_not_list_stops(self):
        api = FakeApi()
        api.add(TAG, self.files, sums=False)
        sums = sums_text({"alpha.cor": self.files["alpha.cor"]})
        api.files["https://x/%s/SHA256SUMS" % TAG] = sums
        api.rels[TAG]["assets"].append({"name": "SHA256SUMS", "digest": "sha256:" + sha(sums), "browser_download_url": "https://x/%s/SHA256SUMS" % TAG})
        with self.assertRaises(SystemExit) as c:
            self.gather(cfg(), api)
        self.assertIn("SHA256SUMS says None", str(c.exception))

    def test_the_releases_are_only_read(self):
        api = self.release()
        before = copy.deepcopy(api.rels)
        self.gather(cfg(), api)
        self.assertEqual(api.rels, before)


class KeptParts(Base):
    """T53: a release that brings one part keeps the other part's table of the registry's entry; the signature covers both."""

    def old(self):
        es = self.gather(cfg(release="old"), self.release({"alpha.cor": make_cor("alpha", "0.1.0"), "alpha_100T.cor": make_cor("alpha", "0.1.0", "t100")}, tag="old"))
        return P.toml(es, "alpha")

    def test_one_part_keeps_the_other_and_one_signature_covers_both(self):
        if not HAVE_SSH:
            self.skipTest("no ssh-keygen")
        k, old, said = self.key(), self.old(), []
        es = self.gather(cfg(), self.release({"alpha.cor": make_cor("alpha", "0.2.0")}))
        out = os.path.join(self.tmp, "out")
        P.run(cfg(), es, out, {"REGISTRY_SSH_KEY": open(k).read()}, dry=True, say=said.append, current={"alpha": old}.get)
        text = open(os.path.join(out, "cores", "alpha.toml")).read()
        d, errs = P.entrymod.validate(text, "cores/alpha.toml")
        self.assertEqual(errs, [])
        self.assertEqual((d["t50"]["version"], d["t100"]["version"]), ("0.2.0", "0.1.0"))
        self.assertEqual(text[text.index("[t100]"):], old[old.index("[t100]"):])
        self.assertTrue(any("no file for t100" in s and "stays" in s for s in said), said)
        sig, pub = open(os.path.join(out, "cores", "alpha.toml.sig")).read(), open(k + ".pub").read().strip()
        self.assertTrue(sigverify.verify(text.encode(), sig, "alice", pub))
        self.assertFalse(sigverify.verify(text.replace('version = "0.1.0"', 'version = "0.1.1"').encode(), sig, "alice", pub))
        print("PASS T53: a release with one part keeps the other part's table byte for byte, and the one signature covers both tables")

    def test_both_parts_replace_both_and_a_new_entry_has_nothing_to_keep(self):
        es = self.gather(cfg(), self.release({"alpha.cor": make_cor("alpha", "0.2.0"), "alpha_100T.cor": make_cor("alpha", "0.2.0", "t100")}))
        self.assertEqual(P.kept_parts(es, {"alpha": self.old()}.get, quiet), [])
        self.assertEqual(P.kept_parts(es, lambda cid: None, quiet), [])

    def test_an_unreadable_entry_stops_and_the_sender_reads_it_over_its_api(self):
        es = self.gather(cfg(), self.release({"alpha.cor": make_cor("alpha", "0.2.0")}))
        with self.assertRaises(SystemExit) as c:
            P.kept_parts(es, lambda cid: "x = [", quiet)
        self.assertIn("its other part would be lost", str(c.exception))
        old = self.old()

        class Reg(FakeGh):
            def call(self, method, path, body=None):
                if (method, path) == ("GET", "repos/reg/r/contents/cores/alpha.toml"):
                    self.calls.append((method, path, body))
                    return {"content": base64.b64encode(old.encode()).decode()}
                return FakeGh.call(self, method, path, body)
        gh = Reg()
        P.run(cfg(), es, os.path.join(self.tmp, "o"), {"REGISTRY_TOKEN": "tok"}, say=quiet, pause=0, gh=lambda b, t: gh)
        put = [b for m, p, b in gh.calls if m == "PUT" and p.endswith("cores/alpha.toml")][0]
        self.assertIn("[t100]", base64.b64decode(put["content"]).decode())
        self.assertIn("kept from the registry: `alpha` [t100] 0.1.0", [b for m, p, b in gh.calls if m == "POST" and p.endswith("/pulls")][0]["body"])


class Plan(Base):
    def entries(self, n):
        base = {"kind": "core", "part": "t50", "id": "x", "file": "x.cor"}
        return [dict(base, id="c%02d" % i) for i in range(n)]

    def test_bundles_of_ten_and_the_host_alone(self):
        es = self.entries(23) + [{"kind": "host", "id": "host-mc", "part": "t50"}]
        steps = P.plan(es, "token", "key")
        self.assertEqual([(s["name"], len(s["ids"]), s["kind"], s["signed"]) for s in steps],
                         [("cores-1", 10, "core", True), ("cores-2", 10, "core", True), ("cores-3", 3, "core", True), ("host-mc", 1, "host", False)])

    def test_without_key_or_sender(self):
        es = self.entries(2)
        self.assertEqual([(s["signed"], s["pull_request"]) for s in P.plan(es, "token", "")], [(False, True)])
        self.assertEqual([(s["signed"], s["pull_request"]) for s in P.plan(es, "", "key")], [(True, False)])


class Send(Base):
    def run_it(self, env, entries=None, dry=False, files=None, c=None, **kw):
        c = c or cfg()
        es = entries or self.gather(c, self.release(files))
        out = os.path.join(self.tmp, "out%d" % len(os.listdir(self.tmp)))
        return P.run(c, es, out, env, dry=dry, say=quiet, pause=0, **kw), out, es

    @needs_ssh
    def test_core_entries_are_signed_and_a_host_entry_never(self):
        k = self.key()
        files = dict(self.files, **{"host.txu": make_txu(full_bit(0x0362C093), "0.3.3")})
        c = cfg(host_id="host-mc", host_name="H")
        es = self.gather(c, self.release(files))
        only, out, _ = self.run_it({"REGISTRY_SSH_KEY": open(k).read()}, entries=es, dry=True, c=c)
        self.assertTrue(only)
        self.assertEqual(sorted(os.listdir(os.path.join(out, "cores"))),
                         ["alpha.toml", "alpha.toml.sig", "beta.toml", "beta.toml.sig", "gamma.toml", "gamma.toml.sig", "host-mc.toml"])
        entry = open(os.path.join(out, "cores", "alpha.toml"), "rb").read()
        sig = open(os.path.join(out, "cores", "alpha.toml.sig")).read()
        pub = open(k + ".pub").read().strip()
        self.assertTrue(sigverify.verify(entry, sig, "alice", pub))
        self.assertFalse(sigverify.verify(entry, sig, "alice", pub, namespace="another"))
        self.assertFalse(sigverify.verify(entry + b"x", sig, "alice", pub))
        self.assertEqual(P.NAMESPACE, "trx64u-mc-registry")

    def test_without_a_key_the_files_are_unsigned(self):
        only, out, _ = self.run_it({}, dry=True)
        self.assertEqual(sorted(os.listdir(os.path.join(out, "cores"))), ["alpha.toml", "beta.toml", "gamma.toml"])

    def test_no_sender_gives_files_only_and_no_call(self):
        class NoGh:
            def __init__(self, *a):
                raise AssertionError("no API object may be made")
        only, out, _ = self.run_it({}, gh=NoGh)
        self.assertTrue(only)
        self.assertTrue(os.path.isfile(os.path.join(out, "cores", "alpha.toml")))

    @needs_ssl
    def appkeys(self):
        pem, pub = os.path.join(self.tmp, "app.pem"), os.path.join(self.tmp, "app.pub")
        subprocess.run(["openssl", "genrsa", "-out", pem, "2048"], check=True, capture_output=True)
        subprocess.run(["openssl", "rsa", "-in", pem, "-pubout", "-out", pub], check=True, capture_output=True)
        return pem, pub

    @needs_ssl
    def test_the_app_jwt_is_verified_by_openssl_with_the_public_key(self):
        pem, pub = self.appkeys()
        jwt = P.app_jwt("6219890", open(pem).read(), now=1000)
        head, body, sig = jwt.split(".")
        pad = lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
        self.assertEqual(json.loads(pad(head)), {"alg": "RS256", "typ": "JWT"})
        self.assertEqual(json.loads(pad(body)), {"iat": 940, "exp": 1540, "iss": "6219890"})
        sigf = os.path.join(self.tmp, "jwt.sig")
        open(sigf, "wb").write(pad(sig))
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pub, "-signature", sigf], input=("%s.%s" % (head, body)).encode(), capture_output=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pub, "-signature", sigf], input=b"other", capture_output=True)
        self.assertNotEqual(r.returncode, 0)

    @needs_ssl
    def test_the_installation_token_is_asked_for_the_registry_alone(self):
        pem, _ = self.appkeys()
        calls = []

        class AppGh:
            def __init__(self, base, token):
                self.token = token

            def call(self, method, path, body=None):
                calls.append((method, path, body, self.token))
                if path == "repos/trx64-mc/registry/installation":
                    return {"id": 42, "app_slug": "trx64-mc-publisher"}
                if path == "app":
                    return {"slug": "trx64-mc-publisher"}
                if path == "app/installations/42/access_tokens":
                    return {"token": "ghs_test"}
                return None

        tok, actor = P.app_token("https://api", "trx64-mc/registry", "6219890", open(pem).read(), gh=AppGh)
        self.assertEqual((tok, actor), ("ghs_test", "trx64-mc-publisher[bot]"))
        post = [c for c in calls if c[0] == "POST"][0]
        self.assertEqual((post[1], post[2]), ("app/installations/42/access_tokens", {"repositories": ["registry"], "permissions": {"contents": "write", "pull_requests": "write"}}))
        self.assertTrue(post[3].count(".") == 2)

    @needs_ssl
    def test_the_app_not_installed_stops(self):
        pem, _ = self.appkeys()

        class NoInst:
            def __init__(self, *a):
                pass

            def call(self, *a):
                return None
        with self.assertRaises(SystemExit) as c:
            P.app_token("https://api", "reg/r", "1", open(pem).read(), gh=NoInst)
        self.assertIn("not installed", str(c.exception))

    @needs_ssl
    def test_with_the_app_the_pull_request_is_in_the_registry_and_no_fork_is_called(self):
        pem, _ = self.appkeys()
        made = []

        class AppRun(FakeGh):
            def __init__(self, base, token):
                FakeGh.__init__(self)
                made.append(self)
                self.token = token

            def call(self, method, path, body=None):
                if path == "repos/reg/r/installation":
                    return {"id": 42, "app_slug": "pub"}
                if path == "app":
                    return {"slug": "pub"}
                if path.startswith("app/installations/"):
                    return {"token": "ghs"}
                return FakeGh.call(self, method, path, body)

        env = {"REGISTRY_APP_ID": "1", "REGISTRY_APP_KEY": open(pem).read(), "REGISTRY_TOKEN": "ignored"}
        only, out, es = self.run_it(env, gh=AppRun)
        self.assertFalse(only)
        main = made[-1]
        paths = [c[1] for c in main.calls]
        self.assertFalse([p for p in paths if "/forks" in p or "merge-upstream" in p or p.startswith("repos/me/")], paths)
        pr = [c for c in main.calls if c[0] == "POST" and c[1] == "repos/reg/r/pulls"][0][2]
        self.assertEqual(pr["head"], "entry-v1.0.0-cores-1")
        self.assertEqual(main.token, "ghs")
        self.assertIn("repos/reg/r/pulls?head=reg:entry-v1.0.0-cores-1&state=open", paths)
        self.assertTrue([c for c in main.calls if c[0] == "PUT" and c[1] == "repos/reg/r/contents/cores/alpha.toml"])

    def test_the_fork_path_with_the_token(self):
        made = []

        def make(base, token):
            g = FakeGh(fork_exists=False)
            made.append((g, token))
            return g
        only, out, _ = self.run_it({"REGISTRY_TOKEN": "tok"}, gh=make)
        self.assertFalse(only)
        g, token = made[0]
        self.assertEqual(token, "tok")
        paths = [(c[0], c[1]) for c in g.calls]
        self.assertIn(("POST", "repos/reg/r/forks"), paths)
        self.assertIn(("POST", "repos/me/r/merge-upstream"), paths)
        self.assertTrue([p for p in paths if p == ("PUT", "repos/me/r/contents/cores/alpha.toml")])
        pr = [c for c in g.calls if c[0] == "POST" and c[1] == "repos/reg/r/pulls"][0][2]
        self.assertEqual(pr["head"], "me:entry-v1.0.0-cores-1")

    def test_a_fork_sync_refused_for_the_workflow_scope_goes_on_from_the_registrys_head(self):
        # registry #26: merge-upstream refused because the registry changed a workflow and the token has public_repo only
        class NoWorkflowScope(FakeGh):
            def call(self, method, path, body=None):
                if path.endswith("/merge-upstream"):
                    self.calls.append((method, path, body))
                    P.die("POST %s: HTTP 422 Upstream commits contain workflow changes, which require the `workflow` scope" % path)
                if path.startswith("repos/me/r/git/ref/heads/main"):
                    return {"object": {"sha": "old"}}   # the fork's main stayed behind
                return FakeGh.call(self, method, path, body)
        made = []
        only, _, _ = self.run_it({"REGISTRY_TOKEN": "tok"}, gh=lambda b, t: made.append(NoWorkflowScope()) or made[-1])
        self.assertFalse(only)
        g = made[0]
        self.assertIn(("POST", "repos/me/r/merge-upstream"), [(c[0], c[1]) for c in g.calls])
        ref = [c for c in g.calls if c[0] == "POST" and c[1] == "repos/me/r/git/refs"][0][2]
        self.assertEqual(ref["sha"], "abc")   # the registry's head, not the fork's "old"
        self.assertTrue([c for c in g.calls if c[0] == "POST" and c[1] == "repos/reg/r/pulls"])

    def test_a_branch_refused_for_the_workflow_scope_names_the_scope(self):
        class NoWorkflowScope(FakeGh):
            def call(self, method, path, body=None):
                if path.endswith("/merge-upstream") or path == "repos/me/r/git/refs":
                    P.die("POST %s: HTTP 422 refusing to allow a Personal Access Token to create or update workflow without `workflow` scope" % path)
                return FakeGh.call(self, method, path, body)
        with self.assertRaises(SystemExit) as c:
            self.run_it({"REGISTRY_TOKEN": "tok"}, gh=lambda b, t: NoWorkflowScope())
        self.assertIn("needs a token with the scope `workflow`", str(c.exception))

    def test_another_refusal_of_the_fork_sync_still_stops(self):
        class Refused(FakeGh):
            def call(self, method, path, body=None):
                if path.endswith("/merge-upstream"):
                    P.die("POST %s: HTTP 409 merge conflict" % path)
                return FakeGh.call(self, method, path, body)
        with self.assertRaises(SystemExit) as c:
            self.run_it({"REGISTRY_TOKEN": "tok"}, gh=lambda b, t: Refused())
        self.assertIn("merge conflict", str(c.exception))

    def test_a_login_with_workflow_in_its_name_does_not_hide_another_refusal(self):
        class Refused(FakeGh):
            def call(self, method, path, body=None):
                if path.endswith("/merge-upstream"):
                    P.die("POST repos/myworkflow/r/merge-upstream: HTTP 409 merge conflict")
                return FakeGh.call(self, method, path, body)
        with self.assertRaises(SystemExit) as c:
            self.run_it({"REGISTRY_TOKEN": "tok"}, gh=lambda b, t: Refused())
        self.assertIn("merge conflict", str(c.exception))

    def test_a_token_of_another_login_than_the_maintainer_opens_nothing(self):
        with self.assertRaises(SystemExit) as c:
            self.run_it({"REGISTRY_TOKEN": "tok"}, gh=lambda b, t: FakeGh(), c=cfg(maintainer="someoneelse"))
        self.assertIn("no pull request is opened", str(c.exception))

    def test_dry_run_opens_nothing_even_with_a_token(self):
        only, _, _ = self.run_it({"REGISTRY_TOKEN": "tok"}, dry=True, gh=lambda b, t: self.fail("no API"))
        self.assertTrue(only)

    def pr_files(self, name="alpha.toml"):
        p = os.path.join(self.tmp, name)
        open(p, "w").write("x")
        return [("cores/" + name, p)]

    def test_an_open_pull_request_is_reused(self):
        api = FakeGh(open_pr=True)
        P.pull_request(api, "reg/r", "me", "entry-x", "t", "b", self.pr_files(), pause=0)
        self.assertFalse([c for c in api.calls if c[0] == "POST" and c[1].endswith("/pulls")])
        self.assertTrue([c for c in api.calls if c[0] == "PATCH" and c[1].endswith("/pulls/7")])

    def test_a_rerun_after_the_merge_opens_nothing_and_stays_green(self):
        class Merged(FakeGh):
            def call(self, method, path, body=None):
                if method == "POST" and path.endswith("/pulls"):
                    P.die("POST %s: HTTP 422 {\"errors\":[{\"message\":\"No commits between main and entry-x\"}]}" % path)
                return FakeGh.call(self, method, path, body)
        self.assertIsNone(P.pull_request(Merged(), "reg/r", "bot", "entry-x", "t", "b", self.pr_files(), pause=0, direct=True))

    def test_another_error_of_the_pull_request_call_is_not_swallowed(self):
        class Boom(FakeGh):
            def call(self, method, path, body=None):
                if method == "POST" and path.endswith("/pulls"):
                    P.die("POST: HTTP 500")
                return FakeGh.call(self, method, path, body)
        with self.assertRaises(SystemExit):
            P.pull_request(Boom(), "reg/r", "me", "entry-x", "t", "b", self.pr_files(), pause=0)

    def test_a_failed_bundle_does_not_stop_the_others_but_the_run_ends_red(self):
        files = {"c%02d.cor" % i: make_cor("c%02d" % i, "1.0.0") for i in range(12)}

        class FirstFails(FakeGh):
            def call(self, method, path, body=None):
                if method == "POST" and path.endswith("/pulls") and body["head"].endswith("cores-1"):
                    P.die("POST %s: HTTP 500" % path)
                return FakeGh.call(self, method, path, body)
        made = []

        def make(base, token):
            made.append(FirstFails())
            return made[0]
        with self.assertRaises(SystemExit) as c:
            self.run_it({"REGISTRY_TOKEN": "tok"}, files=files, gh=make)
        self.assertIn("1 of 2 pull requests failed", str(c.exception))
        self.assertIn("cores-1", str(c.exception))
        opened = [c[2]["head"] for c in made[0].calls if c[0] == "POST" and c[1] == "repos/reg/r/pulls"]
        self.assertEqual(opened, ["me:entry-v1.0.0-cores-2"])      # cores-1 was attempted and failed, cores-2 went on

    def test_the_registry_api_retries_a_dropped_connection_and_then_stops_with_a_message(self):
        import urllib.error
        import urllib.request
        n = []

        def boom(req, timeout=0):
            n.append(1)
            raise urllib.error.URLError("reset")
        real = urllib.request.urlopen
        urllib.request.urlopen = boom
        os.environ["FETCH_RETRY_WAIT"] = "0"
        self.addCleanup(setattr, urllib.request, "urlopen", real)
        self.addCleanup(os.environ.pop, "FETCH_RETRY_WAIT", None)
        with self.assertRaises(SystemExit) as c:
            P.Gh("https://api", "t").call("GET", "user")
        self.assertEqual(len(n), P.Gh.TRIES)
        self.assertIn("reset", str(c.exception))

    def test_a_bundle_that_raises_any_error_is_listed_and_the_others_go_on(self):
        files = {"c%02d.cor" % i: make_cor("c%02d" % i, "1.0.0") for i in range(12)}

        class Crash(FakeGh):
            def call(self, method, path, body=None):
                if method == "GET" and path == "repos/reg/r" and not getattr(self, "hit", False):
                    self.hit = True
                    raise KeyError("boom")
                return FakeGh.call(self, method, path, body)
        made = []

        def make(base, token):
            made.append(Crash())
            return made[0]
        with self.assertRaises(SystemExit) as c:
            self.run_it({"REGISTRY_TOKEN": "tok"}, files=files, gh=make)
        self.assertIn("1 of 2 pull requests failed", str(c.exception))
        self.assertEqual(len([x for x in made[0].calls if x[0] == "POST" and x[1] == "repos/reg/r/pulls"]), 1)

    def test_the_host_entry_is_maintained_whatever_the_cores_are(self):
        files = dict(self.files, **{"host.txu": make_txu(full_bit(0x0362C093), "0.3.3")})
        es = self.gather(cfg(host_id="host-mc", host_name="H"), self.release(files))
        self.assertEqual({e["id"]: e["state"] for e in es}, {"alpha": "experimental", "beta": "experimental", "gamma": "experimental", "host-mc": "maintained"})

    def test_the_branch_name_of_several_releases(self):
        self.assertEqual(P.label_of(["a-v1", "b-v2"]), "a-v1_b-v2")
        long = ["t%040d" % i for i in range(3)]
        self.assertLessEqual(len(P.label_of(long)), 80)

    def test_main_reads_its_settings_from_the_environment(self):
        api_calls = []
        env = {"PE_RELEASE": TAG, "PE_RELEASE_REPOSITORY": BUILDS, "PE_PROJECT": "alice/proj", "PE_MAINTAINER": "me", "REGISTRY": "reg/r",
               "PE_DRY_RUN": "true", "OUT_DIR": os.path.join(self.tmp, "o")}
        fake = self.release()
        real = P.Api
        P.Api = lambda *a: fake
        self.addCleanup(setattr, P, "Api", real)
        self.assertEqual(P.main(env), 0)
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "o", "cores", "alpha.toml")))
        for k in ("PE_RELEASE", "REGISTRY"):
            with self.assertRaises(SystemExit):
                P.main({kk: v for kk, v in env.items() if kk != k})


class LocalFiles(Base):
    """T321 S3: PE_COR_DIR, the .cor files a build made before its tag, through the checks of step 2 as a dry run; no release is read."""

    def cor_dir(self, files):
        d = os.path.join(self.tmp, "cor-in-%d" % len(os.listdir(self.tmp)))
        for i, (n, b) in enumerate(sorted(files.items())):
            os.makedirs(os.path.join(d, "deliver-%d" % i), exist_ok=True)
            with open(os.path.join(d, "deliver-%d" % i, n), "wb") as f:
                f.write(b)
        return d

    def env(self, d, **kw):
        e = {"PE_COR_DIR": d, "PE_RELEASE_REPOSITORY": BUILDS, "PE_PROJECT": "alice/proj", "PE_MAINTAINER": "me", "REGISTRY": "reg/r",
             "REGISTRY_TOKEN": "t", "OUT_DIR": os.path.join(self.tmp, "o")}
        e.update(kw)
        return e

    def no_api(self):
        class NoApi:
            def __init__(self, *a):
                raise AssertionError("PE_COR_DIR reads no release")
        real = P.Api
        P.Api = NoApi
        self.addCleanup(setattr, P, "Api", real)

    def test_a_build_s_cor_files_pass_as_a_dry_run_without_a_release(self):
        d = self.cor_dir({"alpha.cor": make_cor("alpha", "0.1.0-dev+1a2b3c4d"), "gamma.cor": make_cor("gamma", "0.0.1", "t100")})
        self.no_api()
        self.assertEqual(P.main(self.env(d)), 0)         # a token is set, yet nothing is opened: the files are a dry run
        text = open(os.path.join(self.tmp, "o", "cores", "alpha.toml")).read()
        self.assertIn('version = "0.1.0-dev+1a2b3c4d"', text)
        self.assertIn("/releases/download/%s/alpha.cor" % P.LOCAL_TAG, text)
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "o", "cores", "gamma.toml")))
        print("PASS T321 S3: PE_COR_DIR checks the .cor files of a build (any depth) as step 2 does, reads no release, opens nothing")

    def test_a_cor_the_registry_refuses_makes_the_run_red(self):
        b = bytearray(make_cor("alpha", "0.1.0"))
        b[-5] ^= 0xFF
        d = self.cor_dir({"alpha.cor": bytes(b)})
        self.no_api()
        with self.assertRaises(SystemExit) as c:
            P.main(self.env(d))
        self.assertIn("alpha.cor fails the registry's .cor check", str(c.exception))
        with self.assertRaises(SystemExit) as c:
            P.main(self.env(self.cor_dir({"beta.cor": make_cor("beta", "1.0")})))
        self.assertIn("not SemVer", str(c.exception))
        print("PASS T321 S3: a .cor the registry's check refuses (damaged, version not SemVer) makes the PE_COR_DIR run red with the finding")

    def test_no_cor_or_a_host_id_is_refused(self):
        os.makedirs(os.path.join(self.tmp, "empty"))
        with self.assertRaises(SystemExit) as c:
            P.main(self.env(os.path.join(self.tmp, "empty")))
        self.assertIn("holds no .cor", str(c.exception))
        with self.assertRaises(SystemExit) as c:
            P.main(self.env(self.cor_dir({"alpha.cor": make_cor("alpha", "0.1.0")}), PE_HOST_ID="host-x", PE_HOST_NAME="X"))
        self.assertIn("host entry needs its release", str(c.exception))


class Stages(Base):
    """T321 S1: the two jobs of publish-entry.yml. check runs the SDK's code and writes entries.json, holding no secret; send runs none of the SDK's
    code, compares every entry with the file it names and this call's inputs, then sends."""

    def env(self, stage, **kw):
        e = {"PE_STAGE": stage, "PE_RELEASE": TAG, "PE_RELEASE_REPOSITORY": BUILDS, "PE_PROJECT": "alice/proj", "PE_MAINTAINER": "me", "REGISTRY": "reg/r",
             "PE_MAINTAINED": "beta", "PE_DRY_RUN": "true", "OUT_DIR": os.path.join(self.tmp, "out-" + stage), "GITHUB_OUTPUT": os.path.join(self.tmp, "gho-" + stage)}
        e.update(kw)
        return e

    def api(self, fake):
        real = P.Api
        P.Api = lambda *a: fake
        self.addCleanup(setattr, P, "Api", real)

    def check(self, **kw):
        self.assertEqual(P.main(self.env("check", **kw)), 0)
        with open(os.path.join(self.tmp, "gho-check")) as f:
            d = dict(line.rstrip("\n").split("=", 1) for line in f)["entries-dir"]
        return os.path.join(d, "entries.json")

    def send(self, entries, **kw):
        with mock.patch.dict(sdktools._loaded), mock.patch.object(sdktools, "_spawn", side_effect=AssertionError("the job send ran SDK code")):
            return P.main(self.env("send", PE_ENTRIES=entries, **kw))

    def edit(self, path, fn):
        with open(path) as f:
            d = json.load(f)
        fn(d)
        out = path + ".%d" % len(os.listdir(os.path.dirname(path)))
        with open(out, "w") as f:
            json.dump(d, f)
        return out

    def test_check_writes_the_checked_entries_and_holds_no_secret(self):
        self.api(self.release())
        path = self.check()
        with open(path) as f:
            d = json.load(f)
        self.assertEqual((d["format"], d["release_repository"], d["tags"]), (1, BUILDS, [TAG]))
        self.assertEqual(sorted((e["id"], e["state"], e["part"]) for e in d["entries"]), [("alpha", "experimental", "t50"), ("beta", "maintained", "t50"), ("gamma", "experimental", "t100")])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "out-check", "cores")))       # no entry file, no signature in the job check
        for k in P.SECRETS:
            with self.assertRaises(SystemExit) as c:
                P.main(self.env("check", **{k: "x"}))
            self.assertIn("holds no secret", str(c.exception))
        print("PASS T321 S1: publish-entry's job check writes entries.json (the checked entries) and refuses to run with a REGISTRY_* secret")

    def test_send_compares_every_entry_with_its_file_and_runs_no_sdk_code(self):
        self.api(self.release())
        path = self.check()
        self.assertEqual(self.send(path), 0)
        with open(os.path.join(self.tmp, "out-send", "cores", "beta.toml")) as f:
            text = f.read()
        self.assertIn('state = "maintained"', text)
        self.assertIn("sha256 = \"%s\"" % sha(self.files["beta.cor"]), text)
        bad = {"size": lambda d: d["entries"][0].update(size=d["entries"][0]["size"] + 1),
               "sha256": lambda d: d["entries"][0].update(sha256="0" * 64),
               "url": lambda d: d["entries"][0].update(url=d["entries"][0]["url"].replace(BUILDS, "evil/builds")),
               "maintainer": lambda d: d["entries"][0].update(maintainer="mallory"),
               "state": lambda d: d["entries"][0].update(state="maintained" if d["entries"][0]["state"] == "experimental" else "experimental")}
        for k, fn in bad.items():
            with self.assertRaises(SystemExit, msg=k) as c:
                self.send(self.edit(path, fn))
            self.assertIn("differs from the file and this call's inputs in %s" % k, str(c.exception))
        refused = {"which this call's files do not hold": lambda d: d["entries"][0].update(file="delta.cor"),
                   "this call is of": lambda d: d.update(tags=["v9"]),
                   "not of the shape": lambda d: d["entries"][0].update(size="1"),
                   "a checked entry of the kind": lambda d: d["entries"][0].update(kind="host")}
        for why, fn in refused.items():
            with self.assertRaises(SystemExit, msg=why) as c:
                self.send(self.edit(path, fn))
            self.assertIn(why, str(c.exception))
        with self.assertRaises(SystemExit) as c:
            self.send(path, PE_SKIP="beta")
        self.assertIn("a checked entry of the kind core", str(c.exception))
        print("PASS T321 S1: the job send runs no SDK code, compares url, size, sha256, maintainer and state of every entry with the release's file and the call's "
              "inputs, and refuses a changed entry, a file the release lacks, another tag, a wrong shape, a skipped id")

    def test_s5_send_derives_listed_again_from_the_input(self):
        self.api(self.release())
        path = self.check(PE_LISTED="alpha=hidden")
        self.assertEqual(self.send(path, PE_LISTED="alpha=hidden"), 0)
        with open(os.path.join(self.tmp, "out-send", "cores", "alpha.toml")) as f:
            self.assertIn('listed = "hidden"', f.read())
        for inp in ("", "alpha=test"):
            with self.assertRaises(SystemExit) as c:
                self.send(path, PE_LISTED=inp)
            self.assertIn("differs from the file and this call's inputs in listed", str(c.exception))
        with self.assertRaises(SystemExit) as c:
            self.send(self.edit(path, lambda d: d["entries"][0].update(listed="test")), PE_LISTED="alpha=hidden")
        self.assertIn("in listed", str(c.exception))
        print("PASS T239.4.6 S5: the job send derives listed again from the input and stops on a differing checked entry")

    def test_send_with_a_builds_cor_files(self):
        d = os.path.join(self.tmp, "cor-in")
        os.makedirs(os.path.join(d, "deliver-a"))
        with open(os.path.join(d, "deliver-a", "alpha.cor"), "wb") as f:
            f.write(self.files["alpha.cor"])
        self.api(None)
        path = self.check(PE_COR_DIR=d, PE_RELEASE="")
        self.assertEqual(self.send(path, PE_COR_DIR=d, PE_RELEASE=""), 0)
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "out-send", "cores", "alpha.toml")))
        with open(os.path.join(d, "deliver-a", "alpha.cor"), "ab") as f:
            f.write(b"x")
        with self.assertRaises(SystemExit) as c:
            self.send(path, PE_COR_DIR=d, PE_RELEASE="")
        self.assertIn("in sha256, size", str(c.exception))
        print("PASS T321 S1, S3: with cor-artifact the job send compares the entries with the build's .cor files")


class NoSecretInArgv(unittest.TestCase):
    def test_keys_go_through_0600_files(self):
        calls = []
        real = subprocess.run

        def spy(args, **kw):
            calls.append(args)
            return real(args, **kw)
        subprocess.run = spy
        try:
            if HAVE_SSL:
                pem = subprocess.check_output(["openssl", "genrsa", "2048"], stderr=subprocess.DEVNULL).decode()
                P.app_jwt("1", pem)
        finally:
            subprocess.run = real
        for a in calls:
            self.assertNotIn("BEGIN", " ".join(a))


if __name__ == "__main__":
    unittest.main()
