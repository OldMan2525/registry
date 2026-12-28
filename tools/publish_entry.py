#!/usr/bin/env python3
"""publish-entry (T239.4.5 D13): a core repository's released files become registry entries and pull requests. Run by .github/workflows/publish-entry.yml;
every setting comes from the environment (the workflow passes the caller's inputs there, never into the command line).

  PE_RELEASE             tags of published releases, space separated (required)
  PE_RELEASE_REPOSITORY  owner/name that holds those releases (required)
  PE_PROJECT             owner/name, the entries' `repository` (required)
  PE_MAINTAINER          the entries' `maintainer` (required)
  PE_SKIP                core ids to leave out; PE_MAINTAINED: ids whose state is maintained, every other is experimental
  PE_LISTED              pairs <id>=<hidden|test|stable>, space separated; an id not named is stable (T239.4.6)
  PE_HOST_ID, PE_HOST_NAME   set: a .txu of a release gives one entry of the kind host with that id (it starts host-) and name
  PE_PATCH_ID            set: the .txp of a release (an app patch on a maker's firmware, T379) gives one entry of the kind patch with that id. The name and version come
                         from its manifest, the firmware from the bitstreams it names (firmware.json's list of known firmware on the registry's default branch)
  PE_DRY_RUN             "true": write the files, open nothing
  PE_COR_DIR             instead of a release: a folder of .cor files a build made (any depth), before its tag (T321 S3). Step 1 is left out, step 2 runs
                         on these files (PE_RELEASE, optional here, names the tag of the entries' url, else "unreleased"), the run is a dry run; no .txu
  REGISTRY               owner/name of the registry (the called workflow's own repository)
  REGISTRY_APP_ID + REGISTRY_APP_KEY   the GitHub App: installation token for the registry alone, branch in the registry, author <slug>[bot]. Wins over REGISTRY_TOKEN
  REGISTRY_TOKEN         classic token with public_repo and workflow: branch in the maintainer's fork; its login must be PE_MAINTAINER
  REGISTRY_SSH_KEY       private key; core entries are signed (ssh-keygen -Y sign -n trx64u-mc-registry), a host entry never
  GH_TOKEN               optional, reads of the releases API only
  OUT_DIR                where the files go when no pull request is opened (default ./registry-out); with PE_STAGE=check: where entries.json goes
                         (a new folder below it, default ./registry-checked)
  PE_STAGE               "check", "send" or empty (T321 S1): the two jobs of publish-entry.yml, or both in one process (the tests, a local run)
  PE_ENTRIES             with PE_STAGE=send: the entries.json the job check wrote
  REGISTRY_API, RELEASES_API   API bases (tests)

The .cor check takes cor_pack.py, descrec.py, libtab.py and gateware/host.toml from the newest SDK release (tools/sdktools.py, T321 S1), so a caller's pinned
commit of this workflow no longer freezes them; txu_pack.py and trx_pkg.py (the SDK does not carry them) are in tools/vendor. The workflow runs this file
twice, on two runners (T321 S1, the coordinator's decision of 2026-12-17):
  PE_STAGE=check   steps 1 and 2, on a runner that holds no secret (the job's read-only GITHUB_TOKEN only; a REGISTRY_* secret set here stops the run).
                   The SDK's code runs in a child process (tools/sdkchild.py); the entries go to entries.json, the workflow uploads it as an artifact.
  PE_STAGE=send    steps 3 and 4 with the secrets, on a fresh runner that runs none of the SDK's code (sdktools.forbid): it downloads the release's
                   files again (step 1's checks, registry code), compares every entry of entries.json with the file it names and with this call's
                   inputs (url, size, sha256, tag, file, maintainer, repository, state, listed), runs the entry rules again, then signs and opens the pull requests.
With PE_COR_DIR the job send compares the entries with the .cor files of that folder instead of a release's. ssh-keygen and openssl are looked up on
PATH before any child runs.

1. Every release must be a published full release (not a draft, not a pre-release) and hold SHA256SUMS. Each .cor (and each .txu when PE_HOST_ID is set) is downloaded and compared with GitHub's
   digest and with its line of SHA256SUMS; every other asset is ignored. Nothing is added to a release or changed in it.
2. The entries come from the files: the .cor manifest gives id, name, version, IDCODE; the part is t50 or t100 from the IDCODE; url, size and sha256 from the asset. Each
   .cor passes the registry's own .cor check (tools/corcheck.py: manifest against the bitstream's IDCODE, id, version, part), its hooks check and tools/entry.py and
   tools/urlrule.py, so no pull request is opened that the registry's checks would refuse. No entry (a log line each) for a skipped id or a manifest without id or idcode. A .cor version that is not SemVer is an error. No entry at all: red.
   One id with two files, one per part (`<id>.cor` and `<id>_100T.cor`, the two .txu of a host), gives one entry with [t50] and [t100]. A release that brings
   one part only keeps the other part's table as the registry's entry has it now (kept_parts), so an update never takes a core away from the other board.
3. Pull requests: the core ids in bundles of at most 10, each host entry alone; branch entry-<release>-<bundle>; an open pull request of the head is reused; a re-run after
   the merge opens nothing; a failed bundle does not stop the others and the run ends red with the list.
4. Without app and token the files are written to OUT_DIR and the run is green with a ::warning::.
"""
import base64
import glob
import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import corcheck  # noqa: E402
import corhooks  # noqa: E402
import entry as entrymod  # noqa: E402
import filerule  # noqa: E402
import firmware  # noqa: E402
import hookscheck  # noqa: E402
import patchver  # noqa: E402
import sdktools  # noqa: E402
import txpcheck  # noqa: E402
import txucheck  # noqa: E402
import urlrule  # noqa: E402
from common import LISTED, MAX_ENTRIES_PER_PR, PARTS, SIG_NAMESPACE, part_of_idcode, safe  # noqa: E402

NAMESPACE = SIG_NAMESPACE
MAX_FILE = 64 * 1024 * 1024
PAUSE = 1.0                  # seconds between write calls (GitHub's secondary rate limit)
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~-]{0,199}")
LOCAL_TAG = "unreleased"     # the tag of the entries' url when PE_COR_DIR gives the files and PE_RELEASE no tag


def die(msg):
    raise SystemExit("publish_entry: " + msg)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------- the release, read-only

class FetchError(Exception):
    pass


class _Transient(Exception):
    pass


class Api:
    """The releases API and the asset downloads, GET only (a public asset address is fetched without any credential)."""
    TRIES = 6

    def __init__(self, base, repo, token=""):
        self.base, self.repo, self.token = base.rstrip("/"), repo, token

    @staticmethod
    def _retry(what, fn):
        wait = float(os.environ.get("FETCH_RETRY_WAIT", "5"))
        last = None
        for i in range(Api.TRIES):
            try:
                return fn()
            except _Transient as e:
                last = str(e)
            if i + 1 < Api.TRIES:
                w = min(60.0, wait * (2 ** i))
                print("publish_entry: %s: %s; try %d of %d in %.0f s" % (what, last, i + 2, Api.TRIES, w), file=sys.stderr, flush=True)
                time.sleep(w)
        raise FetchError("%s: %s (%d tries)" % (what, last, Api.TRIES))

    @staticmethod
    def _urlopen(url, headers):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise
            if e.code >= 500 or e.code == 429:
                raise _Transient("HTTP %d" % e.code)
            raise FetchError("%s: HTTP %d" % (url.split("?")[0], e.code))
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            raise _Transient(str(e) or type(e).__name__)

    def release(self, tag):
        hdr = {"Accept": "application/vnd.github+json", "User-Agent": "trx64-registry"}
        if self.token:
            hdr["Authorization"] = "Bearer " + self.token
        url = "%s/repos/%s/releases/tags/%s" % (self.base, self.repo, urllib.parse.quote(tag, safe=""))

        def get():
            with self._urlopen(url, hdr) as r:
                try:
                    return json.load(r)
                except (OSError, http.client.HTTPException, ValueError) as e:
                    raise _Transient("release %s: %s" % (tag, e))
        try:
            return self._retry(url, get)
        except urllib.error.HTTPError:
            raise FetchError("no published release %s in %s" % (tag, self.repo))

    def download(self, url, dest, limit=MAX_FILE):
        def get():
            h, n = hashlib.sha256(), 0
            with self._urlopen(url, {"User-Agent": "trx64-registry"}) as r, open(dest, "wb") as f:
                while True:
                    try:
                        b = r.read(1 << 20)
                    except (OSError, http.client.HTTPException) as e:
                        raise _Transient("%s after %d bytes" % (e, n))
                    if not b:
                        break
                    n += len(b)
                    if n > limit:
                        raise FetchError("%s is larger than %d MiB" % (url.rsplit("/", 1)[-1], limit >> 20))
                    h.update(b)
                    f.write(b)
                want = r.headers.get("Content-Length")
                if want and want.isdigit() and int(want) != n:
                    raise _Transient("%d of %s bytes" % (n, want))
            return h.hexdigest()
        return self._retry(url.split("?")[0], get)


def sums_of(d):
    p = os.path.join(d, "SHA256SUMS")
    if not os.path.isfile(p):
        die("%s has no SHA256SUMS" % d)
    out = {}
    for line in open(p):
        m = re.match(r"^([0-9a-f]{64})  (\S+)$", line.rstrip("\n"))
        if not m or m.group(2) in out:
            die("SHA256SUMS is malformed: %r" % safe(line[:80]))
        out[m.group(2)] = m.group(1)
    return out


def wanted(name, with_host, with_patch=False):
    return name.endswith(".cor") or (with_host and name.endswith(".txu")) or (with_patch and name.endswith(".txp"))


def fetch(tag, d, api, with_host=False, with_patch=False):
    """SHA256SUMS and every .cor (and .txu) of the published release `tag` into d, each compared with GitHub's digest and with SHA256SUMS. Returns the file names.
    A draft, a pre-release, a missing SHA256SUMS, a mismatch or a file SHA256SUMS does not list: stop."""
    try:
        rel = api.release(tag)
    except FetchError as e:
        die(str(e))
    if rel.get("draft") or rel.get("prerelease"):
        die("%s is a pre-release (or draft); the registry takes full releases only" % tag)
    assets = {a["name"]: a for a in rel.get("assets", [])}
    if "SHA256SUMS" not in assets:
        die("%s has no SHA256SUMS" % tag)

    def get(n):
        if not NAME_RE.fullmatch(n):
            die("%s: the asset name %r is not usable" % (tag, safe(n)))
        try:
            got = api.download(assets[n]["browser_download_url"], os.path.join(d, n))
        except FetchError as e:
            die(str(e))
        listed = (assets[n].get("digest") or "")[7:]
        if listed and listed != got:
            die("%s: the download has SHA-256 %s, GitHub lists %s" % (n, got, listed))
        return got

    get("SHA256SUMS")
    sums = sums_of(d)
    names = sorted(n for n in assets if wanted(n, with_host, with_patch))
    for n in names:
        got = get(n)
        if sums.get(n) != got:
            die("%s: SHA256SUMS says %s, the file has %s" % (n, sums.get(n), got))
    return names


# ---------------------------------------------------------------- the entries

class Cfg:
    def __init__(self, release, release_repository, project, maintainer, skip="", maintained="", host_id="", host_name="", registry="trx64-mc/registry", listed="", patch_id="", known=None):
        self.tags = release.split()
        self.release_repository, self.project, self.maintainer = release_repository, project, maintainer
        self.skip, self.maintained = set(skip.split()), set(maintained.split())
        self.host_id, self.host_name, self.registry = host_id, host_name, registry
        self.patch_id, self.known = patch_id, known           # known(): the bitstreams of the makers' firmware (firmware.py known_of), read when a .txp needs them
        self.listed = {}
        for pair in listed.split():
            cid, eq, val = pair.partition("=")
            if not eq or not cid or val not in LISTED:
                die("listed: %r is not <id>=<%s>" % (safe(pair), "|".join(LISTED)))
            if cid in self.listed:
                die("listed: the id %s is named twice" % safe(cid))
            self.listed[cid] = val
        if not self.tags:
            die("no release tag given")
        if len(set(self.tags)) != len(self.tags):
            die("a release tag is given twice")
        if self.host_id and not self.host_id.startswith("host-"):
            die("host-id %r must start with host-" % self.host_id)
        if patch_id and (not entrymod.ID_RE.fullmatch(patch_id) or patch_id.startswith(("host-", "fw-"))):
            die("patch-id %r is not an id a patch can have" % safe(patch_id))
        if self.host_id and not self.host_name:
            die("host-id is set, host-name is not")


def entry_of(cfg, tag, path, kind, cid, name, state, version, part, idcode):
    n = os.path.basename(path)
    return {"id": cid, "name": name, "kind": kind, "state": state, "listed": cfg.listed.get(cid, "stable"), "maintainer": cfg.maintainer, "repository": cfg.project, "part": part, "version": version, "tag": tag,
            "file": n, "url": "https://github.com/%s/releases/download/%s/%s" % (cfg.release_repository, tag, n), "size": os.path.getsize(path), "sha256": sha256(path),
            "idcode": idcode}


def cor_entry(cfg, tag, path, hosts, say):
    """The entry of one .cor, or None with a log line; die when the file fails the registry's own check."""
    n = os.path.basename(path)
    with open(path, "rb") as f:
        blob = f.read()
    try:
        recs = corhooks.split(blob)
        m = json.loads(recs[0][1]) if recs and recs[0][0] == 1 else {}
    except (corhooks.CorFormat, ValueError) as e:
        die("%s: not a core file (%s)" % (n, e))
    if not isinstance(m, dict) or not m.get("id") or not m.get("idcode"):
        say("publish_entry: %s: no id or idcode in its manifest (a partial .cor, not a large core), no entry" % n)
        return None
    cid = m["id"]
    if cid in cfg.skip:
        say("publish_entry: %s: id %s is in skip, no entry" % (n, safe(cid)))
        return None
    version = m.get("version")
    if not isinstance(version, str) or not entrymod.SEMVER_RE.fullmatch(version):
        die("%s: version %r is not SemVer (%s): every .cor carries a SemVer version: x.y.z on a release tag, else x.y.z-dev+<sha8>" % (n, safe(version), entrymod.SEMVER_RE.pattern))
    part = part_of_idcode(m["idcode"])
    if part is None:
        die("%s: manifest IDCODE %s is neither the XC7A50T nor the XC7A100T" % (n, safe(m["idcode"])))
    hooks, errs = corcheck.check(blob, cid, version, part)      # also: the manifest's IDCODE is the one the bitstream writes (parse_large)
    errs = errs + hookscheck.check_hooks(hooks, hosts)
    if errs:
        die("%s fails the registry's .cor check:\n  %s" % (n, "\n  ".join(safe(e) for e in errs)))
    state = "maintained" if cid in cfg.maintained else "experimental"
    return entry_of(cfg, tag, path, "core", cid, m.get("name") or cid, state, version, part, m["idcode"].lower())


def txu_entry(cfg, tag, path, say):
    """The host entry of one .txu: the vendored txu_pack reads it on the SDK's cor_pack, in the child (tools/sdkchild.py, op txu_read)."""
    n = os.path.basename(path)
    with open(path, "rb") as f:
        blob = f.read()
    m, err = txucheck.read(blob)
    if err:
        die("%s: %s" % (n, err))
    idcode = m["idcode"]
    if not entrymod.SEMVER_RE.fullmatch(m["version"]):
        say("publish_entry: %s: version %r is not SemVer, no host entry" % (n, safe(m["version"])))
        return None
    part = part_of_idcode("%08x" % idcode)
    if part is None:
        die("%s: host IDCODE %08x is neither the XC7A50T nor the XC7A100T" % (n, idcode))
    errs = txucheck.part_errors(m, part)
    if errs:
        die("%s: %s" % (n, "; ".join(errs)))
    return entry_of(cfg, tag, path, "host", cfg.host_id, cfg.host_name, "maintained", m["version"], part, "%08x" % idcode)


def patch_entries(cfg, tag, path):
    """The entries of one .txp: one per FPGA part whose bitstream it names, all with the same file. The firmware is the known one that has these bitstreams."""
    n = os.path.basename(path)
    with open(path, "rb") as f:
        blob = f.read()
    try:
        m = txpcheck.read(blob)
    except txpcheck.TxpError as e:
        die("%s: %s" % (n, e))
    if not patchver.ok(m["version"]):
        die("%s: version %r is not x.y.z, x.y.zsApB (1.2.1s2p24) or x.y.zsApBnC (1.2.1s2p24n1), at most %d characters" % (n, safe(m["version"]), patchver.MAX))
    k = firmware.belongs(cfg.known() if cfg.known else [], m["parts"])
    if k is None:
        die("%s: no firmware the registry knows has the bitstreams this patch names (%s %s in its manifest). The registry reads the makers' pages once a day: "
            "for a firmware that came out today run this again tomorrow" % (n, safe(m["base"]["product"]), safe(m["base"]["version"])))
    state = "maintained" if cfg.patch_id in cfg.maintained else "experimental"
    return [dict(entry_of(cfg, tag, path, "patch", cfg.patch_id, m["name"], state, m["version"], p, "%08x" % PARTS[p]["idcode"]),
                 firmware=k["id"], firmware_version=k["version"], bitstream=m["parts"][p]) for p in PARTS if p in m["parts"]]


def derive(cfg, tag, d, names, hosts, say=print):
    out = []
    for n in names:
        p = os.path.join(d, n)
        if n.endswith(".txp"):
            out += patch_entries(cfg, tag, p)
            continue
        e = cor_entry(cfg, tag, p, hosts, say) if n.endswith(".cor") else txu_entry(cfg, tag, p, say)
        if e:
            out.append(e)
    return out


def q(s):
    return json.dumps(s)


def toml(entries, cid):
    es = [e for e in entries if e["id"] == cid]
    patch = es[0]["kind"] == "patch"
    top = ("name", "kind", "state", "listed", "maintainer", "repository") + (entrymod.PATCH_TOP if patch else ())
    for e in es[1:]:
        if any(e[k] != es[0][k] for k in top):
            die("the entries of %s differ in %s" % (cid, "/".join(k for k in top if e[k] != es[0][k])))
    if len({e["part"] for e in es}) != len(es):
        die("%s has two entries of one part (%s)" % (cid, ", ".join(e["file"] for e in es)))
    lines = ["id = %s" % q(cid)] + ["%s = %s" % (k, q(es[0][k])) for k in top if k != "listed" or es[0][k] != "stable"]
    for e in sorted(es, key=lambda e: list(PARTS).index(e["part"])):
        lines += ["", "[%s]" % e["part"], "version = %s" % q(e["version"]), "url = %s" % q(e["url"]), "size = %d" % e["size"],
                  "sha256 = %s" % q(e["sha256"]), "idcode = %s" % q(e["idcode"])]
        if patch:
            lines.append("bitstream = %s" % q(e["bitstream"]))
    return "\n".join(lines) + "\n"


def ids_of(entries):
    return list(dict.fromkeys(e["id"] for e in entries))


def registry_entry(call, reg, cid):
    """The text of cores/<cid>.toml on the registry's default branch, None when it has none. call(method, path) -> JSON or None for a 404 (Gh.call)."""
    r = call("GET", "repos/%s/contents/cores/%s.toml" % (reg, cid))
    return None if r is None else base64.b64decode(r["content"]).decode("utf-8")


def reader(cfg, env):
    """current(cid) for a run without a sender: the registry's entry over the public API (GH_TOKEN only lifts the rate limit)."""
    api = Gh(env.get("REGISTRY_API", "https://api.github.com"), env.get("GH_TOKEN", ""))
    return lambda cid: registry_entry(api.call, cfg.registry, cid)


def kept_parts(entries, current, say=print):
    """The tables of the registry's entries (current(cid) -> text or None) for a part this release has no file for, as entries under the new top fields."""
    out = []
    for cid in ids_of(entries):
        new = [e for e in entries if e["id"] == cid]
        text = current(cid)
        if text is None:
            continue
        d, errs = entrymod.validate(text, "cores/%s.toml" % cid)
        if d is None:
            die("%s: the registry's entry cannot be read, its other part would be lost: %s" % (cid, "; ".join(safe(x) for x in errs)))
        if d["kind"] != new[0]["kind"] or d["kind"] == "patch":       # a patch is one file for all its parts: nothing of the old one stays
            continue
        for part in entrymod.parts_of(d):
            if part not in [e["part"] for e in new]:
                t = d[part]
                out.append(dict(new[0], part=part, file=t["url"].rsplit("/", 1)[1], tag=t["url"].rsplit("/", 2)[1], **{k: t[k] for k in entrymod.PART_KEYS}))
                say("publish_entry: %s: this release has no file for %s; the table [%s] %s stays as the registry has it" % (cid, part, part, safe(t["version"])))
    return out


def not_older(entries, current):
    """T379: an old patch release published again never takes the place of a newer one in the registry (taking a version back is a pull request by hand)."""
    for cid in ids_of([e for e in entries if e["kind"] == "patch"]):
        text = current(cid)
        d = entrymod.validate(text, "cores/%s.toml" % cid)[0] if text is not None else None
        v = next(e["version"] for e in entries if e["id"] == cid)
        for p in entrymod.parts_of(d) if d and d["kind"] == "patch" else ():
            if patchver.line(d[p]["version"]) != patchver.line(v):
                die("%s: the registry has %s; %s is of the author's other line (versions that end in nC), which has an entry of its own: check patch-id" % (cid, d[p]["version"], v))
            if patchver.newer(d[p]["version"], v):
                die("%s: the registry has %s, which is newer than %s of this release" % (cid, d[p]["version"], v))


def check_entries(entries):
    """The registry's entry rules (tools/entry.py, tools/urlrule.py) on the text that will be sent; stop on any finding."""
    texts = {"cores/%s.toml" % cid: toml(entries, cid) for cid in ids_of(entries)}
    _, errs = entrymod.validate_set(texts)
    for e in entries:
        errs += ["%s: %s" % (e["file"], x) for x in urlrule.check(e["url"], e["kind"])]
    if errs:
        die("the entries break the registry's rules:\n  " + "\n  ".join(safe(x) for x in errs))


# ---------------------------------------------------------------- signing, the sender

def plan(entries, sender, key):
    """[{name, kind, ids, signed, pull_request}]: the core ids in order in bundles of at most 10, each host entry alone; a host entry is never signed."""
    kinds = {}
    for e in entries:
        kinds.setdefault(e["id"], set()).add(e["kind"])
    for cid, k in kinds.items():
        if len(k) != 1:
            die("%s has entries of two kinds" % cid)
    cores = [c for c, k in kinds.items() if k in ({"core"}, {"patch"})]
    hosts = [c for c, k in kinds.items() if k == {"host"}]
    out = []
    for i in range(0, len(cores), MAX_ENTRIES_PER_PR):
        out.append({"name": "cores-%d" % (i // MAX_ENTRIES_PER_PR + 1), "kind": "core", "ids": cores[i:i + MAX_ENTRIES_PER_PR], "signed": bool(key), "pull_request": bool(sender)})
    for h in hosts:
        out.append({"name": h, "kind": "host", "ids": [h], "signed": False, "pull_request": bool(sender)})
    return out


PROGRAMS = {}                # ssh-keygen and openssl as PATH named them before the first child ran (programs())


def programs():
    """ssh-keygen and openssl, looked up on PATH once, before the SDK's child runs: a file or link the child placed in a folder of PATH is not taken."""
    if not PROGRAMS:
        PROGRAMS.update({n: shutil.which(n) for n in ("ssh-keygen", "openssl")})
    return PROGRAMS


def _keyfile(td, name, text):
    k = os.path.join(td, name)
    fd = os.open(k, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(text.encode() + (b"" if text.endswith("\n") else b"\n"))
    return k


def sign(path, key):
    if os.path.exists(path + ".sig"):
        os.remove(path + ".sig")        # ssh-keygen -Y sign will not overwrite
    with tempfile.TemporaryDirectory() as td:
        k = _keyfile(td, "key", key)
        exe = programs()["ssh-keygen"]
        try:
            if not exe:
                raise FileNotFoundError("ssh-keygen")
            r = subprocess.run([exe, "-Y", "sign", "-f", k, "-n", NAMESPACE, path], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
        except FileNotFoundError:
            die("ssh-keygen is not installed in this environment: the entries cannot be signed")
        except subprocess.TimeoutExpired:
            die("ssh-keygen -Y sign did not finish: REGISTRY_SSH_KEY needs a key without a passphrase")
        if r.returncode != 0:
            die("ssh-keygen -Y sign: %s" % r.stderr.strip()[:200])
    return path + ".sig"


class Gh:
    """The registry's API with a token; call() gives the JSON, None for a 404. A 5xx, a 429, a 403 secondary rate limit or a dropped connection is tried
    TRIES times with a growing wait (FETCH_RETRY_WAIT seconds, doubling, at most 60); any other error stops with a message."""
    TRIES = 5

    def __init__(self, base, token):
        self.base, self.token = base.rstrip("/"), token

    def call(self, method, path, body=None):
        wait = float(os.environ.get("FETCH_RETRY_WAIT", "5"))
        last = ""
        for i in range(self.TRIES):
            hdr = {"Accept": "application/vnd.github+json", "User-Agent": "trx64-registry"}
            if self.token:
                hdr["Authorization"] = "Bearer " + self.token
            req = urllib.request.Request("%s/%s" % (self.base, path), method=method, data=None if body is None else json.dumps(body).encode(), headers=hdr)
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    raw = r.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                text = e.read()[:200].decode("utf-8", "replace")
                if e.code == 404:
                    return None
                if not (e.code >= 500 or e.code == 429 or (e.code == 403 and ("rate limit" in text.lower() or e.headers.get("Retry-After")))):
                    die("%s %s: HTTP %d %s" % (method, path, e.code, text))
                last = "HTTP %d %s" % (e.code, text)
            except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
                last = str(e) or type(e).__name__
            if i + 1 < self.TRIES:
                time.sleep(min(60.0, wait * (2 ** i)))
        die("%s %s: %s (%d tries)" % (method, path, last, self.TRIES))


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def app_jwt(app_id, pem, now=None):
    """The app's JWT (RS256, 9 minutes), signed by openssl; the key goes through a 0600 file in a temporary directory, never argv."""
    now = int(time.time()) if now is None else now
    head = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps({"iat": now - 60, "exp": now + 540, "iss": str(app_id)}, separators=(",", ":")).encode())
    with tempfile.TemporaryDirectory() as td:
        k = _keyfile(td, "key.pem", pem)
        exe = programs()["openssl"]
        try:
            if not exe:
                raise FileNotFoundError("openssl")
            r = subprocess.run([exe, "dgst", "-sha256", "-sign", k], input=("%s.%s" % (head, body)).encode(), capture_output=True)
        except FileNotFoundError:
            die("openssl is not installed in this environment: no app token")
        if r.returncode != 0:
            die("openssl could not sign with REGISTRY_APP_KEY: %s" % r.stderr.decode("utf-8", "replace").strip()[:200])
    return "%s.%s.%s" % (head, body, b64url(r.stdout))


def app_token(base, reg, app_id, pem, gh=None):
    """(installation token for the registry alone, the app's bot login)."""
    gh = gh or Gh
    jwt = gh(base, app_jwt(app_id, pem))
    inst = jwt.call("GET", "repos/%s/installation" % reg)
    if not inst:
        die("the app %s is not installed on %s" % (app_id, reg))
    slug = (jwt.call("GET", "app") or {}).get("slug") or inst.get("app_slug")
    tok = jwt.call("POST", "app/installations/%d/access_tokens" % inst["id"], {"repositories": [reg.split("/")[1]], "permissions": {"contents": "write", "pull_requests": "write"}})
    if not tok or not tok.get("token"):
        die("the app's installation %d gave no token for %s" % (inst["id"], reg))
    return tok["token"], "%s[bot]" % slug


def login(api, maintainer):
    me = api.call("GET", "user")["login"]
    if me.lower() != maintainer.lower():
        die("the token belongs to %s, the entries name %s as maintainer: no pull request is opened" % (me, maintainer))
    return me


def _read(p):
    with open(p, "rb") as f:
        return f.read()


SCOPE_REFUSAL = "`workflow`"   # GitHub's refusal of a change to a workflow file names the token scope so


def pull_request(api, reg, me, branch, title, body, files, pause=None, direct=False):
    """One pull request: a branch from the registry's head, the files, the pull request (an open one for the same head is reused). direct (the app): the branch is
    in the registry itself and the head is the bare branch; else the branch is in the fork of `me` and the head is me:branch."""
    pause = PAUSE if pause is None else pause
    base = api.call("GET", "repos/%s" % reg)["default_branch"]
    if direct:
        fork, owner = reg, reg.split("/")[0]
    else:
        fork, owner = "%s/%s" % (me, reg.split("/")[1]), me
        if not api.call("GET", "repos/%s" % fork):
            api.call("POST", "repos/%s/forks" % reg, {"default_branch_only": True})
            for _ in range(30):
                if api.call("GET", "repos/%s/git/ref/heads/%s" % (fork, base)):
                    break
                time.sleep(5)
        try:
            api.call("POST", "repos/%s/merge-upstream" % fork, {"branch": base})
        except SystemExit as e:
            # GitHub refuses the sync when the registry changed a workflow file since the fork last moved and the token lacks the scope `workflow`
            # (registry #26). The entry branch below starts at the registry's head, not at the fork's: it is tried anyway, and if GitHub refuses
            # that too, the run stops naming the scope. GitHub puts the scope in backticks, which no login or path can hold.
            if SCOPE_REFUSAL not in str(e):
                raise
            print("publish_entry: %s not synced with %s (the token lacks the scope `workflow`); the entry branch starts at the registry's head" % (fork, reg))
    head = api.call("GET", "repos/%s/git/ref/heads/%s" % (reg, base))["object"]["sha"]
    branch = re.sub(r"[^A-Za-z0-9._-]", "-", branch)
    try:
        if api.call("GET", "repos/%s/git/ref/heads/%s" % (fork, branch)):
            api.call("PATCH", "repos/%s/git/refs/heads/%s" % (fork, branch), {"sha": head, "force": True})
        else:
            api.call("POST", "repos/%s/git/refs" % fork, {"ref": "refs/heads/" + branch, "sha": head})
    except SystemExit as e:
        if direct or SCOPE_REFUSAL not in str(e):
            raise
        die("the branch in %s needs a token with the scope `workflow` as well as `public_repo` (README, Register by hand); %s" % (fork, str(e).replace("publish_entry: ", "", 1)))
    for dest, src in files:
        cur = api.call("GET", "repos/%s/contents/%s?ref=%s" % (fork, dest, branch))
        put = {"message": "%s: %s" % (title, dest), "branch": branch, "content": base64.b64encode(_read(src)).decode()}
        if cur:
            put["sha"] = cur["sha"]
        api.call("PUT", "repos/%s/contents/%s" % (fork, dest), put)
        time.sleep(pause)
    open_prs = api.call("GET", "repos/%s/pulls?head=%s:%s&state=open" % (reg, owner, branch)) or []
    if open_prs:
        pr = open_prs[0]
        api.call("PATCH", "repos/%s/pulls/%d" % (reg, pr["number"]), {"title": title, "body": body})
        print("publish_entry: %s: pull request %s updated" % (branch, pr.get("html_url")))
        return pr.get("html_url")
    try:
        pr = api.call("POST", "repos/%s/pulls" % reg, {"title": title, "head": branch if direct else "%s:%s" % (me, branch), "base": base, "body": body})
    except SystemExit as e:
        if "No commits between" not in str(e):
            raise
        print("publish_entry: %s: the registry already holds these files (a re-run after the merge), no pull request" % branch)
        return None
    print("publish_entry: %s: %s" % (branch, pr.get("html_url")))
    return pr.get("html_url")


# ---------------------------------------------------------------- the run

def label_of(tags):
    s = "_".join(tags)
    return s if len(s) <= 60 else "%s_%d_%s" % (tags[0], len(tags), hashlib.sha256(s.encode()).hexdigest()[:8])


def run(cfg, entries, out, env, dry=False, say=print, gh=Gh, pause=None, current=None):
    """Write the files of every bundle to out and send them. env: REGISTRY_APP_ID, REGISTRY_APP_KEY, REGISTRY_TOKEN, REGISTRY_SSH_KEY, REGISTRY_API.
    current(cid) gives the registry's entry text for kept_parts; without it the sender's API reads it, and a run without a sender keeps nothing.
    Returns (files written without a pull request: bool)."""
    token, key = env.get("REGISTRY_TOKEN", ""), env.get("REGISTRY_SSH_KEY", "")
    app_id, app_key = env.get("REGISTRY_APP_ID", ""), env.get("REGISTRY_APP_KEY", "")
    sender = "" if dry else ("app" if (app_id and app_key) else ("token" if token else ""))
    steps = plan(entries, sender, key)
    rapi = env.get("REGISTRY_API", "https://api.github.com")
    api = me = None
    if sender == "app":
        tok, me = app_token(rapi, cfg.registry, app_id, app_key, gh=gh)
        api = gh(rapi, tok)
    elif sender:
        api = gh(rapi, token)
        me = login(api, cfg.maintainer)
    if current is None and api:
        def current(cid):
            return registry_entry(api.call, cfg.registry, cid)
    if current:
        not_older(entries, current)
    kept = kept_parts(entries, current, say) if current else []
    if kept:
        check_entries(entries + kept)
    os.makedirs(os.path.join(out, "cores"), exist_ok=True)
    if not key:
        say("publish_entry: no REGISTRY_SSH_KEY: the entries go unsigned (the registry leaves them for its team)")
    if api:
        say("publish_entry: pull requests to %s as %s (%s)" % (cfg.registry, me, "the app, a branch in the registry" if sender == "app" else "a branch in the fork"))
    failed = []
    label = label_of(cfg.tags)
    for s in steps:
        files = []
        for cid in s["ids"]:
            path = os.path.join(out, "cores", cid + ".toml")
            with open(path, "w") as f:
                f.write(toml(entries + kept, cid))
            files.append(("cores/%s.toml" % cid, path))
            if s["signed"]:
                files.append(("cores/%s.toml.sig" % cid, sign(path, key)))
        bad = filerule.check_files([(p, "added") for p, _ in files], lambda rel: _read(os.path.join(out, rel)))
        if bad:
            die("the files of %s break the registry's file rule:\n  %s" % (s["name"], "\n  ".join(safe(b) for b in bad)))
        say("publish_entry: %s (%s): %s, %s" % (s["name"], " ".join(s["ids"]), "signed" if s["signed"] else "unsigned", "pull request" if s["pull_request"] else "no pull request"))
        if not api:
            continue
        es = [e for e in entries if e["id"] in s["ids"]]
        title = "%s (%s)" % (", ".join("%s %s" % (i, [e["version"] for e in es if e["id"] == i][0]) for i in s["ids"][:3]) + (" ..." if len(s["ids"]) > 3 else ""), " ".join(cfg.tags))
        body = "Entries of %s from the release%s %s of %s: %s.%s" % (
            ", ".join("`%s`" % i for i in s["ids"]), "s" if len(cfg.tags) > 1 else "", ", ".join("`%s`" % t for t in cfg.tags), cfg.release_repository,
            ", ".join("%s %d bytes sha256 `%s`" % (e["file"], e["size"], e["sha256"]) for e in es), " Signed (namespace %s)." % NAMESPACE if s["signed"] else " Unsigned.")
        ks = [e for e in kept if e["id"] in s["ids"]]
        if ks:
            body += " Not in this release, kept from the registry: %s." % ", ".join("`%s` [%s] %s" % (e["id"], e["part"], e["version"]) for e in ks)
        try:
            pull_request(api, cfg.registry, me, "entry-%s-%s" % (label, s["name"]), title, body, files, pause=pause, direct=(sender == "app"))
        except (SystemExit, Exception) as e:
            failed.append("%s: %s" % (s["name"], e))
            say("publish_entry: %s failed, going on: %s" % (s["name"], e))
    if failed:
        die("%d of %d pull requests failed:\n  %s" % (len(failed), len(steps), "\n  ".join(failed)))
    if not api:
        say("publish_entry: %d bundles' files written to %s, none opened%s" % (len(steps), out, "" if dry else " (no REGISTRY_APP_KEY or REGISTRY_TOKEN)"))
        return True
    return False


def gather(cfg, api, work, hosts, say=print):
    """Read every release, derive the entries and check them against the registry's rules."""
    entries = []
    for i, tag in enumerate(cfg.tags):
        d = os.path.join(work, "release-%d" % i)
        os.makedirs(d)
        names = fetch(tag, d, api, with_host=bool(cfg.host_id), with_patch=bool(cfg.patch_id))
        entries += derive(cfg, tag, d, names, hosts, say)
    if not entries:
        die("%s: no entry results from these releases (no .cor that qualifies%s%s)" % (" ".join(cfg.tags), ", no .txu" if cfg.host_id else "", ", no .txp" if cfg.patch_id else ""))
    unused(cfg, entries, say)
    return checked(entries)


def unused(cfg, entries, say):
    """A log line for each id of PE_LISTED that no entry of this call has."""
    for cid in sorted(set(cfg.listed) - {e["id"] for e in entries}):
        say("publish_entry: listed names %s, which this call makes no entry for" % safe(cid))


def local_cors(d):
    """The .cor files below d, sorted by path."""
    out = []
    for root, dirs, files in os.walk(d):
        dirs.sort()
        out += [os.path.join(root, n) for n in sorted(files) if n.endswith(".cor")]
    return out


def gather_local(cfg, d, hosts, say=print):
    """PE_COR_DIR (T321 S3): the entries of the .cor files below d, which no release holds yet, checked as gather checks a release's (step 2)."""
    if cfg.host_id:
        die("PE_COR_DIR checks .cor files; a host entry needs its release")
    if cfg.patch_id:
        die("PE_COR_DIR checks .cor files; a patch entry needs its release")
    if len(cfg.tags) != 1:
        die("PE_COR_DIR takes at most one tag for the entries' url, not %s" % " ".join(cfg.tags))
    paths = local_cors(d)
    if not paths:
        die("%s holds no .cor" % d)
    say("publish_entry: %d .cor file(s) of this run, no release: the check of step 2; the entries' url names the tag %s" % (len(paths), cfg.tags[0]))
    entries = []
    for p in paths:
        if not NAME_RE.fullmatch(os.path.basename(p)):
            die("the file name %r is not usable" % safe(os.path.basename(p)))
        e = cor_entry(cfg, cfg.tags[0], p, hosts, say)
        if e:
            entries.append(e)
            say("publish_entry: %s: %s %s for %s passes the registry's .cor check" % (os.path.basename(p), e["id"], e["version"], e["part"]))
    if not entries:
        die("%s: no entry results from these files (no .cor that qualifies)" % d)
    unused(cfg, entries, say)
    return checked(entries)


def checked(entries):
    """entries, once no id and part is given twice and the registry's entry rules pass."""
    seen = {}
    for e in entries:
        k = (e["id"], e["part"])
        if k in seen:
            die("%s and %s are both %s for part %s" % (seen[k], e["file"], e["id"], e["part"]))
        seen[k] = e["file"]
    versions = {}
    for e in entries:
        versions.setdefault((e["id"], e["tag"]), {}).setdefault(e["version"], []).append(e["file"])
    for (cid, tag), vs in versions.items():
        if len(vs) > 1:
            die("%s: the two parts of release %s carry different versions (%s): one release must hold one version for both FPGAs" % (
                safe(cid), safe(tag), "; ".join("%s in %s" % (safe(v), ", ".join(safe(f) for f in fs)) for v, fs in sorted(vs.items()))))
    check_entries(entries)
    return entries


def need(env, k):
    if not env.get(k):
        die("%s is not set" % k)
    return env[k]


def cfg_from_env(env):
    release = (env.get("PE_RELEASE") or LOCAL_TAG) if env.get("PE_COR_DIR") else need(env, "PE_RELEASE")
    return Cfg(release, need(env, "PE_RELEASE_REPOSITORY"), need(env, "PE_PROJECT"), need(env, "PE_MAINTAINER"), env.get("PE_SKIP", ""),
               env.get("PE_MAINTAINED", ""), env.get("PE_HOST_ID", ""), env.get("PE_HOST_NAME", ""), need(env, "REGISTRY"), env.get("PE_LISTED", ""),
               env.get("PE_PATCH_ID", ""), lambda: known_firmware(env))


def known_firmware(env):
    """firmware.json's known firmware from the registry's default branch, not from the commit the caller pinned (that list would be as old as the pin)."""
    r = Gh(env.get("REGISTRY_API", "https://api.github.com"), env.get("GH_TOKEN", "")).call("GET", "repos/%s/contents/firmware.json" % need(env, "REGISTRY"))
    try:
        obj = json.loads(base64.b64decode(r["content"])) if r else {}
    except ValueError as e:
        die("firmware.json of the registry: %s" % safe(e))
    errs = firmware.validate(obj)
    if errs:
        die("; ".join(safe(x) for x in errs))
    return firmware.known_of(obj)


STAGES = ("", "check", "send")
ENTRIES_FORMAT = 1
ENTRY_KEYS = {"id": str, "name": str, "kind": str, "state": str, "listed": str, "maintainer": str, "repository": str, "part": str, "version": str, "tag": str, "file": str,
              "url": str, "size": int, "sha256": str, "idcode": str}       # what entry_of gives
PATCH_KEYS = {"firmware": str, "firmware_version": str, "bitstream": str}   # ... and what patch_entries adds
SECRETS = ("REGISTRY_SSH_KEY", "REGISTRY_TOKEN", "REGISTRY_APP_KEY")


def write_entries(d, cfg, entries):
    """Job check: entries.json in a new folder below d, made after the SDK's children ended, the file created (O_EXCL), never opened through a
    name a child could have placed. Returns the folder."""
    os.makedirs(d, exist_ok=True)
    sub = tempfile.mkdtemp(prefix="checked-", dir=d)
    fd = os.open(os.path.join(sub, "entries.json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "w") as f:
        json.dump({"format": ENTRIES_FORMAT, "release_repository": cfg.release_repository, "tags": cfg.tags, "entries": entries}, f, indent=1, sort_keys=True)
        f.write("\n")
    return sub


def read_entries(path, cfg):
    """Job send: the entries of the job check's entries.json, each of the shape entry_of gives, for this call's release repository and tags."""
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError) as e:
        die("the checked entries %s: %s" % (path, e))
    if not isinstance(d, dict) or d.get("format") != ENTRIES_FORMAT:
        die("%s is not an entries.json of format %d" % (path, ENTRIES_FORMAT))
    if d.get("release_repository") != cfg.release_repository or d.get("tags") != cfg.tags:
        die("the checked entries are of %s %s, this call is of %s %s" % (safe(d.get("release_repository")), safe(d.get("tags")), cfg.release_repository, " ".join(cfg.tags)))
    es = d.get("entries")
    if not isinstance(es, list) or not es:
        die("%s holds no entry" % path)
    for e in es:
        keys = dict(ENTRY_KEYS, **PATCH_KEYS) if isinstance(e, dict) and e.get("kind") == "patch" else ENTRY_KEYS
        if not isinstance(e, dict) or set(e) != set(keys) or any(type(e[k]) is not t for k, t in keys.items()):
            die("an entry of %s is not of the shape the job check writes: %s" % (path, safe(str(e)[:160])))
    return es


def release_files(cfg, api, work):
    """{(tag, name): path} of every .cor (and .txu) of the releases, downloaded and checked as step 1 does (registry code, no SDK)."""
    out = {}
    for i, tag in enumerate(cfg.tags):
        d = os.path.join(work, "release-%d" % i)
        os.makedirs(d)
        for n in fetch(tag, d, api, with_host=bool(cfg.host_id), with_patch=bool(cfg.patch_id)):
            out[(tag, n)] = os.path.join(d, n)
    return out


def local_files(cfg, d):
    """{(tag, name): path} of the .cor files below d (PE_COR_DIR); a name twice is refused (the entries' url names the file by its name)."""
    out = {}
    for p in local_cors(d):
        k = (cfg.tags[0], os.path.basename(p))
        if k in out:
            die("%s and %s have one name" % (out[k], p))
        out[k] = p
    return out


def verify(cfg, entries, files):
    """Job send: every checked entry against the file it names and this call's inputs, with no SDK code: entry_of gives url, size and sha256 again
    from the file, and tag, file, maintainer, repository, state (maintained, skip), listed and the host's id and name from the inputs; then the entry rules."""
    for e in entries:
        p = files.get((e["tag"], e["file"]))
        if p is None:
            die("%s: the checked entry names %s of %s, which this call's files do not hold" % (safe(e["id"]), safe(e["file"]), safe(e["tag"])))
        if e["kind"] == "core" and e["id"] not in cfg.skip:
            want = entry_of(cfg, e["tag"], p, "core", e["id"], e["name"], "maintained" if e["id"] in cfg.maintained else "experimental", e["version"], e["part"], e["idcode"])
        elif e["kind"] == "host" and cfg.host_id:
            want = entry_of(cfg, e["tag"], p, "host", cfg.host_id, cfg.host_name, "maintained", e["version"], e["part"], e["idcode"])
        elif e["kind"] == "patch" and cfg.patch_id and p.endswith(".txp"):
            want = next((w for w in patch_entries(cfg, e["tag"], p) if w["part"] == e["part"]), {"part": "none"})      # the registry's own reader, no SDK code
        else:
            die("%s: a checked entry of the kind %s that this call does not make" % (safe(e["file"]), safe(e["kind"])))
        diff = sorted(k for k in want if want[k] != e[k])
        if diff:
            die("%s: the checked entry differs from the file and this call's inputs in %s" % (safe(e["file"]), ", ".join(diff)))
    return checked(entries)


def send(cfg, entries, env, dry, td):
    """Steps 3 and 4; returns (files only, the folder of the files)."""
    keep = bool(dry) or not ((env.get("REGISTRY_APP_ID") and env.get("REGISTRY_APP_KEY")) or env.get("REGISTRY_TOKEN"))
    out = (env.get("OUT_DIR") or os.path.join(os.getcwd(), "registry-out")) if keep else os.path.join(td, "out")
    current = None
    if keep and not env.get("PE_COR_DIR"):         # no sender: the entry is read without one (PE_COR_DIR checks files before a release and stays offline)
        current = reader(cfg, env)
    return run(cfg, entries, out, env, dry=dry, current=current), out


def output(env, text):
    gho = env.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a") as f:
            f.write(text)


def main(env=None):
    env = os.environ if env is None else env
    stage = env.get("PE_STAGE", "")
    if stage not in STAGES:
        die("PE_STAGE %r is none of check, send or empty" % stage)
    cfg = cfg_from_env(env)
    cor_dir = env.get("PE_COR_DIR", "")
    dry = env.get("PE_DRY_RUN", "") == "true" or bool(cor_dir)
    api = None if cor_dir else Api(env.get("RELEASES_API", "https://api.github.com"), cfg.release_repository, env.get("GH_TOKEN", ""))
    if stage == "send":
        sdktools.forbid("publish-entry's job send runs none of the SDK's code")
        entries = read_entries(need(env, "PE_ENTRIES"), cfg)
        programs()
        with tempfile.TemporaryDirectory() as td:
            files = local_files(cfg, cor_dir) if cor_dir else release_files(cfg, api, os.path.join(td, "rel"))
            entries = verify(cfg, entries, files)
            print("publish_entry: %d checked entries match their files and this call's inputs" % len(entries))
            files_only, out = send(cfg, entries, env, dry, td)
        output(env, "files-only=%s\nout-dir=%s\n" % ("true" if files_only else "false", out))
        if files_only and not dry and env.get("GITHUB_ACTIONS"):
            print("::warning::registry: no REGISTRY_APP_KEY or REGISTRY_TOKEN, no pull request opened for %s; the files are in the artifact registry-entries" % safe(" ".join(cfg.tags)))
        return 0
    if stage == "check":
        held = [k for k in SECRETS if env.get(k)]
        if held:
            die("the job check holds no secret, yet %s is set" % ", ".join(held))
    try:
        hosts, errs = hookscheck.free_hosts(open(os.path.join(ROOT, "free-sources.toml"), encoding="utf-8").read())
    except OSError as e:
        die("free-sources.toml: %s" % e)
    if errs:
        die("; ".join(errs))
    programs()
    with tempfile.TemporaryDirectory() as td:
        try:
            entries = gather_local(cfg, cor_dir, hosts) if cor_dir else gather(cfg, api, os.path.join(td, "rel"), hosts)
            sdktools.runner_files_unchanged()       # before this process writes a runner file itself
        except sdktools.SdkError as e:
            die(str(e))
        if stage == "check":
            d = write_entries(env.get("OUT_DIR") or os.path.join(os.getcwd(), "registry-checked"), cfg, entries)
            print("publish_entry: %d entries pass the registry's checks: %s; written to %s" % (len(entries), " ".join("%s %s %s" % (e["id"], e["version"], e["part"]) for e in entries), d))
            output(env, "entries-dir=%s\n" % d)
            return 0
        files_only, out = send(cfg, entries, env, dry, td)
    output(env, "files-only=%s\nout-dir=%s\n" % ("true" if files_only else "false", out))
    if files_only and not dry and env.get("GITHUB_ACTIONS"):
        print("::warning::registry: no REGISTRY_APP_KEY or REGISTRY_TOKEN, no pull request opened for %s; the files are in the artifact registry-entries" % safe(" ".join(cfg.tags)))
    return 0


if __name__ == "__main__":
    # every registry module is loaded: a later import (the standard library's) never looks into tools/, where the SDK's child can place links
    sys.path[:] = [p for p in sys.path if p != HERE]
    sys.exit(main())
