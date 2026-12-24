#!/usr/bin/env python3
"""The SDK tools of the .cor check (T321 S1): cor_pack.py, descrec.py and libtab.py (with the other modules of the SDK's tools/) and
gateware/host.toml come from the newest SDK release of the repository sdk.toml names (trx64-mc/sdk-foundation), at each run. This repository holds no copy of them.

The newest release (T321 M2, the rule of MultiCore's tools/sdk_pin.py find_newest, T303 D10): the tags of the builds repository that are
exactly sdk-X.Y.Z (no leading zero; GET repos/R/git/matching-refs/tags/sdk-, every tag, not a page of the releases list), highest version
first; the first whose release (GET repos/R/releases/tags/<tag>) is no draft, no pre-release and lists both trx64-sdk-X.Y.Z.tar.gz and
SHA256SUMS is taken. The version decides, not the date. The tarball's SHA-256 must equal its line in the release's SHA256SUMS and, when
GitHub gives one, the asset's digest. Only VERSION, the files directly in tools/ and gateware/ are unpacked (regular files, at most
MAX_UNPACKED bytes; a link or special member refuses the tarball), into a temporary folder that lives as long as the process; descrec must
read that folder's gateware/host.toml. VERSION's `sdk` must be the tag's version.

No registry process imports a module of the SDK. Each call (call(), ready()) runs tools/sdkchild.py in a child process that imports them
from that folder; the request and the file go in on stdin, the result comes back as JSON on stdout. The child's environment is the
caller's without the secrets (child_env: REGISTRY_SSH_KEY, REGISTRY_TOKEN, REGISTRY_APP_KEY, GITHUB_TOKEN, GH_TOKEN, ACTIONS_RUNTIME_TOKEN,
ACTIONS_ID_TOKEN_REQUEST_TOKEN/URL, SSH_AUTH_SOCK and every name holding TOKEN, KEY, SECRET, PASSWORD, PASSWD, CREDENTIAL or AUTH).
On Linux this process refuses to start a child as root (RLIMIT_NPROC does not bind root) and makes itself non-dumpable before the first
child (the child cannot read its /proc/<pid>/environ); the child limits itself before it imports the SDK (tools/sdkchild.py). Before the
first child this process records device, inode, size and mtime of the runner's files GITHUB_ENV, GITHUB_PATH, GITHUB_OUTPUT and
GITHUB_STEP_SUMMARY; after every child, and before a caller writes one of them (runner_files_unchanged), a change is an SdkError.
What the child prints is relayed with the prefix "sdk| " between ::stop-commands::<token> and ::<token>:: (a token it cannot know), so
no line of it is a workflow command; every text of the SDK's in an error passes common.safe. A failed ready() is kept: the next call
fails at once, without another download.

  REGISTRY_SDK_TARBALL     a local trx64-sdk-X.Y.Z.tar.gz, or a folder that holds one, instead of the release (tests, offline): the
                           SHA256SUMS beside it must list it with its SHA-256
  REGISTRY_SDK_REPOSITORY  owner/name of the builds repository (default: `repository` of sdk.toml, beside tools/)
  RELEASES_API             API base (default https://api.github.com); GH_TOKEN optional (the API's rate limit), dropped when refused

  python3 -I tools/sdktools.py                 name the release the check would take, and check its tarball
  python3 -I tools/sdktools.py --fetch DIR     put that release's tarball and SHA256SUMS into DIR (the tests read .sdk/ by default)
"""
import atexit
import hashlib
import http.client
import json
import os
import py_compile
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)       # run as a script under -I (python3 -I tools/sdktools.py --fetch .sdk), common.py beside it is not on the path
from common import OWNER_PAT, REPO_PAT, safe  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = "https://api.github.com"
TAG_RE = re.compile(r"^sdk-(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")      # no leading zero (T321 M2)
TARBALL_RE = re.compile(r"^trx64-sdk-([0-9]+\.[0-9]+\.[0-9]+)\.tar\.gz$")
MAX_TARBALL = 64 * 1024 * 1024
MAX_UNPACKED = 64 * 1024 * 1024    # the files unpacked from it, in all
MODULES = ("cor_pack", "descrec", "libtab")
TRIES = 4
CHILD = os.path.join(_HERE, "sdkchild.py")
CHILD_TIMEOUT = 300           # seconds for one call of the child
PR_SET_DUMPABLE = 4
FACTS = MODULES + ("host_toml", "bit_magic")      # what op facts of the child gives
RUNNER_FILES = ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")   # the runner reads them after the step

_loaded = {}


class SdkError(Exception):
    pass


class HttpStatus(SdkError):
    """An API answer with a status below 500 (not 429): no retry."""

    def __init__(self, what, code):
        super().__init__("%s: HTTP %d" % (what, code))
        self.code = code


def repository(env=None):
    """REGISTRY_SDK_REPOSITORY, else `repository` of sdk.toml: owner/name of the builds repository that holds the SDK releases."""
    env = os.environ if env is None else env
    r = env.get("REGISTRY_SDK_REPOSITORY")
    if not r:
        try:
            with open(os.path.join(ROOT, "sdk.toml"), "rb") as f:
                r = tomllib.load(f).get("repository")
        except (OSError, tomllib.TOMLDecodeError) as e:
            raise SdkError("sdk.toml: %s" % e)
    if not isinstance(r, str) or not re.fullmatch(r"%s/%s" % (OWNER_PAT, REPO_PAT), r):
        raise SdkError("the SDK's repository %r is not owner/name" % (r,))
    return r


def tarball_of(version):
    return "trx64-sdk-%s.tar.gz" % version


def newest(releases):
    """(tag, version) of the newest complete sdk-X.Y.Z among GitHub's release objects, or None: tag exactly sdk-X.Y.Z (TAG_RE), no draft,
    no pre-release, trx64-sdk-X.Y.Z.tar.gz and SHA256SUMS among the assets."""
    best = None
    for r in releases:
        m = TAG_RE.match((r or {}).get("tag_name") or "")
        if not m or r.get("draft") or r.get("prerelease"):
            continue
        names = {a.get("name") for a in r.get("assets") or []}
        if "SHA256SUMS" not in names or tarball_of("%s.%s.%s" % m.groups()) not in names:
            continue
        v = tuple(int(x) for x in m.groups())
        if best is None or v > best[1]:
            best = (r["tag_name"], v)
    return None if best is None else (best[0], "%d.%d.%d" % best[1])


def _wait(i):
    return min(60.0, float(os.environ.get("FETCH_RETRY_WAIT", "5")) * (2 ** i))


def _open(url, token="", api=False):
    hdr = {"User-Agent": "trx64-registry"}
    if api:
        hdr["Accept"] = "application/vnd.github+json"
    if token:
        hdr["Authorization"] = "Bearer " + token
    return urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=60)


def _retry(what, fn):
    last = ""
    for i in range(TRIES):
        try:
            return fn()
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code != 429:
                raise HttpStatus(what, e.code)
            last = "HTTP %d" % e.code
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
            last = str(e) or type(e).__name__
        if i + 1 < TRIES:
            time.sleep(_wait(i))
    raise SdkError("%s: %s (%d tries)" % (what, last, TRIES))


def api_json(url, token="", missing=False):
    """The JSON at an API address. A token the API refuses (401, 403) is dropped (the repository is public); missing: a 404 gives None."""
    for tok in ([token, ""] if token else [""]):
        def get():
            with _open(url, tok, api=True) as r:
                return json.load(r)
        try:
            return _retry(url, get)
        except HttpStatus as e:
            if e.code == 404 and missing:
                return None
            if not tok or e.code not in (401, 403):
                raise


def _links(url, token):
    """Every page of a list the API pages with Link: rel="next" (one page today)."""
    out = []
    while url:
        nxt = None
        for tok in ([token, ""] if token else [""]):
            def get():
                with _open(url, tok, api=True) as r:
                    return json.load(r), r.headers.get("Link") or ""
            try:
                page, link = _retry(url, get)
                break
            except HttpStatus as e:
                if e.code == 404:
                    return out
                if not tok or e.code not in (401, 403):
                    raise
        if not isinstance(page, list):
            raise SdkError("%s: not a list" % url)
        out += page
        for part in link.split(","):
            m = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"', part)
            if m:
                nxt = m.group(1)
        url = nxt
    return out


def sdk_tags(repo, api=API, token=""):
    """The tags of the builds repository that are exactly sdk-X.Y.Z (TAG_RE): GET repos/R/git/matching-refs/tags/sdk- lists every tag,
    where the releases list gives pages of 100 in no useful order (727 releases on 2026-12-17)."""
    refs = _links("%s/repos/%s/git/matching-refs/tags/sdk-" % (api.rstrip("/"), repo), token)
    return [r["ref"][len("refs/tags/"):] for r in refs if isinstance(r, dict) and TAG_RE.match((r.get("ref") or "")[len("refs/tags/"):])]


def release_by_tag(repo, tag, api=API, token=""):
    """The release object of a tag, or None when the tag has no published release."""
    return api_json("%s/repos/%s/releases/tags/%s" % (api.rstrip("/"), repo, urllib.parse.quote(tag, safe="")), token, missing=True)


def find_newest(repo, api=API, token="", tags=sdk_tags, release=release_by_tag):
    """(tag, version, release object) of the newest complete SDK release, or None: the tags sdk-X.Y.Z from the highest version down,
    the first whose release newest() takes (no draft, no pre-release, tarball and SHA256SUMS)."""
    cands = sorted(((tuple(int(x) for x in TAG_RE.match(t).groups()), t) for t in set(tags(repo, api=api, token=token)) if TAG_RE.match(t)), reverse=True)
    for _, t in cands:
        rel = release(repo, t, api=api, token=token)
        if isinstance(rel, dict) and rel.get("tag_name") == t:
            best = newest([rel])
            if best:
                return best[0], best[1], rel
    return None


def download(url, dest, limit=MAX_TARBALL):
    """url into dest; returns its SHA-256."""
    def get():
        h, n = hashlib.sha256(), 0
        with _open(url) as r, open(dest, "wb") as f:
            for b in iter(lambda: r.read(1 << 20), b""):
                n += len(b)
                if n > limit:
                    raise SdkError("%s is larger than %d MiB" % (url.rsplit("/", 1)[-1], limit >> 20))
                h.update(b)
                f.write(b)
        return h.hexdigest()
    return _retry(url, get)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def sums(text):
    out = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) == 2 and re.fullmatch(r"[0-9a-f]{64}", f[0]):
            out[f[1].lstrip("*")] = f[0]
    return out


def check_sha(name, got, sums_text, digest=""):
    """Stop unless `got` is the SHA-256 SHA256SUMS lists for `name` and, when given, GitHub's digest ("sha256:<hex>")."""
    want = sums(sums_text).get(name)
    if not want:
        raise SdkError("SHA256SUMS does not list %s" % name)
    if want != got:
        raise SdkError("%s has SHA-256 %s, SHA256SUMS says %s" % (name, got, want))
    if digest and digest != "sha256:" + got:
        raise SdkError("%s has SHA-256 %s, GitHub lists %s" % (name, got, digest))


def fetch_release(dest, repo, api=API, token="", find=find_newest, get=download):
    """The newest SDK release's SHA256SUMS and tarball into dest, checked. Returns {release, repository, tarball, sha256, path}."""
    best = find(repo, api=api, token=token)
    if best is None:
        raise SdkError("%s lists no complete sdk-X.Y.Z release (no draft, no pre-release, tarball and SHA256SUMS)" % repo)
    tag, version, rel = best
    assets = {a["name"]: a for a in rel.get("assets") or []}
    name = tarball_of(version)
    sp = os.path.join(dest, "SHA256SUMS")
    got = get(assets["SHA256SUMS"]["browser_download_url"], sp, limit=1 << 20)
    d = assets["SHA256SUMS"].get("digest") or ""
    if d and d != "sha256:" + got:
        raise SdkError("%s SHA256SUMS has SHA-256 %s, GitHub lists %s" % (tag, got, d))
    tp = os.path.join(dest, name)
    got = get(assets[name]["browser_download_url"], tp)
    with open(sp, encoding="utf-8") as f:
        check_sha(name, got, f.read(), assets[name].get("digest") or "")
    return {"release": tag, "repository": repo, "tarball": name, "sha256": got, "path": tp}


def local_tarball(where):
    """A local tarball (a file, or the one trx64-sdk-*.tar.gz of a folder), checked against the SHA256SUMS beside it."""
    if os.path.isdir(where):
        names = sorted(n for n in os.listdir(where) if TARBALL_RE.match(n))
        if len(names) != 1:
            raise SdkError("%s holds %d SDK tarballs (%s), not one: python3 -I tools/sdktools.py --fetch %s" % (where, len(names), ", ".join(names) or "none", where))
        where = os.path.join(where, names[0])
    if not os.path.isfile(where):
        raise SdkError("%s does not exist: python3 -I tools/sdktools.py --fetch <folder> puts the newest SDK release there" % where)
    name = os.path.basename(where)
    m = TARBALL_RE.match(name)
    if not m:
        raise SdkError("%s is not named trx64-sdk-X.Y.Z.tar.gz" % name)
    sp = os.path.join(os.path.dirname(where), "SHA256SUMS")
    if not os.path.isfile(sp):
        raise SdkError("no SHA256SUMS beside %s" % where)
    got = sha256(where)
    with open(sp, encoding="utf-8") as f:
        check_sha(name, got, f.read())
    return {"release": "sdk-%s" % m.group(1), "repository": "local %s" % os.path.dirname(os.path.abspath(where)), "tarball": name, "sha256": got,
            "path": where}


def _wanted(rel):
    """VERSION, a file directly in tools/ or in gateware/ (rel: the path below the top folder)."""
    parts = rel.split("/")
    return rel == "VERSION" or (len(parts) == 2 and parts[0] in ("tools", "gateware") and parts[1] not in ("", ".", ".."))


def unpack(tgz, version, dest):
    """The files the check reads (_wanted) of the tarball into dest/trx64-sdk-<version>/; returns that folder. Every member a regular file or
    a folder below the top folder (no absolute or .. path, no link, no device), the unpacked files at most MAX_UNPACKED bytes in all."""
    top = "trx64-sdk-%s" % version
    total = 0
    with tarfile.open(tgz) as t:
        for mem in t.getmembers():
            n = mem.name
            if os.path.isabs(n) or ".." in n.split("/") or not (n == top or n.startswith(top + "/")):
                raise SdkError("%s holds the path %r outside %s/" % (os.path.basename(tgz), safe(n), top))
            if not (mem.isfile() or mem.isdir()):
                raise SdkError("%s holds %r, a link or special file (the SDK has regular files only)" % (os.path.basename(tgz), safe(n)))
            rel = n[len(top) + 1:]
            if not mem.isfile() or not _wanted(rel):
                continue
            total += mem.size
            if total > MAX_UNPACKED:
                raise SdkError("%s: the files the check reads are larger than %d MiB" % (os.path.basename(tgz), MAX_UNPACKED >> 20))
            out = os.path.join(dest, top, *rel.split("/"))
            os.makedirs(os.path.dirname(out), exist_ok=True)
            src = t.extractfile(mem)
            with open(out, "wb") as f:
                shutil.copyfileobj(src, f)
    root = os.path.join(dest, top)
    v = {}
    try:
        with open(os.path.join(root, "VERSION"), encoding="utf-8") as f:
            for line in f:
                k, _, val = line.strip().partition(" ")
                v[k] = val.strip()
    except OSError:
        raise SdkError("%s has no VERSION" % os.path.basename(tgz))
    if v.get("sdk") != version:
        raise SdkError("%s's VERSION says sdk %s" % (os.path.basename(tgz), v.get("sdk")))
    for m in MODULES:
        if not os.path.isfile(os.path.join(root, "tools", m + ".py")):
            raise SdkError("%s has no tools/%s.py" % (os.path.basename(tgz), m))
    if not os.path.isfile(os.path.join(root, "gateware", "host.toml")):
        raise SdkError("%s has no gateware/host.toml" % os.path.basename(tgz))
    return root


def prepare(work, env=None, find=find_newest, get=download):
    """The tarball (REGISTRY_SDK_TARBALL, else the newest release) checked and unpacked below work: (facts, the unpacked folder)."""
    env = os.environ if env is None else env
    if env.get("REGISTRY_SDK_TARBALL"):
        facts = local_tarball(env["REGISTRY_SDK_TARBALL"])
    else:
        facts = fetch_release(work, repository(env), env.get("RELEASES_API") or API, env.get("GH_TOKEN", ""), find, get)
    return facts, unpack(facts["path"], facts["release"][len("sdk-"):], work)


SECRET_NAMES = ("REGISTRY_SSH_KEY", "REGISTRY_TOKEN", "REGISTRY_APP_KEY", "GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_RUNTIME_TOKEN",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "SSH_AUTH_SOCK")
SECRET_PARTS = ("TOKEN", "KEY", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH")


def child_env(env=None):
    """The environment of the SDK's child: the caller's, without SECRET_NAMES and without any name holding one of SECRET_PARTS (any case)."""
    env = os.environ if env is None else env
    return {k: v for k, v in env.items() if k.upper() not in SECRET_NAMES and not any(p in k.upper() for p in SECRET_PARTS)}


class ToolError(Exception):
    """An exception the SDK's code raised in the child: kind (its type name) and text, both through common.safe."""

    def __init__(self, kind, text):
        kind, text = safe(kind), safe(text)
        super().__init__("%s: %s" % (kind, text))
        self.kind, self.text = kind, text


def _shield():
    """Linux: no child as root (RLIMIT_NPROC, the child's guard against starting a process, does not bind root); this process becomes
    non-dumpable before its first child, so a process of the same user (the child) cannot read its /proc/<pid>/environ, mem or fd,
    where the caller's secrets are. The non-dumpable switch once per process."""
    if not sys.platform.startswith("linux"):
        return
    if os.geteuid() == 0:
        raise SdkError("this process runs as root, where RLIMIT_NPROC binds nothing: the SDK's code is not run (run the check as a user)")
    if _loaded.get("shield"):
        return
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    u = ctypes.c_ulong
    if libc.prctl(ctypes.c_int(PR_SET_DUMPABLE), u(0), u(0), u(0), u(0)) != 0:
        raise SdkError("prctl(PR_SET_DUMPABLE, 0): errno %d; the SDK's code is not run" % ctypes.get_errno())
    _loaded["shield"] = True


def _runner_files():
    """{name: (device, inode, size, mtime) or None} of the runner files named in this process's environment (lstat: a link put in
    its place is a change)."""
    out = {}
    for k in RUNNER_FILES:
        p = os.environ.get(k)
        if not p:
            continue
        try:
            st = os.lstat(p)
            out[k] = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        except OSError:
            out[k] = None
    return out


def runner_files_unchanged():
    """SdkError when a runner file (GITHUB_ENV, GITHUB_PATH, GITHUB_OUTPUT, GITHUB_STEP_SUMMARY) differs in device, inode, size or mtime
    from what this process recorded before its first child; nothing before the first child. A caller that writes one of them itself
    calls this first (publish_entry), every _spawn after its child."""
    before = _loaded.get("runner_files")
    if before is None:
        return
    now = _runner_files()
    changed = sorted(k for k in set(before) | set(now) if before.get(k) != now.get(k))
    if changed:
        raise SdkError("%s changed while the SDK's code ran (device, inode, size or mtime): the run stops" % ", ".join("$" + k for k in changed))


def _relay(lines):
    """The child's stderr, each line with the prefix "sdk| " and through safe(), between ::stop-commands::<token> and ::<token>::: the
    runner takes no line of it as a workflow command; the token is made here, after the child ended, so the child cannot know it."""
    if not lines:
        return
    tok = secrets.token_hex(16)
    print("::stop-commands::%s" % tok, file=sys.stderr)
    for line in lines:
        print("sdk| " + safe(line), file=sys.stderr)
    print("::%s::" % tok, file=sys.stderr, flush=True)


def _spawn(root, op, blob=b"", **args):
    """One call of tools/sdkchild.py on the SDK unpacked at root; returns its result. ToolError: the SDK's code raised; SdkError: the child gave
    no result, or a runner file changed (runner_files_unchanged)."""
    _shield()
    if "runner_files" not in _loaded:
        _loaded["runner_files"] = _runner_files()       # before the first child
    req = json.dumps({"op": op, "root": root, "args": args}).encode() + b"\n" + blob
    try:
        p = subprocess.run([sys.executable, "-I", "-B", CHILD], input=req, capture_output=True, env=child_env(), cwd=root, timeout=CHILD_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise SdkError("the SDK's %s did not finish in %d s" % (op, CHILD_TIMEOUT))
    except OSError as e:
        raise SdkError("the SDK's child cannot start: %s" % e)
    err = p.stderr.decode("utf-8", "replace").splitlines()
    _relay(err)
    runner_files_unchanged()
    try:
        res = json.loads(p.stdout) if p.returncode == 0 else None
    except ValueError:
        res = None
    if not isinstance(res, dict) or not ({"result", "error", "sdk_error"} & set(res)):
        raise SdkError("the SDK's %s ended with exit code %d and no result%s" % (op, p.returncode, (": " + safe(err[-1])[:200]) if err else ""))
    if "sdk_error" in res:
        raise SdkError("the SDK's %s: %s" % (op, safe(res["sdk_error"])))
    if "error" in res:
        e = res["error"]
        raise ToolError(*(e if isinstance(e, list) and len(e) == 2 else ["?", e]))
    return res["result"]


def ready(env=None):
    """The SDK, prepared once per process: the tarball checked and unpacked, then a child confirms that cor_pack, descrec and libtab load from
    its tools/ and that descrec reads its gateware/host.toml. Returns the facts: release, repository, tarball, sha256, path, root and the child's facts.
    A failure is kept: every later call raises the same SdkError at once (an outage fails the run fast, not once per .cor)."""
    if "forbid" in _loaded:
        raise SdkError(_loaded["forbid"])
    if "facts" in _loaded:
        return dict(_loaded["facts"])
    if "failed" in _loaded:
        raise SdkError(_loaded["failed"])
    try:
        return _ready(env)
    except SdkError as e:
        _loaded["failed"] = str(e)
        raise


def _ready(env):
    work = tempfile.mkdtemp(prefix="registry-sdk-")
    atexit.register(shutil.rmtree, work, True)
    try:
        facts, root = prepare(work, env)
    except (SdkError, OSError, tarfile.TarError) as e:
        raise SdkError("the SDK tools for the .cor check: %s" % e)
    for m in MODULES:              # compiled here, never run here: each child loads the bytecode instead of compiling the source again
        try:
            py_compile.compile(os.path.join(root, "tools", m + ".py"), doraise=True)
        except (py_compile.PyCompileError, OSError):
            pass                    # the child meets the same error and reports it
    try:
        got = _spawn(root, "facts")
    except ToolError as e:
        raise SdkError("the SDK tools for the .cor check: %s" % e)
    if not isinstance(got, dict) or not all(isinstance(got.get(k), str) for k in FACTS):
        raise SdkError("the SDK's child gave no facts (%s)" % ", ".join(FACTS))
    got = {k: got[k] for k in FACTS}
    tools = os.path.realpath(os.path.join(root, "tools")) + os.sep
    for m in MODULES:
        if not os.path.realpath(got[m]).startswith(tools):
            raise SdkError("the SDK's child loaded %s from %s, not from the SDK's tools/" % (m, safe(got[m])))
    host = os.path.realpath(os.path.join(root, "gateware", "host.toml"))
    if os.path.realpath(got["host_toml"]) != host:
        raise SdkError("the SDK's descrec reads %s, not the SDK's gateware/host.toml" % safe(got["host_toml"]))
    print("sdktools: %s (%s), %s sha256 %s, checked" % (facts["release"], facts["repository"], facts["tarball"], facts["sha256"]), file=sys.stderr)
    _loaded["facts"] = dict(facts, root=root, **got)
    return dict(_loaded["facts"])


def forbid(why):
    """From now on this process runs none of the SDK's code: ready() and call() raise SdkError(why) (publish-entry's send job)."""
    _loaded["forbid"] = why


def call(op, blob=b"", **args):
    """tools/sdkchild.py's `op` on the SDK of ready(), in a child process (see there); raises ToolError or SdkError."""
    return _spawn(ready()["root"], op, blob, **args)


def facts():
    """What ready() took; {} before it ran."""
    return dict(_loaded.get("facts") or {})


def main(argv):
    if len(argv) == 2 and argv[0] == "--fetch":
        dest = argv[1]
        os.makedirs(dest, exist_ok=True)
        with tempfile.TemporaryDirectory() as td:
            f = fetch_release(td, repository(), os.environ.get("RELEASES_API") or API, os.environ.get("GH_TOKEN", ""))
            for n in os.listdir(dest):
                if TARBALL_RE.match(n):
                    os.remove(os.path.join(dest, n))
            shutil.copyfile(os.path.join(td, "SHA256SUMS"), os.path.join(dest, "SHA256SUMS"))
            shutil.copyfile(f["path"], os.path.join(dest, f["tarball"]))
        print("sdktools: %s %s sha256 %s into %s" % (f["release"], f["tarball"], f["sha256"], dest))
        return 0
    if argv:
        print(__doc__)
        return 2
    f = ready()
    print("sdktools: the .cor check takes %s of %s: %s sha256 %s" % (f["release"], f["repository"], f["tarball"], f["sha256"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except SdkError as e:
        sys.exit("sdktools: %s" % e)
