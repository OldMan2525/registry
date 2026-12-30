#!/usr/bin/env python3
"""The pull request check (T239.4.1 P3). Runs from the default branch's copy of the tools; the pull request's files are read as DATA
from --head (a checkout of the pull request, never run). Usage:
  checkpr.py --head DIR --base DIR --files changed.json [--offline]
changed.json: [{"filename": "cores/x.toml", "status": "added"}, ...] as `gh api repos/R/pulls/N/files` gives it.
--base DIR: the default branch checkout (free-sources.toml is read from there, not from the pull request)."""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import corcheck  # noqa: E402
import download  # noqa: E402
import entry as entrymod  # noqa: E402
import filerule  # noqa: E402
import firmware  # noqa: E402
import hookscheck  # noqa: E402
import mergepolicy  # noqa: E402
import notes  # noqa: E402
import releasecheck  # noqa: E402
import txpcheck  # noqa: E402
import txucheck  # noqa: E402
import urlrule  # noqa: E402
from common import MAX_ENTRIES_PER_PR, MAX_LIST, RegError, safe  # noqa: E402

ENTRY = "cores/"


def _read(root, rel):
    p = os.path.join(root, rel)
    if os.path.islink(p):
        raise RegError("%s: a symbolic link" % rel)
    with open(p, "rb") as f:
        return f.read()


def _check_part(p, d, part, hosts, fetch, offline, release, known=(), info=None):
    errs = []
    t = d[part]
    where = "%s [%s]" % (p, part)
    ue = urlrule.check(t["url"], d["kind"])
    errs += ["%s: %s" % (where, x) for x in ue]
    if ue or offline:
        return errs
    owner, repo, tag = urlrule.release_of(t["url"])
    try:
        re_ = releasecheck.check(d["id"], owner, repo, tag, release)
    except RegError as ex:
        re_ = ["%s: %s" % (d["id"], ex)]
    errs += ["%s: %s" % (where, x) for x in re_]
    if re_:
        return errs
    try:
        data = fetch(t["url"])
    except RegError as ex:
        errs.append("%s: %s" % (where, ex))
        return errs
    ve = download.verify(data, t["size"], t["sha256"])
    errs += ["%s: %s" % (where, x) for x in ve]
    if ve:
        return errs
    if d["kind"] == "host":
        errs += ["%s: %s" % (where, x) for x in txucheck.check(data, t["version"], part)]
        return errs
    if d["kind"] == "patch":
        errs += ["%s: %s" % (where, x) for x in txpcheck.check(data, d, part, known)]
        return errs
    hooks, ce = corcheck.check(data, d["id"], t["version"], part, info)
    errs += ["%s: %s" % (where, x) for x in ce]
    errs += ["%s: %s" % (where, x) for x in hookscheck.check_hooks(hooks, hosts)]
    return errs


def _check_entry(p, d, hosts, fetch, offline, release, head, unchanged=(), warn=None, known=()):
    """Every table of the entry is checked. A table the default branch has as it is (unchanged: a part this release did not bring, kept by publish_entry)
    turns into a warning: its old file may be gone, or a newer check may refuse it, and that is not this pull request's doing. A changed table is checked fully.
    A changed table whose .cor lists no ROM file, without `roms` in notes/<id>.toml of the pull request's checkout `head`, is a warning too (T394 D11)."""
    errs, got, bare = [], {}, []

    def once(url):                                            # a patch is one file for every part: read once
        if url not in got:
            got[url] = fetch(url)
        return got[url]
    for part in entrymod.parts_of(d):
        info = {}
        pe = _check_part(p, d, part, hosts, once if d["kind"] == "patch" else fetch, offline, release, known, info)
        if part in unchanged and warn is not None:
            warn.extend("a table that did not change: " + x for x in pe)
        else:
            errs += pe
            if part not in unchanged and info.get("rom_rows") == 0:
                bare.append("[%s]" % part)
    if bare and warn is not None and not notes.has_roms(head, d["id"]):
        warn.append('%s: the .cor of %s lists no ROM file: say what the core needs in notes/%s.toml, with the line roms = "none" '
                    'or one sentence, roms = "..."' % (p, " and ".join(bare), d["id"]))
    return errs


def _unchanged_parts(p, d, base):
    """The parts whose table of cores/<id>.toml is the same in the default branch checkout (--base) as in the pull request."""
    try:
        old, _ = entrymod.validate(_read(base, p).decode("utf-8"), p)
    except (OSError, RegError, UnicodeDecodeError):
        return ()
    if old is None:
        return ()
    return tuple(x for x in entrymod.parts_of(d) if x in entrymod.parts_of(old) and old[x] == d[x])


def check(head, base, files, fetch=download.fetch, offline=False, release=releasecheck.lookup, warn=None):
    """Error lines for the pull request: files = [(path, status)]. Findings are plain text; the caller escapes them for the log. warn: a list that
    receives the warnings (_check_entry)."""
    if not files:
        return ["the pull request lists no changed file (a failed file list is not a green check)"]
    errs = []
    for p, _ in files:
        if p.startswith("/") or ".." in p.split("/") or "\0" in p:
            return ["%s: path outside the repository" % p]

    def reader(rel):
        try:
            return _read(head, rel)
        except (OSError, RegError):
            return None
    kept = []
    for p, st in files:
        full = os.path.join(head, p)
        if st != "removed" and os.path.islink(full):
            errs.append("%s: a symbolic link" % p)
        elif st != "removed" and os.path.exists(full) and not os.path.isfile(full):
            errs.append("%s: not a regular file" % p)
        else:
            kept.append((p, st))
    errs += filerule.check_files(kept, reader)
    # a changed maintainers.toml or core-ids.toml must parse, or every signed pull request after its merge would wait (T239.4.1 D6)
    for name, parse in (("maintainers.toml", mergepolicy.parse_maintainers), (mergepolicy.CORE_IDS, mergepolicy.parse_core_ids)):
        if any(p == name and st != "removed" for p, st in kept):
            try:
                b = _read(head, name)
                errs += ["%s: over %d bytes" % (name, MAX_LIST)] if len(b) > MAX_LIST else parse(b.decode("utf-8"))[1]
            except (OSError, RegError, UnicodeDecodeError) as e:
                errs.append("%s: %s" % (name, e))
    for p, st in kept:
        if st != "removed" and p.startswith(notes.FOLDER) and p.endswith(".toml"):
            data, m = reader(p), notes.PATH_RE.fullmatch(p)
            if data is None:
                errs.append("%s: cannot be read" % p)
            else:
                errs += notes.check(p, data, bool(m) and os.path.isfile(os.path.join(head, ENTRY + m.group(1) + ".toml")))
    # free sources from the default branch
    try:
        hosts, e = hookscheck.free_hosts(_read(base, "free-sources.toml").decode("utf-8"))
        errs += e
    except (OSError, RegError, UnicodeDecodeError) as e:
        hosts = set()
        errs.append("free-sources.toml: %s" % e)
    try:                                                      # T379: the bitstreams a patch may name; without the list every patch is refused, a core is not
        known = firmware.known_of(firmware.load(os.path.join(base, "firmware.json")))
    except RegError:
        known = []
    # every entry of the head, for the id check
    texts = {}
    cdir = os.path.join(head, "cores")
    for n in sorted(os.listdir(cdir)) if os.path.isdir(cdir) else []:
        full = os.path.join(cdir, n)
        if n.endswith(".toml") and os.path.isfile(full) and not os.path.islink(full):
            try:
                texts[ENTRY + n] = _read(head, ENTRY + n).decode("utf-8")
            except (OSError, UnicodeDecodeError):
                pass                      # named by filerule when it is a changed file
    ents, e = entrymod.validate_set(texts)
    changed = [p for p, s in kept if s != "removed" and p.startswith(ENTRY) and p.endswith(".toml") and p.count("/") == 1]
    if len(changed) > MAX_ENTRIES_PER_PR:
        errs.append("%d entries in one pull request, at most %d" % (len(changed), MAX_ENTRIES_PER_PR))
        return errs
    errs += [x for x in e if any(x.startswith(c + ":") for c in changed)]
    for p, s in kept:
        if p.startswith(ENTRY) and p.endswith(".toml.sig") and s != "removed":
            if not os.path.exists(os.path.join(head, p[:-4])):
                errs.append("%s: a signature without its entry" % p)
    for p in changed:
        d = ents.get(p)
        if d is None:
            continue
        try:
            errs += _check_entry(p, d, hosts, fetch, offline, release, head, _unchanged_parts(p, d, base), warn, known)
        except Exception as ex:      # fail closed: a crash is a finding, never a green check
            errs.append("%s: internal error while checking (%s: %s)" % (p, type(ex).__name__, str(ex)[:120]))
    return errs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--head", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--files", required=True)
    ap.add_argument("--offline", action="store_true", help="no downloads, no release lookup (S3, S5, S6 skipped)")
    a = ap.parse_args(argv)
    try:
        with open(a.files) as f:
            files = [(x["filename"], x["status"]) for x in json.load(f)]
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("FAIL the file list cannot be read: %s" % safe(e))
        return 1
    warns = []
    errs = check(a.head, a.base, files, offline=a.offline, warn=warns)
    for w in warns:
        print("WARN " + safe(w))
    for e in errs:
        print("FAIL " + safe(e))
    print("%d finding(s)" % len(errs))
    return 1 if errs else 0


if __name__ == "__main__":
    # every registry module is loaded: a later import (the standard library's) never looks into tools/, where the SDK's child can place links
    sys.path[:] = [p for p in sys.path if p != HERE]
    sys.exit(main())
