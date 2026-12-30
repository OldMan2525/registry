"""The .cor check (T239.4.1 S5): `cor_pack.py check` of the newest SDK release (tools/sdktools.py, T321 S1), then the entry's id, version and
part against the manifest. The SDK's code runs in a child process without the caller's secrets (tools/sdkchild.py, op cor_check); this module
gets the manifest back as JSON. An SDK of 0.8.3 or older compares a large core's bitstream with IDCODE_XC7A50T only; the child sets that constant
to the part's IDCODE for the call. A newer one (cor_pack.PARTS, MultiCore T239.4.4 P4) takes the part from the manifest.
cor_pack reads and checks the hooks records 9 and 10 itself; corhooks reads them beside it for hookscheck.

    python3 -I tools/corcheck.py FILE.cor ...     the check the pull request runs on each file (with its hooks against free-sources.toml);
                                                  for a file that passes, the lines of its entry: id, name and the part's table (T321 P10)
"""
import hashlib
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)       # run as a script under -I: the modules beside it are not on the path
import corhooks  # noqa: E402
import sdktools  # noqa: E402
from common import IDCODE_MASK, PARTS, part_of_idcode, safe  # noqa: E402


def check(blob, entry_id, version, part, info=None):
    """(hooks {"pre","post"}, errors) for the bytes of a .cor that an entry lists under `part` ('t50' or 't100').
    info: a dict that receives rom_rows, the number of ROM rows of the file's description (T394 D11), when the SDK reads the file.
    A file that makes the readers raise (struct.error, UnicodeDecodeError, ...) is a finding naming the exception, never a crash.
    An SDK that cannot be had, or a child that gives no result, raises sdktools.SdkError: that is no finding about the file."""
    sdktools.ready()
    try:
        return _check(blob, entry_id, version, part, info)
    except sdktools.SdkError:
        raise
    except Exception as e:      # the input is arbitrary bytes from the internet: fail closed with a named finding
        return {}, ["cor: unreadable file (%s: %s)" % (type(e).__name__, str(e)[:120])]


def _check(blob, entry_id, version, part, info):
    try:
        hooks, errs = corhooks.read(blob)
    except corhooks.CorFormat as e:
        return {}, ["cor: %s" % e]
    try:
        r = sdktools.call("cor_check", blob, idcode=PARTS[part]["idcode"])
    except sdktools.ToolError as e:      # the SDK's reader raised
        return {}, ["cor: unreadable file (%s: %s)" % (e.kind, e.text[:120])]
    if "cor_error" in r:
        return hooks, ["cor_pack check: %s" % r["cor_error"]] + errs
    m = r["manifest"]
    if info is not None:
        info["rom_rows"] = r["rom_rows"]
    if m.get("kind") != r["kind_large"]:
        errs.append("cor: not a large core (kind %r); the registry lists large cores" % m.get("kind"))
    if m.get("id") != entry_id:
        errs.append("cor: manifest id '%s' differs from the entry's id '%s'" % (m.get("id"), entry_id))
    if m.get("version") != version:
        errs.append("cor: manifest version '%s' differs from the entry's version '%s'" % (m.get("version"), version))
    try:
        idc = int(m.get("idcode", ""), 16)
    except ValueError:
        idc = None
    if idc is None or (idc ^ PARTS[part]["idcode"]) & IDCODE_MASK:
        errs.append("cor: manifest IDCODE %s is not the part %s (%08x)" % (m.get("idcode"), part, PARTS[part]["idcode"]))
    if m.get("fpga") != PARTS[part]["fpga"]:
        errs.append("cor: manifest fpga '%s' is not %s" % (m.get("fpga"), PARTS[part]["fpga"]))
    return hooks, errs


def entry_lines(path, blob, m, part):
    """The lines of a way-1 entry for one file that passed: what comes from the file; state, maintainer, repository and the url's
    owner, repository and tag are the maintainer's."""
    q = json.dumps
    return ["id = %s" % q(m["id"]), "name = %s" % q(m.get("name") or m["id"]), 'kind = "core"', "", "[%s]" % part, "version = %s" % q(m["version"]),
            'url = "https://github.com/<owner>/<repo>/releases/download/<tag>/%s"' % os.path.basename(path), "size = %d" % len(blob),
            "sha256 = %s" % q(hashlib.sha256(blob).hexdigest()), "idcode = %s" % q(m["idcode"].lower())]


def main(argv):
    import entry as entrymod
    import hookscheck
    if not argv or any(a.startswith("-") for a in argv):
        print(__doc__)
        return 2
    with open(os.path.join(os.path.dirname(_HERE), "free-sources.toml"), encoding="utf-8") as f:
        hosts, errs = hookscheck.free_hosts(f.read())
    if errs:
        print("FAIL free-sources.toml: %s" % safe("; ".join(errs)))
        return 1
    sys.path[:] = [p for p in sys.path if p != _HERE]      # as checkpr.py: no later import looks into tools/
    bad = 0
    for path in argv:
        n = os.path.basename(path)
        with open(path, "rb") as f:
            blob = f.read()
        try:
            recs = corhooks.split(blob)
            m = json.loads(recs[0][1]) if recs and recs[0][0] == 1 else {}
        except (corhooks.CorFormat, ValueError) as e:
            print("FAIL %s: not a core file (%s)" % (safe(n), safe(e)))
            bad += 1
            continue
        if not isinstance(m, dict) or not m.get("id") or not m.get("idcode"):
            print("FAIL %s: no id or idcode in its manifest (a partial .cor, not a large core)" % safe(n))
            bad += 1
            continue
        part = part_of_idcode(m["idcode"])
        errs = [] if part else ["manifest IDCODE %s is neither the XC7A50T nor the XC7A100T" % m["idcode"]]
        if not isinstance(m.get("version"), str) or not entrymod.SEMVER_RE.fullmatch(m["version"]):
            errs.append("version %r is not SemVer" % (m.get("version"),))
        if not errs:
            hooks, errs = check(blob, m["id"], m["version"], part)
            errs += hookscheck.check_hooks(hooks, hosts)
        if errs:
            bad += 1
            for e in errs:
                print("FAIL %s: %s" % (safe(n), safe(e)))
            continue
        print("PASS %s: the registry's .cor check (%s); its entry:\n%s\n" % (safe(n), sdktools.facts().get("release"), "\n".join(safe(x) for x in entry_lines(path, blob, m, part))))
    return 1 if bad else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except sdktools.SdkError as e:
        sys.exit("corcheck: %s" % e)
