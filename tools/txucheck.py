"""The check of a host update (.txu) an entry of the kind host lists (T53): the vendored txu_pack reads it in the child (tools/sdkchild.py, op txu_read: header, CRC,
sizes against the slots of its part, SHA-256 of every part), then version, IDCODE and the application's flash address against the entry's part."""
import sdktools
from common import IDCODE_MASK, PARTS


def read(blob):
    """({"version", "idcode" (int), "app_addr" (int or None: no application in it)}, error or None)."""
    try:
        m = sdktools.call("txu_read", blob)
    except sdktools.ToolError as e:
        return None, "unreadable file (%s: %s)" % (e.kind, e.text[:120])
    if "refused" in m:
        return None, m["refused"]
    if m.get("no_host"):
        return None, "no host part"
    if m["idcode"] is None:
        return None, "no IDCODE in the host bitstream"
    return m, None


def part_errors(m, part):
    """The bitstream and the application's address of a read .txu against the part."""
    p = PARTS[part]
    errs = []
    if (m["idcode"] ^ p["idcode"]) & IDCODE_MASK:
        errs.append("txu: the host bitstream's IDCODE %08x is not the part %s (%08x)" % (m["idcode"], part, p["idcode"]))
    if m["app_addr"] is not None and m["app_addr"] != p["app"]:
        errs.append("txu: the application goes to flash 0x%06X, on the part %s it lies at 0x%06X" % (m["app_addr"], part, p["app"]))
    return errs


def check(blob, version, part):
    """Error lines for the bytes of a .txu that an entry lists under `part` with `version`."""
    m, err = read(blob)
    if err:
        return ["txu: %s" % err]
    errs = part_errors(m, part)
    if m["version"] != version:
        errs.append("txu: the file's version '%s' differs from the entry's version '%s'" % (m["version"], version))
    return errs
