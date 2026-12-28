"""The check of an app patch (.txp) an entry of the kind patch lists (T379). The format is MultiCore's (tools/txp_pack.py there, T271): "TRXTXP01", the length of
the rest, the records 1 (manifest, JSON) and 3 (application). A .txp carries no bitstream; its `bits` name the ones it runs on by SHA-256, one per FPGA. This
is a reader of its own in plain Python: no code of the SDK runs, so publish-entry's job `send` may use it too."""
import hashlib
import json
import re
import struct

import entry as entrymod
from common import part_of_idcode, safe

MAGIC = b"TRXTXP01"
FORMAT = 1
APP_ADDR = 0x30000
APP_MAX = 0x400000
MANIFEST_MAX = 4096
MAX_BITS = 4                                                  # the host reads at most 4 (txp.h TXP_BITS_MAX)
ESP_RE = re.compile(r"[vV]?\d{1,5}\.\d{1,5}")


class TxpError(Exception):
    pass


def _once(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("key %r twice" % k)
        d[k] = v
    return d


def _text(m, k, opt=False):
    v = m.get(k)
    if not (v is None and opt) and not entrymod._text_ok(v, 63):
        raise TxpError("manifest: %s is not 1 to 63 printable ASCII characters" % k)


def read(blob):
    """The manifest of a .txp the host takes, with "parts": {"t50": bitstream SHA-256, ...}; TxpError with the reason for any other file."""
    if len(blob) < 28 or blob[:8] != MAGIC:
        raise TxpError("not an app patch (magic)")
    if struct.unpack("<I", blob[8:12])[0] != len(blob) - 12:
        raise TxpError("the length field does not match the file")
    t, n = struct.unpack("<II", blob[12:20])
    if t != 1 or n > MANIFEST_MAX or 28 + n > len(blob):
        raise TxpError("the first record is not a manifest of at most %d bytes" % MANIFEST_MAX)
    man, app = blob[20:20 + n], blob[28 + n:]
    if struct.unpack("<II", blob[20 + n:28 + n]) != (3, len(app)):
        raise TxpError("the second record is not the application, or is not the last one")
    try:
        m = json.loads(man, object_pairs_hook=_once)
    except (ValueError, RecursionError) as e:
        raise TxpError("the manifest is not JSON: %s" % safe(e))
    if not isinstance(m, dict) or m.get("format") != FORMAT:
        raise TxpError("the manifest is not of format %d" % FORMAT)
    for k in ("name", "version", "esp_version"):
        _text(m, k)
    for k in ("author", "esp_tested", "app_commit"):
        _text(m, k, opt=True)
    if not ESP_RE.fullmatch(m["esp_version"]):
        raise TxpError("manifest: esp_version is not <major>.<minor>")
    base = m.get("base")
    if not isinstance(base, dict):
        raise TxpError("manifest: no base")
    _text(base, "product")
    _text(base, "version")
    if m.get("app_load") != APP_ADDR or m.get("app_entry") != APP_ADDR:
        raise TxpError("manifest: app_load and app_entry must be %d" % APP_ADDR)
    if not 0 < len(app) <= APP_MAX or m.get("app_size") != len(app) or m.get("app_sha256") != hashlib.sha256(app).hexdigest():
        raise TxpError("the application is not the one the manifest names (app_size, app_sha256)")
    bits, parts = m.get("bits"), {}
    if not isinstance(bits, list) or not 0 < len(bits) <= MAX_BITS:
        raise TxpError("manifest: bits must name 1 to %d bitstreams" % MAX_BITS)
    for b in bits:
        ok = isinstance(b, dict) and isinstance(b.get("idcode"), str) and entrymod.IDCODE_RE.fullmatch(b["idcode"]) and isinstance(b.get("sha256"), str) and entrymod.SHA_RE.fullmatch(b["sha256"])
        part = part_of_idcode(b["idcode"]) if ok else None
        if part is None or part in parts:
            raise TxpError("manifest: every bits entry needs the idcode of an FPGA part of its own (8 hex digits) and a sha256 (64 hex digits)")
        parts[part] = b["sha256"]
    return dict(m, parts=parts)


def check(blob, d, part, known):
    """Error lines for the bytes of a .txp that the entry d lists under `part`. known: the bitstreams of the makers' firmware (firmware.py known_of)."""
    try:
        m = read(blob)
    except TxpError as e:
        return ["txp: %s" % e]
    errs, t = [], d[part]
    if m["version"] != t["version"]:
        errs.append("txp: the file's version '%s' differs from the entry's version '%s'" % (safe(m["version"]), t["version"]))
    if m["parts"].get(part) != t["bitstream"]:
        errs.append("txp: the file names the bitstream %s for %s, the entry %s" % (m["parts"].get(part), part, t["bitstream"]))
    if not any((k["id"], k["version"]) == (d["firmware"], d["firmware_version"]) and k.get(part) == t["bitstream"] for k in known):
        errs.append("txp: %s %s has another bitstream for %s, or is not in firmware.json's list of known firmware" % (d["firmware"], d["firmware_version"], part))
    return errs
