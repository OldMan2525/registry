#!/usr/bin/env python3
"""The makers' own firmware in the index (T374): reads the two download pages once a day and writes firmware.json: for each maker the version on top of the page, its link, size
and SHA-256, and where in the zip the file for each FPGA part lies. Links and version data only: the zip is read in memory and thrown away, no copy of a firmware is
kept or published. The board downloads from the maker's site and checks what it got against the SHA-256.
Usage: firmware.py [--file firmware.json]      exit 0: the file is current (written when something changed), 1: a page or a file could not be read (its old entry stays)"""
import argparse
import hashlib
import io
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import MAX_FILE, PARTS, RegError, part_of_idcode, safe  # noqa: E402

FORMAT = 1
AGENT = "firmware-link-check/1.0"          # a neutral client name: no person, no address
MAX_PAGE = 2 * 1024 * 1024
MAX_MEMBER = 32 * 1024 * 1024
ID_PREFIX = "fw-"                          # reserved: no core entry takes such an id (entry.py)
# one row per maker: the page that links the files, and the exact form of a link; group 1 is the version. A link of any other form is not taken.
SOURCES = (
    {"id": "fw-commodore", "name": "Commodore firmware", "site": "commodore.net", "page": "https://commodore.net/downloads/",
     "link": r"https://downloads\.commodore\.net/firmware/c64u_v(\d{1,4}(?:\.\d{1,4}){1,3}[a-z]?)\.zip"},
    {"id": "fw-gideon", "name": "Gideon firmware", "site": "ultimate64.com", "page": "https://ultimate64.com/Firmware",
     "link": r"https://github\.com/GideonZ/ultimate_releases/raw/master/ultimate_(\d{1,4}\.\d{1,4}[a-z]?)\.zip"},
)
FIELDS = ("id", "name", "site", "version", "url", "size", "sha256")
MEMBER_FIELDS = ("offset", "packed", "unpacked")
BIT_MAGIC = bytes.fromhex("00090ff00ff00ff00ff0000001")
KNOWN_FIELDS = {"id", "version"}           # and the parts, each with the SHA-256 of its bitstream
MAX_KNOWN = 64


def bitstreams(body):
    """{part: SHA-256 of the whole .bit file, its header included} of a .cfw: the first one per FPGA part, as the host picks it and as a .txp names it (T271 D7)."""
    out, at = {}, body.find(BIT_MAGIC)
    while at >= 0:
        p, good = at + len(BIT_MAGIC), True
        for k in b"abcd":
            good = good and body[p:p + 1] == bytes([k])
            p += 3 + int.from_bytes(body[p + 1:p + 3], "big") if good else 0
        n = int.from_bytes(body[p + 1:p + 5], "big")
        if good and body[p:p + 1] == b"e" and 0 < n <= len(body) - p - 5:
            end = p + 5 + n
            m = re.search(rb"\x30\x01\x80\x01(....)", body[p:min(end, p + 4096)], re.S)
            part = part_of_idcode(m.group(1).hex()) if m else None
            if part:
                out.setdefault(part, hashlib.sha256(body[at:end]).hexdigest())
            at = body.find(BIT_MAGIC, end)
        else:
            at = body.find(BIT_MAGIC, at + 1)
    return out


def name_of(fid):
    """The name of a maker's firmware by its id."""
    return next((s["name"] for s in SOURCES if s["id"] == fid), fid)


def known_of(obj):
    """[{"id", "version", "t50": sha, "t100": sha}]: every firmware the job has seen, oldest first, by its bitstreams (T379): a patch names its firmware by them."""
    return list((obj or {}).get("known", []))


def belongs(known, parts):
    """The newest known firmware that has each of these bitstreams ({part: sha}), or None."""
    return next((k for k in reversed(known) if parts and all(k.get(p) == s for p, s in parts.items())), None)


def offered(page, link):
    """(version, url) of the first link of that form on the page, or None. The makers put what they offer now on top; a version they take back is no longer there, so the
    order of the page counts and not the highest number."""
    m = re.search(link + r"(?![\w.])", page)
    return (m.group(1), m.group(0)) if m else None


def members(data):
    """{part: {offset, packed, unpacked, bitstream}}: the .cfw of the zip for each FPGA part, found by the IDCODE inside its bitstream. offset is where the member's packed
    bytes (deflate) begin in the zip."""
    out, bits = {}, {}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = [i for i in z.infolist() if i.filename.lower().endswith(".cfw")]
            for i in infos:
                if i.flag_bits & 1 or i.compress_type != zipfile.ZIP_DEFLATED or not 0 < i.file_size <= MAX_MEMBER:
                    raise RegError("%s is not a plain deflated member" % safe(i.filename))
                body = z.read(i)                                    # the CRC is checked here
                for p, s in bitstreams(body).items():
                    bits.setdefault(p, s)
                h = i.header_offset
                off = h + 30 + int.from_bytes(data[h + 26:h + 28], "little") + int.from_bytes(data[h + 28:h + 30], "little")
                for m in re.finditer(rb"\x30\x01\x80\x01(....)", body, re.S):   # the packet that writes the IDCODE register
                    p = part_of_idcode(m.group(1).hex())
                    if p:
                        if out.setdefault(p, {"offset": off, "packed": i.compress_size, "unpacked": i.file_size})["offset"] != off:
                            raise RegError("two files for the part %s" % p)
    except (zipfile.BadZipFile, ValueError, EOFError, OSError) as e:
        raise RegError("not a readable zip: %s" % safe(e))
    if not out:
        raise RegError("no .cfw for a known FPGA part in the zip")
    for p, s in bits.items():
        if p in out:
            out[p]["bitstream"] = s
    return out


def validate(obj):
    """The errors of a firmware.json, [] = usable. The index takes nothing that did not pass."""
    if not isinstance(obj, dict) or obj.get("format") != FORMAT or not isinstance(obj.get("firmware"), list):
        return ["firmware.json: not format %d" % FORMAT]
    errs, seen = [], set()
    src = {s["id"]: s for s in SOURCES}
    known = obj.get("known", [])
    if not isinstance(known, list) or len(known) > MAX_KNOWN or not all(
            isinstance(k, dict) and k.get("id") in src and isinstance(k.get("version"), str) and re.fullmatch(r"[0-9][0-9A-Za-z.]{0,22}", k["version"]) and
            set(k) - KNOWN_FIELDS and set(k) <= KNOWN_FIELDS | set(PARTS) and
            all(isinstance(k[p], str) and re.fullmatch(r"[0-9a-f]{64}", k[p]) for p in set(k) - KNOWN_FIELDS) for k in known):
        errs.append("firmware.json: a row of known is not {id, version, a bitstream's SHA-256 per part}")
    for e in obj["firmware"]:
        s = src.get(e.get("id")) if isinstance(e, dict) else None
        if not s or s["id"] in seen:
            errs.append("firmware.json: an unknown or doubled id")
            continue
        seen.add(s["id"])
        m = re.fullmatch(s["link"], e["url"]) if isinstance(e.get("url"), str) else None
        whole = lambda v, top: isinstance(v, int) and not isinstance(v, bool) and 0 < v <= top    # noqa: E731
        ok = (e.get("name"), e.get("site")) == (s["name"], s["site"]) and m and m.group(1) == e.get("version") and whole(e.get("size"), MAX_FILE) and \
            isinstance(e.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", e["sha256"]) and isinstance(e.get("parts"), dict) and e["parts"] and \
            isinstance(e.get("etag", ""), str) and len(e.get("etag", "")) <= 200 and set(e) <= set(FIELDS) | {"parts", "etag"}
        for p, t in (e.get("parts") or {}).items() if ok else ():
            ok = ok and p in PARTS and isinstance(t, dict) and set(t) - {"bitstream"} == set(MEMBER_FIELDS) and \
                re.fullmatch(r"[0-9a-f]{64}", str(t.get("bitstream", "0" * 64))) and whole(t["offset"], e["size"]) and \
                whole(t["packed"], e["size"] - t["offset"]) and whole(t["unpacked"], MAX_MEMBER)
        if not ok:
            errs.append("firmware.json: %s: a field is missing or has a wrong value" % s["id"])
    return errs


def rows(obj, part):
    """The index rows of a part: flat, one object per firmware."""
    out = []
    for e in sorted(obj["firmware"], key=lambda x: x["id"]) if obj else []:
        if part in e["parts"]:
            r = {k: e[k] for k in FIELDS}
            r.update({k: e["parts"][part][k] for k in MEMBER_FIELDS})
            r["idcode"] = "%08x" % PARTS[part]["idcode"]
            out.append(r)
    return out


def load(path):
    """The file's object, None when there is no file; RegError when it does not validate."""
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            obj = json.load(f)
    except ValueError as e:
        raise RegError("firmware.json: %s" % safe(e))
    errs = validate(obj)
    if errs:
        raise RegError("; ".join(errs))
    return obj


def dumps(obj):
    return json.dumps(obj, indent=1, sort_keys=True) + "\n"


def http_get(url, limit, etag=None):
    """(status, body, etag); status 304 when the file with that etag is still the one served."""
    rq = urllib.request.Request(url, headers={"User-Agent": AGENT})
    if etag:
        rq.add_header("If-None-Match", etag)
    try:
        with urllib.request.urlopen(rq, timeout=60) as r:
            if not r.geturl().startswith("https://"):
                raise RegError("%s leads to an address that is not https" % url)
            b = r.read(limit + 1)
            if len(b) > limit:
                raise RegError("%s is longer than %d bytes" % (url, limit))
            return r.status, b, r.headers.get("ETag") or ""
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return 304, b"", etag
        raise RegError("%s: HTTP %d" % (url, e.code))
    except OSError as e:
        raise RegError("%s: %s" % (url, safe(e)))


def refresh(old, get=http_get):
    """(the new object, [error lines]). A maker whose page or file cannot be read keeps its old entry, so a change of one website never empties the list."""
    before = {e["id"]: e for e in (old or {"firmware": []})["firmware"]}
    out, errs = [], []
    for s in SOURCES:
        e = before.get(s["id"])
        try:
            hit = offered(get(s["page"], MAX_PAGE)[1].decode("utf-8", "replace"), s["link"])
            if not hit:
                raise RegError("%s has no link of the known form" % s["page"])
            version, url = hit
            same = e if e and e["url"] == url and all("bitstream" in t for t in e["parts"].values()) else None   # a list from before T379: read once more
            status, data, etag = get(url, MAX_FILE, (same or {}).get("etag") or None)
            if status != 304:
                e = {"id": s["id"], "name": s["name"], "site": s["site"], "version": version, "url": url, "size": len(data),
                     "sha256": hashlib.sha256(data).hexdigest(), "parts": members(data)}
                if etag and len(etag) <= 200 and all(32 <= ord(c) < 127 for c in etag):
                    e["etag"] = etag
        except RegError as x:
            errs.append("%s: %s" % (s["id"], x))
        if e:
            out.append(e)
    known = known_of(old)
    for e in out:
        k = dict({"id": e["id"], "version": e["version"]}, **{p: t["bitstream"] for p, t in e["parts"].items() if "bitstream" in t})
        if set(k) > KNOWN_FIELDS and k not in known:
            known.append(k)
    obj = {"format": FORMAT, "firmware": out, "known": known[-MAX_KNOWN:]}
    return obj, errs + validate(obj)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--file", default="firmware.json")
    a = ap.parse_args(argv)
    old = load(a.file)
    new, errs = refresh(old)
    for e in errs:
        print("FAIL " + safe(e))
    if new != old and new["firmware"] and not validate(new):
        with open(a.file, "w", encoding="utf-8") as f:
            f.write(dumps(new))
        print("%s written: %s" % (a.file, ", ".join("%s %s" % (e["id"], e["version"]) for e in new["firmware"])))
    else:
        print("%s is current" % a.file)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
