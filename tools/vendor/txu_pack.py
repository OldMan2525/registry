#!/usr/bin/env python3
"""The MultiCore update package, .txu (T152 D3/D5): the writer. The reader and the checks on the board are host/app/lib/txu.cc; this table
is the same as the comment in txu.h (the selftest compares the constants).

  txu_pack.py pack  [--host X.bit] [--app Y.app] [--member registry.u2a [--member2 netdrives.u2a]] --version V --commit C -o out.txu [--iface-provided N] [--iface-needed N]
  txu_pack.py inspect FILE.txu          prints the header and checks every part against its SHA-256
  txu_pack.py selftest                  the writer against its own reader, every refusal with a control

Layout (little endian):
   0 "TXU1" | 4 u32 hdr_len (80 + 48n) | 8 u32 flags (0) | 12 u32 host_key | 16 u32 iface_provided | 20 u32 iface_needed | 24 u32 nparts
  28 char origin[8] "trx" | 36 char version[24] | 60 char commit[16] | 76 n x { u32 kind (1 host, 2 app); u32 off; u32 size; u32 flash_addr; u8 sha256[32] }
  hdr_len-4 u32 CRC-32 of everything before it. Then the parts, 4-aligned; the file ends with the last one.
  host part = the .bit as written at flash 0x000000 (carries the host key = its AXSS stamp); app part = the record and its data as written at 0x220000.

T239.4.2 D9: one member may lie between the header and the first part, a file for the host's flash drive (registry.u2a, written to /Flash/trx). Released hosts
(0.3.4 and older) pass over those bytes: they check only that the first part starts at or behind the header. The member:
   0 "TXM1" | 4 u32 mhdr_len (80) | 8 u32 size | 12 char name[32] | 44 u8 sha256[32] | 76 u32 CRC-32 of the 76 bytes before it
  then the bytes, then zeros up to the first part (the next multiple of 4).
T352 D1: a second member (netdrives.u2a) in the same form lies between the two parts, never before the first one: hosts up to 0.3.7 refuse a package with two
members there and pass over the bytes between the parts. So a package with a second member has both parts.
"""
import argparse
import hashlib
import os
import re
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cor_pack as C   # noqa: E402
import trx_pkg as P    # noqa: E402

MAGIC = b"TXU1"
FIXED = 80                     # 76 bytes of header + the CRC; each part adds PART
PART = 48
KIND_HOST, KIND_APP = 1, 2
# T53 8.4 P2: one table per FPGA part (host/app/lib/flashregion.h; the selftest compares). The 50T is the default, a .txu for the 100T is made with --part 100t or from a 100T bitstream.
# T265 D2: the host bitstream ends below the recovery program (0x1DFFFF on a 50T, 0x37FFFF on a 100T), and below that the guard's record
PARTS = {
    "50t": {"idcode": C.IDCODE_XC7A50T, "flash": {KIND_HOST: 0x000000, KIND_APP: 0x220000}, "slot": {KIND_HOST: 0x1E0000, KIND_APP: 0x1E0000}},
    "100t": {"idcode": C.IDCODE_XC7A100T, "flash": {KIND_HOST: 0x000000, KIND_APP: 0x3C0000}, "slot": {KIND_HOST: 0x380000, KIND_APP: 0x1C0000}},
}
FLASH_ADDR = PARTS["50t"]["flash"]
SLOT = PARTS["50t"]["slot"]
IFACE_PROVIDED = 1             # host/app/lib/txu.h TXU_IFACE_PROVIDED / TXU_IFACE_NEEDED (the selftest compares)
IFACE_NEEDED = 1
MEMBER_MAGIC = b"TXM1"         # host/app/lib/txu.h TXU_MEMBER_* (the selftest compares)
MEMBER_HDR = 80
MEMBER_NAME = 32
MEMBER_MAX = 0x100000


class TxuError(Exception):
    pass


def _str(v, n, what):
    b = v.encode("ascii")
    if len(b) >= n:
        raise TxuError("%s '%s' does not fit %d bytes" % (what, v, n - 1))
    return b + b"\0" * (n - len(b))


def member_block(name, data):
    """The member's block (txu.h) and its bytes, padded to 4."""
    nb = name.encode("ascii") if isinstance(name, str) else name
    if not nb or len(nb) >= MEMBER_NAME or any(c in nb for c in b"/\\:") or nb[:1] == b"." or b"\0" in nb:
        raise TxuError("member: the name '%s' is no file name of at most %d characters" % (name, MEMBER_NAME - 1))
    if not data or len(data) > MEMBER_MAX:
        raise TxuError("member: %d bytes, 1 .. %d" % (len(data), MEMBER_MAX))
    b = MEMBER_MAGIC + struct.pack("<II", MEMBER_HDR, len(data)) + nb.ljust(MEMBER_NAME, b"\0") + hashlib.sha256(data).digest()
    b += struct.pack("<I", zlib.crc32(b) & 0xFFFFFFFF)
    return b + data + b"\0" * (-len(data) % 4)


def part_of_idcode(idcode):
    for k, t in PARTS.items():
        if idcode is not None and not (idcode ^ t["idcode"]) & C.IDCODE_MASK:
            return k
    return None


def pack(host=None, app=None, version="", commit="", iface_provided=IFACE_PROVIDED, iface_needed=IFACE_NEEDED, member=None, member2=None, part=None):
    """A .txu from a host bitstream (.bit) and/or a host app (.app: record + data), and a member (name, bytes) or None. Raises TxuError for an input the host
    would refuse. part: "50t" or "100t", the FPGA the package is for; None = the part of the host bitstream, the 50T for an application alone. A host
    bitstream of the other part than the one asked is refused."""
    parts = []        # (kind, bytes)
    host_key = 0
    if part is not None and part not in PARTS:
        raise TxuError("part %r: one of %s" % (part, ", ".join(PARTS)))
    if host is not None:
        if P.bit_length_from_header(host) != len(host):
            raise TxuError("host: not a .bit file whose header length matches the file")
        try:
            idcode, ax = C.scan_config(host)
        except C.CorError as e:
            raise TxuError("host: %s" % e)
        hp = part_of_idcode(idcode)
        if hp is None or (part is not None and hp != part):
            raise TxuError("host: IDCODE %s is not the %s" % ("%08x" % idcode if idcode else "missing", "XC7A" + (part or "50t").upper()))
        part = hp
        if len(host) > PARTS[part]["slot"][KIND_HOST]:
            raise TxuError("host: %d bytes, the slot is %d" % (len(host), PARTS[part]["slot"][KIND_HOST]))
        if not ax:
            raise TxuError("host: no AXSS stamp (the host key) in the bitstream")
        if P.axss(host) != ax:
            raise TxuError("host: the boot ROM's walk finds another stamp than the packer")
        host_key = ax
        parts.append((KIND_HOST, host))
    else:
        iface_provided = 0
    part = part or "50t"
    FLASH_ADDR_P, SLOT_P = PARTS[part]["flash"], PARTS[part]["slot"]
    if app is not None:
        try:
            P.check_app_record(app)
        except ValueError as e:
            raise TxuError("app: %s" % e)
        if len(app) > SLOT_P[KIND_APP]:
            raise TxuError("app: %d bytes, the slot is %d" % (len(app), SLOT_P[KIND_APP]))
        parts.append((KIND_APP, app))
    else:
        iface_needed = 0
    if not parts:
        raise TxuError("nothing to pack: give --host and/or --app")
    if (host is not None and not iface_provided) or (app is not None and not iface_needed):
        raise TxuError("an interface version of 0 means none")
    n = len(parts)
    hdr_len = FIXED + PART * n
    hdr = bytearray()
    hdr += MAGIC + struct.pack("<IIIIII", hdr_len, 0, host_key, iface_provided, iface_needed, n)
    hdr += _str("trx", 8, "origin") + _str(version, 24, "version") + _str(commit, 16, "commit")
    if member2 and not member:
        raise TxuError("a second member needs a first one")
    if member2 and n != 2:
        raise TxuError("a second member needs both parts, the host and the app: it lies between them")
    body = member_block(*member) if member else b""
    off = hdr_len + len(body)
    for i, (kind, data) in enumerate(parts):
        hdr += struct.pack("<IIII", kind, off, len(data), FLASH_ADDR_P[kind]) + hashlib.sha256(data).digest()
        body += data
        off += len(data)
        if i + 1 < n:                                                      # 4-aligned offsets; the file ends with the last part
            body += b"\0" * (-len(data) % 4)
            off += -len(data) % 4
            if member2:                                                    # T352 D1: the network drive library, where released hosts pass over it
                m2 = member_block(*member2)
                body += m2
                off += len(m2)
    hdr += struct.pack("<I", zlib.crc32(bytes(hdr)) & 0xFFFFFFFF)
    assert len(hdr) == hdr_len
    return bytes(hdr) + body


def parse(blob):
    """The same checks as txu.cc txu_probe; returns a dict, raises TxuError."""
    if blob[:4] != MAGIC:
        raise TxuError("not a MultiCore update file (magic)")
    if len(blob) < FIXED + PART:
        raise TxuError("truncated")
    hdr_len, flags, host_key, ip, inn, n = struct.unpack_from("<IIIIII", blob, 4)
    if n not in (1, 2) or hdr_len != FIXED + PART * n or len(blob) < hdr_len or flags != 0:
        raise TxuError("header fields out of range")
    if zlib.crc32(blob[:hdr_len - 4]) & 0xFFFFFFFF != struct.unpack_from("<I", blob, hdr_len - 4)[0]:
        raise TxuError("header CRC")
    origin = blob[28:36].split(b"\0")[0].decode("ascii", "replace")
    if origin != "trx":
        raise TxuError("origin '%s' is not trx" % origin)
    m = {"part": None, "origin": origin, "version": blob[36:60].split(b"\0")[0].decode(), "commit": blob[60:76].split(b"\0")[0].decode(),
         "host_key": host_key, "iface_provided": ip, "iface_needed": inn, "parts": [], "member": None, "member2": None}
    end = hdr_len
    for i in range(n):
        p = 76 + PART * i
        kind, off, size, addr = struct.unpack_from("<IIII", blob, p)
        sha = blob[p + 16:p + 48]
        # the part the package is for: its application address says (0x3C0000 = the 100T), a host bitstream by its IDCODE
        pk = None
        if kind == KIND_APP:
            pk = "100t" if addr == PARTS["100t"]["flash"][KIND_APP] else "50t"
        elif kind == KIND_HOST and off + size <= len(blob) and size > 0:
            try:
                pk = part_of_idcode(C.scan_config(blob[off:off + size])[0])
            except C.CorError:
                pk = None
            pk = pk or "50t"
        if pk is not None:
            if m["part"] not in (None, pk):
                raise TxuError("part %d: the parts are for different FPGAs" % i)
            m["part"] = pk
        if m["part"] is None or kind not in FLASH_ADDR or addr != PARTS[m["part"]]["flash"][kind] or size == 0 or size > PARTS[m["part"]]["slot"][kind] or off & 3 or off < end or off + size > len(blob):
            raise TxuError("part %d out of range" % i)
        if any(q["kind"] == kind for q in m["parts"]):
            raise TxuError("a kind twice")
        m["parts"].append({"kind": kind, "off": off, "size": size, "addr": addr, "sha": sha})
        end = off + size
    if end != len(blob):
        raise TxuError("bytes behind the last part")
    kinds = [q["kind"] for q in m["parts"]]
    if (KIND_HOST in kinds) != bool(host_key and ip):
        raise TxuError("host part and host key / interface disagree")
    if (KIND_APP in kinds) != bool(inn):
        raise TxuError("app part and interface disagree")
    end0 = m["parts"][0]["off"] + m["parts"][0]["size"]
    gaps = [("member", hdr_len, m["parts"][0]["off"])]                     # T239.4.2 D9: the bytes before the first part are the member
    if n == 2:
        gaps.append(("member2", end0 + -end0 % 4, m["parts"][1]["off"]))   # T352 D1: those between the parts the second one
    for slot, at, first in gaps:
        if at >= first:
            continue
        b = blob[at:at + MEMBER_HDR]
        if first - at < MEMBER_HDR or b[:4] != MEMBER_MAGIC or struct.unpack_from("<I", b, 4)[0] != MEMBER_HDR:
            raise TxuError("bytes before the first part that are no member")
        if zlib.crc32(b[:MEMBER_HDR - 4]) & 0xFFFFFFFF != struct.unpack_from("<I", b, MEMBER_HDR - 4)[0]:
            raise TxuError("member CRC")
        size = struct.unpack_from("<I", b, 8)[0]
        off = at + MEMBER_HDR
        nm = b[12:12 + MEMBER_NAME]
        if not 0 < size <= MEMBER_MAX or first - off - size < -size % 4 or b"\0" not in nm or nm[:1] in (b"\0", b".") or any(c in nm.split(b"\0")[0] for c in b"/\\:"):
            raise TxuError("member out of range")
        m[slot] = {"name": nm.split(b"\0")[0].decode("ascii"), "off": off, "size": size, "sha": b[44:76]}
        if off + size + (-size % 4) != first:
            raise TxuError("bytes before the first part that are no member")
    if m["member2"] and not m["member"]:
        raise TxuError("a second member without a first one")
    return m


def member_of(blob, m, slot="member"):
    """(name, bytes) of the member (slot "member2": the second), None without one: what a repack carries over."""
    q = m.get(slot)
    return (q["name"], blob[q["off"]:q["off"] + q["size"]]) if q else None


def verify(blob, m):
    """Every part and the member against its SHA-256 (the board does the same in txu_stage)."""
    for q in m["parts"]:
        if hashlib.sha256(blob[q["off"]:q["off"] + q["size"]]).digest() != q["sha"]:
            raise TxuError("part kind %d does not match its SHA-256" % q["kind"])
    for slot in ("member", "member2"):
        q = m.get(slot)
        if q and hashlib.sha256(blob[q["off"]:q["off"] + q["size"]]).digest() != q["sha"]:
            raise TxuError("member %s does not match its SHA-256" % q["name"])


def cmd_pack(a):
    host = open(a.host, "rb").read() if a.host else None
    app = open(a.app, "rb").read() if a.app else None
    member = (os.path.basename(a.member), open(a.member, "rb").read()) if a.member else None
    member2 = (os.path.basename(a.member2), open(a.member2, "rb").read()) if a.member2 else None
    blob = pack(host, app, a.version, a.commit, a.iface_provided, a.iface_needed, member, member2, a.part)
    with open(a.out, "wb") as f:
        f.write(blob)
    print("%s: %d bytes, %s" % (a.out, len(blob), " + ".join(n for n, x in (("host", host), ("app", app), (member and member[0], member), (member2 and member2[0], member2)) if x is not None)))


def cmd_inspect(a):
    blob = open(a.file, "rb").read()
    m = parse(blob)
    verify(blob, m)
    print("%s  origin %s  version %s  commit %s  FPGA XC7A%s" % (a.file, m["origin"], m["version"], m["commit"], m["part"].upper()))
    print("  host key %08x  interface provided %d  needed %d" % (m["host_key"], m["iface_provided"], m["iface_needed"]))
    for q in m["parts"]:
        print("  %-4s %8d bytes at flash 0x%06X  sha256 %s" % ("host" if q["kind"] == KIND_HOST else "app", q["size"], q["addr"], q["sha"].hex()))
    for slot in ("member", "member2"):
        q = m[slot]
        if q:
            print("  member %s %d bytes for /Flash/trx  sha256 %s" % (q["name"], q["size"], q["sha"].hex()))


def _selftest():
    import test_cor_pack as TC
    fails = []

    def check(c, what):
        if not c:
            fails.append(what)
            print("FAIL " + what)

    def refuses(f, what):
        try:
            f()
        except TxuError:
            return
        fails.append(what)
        print("FAIL does not refuse: " + what)

    bit = TC.full_bit(frames=3000)
    app = struct.pack("<III", 0x30000, 70000, 0x30000) + bytes((i * 7 + 3) & 0xFF for i in range(70000))
    odd_app = struct.pack("<III", 0x30000, 70001, 0x30000) + bytes((i * 7 + 3) & 0xFF for i in range(70001)) + b"\0\0\0"
    for h, a in ((bit, app), (bit, None), (None, app), (bit, odd_app)):
        blob = pack(h, a, "main-1a2b3c4d", "1a2b3c4d5e6f708")
        m = parse(blob)
        verify(blob, m)
        check(len(m["parts"]) == (h is not None) + (a is not None), "parts present")
        check((m["host_key"] != 0) == (h is not None), "host key only with a host part")
        for q in m["parts"]:
            data = h if q["kind"] == KIND_HOST else a
            check(blob[q["off"]:q["off"] + q["size"]] == data, "part bytes survive")
    check(parse(pack(bit, app))["host_key"] == P.axss(bit), "host key = AXSS")
    # the interface constants are the ones of txu.h
    hh = open(os.path.join(HERE, "..", "host", "app", "lib", "txu.h")).read()
    check(int(re.search(r"#define TXU_IFACE_PROVIDED (\d+)u", hh).group(1)) == IFACE_PROVIDED, "TXU_IFACE_PROVIDED = IFACE_PROVIDED")
    check(int(re.search(r"#define TXU_IFACE_NEEDED +(\d+)u", hh).group(1)) == IFACE_NEEDED, "TXU_IFACE_NEEDED = IFACE_NEEDED")
    # the guard's constants are the boot ROM's (host/bootrom/bootrom.c)
    bc = open(os.path.join(HERE, "..", "host", "bootrom", "bootrom.c")).read()
    check(int(re.search(r"#define HOST_IFACE +(\d+)", bc).group(1)) == IFACE_PROVIDED, "HOST_IFACE = IFACE_PROVIDED")
    for k, suf in (("50t", "50T"), ("100t", "100T")):
        fa = int(re.search(r"#define FLASH_APPL_%s +0x([0-9A-Fa-f]+)" % suf, bc).group(1), 16)
        sl = int(re.search(r"#define APPL_SLOT_%s +0x([0-9A-Fa-f]+)" % suf, bc).group(1), 16)
        check(fa == PARTS[k]["flash"][KIND_APP], "FLASH_APPL_%s = app flash address" % suf)
        check(sl == PARTS[k]["slot"][KIND_APP], "APPL_SLOT_%s = app slot" % suf)
        check(PARTS[k]["flash"][KIND_APP] - PARTS[k]["slot"][KIND_HOST] == int(re.search(r"#define RECOVERY_BELOW +0x([0-9A-Fa-f]+)", bc).group(1), 16),
              "%s: the recovery slot starts where the host bitstream slot ends" % suf)
    # flashregion.h (the host's table) is the same numbers
    fr = open(os.path.join(HERE, "..", "host", "app", "lib", "flashregion.h")).read()
    for k, tname in (("50t", "t50"), ("100t", "t100")):
        w = [int(x, 16) for x in re.search(r"FwRegions %s = \{ [A-Z0-9_]+, ([^}]*)\}" % tname, fr).group(1).replace("u", "").split(",") if x.strip()]
        check(w[0] == PARTS[k]["slot"][KIND_HOST] and w[3] == PARTS[k]["flash"][KIND_APP] - 0x1000 and w[4] == PARTS[k]["flash"][KIND_APP] and w[5] == PARTS[k]["slot"][KIND_APP],
              "flashregion.h %s table = the packer's" % k)
    blob = pack(bit, app, "v", "c")
    # every refusal of the writer
    refuses(lambda: pack(None, None), "nothing to pack")
    refuses(lambda: pack(bit[:-1], app), "a .bit shorter than its header says")
    refuses(lambda: pack(TC.full_bit(axss=None), app), "no AXSS stamp")
    # T53 8.4 P2: a 100T package (the application at 0x3C0000, the slots of that part) and the refusals around it
    bit100 = TC.full_bit(idcode=0x03631093, frames=3000)
    b100 = pack(bit100, app, "v", "c")
    m100 = parse(b100)
    verify(b100, m100)
    check(m100["part"] == "100t" and [q["addr"] for q in m100["parts"]] == [0, 0x3C0000], "a 100T bitstream makes a package for the 100T (the application at 0x3C0000)")
    check(parse(blob)["part"] == "50t" and [q["addr"] for q in parse(blob)["parts"]] == [0, 0x220000], "a 50T bitstream: the application stays at 0x220000")
    check(parse(pack(None, app, "v", "c", part="100t"))["parts"][0]["addr"] == 0x3C0000, "an application alone for the 100T")
    refuses(lambda: pack(bit100, app, part="50t"), "a 100T bitstream asked for the 50T")
    refuses(lambda: pack(bit, app, part="100t"), "a 50T bitstream asked for the 100T")
    refuses(lambda: pack(None, struct.pack("<III", 0x30000, 0x1C0000, 0x30000) + bytes(0x1C0000), part="100t"), "an application above the 100T slot")
    check(len(pack(None, struct.pack("<III", 0x30000, 0x1C0000 - 12, 0x30000) + bytes(0x1C0000 - 12), part="100t")) > 0x1C0000 - 12, "the 100T application slot itself is accepted")
    refuses(lambda: pack(TC.full_bit(idcode=0x03631093, frames=(0x380000 // 4) + 8), app), "a 100T bitstream above the 100T slot (the recovery's room)")
    check(len(pack(TC.full_bit(idcode=0x03631093, frames=(0x380000 - 400) // 4), app)) > 0x1E0000, "a 100T bitstream larger than the whole 50T slot is accepted for the 100T")
    refuses(lambda: pack(TC.full_bit(idcode=0x0362C093 ^ 0x1000), app), "a bitstream of neither part")
    refuses(lambda: pack(bit, app[:-4]), "an app record that disagrees with its length")
    refuses(lambda: pack(bit, struct.pack("<III", 0x30001, 8, 0x30001) + bytes(8)), "a load address not word aligned")
    refuses(lambda: pack(bit, app, version="x" * 24), "a version that does not fit")
    refuses(lambda: pack(bit, app, iface_provided=0), "interface 0 for a host")
    # T265 D2: the slot ends at 0x1DFFFF; a bigger bitstream would cover the recovery program (control: the largest that fits)
    fits = TC.full_bit(frames=(SLOT[KIND_HOST] - 400) // 4)
    check(len(fits) <= SLOT[KIND_HOST] and len(fits) > SLOT[KIND_HOST] - 400, "the control bitstream fills the slot")
    check(len(pack(fits, app)) > len(fits), "a bitstream that fills the slot is accepted")
    refuses(lambda: pack(TC.full_bit(frames=SLOT[KIND_HOST] // 4 + 8), app), "a bitstream larger than the slot (the recovery's room)")
    # every refusal of the reader (what txu.cc refuses too)
    def mut(i, v):
        b = bytearray(blob)
        b[i] ^= v
        return bytes(b)
    refuses(lambda: parse(b"TXU2" + blob[4:]), "another magic")
    refuses(lambda: parse(mut(100, 1)), "a flipped header bit (CRC)")
    refuses(lambda: parse(blob + b"\0"), "a byte behind the last part")
    refuses(lambda: parse(blob[:-1]), "a truncated file")
    refuses(lambda: verify(mut(len(blob) - 5, 1), parse(mut(len(blob) - 5, 1))), "a flipped payload bit (SHA-256)")
    fix = bytearray(blob)
    fix[28:36] = b"foreign\0"
    hdr_len = struct.unpack_from("<I", fix, 4)[0]
    struct.pack_into("<I", fix, hdr_len - 4, zlib.crc32(bytes(fix[:hdr_len - 4])) & 0xFFFFFFFF)
    refuses(lambda: parse(bytes(fix)), "another origin with a valid CRC")
    # the dispatch the board relies on: a .cfw is never a .txu
    check(parse(blob)["origin"] == "trx", "origin trx")
    # T239.4.2 D9: the member between the header and the first part
    reg = bytes((i * 11 + 1) & 0xFF for i in range(5001))                 # an odd size: the padding up to the first part
    for h, a in ((bit, app), (None, app), (bit, None)):
        mb = pack(h, a, "0.3.5", "1a2b3c4d5e6f708", member=("registry.u2a", reg))
        m = parse(mb)
        verify(mb, m)
        check(m["member"] and m["member"]["name"] == "registry.u2a" and member_of(mb, m) == ("registry.u2a", reg), "member read back")
        check(m["parts"][0]["off"] == FIXED + PART * len(m["parts"]) + MEMBER_HDR + len(reg) + (-len(reg) % 4), "the first part behind the member")
        for q in m["parts"]:
            check(mb[q["off"]:q["off"] + q["size"]] == (h if q["kind"] == KIND_HOST else a), "part bytes survive beside a member")
    check(parse(blob)["member"] is None and member_of(blob, parse(blob)) is None, "no member")
    mb = pack(bit, app, "v", "c", member=("registry.u2a", reg))
    moff = parse(mb)["member"]["off"]
    def mmut(i, v):
        b = bytearray(mb)
        b[i] ^= v
        return bytes(b)
    refuses(lambda: verify(mmut(moff + 100, 1), parse(mmut(moff + 100, 1))), "a flipped member bit (SHA-256)")
    refuses(lambda: parse(mmut(moff - MEMBER_HDR + 20, 1)), "a flipped bit of the member's block (CRC)")
    refuses(lambda: parse(mmut(moff - MEMBER_HDR, 1)), "bytes before the first part that are no member")
    refuses(lambda: pack(bit, app, member=("../registry.u2a", reg)), "a member name with a folder")
    refuses(lambda: pack(bit, app, member=("x" * MEMBER_NAME, reg)), "a member name that does not fit")
    refuses(lambda: pack(bit, app, member=("registry.u2a", b"")), "an empty member")
    nd = b"U2AP" + bytes((i * 7) & 0xFF for i in range(2001))              # T352 D1: a second member, the network drive library
    m2 = pack(bit, app, "v", "c", member=("registry.u2a", reg), member2=("netdrives.u2a", nd))
    p2 = parse(m2)
    verify(m2, p2)
    check(member_of(m2, p2) == ("registry.u2a", reg) and member_of(m2, p2, "member2") == ("netdrives.u2a", nd), "two members read back")
    check(p2["parts"][0]["off"] == parse(mb)["parts"][0]["off"], "the first part where it is with one member: a host up to 0.3.7 reads it")
    check(p2["member2"]["off"] > p2["parts"][0]["off"] + p2["parts"][0]["size"] and p2["member2"]["off"] < p2["parts"][1]["off"], "the second member between the parts")
    refuses(lambda: pack(None, app, member=("registry.u2a", reg), member2=("netdrives.u2a", nd)), "a second member with one part")
    refuses(lambda: pack(bit, app, member2=("netdrives.u2a", nd)), "a second member without a first")
    o2 = p2["member2"]["off"] + 9
    bad2 = m2[:o2] + bytes([m2[o2] ^ 1]) + m2[o2 + 1:]
    refuses(lambda: verify(bad2, parse(bad2)), "a flipped bit of the second member (SHA-256)")
    check(parse(mb)["member2"] is None, "no second member beside one")
    check(int(re.search(r"#define TXU_MEMBER_HDR +(\d+)u", hh).group(1)) == MEMBER_HDR, "TXU_MEMBER_HDR = MEMBER_HDR")
    check(int(re.search(r"#define TXU_MEMBER_NAME +(\d+)", hh).group(1)) == MEMBER_NAME, "TXU_MEMBER_NAME = MEMBER_NAME")
    check(int(re.search(r"#define TXU_MEMBER_MAX +0x([0-9A-Fa-f]+)u", hh).group(1), 16) == MEMBER_MAX, "TXU_MEMBER_MAX = MEMBER_MAX")
    check(re.search(r'#define TXU_MEMBER_MAGIC +"(\w+)"', hh).group(1).encode() == MEMBER_MAGIC, "TXU_MEMBER_MAGIC = MEMBER_MAGIC")
    # the registry app's name and majors, which the host reads from a member (regfix.cc), are the ones its build gives it
    ra = open(os.path.join(HERE, "..", "host", "app", "lib", "regapp.h")).read()
    mk = open(os.path.join(HERE, "..", "apps", "registry", "Makefile")).read()
    check(re.search(r"^APP_VERSION = (\d+)\.", mk, re.M).group(1) == re.search(r"#define REGAPP_MAJOR +(\d+)", ra).group(1), "APP_VERSION major = REGAPP_MAJOR")
    check(re.search(r"^APP_NAME = (\w+)", mk, re.M).group(1) == re.search(r'#define REGAPP_NAME +"(\w+)"', ra).group(1), "APP_NAME = REGAPP_NAME")
    check(re.search(r"^APP_NEEDS = .*reghost>=(\d+)\.", mk, re.M).group(1) == re.search(r"#define REGHOST_MAJOR +(\d+)", ra).group(1), "reghost need = REGHOST_MAJOR")
    # T358: the paths are the settings block's (coreapp/src/setloc_paths.h); the member's path there is the member's folder and name
    sl = open(os.path.join(HERE, "..", "coreapp", "src", "setloc_paths.h")).read()
    check(re.search(r"#define REGAPP_FILE +(\w+)", ra).group(1) == "SETLOC_REGISTRY_APP" and re.search(r"#define TXU_MEMBER_DIR +(\w+)", hh).group(1) == "SETLOC_FLASH_TRX", "REGAPP_FILE and TXU_MEMBER_DIR come from setloc.h")
    check(re.search(r'#define SETLOC_REGISTRY_APP +SETLOC_FLASH_TRX "/([^"]+)"', sl).group(1) == re.search(r'#define TXU_MEMBER_REGISTRY +"([^"]+)"', hh).group(1), "REGAPP_FILE = the member's path")
    if fails:
        print("txu_pack selftest: %d failed" % len(fails))
        return 1
    print("txu_pack selftest: ok")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pack")
    p.add_argument("--host")
    p.add_argument("--app")
    p.add_argument("--member", help="a file for /Flash/trx (registry.u2a), carried between the header and the first part")
    p.add_argument("--member2", help="a second file for /Flash/trx (netdrives.u2a, T352 D1), carried between the two parts")
    p.add_argument("--version", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--iface-provided", type=int, default=IFACE_PROVIDED)
    p.add_argument("--iface-needed", type=int, default=IFACE_NEEDED)
    p.add_argument("--part", choices=tuple(PARTS), help="the FPGA the package is for (default: that of the host bitstream, the 50t for an application alone); a host bitstream of the other part is refused")
    p.add_argument("-o", "--out", required=True)
    p = sub.add_parser("inspect")
    p.add_argument("file")
    sub.add_parser("selftest")
    a = ap.parse_args()
    try:
        if a.cmd == "pack":
            cmd_pack(a)
        elif a.cmd == "inspect":
            cmd_inspect(a)
        else:
            return _selftest()
    except TxuError as e:
        print("txu_pack: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
