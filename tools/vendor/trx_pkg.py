#!/usr/bin/env python3
"""TRX64 Ultimate update package: the one place that knows the trx_manifest layout.

docs/specs/T49-update-packages.md section 3.3 (as built).  The C side is the header this
module writes (`trx_pkg.py header`), vendor/gideon/software/application/
update_u2p/trx_manifest.h; nothing else may carry the layout.

Subcommands:
  blobs     build trx_blobs.bin (manifest, bitstream, app) from a bitstream and an app
  header    print the C header for the layout

Two manifest versions (T53 section 8): TRXPKG02 (172 bytes) holds one bitstream, for the XC7A50T; every package of the 50T line is one.
TRXPKG03 (200 bytes) is TRXPKG02 plus the part (IDCODE) of its bitstream and the room for a second bitstream, so that a package can hold a
bitstream for the XC7A100T, or for both parts (the package of a release: T53 D6); the installer writes the one whose part is the running FPGA and
nothing when there is none.  A restore bundle is a TRXPKG02 on the XC7A50T and a TRXPKG03 (one bitstream) on the XC7A100T.
The fields up to rec_crc are the same in both; the blobs of TRXPKG03 are manifest, bitstream, app, config, recovery, second bitstream.
"""
import argparse
import json
import struct
import sys
import zlib

MAGIC = b"TRXPKG02"
MAGIC3 = b"TRXPKG03"
SYNC_WORD = 0xAA995566
REG_CMD = 0x04
REG_AXSS = 0x0D
CMD_DESYNC = 0x0D
FLASH_APPL = 0x220000          # the application's address on the 50T
BOOTROM_STAMP_LIMIT = 0x220000 # host/bootrom/bootrom.c flash_axss: the stamp walk stops here on BOTH parts (FLASH_APPL_50T); packer, check and installer walk no further (tools/test_trx_pkg.py reads the ROM)
BIT_MAX = 0x1E0000             # bitstream slot (T265 D2): 0x1E0000-0x21FFFF is the recovery program and the guard's record
RAW_HDR = 48                   # synthesized .bit header in front of a raw image (raw_header)
APP_DATA_MAX = 0x1E0000 - 12   # app slot less the record header (T15 4.1)
PKG_MAX = 0x00A00000           # softboot STAGE_LIMIT
APP_LOAD = 0x00030000
PRE_FINGERPRINT = b"\xDE\xAD\x15\x41"
RECORD_LOAD = 0x03000000
IMAGE_LIMIT = 0x03800000       # linker.x _trx_image_limit: the updater and its blobs end below this address in RAM (T53 D6: both bitstreams at their largest fit, see image_worst; tools/test_trx_pkg.py compares the two files)
CODE_MAX = 0x0A0000            # room for the updater's own code in image_worst (it is 0x51000 bytes in 0.3.9)
IDCODE_MASK = 0x0FFFFFFF       # the top 4 bits of an IDCODE are the silicon version
IDCODE_50T = 0x0362C093
IDCODE_100T = 0x03631093
# T53 section 8.2: the flash map of each part, FPGA type from getFpgaType(). bit_max = where the recovery program starts (a bitstream ends below it), bit_slot = the bitstream
# slot, which is also where the application starts (the boot ROM's stamp walk goes BOOTROM_STAMP_LIMIT on both parts, whatever the slot), low_len = the flash below the flash drive (the part of the backup in front of the settings).
# update_trx.cc takes this table from the C header (`header`), so the installer and the packer read one map.
PART_MAP = {
    IDCODE_50T:  {"name": "XC7A50T",  "type": 2, "bit_max": 0x1E0000, "bit_slot": 0x220000, "app_slot": 0x1E0000, "rec_addr": 0x1E0000, "record_addr": 0x21F000, "low_len": 0x400000},
    IDCODE_100T: {"name": "XC7A100T", "type": 3, "bit_max": 0x380000, "bit_slot": 0x3C0000, "app_slot": 0x1C0000, "rec_addr": 0x380000, "record_addr": 0x3BF000, "low_len": 0x580000},
}

# (name, offset, size, kind) -- kind: str bytes field, or u32.  Little endian, 4-aligned.
# bit_off, app_off and cfg_off are byte offsets from the start of the manifest; the blobs follow it
# (manifest, bitstream, app, config), see blobs().
FIELDS = [
    ("magic",       0, 8,  "bytes"),
    ("length",      8, 4,  "u32"),
    ("flags",      12, 4,  "u32"),
    ("id",         16, 32, "bytes"),
    ("bit_commit", 48, 16, "bytes"),
    ("app_commit", 64, 16, "bytes"),
    ("bit_off",    80, 4,  "u32"),
    ("bit_len",    84, 4,  "u32"),
    ("bit_axss",   88, 4,  "u32"),
    ("bit_chk",    92, 4,  "u32"),
    ("bit_crc",    96, 4,  "u32"),
    ("app_off",   100, 4,  "u32"),
    ("app_len",   104, 4,  "u32"),
    ("app_dest",  108, 4,  "u32"),
    ("app_dlen",  112, 4,  "u32"),
    ("app_run",   116, 4,  "u32"),
    ("app_sum",   120, 4,  "u32"),
    ("app_xrot",  124, 4,  "u32"),
    ("app_chk",   128, 4,  "u32"),
    ("app_crc",   132, 4,  "u32"),
    ("cfg_off",   136, 4,  "u32"),   # 0 and cfg_len 0 when the package carries no config pages
    ("cfg_len",   140, 4,  "u32"),
    ("cfg_chk",   144, 4,  "u32"),
    ("cfg_crc",   148, 4,  "u32"),
    ("rec_off",   152, 4,  "u32"),   # T265 D14: the recovery program's slot image (record, data, CRC-32 trailer); 0 and rec_len 0 when the package carries none
    ("rec_len",   156, 4,  "u32"),
    ("rec_chk",   160, 4,  "u32"),
    ("rec_crc",   164, 4,  "u32"),
    ("crc",       168, 4,  "u32"),   # CRC-32 of bytes 0..167
]
MANIFEST_LEN = 172
# TRXPKG03: the fields of TRXPKG02 up to rec_crc (+164), then the part of the bitstream and a second bitstream (written last in the image)
FIELDS3 = [f for f in FIELDS if f[0] != "crc"] + [
    ("bit_part",  168, 4,  "u32"),   # IDCODE of the first bitstream (top 4 bits clear)
    ("bit2_off",  172, 4,  "u32"),   # 0 and bit2_len 0 when the package holds one bitstream
    ("bit2_len",  176, 4,  "u32"),
    ("bit2_axss", 180, 4,  "u32"),
    ("bit2_chk",  184, 4,  "u32"),
    ("bit2_crc",  188, 4,  "u32"),
    ("bit2_part", 192, 4,  "u32"),
    ("crc",       196, 4,  "u32"),   # CRC-32 of bytes 0..195
]
MANIFEST_LEN3 = 200
REC_ADDR = 0x1E0000            # FW_RECOVERY_ADDR (flashfw.h): the recovery slot, 0x1E0000-0x21EFFF
REC_SLOT = 0x3F000             # FW_RECOVERY_SLOT
REC_RECORD_ADDR = 0x21F000     # FW_RECORD_ADDR: the guard's record, one sector behind the slot
GUARD_MAGIC = 0x47585254       # "TRXG" (FW_GUARD_MAGIC)
FLAG_HTML = 1
FLAG_CONFIG_RESET = 2
FLAG_RESTORE = 4               # a restore bundle: AXSS of the bitstream is not ours to match, config pages may follow
FLAG_RAWBIT = 8                # restore bundle only: the bitstream blob is RAW_HDR + the raw flash image; only the image goes to the flash
FLAG_TESTMENU = 16             # TRXPKG03 only: the installer opens with "Test install" and "Install"; Install waits for a passed Test install (T53 section 8). For a package to named testers; a release has none (D6)
CFG_ADDR = 0xFE8000            # the config pages in the flash (W25Q_Flash FLASH_ID_CONFIG), 0xFE8000-0xFFFFFF
CFG_LEN = 0x018000


# ---- raw bitstreams (openFPGALoader, no .bit header) ------------------------

def raw_header(raw_len):
    """The .bit header the bundle puts in front of a raw flash image (48 bytes, fields a-e, e = raw_len).
    update_trx.cc raw_header_make builds the same bytes."""
    hdr = bytes([0x00, 0x09, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x00, 0x00, 0x01])
    hdr += b"a" + struct.pack(">H", 12) + b"raw flash".ljust(12, b"\0")
    for key in b"bcd":
        hdr += bytes([key]) + struct.pack(">H", 2) + b"x\0"
    hdr += b"e" + struct.pack(">I", raw_len)
    assert len(hdr) == RAW_HDR
    return hdr


def raw_detect(head):
    """True if head (the first 256 bytes of the flash) is a raw 7-series bitstream: the bus-width words
    00 00 00 BB 11 22 00 44, then the sync word AA 99 55 66, both inside 256 bytes."""
    head = bytes(head[:256])
    i = head.find(bytes([0, 0, 0, 0xBB, 0x11, 0x22, 0, 0x44]))
    return i >= 0 and head.find(struct.pack(">I", SYNC_WORD), i + 8) >= 0


def raw_length(slot):
    """Length of the raw image in the bitstream slot: the last byte that is not 0xFF, rounded up to 4."""
    n = len(slot)
    while n and slot[n - 1] == 0xFF:
        n -= 1
    return (n + 3) & ~3


# ---- sums ------------------------------------------------------------------

def chk(data):
    """Gideon's calc_checksum (update_common.h): 32 bit, shift-add with a fold."""
    c = 0
    for b in data:
        if c & 0x80000000:
            c ^= 0x801618D5
        c = ((c << 1) & 0xFFFFFFFF)
        c = (c + b) & 0xFFFFFFFF
    return c


def crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def pad4(data):
    return data + b"\0" * (-len(data) % 4)


def sum_xrot(app_file):
    """sum and xrot as the boot ROM's load() computes them (bootrom.c): over the
    ceil(length/4) little-endian words behind the 12 byte record header."""
    dest, length, run = struct.unpack_from("<III", app_file, 0)
    data = pad4(app_file[12:12 + length])
    s = 0
    x = 0
    for (w,) in struct.iter_unpack("<I", data):
        s = (s + w) & 0xFFFFFFFF
        x = (((x << 1) | (x >> 31)) & 0xFFFFFFFF) ^ w
    return s, x


def axss(bit, limit=BOOTROM_STAMP_LIMIT):
    """The USR_ACCESS value the bitstream writes: bootrom.c flash_axss on a buffer
    (sync word in the first 4 KB, packets, first write to register 0x0D). None if none."""
    pos = 0
    sh = 0
    while sh != SYNC_WORD:
        if pos >= 4096 or pos >= len(bit):
            return None
        sh = ((sh << 8) | bit[pos]) & 0xFFFFFFFF
        pos += 1
    for _ in range(65536):
        if pos >= limit or pos + 4 > len(bit):
            break
        w = struct.unpack_from(">I", bit, pos)[0]
        pos += 4
        if (w >> 29) == 1:
            op = (w >> 27) & 3
            reg = (w >> 13) & 0x3FFF
            count = w & 0x7FF
            if op == 2 and count == 1:
                v = struct.unpack_from(">I", bit, pos)[0]
                pos += 4
                if reg == REG_AXSS:
                    return v
                if reg == REG_CMD and v == CMD_DESYNC:
                    break
                continue
        elif (w >> 29) == 2:
            count = w & 0x07FFFFFF
        else:
            break
        if count >= (limit >> 2):
            break
        pos += 4 * count
    return None


def bit_idcode(bit):
    """The IDCODE (top 4 bits cleared) a bitstream writes to register 0x0C after the sync word, as update_trx.cc scan_cfg and
    tools/cor_pack.py scan_config read it; None when there is none (a synthetic test bitstream)."""
    pos = 0
    sh = 0
    while sh != SYNC_WORD:
        if pos >= 4096 or pos >= len(bit):
            return None
        sh = ((sh << 8) | bit[pos]) & 0xFFFFFFFF
        pos += 1
    for _ in range(65536):
        if pos + 4 > len(bit):
            break
        w = struct.unpack_from(">I", bit, pos)[0]
        pos += 4
        if (w >> 29) == 1:
            op = (w >> 27) & 3
            reg = (w >> 13) & 0x3FFF
            count = w & 0x7FF
            if op == 2 and count == 1 and pos + 4 <= len(bit):
                v = struct.unpack_from(">I", bit, pos)[0]
                if reg == 0x0C:
                    return v & IDCODE_MASK
                if reg == REG_CMD and v == CMD_DESYNC:
                    break
            pos += 4 * count
        elif (w >> 29) == 2:
            pos += 4 * (w & 0x07FFFFFF)
        else:
            break
    return None


def bit_length_from_header(bit):
    """Length of a Xilinx .bit file from its header (softboot.c bit_length); 0 if not one."""
    magic = bytes([0x00, 0x09, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x0F, 0xF0, 0x00, 0x00, 0x01])
    if bit[:13] != magic:
        return 0
    p = 13
    for key in b"abcd":
        if p + 3 > len(bit) or bit[p] != key:
            return 0
        p += 3 + ((bit[p + 1] << 8) | bit[p + 2])
    if p + 5 > len(bit) or bit[p] != ord("e"):
        return 0
    return p + 5 + struct.unpack_from(">I", bit, p + 1)[0]


def app_header(app):
    if len(app) < 12:
        raise ValueError("app file shorter than its record header")
    dest, length, run = struct.unpack_from("<III", app, 0)
    return dest, length, run


def check_app_record(app, data_max=APP_DATA_MAX):
    """Raises ValueError unless the file is a record the boot ROM would accept (header_ok); data_max is the slot of the part less the 12 byte record."""
    dest, length, run = app_header(app)
    if length == 0 or length > data_max:
        raise ValueError("app data length 0x%X not in 1..0x%X" % (length, data_max))
    if dest & 3 or dest < 0x10000 or dest > 0x04000000 - length:
        raise ValueError("app destination 0x%X invalid" % dest)
    if not (dest <= run < dest + length):
        raise ValueError("app run address 0x%X outside the image" % run)
    if len(app) != 12 + ((length + 3) & ~3):
        raise ValueError("app file is %d bytes, record says %d" % (len(app), 12 + ((length + 3) & ~3)))
    return dest, length, run


# ---- manifest --------------------------------------------------------------

def _enc(v, size):
    b = v.encode("ascii") if isinstance(v, str) else bytes(v)
    if len(b) >= size:
        raise ValueError("%r does not fit %d bytes (NUL terminated)" % (v, size))
    return b + b"\0" * (size - len(b))


def guard_record(app_len, app_crc):
    """The 16 bytes at 0x21F000 (fw_write_record, bootrom.c): magic, the application's length (record + data padded to 4),
    its CRC-32, check = ~(magic ^ length ^ crc); little endian."""
    return struct.pack("<IIII", GUARD_MAGIC, app_len, app_crc, ~(GUARD_MAGIC ^ app_len ^ app_crc) & 0xFFFFFFFF)


def check_recovery_image(rec):
    """Raises ValueError unless rec is a slot image tools/rec_trailer.py made: record {dest, length, run}, the data padded to 4, a CRC-32 trailer
    over both; it fits the slot (fw_write_recovery)."""
    if len(rec) < 16 or len(rec) > REC_SLOT or len(rec) & 3:
        raise ValueError("recovery image is %d bytes, the slot takes 16..0x%X in words" % (len(rec), REC_SLOT))
    dest, length, run = struct.unpack_from("<III", rec, 0)
    if length == 0 or len(rec) != 12 + ((length + 3) & ~3) + 4 or not (dest <= run < dest + length) or dest & 3:
        raise ValueError("recovery image: the record does not fit its length")
    if struct.unpack_from("<I", rec, len(rec) - 4)[0] != crc32(rec[:-4]):
        raise ValueError("recovery image: CRC-32 trailer wrong")


def layout(bit_len, app_len, cfg_len, rec_len=0):
    """Offsets from the manifest start: manifest, bitstream, app, config, recovery, each 4-aligned."""
    bit_off = MANIFEST_LEN
    app_off = bit_off + ((bit_len + 3) & ~3)
    cfg_off = app_off + ((app_len + 3) & ~3) if cfg_len else 0
    end = (cfg_off + cfg_len) if cfg_len else app_off + ((app_len + 3) & ~3)
    rec_off = end if rec_len else 0
    return bit_off, app_off, cfg_off, rec_off, end + ((rec_len + 3) & ~3)


def layout3(bit_len, app_len, cfg_len, rec_len, bit2_len):
    """TRXPKG03: offsets from the manifest start: manifest, bitstream, app, config, recovery, second bitstream, each 4-aligned. (bit_off, app_off, cfg_off, rec_off, bit2_off, end)"""
    bit_off, app_off, cfg_off, rec_off, end = layout(bit_len, app_len, cfg_len, rec_len)
    bit_off = MANIFEST_LEN3
    app_off = bit_off + ((bit_len + 3) & ~3)
    cfg_off = app_off + ((app_len + 3) & ~3) if cfg_len else 0
    end = (cfg_off + cfg_len) if cfg_len else app_off + ((app_len + 3) & ~3)
    rec_off = end if rec_len else 0
    end += (rec_len + 3) & ~3
    bit2_off = end if bit2_len else 0
    return bit_off, app_off, cfg_off, rec_off, bit2_off, end + ((bit2_len + 3) & ~3)


def bit_room(pm, flags):
    """How long a bitstream may be: up to the recovery program; in a restore bundle the whole slot, as update_trx.cc check_manifest takes it (Commodore's for the XC7A50T is 0x2172F9 bytes)."""
    return pm["bit_slot"] if flags & FLAG_RESTORE else pm["bit_max"]


def image_worst():
    """The largest image a package can be: the updater's code, the manifest, both bitstreams up to their recovery programs, an application the smaller slot takes and a full recovery slot."""
    app = min(pm["app_slot"] for pm in PART_MAP.values())
    return CODE_MAX + MANIFEST_LEN3 + sum(pm["bit_max"] for pm in PART_MAP.values()) + app + REC_SLOT


def _part_checks(bit, part, flags, rec):
    """The limits of one bitstream for its part (PART_MAP); the part is None for a TRXPKG02 bitstream that carries no IDCODE (the 50T's limits then)."""
    pm = PART_MAP.get(part, PART_MAP[IDCODE_50T])
    raw = bool(flags & FLAG_RAWBIT)
    room = bit_room(pm, flags)
    if len(bit) - (RAW_HDR if raw else 0) > room:
        raise ValueError("bitstream is 0x%X bytes, slot is 0x%X (%s)" % (len(bit), room, pm["name"]))
    if bit_length_from_header(bit) != len(bit):
        raise ValueError("bitstream is not a .bit file whose header length matches the file (header says %d, file %d)"
                         % (bit_length_from_header(bit), len(bit)))
    ax = axss(bit)
    if ax is None and not flags & FLAG_RESTORE:
        raise ValueError("no USR_ACCESS (AXSS) write found in the bitstream (%s)" % pm["name"])
    if rec and len(bit) > pm["rec_addr"]:
        raise ValueError("bitstream is 0x%X bytes and would run into the recovery slot at 0x%X (%s)" % (len(bit), pm["rec_addr"], pm["name"]))
    return pm, ax


def build_blobs(bit, app, pkg_id, bit_commit, app_commit, cfg=b"", flags=0, rec=b"", bit2=b"", part=IDCODE_50T):
    """The blob region of a package: trx_manifest, bitstream, app, config pages (and TRXPKG03: recovery, second bitstream).  Raises ValueError
    for an input the updater (or the boot ROM) would refuse.  A restore package (FLAG_RESTORE) takes a
    bitstream without our AXSS stamp (a stock one) and must carry the config pages or none.
    TRXPKG02 when the one bitstream is for the XC7A50T (or has no IDCODE) and no test menu is asked for, as every package was; else TRXPKG03:
    the part of each bitstream is its own IDCODE, a second bitstream (bit2) must be for the other part.
    `part` is read for a restore package only: the FPGA whose flash it holds (a TRXPKG03 for the XC7A100T)."""
    raw = bool(flags & FLAG_RAWBIT)
    restore = bool(flags & FLAG_RESTORE)
    p1 = bit_idcode(bit) if not (raw or restore) else part if part != IDCODE_50T else None      # a restore bundle names the board it was made on; the installer checks its IDCODE
    p2 = bit_idcode(bit2) if bit2 else None
    v3 = bool(bit2) or bool(flags & FLAG_TESTMENU) or p1 not in (None, IDCODE_50T)
    if v3:
        if restore and (bit2 or flags & FLAG_TESTMENU):
            raise ValueError("a restore bundle holds one bitstream and no test menu")
        if p1 not in PART_MAP:
            raise ValueError("the bitstream's IDCODE is %s: not a part this package format knows" % ("missing" if p1 is None else "0x%08X" % p1))
        if bit2 and (p2 not in PART_MAP or p2 == p1):
            raise ValueError("the second bitstream must be for the other part (IDCODEs %s and %s)" % (p1, p2))
    elif bit2:
        raise ValueError("a second bitstream needs TRXPKG03")
    if flags & FLAG_TESTMENU and not v3:
        raise ValueError("the test menu needs TRXPKG03")
    if raw and not flags & FLAG_RESTORE:
        raise ValueError("a raw bitstream only in a restore package")
    if raw and bit[:RAW_HDR] != raw_header(len(bit) - RAW_HDR):
        raise ValueError("raw bitstream blob does not start with its synthesized header")
    if v3 and flags & ~(FLAG_TESTMENU | FLAG_RESTORE | FLAG_RAWBIT):
        raise ValueError("flags 0x%X: TRXPKG03 takes the test menu or a restore bundle's flags only" % flags)
    pm1, ax = _part_checks(bit, p1, flags, rec)
    pm2, ax2 = _part_checks(bit2, p2, flags, rec) if bit2 else (None, None)
    if cfg and (len(cfg) != CFG_LEN or not flags & FLAG_RESTORE):
        raise ValueError("config pages only in a restore package, and exactly 0x%X bytes" % CFG_LEN)
    data_max = min(pm["app_slot"] for pm in (pm1, pm2) if pm) - 12
    dest, dlen, run = check_app_record(app, data_max)
    if rec:
        if flags & FLAG_RESTORE:
            raise ValueError("a restore package carries no recovery image")
        check_recovery_image(rec)
    s, x = sum_xrot(app)
    if v3:
        bit_off, app_off, cfg_off, rec_off, bit2_off, end = layout3(len(bit), len(app), len(cfg), len(rec), len(bit2))
    else:
        bit_off, app_off, cfg_off, rec_off, end = layout(len(bit), len(app), len(cfg), len(rec))
        bit2_off = 0
    v = {
        "magic": MAGIC3 if v3 else MAGIC, "length": MANIFEST_LEN3 if v3 else MANIFEST_LEN, "flags": flags,
        "id": _enc(pkg_id, 32), "bit_commit": _enc(bit_commit, 16), "app_commit": _enc(app_commit, 16),
        "bit_off": bit_off, "bit_len": len(bit), "bit_axss": ax or 0, "bit_chk": chk(bit), "bit_crc": crc32(bit),
        "app_off": app_off, "app_len": len(app), "app_dest": dest, "app_dlen": dlen, "app_run": run,
        "app_sum": s, "app_xrot": x, "app_chk": chk(app), "app_crc": crc32(app),
        "cfg_off": cfg_off, "cfg_len": len(cfg), "cfg_chk": chk(cfg) if cfg else 0, "cfg_crc": crc32(cfg) if cfg else 0,
        "rec_off": rec_off, "rec_len": len(rec), "rec_chk": chk(rec) if rec else 0, "rec_crc": crc32(rec) if rec else 0,
        "bit_part": p1 or 0, "bit2_off": bit2_off, "bit2_len": len(bit2), "bit2_axss": ax2 or 0,
        "bit2_chk": chk(bit2) if bit2 else 0, "bit2_crc": crc32(bit2) if bit2 else 0, "bit2_part": p2 or 0,
        "crc": 0,
    }
    mlen = MANIFEST_LEN3 if v3 else MANIFEST_LEN
    out = bytearray(end)
    out[:mlen] = pack(v)
    out[bit_off:bit_off + len(bit)] = bit
    out[app_off:app_off + len(app)] = app
    if cfg:
        out[cfg_off:cfg_off + len(cfg)] = cfg
    if rec:
        out[rec_off:rec_off + len(rec)] = rec
    if bit2:
        out[bit2_off:bit2_off + len(bit2)] = bit2
    return bytes(out)


def pack(v):
    v3 = v["magic"] == MAGIC3
    fields, mlen = (FIELDS3, MANIFEST_LEN3) if v3 else (FIELDS, MANIFEST_LEN)
    out = bytearray(mlen)
    for name, off, size, kind in fields:
        if kind == "u32":
            struct.pack_into("<I", out, off, v[name])
        else:
            out[off:off + size] = v[name]
    struct.pack_into("<I", out, mlen - 4, crc32(bytes(out[:mlen - 4])))
    return bytes(out)


def manifest_len(m):
    """The length of the manifest that starts at m (by its magic): 172 or 200, None when it is none."""
    return {MAGIC: MANIFEST_LEN, MAGIC3: MANIFEST_LEN3}.get(bytes(m[:8]))


def parse_manifest(m):
    """Dict of fields; raises ValueError on a bad magic, length or manifest CRC.  A TRXPKG02 reads as a TRXPKG03 with the 50T as its part and no second bitstream."""
    mlen = manifest_len(m)
    if mlen is None or len(m) < mlen:
        raise ValueError("no TRXPKG02 or TRXPKG03 manifest")
    fields = FIELDS3 if mlen == MANIFEST_LEN3 else FIELDS
    v = {}
    for name, off, size, kind in fields:
        v[name] = struct.unpack_from("<I", m, off)[0] if kind == "u32" else bytes(m[off:off + size])
    if v["length"] != mlen:
        raise ValueError("manifest length %d, expected %d" % (v["length"], mlen))
    if crc32(m[:mlen - 4]) != v["crc"]:
        raise ValueError("manifest CRC mismatch")
    for k in ("id", "bit_commit", "app_commit"):
        v[k] = v[k].split(b"\0")[0].decode("ascii", "replace")
    if mlen == MANIFEST_LEN:
        v.update({"bit_part": IDCODE_50T, "bit2_off": 0, "bit2_len": 0, "bit2_axss": 0, "bit2_chk": 0, "bit2_crc": 0, "bit2_part": 0})
    v["version"] = 3 if mlen == MANIFEST_LEN3 else 2
    v["mlen"] = mlen
    return v


def restore_blobs(flash, pkg_id, part=IDCODE_50T):
    """What the updater writes into TRXBKnnn.CFW from a flash image (>= 0x1000000 bytes) of a board with `part`: the saved
    bitstream (length from its .bit header at 0), the app record behind the part's bitstream slot and the config pages.
    Host twin of backup_cfw() in update_trx.cc, for tests.  Returns None when the flash holds no
    bitstream/app pair to restore (the updater then writes the raw backup only)."""
    pm = PART_MAP[part]
    blen = bit_length_from_header(flash[:512])
    flags = FLAG_RESTORE
    if blen and blen <= pm["bit_slot"]:
        bit = flash[:blen]
    elif not blen and raw_detect(flash[:256]):
        rlen = raw_length(flash[:pm["bit_slot"]])
        bit = raw_header(rlen) + flash[:rlen]
        flags |= FLAG_RAWBIT
    else:
        return None
    try:
        at = pm["bit_slot"]
        dest, dlen, run = check_app_record(flash[at:at + 12 + ((struct.unpack_from("<I", flash, at + 4)[0] + 3) & ~3)], pm["app_slot"] - 12)
    except (ValueError, struct.error):
        return None
    app = flash[at:at + 12 + ((dlen + 3) & ~3)]
    ax = axss(bit)
    return build_blobs(bit, app, pkg_id, "AXSS %08X" % ax if ax is not None else "no stamp", "",
                       flash[CFG_ADDR:CFG_ADDR + CFG_LEN], flags, part=part)


# ---- the C header ----------------------------------------------------------

def c_header():
    lines = [
        "// Generated by tools/trx_pkg.py header (TRX64-Ultimate). Do not edit: the layout lives there.",
        "// T49 trx_manifest, little endian, 4-aligned: TRXPKG02 %d bytes, TRXPKG03 %d bytes (T53 section 8: the part of the bitstream and a second bitstream)." % (MANIFEST_LEN, MANIFEST_LEN3),
        "#ifndef TRX_MANIFEST_H",
        "#define TRX_MANIFEST_H",
        "#include <stdint.h>",
        "",
        "#define TRX_MANIFEST_MAGIC  \"TRXPKG02\"",
        "#define TRX_MANIFEST_MAGIC3 \"TRXPKG03\"",
        "#define TRX_MANIFEST_LEN2  %d" % MANIFEST_LEN,
        "#define TRX_MANIFEST_LEN3  %d" % MANIFEST_LEN3,
        "#define TRX_FLAG_HTML      %d" % FLAG_HTML,
        "#define TRX_FLAG_CONFIG_RESET %d" % FLAG_CONFIG_RESET,
        "#define TRX_FLAG_RESTORE   %d" % FLAG_RESTORE,
        "#define TRX_FLAG_RAWBIT    %d" % FLAG_RAWBIT,
        "#define TRX_FLAG_TESTMENU  %d" % FLAG_TESTMENU,
        "#define TRX_CFG_ADDR       0x%06X" % CFG_ADDR,
        "#define TRX_CFG_LEN        0x%06X" % CFG_LEN,
        "#define TRX_REC_SLOT       0x%06X" % REC_SLOT,
        "#define TRX_GUARD_MAGIC    0x%08X" % GUARD_MAGIC,
        "#define TRX_IDCODE_MASK    0x%08X" % IDCODE_MASK,
        "#define TRX_STAMP_LIMIT    0x%06X     // the boot ROM's stamp walk, both parts" % BOOTROM_STAMP_LIMIT,
        "",
        "// The flash map of each FPGA part, selected by getFpgaType() (T53 section 8.2).",
        "struct trx_part {",
        "    uint8_t type;",
        "    const char *name;",
        "    uint32_t idcode, bit_max, bit_slot, app_slot, rec_addr, record_addr, low_len;",
        "};",
        "static const struct trx_part trx_parts[] = {",
    ]
    for idc in sorted(PART_MAP):
        m = PART_MAP[idc]
        lines.append("    { %d, \"%s\", 0x%08X, 0x%06X, 0x%06X, 0x%06X, 0x%06X, 0x%06X, 0x%06X }," %
                     (m["type"], m["name"], idc, m["bit_max"], m["bit_slot"], m["app_slot"], m["rec_addr"], m["record_addr"], m["low_len"]))
    lines += ["};", "", "// TRXPKG03; the fields up to rec_crc are those of TRXPKG02, whose crc sits at +168 (TRX_MANIFEST_LEN2 - 4)", "struct trx_manifest {"]
    for name, off, size, kind in FIELDS3:
        if kind == "u32":
            lines.append("    uint32_t %s; // +%d" % (name, off))
        else:
            lines.append("    char %s[%d]; // +%d" % (name, size, off))
    lines += ["};", "",
              "static_assert(sizeof(struct trx_manifest) == %d, \"trx_manifest layout\");" % MANIFEST_LEN3,
              "", "#endif", ""]
    return "\n".join(lines)


# ---- cli -------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("blobs")
    m.add_argument("bitstream")
    m.add_argument("app")
    m.add_argument("-o", "--out", required=True)
    m.add_argument("--id", required=True)
    m.add_argument("--bit-commit", required=True)
    m.add_argument("--app-commit", required=True)
    m.add_argument("--flags", type=int, default=0)
    m.add_argument("--recovery", help="the recovery program's slot image (recovery_slot.app): the installer writes it and the guard's record (T265 D14)")
    m.add_argument("--bitstream2", help="a second bitstream, for the other part (TRXPKG03): the installer writes the one of the running FPGA")
    m.add_argument("--test-menu", action="store_true", help="for named testers: the installer opens with Test install and Install, Install locked until a Test install passed (TRXPKG03)")
    sub.add_parser("header")
    a = ap.parse_args()
    if a.cmd == "header":
        sys.stdout.write(c_header())
        return 0
    bit = open(a.bitstream, "rb").read()
    app = open(a.app, "rb").read()
    try:
        man = build_blobs(bit, app, a.id, a.bit_commit, a.app_commit, flags=a.flags | (FLAG_TESTMENU if a.test_menu else 0),
                          rec=open(a.recovery, "rb").read() if a.recovery else b"",
                          bit2=open(a.bitstream2, "rb").read() if a.bitstream2 else b"")
    except ValueError as e:
        print("trx_pkg: %s" % e, file=sys.stderr)
        return 1
    open(a.out, "wb").write(man)
    v = parse_manifest(man)
    print("blobs %s: %d bytes, id %s, TRXPKG0%d, bit %d AXSS %08X%s, app %d sum %08X xrot %08X" %
          (a.out, len(man), v["id"], v["version"], v["bit_len"], v["bit_axss"],
           (" part %s" % PART_MAP[v["bit_part"]]["name"]) if v["version"] == 3 else "", v["app_len"], v["app_sum"], v["app_xrot"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
