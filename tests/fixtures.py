"""Synthetic .cor files and entries for the tests. No real bitstream: full_bit builds a configuration data of the right shape
(as MultiCore's tools/test_cor_pack.py does). The SDK's writers (cor_pack.pack_large, the vendored txu_pack on the SDK's cor_pack) run in the
child as the checks do (tools/sdkchild.py; the tests read the tarball in REGISTRY_SDK_TARBALL, tests/__init__.py): no SDK code in the test process."""
import base64
import contextlib
import functools
import hashlib
import json
import os
import struct
from unittest import mock

import corhooks
import sdktools
from common import PARTS


def b64(b):
    return None if b is None else base64.b64encode(b).decode()


def full_bit(idcode, axss=0x553525D3, frames=300):
    def w(*v):
        return b"".join(struct.pack(">I", x) for x in v)
    hdr = bytes.fromhex(sdktools.ready()["bit_magic"])
    for key, txt in zip(b"abcd", (b"top;UserID=0XFFFFFFFF;Version=2024.1\0", b"7a50tfgg484\0", b"2026/10/25\0", b"12:00:00\0")):
        hdr += bytes([key]) + struct.pack(">H", len(txt)) + txt
    cfg = w(0xFFFFFFFF, 0xFFFFFFFF, 0x000000BB, 0x11220044, 0xFFFFFFFF, 0xFFFFFFFF, 0xAA995566, 0x20000000,
            0x30008001, 0, 0x30018001, idcode)
    cfg += w(0x3001A001, axss)
    cfg += w(0x30004000, 0x50000000 | frames) + b"".join(struct.pack(">I", (i * 2654435761) & 0xFFFFFFFF) for i in range(frames))
    cfg += w(0x30008001, 0x0000000D, 0x20000000, 0x20000000)
    return hdr + b"e" + struct.pack(">I", len(cfg)) + cfg


def make_cor(cid="demo", version="1.0.0", part="t50", bit_part=None, pre=None, post=None, manifest_edit=None, desc=None):
    """A large .cor for `part` (its manifest says that part); `bit_part` puts another part's bitstream inside (a lying file).
    pre/post: hook TOML texts, packed by cor_pack as records 9 and 10 (announced in the manifest, "records": 1)."""
    blob = _pack(cid, version, part, bit_part or part, pre, post, desc)
    if not manifest_edit:
        return blob
    recs = corhooks.split(blob)
    m = json.loads(recs[0][1])
    manifest_edit(m)
    recs[0] = (1, json.dumps(m, sort_keys=True, separators=(",", ":")).encode())
    return corhooks.join(recs)


@functools.lru_cache(maxsize=None)
def _pack(cid, version, part, bp, pre, post, desc):
    """pack_large in the child, once per set of arguments (the writer gives the same bytes for the same arguments)."""
    bit = full_bit(PARTS[bp]["idcode"])
    app = bytes((i * 7 + 3) & 0xFF for i in range(4096))
    # pack_large compares the bitstream with IDCODE_XC7A50T only: the child sets it to the bitstream's part (as op cor_check does)
    return base64.b64decode(sdktools.call("pack_large", idcode=PARTS[bp]["idcode"], cid=cid, name="Demo", version=version, bit=b64(bit), app=b64(app),
                                          fpga=PARTS[part]["fpga"], desc=b64(desc), pre=b64(None if pre is None else pre.encode()),
                                          post=b64(None if post is None else post.encode()))["blob"])


def entry_text(cid="demo", kind="core", state="maintained", maintainer="alice", repo="alice/demo", parts=None, **over):
    """An entry file. parts: {"t50": {...overrides}}; default one valid t50 table."""
    parts = {"t50": {}} if parts is None else parts
    d = {"id": cid, "name": "Demo core", "kind": kind, "state": state, "maintainer": maintainer, "repository": repo}
    d.update(over)
    out = []
    for k, v in d.items():
        if v is not None:
            out.append("%s = %s" % (k, json.dumps(v)))
    for p, ov in parts.items():
        t = {"version": "1.0.0", "url": "https://github.com/%s/releases/download/v1/%s.cor" % (repo, cid), "size": 1000,
             "sha256": "a" * 64, "idcode": "%08x" % PARTS[p]["idcode"]}
        t.update(ov)
        out.append("\n[%s]" % p)
        for k, v in t.items():
            if v is not None:
                out.append("%s = %s" % (k, json.dumps(v)))
    return "\n".join(out) + "\n"


def desc_with_windows():
    """A compiled description record with [[window]] tables: MultiCore's tests/coreapp/golden/desc_keys.toml compiled with MultiCore's descrec."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "desc_keys.hex")) as f:
        return bytes.fromhex(f.read().strip())


def make_txu(host, version, commit="1a2b3c4d5e6f708", app=None):
    """A .txu by the vendored txu_pack on the SDK's cor_pack, in the child."""
    return base64.b64decode(sdktools.call("txu_pack", host=b64(host), app=b64(app), version=version, commit=commit)["blob"])


def fake_sdk(d, cor_pack_src):
    """An unpacked SDK folder at d whose tools/cor_pack.py is cor_pack_src (descrec, libtab and host.toml beside it, as ready() wants them)."""
    for rel, text in (("tools/cor_pack.py", cor_pack_src), ("tools/descrec.py", "HOST_TOML_A = ''\n"), ("tools/libtab.py", ""),
                      ("gateware/host.toml", ""), ("VERSION", "sdk 0.0.0\n")):
        os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
        with open(os.path.join(d, rel), "w") as f:
            f.write(text)
    return d


@contextlib.contextmanager
def using_sdk(root):
    """sdktools.call runs on the SDK folder root for the duration (a fake SDK of fake_sdk)."""
    with mock.patch.dict(sdktools._loaded, {"facts": dict(sdktools.ready(), root=root)}):
        yield


def make_bit(part="t50", seed=1):
    """A bitstream of the right outer shape for `part` without the SDK: header fields, sync word, IDCODE write, made-up data."""
    hdr = bytes.fromhex("00090ff00ff00ff00ff0000001")
    for key, txt in zip(b"abcd", (b"top\0", b"7a50tfgg484\0", b"2026/10/25\0", b"12:00:00\0")):
        hdr += bytes([key]) + struct.pack(">H", len(txt)) + txt
    cfg = struct.pack(">IIIII", 0xFFFFFFFF, 0xAA995566, 0x20000000, 0x30018001, PARTS[part]["idcode"]) + bytes((i * 11 + seed) & 0xFF for i in range(2000))
    return hdr + b"e" + struct.pack(">I", len(cfg)) + cfg


def make_txp(version="1.2.1s2p24", bits=None, name="Demo patch", edit=None, app=b"made up application " * 50):
    """A .txp (MultiCore T271): {part: bitstream SHA-256} in bits; edit changes the manifest before it is packed."""
    bits = {"t50": hashlib.sha256(make_bit()).hexdigest()} if bits is None else bits
    m = {"format": 1, "name": name, "version": version, "author": "alice", "base": {"product": "C64 Ultimate", "version": "1.2.1"},
         "bits": [{"idcode": "%08x" % PARTS[p]["idcode"], "sha256": s} for p, s in bits.items()],
         "app_size": len(app), "app_sha256": hashlib.sha256(app).hexdigest(), "app_load": 0x30000, "app_entry": 0x30000, "esp_version": "1.14", "esp_tested": "1.14"}
    if edit:
        edit(m)
    man = json.dumps(m, sort_keys=True).encode()
    body = struct.pack("<II", 1, len(man)) + man + struct.pack("<II", 3, len(app)) + app
    return b"TRXTXP01" + struct.pack("<I", len(body)) + body
