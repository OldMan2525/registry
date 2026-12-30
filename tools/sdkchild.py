#!/usr/bin/env python3
"""The child process that runs the SDK's code for the .cor check (T321 S1). tools/sdktools.py starts it once per call
(`python3 -I -B tools/sdkchild.py`) with an environment that holds none of the caller's secrets; no registry process imports a module of the SDK.

Before any SDK module is imported, this process limits itself (registry code, run first):
  RLIMIT_NPROC 0       no fork, no clone: it starts no other process and no thread, so nothing of it runs on beside it. It can still
                       execve (replace itself by another program, which keeps these limits); the parent waits for it and kills it
                       after CHILD_TIMEOUT. Root is not bound by it: tools/sdktools.py starts no child as root on Linux
  RLIMIT_FSIZE 0       no byte written into a regular file (SIGXFSZ ignored: a write fails with EFBIG); the result goes out through the stdout pipe
  PR_SET_NO_NEW_PRIVS  (Linux) a setuid program such as sudo gives no privilege
A step that fails stops the child with sdk_error, before any SDK code runs. The child can still truncate a file, create empty files,
links and new names, and rename a file over another. The callers give it no runner that holds a secret (publish-entry's job check,
check.yml's job check and publish.yml's job test hold none), and they stop when the runner's GITHUB_ENV, GITHUB_PATH, GITHUB_OUTPUT or
GITHUB_STEP_SUMMARY changed (tools/sdktools.py runner_files_unchanged). README, "The SDK's tools".

stdin: one JSON line {"op", "root" (the unpacked SDK, its tools/ first on sys.path), "args"}, then the bytes of the file. stdout: one JSON object,
{"result": ...}, {"error": [type, text]} (an exception in the SDK's code) or {"sdk_error": text}. Whatever the SDK prints goes to stderr.

  facts       where cor_pack, descrec and libtab were loaded from, the host.toml descrec reads, BIT_MAGIC
  cor_check   cor_pack.parse; an SDK that knows one part only (0.8.3 and older: no cor_pack.PARTS) gets IDCODE_XC7A50T set to args.idcode first:
              {"manifest", "kind_large", "rom_rows"} or {"cor_error"}; rom_rows: the rom and romset rows of record 6, 0 without one
  txu_read    the vendored txu_pack (tools/vendor, it imports the SDK's cor_pack): parse, verify, cor_pack.scan_config of the host part:
              {"version", "idcode", "app_addr"}, {"no_host": true} or {"refused"}
  pack_large, txu_pack   the SDK's writers, for the tests' inputs (tests/fixtures.py): {"blob": base64}
"""

# The contract with MultiCore (T321 M3): what this file and the vendored txu_pack read of the SDK's tools/cor_pack.py and tools/descrec.py.
# MultiCore's tools/test_registry_contract.py (lint group sdk) runs exactly this surface on its own cor_pack.py and descrec.py, so a change
# that breaks it is red in MultiCore before an SDK release carries it. Change both sides together.
#   cor_pack.descrec, cor_pack.libtab   the modules cor_pack imports; their __file__ lies in the SDK's tools/ (op facts)
#   descrec.HOST_TOML_A                 the path of the host.toml descrec reads: the SDK's gateware/host.toml (op facts)
#   cor_pack.BIT_MAGIC                  bytes, the start of a .bit header (op facts; the tests build their bitstreams with it)
#   cor_pack.IDCODE_XC7A50T             int; parse (parse_large) and pack_large read this module global at call time, the child sets it
#                                       to the part's IDCODE first when there is no cor_pack.PARTS (op cor_check, op pack_large)
#   cor_pack.PARTS                      optional (MultiCore T239.4.4 P4): {fpga: (IDCODE, application address)}, read at call time; with it parse checks the
#                                       bitstream against the part its manifest names
#   cor_pack.IDCODE_XC7A100T            optional int (the vendored txu_pack reads it; the child sets it when the SDK has none)
#   cor_pack.IDCODE_MASK                int (the vendored txu_pack)
#   cor_pack.parse(blob)                a 2-tuple, (manifest dict, records); a large core's manifest has kind == KIND_LARGE and the str
#                                       fields id, name, version, idcode (8 lower-case hex digits), fpga ("xc7a50t" or "xc7a100t"); JSON-
#                                       serialisable. A file it refuses raises CorError (op cor_check)
#   cor_pack.KIND_LARGE, cor_pack.CorError   the large core's kind, the refusal (an Exception)
#   cor_pack.scan_config(data)          (idcode or None, axss or None) of a configuration data (op txu_read, the vendored txu_pack)
#   cor_pack.descrec.parse_desc(recs[6])  a dict of the description, record 6 of cor_pack.parse's records; `rom` a list and `romset` a dict,
#                                       each absent without one (op cor_check, T394 D11)
#   cor_pack.pack_large(cid, name, version, bit, app, fpga=, desc=, pre=, post=)   the bytes of a large .cor (op pack_large, tests only)
# The container, which tools/corhooks.py reads itself: b"TRXCOR01", u32 length, records (u32 type, u32 length, bytes) in rising type
# order; record 1 the manifest (JSON) first, 9 the pre hook and 10 the post hook, announced as pre_size, pre_sha256, post_size, post_sha256.
import base64
import importlib.util
import json
import os
import signal
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
PR_SET_NO_NEW_PRIVS = 38


def harden():
    import resource
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    if sys.platform.startswith("linux"):
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        u = ctypes.c_ulong
        if libc.prctl(ctypes.c_int(PR_SET_NO_NEW_PRIVS), u(1), u(0), u(0), u(0)) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS)")


def unb64(s):
    return None if s is None else base64.b64decode(s)


def b64(b):
    return base64.b64encode(b).decode()


def txu_pack(cp):
    """The vendored txu_pack; its `import cor_pack` finds the SDK's (cp), loaded already."""
    if "txu_pack" not in sys.modules:
        if not hasattr(cp, "IDCODE_XC7A100T"):
            cp.IDCODE_XC7A100T = 0x03631093
        spec = importlib.util.spec_from_file_location("txu_pack", os.path.join(HERE, "vendor", "txu_pack.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["txu_pack"] = m
        spec.loader.exec_module(m)
    return sys.modules["txu_pack"]


def op_facts(cp, blob):
    return {"cor_pack": cp.__file__, "descrec": cp.descrec.__file__, "libtab": cp.libtab.__file__, "host_toml": cp.descrec.HOST_TOML_A,
            "bit_magic": cp.BIT_MAGIC.hex()}


def rom_rows(cp, recs):
    """How many ROM rows the description (record 6) has; 0 when there is none or it cannot be read."""
    try:
        d = cp.descrec.parse_desc(recs[6])
        return len(d.get("rom") or []) + (1 if d.get("romset") else 0)
    except Exception:
        return 0


def op_cor_check(cp, blob, idcode):
    if not hasattr(cp, "PARTS"):
        cp.IDCODE_XC7A50T = idcode
    try:
        m, recs = cp.parse(blob)
    except cp.CorError as e:
        return {"cor_error": str(e)}
    return {"manifest": m, "kind_large": cp.KIND_LARGE, "rom_rows": rom_rows(cp, recs)}


def op_txu_read(cp, blob):
    T = txu_pack(cp)
    try:
        m = T.parse(blob)
        T.verify(blob, m)
        hp = [q for q in m["parts"] if q["kind"] == T.KIND_HOST]
        if not hp:
            return {"no_host": True}
        idcode, _ = cp.scan_config(blob[hp[0]["off"]:hp[0]["off"] + hp[0]["size"]])
    except (T.TxuError, cp.CorError) as e:
        return {"refused": str(e)}
    app = [q["addr"] for q in m["parts"] if q["kind"] == T.KIND_APP]
    return {"version": m["version"], "idcode": idcode, "app_addr": app[0] if app else None}


def op_pack_large(cp, blob, idcode, cid, name, version, bit, app, fpga, desc=None, pre=None, post=None):
    if hasattr(cp, "PARTS"):             # a lying file is wanted too: the bitstream of one part under the name of the other
        cp.PARTS = dict(cp.PARTS, **{fpga: (idcode, cp.PARTS[fpga][1])})
    else:
        cp.IDCODE_XC7A50T = idcode
    return {"blob": b64(cp.pack_large(cid, name, version, unb64(bit), unb64(app), fpga=fpga, desc=unb64(desc), pre=unb64(pre), post=unb64(post)))}


def op_txu_pack(cp, blob, host, app, version, commit):
    return {"blob": b64(txu_pack(cp).pack(unb64(host), unb64(app), version, commit))}


OPS = {"facts": op_facts, "cor_check": op_cor_check, "txu_read": op_txu_read, "pack_large": op_pack_large, "txu_pack": op_txu_pack}


def main():
    out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)                   # what the SDK prints goes to stderr; stdout carries the result alone
    try:
        harden()
        head, _, blob = sys.stdin.buffer.read().partition(b"\n")
        req = json.loads(head)
        op = OPS[req["op"]]
        sys.path.insert(0, os.path.join(req["root"], "tools"))
        import cor_pack
    except Exception as e:
        res = {"sdk_error": "%s: %s" % (type(e).__name__, e)}
    else:
        try:
            res = {"result": op(cor_pack, blob, **req.get("args", {}))}
        except Exception as e:
            traceback.print_exc()
            res = {"error": [type(e).__name__, str(e)]}
    out.write(json.dumps(res, default=repr))
    out.flush()


if __name__ == "__main__":
    main()
