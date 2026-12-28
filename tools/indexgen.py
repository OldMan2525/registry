"""The index per FPGA part (T239.4.1 S2): index-t50.json and index-t100.json from the entries."""
import json
import os
import re

import entry as entrymod
import firmware as fwmod
import history as historymod
from common import PARTS

INDEX_FORMAT = 1
FIELDS = ("id", "name", "kind", "state", "maintainer", "repository", "listed")


def build(entries, history=None, firmware=None):
    """{part: JSON-able object}. An entry is in the index of every part it has a table for; a part nobody has lists no entry.
    history ({id: {part: [(version, size, sha256), ...]}} newest first, tools/history.py): a core row of the kind core gets `older`, the earlier files
    (T512) as a list of {version, size, sha256}; the key is absent when there are none. Added keys are skipped by every released reader.
    An entry of the kind patch (T379) stands in a list of its own, `patches`, which hosts before 0.4.0 skip: `bits` is the SHA-256 of the bitstream it runs on, `fw`,
    `fwname` and `fwver` the maker's firmware that has it. The list is absent when the part has no patch.
    firmware (tools/firmware.py, T374): the makers' own firmware, in a list of its own beside `entries`; absent when there is none for the part."""
    out = {}
    for part in PARTS:
        rows = []
        patches = [patch_row(e, part) for e in sorted(entries, key=lambda x: x["id"]) if e["kind"] == "patch" and part in e]
        for e in sorted(entries, key=lambda x: x["id"]):
            if part in e and e["kind"] != "patch":
                row = {k: e.get(k, "stable") if k == "listed" else e[k] for k in FIELDS}
                row.update({k: e[part][k] for k in entrymod.PART_KEYS})
                if history and e["kind"] == "core":
                    old = historymod.older(history.get(e["id"], {}).get(part, []), e[part]["sha256"])
                    if old:
                        row["older"] = [{"version": v, "size": s, "sha256": h} for v, s, h in old]
                rows.append(row)
        obj = {"format": INDEX_FORMAT, "part": part, "entries": rows}
        fw = fwmod.rows(firmware, part)
        if fw:
            obj["firmware"] = fw
        if patches:
            obj["patches"] = patches
        while not historymod.fits(dumps(obj)):                      # the oldest file of the core with the most goes first, until the file is short enough
            have = [r for r in rows if r.get("older")]
            if not have:
                break
            r = max(have, key=lambda x: (len(x["older"]), x["id"]))
            r["older"].pop()
            if not r["older"]:
                del r["older"]
        out[part] = obj
    return out


def patch_row(e, part):
    row = {k: e.get(k, "stable") if k == "listed" else e[k] for k in FIELDS}
    row.update({k: e[part][k] for k in entrymod.PART_KEYS})
    row.update(bits=e[part]["bitstream"], fw=e["firmware"], fwname=fwmod.name_of(e["firmware"]), fwver=e["firmware_version"])
    return row


def dumps(obj):
    """One file: indent 1, keys sorted; a row of `older` on one line (a line of its own per key would double the list)."""
    rows = []

    def hold(o):
        if isinstance(o, dict):
            return {k: ([_hold_row(rows, x) for x in v] if k == "older" else hold(v)) for k, v in o.items()}
        if isinstance(o, list):
            return [hold(x) for x in o]
        return o
    text = json.dumps(hold(obj), indent=1, sort_keys=True) + "\n"
    return re.sub(r'"@@(\d+)@@"', lambda m: rows[int(m.group(1))], text)


def _hold_row(rows, x):
    rows.append(json.dumps(x, sort_keys=True, separators=(",", ":")))
    return "@@%d@@" % (len(rows) - 1)


def load_entries(cores_dir):
    """(entries, errors) of every cores/*.toml below `cores_dir`, validated."""
    files = {}
    for n in sorted(os.listdir(cores_dir)):
        if n.endswith(".toml"):
            with open(os.path.join(cores_dir, n), encoding="utf-8") as f:
                files["cores/" + n] = f.read()
    ents, errs = entrymod.validate_set(files)
    return [ents[k] for k in sorted(ents)], errs


def write(entries, out_dir, history=None, firmware=None):
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for part, obj in build(entries, history, firmware).items():
        p = os.path.join(out_dir, "index-%s.json" % part)
        with open(p, "w", encoding="utf-8") as f:
            f.write(dumps(obj))
        paths.append(p)
    return paths
