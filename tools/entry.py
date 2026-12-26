"""The entry file (cores/<id>.toml): its fields and rules (T239.4.1 S1). Every function returns a list of error lines, empty = pass."""
import os
import re
import tomllib

from common import BOT_PAT, HOST_PREFIX, IDCODE_MASK, KINDS, LISTED, MAX_ENTRY, OWNER_PAT, PARTS, REPO_PAT, STATES

TOP_KEYS = {"id", "name", "kind", "state", "maintainer", "repository", "listed"}
PART_KEYS = ("version", "url", "size", "sha256", "idcode")
ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
LOGIN_RE = re.compile(OWNER_PAT)                         # a person: the entry field maintainer
ACTOR_RE = re.compile("%s|%s" % (OWNER_PAT, BOT_PAT))    # who opens a pull request and stands in maintainers.toml: a person or a GitHub App bot
REPO_RE = re.compile(r"(%s)/(%s)" % (OWNER_PAT, REPO_PAT))
SEMVER_RE = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")
SHA_RE = re.compile(r"[0-9a-f]{64}")
IDCODE_RE = re.compile(r"[0-9a-f]{8}")
MAX_SIZE = 64 * 1024 * 1024


def _text_ok(v, limit):
    return isinstance(v, str) and 0 < len(v) <= limit and all(32 <= ord(c) < 127 for c in v)


def parse(text, name):
    """(dict, errors) of the entry text; a TOML error is an error line."""
    try:
        return tomllib.loads(text), []
    except tomllib.TOMLDecodeError as e:
        return None, ["%s: not valid TOML: %s" % (name, e)]


def validate(text, filename):
    """(entry dict or None, errors) for one entry file. `filename` is the path as the entry stands in the repository (cores/<id>.toml)."""
    if len(text.encode("utf-8", "replace")) > MAX_ENTRY:
        return None, ["%s: more than %d bytes" % (filename, MAX_ENTRY)]
    d, errs = parse(text, filename)
    if d is None:
        return None, errs

    def bad(field, why):
        errs.append("%s: field '%s': %s" % (filename, field, why))

    for k in ("id", "name", "kind", "state", "maintainer", "repository"):
        if k not in d:
            bad(k, "missing")
    for k in d:
        if k not in TOP_KEYS and k not in PARTS:
            bad(k, "unknown field or part (parts: %s)" % ", ".join(PARTS))
    cid = d.get("id")
    if "id" in d and not (isinstance(cid, str) and ID_RE.fullmatch(cid)):
        bad("id", "must match %s" % ID_RE.pattern)
    elif "id" in d and os.path.basename(filename) != cid + ".toml":
        bad("id", "'%s' does not match the file name %s" % (cid, os.path.basename(filename)))
    if "name" in d and not _text_ok(d["name"], 64):
        bad("name", "1 to 64 printable ASCII characters")
    kind = d.get("kind")
    if "kind" in d and kind not in KINDS:
        bad("kind", "'%s' is not one of %s" % (kind, ", ".join(KINDS)))
    if kind in KINDS and isinstance(cid, str):
        if (kind == "host") != cid.startswith(HOST_PREFIX):
            bad("id", "an entry of the kind host has an id starting '%s', and only such an entry (CODEOWNERS names that path)" % HOST_PREFIX)
        if cid.startswith("fw-"):                               # T374: the ids of the makers' firmware (tools/firmware.py) share the cores folder of the board
            bad("id", "ids starting 'fw-' are reserved for the makers' firmware (firmware.json)")
    if "state" in d and d["state"] not in STATES:
        bad("state", "'%s' is not one of %s" % (d["state"], ", ".join(STATES)))
    if "listed" in d and d["listed"] not in LISTED:
        bad("listed", "'%s' is not one of %s" % (d["listed"], ", ".join(LISTED)))
    if "maintainer" in d and not (isinstance(d["maintainer"], str) and LOGIN_RE.fullmatch(d["maintainer"])):
        bad("maintainer", "not a GitHub login")
    if "repository" in d and not (isinstance(d["repository"], str) and REPO_RE.fullmatch(d["repository"])):
        bad("repository", "must be owner/name")
    parts = [p for p in PARTS if p in d]
    if not parts:
        errs.append("%s: no part table (%s)" % (filename, " or ".join("[%s]" % p for p in PARTS)))
    for p in parts:
        t = d[p]
        if not isinstance(t, dict):
            bad(p, "must be a table")
            continue
        for k in PART_KEYS:
            if k not in t:
                bad("%s.%s" % (p, k), "missing")
        for k in t:
            if k not in PART_KEYS:
                bad("%s.%s" % (p, k), "unknown field")
        if "version" in t and not (isinstance(t["version"], str) and SEMVER_RE.fullmatch(t["version"])):
            bad(p + ".version", "not a SemVer version")
        if "url" in t and not (isinstance(t["url"], str) and t["url"]):
            bad(p + ".url", "must be a string")
        if "size" in t and not (isinstance(t["size"], int) and not isinstance(t["size"], bool) and 0 < t["size"] <= MAX_SIZE):
            bad(p + ".size", "must be a whole number of bytes, 1 to %d" % MAX_SIZE)
        if "sha256" in t and not (isinstance(t["sha256"], str) and SHA_RE.fullmatch(t["sha256"])):
            bad(p + ".sha256", "must be 64 lowercase hex digits")
        if "idcode" in t:
            v = t["idcode"]
            if not (isinstance(v, str) and IDCODE_RE.fullmatch(v)):
                bad(p + ".idcode", "must be 8 lowercase hex digits")
            elif (int(v, 16) ^ PARTS[p]["idcode"]) & IDCODE_MASK:
                bad(p + ".idcode", "%s is not the IDCODE of the part %s (%08x)" % (v, p, PARTS[p]["idcode"]))
    return (d if not errs else None), errs


def validate_set(files):
    """(entries by file name, errors) for {path: text}: every entry on its own, then the ids against each other."""
    out, errs, seen = {}, [], {}
    for path in sorted(files):
        d, e = validate(files[path], path)
        errs += e
        if d is not None:
            out[path] = d
        cid = None
        try:
            cid = tomllib.loads(files[path]).get("id")
        except tomllib.TOMLDecodeError:
            pass
        if isinstance(cid, str):
            if cid in seen:
                errs.append("%s: field 'id': '%s' is already used by %s" % (path, cid, seen[cid]))
            else:
                seen[cid] = path
    return out, errs


def parts_of(d):
    return [p for p in PARTS if p in d]
