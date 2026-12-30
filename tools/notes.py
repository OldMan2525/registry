"""notes/<id>.toml (T394 D3): what works, what is missing and the ROM statement of a core, written by its maintainer. The texts go into the
tables of the MultiCore wiki and into the ROM lists of trx64.org, so they are one line each and hold nothing that breaks a table. The notes are
not part of the index or of a signature. Every function that checks returns a list of error lines, empty = pass."""
import os
import re
import tomllib
import unicodedata

import entry as entrymod

FOLDER = "notes/"
PATH_RE = re.compile(r"notes/(%s)\.toml" % entrymod.ID_RE.pattern)
MAX_NOTES = 4096                                       # a notes file, bytes
KEYS = {"works": 600, "missing": 600, "roms": 200, "docs": None}      # key -> most characters (docs: the file's size is the limit)
DOCS_RE = re.compile(r"https://[^\s()\[\]]+")          # a link target in a Markdown cell


def _bad_char(c):
    return c in "|<>" or unicodedata.category(c) in ("Cc", "Zl", "Zp")


def check(path, data, has_entry):
    """Errors for one notes file: its path in the repository, its bytes, and whether cores/<id>.toml exists."""
    m = PATH_RE.fullmatch(path)
    if not m:
        return ["%s: a notes file is notes/<id>.toml" % path]
    if not has_entry:
        return ["%s: there is no entry cores/%s.toml" % (path, m.group(1))]
    if len(data) > MAX_NOTES:
        return ["%s: more than %d bytes" % (path, MAX_NOTES)]
    try:
        d = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as e:
        return ["%s: not valid TOML: %s" % (path, e)]
    if not d:
        return ["%s: no key (%s)" % (path, ", ".join(KEYS))]
    errs = []
    for k, v in d.items():
        where = "%s: field '%s'" % (path, k)
        if k not in KEYS:
            errs.append("%s: unknown key (%s)" % (where, ", ".join(KEYS)))
        elif not (isinstance(v, str) and v.strip()):
            errs.append("%s: must be a text" % where)
        elif any(_bad_char(c) for c in v):
            errs.append("%s: one line, without | < > and control characters" % where)
        elif KEYS[k] and len(v) > KEYS[k]:
            errs.append("%s: %d characters, at most %d" % (where, len(v), KEYS[k]))
        elif k == "docs" and not DOCS_RE.fullmatch(v):
            errs.append("%s: an https:// address without spaces and brackets" % where)
    return errs


def has_roms(root, cid):
    """Whether notes/<cid>.toml of the checkout `root` has the ROM statement."""
    p = os.path.join(root, FOLDER, cid + ".toml")
    if os.path.islink(p):
        return False
    try:
        with open(p, "rb") as f:
            return bool(tomllib.loads(f.read(MAX_NOTES + 1).decode("utf-8")).get("roms"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError):
        return False
