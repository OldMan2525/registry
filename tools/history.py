"""The earlier versions of every core (T512): size and SHA-256 of each file an entry named before, read from the git history of cores/<id>.toml.
The history is the registry's own release record: every release of a core is one commit that changed its entry, and the entry holds version, size
and sha256 per part. Nothing here reads the network."""
import os
import re
import subprocess
import tomllib

from common import PARTS

SHA_RE = re.compile(r"[0-9a-f]{64}")
ENTRY_RE = re.compile(r"cores/([a-z0-9][a-z0-9_-]{0,39})\.toml")
MAX_OLDER = 8            # per core and part: the newest eight earlier files (T512 D3)
MAX_BYTES = 64 * 1024    # the index file stays under this: the released hosts read 96 KiB (RC_INDEX_MAX), and drop an index that is longer
VERSION_MAX = 24


def _git(repo, *args):
    r = subprocess.run(("git", "-C", repo) + args, capture_output=True, check=False)
    if r.returncode:
        raise RuntimeError("git %s: %s" % (" ".join(args[:2]), r.stderr.decode("utf-8", "replace").strip()))
    return r.stdout


def _row(table):
    """(version, size, sha256) of one part table of an old entry, or None when it is not a whole row."""
    try:
        v, s, h = table["version"], table["size"], table["sha256"]
    except (KeyError, TypeError):
        return None
    if not (isinstance(v, str) and 0 < len(v) <= VERSION_MAX and all(32 < ord(c) < 127 for c in v) and '"' not in v and "\\" not in v):
        return None
    if not (isinstance(s, int) and not isinstance(s, bool) and 0 < s < 2 ** 32 and isinstance(h, str) and SHA_RE.fullmatch(h)):
        return None
    return v, s, h


def from_git(repo, cores="cores"):
    """{id: {part: [(version, size, sha256), ...]}} newest first, every row of every commit that touched cores/<id>.toml, once per sha256.
    A commit whose file does not parse, or has no whole row for a part, gives nothing for it."""
    out = {}
    log = _git(repo, "log", "--format=%H", "--name-only", "--diff-filter=AM", "--", cores + "/").decode("utf-8", "replace")
    commit = None
    seen = []                                    # (commit, id), newest first
    for line in log.splitlines():
        if re.fullmatch(r"[0-9a-f]{40}", line):
            commit = line
        elif commit and ENTRY_RE.fullmatch(line):
            seen.append((commit, ENTRY_RE.fullmatch(line).group(1)))
    for commit, cid in seen:
        try:
            d = tomllib.loads(_git(repo, "show", "%s:%s/%s.toml" % (commit, cores, cid)).decode("utf-8"))
        except (RuntimeError, tomllib.TOMLDecodeError, UnicodeDecodeError):
            continue
        for part in PARTS:
            row = _row(d.get(part))
            if row:
                rows = out.setdefault(cid, {}).setdefault(part, [])
                if row[2] not in [r[2] for r in rows]:
                    rows.append(row)
    return out


def older(rows, current_sha, limit=MAX_OLDER):
    """The earlier rows of one core and part for the index: not the current file, newest first, at most `limit`."""
    return [r for r in rows if r[2] != current_sha][:limit]


def fits(text):
    return len(text.encode("utf-8")) <= MAX_BYTES


def in_repo(path):
    return os.path.isdir(os.path.join(path, ".git"))
