#!/usr/bin/env python3
"""On a push to the default branch: validate every entry, write index-t50.json and index-t100.json to --out, regenerate README.md.
Without a full git history (a shallow checkout) the index carries no `older` lists.
Usage: buildindex.py [--cores cores] [--out out] [--readme README.md]   (owner/name from GITHUB_REPOSITORY, optional)"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import firmware  # noqa: E402
import history  # noqa: E402
import indexgen  # noqa: E402
import readmegen  # noqa: E402
from common import RegError  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cores", default="cores")
    ap.add_argument("--out", default="out")
    ap.add_argument("--readme", default="README.md")
    a = ap.parse_args(argv)
    ents, errs = indexgen.load_entries(a.cores)
    for e in errs:
        print("FAIL " + e)
    if errs:
        return 1
    root = os.path.dirname(os.path.abspath(a.cores))
    hist = history.from_git(root, os.path.basename(os.path.normpath(a.cores))) if history.in_repo(root) else None
    print("history: %s" % ("none (no git checkout)" if hist is None else "%d cores, %d earlier files" % (len(hist), sum(len(r) for p in hist.values() for r in p.values()))))
    try:                                                            # T374: a broken list leaves the makers' firmware out; the cores are published all the same
        fw = firmware.load(os.path.join(root, "firmware.json"))
    except RegError as e:
        print("::warning::%s" % e)
        fw = None
    for p in indexgen.write(ents, a.out, hist, fw):
        print("wrote " + p)
    with open(a.readme, encoding="utf-8") as f:
        old = f.read()
    new = readmegen.update(old, ents, os.environ.get("GITHUB_REPOSITORY") or None)
    if new != old:
        with open(a.readme, "w", encoding="utf-8") as f:
            f.write(new)
        print("README.md regenerated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
