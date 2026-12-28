"""The version of a patch (T379): SemVer, or the form of an app patch on a maker's firmware, `x.y.zsApB` ("1.2.1s2p24": firmware 1.2.1, source 2, patch 24).
Within one firmware the number after `p` counts up and decides, whatever the number after `s` is. An author's second line on newer sources ends in `nC`
("1.2.1s2p24n1") and has an entry of its own (line()): the two never take each other's place.
The host orders the same way (MultiCore, apps/registry/src/regclient.cc rc_patch_cmp)."""
import re

NUM = r"(0|[1-9]\d{0,8})"
FORM_RE = re.compile(r"%s\.%s\.%ss(\d{1,9})p(\d{1,9})(?:n(\d{1,9}))?" % (NUM, NUM, NUM))
SEMVER_RE = re.compile(r"%s\.%s\.%s" % (NUM, NUM, NUM))
MAX = 23                                                      # the host keeps 23 characters of a version (regclient.h RC_VER_MAX)


def ok(v):
    return isinstance(v, str) and len(v) <= MAX and bool(FORM_RE.fullmatch(v) or SEMVER_RE.fullmatch(v))


def key(v):
    """The order of a version ok() takes; a plain x.y.z lies before every patch on x.y.z."""
    m = FORM_RE.fullmatch(v)
    if m:
        x, y, z, s, p, n = (int(g or 0) for g in m.groups())
        return x, y, z, p, s, n
    return tuple(int(g) for g in SEMVER_RE.fullmatch(v).groups()) + (-1, -1, 0)


def newer(a, b):
    """True when a comes after b."""
    return key(a) > key(b)


def line(v):
    """"next" for a version that ends in `nC`, else "stable"."""
    m = FORM_RE.fullmatch(v)
    return "next" if m and m.group(6) is not None else "stable"
