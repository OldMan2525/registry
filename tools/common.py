"""Constants and helpers shared by the registry tools. No file here names the repository: its owner/name comes from the environment."""
import os

# per FPGA part: the IDCODE, the name in a .cor manifest, the flash address a host update writes the application to (T53)
PARTS = {
    "t50": {"idcode": 0x0362C093, "fpga": "xc7a50t", "app": 0x220000},
    "t100": {"idcode": 0x03631093, "fpga": "xc7a100t", "app": 0x3C0000},
}
IDCODE_MASK = 0x0FFFFFFF           # without the 4-bit version, as the host compares
KINDS = ("core", "host", "patch")   # patch: an app patch (.txp) on a maker's firmware (T379)
STATES = ("maintained", "experimental", "orphaned")
LISTED = ("hidden", "test", "stable")   # whether the board lists an entry (T239.4.6); a missing field means stable
MAX_PATCH_ID = 27                  # the board keeps a patch as <id>.txp, a file name of at most 31 characters (host_core_txp.h HC_TXP_FILE_MAX)
HOST_PREFIX = "host-"              # the id of an entry of the kind host starts so; CODEOWNERS names that path
SIG_NAMESPACE = "trx64u-mc-registry"   # the namespace of `ssh-keygen -Y sign -n` (T239.4.5 proposal)
MAX_FILE = 64 * 1024 * 1024        # the largest file the check downloads
MAX_ENTRY = 4096                   # an entry file, bytes
MAX_SIG = 2048                     # a .sig file, bytes
MAX_ENTRIES_PER_PR = 10
MAX_LIST = 64 * 1024               # maintainers.toml and core-ids.toml, bytes: a longer file is an error, never read in part
# GitHub names: an owner is letters, digits and single hyphens (no dot); a repository is letters, digits, . _ - (not "." or "..").
OWNER_PAT = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
BOT_PAT = r"(?=[^\[]{1,39}\[)[a-z0-9]+(?:-[a-z0-9]+)*\[bot\]"      # a GitHub App's bot login: its slug (lower case, digits, single hyphens) and "[bot]"
REPO_PAT = r"(?!\.{1,2}(?:/|\Z))[A-Za-z0-9._-]{1,100}"        # not "." or ".."


class RegError(Exception):
    pass


def repo_slug(env=None):
    """owner/name of this repository from GITHUB_REPOSITORY (S13); raises when it is not set."""
    v = (os.environ if env is None else env).get("GITHUB_REPOSITORY", "")
    if v.count("/") != 1 or not all(v.split("/")):
        raise RegError("GITHUB_REPOSITORY is not set to owner/name")
    return v


def part_of_idcode(idcode_hex):
    """'t50' or 't100' for an IDCODE given as hex text, or None."""
    try:
        v = int(idcode_hex, 16)
    except (TypeError, ValueError):
        return None
    for k, p in PARTS.items():
        if (v ^ p["idcode"]) & IDCODE_MASK == 0:
            return k
    return None


def safe(text):
    """`text` with control characters escaped, so it cannot split a log line, and `##[` written `##\\x5b`: the runner takes `##[...]` anywhere
    in a line as a (legacy) workflow command. A line that starts with `::` is the caller's to prevent (a prefix such as "FAIL ")."""
    return "".join(c if 32 <= ord(c) < 127 or ord(c) > 159 else "\\x%02x" % ord(c) for c in str(text)).replace("##[", "##\\x5b")
