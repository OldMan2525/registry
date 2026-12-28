"""The merge decision of way 2 (T239.4.1 S8-S10, S12; T239.4 D13). Pure: the workflow gathers the facts, this module decides.
A pull request is merged by the workflow only when every condition holds; each failed one is a reason, and the pull request then waits for the team (way 1).
maintainers.toml and core-ids.toml are read from the default branch, never from the pull request; the pull request's core-ids.toml is only
compared with it (T239.4.1 D6: a maintainer adds his own lines by himself)."""
import re
import tomllib

import entry as entrymod
import sigverify
from common import HOST_PREFIX, MAX_ENTRIES_PER_PR, MAX_ENTRY, OWNER_PAT

ENTRY_RE = re.compile(r"cores/([a-z0-9][a-z0-9_-]{0,39})\.toml")
SIG_RE = re.compile(r"cores/([a-z0-9][a-z0-9_-]{0,39})\.toml\.sig")
CORE_IDS = "core-ids.toml"
SELF_KINDS = ("core", "patch")                             # T379: a patch's signed entry merges as a core's does; its id is owned the same way
CORE_ID_LINE = re.compile(r'(%s) = "(%s)"' % (entrymod.ID_RE.pattern, OWNER_PAT))   # the only form of a line that merges by itself


def parse_maintainers(text):
    """({lower-case login: {"key": str, "person": str}}, errors). `login` is who opens the pull request: a person or a GitHub App bot
    (`<slug>[bot]`). `person` is the human login the entries name as maintainer: for a person it is his login, for a bot the table must give it.
    The core ids are not here: core-ids.toml (T239.4.1 D6)."""
    try:
        d = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as e:
        return {}, ["maintainers.toml: not valid TOML: %s" % e]
    out, errs = {}, []
    for k in d:
        if k != "maintainer":
            errs.append("maintainers.toml: unknown key '%s'" % k)
    tables = d.get("maintainer", [])
    if not (isinstance(tables, list) and all(isinstance(m, dict) for m in tables)):
        return {}, ["maintainers.toml: maintainer must be [[maintainer]] tables"]
    for i, m in enumerate(tables):
        extra = sorted(set(m) - {"login", "person", "key"})
        if extra:
            errs.append("maintainers.toml: maintainer %d: unknown key %s (the core ids are in %s, T239.4.1 D6)" % (i + 1, ", ".join(extra), CORE_IDS))
            continue
        login, key = m.get("login"), m.get("key")
        person = m.get("person", login if isinstance(login, str) and entrymod.LOGIN_RE.fullmatch(login) else None)
        if not (isinstance(login, str) and entrymod.ACTOR_RE.fullmatch(login)) or not (isinstance(person, str) and entrymod.LOGIN_RE.fullmatch(person)) \
                or not sigverify.key_ok(key):
            errs.append("maintainers.toml: maintainer %d needs login and a public key (a bot login also needs person, the human login of the entries)" % (i + 1))
            continue
        if entrymod.LOGIN_RE.fullmatch(login) and person.lower() != login.lower():
            errs.append("maintainers.toml: maintainer %d: person belongs to a bot login only; a person's table names no other person" % (i + 1))
            continue
        if login.lower() in out:
            errs.append("maintainers.toml: login %s twice" % login)
            continue
        out[login.lower()] = {"key": key.strip(), "person": person}
    return out, errs


def parse_core_ids(text):
    """({core id: person}, errors) of core-ids.toml (T239.4.1 D6): one line `<id> = "<GitHub login>"` per core. An id there is that person's only;
    an id that is neither there nor has an entry is free, and the first signed entry of a listed maintainer takes it."""
    try:
        d = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as e:
        return {}, ["%s: not valid TOML: %s" % (CORE_IDS, e)]
    out, errs = {}, []
    for cid, who in d.items():
        if not entrymod.ID_RE.fullmatch(cid) or cid.startswith(HOST_PREFIX) or not (isinstance(who, str) and entrymod.LOGIN_RE.fullmatch(who)):
            errs.append("%s: %r: a line is <core id> = \"<a person's GitHub login>\"; an id starting '%s' is a host entry's" % (CORE_IDS, cid, HOST_PREFIX))
            continue
        out[cid] = who
    return out, errs


def _core_ids_change(person, base_text, head_text, base_entries):
    """Reasons against the pull request's core-ids.toml. Only lines appended at the end, each `<id> = "<login>"` naming the author's person, for
    ids that no entry of another person holds, merge by themselves. Appending only keeps two racing pull requests from merging into a file
    that does not parse: both change the same end, so the second merge conflicts. Anything else (a changed, removed or moved line, a comment:
    a takeover or an edit) waits for the team's review (way 1)."""
    if base_text is None:
        return ["%s: missing or unreadable on the default branch" % CORE_IDS]
    if head_text is None:
        return ["%s: missing or unreadable in the pull request" % CORE_IDS]
    if (base_text and not base_text.endswith("\n")) or not head_text.startswith(base_text) or not head_text.endswith("\n"):
        return ["%s: only whole lines appended at the end merge by themselves (a changed, removed or moved line waits for review)" % CORE_IDS]
    why = []
    for ln in head_text[len(base_text):-1].split("\n"):
        if not CORE_ID_LINE.fullmatch(ln):
            why.append("%s: the added line %r is not of the form <id> = \"<login>\"" % (CORE_IDS, ln[:80]))
    new, errs = parse_core_ids(head_text)
    old, _ = parse_core_ids(base_text)
    if why or errs:
        return why + errs
    for cid in sorted(set(new) - set(old)):
        if new[cid].lower() != person.lower():
            why.append("%s: the added line %s names %s, not %s" % (CORE_IDS, cid, new[cid], person))
        if cid not in base_entries:
            why.append("%s: %s: the entry on the default branch was not read" % (CORE_IDS, cid))
            continue
        b = base_entries[cid]
        if b is not None:
            d, _ = entrymod.parse(b, cid)
            if d is None or str(d.get("maintainer", "")).lower() != person.lower():
                why.append("%s: %s has an entry of %s" % (CORE_IDS, cid, (d or {}).get("maintainer")))
    return why


def decide(author, files, maintainers, base_entries, head_entries, checks_green, verify=sigverify.verify, core_ids=None, core_ids_texts=(None, None)):
    """(merge: bool, reasons: [str]).
    files: [(path, status)] of the pull request (status added|modified|removed|renamed...);
    maintainers: parse_maintainers(base text)[0]; base_entries: {id: text or None} on the default branch, for every entry of the pull request
    and every id its core-ids.toml adds; head_entries: {id: (entry bytes, sig bytes or None)} as the pull request has them;
    core_ids: parse_core_ids(base text)[0], None when it was not read (then nothing merges); core_ids_texts: (base text, the pull request's
    text) of core-ids.toml when the pull request changes it, None for a side that could not be read."""
    why = []
    if core_ids is None:
        why.append("%s was not read" % CORE_IDS)
        core_ids = {}
    if not checks_green:
        why.append("the checks are not green")
    if not files:
        why.append("the pull request changes no file")
    ids, ids_changed = [], False
    for path, status in files:
        if path == CORE_IDS:
            ids_changed = True
            if status != "modified":
                why.append("%s is %s (only added lines in it merge by themselves)" % (path, status))
            continue
        m = ENTRY_RE.fullmatch(path) or SIG_RE.fullmatch(path)
        if not m:
            why.append("%s changes (only a reviewed pull request merges anything but cores/<id>.toml and its .sig; maintainers.toml and free-sources.toml need Alex)" % path)
            continue
        if status not in ("added", "modified"):
            why.append("%s is %s (only added or modified entries merge by themselves)" % (path, status))
        if m.group(1) not in ids:
            ids.append(m.group(1))
    if len(ids) > MAX_ENTRIES_PER_PR:
        why.append("%d entries in one pull request (at most %d merge by themselves)" % (len(ids), MAX_ENTRIES_PER_PR))
    me = maintainers.get((author or "").lower())
    person = me["person"] if me is not None else (author or "")
    if me is None:
        why.append("author %s is not in maintainers.toml" % author)
    if ids_changed:
        why += _core_ids_change(person, core_ids_texts[0], core_ids_texts[1], base_entries)
    for cid in ids:
        paths = {p for p, _ in files}
        if "cores/%s.toml" % cid not in paths or "cores/%s.toml.sig" % cid not in paths:
            why.append("%s: entry and signature must both be in the pull request" % cid)
            continue
        if cid.startswith(HOST_PREFIX):
            why.append("%s: an entry of the kind host is Alex's" % cid)
        head = head_entries.get(cid)
        if head is None or head[1] is None:
            why.append("%s: no entry or no signature to read" % cid)
            continue
        if len(head[0]) > MAX_ENTRY or not sigverify.armor_ok(head[1]):
            why.append("%s: entry over %d bytes, or the .sig is not exactly one armored signature of at most 2048 bytes" % (cid, MAX_ENTRY))
            continue
        d, errs = entrymod.parse(head[0].decode("utf-8", "replace"), cid)
        if d is None:
            why.append("%s: the entry does not parse" % cid)
            continue
        if d.get("kind") not in SELF_KINDS or d.get("id") != cid:
            why.append("%s: kind %r (only the kinds core and patch merge by themselves)" % (cid, d.get("kind")))
        base = base_entries.get(cid)
        if base is not None:
            b, _ = entrymod.parse(base, cid)
            if b is None or b.get("kind") not in SELF_KINDS or b["kind"] != d.get("kind"):
                why.append("%s: the entry on the default branch is of kind %r" % (cid, (b or {}).get("kind")))
            for p in [x for x in entrymod.parts_of(b or {}) if x not in d]:
                why.append("%s: the pull request drops the table [%s] of the entry (a part leaves the registry by review only)" % (cid, p))
            if b is not None and str(b.get("maintainer", "")).lower() != person.lower():
                why.append("%s: the entry's maintainer is %s, not %s" % (cid, (b or {}).get("maintainer"), person))
        if str(d.get("maintainer", "")).lower() != person.lower():
            why.append("%s: the new entry names maintainer %s, not %s" % (cid, d.get("maintainer"), person))
        owner = core_ids.get(cid)
        if owner is not None and owner.lower() != person.lower():
            why.append("%s: %s gives this core to %s, not %s" % (cid, CORE_IDS, owner, person))
        if me is None:
            continue
        if not verify(head[0], head[1], author, me["key"]):
            why.append("%s: the signature does not verify against %s's key" % (cid, author))
    return (not why), why
