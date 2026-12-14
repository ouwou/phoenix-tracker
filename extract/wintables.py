"""The tables read from Discord.exe's code: routes, hosts, the gateway,
settings and the build's identity. See README.md for what each holds."""

import bisect
import datetime
import re
import struct

import compares
import pearm64
import pecode
import peflow

UPPER = re.compile(rb"[A-Z][A-Z0-9_]*[A-Z0-9]")
DOMAIN = re.compile(rb"[a-z][a-z0-9_]*")
ROUTE = re.compile(r"(?:/(?:[a-z0-9@][a-z0-9@_.-]*|\{\}))+(?:\?[a-z0-9_]+=[^\s]*)?")
# A route without arguments. No API path starts with a digit, but "/0" is a literal too.
LITERAL_ROUTE = re.compile(r"(?=/[a-z@])" + ROUTE.pattern)
URL_HOST = re.compile(r"(?:https?|wss?)://([a-z0-9-]+(?:\.[a-z0-9-]+)+)(.?)")
HOSTNAME = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")
SETTING = re.compile(rb"[a-z_]+\.[a-z0-9_.]+")
ENV = re.compile(r"(?:LIB)?DISCORD_[A-Z0-9_]*[A-Z0-9]")
# A wrong length runs into the next literal, so only a capitalised word may follow the name.
FOLDER = re.compile(r"(?:-Phoenix|[Dd]iscord[ -]?[Pp]hoenix)(?:[A-Z][a-z]+)?")
# The largest record _listed_keys() reads a setting key from, in bytes.
RECORD_MAX = 64
# From 2.0.101497 the date sits between the timestamp and the sha.
VERSION = re.compile(r"\d+\.\d+\.\d+-[a-z]+\.(\d{14})(?:\.\d{4}-\d\d-\d\d)?\.g([0-9a-f]{7,12})")


class Reader:
    def __init__(self, img):
        self.code = pearm64.Code(img) if img.arch == "arm64" else pecode.Code(img)
        self._args = self._templates = self._slices = self._literals = None

    def args(self):
        if self._args is None:
            self._args = self.code.arg_strs()
        return self._args

    def templates(self):
        if self._templates is None:
            self._templates = self.code.fmt_templates()
        return self._templates

    def literals(self):
        """Literals starting with / whose uses agree on their length, and the
        ones whose uses disagree."""
        if self._literals is None:
            self._literals = peflow.literals(self.code, LITERAL_ROUTE)
        return self._literals

    def slices(self):
        if self._slices is None:
            self._slices = pecode.slices(self.code)
        return self._slices


# Path-shaped strings that aren't routes. File system paths (Linux, macOS,
# Flatpak's /app/share), D-Bus object paths, JSON pointers (snake_case or
# numeric segments, the gateway payload's /d/..., and the ones listed by
# name), source paths, files, the bare /api/v9 prefix pieces, and fragments
# of longer strings.
NOT_ROUTE = re.compile(
    r"/(?:bin|sbin|boot|dev|etc|home|lib|lib32|lib64|media|mnt|opt|proc|root|run|srv|sys|tmp|usr|var"
    r"|nix|snap|Applications|Library|System|Users|Volumes|steamapps|app/share|aws-lc|org|com|d)(?:/.*)?"
    r"|.*/[^/?]*_[^/?]*(?:[/?].*)?"
    r"|.*/[0-9]+(?:/.*)?"
    r"|.*\."
    r"|.*\.(?!json$|png$)[a-z0-9]+"
    r"|/(?:api|v[0-9]*|env|me|sfnts|dmabuf)"
    r"|/(?:result/value|reason/type|error/message|state/audible|memory/process|sentry/events"
    r"|rtp/outbound|calendar/action/compose)(?:/.*)?")


def routes(r):
    """Route templates: format strings that start with / and read as a path,
    and literals that do, whose uses all pass the same length, without the
    strings NOT_ROUTE matches."""
    found = {t for t in r.templates() if t.startswith("/") and ROUTE.fullmatch(t)}
    return sorted(x for x in found | r.literals()[0] if not NOT_ROUTE.fullmatch(x))


def hosts(r):
    """Host names in URLs, and bare host names under a domain those URLs name.

    Templates and stored slices have exact extents. A literal passed in
    registers can carry the wrong length, so a URL from one counts only when
    its host ends the string or a /, : or ? follows it, and its last label is
    a top-level domain that an exact URL uses."""
    exact = r.templates() | set(r.slices().values())
    found = {}
    for s in exact:
        for m in URL_HOST.finditer(s):
            found.setdefault(m.group(1), []).append(m.group(2) == "")
    tlds = {h.rsplit(".", 1)[1] for h in found}
    for s in r.args():
        for m in URL_HOST.finditer(s):
            if m.group(1).rsplit(".", 1)[1] in tlds and (not m.group(2) or m.group(2) in "/:?"):
                found.setdefault(m.group(1), []).append(m.group(2) == "")
    out = set()
    for h, ends in found.items():
        # A string that ends at the host may be a prefix the code compares against.
        if all(ends) and any(o != h and o.startswith(h) for o in found):
            continue
        out.add(h)
    domains = {".".join(h.split(".")[-2:]) for h in out}
    out |= {s for s in exact if HOSTNAME.fullmatch(s) and not s[0].isdigit()
            and ".".join(s.split(".")[-2:]) in domains}
    return sorted(out)


def paths(r):
    """The environment variables the client reads and the folder names with
    Phoenix in them. A message key can read like a variable, so the caller
    drops those."""
    return sorted({s for s in r.args() if ENV.fullmatch(s)}
                  | {s for s in r.args() | set(r.slices().values()) if FOLDER.fullmatch(s)})


def _entry(c, off):
    """A {name: &str, handler: fn} registry entry at file offset off: (name) or None."""
    p, n, h = struct.unpack_from("<QQQ", c.d, off)
    name = c.str_at(p, n, UPPER)
    return name if name and (h - c.img.base) in c.text else None


def _record(c, off, stride):
    """A domain record: &str domain, (a u64 when stride is 40), then &[entry]."""
    p, n = struct.unpack_from("<QQ", c.d, off)
    dom = c.str_at(p, n, DOMAIN)
    if dom is None:
        return None
    ptr, count = struct.unpack_from("<QQ", c.d, off + stride - 16)
    if count == 0:
        return dom, []
    if count > 1024 or (ptr - c.img.base) not in c.rdata:
        return None
    eo = c.roff(ptr - c.img.base)
    names = [_entry(c, eo + 24 * i) for i in range(count)]
    return (dom, names) if all(names) else None


def gateway_tables(r):
    """The domain tables that register a handler per dispatch event, as
    [(stride, [(domain, [events])])]. Two shapes: 32-byte records (domain,
    entries) and 40-byte records (domain, a u64, entries). Identical copies
    are kept once."""
    c = r.code
    tables, seen = [], set()
    for stride in (32, 40):
        starts = sorted(o for o, s in r.slices().items() if DOMAIN.fullmatch(s.encode())
                        and _record(c, o, stride) is not None)
        recs = {o: _record(c, o, stride) for o in starts}
        done = set()
        for o in starts:
            if o in done:
                continue
            run = []
            while o in recs:
                run.append(recs[o])
                done.add(o)
                o += stride
            if len(run) >= 5 and sum(len(e) for _, e in run) >= 20:
                key = tuple((d, tuple(e)) for d, e in run)
                if key not in seen:
                    seen.add(key)
                    tables.append((stride, run))
    return tables


def gateway_events(r):
    rows = set()
    for stride, run in gateway_tables(r):
        kind = "reducer" if stride == 32 else "handler"
        rows |= {f"{ev}\t{kind}\t{dom}" for dom, evs in run for ev in evs}
    return sorted(rows)


def opcodes(r):
    """Gateway opcodes from the opcode-indexed name table: a pointer per
    opcode (null for unused ones), after a table of their lengths. Up to
    2.0.2 the lengths are u64s and the table starts at DISPATCH. From 2.0.3
    they are u8s, zero-padded to 8 bytes, and the table starts one entry
    early with opcode -1 (UNKNOWN), which isn't listed. The lengths start
    with the first name's; the table ends at the first entry that isn't a
    name."""
    c = r.code
    found = set()
    for va in c.literal_vas(b"DISPATCHHEARTBEAT"):
        for p in c.find_qwords(va):
            for first, width in ((0, 8), (1, 1)):
                start = p - 8 * first
                for n in range(1, 257):
                    size = n if width == 8 else (n + 7) // 8 * 8
                    lens = start - width * size
                    ops = []
                    for i in range(size):
                        ptr = c.qword(start + 8 * i)
                        ln = c.qword(lens + 8 * i) if width == 8 else c.d[lens + i]
                        if ptr == 0 and ln == 0:
                            continue
                        name = c.str_at(ptr, ln, UPPER) if ptr and ln else None
                        if name is None:
                            break
                        ops.append((i - first, name))
                    if len(ops) >= 10 and ops[0][0] == -first and ops[first] == (0, "DISPATCH"):
                        found.add(tuple(op for op in ops if op[0] >= 0))
                        break
    if len(found) != 1:
        return None
    return [f"op	{i}	{name}" for i, name in found.pop()]


def settings(r):
    """Setting keys from the static &[&str] of every key, with the boolean
    kinds' ids from the enum-to-name table that holds only keys. From
    2.0.101396 the build has no such array, and the keys are the names the
    functions that set a setting look for, sorted."""
    c = r.code
    sl = r.slices()
    keys = None
    for o, s in sl.items():
        if s != "status.show_current_game":
            continue
        start = o
        while sl.get(start - 16) is not None and SETTING.fullmatch(sl[start - 16].encode()):
            start -= 16
        names = []
        while sl.get(start + 16 * len(names)) is not None and SETTING.fullmatch(sl[start + 16 * len(names)].encode()):
            names.append(sl[start + 16 * len(names)])
        # The array is the target of a &[&str] whose length is its count.
        if c.find_qwords(c.img.base + c.rva_of(start), len(names)):
            if keys is not None and keys != names:
                return None
            keys = names
    if keys is None:
        return _set_settings(r)
    # A build can hold the same table twice, from two copies of the function.
    bools = {tuple(names) for names in c.str_luts().values() if len(names) > 4 and set(names) <= set(keys)}
    if len(bools) != 1:
        return None
    kind = {k: i for i, k in enumerate(bools.pop())}
    return [f"{k}\tbool\t{kind[k]}" if k in kind else f"{k}\t-\t-" for k in keys]


def _listed_keys(r, start, end, known):
    """The setting keys in the tables of records the function at rvas start to
    end loads. A record starts with its key's &str, and the address loaded can
    be that of a later field. A table counts if it holds a key in `known`."""
    c, sl = r.code, r.slices()

    def key(o):
        s = sl.get(o)
        return s if s is not None and SETTING.fullmatch(s.encode()) else None

    out = set()
    for rva, sites in c.lea_sites().items():
        if not any(start <= s < end for s in sites):
            continue
        at = c.roff(rva)
        o = next((o for o in range(at, at - RECORD_MAX, -8) if key(o)), None)
        size = o and next((n for n in range(16, RECORD_MAX + 1, 8) if key(o + n) or key(o - n)), None)
        if not size:
            continue
        while key(o - size):
            o -= size
        names = []
        while name := key(o + size * len(names)):
            names.append(name)
        if known.intersection(names):
            out.update(names)
    return out


def _set_settings(r):
    """The rows of settings() from the functions that set a setting, found by
    their "unknown setting" error: the names they compare the key with and,
    from 2.0.101587, the table of keys they search first. None unless they
    have every boolean key and every literal that starts like a setting key
    was read."""
    c = r.code
    bools = {tuple(names) for names in c.str_luts().values()
             if "status.show_current_game" in names and all(SETTING.fullmatch(n.encode()) for n in names)}
    if len(bools) != 1:
        return None
    kind = {k: i for i, k in enumerate(bools.pop())}
    sites, funcs = c.lea_sites(), c.functions()
    starts = [f[0] for f in funcs]
    setters = {funcs[bisect.bisect_right(starts, s) - 1] for va in c.literal_vas(b"\x10unknown setting \xc0\x00")
               for s in sites.get(va - c.img.base, ())}
    groups = tuple({k.split(".")[0].encode() + b"." for k in kind})
    keys = set()
    for start, end in setters:
        found, unread = compares.compared(c, start, end)
        if any(c.d.startswith(groups, c.roff(rva)) for rva in unread):
            return None
        keys |= {k.decode() for k in found if SETTING.fullmatch(k)} | _listed_keys(r, start, end, set(kind))
    if not keys >= set(kind):
        return None
    return [f"{k}\tbool\t{kind[k]}" if k in kind else f"{k}\t-\t-" for k in sorted(keys)]


def build_identity(r):
    """git-sha and build-timestamp from the build's version string
    (0.1.0-dev.<yyyymmddhhmmss>.g<sha>) and the full sha it abbreviates."""
    strs = r.args()
    versions = {m.groups() for s in strs if (m := VERSION.fullmatch(s))}
    if len(versions) != 1:
        return []
    stamp, short = versions.pop()
    shas = {s for s in strs if re.fullmatch(r"[0-9a-f]{40}", s) and s.startswith(short)}
    t = datetime.datetime.strptime(stamp, "%Y%m%d%H%M%S")
    out = []
    if len(shas) == 1:
        out.append(f"git-sha\t{shas.pop()}")
    out.append(f"build-timestamp\t{t.strftime('%Y-%m-%dT%H:%M:%SZ')}")
    return out
