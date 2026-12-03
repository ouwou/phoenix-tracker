"""The crash reporter's table of known injected mods and its list of DLL
names a proxy DLL takes, read from their static records."""

import bisect
import re
import struct

import pecode
import peflow

SOURCE = re.compile(r".*crash-reporter[/\\]src[/\\]injected\.rs")
# A record is a name and then these slices, in order. path holds sequences of
# directory components; the rest hold &str patterns. Older builds stop after module.
FIELDS = ("thread", "module", "dir", "path", "glob")
SHORT = 2
NAME = re.compile(r"[a-z0-9_-]+")
# How far from the crash reporter's panic locations its other statics sit.
NEAR = 0x4000


class _Reader:
    def __init__(self, code):
        self.c, self.d, self.base = code, code.d, code.img.base

    def pair(self, off):
        return struct.unpack_from("<QQ", self.d, off)

    def items(self, p, n, item):
        """The n items of a slice at absolute address p, or None."""
        if n == 0:
            return [] if p == 8 else None
        rva = p - self.base
        if n > 64 or rva not in self.c.rdata:
            return None
        out = [item(*self.pair(self.c.roff(rva) + 16 * i)) for i in range(n)]
        return None if None in out else out

    def strs(self, p, n):
        return self.items(p, n, self.c.str_at)

    def seqs(self, p, n):
        return self.items(p, n, self.strs)

    def record(self, off, nfields):
        name = self.c.str_at(*self.pair(off))
        if name is None or not NAME.fullmatch(name):
            return None
        fields = []
        for i, kind in enumerate(FIELDS[:nfields]):
            p, n = self.pair(off + 16 + 16 * i)
            v = (self.seqs if kind == "path" else self.strs)(p, n)
            if v is None:
                return None
            fields.append(v)
        return name, fields

    def run(self, off, nfields):
        out = []
        while (rec := self.record(off, nfields)) is not None:
            out.append(rec)
            off += 16 * (1 + nfields)
        return out


def _leas(code):
    """{.rdata rva: [rva of each lea in .text that loads it]}."""
    out = {}
    lo, hi = code._text_span()
    for m in pecode.LEA.finditer(code.d, lo, hi):
        rva = code._text_rva(m.end()) + struct.unpack("<i", m.group(1))[0]
        if rva in code.rdata:
            out.setdefault(rva, []).append(code._text_rva(m.start()))
    return out


def read(r):
    """(entries, dll_proxy) or None. entries are (name, [(kind, [pattern])]).

    The table is the run of records that a function holding one of
    injected.rs's panic locations loads. The DLL list is the &[&str] of .dll
    names loaded from code that sits among that file's panic locations."""
    code = r.code
    rd = _Reader(code)
    locs = [code.rva_of(o) for o, s in r.slices().items() if SOURCE.fullmatch(s)]
    if not locs:
        return None
    leas = _leas(code)
    fns = peflow._functions(code.img)
    starts = [f[0] for f in fns]

    def fn(rva):
        i = bisect.bisect_right(starts, rva) - 1
        return fns[i][0] if i >= 0 and rva < fns[i][1] else None

    owners = {fn(x) for loc in locs for x in leas.get(loc, ())}
    best = []
    for rva, xs in leas.items():
        if not owners & {fn(x) for x in xs}:
            continue
        for n in (len(FIELDS), SHORT):
            got = rd.run(code.roff(rva), n)
            if len(got) >= 2:
                if len(got) * (n + 1) > len(best) * (len(best[0][1]) + 1 if best else 0):
                    best = got
                break
    entries = sorted((name, list(zip(FIELDS, fields))) for name, fields in best)

    dlls = set()
    for rva in leas:
        if not any(abs(rva - loc) < NEAR for loc in locs):
            continue
        off, names = code.roff(rva), []
        while (s := code.str_at(*rd.pair(off + 16 * len(names)))) is not None:
            names.append(s)
        if len(names) >= 2 and all(s.lower().endswith(".dll") for s in names):
            dlls.update(names)
    return entries, sorted(dlls)


def lines(entries):
    """One line per entry: the name, then kind:pattern for each pattern, with
    a path's components joined by /."""
    out = []
    for name, fields in entries:
        pats = [f"{kind}:{'/'.join(p) if kind == 'path' else p}" for kind, ps in fields for p in ps]
        out.append("\t".join([name] + pats))
    return out
