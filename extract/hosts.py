"""The host names the code holds, in URLs and on their own.

rustc keeps a URL or a host name in one of these forms, and each is read:

- a literal or a format template, whose extent is known: a stored &str, an
  enum's table of names, a message's text;
- a literal at an address the code loads, or that a table of addresses or of
  offsets holds, with its length somewhere else. Only its start is known;
- a literal passed in registers with a length beside it. The length can
  belong to something else;
- constants, where the code compares or copies a short string without a call
  (compares.strings()). On Intel Macs whole URLs are written this way.
"""

import bisect
import collections
import re
import struct

import numpy as np

import compares
import pe

NAME = r"(?:[a-z0-9-]+\.)+[a-z0-9-]+"
# A URL's host, past a user name or a template's argument or wildcard, and the character after it.
URL = re.compile(rf"(?:https?|wss?)://(?:[^\s/@\"'<>{{}}]+@)?(?:(?:\{{\}}|\*)\.)?({NAME})(.?)")
# The same in .rdata, up to the next URL if that comes first.
POOL_URL = re.compile(rb"(?:https?|wss?)://(?:[^\s/@\"'<>{}\x00-\x1f\x7f-\xff]{1,64}@)?(?:\*\.)?((?:[a-z0-9-]+\.)+?[a-z0-9-]+?)"
                      rb"(?=(?:https?|wss?)://|[^a-z0-9.-]|\.(?![a-z0-9-]))")
# A name alone, or what a name has to end with: ".discord.com", "{}.discordsays.com".
BARE = re.compile(rf"(?:(?:\{{\}}|\*)?\.)?({NAME})")
# How a name ends: a top-level domain, or the last number of an IPv4 address.
END = re.compile(r"\.[a-z]+$|^\d+(?:\.\d+){3}$")
# The domain a host is under: its last two labels, or three under a suffix such as co.uk.
DOMAIN = re.compile(r"[^.]+\.com?\.[a-z]{2}$|[^.]+\.[^.]+$")
SUFFIX = re.compile(r"com?\.[a-z]{2}")
# Top-level domains that no real host has, which class names such as "referral.invalid" end with too.
RESERVED = re.compile(r"\.(?:invalid|test|example|localhost)$")
# 8 or 4 bytes of text in an instruction, and 16 in .rdata that one compares or copies.
IMM8 = re.compile(rb"[\x48\x49][\xb8-\xbf]([a-z0-9./:@-]{8})")
IMM4 = re.compile(rb"(?s)(?:\x81[\x38-\x3f\xf8-\xff]|\x81\x3c.|\x81[\x78-\x7b\x7d-\x7f].|\x81\x7c..|\x3d)([a-z0-9-]{1,3}\.[a-z]{0,2})")
XMM = re.compile(rb"(?s)(?:\x66[\x40-\x4f]?\x0f[\x74\xef]|[\x40-\x4f]?\x0f\x10)[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](.{4})")
# Text of a host: the start of a URL, or the last bytes of a name.
PIECE = re.compile(rb"(?:https?|wss?):/.*|[a-z0-9./:@-]*\.[a-z]{2,}/?")
# The most entries of a table of offsets to read.
TABLE_MAX = 64
# A function longer than this isn't read for constants, in bytes.
FUNCTION_MAX = 1 << 18


def _offset_tables(code, wanted):
    """The addresses in `wanted` that a table the code loads points at, by
    32-bit offsets from its start. Every entry before one has to point at
    text too."""
    d, span = np.frombuffer(code.d, dtype=np.uint8), code.rdata
    want = np.array(sorted(wanted), dtype=np.int64)
    at = np.array(sorted(x for x in code.leas() if x % 4 == 0), dtype=np.int64)
    found = set()
    for i in range(TABLE_MAX):
        at = at[pe.mask(span, at + 4 * i + 3)]
        if not len(at):
            break
        o = code.roff(at + 4 * i)
        v = sum(d[o + k].astype(np.int64) << (8 * k) for k in range(4))
        to = at + np.where(v >= 1 << 31, v - (1 << 32), v)
        keep = pe.mask(span, to)
        at, to = at[keep], to[keep]
        c = d[code.roff(to)]
        keep = (c >= 32) & (c < 127)
        at, to = at[keep], to[keep]
        found.update(to[np.isin(to, want)].tolist())
    return found


def _stored(code, wanted):
    """The addresses in `wanted` that .rdata holds as a pointer."""
    want = np.array(sorted(wanted), dtype=np.uint64) + np.uint64(code.img.base)
    found = set()
    for lo, hi in pe.spans(code.rdata):
        for a in range(lo, hi - 7, 1 << 24):
            v = np.frombuffer(code.d, dtype="<u8", count=min(1 << 21, (hi - a) // 8), offset=a)
            found.update((v[np.isin(v, want)] - np.uint64(code.img.base)).tolist())
    return {int(x) for x in found}


def _literals(code, slices):
    """[(host, whether its end is certain)] for the URLs in .rdata whose
    address the code has. A /, :, ? or # after a host makes its end certain.
    Otherwise the host is cut at the next literal the code loads, or at the
    next URL, and it can run on into a literal whose address isn't known."""
    d = code.d
    urls = {code.rva_of(m.start()): m for lo, hi in pe.spans(code.rdata) for m in POOL_URL.finditer(d, lo, hi)}
    if not urls:
        return []
    loaded = code.leas() | {code.qword(o) - code.img.base for o in slices}
    known = loaded | code.inline_loads() | _stored(code, urls) | _offset_tables(code, urls)
    starts = sorted(loaded)
    out = []
    for at in urls.keys() & known:
        m = urls[at]
        host, name = code.rva_of(m.start(1)), m.group(1).decode()
        i = bisect.bisect_right(starts, at)
        room = starts[i] - host if i < len(starts) else len(name)
        if room > 0:
            out.append((name[:room], room >= len(name) and d[m.end()] in b"/:?#"))
    return out


def _constants(code):
    """The strings of the functions that compare or copy a piece of a host."""
    d = code.d
    if code.arch == "arm64":
        sites = {code.ins_rva(i) for i, piece in code.text_constants() if PIECE.fullmatch(piece)}
    else:
        lo, hi = code._text_span()
        sites = {code._text_rva(m.start()) for m in IMM8.finditer(d, lo, hi) if PIECE.fullmatch(m.group(1))}
        sites |= {code._text_rva(m.start()) for m in IMM4.finditer(d, lo, hi)}
        for m in XMM.finditer(d, lo, hi):
            rva = code._text_rva(m.end()) + struct.unpack("<i", m.group(1))[0]
            if rva in code.rdata and PIECE.match(d[code.roff(rva):code.roff(rva) + 16]):
                sites.add(code._text_rva(m.start()))
    funcs = code.functions()
    starts = [a for a, _ in funcs]
    out = set()
    for a, b in {funcs[i] for s in sites if (i := bisect.bisect_right(starts, s) - 1) >= 0}:
        if b - a <= FUNCTION_MAX:
            out |= compares.strings(code, a, b)
    return out


def read(reader, texts=()):
    """Every host, sorted. `texts` are the messages' texts.

    A host from a literal with a known extent counts, and so does any host a
    /, :, ? or # follows. One that can have run on into the next literal
    counts if its top-level domain is also that of a host known for certain.

    A name with no URL around it looks like many other strings ("guilds.read",
    "main.rs"). It counts if it's under a domain a URL names, if URLs name two
    domains or more under its top-level domain, or if a host stands next to
    it in a stored list."""
    code, slices = reader.code, reader.slices()
    names = {n for t in (code.str_luts(), code.ptr_luts()) for ns in t.values() for n in ns}
    exact = reader.templates() | set(slices.values()) | names | _constants(code)
    found = collections.defaultdict(set)  # {host: whether the string it's in goes on after it}
    run_on = []
    for s in exact.union(texts):
        for m in URL.finditer(s):
            found[m.group(1)].add(m.group(2) != "")
    for name, certain in _literals(code, slices):
        (found[name].add(True) if certain else run_on.append((name, False)))
    for s in reader.args():
        for m in URL.finditer(s):
            if m.group(2) and m.group(2) in "/:?#":
                found[m.group(1)].add(True)
            elif not m.group(2):
                run_on.append((m.group(1), False))
    found = collections.defaultdict(set, {h: v for h, v in found.items() if END.search(h)})
    tlds = {h.rsplit(".", 1)[1] for h in found}
    for name, more in run_on:
        if BARE.fullmatch(name) and name.rsplit(".", 1)[1] in tlds:
            found[name].add(more)
    # A string that ends at the host may be a prefix the code compares against.
    out = {h for h, more in found.items() if any(more) or not any(o != h and o.startswith(h) for o in found)}

    domains = {DOMAIN.search(h).group() for h in out}
    under = collections.Counter(x.rsplit(".", 1)[1] for x in domains if not RESERVED.search(x))

    def bare(s):
        m = BARE.fullmatch(s)
        return m.group(1) if m and END.search(m.group(1)) and not SUFFIX.fullmatch(m.group(1)) else None

    for s in exact | reader.args():
        if (h := bare(s)) and not h[0].isdigit() and (DOMAIN.search(h).group() in domains or under[h.rsplit(".", 1)[1]] > 1):
            out.add(h)
    listed = {o: h for o, s in slices.items() if (h := bare(s))}
    queue = [o for o, h in listed.items() if h in out]
    while queue:
        o = queue.pop()
        for near in (o - 16, o + 16):
            if listed.get(near, "") and listed[near] not in out:
                out.add(listed[near])
                queue.append(near)
    return sorted(out)
