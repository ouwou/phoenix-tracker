"""Message keys and locales, read from Discord.exe.

The translations are embedded files named locales/<module>/<locale>.slots
in the build's asset table. A .slots file is the
module's messages as NUL-terminated strings, in slot order. A table sorted
by key hash maps each message to its module and slot: 16-byte records of
xxh64(key), module (u16), slot (u16) and four bytes of padding. The table
holds hashes only, so a key is named when a string the code passes as a
(pointer, length) hashes to an entry. US English has no .slots file: each
call site passes its English text with the key (see english()).
"""

import collections
import re
import struct

import zstandard

import pe
import pecode

ZSTD_DICT = b"\x37\xa4\x30\xec"
M64 = (1 << 64) - 1
P1, P2, P3, P4, P5 = (0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9,
                      0x85EBCA77C2B2AE63, 0x27D4EB2F165667C5)
SLOTS = re.compile(rb"locales/([a-z0-9_]+)/([A-Za-z0-9-]+)\.slots")
KEY = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.]*")
# movabs r9, imm64 (rcx under System V): the key's hash, passed beside the key at each call site.
HASH_ARG = re.compile(rb"(?s)\x49\xb9(.{8})")
SYSV_HASH_ARG = re.compile(rb"(?s)\x48\xb9(.{8})")
TEXT_LOCALE = "en-GB"
# How far before a key's hash english() looks for the call's record, in bytes.
RECORD_WINDOW = 768
# and qword [m], 0 or mov qword [m], 0: the record's last word.
ZERO = re.compile(rb"(?s)[\x48\x49](?:\x83(?=[\x20-\x27\x60-\x67\xa0-\xa7])|\xc7(?=[\x00-\x07\x40-\x47\x80-\x87]))")
# english() reads nothing when it finds the text of fewer of the keys than this.
# 2.0.3's code gives 96 percent, so less means the call sites changed shape.
ENGLISH_MIN = 0.9


def _rotl(x, r):
    return ((x << r) | (x >> (64 - r))) & M64


def _round(acc, v):
    return (_rotl((acc + v * P2) & M64, 31) * P1) & M64


def xxh64(b, seed=0):
    n, i = len(b), 0
    if n >= 32:
        v = [(seed + P1 + P2) & M64, (seed + P2) & M64, seed, (seed - P1) & M64]
        while i + 32 <= n:
            for j in range(4):
                v[j] = _round(v[j], struct.unpack_from("<Q", b, i + 8 * j)[0])
            i += 32
        h = (_rotl(v[0], 1) + _rotl(v[1], 7) + _rotl(v[2], 12) + _rotl(v[3], 18)) & M64
        for x in v:
            h = ((h ^ _round(0, x)) * P1 + P4) & M64
    else:
        h = (seed + P5) & M64
    h = (h + n) & M64
    while i + 8 <= n:
        h ^= _round(0, struct.unpack_from("<Q", b, i)[0])
        h = (_rotl(h, 27) * P1 + P4) & M64
        i += 8
    if i + 4 <= n:
        h ^= (struct.unpack_from("<I", b, i)[0] * P1) & M64
        h = (_rotl(h, 23) * P2 + P3) & M64
        i += 4
    while i < n:
        h ^= (b[i] * P5) & M64
        h = (_rotl(h, 11) * P1) & M64
        i += 1
    h ^= h >> 33
    h = (h * P2) & M64
    h ^= h >> 29
    h = (h * P3) & M64
    return h ^ (h >> 32)


def table(code):
    """The asset table's entries as [(name, index)] sorted by name, and the
    file offset just past them, where the records start. None if the build
    has no table with .slots files in it."""
    d, r = code.d, code.rdata
    m = next((m for lo, hi in pe.spans(r) if (m := SLOTS.search(d, lo, hi))), None)
    if m is None:
        return None
    hits = code.find_qwords(code.img.base + code.rva_of(m.start()))
    if not hits:
        return None

    def entry(o):
        p, n, i = struct.unpack_from("<QQQ", d, o)
        name = code.str_at(p, n) if 0 < n < 512 and i < 1 << 20 else None
        return None if name is None else (name, i)

    lo = hi = hits[0]
    while entry(lo - 24):
        lo -= 24
    while entry(hi + 24):
        hi += 24
    count = (hi + 24 - lo) // 24
    # The table's descriptor: the entries as a slice, then the records. In a
    # PE the records follow the entries; in an ELF they are in .rodata.
    recs = hi + 24
    for o in code.find_qwords(code.img.base + code.rva_of(lo), count):
        at = code.img.off(struct.unpack_from("<Q", d, o + 16)[0] - code.img.base)
        if at is not None:
            recs = at
            break
    return [entry(o) for o in range(lo, hi + 24, 24)], recs


def assets(code):
    """{name: bytes} for the uncompressed .slots files in the asset table.

    The table is (name pointer, name length, index) entries sorted by name,
    then one record per index: start, end, size (u32 each) and the
    compression (0 none, 1 zstd, 0x101 zstd with the shared dictionary).
    The data follows the records. A build with a dictionary puts its start
    and end (u32 each) between the records and the data, and the
    dictionary first in the data."""
    d = code.d
    found = table(code)
    if found is None:
        return None
    ents, recs = found
    count = max(i for _, i in ents) + 1
    data = recs + 16 * count
    dctx = None
    lo_d, hi_d = struct.unpack_from("<II", d, data)
    if lo_d == 0 and d[data + 8:data + 12] == ZSTD_DICT:
        data += 8
        dctx = zstandard.ZstdDecompressor(dict_data=zstandard.ZstdCompressionDict(d[data:data + hi_d]))
    out = {}
    for name, i in ents:
        if not SLOTS.fullmatch(name.encode()):
            continue
        start, end, size, packed = struct.unpack_from("<IIII", d, recs + 16 * i)
        raw = d[data + start:data + end]
        if packed == 0x101 and dctx is not None:
            raw = dctx.decompress(raw, max_output_size=size)
        elif packed == 1:
            raw = zstandard.ZstdDecompressor().decompress(raw, max_output_size=size)
        elif packed != 0:
            return None
        if len(raw) != size:
            return None
        out[name] = raw
    return out


def hash_table(code, known):
    """{hash: (module, slot)}, found from one hash the code passes with its key."""
    d, r = code.d, code.rdata

    def rec(o):
        return struct.unpack_from("<QHHI", d, o)

    for h in known:
        at = next((a for lo, hi in pe.spans(r) if (a := d.find(struct.pack("<Q", h), lo, hi)) >= 0), -1)
        if at < 0 or rec(at)[3]:
            continue
        lo = hi = at
        while not rec(lo - 16)[3] and rec(lo - 16)[0] < rec(lo)[0]:
            lo -= 16
        while not rec(hi + 16)[3] and rec(hi + 16)[0] > rec(hi)[0]:
            hi += 16
        return {e[0]: (e[1], e[2]) for e in (rec(o) for o in range(lo, hi + 16, 16))}
    return None


def read(reader):
    """(keys, locales, entries): keys as {KEY: text}, locales as codes,
    entries the number of messages in the table. None if the build doesn't
    have this shape."""
    code = reader.code
    d = code.d
    files = assets(code)
    if not files:
        return None
    names = {}
    for s in reader.args() | set(reader.slices().values()):
        if KEY.fullmatch(s):
            key = s.rsplit(".", 1)[-1]
            names[xxh64(key.encode())] = key
    # Hashes the code passes at a call site, for finding the table.
    if code.arch == "arm64":
        passed = code.imm64s()
    else:
        lo, hi = code._text_span()
        passed = {struct.unpack("<Q", m.group(1))[0] for m in (SYSV_HASH_ARG if code.sysv else HASH_ARG).finditer(d, lo, hi)}
    table = hash_table(code, [h for h in names if h in passed])
    if table is None:
        return None

    modules = sorted({SLOTS.fullmatch(n.encode()).group(1).decode() for n in files})
    locales = sorted({SLOTS.fullmatch(n.encode()).group(2).decode() for n in files})
    counts = [0] * len(modules)
    for mod, slot in table.values():
        counts[mod] = max(counts[mod], slot + 1)
    text = []
    for i, mod in enumerate(modules):
        msgs = files[f"locales/{mod}/{TEXT_LOCALE}.slots"].split(b"\0")
        if msgs[-1] != b"" or len(msgs) - 1 != counts[i]:
            raise SystemExit(f"i18n: {mod}/{TEXT_LOCALE}.slots holds {len(msgs) - 1} messages, the table {counts[i]}")
        text.append([m.decode() for m in msgs[:-1]])
    keys = {names[h]: text[mod][slot] for h, (mod, slot) in table.items() if h in names}
    return dict(sorted(keys.items())), locales, len(table)


def _record_len(d, lea, end):
    """The length of the &str a lea loads, if the code stores it as a call's
    record: the pointer to [b+x], an imm32 length to [b+x+8] and 0 to
    [b+x+0x18], each within a few instructions."""
    reg = ((d[lea + 2] >> 3) & 7) | (8 if d[lea] & 4 else 0)
    mem = None
    for s in pecode.STORE.finditer(d, end, end + 16):
        rex = d[s.start()]
        if (((d[s.end()] >> 3) & 7) | (8 if rex & 4 else 0)) == reg:
            mem = pecode._modrm_mem(d, s.end(), bare=True)
            if mem is not None:
                break
    if mem is None:
        return None
    base = mem[0] | (8 if rex & 1 else 0)

    def at(w, disp):
        m = pecode._modrm_mem(d, w.end(), bare=True)
        return m if m and (m[0] | (8 if d[w.start()] & 1 else 0)) == base and m[1] == disp else None

    n = next(((struct.unpack_from("<i", d, m[2])[0], m[2] + 4) for w in pecode.STORE_IMM.finditer(d, lea - 24, mem[2] + 24)
              if not (d[w.end()] >> 3) & 7 and (m := at(w, mem[1] + 8))), None)
    if n is None:
        return None
    for w in ZERO.finditer(d, lea - 24, n[1] + 40):
        if m := at(w, mem[1] + 0x18):
            if (d[m[2]] if d[w.start() + 1] == 0x83 else struct.unpack_from("<i", d, m[2])[0]) == 0:
                return n[0]
    return None


def english(reader, keys):
    """{key: English text} for the keys in `keys` whose text the build holds,
    or None if the build doesn't have this shape.

    A call site stores its English text in a 32-byte record (the text's
    pointer and length, a word, then a zeroed word), and passes the record's
    address with the key and the key's hash. A call's record is the last one
    stored before the hash and after the previous call's. Messages declared
    statically are {&str key, &str English text, u64 hash} in .rdata. A key
    whose sites disagree on the text is left out; the most common text wins
    if one is more common than the rest. x64 code only."""
    code = reader.code
    if code.arch != "x64":
        return None
    d = code.d
    names = {xxh64(k.encode()): k for k in keys}
    texts = collections.defaultdict(list)
    lo, hi = code._text_span()
    prev = lo
    for m in (SYSV_HASH_ARG if code.sysv else HASH_ARG).finditer(d, lo, hi):
        key = names.get(struct.unpack("<Q", m.group(1))[0])
        start, prev = max(prev, m.start() - RECORD_WINDOW), m.end()
        if key is None:
            continue
        text = None
        for lea in pecode.LEA.finditer(d, start, m.start()):
            rva = code._text_rva(lea.end()) + struct.unpack("<i", lea.group(1))[0]
            if rva not in code.rdata:
                continue
            n = _record_len(d, lea.start(), lea.end())
            if n is not None and 0 < n < 8192:
                o = code.roff(rva)
                try:
                    t = d[o:o + n].decode()
                except UnicodeDecodeError:
                    continue
                if "\0" not in t:
                    text = t
        if text is not None:
            texts[key].append(text)
    slices = reader.slices()
    for o, k in slices.items():
        if k in keys and (t := slices.get(o + 16)) is not None and code.qword(o + 32) == xxh64(k.encode()):
            texts[k].append(t)
    out = {}
    for k, ts in texts.items():
        top = collections.Counter(ts).most_common(2)
        if len(top) == 1 or top[0][1] > top[1][1]:
            out[k] = top[0][0]
    if len(out) < ENGLISH_MIN * len(keys):
        return None
    return dict(sorted(out.items()))
