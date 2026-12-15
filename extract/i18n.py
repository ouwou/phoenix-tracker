"""Message keys and locales, read from Discord.exe.

The build holds two message catalogs. Each has a descriptor of its module
names, the number of messages in each module, and a table sorted by key
hash that maps each message to its module and slot: 16-byte records of
xxh64(key), module (u16), slot (u16) and four bytes of padding (see
catalogs()). The tables hold hashes only, so a key is named when a string
in .rdata hashes to an entry.

The main catalog's translations are embedded files named
locales/<module>/<locale>.slots in the build's asset table, each the
module's messages as NUL-terminated strings in slot order. The second
catalog's are named <module>/<locale>, and it has no en-GB file. Neither
has a US English file: the code holds the English text of each message
(see english()).
"""

import bisect
import collections
import itertools
import re
import struct

import numpy as np
import xxhash
import zstandard
from capstone import CS_AC_WRITE, CS_ARCH_X86, CS_MODE_64, Cs, x86

import pe
import pecode
import peflow

ZSTD_DICT = b"\x37\xa4\x30\xec"
SLOTS = re.compile(rb"locales/([a-z0-9_]+)/([A-Za-z0-9-]+)\.slots")
KEY = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.]*")
# movabs r9, imm64 (rcx under System V): the key's hash, passed beside the key at each call site.
HASH_ARG = re.compile(rb"(?s)\x49\xb9(.{8})")
SYSV_HASH_ARG = re.compile(rb"(?s)\x48\xb9(.{8})")
# A run of the bytes keys are made of. Keys include locale codes such as "pt-BR".
KEY_BYTES = re.compile(rb"[A-Za-z0-9_.\-]{2,}")
KEY_MAX = 128  # the longest key in 2.0.100809 has 113 bytes
TEXT_LOCALE = "en-GB"
# How far before a key's hash english() looks for the call's record, in bytes.
RECORD_WINDOW = 768
# and qword [m], 0 or mov qword [m], 0: the record's last word.
ZERO = re.compile(rb"(?s)[\x48\x49](?:\x83(?=[\x20-\x27\x60-\x67\xa0-\xa7])|\xc7(?=[\x00-\x07\x40-\x47\x80-\x87]))")
# How far into a function _Makers reads, in bytes.
MAKER_MAX = 64
# How far after the lea of a text _made_len() looks for the call that makes its record, in bytes.
MADE_MAX = 20
# The 32-bit name of a register a length is loaded into.
LEN32 = {"rdx": "edx", "rsi": "esi", "rcx": "ecx", "r8": "r8d", "r9": "r9d"}
# english() reads nothing when it finds the text of fewer of the keys than this.
# 2.0.1's code gives 96 percent, so less means the code changed shape.
ENGLISH_MIN = 0.9
# A key in capitals, and a text with a letter in it that isn't an identifier, a slug, a MIME
# type or a path.
CAPS_KEY = re.compile(r"[A-Z0-9_]{3,}")
WORDS = re.compile(r"(?s)(?=.*[^\W\d_])(?![A-Z0-9_]+$)(?![a-z0-9]+(?:[-_.][a-z0-9]+)*$)"
                   r"(?![a-z]+(?:[A-Z][a-z0-9]*)+$)(?![a-z0-9.+-]+/\S*$).+")
# A locale in a translation file's name, such as "de" or "pt-BR".
LOCALE = re.compile(r"[a-z]{2,3}(?:-[A-Za-z0-9]{2,4})?")
# How far before and after a lea of a key _call_texts() reads the code, in bytes.
ARGS_WINDOW = (0x60, 0x80)
TAIL = 32
# How many of a call's stack arguments _call_texts() reads. Under the Windows ABI a call whose key
# is its third argument passes the text as the fifth and sixth, on the stack.
STACK_ARGS = 4
# How far from a lea of a key table _table_texts() looks for the leas of its other tables, in
# bytes, and how many entries of a table it reads.
TABLE_NEAR = 0x180
TABLE_ENTRIES = 64
# The largest struct english() reads a static {&str key, &str text} out of an array of, in bytes.
PAIR_STRIDE = 256
# A switch's jump: the table's address, an entry (a 32-bit offset from the table's start), their
# sum, then jmp to it. LLVM emits this on every x64 target. _switch() reads up to SWITCH_MAX entries.
SWITCH_TABLE = re.compile(r"(\w+), \[rip ([+-]) (\w+)\]")
SWITCH_ENTRY = re.compile(r"(\w+), dword ptr \[(\w+) \+ \w+\*4\]")
SWITCH_MAX = 1024
# Instructions that read their first operand without writing it.
READS_FIRST = ("cmp", "test", "push", "bt", "ucomis", "comis", "vucomis", "vcomis", "ptest", "vptest", "prefetch",
               "nop")
# Instructions that write a register they don't name first.
HIDDEN_WRITES = ("call", "mul", "div", "idiv", "cqo", "cdq", "cwd", "xchg", "xadd", "cmpxchg", "rep", "movsb",
                 "movsw", "movsd", "movsq", "stos", "lods", "cpuid", "rdtsc", "syscall")


def xxh64(b):
    return xxhash.xxh64_intdigest(b)


def table(code):
    """The asset table's entries as [(name, index)] sorted by name, and the
    file offset where its records start. None if the build has no table with
    .slots files in it."""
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
    ents = [entry(o) for o in range(lo, hi + 24, 24)]
    # The table's descriptor: the entries as a slice, then the records as one.
    # A struct beside the table can read as an entry too, so the table is the
    # part of the run the descriptor names. Without a descriptor it is the
    # whole run, and the records follow it.
    va = code.img.base + code.rva_of(lo)
    for a, b in pe.spans(r):
        a += -a % 8
        q = np.frombuffer(d, dtype="<u8", count=(b - a) // 8, offset=a)
        p, n = q[:-3], q[1:-2]
        for i in np.flatnonzero((p >= va) & (p <= va + hits[0] - lo) & (n > 0) & (n <= len(ents))):
            p0, n0, recs, m = (int(x) for x in q[i:i + 4])
            first, off = divmod(p0 - va, 24)
            part = ents[first:first + n0]
            at = code.img.off(recs - code.img.base) if recs >= code.img.base else None
            if not off and at is not None and len(part) == n0 and m == 1 + max(x for _, x in part):
                return part, at
    return ents, hi + 24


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


def catalogs(code):
    """[(module names, {hash: (module, slot)})] for every message catalog in
    the build. A catalog's descriptor is (&[&str] module names, n, &[u16]
    message count of each module, n, &[record] records, m): the counts sum to
    m, and the records are sorted by hash."""
    d = code.d
    out = []
    for sec in (code.rdata, code.img.section(".data")):
        for lo, hi in pe.spans(sec) if sec is not None else ():
            a = lo + -lo % 8
            q = np.frombuffer(d, dtype="<u8", count=(hi - a) // 8, offset=a)
            if len(q) < 6:
                continue
            n, m = q[1:-4], q[5:]
            for i in np.flatnonzero((n == q[3:-2]) & (n > 0) & (n < 4096) & (m > 0) & (m < 1 << 22)):
                found = _catalog(code, *(int(x) for x in q[i:i + 6]))
                if found is not None:
                    out.append(found)
    return out


RECORD = np.dtype([("h", "<u8"), ("m", "<u2"), ("s", "<u2"), ("p", "<u4")])


def _catalog(code, names, n, counts, _n, records, m):
    d, img = code.d, code.img
    offs = [img.off(p - img.base) if p >= img.base else None for p in (names, counts, records)]
    if None in offs or max(o + size for o, size in zip(offs, (16 * n, 2 * n, 16 * m))) > len(d):
        return None
    counts = np.frombuffer(d, dtype="<u2", count=n, offset=offs[1])
    if int(counts.sum(dtype=np.int64)) != m:
        return None
    rec = np.frombuffer(d, dtype=RECORD, count=m, offset=offs[2])
    if (rec["p"] != 0).any() or not (rec["h"][1:] > rec["h"][:-1]).all() or not (rec["m"] < n).all() \
            or not (rec["s"] < counts[rec["m"]]).all():
        return None
    mods = [code.str_at(*struct.unpack_from("<QQ", d, offs[0] + 16 * i)) for i in range(n)]
    if None in mods:
        return None
    return mods, dict(zip(rec["h"].tolist(), zip(rec["m"].tolist(), rec["s"].tolist())))


def read(reader):
    """(keys, locales, messages): keys as {KEY: en-GB text}, locales as codes,
    messages the number in all catalogs. A key only the second catalog has is
    listed with no text. None if the build doesn't have this shape."""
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
    others = [(mods, t) for mods, t in catalogs(code) if t.keys() != table.keys()]
    names.update(_names(code, set(table).union(*(t for _, t in others))))

    modules = sorted({SLOTS.fullmatch(n.encode()).group(1).decode() for n in files})
    locales = {SLOTS.fullmatch(n.encode()).group(2).decode() for n in files}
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
    for _, t in others:
        keys.update((names[h], "") for h in t if h in names and names[h] not in keys)
    # The other catalogs' translation files are named <module>/<locale>.
    others_mods = {m for mods, _ in others for m in mods}
    for s in reader.slices().values():
        mod, _, loc = s.partition("/")
        if mod in others_mods and LOCALE.fullmatch(loc):
            locales.add(loc)
    return dict(sorted(keys.items())), sorted(locales), len(table) + sum(len(t) for _, t in others)


def _names(code, hashes):
    """{hash: key} for every hash in `hashes` whose key is in .rdata: each
    substring of each run of key bytes, up to KEY_MAX long, is hashed and
    looked up. This doesn't depend on how the code passes a key."""
    d = code.d
    h64 = xxhash.xxh64_intdigest
    out = {}
    for lo, hi in pe.spans(code.rdata):
        for m in KEY_BYTES.finditer(d, lo, hi):
            s = m.group()
            n = len(s)
            for a in range(n - 1):
                for b in range(a + 2, min(n, a + KEY_MAX) + 1):
                    h = h64(s[a:b])
                    if h in hashes:
                        out[h] = s[a:b].decode()
    return out


def _made_len(code, makers, lite, lea, end):
    """The length of the &str a lea loads, if the code then passes it to a
    function that makes a call's record of it (_Makers): the instructions
    up to that call load the length into the next argument register, and
    none of them jumps."""
    d = code.d
    text, n, pushed = makers.args[1], None, None
    for i, ins in enumerate(lite.disasm_lite(d[lea:end + MADE_MAX], code._text_rva(lea))):
        mnemonic, ops = ins[2], ins[3]
        if i == 0:
            if mnemonic != "lea" or not ops.startswith(text + ","):
                return None
        elif mnemonic == "call":
            try:
                target = int(ops, 16)
            except ValueError:
                return None
            return n if makers[target] else None
        elif mnemonic in ("mov", "push", "pop", "lea", "xor") or mnemonic.startswith("mov"):
            dst = ops.split(",")[0]
            if mnemonic == "push":
                pushed = _imm(ops)
            elif mnemonic == "pop" and dst == makers.args[2]:
                n = pushed
            elif mnemonic == "mov" and dst == LEN32[makers.args[2]]:
                n = _imm(ops.split(", ")[1])
            elif dst in (text, makers.args[2], LEN32[makers.args[2]]):
                n = None
        else:
            return None
    return None


def _imm(op):
    """An immediate operand's value as Capstone prints it, or None."""
    try:
        return int(op, 16)
    except ValueError:
        return None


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

    Two places hold a text with the key's hash beside it:
    - a call site stores the text in a 32-byte record (the text's pointer
      and length, 1, then 0), or calls a function that does (_Makers), and
      passes the record's address with the key and its hash. A call's record is the last one stored before the hash
      and after the previous call's. Where that finds none for a key, the
      record's address is followed through the code (_record_texts()). It
      is also followed where another call comes between the record and the
      hash (_passed()), if the hashed call is passed another record, or the
      code doesn't show which record it is passed and the window finds none
      for another call with the key. The first record's text then counts
      only if following finds none.
    - a static {&str key, &str text, u64 hash}.
    For a key neither gives a text, three more are read:
    - a static {&str key, &str text} whose text follows the key's bytes, or
      that has another such pair up to PAIR_STRIDE bytes before or after it,
      as an array of structs that hold one does. The field before the key
      isn't a key: a struct of several keys and an icon name isn't a
      message.
    - a call that passes the key and its length, then the text and its
      length, or code that stores both &str 0x10 to 0x20 bytes apart
      (_call_texts()).
    - the lookup tables the compiler builds for a match that returns a key
      and a text (_table_texts()).
    Without a hash, a text counts only for a key in capitals, and only if it
    has a letter and isn't an identifier, a slug, a MIME type, a path or a
    key (with or without its namespace). A one-word key such as FORUM is
    also an ordinary word in other tables, so its text has to spell the
    key. A key whose texts disagree is left out, unless one is more common
    than the rest. x64 code only."""
    code = reader.code
    if code.arch != "x64":
        return None
    d = code.d
    names = {xxh64(k.encode()): k for k in keys}
    hashed, unhashed = collections.defaultdict(list), collections.defaultdict(list)
    lo, hi = code._text_span()
    prev = lo
    sites, doubt, bare = collections.defaultdict(list), [], set()
    lite, full = Cs(CS_ARCH_X86, CS_MODE_64), Cs(CS_ARCH_X86, CS_MODE_64)
    full.detail = True
    makers = _Makers(code)
    for m in (SYSV_HASH_ARG if code.sysv else HASH_ARG).finditer(d, lo, hi):
        key = names.get(struct.unpack("<Q", m.group(1))[0])
        start, prev = max(prev, m.start() - RECORD_WINDOW), m.end()
        if key is None:
            continue
        sites[key].append(code._text_rva(m.start()))
        text = None
        for lea in pecode.LEA.finditer(d, start, m.start()):
            rva = code._text_rva(lea.end()) + struct.unpack("<i", lea.group(1))[0]
            if rva not in code.rdata:
                continue
            n = _record_len(d, lea.start(), lea.end())
            if n is None:
                n = _made_len(code, makers, lite, lea.start(), lea.end())
            if n is not None and 0 < n < 8192:
                o = code.roff(rva)
                try:
                    t = d[o:o + n].decode()
                except UnicodeDecodeError:
                    continue
                if "\0" not in t:
                    text, src = t, (lea.start(), rva)
        if text is None:
            bare.add(key)
        elif ok := _passed(code, makers, lite, full, *src, m.start()):
            hashed[key].append(text)
        else:
            doubt.append((key, text, ok is None))
    for k, t, unseen in doubt:
        if unseen and k not in bare:
            hashed[k].append(t)
    for k, t in _record_texts(code, makers, {a: k for k, at in sites.items() if k not in hashed for a in at}):
        hashed[k].append(t)
    for k, t, _ in set(doubt):
        if k not in hashed:
            hashed[k].append(t)

    def plausible(k, t):
        return _plausible(k, t, keys)

    slices = reader.slices()

    def key_at(o):
        # A static key can be qualified by its namespace: "AgeAssurance.AGE_ASSURANCE_...".
        s = slices.get(o)
        k = s.rsplit(".", 1)[-1] if s is not None and KEY.fullmatch(s) else s
        return k if k in keys else None

    def pair(o):
        return (k := key_at(o)) is not None and (t := slices.get(o + 16)) is not None and plausible(k, t)

    for o in slices:
        if (k := key_at(o)) is None or (t := slices.get(o + 16)) is None:
            continue
        if code.qword(o + 32) == xxh64(k.encode()):
            hashed[k].append(t)
        elif (pair(o) and key_at(o - 16) is None
              and (code.qword(o) + code.qword(o + 8) == code.qword(o + 16)
                   or any(pair(o - s) or pair(o + s) for s in range(32, PAIR_STRIDE + 1, 8)))):
            unhashed[k].append(t)
    wanted = {k for k in keys if k not in hashed}
    for k, t in _call_texts(code, wanted):
        if plausible(k, t):
            unhashed[k].append(t)
    for k, t in _table_texts(code, keys, wanted):
        unhashed[k].append(t)
    out = {}
    for k in keys:
        ts = hashed.get(k) or unhashed.get(k)
        if ts:
            top = collections.Counter(ts).most_common(2)
            if len(top) == 1 or top[0][1] > top[1][1]:
                out[k] = top[0][0]
    if len(out) < ENGLISH_MIN * len(keys):
        return None
    return dict(sorted(out.items()))


class _Makers(dict):
    """{rva: whether the function there only makes a call's record}: it
    stores its second and third arguments (the text's pointer and length), 1
    and 0 where its first points, and returns. Some builds call one where
    others store the record in place. Functions are read when first asked
    about."""

    def __init__(self, code):
        self.code = code
        self.args, _, self.volatile = peflow.SYSV if code.sysv else peflow.WIN
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self.cs.detail = True

    def __missing__(self, rva):
        self[rva] = False  # a function that calls itself isn't one
        self[rva] = self._makes(rva)
        return self[rva]

    def _makes(self, rva):
        code = self.code
        if rva not in code.text:
            return False
        o = rva - code.text.va + code.text.raw
        body = code.d[o:o + MAKER_MAX]
        if b"\xc3" not in body:
            return False
        flow, at = _Frame(self), ("record", 0)
        for r, v in zip(self.args, (("addr", at), ("arg", 1), ("arg", 2))):
            flow.regs[r] = v
        for ins in self.cs.disasm(body, rva):
            if ins.mnemonic == "ret":
                return [flow.mem.get(("record", i)) for i in (0, 8, 16, 24)] == [("arg", 1), ("arg", 2), ("imm", 1), ("imm", 0)]
            if ins.mnemonic == "call" or ins.mnemonic[0] == "j":
                return False
            flow.step(ins, code, self.volatile)
        return False


def _passed(code, makers, lite, full, lea, rva, at):
    """Whether the call after the hash at file offset `at` can be passed the
    record of the text at `rva`, which the lea at file offset `lea` loads:
    True if no call comes between them or the code from the lea on (see
    _Frame) shows the record the hashed call is passed holding the text,
    False if it shows another record or the code from the lea on jumps away
    before the hash, None if it doesn't show which."""
    between = {mn for _, _, mn, _ in lite.disasm_lite(code.d[lea:at], 0)}
    if between & {"jmp", "ret"}:
        return False
    if "call" not in between:
        return True
    args, stack, volatile = peflow.SYSV if code.sysv else peflow.WIN
    flow, hashed = _Frame(makers), code._text_rva(at)
    for ins in full.disasm(code.d[lea:at + 32], code._text_rva(lea)):
        if ins.mnemonic == "call" and ins.address > hashed:
            rec = flow.regs.get(args[4]) if len(args) > 4 else flow.mem.get(("rsp", stack))
            return flow.mem.get(rec[1]) == ("ptr", rva) if rec and rec[0] == "addr" else None
        flow.step(ins, code, volatile)
    return None


def _record_texts(code, makers, sites):
    """(key, text) for the hashed call sites in `sites` ({rva of the hash's
    movabs: key}): the call's fifth argument is the record's address, and the
    record is the text's &str, 1 and 0 stored there. If the fifth argument
    isn't known, the record is the last one stored since the previous call,
    with a length the code may have loaded into a register first. Each
    function is read from its start in address order (see _Frame). At a
    jump target, the values known are the ones every way to it agrees on
    (the jumps and the code before it), if all the jumps are forward ones
    and every jump in the function is known (_jumps()). This is how a switch's arm
    keeps a text loaded before the switch's jump. Otherwise everything is
    forgotten at the target of a jump read before the call. Each jump within
    the function is also followed along the path it takes (_path()), for an
    arm that stores the record and jumps to the call, and so is code that
    falls into a jump target between a hash and its call. A call that two paths
    reach with the same record counts once."""
    if not sites:
        return []
    d, text = code.d, code.text
    args, stack, volatile = peflow.SYSV if code.sysv else peflow.WIN
    funcs = code.functions()
    starts = [f[0] for f in funcs]
    by_func = collections.defaultdict(dict)
    for at, k in sites.items():
        i = bisect.bisect_right(starts, at) - 1
        if i >= 0 and funcs[i][0] <= at < funcs[i][1]:
            by_func[funcs[i]][at] = k
        elif 0 <= i < len(funcs) - 1:
            by_func[(funcs[i][1], funcs[i + 1][0])][at] = k
    lite = Cs(CS_ARCH_X86, CS_MODE_64)
    full = Cs(CS_ARCH_X86, CS_MODE_64)
    full.detail = True
    out = set()

    def recorded(flow, rec):
        if rec and rec[0] == "addr":
            base, o = rec[1]
            p, n, one, zero = (flow.mem.get((base, o + i)) for i in (0, 8, 16, 24))
            if p and p[0] == "ptr" and n and n[0] == "imm" and one == ("imm", 1) and zero == ("imm", 0):
                return _str(code, p[1], n[1])
        return None

    def record(flow):
        rec = flow.regs.get(args[4]) if len(args) > 4 else flow.mem.get(("rsp", stack))
        # A value from before the path is as good as unknown unless a record was made through it.
        if rec is None or rec[0] == "addr" and isinstance(rec[1][0], tuple) and recorded(flow, rec) is None:
            rec = ("addr", flow.last) if flow.last is not None else None
        return recorded(flow, rec)

    def follow(flow, key, at):
        # The hashed calls on the path from `at`, in the function the loop below is reading.
        for ins in _path(full, d, off, a, b, at):
            key = ss.get(ins.address, key)
            if ins.mnemonic == "call" and key is not None:
                if (t := record(flow)) is not None:
                    out.add((ins.address, key, t))
                key = None
            flow.step(ins, code, volatile)

    for (a, b), ss in by_func.items():
        off = a - text.va + text.raw
        end = min(max(ss) + 0x40, b)
        early = {int(o, 16) for _, _, mn, o in lite.disasm_lite(d[off:off + end - a], a)
                 if mn[0] == "j" and o.startswith("0x")}
        targets, back, switches, known, _ = _jumps(code, lite, off, a, b)
        flow, pending, falls, jumps = _Frame(makers), None, False, collections.defaultdict(list)
        for ins in full.disasm(d[off:off + end - a], a):
            if ins.address in targets:
                came = jumps.pop(ins.address, [])
                if falls and pending is not None:
                    follow(flow.copy(), pending, ins.address)
                if known and ins.address not in back and len(came) == targets[ins.address]:
                    flow, pending = _Frame.agreed(came + [flow] if falls else came), None
                elif ins.address in early:
                    flow, pending = _Frame(makers), None
            if ins.address in ss:
                pending = ss[ins.address]
            for to in switches.get(ins.address) or ():
                if to > ins.address:
                    jumps[to].append(flow.copy())
            if (to := _jump(ins, a, b)) is not None:
                if to > ins.address:
                    jumps[to].append(flow.copy())
                follow(flow.copy(), pending, to)
            if ins.mnemonic == "call" and pending is not None:
                if (t := record(flow)) is not None:
                    out.add((ins.address, pending, t))
                pending = None
            if ins.mnemonic in ("jmp", "ret"):
                flow, pending = _Frame(makers), None
            else:
                flow.step(ins, code, volatile)
            falls = ins.mnemonic not in ("jmp", "ret", "ud2", "int3")
    return [(k, t) for _, k, t in out]


_VALUES = itertools.count()


class _Frame:
    """Known values in a function read in address order: registers and
    memory slots ((register, offset), for the register's value when it was
    stored through) holding an .rdata address ("ptr", rva), a constant
    ("imm", n) or a slot's address ("addr", slot). A register that holds a
    slot's address stands for that slot. rsp keeps its slots throughout. A
    register copied before anything was known of it gets a value of its own,
    the base of the slots stored through either copy."""

    def __init__(self, makers):
        self.makers = makers
        self.regs, self.mem, self.push = {}, {}, None
        # The slot of the last record (a pointer, a constant, 1 and 0) stored since the last call.
        self.last = None

    def copy(self):
        c = _Frame(self.makers)
        c.regs, c.mem, c.push, c.last = dict(self.regs), dict(self.mem), self.push, self.last
        return c

    @staticmethod
    def agreed(flows):
        """What every one of flows knows alike."""
        c = flows[0].copy()
        for f in flows[1:]:
            c.regs = {r: v for r, v in c.regs.items() if f.regs.get(r) == v}
            c.mem = {k: v for k, v in c.mem.items() if f.mem.get(k) == v}
            c.push = c.push if f.push == c.push else None
            c.last = c.last if f.last == c.last else None
        return c

    def _record_at(self, sl):
        for x in range(sl[1] - 24, sl[1] + 1, 8):
            p, n, one, zero = (self.mem.get((sl[0], x + i)) for i in (0, 8, 16, 24))
            if p and p[0] == "ptr" and n and n[0] == "imm" and one == ("imm", 1) and zero == ("imm", 0):
                self.last = (sl[0], x)

    def set(self, reg, v):
        if reg != "rsp":
            for k in [k for k in self.mem if k[0] == reg]:
                del self.mem[k]
            for r in [r for r, x in self.regs.items() if x and x[0] == "addr" and x[1][0] == reg]:
                del self.regs[r]
            if v and v[0] == "addr" and v[1][0] == reg:
                v = None
        if v is None:
            self.regs.pop(reg, None)
        else:
            self.regs[reg] = v

    def slot(self, ins, m):
        if m.index or not m.base or m.base == x86.X86_REG_RIP:
            return None
        base = peflow.R64.get(ins.reg_name(m.base), ins.reg_name(m.base))
        v = self.regs.get(base)
        return (v[1][0], v[1][1] + m.disp) if v and v[0] == "addr" else (base, m.disp)

    def _clobber(self, sl, size):
        for k in [k for k in self.mem if k[0] == sl[0] and sl[1] - 8 < k[1] < sl[1] + size]:
            del self.mem[k]

    def step(self, ins, code, volatile):
        regs, mem, mn, ops = self.regs, self.mem, ins.mnemonic, ins.operands

        def rn(r):
            n = ins.reg_name(r)
            return peflow.R64.get(n, n)

        o0 = ops[0] if ops else None
        o1 = ops[1] if len(ops) > 1 else None
        if mn == "lea" and o1.mem.base == x86.X86_REG_RIP:
            t = ins.address + ins.size + o1.mem.disp
            self.set(rn(o0.reg), ("ptr", t) if t in code.rdata else None)
        elif mn == "lea":
            sl = self.slot(ins, o1.mem)
            self.set(rn(o0.reg), ("addr", sl) if sl else None)
        elif mn in ("mov", "movabs") and o0.type == x86.X86_OP_REG and o0.size in (4, 8):
            if o1.type == x86.X86_OP_IMM:
                v = ("imm", o1.imm & 0xFFFFFFFFFFFFFFFF)
            elif o1.type == x86.X86_OP_REG and o0.size == 8:
                v = regs.get(rn(o1.reg))
                if v is None and rn(o1.reg) != "rsp":
                    # A value from before what was read: copies of it are still the same value.
                    v = regs[rn(o1.reg)] = ("addr", (("value", next(_VALUES)), 0))
            elif o1.type == x86.X86_OP_MEM and o0.size == 8 and (sl := self.slot(ins, o1.mem)):
                v = mem.get(sl)
            else:
                v = None
            self.set(rn(o0.reg), v)
        elif mn in ("mov", "and", "or") and o0.type == x86.X86_OP_MEM and (sl := self.slot(ins, o0.mem)):
            self._clobber(sl, o0.size)
            if o0.size == 8:
                if mn == "mov":
                    mem[sl] = ("imm", o1.imm & 0xFFFFFFFFFFFFFFFF) if o1.type == x86.X86_OP_IMM else regs.get(rn(o1.reg))
                elif o1.type == x86.X86_OP_IMM and (mn, o1.imm) in (("and", 0), ("or", -1)):
                    mem[sl] = ("imm", 0 if mn == "and" else 0xFFFFFFFFFFFFFFFF)
                self._record_at(sl)
        elif mn in ("add", "sub") and o0.type == x86.X86_OP_REG and o1.type == x86.X86_OP_IMM                 and (v := regs.get(rn(o0.reg))) and v[0] == "addr":
            regs[rn(o0.reg)] = ("addr", (v[1][0], v[1][1] + (o1.imm if mn == "add" else -o1.imm)))
        elif mn == "xor" and o0.type == o1.type == x86.X86_OP_REG and o0.reg == o1.reg:
            self.set(rn(o0.reg), ("imm", 0))
        elif mn == "push" and o0.type == x86.X86_OP_IMM:
            self.push = ("imm", o0.imm & 0xFFFFFFFFFFFFFFFF)
        elif mn == "pop" and self.push is not None:
            self.set(rn(o0.reg), self.push)
            self.push = None
        elif mn == "call":
            self.last = None
            at, p, n = (regs.get(r) for r in self.makers.args[:3])
            made = o0.type == x86.X86_OP_IMM and at and at[0] == "addr" and self.makers[o0.imm]
            for r in volatile:
                self.set(r, None)
            if made:
                self._clobber(at[1], 32)
                for i, v in enumerate((p, n, ("imm", 1), ("imm", 0))):
                    mem[(at[1][0], at[1][1] + 8 * i)] = v
                self._record_at(at[1])
        else:
            for w in ins.regs_access()[1]:
                self.set(rn(w), None)
            for o in _stores(ins):
                if sl := self.slot(ins, o.mem):
                    self._clobber(sl, o.size)


def _stores(ins):
    """The memory operands ins writes. Capstone marks the destination of
    movups as read, so a first operand counts as written unless ins only
    compares it."""
    return [o for i, o in enumerate(ins.operands) if o.type == x86.X86_OP_MEM
            and (o.access & CS_AC_WRITE or i == 0 and not ins.mnemonic.startswith(READS_FIRST))]


def _plausible(k, t, keys):
    if not (CAPS_KEY.fullmatch(k) and WORDS.fullmatch(t)) or "\0" in t or t.rsplit(".", 1)[-1] in keys:
        return False
    return "_" in k or re.sub(r"[^a-z0-9]", "", t.lower()) == k.lower()


def _key_starts(code, keys):
    """{rva: key} for every place in .rdata where one of `keys` begins. Keys
    under 8 bytes are left out."""
    d = code.d
    by_head = collections.defaultdict(list)
    for k in keys:
        b = k.encode()
        if len(b) >= 8:
            by_head[struct.unpack("<Q", b[:8])[0]].append((b, k))
    heads = np.array(sorted(by_head), dtype=np.uint64)
    out = {}
    for lo, hi in pe.spans(code.rdata):
        for c0 in range(lo, hi - 8, 1 << 24):
            n = min(c0 + (1 << 24), hi - 8) - c0
            b = np.frombuffer(d, dtype=np.uint8, count=n + 7, offset=c0).astype(np.uint64)
            v = np.zeros(n, dtype=np.uint64)
            for i in range(8):
                v |= b[i:i + n] << np.uint64(8 * i)
            for h in np.flatnonzero(np.isin(v, heads)):
                for b, k in by_head[int(v[h])]:
                    if d.startswith(b, c0 + int(h)):
                        out[code.rva_of(c0 + int(h))] = k
    return out


def _entries(code, tables, j, kind):
    """The rva entry j of each table points at: a 32-bit offset from the
    table's start ("rel") or a 64-bit address ("abs")."""
    d = np.frombuffer(code.d, dtype=np.uint8)
    o = np.array([code.roff(int(t)) for t in tables], dtype=np.int64) + (4 if kind == "rel" else 8) * j
    if kind == "rel":
        v = sum(d[o + i].astype(np.int64) << (8 * i) for i in range(4))
        return tables + np.where(v >= 1 << 31, v - (1 << 32), v)
    v = sum(d[o + i].astype(np.uint64) << np.uint64(8 * i) for i in range(8))
    return v.astype(np.int64) - code.img.base


def _table_texts(code, keys, wanted):
    """(key, text) from the lookup tables the compiler builds for a match
    that returns a key and a text. Each field gets a table: the keys'
    addresses (64-bit, or 32-bit offsets from the table's start), their
    lengths, the texts' addresses and their lengths, indexed alike. A key
    table is one whose entries point where keys begin. The code loads a
    match's tables close together, so the others are among the leas within
    TABLE_NEAR bytes of one of the key table: the one that holds the length
    of each key, and exactly one pair whose texts are plausible for every
    key. A text table can't point at keys. TABLE_ENTRIES entries are read,
    so the last ones can belong to the next table, and one of them can point
    at a key by chance. If that leaves no single pair, the table is read
    again up to the next table the code loads."""
    d = code.d
    starts = _key_starts(code, keys)
    if not starts:
        return []
    known = np.array(sorted(starts), dtype=np.int64)
    lo, hi = code._text_span()
    leas = []
    for m in pecode.LEA.finditer(d, lo, hi):
        t = code._text_rva(m.end()) + struct.unpack("<i", m.group(1))[0]
        if t in code.rdata and t + 8 * TABLE_ENTRIES in code.rdata:
            leas.append((code._text_rva(m.start()), t))
    if not leas:
        return []
    leas.sort()
    by_table = collections.defaultdict(list)
    for s, t in leas:
        by_table[t].append(s)
    sites = np.array([s for s, _ in leas], dtype=np.int64)
    targets = np.array([t for _, t in leas], dtype=np.int64)
    tables = np.unique(targets)
    # Where the next table the code loads begins.
    room = dict(zip(tables.tolist(), np.append(np.diff(tables), np.iinfo(np.int64).max).tolist()))
    found = collections.defaultdict(dict)
    for kind in ("rel", "abs"):
        for j in range(TABLE_ENTRIES):
            at = _entries(code, tables, j, kind)
            for h in np.flatnonzero(np.isin(at, known)):
                found[(kind, int(tables[h]))][j] = starts[int(at[h])]

    def entry(t, j, kind):
        o = code.roff(t)
        return t + struct.unpack_from("<i", d, o + 4 * j)[0] if kind == "rel" else code.qword(o + 8 * j) - code.img.base

    def text(rva, n):
        return _str(code, rva, n) if rva in code.rdata else None

    def pairs(ents, near):
        lens = {n for n in near if all(code.qword(code.roff(n) + 8 * j) == len(k.encode()) for j, k in ents.items())}
        both = []
        for t2 in near - lens if lens else ():
            for kind2 in ("rel", "abs"):
                ptrs = {j: entry(t2, j, kind2) for j in ents}
                if any(p in starts for p in ptrs.values()):
                    continue
                for n2 in near - lens - {t2}:
                    texts = {j: text(ptrs[j], code.qword(code.roff(n2) + 8 * j)) for j in ents}
                    if all(x is not None and _plausible(ents[j], x, keys) for j, x in texts.items()):
                        both.append(texts)
        return both

    out = []
    for (kind, t), ents in found.items():
        if len(ents) < 2 or not wanted.intersection(ents.values()):
            continue
        size = 4 if kind == "rel" else 8
        inside = {j: k for j, k in ents.items() if size * (j + 1) <= room[t]}
        for s in by_table[t]:
            near = set(targets[np.searchsorted(sites, s - TABLE_NEAR):np.searchsorted(sites, s + TABLE_NEAR)].tolist()) - {t}
            for e in (ents, inside) if len(inside) < len(ents) else (ents,):
                if len(e) >= 2 and len(got := pairs(e, near)) == 1:
                    out += [(e[j], x) for j, x in got[0].items() if e[j] in wanted]
                    break
    return out


def _call_texts(code, wanted):
    """(key, text) for each call that passes a key in `wanted` and its length,
    then a text and its length, in consecutive arguments, and for each block
    that stores the key's &str and the text's 0x10 to 0x20 bytes apart.
    Arguments past the registers are read from the stack, STACK_ARGS of
    them, whether they were stored there or pushed. The code is read
    ARGS_WINDOW around each lea of a wanted key, from the start of its
    function (or of the gap between two, for a leaf function) so decoding
    starts on an instruction boundary.

    Known values hold along the path the code is read in: through a jump
    target the code falls into, and from each jump within the function
    along the path it takes (_follow()). At a target the code can't fall
    into, the values known are the ones every jump to it agrees on, if all
    of them are forward jumps read in the window and every jump in the
    function is known (_jumps()). This is how a constant loaded once before
    a chain of string comparisons, or before a switch's jump, reaches each
    arm. A switch's arms load the arguments and share the call, or the
    stores after it, and an arm the code reaches only by a conditional jump
    keeps what was loaded before the jump. A jump to another function counts
    as a call. Stores pair up at the end of a block, and only the ones made
    in it, so a slot a later call reuses isn't paired with what an earlier
    call left there. A call, or a store, that two paths reach with the same
    values counts once."""
    d, text = code.d, code.text
    lo, hi = code._text_span()
    want = {k.encode() for k in wanted}
    sites = []
    for m in pecode.LEA.finditer(d, lo, hi):
        rva = code._text_rva(m.end()) + struct.unpack("<i", m.group(1))[0]
        if rva in code.rdata and (run := KEY_BYTES.match(d, code.roff(rva))):
            s = run.group()[:KEY_MAX]
            # The key, or a namespace and the key: "FamilyCenter.FAMILY_CENTER_...".
            if any(s[j:j + n] in want for j in (0, s.find(b".") + 1) for n in range(2, len(s) - j + 1)):
                sites.append(code._text_rva(m.start()))
    funcs = code.functions()
    starts = [f[0] for f in funcs]
    by_func = collections.defaultdict(list)
    for s in sites:
        i = bisect.bisect_right(starts, s) - 1
        if i >= 0 and funcs[i][0] <= s < funcs[i][1]:
            by_func[funcs[i]].append(s)
        elif 0 <= i < len(funcs) - 1:
            # A leaf function has no unwind entry. It lies between two that have one.
            by_func[(funcs[i][1], funcs[i + 1][0])].append(s)
    lite = Cs(CS_ARCH_X86, CS_MODE_64)
    full = Cs(CS_ARCH_X86, CS_MODE_64)
    full.detail = True
    before, after = ARGS_WINDOW
    out = []
    for (a, b), ss in by_func.items():
        off = a - text.va + text.raw
        targets, back, switches, known, bounds = _jumps(code, lite, off, a, b)
        windows = []
        for s in sorted(ss):
            w0 = bounds[max(bisect.bisect_left(bounds, s - before), 0)] if bounds else s
            w1 = min(s + after, b)
            if windows and w0 <= windows[-1][1]:
                windows[-1][1] = max(windows[-1][1], w1)
            else:
                windows.append([w0, w1])
        found = []
        for w0, w1 in windows:
            flow, falls, jumps = _Args(code, a, b), False, collections.defaultdict(list)
            for ins in full.disasm(d[off + w0 - a:off + w1 - a], w0):
                if ins.address in targets:
                    found += flow.flush()
                    came = jumps.pop(ins.address, [])
                    if not falls and known and ins.address not in back and len(came) == targets[ins.address]:
                        flow = _Args.agreed(came)
                for to in switches.get(ins.address) or ():
                    if to > ins.address:
                        jumps[to].append(flow.copy())
                if (at := _jump(ins, a, b)) is not None:
                    found += _follow(flow.copy(), full, d, off, a, b, at)
                    if at > ins.address:
                        jumps[at].append(flow.copy())
                found += flow.step(ins)
                falls = ins.mnemonic not in ("jmp", "ret", "ud2", "int3")
            found += flow.flush()
        for _, kp, kn, tp, tn in set(found):
            k, t = _str(code, kp, kn), _str(code, tp, tn)
            if k is not None and KEY.fullmatch(k):
                k = k.rsplit(".", 1)[-1]
            if k in wanted and t is not None:
                out.append((k, t))
    return out


def _jump(ins, a, b):
    """Where ins jumps to, if it is a jump to an address in [a, b)."""
    if ins.mnemonic[0] == "j" and ins.operands[0].type == x86.X86_OP_IMM and a <= ins.operands[0].imm < b:
        return ins.operands[0].imm
    return None


def _jumps(code, lite, off, a, b):
    """The jumps within the function [a, b): {target: how many jumps reach
    it}, the targets of backward jumps, {address of a switch's jmp: its
    targets}, whether every jump that stays in the function is known, and
    the address of each instruction. Not every jump is known if an indirect
    jmp isn't a switch's, or the code stops decoding before b. A switch's
    table is read while its entries land in [a, b)."""
    targets, back, switches = collections.Counter(), set(), {}
    seen, known, end = [], True, a
    for ins in lite.disasm_lite(code.d[off:off + (b - a)], a):
        addr, size, mn, ops = ins
        end = addr + size
        to = []
        if mn[0] == "j" and ops.startswith("0x"):
            to = [int(ops, 16)]
        elif mn == "jmp" and "rip" not in ops:
            to = switches[addr] = _switch(code, seen[-8:], ops, a, b)
            if to is None:
                known, to = False, []
        for t in to:
            targets[t] += 1
            if t <= addr:
                back.add(t)
        seen.append(ins)
    return targets, back, switches, known and end >= b - 16, [ins[0] for ins in seen]


def _switch(code, seen, reg, a, b):
    """The targets of `jmp reg` if the instructions before it (`seen`, from
    disasm_lite) load a switch's table and entry into the registers it adds
    up, with nothing else writing them in between; None if they don't."""

    def dst(i):
        return peflow.R64.get(n := seen[i][3].split(",")[0], n)

    def writer(i, r):
        for j in range(i - 1, -1, -1):
            mn = seen[j][2]
            if mn.startswith(HIDDEN_WRITES):
                return None
            if mn not in ("cmp", "test", "push") and mn[0] != "j" and dst(j) == r:
                return j
        return None

    if (j := writer(len(seen), reg)) is None or seen[j][2] != "add":
        return None
    other = seen[j][3].split(", ")[-1]
    for e, t in ((reg, other), (other, reg)):
        k, l = writer(j, e), writer(j, t)
        if k is None or l is None or l > k:
            continue
        m = SWITCH_ENTRY.fullmatch(seen[k][3]) if seen[k][2] == "movsxd" else None
        n = SWITCH_TABLE.fullmatch(seen[l][3]) if seen[l][2] == "lea" else None
        if not (m and n and m[2] == t):
            continue
        at = seen[l][0] + seen[l][1] + int(n[3], 0) * (1 if n[2] == "+" else -1)
        if at in code.rdata:
            o = code.roff(at)
        elif at in code.text:
            o = at - code.text.va + code.text.raw
        else:
            return None
        to = []
        for i in range(min(SWITCH_MAX, (len(code.d) - o) // 4)):
            if not a <= (x := at + struct.unpack_from("<i", code.d, o + 4 * i)[0]) < b:
                break
            to.append(x)
        return to or None
    return None


def _path(full, d, off, a, b, at):
    """The instructions on a path through the code from `at`: through the
    jmps within [a, b) and past the conditional jumps, up to a return or
    another jmp, TAIL instructions at most."""
    n = 0
    while True:
        # Capstone reads all it's given at once, so give it no more than the path can use.
        size = min(b - at, 16 * (TAIL + 2 - n))
        for ins in full.disasm(d[off + at - a:off + at - a + size], at):
            n += 1
            if ins.mnemonic == "jmp" and (to := _jump(ins, a, b)) is not None and n <= TAIL:
                at = to
                break
            yield ins
            if n > TAIL or ins.mnemonic in ("ret", "jmp"):
                return
        else:
            return


def _follow(flow, full, d, off, a, b, at):
    """Step flow along _path() from `at`."""
    found = []
    for ins in _path(full, d, off, a, b, at):
        found += flow.step(ins)
    return found + flow.flush()


def _str(code, rva, n):
    if not 0 < n < 8192:
        return None
    o = code.roff(rva)
    try:
        s = code.d[o:o + n].decode()
    except UnicodeDecodeError:
        return None
    return None if "\0" in s else s


class _Args:
    """Known values in one window: registers and memory slots ([base+disp])
    holding an .rdata address ("ptr", rva) or a constant ("imm", n), and the
    slots stored since the block began."""

    def __init__(self, code, a, b):
        # [a, b) is the function: a jmp out of it is a tail call.
        self.code, self.a, self.b = code, a, b
        self.args, self.stack, self.volatile = peflow.SYSV if code.sysv else peflow.WIN
        # fresh: {slot: address of the store} for the slots stored since the block began.
        self.regs, self.mem, self.fresh = {}, {}, {}
        # Pairs a register write ended, for step() to return.
        self.pending = []

    def forget(self):
        self.regs.clear()
        self.mem.clear()
        self.fresh.clear()

    def copy(self):
        c = _Args(self.code, self.a, self.b)
        c.regs, c.mem, c.fresh = dict(self.regs), dict(self.mem), dict(self.fresh)
        return c

    @staticmethod
    def agreed(flows):
        """What every one of flows knows alike, with no stores made yet."""
        c = flows[0].copy()
        c.fresh.clear()
        for f in flows[1:]:
            c.regs = {r: v for r, v in c.regs.items() if v is not None and f.regs.get(r) == v}
            c.mem = {k: v for k, v in c.mem.items() if v is not None and f.mem.get(k) == v}
        return c

    def _shift(self, n):
        """rsp went down by n bytes: the slot at [rsp+x] is now [rsp+x+n]."""
        for d in (self.mem, self.fresh):
            moved = {(b, x + n): d.pop((b, x)) for b, x in [k for k in d if k[0] == "rsp"]}
            d.update((k, v) for k, v in moved.items() if k[1] >= 0)

    def _drop_mem(self, keep):
        for k in [k for k in self.mem if not keep(k)]:
            del self.mem[k]
            self.fresh.pop(k, None)

    def _drop(self, reg):
        self.regs.pop(reg, None)
        if any(k[0] == reg for k in self.fresh):
            # The stores through reg are done: it now points somewhere else.
            self.pending += self._pairs(reg)
        self._drop_mem(lambda k: k[0] != reg)

    def _str(self, base, disp):
        if (base, disp) not in self.fresh or (base, disp + 8) not in self.fresh:
            return None
        p, n = self.mem[(base, disp)], self.mem[(base, disp + 8)]
        return (p[1], n[1]) if p and p[0] == "ptr" and n and n[0] == "imm" else None

    def _pairs(self, only=None):
        """[(site, key rva, key length, text rva, text length)] for each &str
        stored in this block (through register `only`, if given) and the
        nearest &str stored 0x10 to 0x20 bytes after it on the same base. The
        site is the address of the store of the key's pointer."""
        found = []
        for (base, x), at in self.fresh.items():
            if (only is None or base == only) and (k := self._str(base, x)):
                t = next((t for gap in (0x10, 0x18, 0x20) if (t := self._str(base, x + gap))), None)
                if t:
                    found.append((at,) + k + t)
        return found

    def flush(self):
        """The pairs of the block's stores; then the block ends."""
        found, self.pending = self.pending + self._pairs(), []
        self.fresh.clear()
        return found

    def step(self, ins):
        found = list(self._step(ins))
        found, self.pending = self.pending + found, []
        return found

    def _step(self, ins):
        """[(site, key rva, key length, text rva, text length)] for what ins
        completes: a call that passes a pointer, a constant, a pointer and a
        constant as consecutive arguments (its site is the call), and the
        block's stores if ins ends it."""
        regs, mem, mn, ops = self.regs, self.mem, ins.mnemonic, ins.operands

        def rn(r):
            n = ins.reg_name(r)
            return peflow.R64.get(n, n)

        o0 = ops[0] if ops else None
        o1 = ops[1] if len(ops) > 1 else None
        if mn == "lea" and o1.mem.base == x86.X86_REG_RIP:
            self._drop(rn(o0.reg))
            t = ins.address + ins.size + o1.mem.disp
            regs[rn(o0.reg)] = ("ptr", t) if t in self.code.rdata else None
            return ()
        if mn in ("mov", "movabs") and o0.type == x86.X86_OP_REG and o0.size in (4, 8):
            r = rn(o0.reg)
            if o1.type == x86.X86_OP_IMM:
                v = ("imm", o1.imm & 0xFFFFFFFFFFFFFFFF)
            elif o1.type == x86.X86_OP_REG and o0.size == 8:
                v = regs.get(rn(o1.reg))
            elif o1.type == x86.X86_OP_MEM and o0.size == 8 and o1.mem.index == 0 and o1.mem.base != x86.X86_REG_RIP:
                v = mem.get((rn(o1.mem.base), o1.mem.disp))
            else:
                v = None
            self._drop(r)
            regs[r] = v
            return ()
        if (mn == "mov" and o0.type == x86.X86_OP_MEM and o0.size == 8 and o0.mem.index == 0
                and o0.mem.base not in (0, x86.X86_REG_RIP)):
            base, disp = rn(o0.mem.base), o0.mem.disp
            self._drop_mem(lambda k: k[0] != base or not disp - 8 < k[1] < disp + 8)
            mem[(base, disp)] = ("imm", o1.imm & 0xFFFFFFFFFFFFFFFF) if o1.type == x86.X86_OP_IMM else regs.get(rn(o1.reg))
            self.fresh[(base, disp)] = ins.address
            return ()
        # A System V call's stack arguments are pushed, and a constant is loaded with push and pop.
        if mn == "push":
            v = (("imm", o0.imm & 0xFFFFFFFFFFFFFFFF) if o0.type == x86.X86_OP_IMM
                 else regs.get(rn(o0.reg)) if o0.type == x86.X86_OP_REG else None)
            self._shift(8)
            if v is not None:
                mem[("rsp", 0)] = v
            return ()
        if mn == "pop" and o0.type == x86.X86_OP_REG:
            v = mem.get(("rsp", 0))
            self._shift(-8)
            self._drop(rn(o0.reg))
            regs[rn(o0.reg)] = v
            return ()
        if mn in ("add", "sub") and o0.type == x86.X86_OP_REG and rn(o0.reg) == "rsp" and o1.type == x86.X86_OP_IMM:
            self._shift(o1.imm if mn == "sub" else -o1.imm)
            return ()
        if mn == "call" or (mn == "jmp" and o0.type == x86.X86_OP_IMM and not self.a <= o0.imm < self.b):
            vals = [regs.get(r) for r in self.args] + [mem.get(("rsp", self.stack + 8 * j)) for j in range(STACK_ARGS)]
            found = [(ins.address,) + tuple(v[1] for v in vals[i:i + 4]) for i in range(1, len(vals) - 3)
                     if [v and v[0] for v in vals[i:i + 4]] == ["ptr", "imm", "ptr", "imm"]]
            found += self.flush()
            if mn == "jmp":
                self.forget()
            else:
                # The callee may write any memory whose address it can reach.
                mem.clear()
                for r in self.volatile:
                    regs.pop(r, None)
            return found
        if mn in ("ret", "jmp", "ud2", "int3"):
            found = self.flush()
            self.forget()
            return found
        for w in ins.regs_access()[1]:
            self._drop(rn(w))
        for o in _stores(ins):
            if o.mem.base not in (0, x86.X86_REG_RIP):
                base, lo, hi = rn(o.mem.base), o.mem.disp - 8, o.mem.disp + o.size
                self._drop_mem(lambda k: k[0] != base or not (o.mem.index or lo < k[1] < hi))
        return ()
