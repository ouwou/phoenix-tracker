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
TAIL = 16


def xxh64(b):
    return xxhash.xxh64_intdigest(b)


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
      and length, a word, then a zeroed word) and passes the record's address
      with the key and its hash. A call's record is the last one stored
      before the hash and after the previous call's.
    - a static {&str key, &str text, u64 hash}.
    For a key neither gives a text, two more are read:
    - a static {&str key, &str text} whose text follows the key's bytes, or
      that is next to another such pair 32 bytes away, in an array. The field
      before the key isn't a key: a struct of several keys and an icon name
      isn't a message.
    - a call that passes the key and its length, then the text and its
      length, or code that stores both &str 0x10 to 0x20 bytes apart
      (_call_texts()).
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
            hashed[key].append(text)

    def plausible(k, t):
        if not (CAPS_KEY.fullmatch(k) and WORDS.fullmatch(t)) or t.rsplit(".", 1)[-1] in keys:
            return False
        return "_" in k or re.sub(r"[^a-z0-9]", "", t.lower()) == k.lower()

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
              and (code.qword(o) + code.qword(o + 8) == code.qword(o + 16) or pair(o - 32) or pair(o + 32))):
            unhashed[k].append(t)
    for k, t in _call_texts(code, {k for k in keys if k not in hashed}):
        if plausible(k, t):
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


def _call_texts(code, wanted):
    """(key, text) for each call that passes a key in `wanted` and its length,
    then a text and its length, in consecutive arguments, and for each block
    that stores the key's &str and the text's 0x10 to 0x20 bytes apart. The
    code is read ARGS_WINDOW around each lea of a wanted key, from the start
    of its function (or of the gap between two, for a leaf function) so
    decoding starts on an instruction boundary.

    Known values hold along the path the code is read in: through a jump
    target the code falls into, and into the block a jump within the
    function goes to, up to that block's next jump or return (TAIL
    instructions at most). A switch's arms load the arguments and share the
    call, or the stores after it. A jump to another function counts as a
    call. Stores pair up at the end of a block, and only the ones made in
    it, so a slot a later call reuses isn't paired with what an earlier
    call left there."""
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
        bounds, targets = [], set()
        for addr, _, mn, ops in lite.disasm_lite(d[off:off + (b - a)], a):
            bounds.append(addr)
            if mn[0] == "j" and ops.startswith("0x"):
                targets.add(int(ops, 16))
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
            flow = _Args(code)
            for ins in full.disasm(d[off + w0 - a:off + w1 - a], w0):
                if ins.address in targets:
                    found += flow.flush()
                jump = ins.mnemonic == "jmp" and ins.operands[0].type == x86.X86_OP_IMM
                if jump and a <= ins.operands[0].imm < b:
                    tail = flow.copy()
                    for i, ins2 in enumerate(full.disasm(d[off + ins.operands[0].imm - a:off + b - a],
                                                         ins.operands[0].imm)):
                        found += tail.step(ins2)
                        if i == TAIL or ins2.mnemonic == "ret" or ins2.mnemonic[0] == "j":
                            break
                    found += tail.flush()
                    # The tail has this block's stores.
                    flow.fresh.clear()
                found += flow.step(ins)
            found += flow.flush()
        for kp, kn, tp, tn in found:
            k, t = _str(code, kp, kn), _str(code, tp, tn)
            if k is not None and KEY.fullmatch(k):
                k = k.rsplit(".", 1)[-1]
            if k in wanted and t is not None:
                out.append((k, t))
    return out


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

    def __init__(self, code):
        self.code = code
        self.args, self.stack, self.volatile = peflow.SYSV if code.sysv else peflow.WIN
        self.regs, self.mem, self.fresh, self.push = {}, {}, set(), None

    def forget(self):
        self.regs.clear()
        self.mem.clear()
        self.fresh.clear()
        self.push = None

    def copy(self):
        c = _Args(self.code)
        c.regs, c.mem, c.fresh, c.push = dict(self.regs), dict(self.mem), set(self.fresh), self.push
        return c

    def _drop_mem(self, keep):
        for k in [k for k in self.mem if not keep(k)]:
            del self.mem[k]
            self.fresh.discard(k)

    def _drop(self, reg):
        self.regs.pop(reg, None)
        self._drop_mem(lambda k: k[0] != reg)

    def _str(self, base, disp):
        if (base, disp) not in self.fresh or (base, disp + 8) not in self.fresh:
            return None
        p, n = self.mem[(base, disp)], self.mem[(base, disp + 8)]
        return (p[1], n[1]) if p and p[0] == "ptr" and n and n[0] == "imm" else None

    def flush(self):
        """[(key rva, key length, text rva, text length)] for each &str stored
        in this block and the nearest &str stored 0x10 to 0x20 bytes after it
        on the same base; then the block ends."""
        found = []
        for base, x in self.fresh:
            if k := self._str(base, x):
                t = next((t for gap in (0x10, 0x18, 0x20) if (t := self._str(base, x + gap))), None)
                if t:
                    found.append(k + t)
        self.fresh.clear()
        return found

    def step(self, ins):
        """[(key rva, key length, text rva, text length)] for what ins
        completes: a call that passes a pointer, a constant, a pointer and a
        constant as consecutive arguments, and the block's stores if ins ends
        it."""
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
        if mn == "mov" and o0.type == x86.X86_OP_REG and o0.size in (4, 8):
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
            self.fresh.add((base, disp))
            return ()
        if mn == "push" and o0.type == x86.X86_OP_IMM:
            self.push = ("imm", o0.imm)
            return ()
        if mn == "pop" and self.push is not None:
            self._drop(rn(o0.reg))
            regs[rn(o0.reg)], self.push = self.push, None
            return ()
        if mn == "call" or (mn == "jmp" and o0.type == x86.X86_OP_IMM):
            vals = [regs.get(r) for r in self.args] + [mem.get(("rsp", self.stack))]
            found = [tuple(v[1] for v in vals[i:i + 4]) for i in range(1, len(self.args) - 2)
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
        for o in ops:
            if o.type == x86.X86_OP_MEM and o.access & CS_AC_WRITE and o.mem.base not in (0, x86.X86_REG_RIP):
                base, lo, hi = rn(o.mem.base), o.mem.disp - 8, o.mem.disp + o.size
                self._drop_mem(lambda k: k[0] != base or not (o.mem.index or lo < k[1] < hi))
        return ()
