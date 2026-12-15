"""Readers for the shapes rustc leaves in an x64 PE: what the code points at.

Everything here is found from the code or from tables of pointers, never by
searching the bytes for text. Rust packs its string literals back to back
with no separators, so only a pointer and a length give a literal's extent.
"""

import bisect
import re
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

import pe

_LITE = Cs(CS_ARCH_X86, CS_MODE_64)

# lea r64, [rip+disp32]
LEA = re.compile(rb"(?s)[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](.{4})")
# movups xmm, [rip+x]: 16 bytes of a literal the code copies inline.
LOAD16 = re.compile(rb"(?s)\x0f\x10[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](.{4})")
# After a lea into rcx, rdx or r8 (keyed by REX and modrm): the load of the next argument register.
ARG_LEN = {
    (0x48, 0x0D): re.compile(rb"(?s)\xba(.{4})|\x6a(.)\x5a"),              # rcx; edx
    (0x48, 0x15): re.compile(rb"(?s)\x41\xb8(.{4})|\x6a(.)\x41\x58"),      # rdx; r8d
    (0x4C, 0x05): re.compile(rb"(?s)\x41\xb9(.{4})|\x6a(.)\x41\x59"),      # r8; r9d
}
# The same for the System V ABI (Linux and macOS): rdi, rsi, rdx, rcx, r8, r9.
SYSV_ARG_LEN = {
    (0x48, 0x3D): re.compile(rb"(?s)\xbe(.{4})|\x6a(.)\x5e"),              # rdi; esi
    (0x48, 0x35): ARG_LEN[(0x48, 0x0D)],                                   # rsi; edx
    (0x48, 0x15): re.compile(rb"(?s)\xb9(.{4})|\x6a(.)\x59"),              # rdx; ecx
    (0x48, 0x0D): ARG_LEN[(0x48, 0x15)],                                   # rcx; r8d
    (0x4C, 0x05): ARG_LEN[(0x4C, 0x05)],                                   # r8; r9d
}
PRINTABLE = re.compile(rb"[ -~]*")
# A &str lookup: lea lens; mov r, [lens+i*8]; lea rel; movsxd r, [rel+i*4]
STR_LUT = re.compile(rb"(?s)\x48\x8d[\x05\x0d\x15\x1d\x35\x3d](.{4})[\x48\x49\x4c]\x8b.[\xc0-\xff]"
                     rb"\x48\x8d[\x05\x0d\x15\x1d\x35\x3d](.{4})[\x48\x49\x4c]\x63.[\x80-\xbf]")
# The same with u8 lengths, as 2.0.3's rustc compiles it: movzx r, byte [lens+i] for the second
STR_LUT8 = re.compile(rb"(?s)\x48\x8d[\x05\x0d\x15\x1d\x35\x3d](.{4})[\x40-\x4f]?\x0f\xb6[\x04\x0c\x14\x1c\x2c\x34\x3c]"
                      rb"[\x00-\x3f]\x48\x8d[\x05\x0d\x15\x1d\x35\x3d](.{4})[\x48\x49\x4c]\x63.[\x80-\xbf]")
# The same with the names' absolute addresses: mov r, [ptrs+i*8] for the last
PTR_LUT = re.compile(rb"(?s)\x48\x8d[\x05\x0d\x15\x1d\x35\x3d](.{4})[\x40-\x4f]?\x0f\xb6[\x04\x0c\x14\x1c\x2c\x34\x3c]"
                     rb"[\x00-\x3f]\x48\x8d[\x05\x0d\x15\x1d\x35\x3d](.{4})[\x48\x49\x4c]\x8b.[\xc0-\xff]")


def _modrm_mem(d, o, bare=False):
    """(base, disp, end) of a [base+disp8/disp32] operand at o (the modrm byte),
    and of a [base] operand too if bare, or None."""
    modrm = d[o]
    mod, rm = modrm >> 6, modrm & 7
    if mod not in ((0, 1, 2) if bare else (1, 2)) or (mod == 0 and rm == 5):  # [rip+disp32]
        return None
    p = o + 1
    base = rm
    if rm == 4:
        sib = d[p]
        if (sib >> 3) & 7 != 4:  # an index register: not a plain base+disp
            return None
        base = sib & 7
        if mod == 0 and base == 5:  # [disp32], with no base
            return None
        p += 1
    if mod == 0:
        return base, 0, p
    if mod == 1:
        return base, struct.unpack_from("<b", d, p)[0], p + 1
    return base, struct.unpack_from("<i", d, p)[0], p + 4


# mov [base+disp], r64 and mov qword [base+disp], imm32
STORE = re.compile(rb"(?s)[\x48-\x4f]\x89")
STORE_IMM = re.compile(rb"(?s)[\x48\x49]\xc7")


def _straight(d, a, b):
    """Whether the code from a runs into an instruction at b with no jump,
    call or return before it: a length loaded there is on the path of the
    lea that ends at a, and its register still holds it."""
    for _, size, mnemonic, _ in _LITE.disasm_lite(d[a:b], 0):
        if mnemonic in ("jmp", "call", "ret"):
            return False
        a += size
    return a == b


def _stored_len(d, lea, end):
    """The length stored next to the pointer a lea at `lea` loads, if the code
    stores the pointer to [base+disp] and an imm32 to [base+disp+8] within a
    few instructions."""
    rex, reg = d[lea], (d[lea + 2] >> 3) & 7
    reg |= 8 if rex & 4 else 0
    s = STORE.search(d, end, end + 12)
    if not s:
        return None
    srex = d[s.start()]
    if ((d[s.end()] >> 3) & 7 | (8 if srex & 4 else 0)) != reg:
        return None
    mem = _modrm_mem(d, s.end())
    if mem is None:
        return None
    base = mem[0] | (8 if srex & 1 else 0)
    for w in STORE_IMM.finditer(d, max(lea - 24, 0), mem[2] + 24):
        if (d[w.end()] >> 3) & 7:
            continue
        im = _modrm_mem(d, w.end())
        if im and (im[0] | (8 if d[w.start()] & 1 else 0)) == base and im[1] == mem[1] + 8:
            return struct.unpack_from("<i", d, im[2])[0]
    return None


class Code:
    arch = "x64"

    def __init__(self, img):
        self.img = img
        self.d = img.data
        self.text = img.section(".text")
        self.rdata = img.section(".rdata")
        self.sysv = getattr(img, "abi", "win") == "sysv"
        self._leas = None

    def roff(self, rva):
        return rva - self.rdata.va + self.rdata.raw

    def _text_span(self):
        t = self.text
        return t.raw, t.raw + min(t.vsize, t.rsize)

    def _text_rva(self, off):
        return off - self.text.raw + self.text.va

    def functions(self):
        """(start, end) rvas of every function in .pdata, sorted."""
        if not hasattr(self.img, "dirs"):
            return self.img.functions()
        rva, size = self.img.dirs[3]
        o = self.img.off(rva)
        return sorted(struct.unpack_from("<II", self.d, o + 12 * i)[:2] for i in range(size // 12))

    def lea_sites(self):
        """{.rdata rva: [rva of each lea in .text that loads it]}."""
        out = {}
        lo, hi = self._text_span()
        for m in LEA.finditer(self.d, lo, hi):
            rva = self._text_rva(m.end()) + struct.unpack("<i", m.group(1))[0]
            if rva in self.rdata:
                out.setdefault(rva, []).append(self._text_rva(m.start()))
        return out

    def leas(self):
        """Every .rdata address a lea in .text loads."""
        if self._leas is None:
            out = set()
            lo, hi = self._text_span()
            for m in LEA.finditer(self.d, lo, hi):
                rva = self._text_rva(m.end()) + struct.unpack("<i", m.group(1))[0]
                if rva in self.rdata:
                    out.add(rva)
            self._leas = out
        return self._leas

    def inline_loads(self):
        """Every .rdata address a movups in .text loads."""
        lo, hi = self._text_span()
        at = (self._text_rva(m.end()) + struct.unpack("<i", m.group(1))[0] for m in LOAD16.finditer(self.d, lo, hi))
        return {rva for rva in at if rva in self.rdata}

    def arg_strs(self):
        """&str literals the code builds as (pointer, length): a lea of the
        pointer, then either the length in the next argument register
        (rcx/rdx, rdx/r8, r8/r9; rdi/rsi and on under System V) before any
        jump, call or return, or the pointer stored to memory with the
        length stored 8 bytes after it. A match arm that loads only the
        pointer jumps to code it shares with the others, and the length
        after the jump is the next arm's."""
        out = set()
        lo, hi = self._text_span()
        d = self.d
        for m in LEA.finditer(d, lo, hi):
            rva = self._text_rva(m.end()) + struct.unpack("<i", m.group(1))[0]
            if rva not in self.rdata:
                continue
            n = None
            pat = (SYSV_ARG_LEN if self.sysv else ARG_LEN).get((d[m.start()], d[m.start() + 2]))
            if pat is not None:
                w = pat.search(d, m.end(), m.end() + 16)
                if w and _straight(d, m.end(), w.start()):
                    n = struct.unpack("<I", w.group(1))[0] if w.group(1) is not None else w.group(2)[0]
            if n is None:
                n = _stored_len(d, m.start(), m.end())
            if n is None or not 0 < n < 4096:
                continue
            o = self.roff(rva)
            try:
                out.add(d[o:o + n].decode())
            except UnicodeDecodeError:
                pass
        return out

    def fmt_templates(self):
        """format_args! templates the code loads, with each plain argument as {}.

        A template is a byte string: 1 to 0x7f is a literal of that length,
        0xc0 an argument with default options and 0 the end. Templates with
        any other byte (arguments with options) are skipped."""
        d = self.d
        out = set()
        # Where the walk from an offset ends, kept per offset: 0 not at a 0,
        # 1 at a 0, 2 at a 0 after an argument. The string pool is runs of
        # printable bytes that many loads walk through to the same end.
        memo = {}
        for rva in self.leas():
            o = self.roff(rva)
            path = []
            while o not in memo:
                b = d[o]
                if b == 0:
                    memo[o] = 1
                elif b < 0x80 and PRINTABLE.fullmatch(d, o + 1, o + 1 + b):
                    path.append((o, 0))
                    o += 1 + b
                    continue
                elif b == 0xC0:
                    path.append((o, 1))
                    o += 1
                    continue
                else:
                    memo[o] = 0
            res = memo[o]
            for p, arg in reversed(path):
                res = res and (2 if arg else res)
                memo[p] = res
            if memo[self.roff(rva)] != 2:
                continue
            o = self.roff(rva)
            parts, args = [], 0
            while True:
                b = d[o]
                if b == 0:
                    break
                if b < 0x80:
                    s = d[o + 1:o + 1 + b]
                    if not all(32 <= c < 127 for c in s):
                        args = 0
                        break
                    parts.append(s.decode())
                    o += 1 + b
                elif b == 0xC0:
                    parts.append("{}")
                    args += 1
                    o += 1
                else:
                    args = 0
                    break
            if args:
                out.add("".join(parts))
        return out

    def str_luts(self):
        """Enum-to-&str functions compiled to two tables: lengths (u64, or u8
        from 2.0.3's rustc) right before relative offsets (i32). Returns
        {table rva: [names]}."""
        found = {}
        lo, hi = self._text_span()
        for rx in (STR_LUT, STR_LUT8):
            for m in rx.finditer(self.d, lo, hi):
                lens = self._text_rva(m.end(1)) + struct.unpack("<i", m.group(1))[0]
                rel = self._text_rva(m.end(2)) + struct.unpack("<i", m.group(2))[0]
                names = self.lut(lens, rel)
                if names is not None:
                    found[rel] = names
        return found

    def lut(self, lens, rel):
        """The names of an enum-to-&str table pair, or None if lens and rel
        aren't one. The lengths are u64s, or u8s zero-padded to the offsets'
        alignment."""
        gap = rel - lens
        if not 1 < gap < 8 * 5000 or lens not in self.rdata or rel not in self.rdata:
            return None
        if gap % 8 == 0 and gap >= 16:
            names = self._lut(lens, rel, gap // 8, 8)
            if names is not None:
                return names
        if gap < 4096 + 8:
            b = self.d[self.roff(lens):self.roff(lens) + gap]
            n = len(b.rstrip(b"\0"))
            if 1 < n and gap - n < 8 and 0 not in b[:n]:
                return self._lut(lens, rel, n, 1)
        return None

    def _lut(self, lens, rel, n, width):
        d = self.d
        names = []
        for i in range(n):
            if width == 8:
                ln = struct.unpack_from("<Q", d, self.roff(lens) + 8 * i)[0]
            else:
                ln = d[self.roff(lens) + i]
            at = rel + struct.unpack_from("<i", d, self.roff(rel) + 4 * i)[0]
            if not 0 < ln < 256 or at not in self.rdata:
                return None
            try:
                names.append(d[self.roff(at):self.roff(at) + ln].decode())
            except UnicodeDecodeError:
                return None
        return names

    def ptr_luts(self):
        """Enum-to-&str functions compiled to a table of u8 lengths and one of
        addresses (u64), apart from each other. Neither says where it ends, so
        the names stop at the next address the code loads after either table,
        or at the first entry that isn't text. Returns {addresses rva: [names]}."""
        found = {}
        lo, hi = self._text_span()
        loaded = sorted(self.leas())

        def room(rva):
            i = bisect.bisect_right(loaded, rva)
            return loaded[i] - rva if i < len(loaded) else 256

        for m in PTR_LUT.finditer(self.d, lo, hi):
            lens = self._text_rva(m.end(1)) + struct.unpack("<i", m.group(1))[0]
            ptrs = self._text_rva(m.end(2)) + struct.unpack("<i", m.group(2))[0]
            if lens not in self.rdata or ptrs not in self.rdata:
                continue
            names = []
            for i in range(min(room(lens), room(ptrs) // 8)):
                name = self.str_at(self.qword(self.roff(ptrs) + 8 * i), self.d[self.roff(lens) + i])
                if name is None:
                    break
                names.append(name)
            if names:
                found[ptrs] = names
        return found

    # Pointer tables in .rdata

    def str_at(self, va, n, rx=None):
        """The n bytes at absolute address va in .rdata, if they decode (and match rx)."""
        rva = va - self.img.base
        if not 0 < n < 4096 or rva not in self.rdata:
            return None
        b = self.d[self.roff(rva):self.roff(rva) + n]
        if rx is not None and not rx.fullmatch(b):
            return None
        try:
            return b.decode()
        except UnicodeDecodeError:
            return None

    def qword(self, off):
        return struct.unpack_from("<Q", self.d, off)[0]

    def find_qwords(self, *values):
        """File offsets in .rdata, 8-aligned, where the given qwords sit in a row."""
        pat = re.compile(re.escape(struct.pack(f"<{len(values)}Q", *values)))
        return [m.start() for lo, hi in pe.spans(self.rdata) for m in pat.finditer(self.d, lo, hi)
                if (m.start() - lo) % 8 == 0]

    def literal_vas(self, lit):
        """Absolute addresses of every copy of the bytes `lit` in .rdata."""
        pat = re.compile(re.escape(lit))
        return [self.img.base + self.rva_of(m.start()) for lo, hi in pe.spans(self.rdata)
                for m in pat.finditer(self.d, lo, hi)]

    def rva_of(self, off):
        return off - self.rdata.raw + self.rdata.va


def slices(code, rx=None):
    """{file offset: str} for every &str stored in .rdata whose text matches rx."""
    d, r, base = code.d, code.rdata, code.img.base
    out = {}
    for lo, hi in pe.spans(r):
        for m in pe.slice_re(code.img).finditer(d, lo, hi):
            if (m.start() - lo) % 8:
                continue
            s = code.str_at(struct.unpack_from("<Q", d, m.start())[0], m.group(2)[0], rx)
            if s is not None:
                out[m.start()] = s
    return out
