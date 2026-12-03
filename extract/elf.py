"""A small ELF reader (32- and 64-bit, little-endian): sections, dynamic
symbols and relative relocations, including Android's packed APS2 format.
It only reads bytes; nothing in the file is executed."""

import struct

SHT_NOBITS = 8
SHT_RELA = 4
SHT_REL = 9
SHT_DYNSYM = 11
SHT_RELR = 19
SHT_ANDROID_REL = 0x60000001
SHT_ANDROID_RELA = 0x60000002

# e_machine -> (Android ABI, R_<arch>_RELATIVE)
MACHINES = {
    183: ("arm64-v8a", 1027),
    62: ("x86_64", 8),
    40: ("armeabi-v7a", 23),
    3: ("x86", 8),
}


class Section:
    def __init__(self, name, type_, addr, offset, size, link):
        self.name, self.type, self.addr = name, type_, addr
        self.offset, self.size, self.link = offset, size, link

    def contains(self, va):
        return self.addr <= va < self.addr + self.size


class Elf:
    def __init__(self, data):
        if data[:4] != b"\x7fELF" or data[5] != 1:
            raise ValueError("not a little-endian ELF file")
        self.data = data
        self.is64 = data[4] == 2
        self.word = 8 if self.is64 else 4
        self.wfmt = "<Q" if self.is64 else "<I"
        (self.machine,) = struct.unpack_from("<H", data, 0x12)
        if self.is64:
            (shoff,) = struct.unpack_from("<Q", data, 0x28)
            shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
            shfmt = "<IIQQQQIIQQ"
        else:
            (shoff,) = struct.unpack_from("<I", data, 0x20)
            shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x2E)
            shfmt = "<IIIIIIIIII"
        raw = []
        for i in range(shnum):
            name, type_, _fl, addr, offset, size, link, _info, _al, _es = \
                struct.unpack_from(shfmt, data, shoff + i * shentsize)
            raw.append((name, type_, addr, offset, size, link))
        stroff = raw[shstrndx][3]
        self.sections = []
        for name, type_, addr, offset, size, link in raw:
            e = data.index(b"\0", stroff + name)
            n = data[stroff + name:e].decode("ascii", "replace")
            self.sections.append(Section(n, type_, addr, offset, size, link))
        self._relative = None

    @property
    def abi(self):
        return MACHINES.get(self.machine, (f"machine-{self.machine}", None))[0]

    def section(self, name):
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def bytes_of(self, name):
        s = self.section(name)
        if s is None or s.type == SHT_NOBITS:
            return b""
        return self.data[s.offset:s.offset + s.size]

    def va_to_offset(self, va):
        for s in self.sections:
            if s.type != SHT_NOBITS and s.addr and s.contains(va):
                return s.offset + (va - s.addr)
        return None

    def read(self, va, length):
        o = self.va_to_offset(va)
        if o is None or length < 0 or o + length > len(self.data):
            return None
        return self.data[o:o + length]

    def word_at(self, va):
        o = self.va_to_offset(va)
        if o is None:
            return None
        return struct.unpack_from(self.wfmt, self.data, o)[0]

    def dynamic_symbols(self):
        """(name, kind, defined) for every .dynsym entry."""
        out = []
        for s in self.sections:
            if s.type != SHT_DYNSYM:
                continue
            strsec = self.sections[s.link]
            ent = 24 if self.is64 else 16
            for j in range(1, s.size // ent):
                o = s.offset + j * ent
                if self.is64:
                    name, info, _other, shndx = struct.unpack_from("<IBBH", self.data, o)
                else:
                    name, _v, _sz, info, _other, shndx = struct.unpack_from("<IIIBBH", self.data, o)
                e = self.data.index(b"\0", strsec.offset + name)
                n = self.data[strsec.offset + name:e].decode("utf-8", "replace")
                kind = {0: "notype", 1: "object", 2: "func", 6: "tls", 10: "ifunc"}.get(info & 15, str(info & 15))
                out.append((n, kind, shndx != 0))
        return out

    def symbol(self, wanted):
        """(value, size) of the defined .dynsym entry named `wanted`, or None."""
        for s in self.sections:
            if s.type != SHT_DYNSYM:
                continue
            strsec = self.sections[s.link]
            ent = 24 if self.is64 else 16
            key = wanted.encode() + b"\0"
            for j in range(1, s.size // ent):
                o = s.offset + j * ent
                if self.is64:
                    name, _info, _other, shndx, value, size = struct.unpack_from("<IBBHQQ", self.data, o)
                else:
                    name, value, size, _info, _other, shndx = struct.unpack_from("<IIIBBH", self.data, o)
                p = strsec.offset + name
                if shndx != 0 and self.data[p:p + len(key)] == key:
                    return value, size
        return None

    def pointer_at(self, va):
        """The pointer stored at `va` once the loader has relocated it: the
        target of a relative relocation there, else the word itself."""
        rel = self.relative_relocs()
        return rel[va] if va in rel else self.word_at(va)

    def relative_relocs(self):
        """{place: target} for every R_*_RELATIVE relocation."""
        if self._relative is not None:
            return self._relative
        want = MACHINES.get(self.machine, (None, None))[1]
        tmask = 0xFFFFFFFF if self.is64 else 0xFF
        rel = {}
        for s in self.sections:
            body = self.data[s.offset:s.offset + s.size]
            if s.type in (SHT_RELA, SHT_REL):
                fmt = {(True, SHT_RELA): "<QQq", (False, SHT_RELA): "<IIi",
                       (True, SHT_REL): "<QQ", (False, SHT_REL): "<II"}[(self.is64, s.type)]
                n = struct.calcsize(fmt)
                for ent in struct.iter_unpack(fmt, body[:len(body) // n * n]):
                    if ent[1] & tmask == want:
                        rel[ent[0]] = ent[2] if s.type == SHT_RELA else self.word_at(ent[0])
            elif s.type in (SHT_ANDROID_RELA, SHT_ANDROID_REL):
                for off, info, addend in _aps2(body):
                    if info & tmask == want:
                        rel[off] = addend if s.type == SHT_ANDROID_RELA else self.word_at(off)
            elif s.type == SHT_RELR:
                for off in _relr(body, self.word):
                    rel[off] = self.word_at(off)
        self._relative = rel
        return rel


def _sleb_stream(b, pos):
    while pos < len(b):
        r = s = 0
        while True:
            x = b[pos]
            pos += 1
            r |= (x & 0x7F) << s
            s += 7
            if x < 0x80:
                break
        if x & 0x40:
            r -= 1 << s
        yield r


def _aps2(body):
    """Android packed relocations, as bionic's packed_reloc_iterator reads them."""
    if body[:4] != b"APS2":
        raise ValueError("packed relocations without the APS2 magic")
    it = _sleb_stream(body, 4)
    count = next(it)
    offset = next(it)
    info = addend = 0
    done = 0
    while done < count:
        size = next(it)
        flags = next(it)
        by_info, by_offset, by_addend, has_addend = flags & 1, flags & 2, flags & 4, flags & 8
        delta = next(it) if by_offset else 0
        if by_info:
            info = next(it)
        if has_addend and by_addend:
            addend += next(it)
        elif not has_addend:
            addend = 0
        for _ in range(size):
            offset += delta if by_offset else next(it)
            if not by_info:
                info = next(it)
            if has_addend and not by_addend:
                addend += next(it)
            yield offset, info, addend
        done += size


def _relr(body, word):
    fmt = "<Q" if word == 8 else "<I"
    bits = word * 8 - 1
    base = 0
    for (w,) in struct.iter_unpack(fmt, body):
        if w & 1 == 0:
            yield w
            base = w + word
        else:
            for i in range(bits):
                if (w >> (i + 1)) & 1:
                    yield base + i * word
            base += bits * word


SHT_GNU_VERNEED = 0x6FFFFFFE
SHT_GNU_VERSYM = 0x6FFFFFFF
ARCHES = {62: "x64", 183: "arm64"}


class Image:
    """A 64-bit executable read the way pe.Pe is: `data` is its memory image
    from the lowest loaded address (`base`), so a file offset is an rva,
    with every relative relocation applied. The sections carry PE names:
    .text, .rdata (.rodata and .data.rel.ro, where the &str tables are) and
    .data."""

    def __init__(self, data):
        import numpy as np

        import pe

        e = Elf(data)
        if not e.is64 or e.machine not in ARCHES:
            raise ValueError(f"not a 64-bit x64 or ARM64 ELF file (machine {e.machine})")
        self.elf, self.arch = e, ARCHES[e.machine]
        self.abi = "sysv"
        phoff, = struct.unpack_from("<Q", data, 0x20)
        phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
        loads = []
        for i in range(phnum):
            t, _fl, off, va, _pa, fsz, msz, _al = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
            if t == 1:
                loads.append((off, va, fsz, msz))
        self.base = min(va for _, va, _, _ in loads) & ~0xFFF
        mem = bytearray(max(va + msz for _, va, _, msz in loads) - self.base)
        for off, va, fsz, _ in loads:
            mem[va - self.base:va - self.base + fsz] = data[off:off + fsz]
        want = MACHINES[e.machine][1]
        q = np.frombuffer(mem, dtype="<u8", count=len(mem) // 8)
        for s in e.sections:
            # A RELR or REL relocation keeps its addend in place already.
            if s.type != SHT_RELA:
                continue
            r = np.frombuffer(data, dtype="<u8", count=s.size // 24 * 3, offset=s.offset).reshape(-1, 3)
            r = r[(r[:, 1] & 0xFFFFFFFF) == want]
            where = r[:, 0] - self.base
            if (where % 8).any():
                raise ValueError(f"{s.name}: a relative relocation that isn't 8-aligned")
            q[(where // 8).astype(np.int64)] = r[:, 2]
        self.data = bytes(mem)

        def sec(name):
            s = e.section(name)
            return (s.addr - self.base, s.size) if s is not None and s.type != SHT_NOBITS else (0, 0)

        self.sections = [pe.Spans(".text", [sec(".text")]),
                         pe.Spans(".rdata", [sec(".rodata"), sec(".data.rel.ro")]),
                         pe.Spans(".data", [sec(".data")])]

    def section(self, name):
        return next((s for s in self.sections if s.name == name), None)

    def off(self, rva):
        return rva if 0 <= rva < len(self.data) else None

    def file_version(self):
        return None

    def _symbols(self):
        """(name, defined, library) for every .dynsym entry; the library is
        the one .gnu.version_r names for the symbol's version, if any."""
        e, d = self.elf, self.elf.data
        files = {}
        for s in e.sections:
            if s.type != SHT_GNU_VERNEED:
                continue
            strs = e.sections[s.link].offset
            o = s.offset
            while True:
                _v, cnt, file, aux, nxt = struct.unpack_from("<HHIII", d, o)
                name = d[strs + file:d.index(b"\0", strs + file)].decode()
                a = o + aux
                for _ in range(cnt):
                    _h, _f, other, _n, anxt = struct.unpack_from("<IHHII", d, a)
                    files[other] = name
                    a += anxt
                if not nxt:
                    break
                o += nxt
        vers = e.section(".gnu.version")
        out = []
        for i, (name, _kind, defined) in enumerate(e.dynamic_symbols(), 1):
            v = struct.unpack_from("<H", d, vers.offset + 2 * i)[0] & 0x7FFF if vers else 0
            out.append((name, defined, files.get(v)))
        return out

    def imports(self):
        """(library, name) for each undefined dynamic symbol; the library is
        the one its symbol version names, or - for an unversioned one."""
        return [(lib or "-", n) for n, defined, lib in self._symbols() if not defined and n]

    def exports(self):
        return [n for n, defined, _ in self._symbols() if defined and n]

    def functions(self):
        """(start, end) rvas of every function .eh_frame_hdr's table lists,
        the end from its FDE's pc_range."""
        import numpy as np

        d = self.data
        h = self.elf.section(".eh_frame_hdr")
        o = h.addr - self.base
        version, ptr_enc, cnt_enc, tab_enc = d[o:o + 4]
        if (version, ptr_enc, cnt_enc, tab_enc) != (1, 0x1B, 0x03, 0x3B):
            raise ValueError(f".eh_frame_hdr encodings {d[o:o + 4].hex()}")
        n, = struct.unpack_from("<I", d, o + 8)
        t = np.frombuffer(d, dtype="<i4", count=2 * n, offset=o + 12).reshape(-1, 2).astype(np.int64)
        start, fde = t[:, 0] + o, t[:, 1] + o
        w = np.frombuffer(d, dtype=np.uint8)

        def u32(at):
            return (w[at].astype(np.int64) | (w[at + 1].astype(np.int64) << 8)
                    | (w[at + 2].astype(np.int64) << 16) | (w[at + 3].astype(np.int64) << 24))

        for cie in set((fde + 4 - u32(fde + 4)).tolist()):
            if _fde_encoding(d, cie) != 0x1B:
                raise ValueError(f"a CIE at {cie:#x} whose FDEs aren't pcrel sdata4")
        return sorted(zip(start.tolist(), (start + u32(fde + 12)).tolist()))


def _uleb(d, o):
    r = s = 0
    while True:
        x = d[o]
        o += 1
        r |= (x & 0x7F) << s
        s += 7
        if x < 0x80:
            return r, o


def _fde_encoding(d, cie):
    """The FDE pointer encoding a CIE's augmentation names (absptr without one)."""
    o = cie + 8
    version = d[o]
    aug_end = d.index(b"\0", o + 1)
    aug = d[o + 1:aug_end]
    o = aug_end + 1
    _, o = _uleb(d, o)
    _, o = _uleb(d, o)
    o = o + 1 if version == 1 else _uleb(d, o)[1]
    if not aug.startswith(b"z"):
        return 0
    _, o = _uleb(d, o)
    for c in aug[1:]:
        if c == ord("R"):
            return d[o]
        if c == ord("P"):
            o += 1 + {0x0: 8, 0x2: 2, 0x3: 4, 0x4: 8, 0xA: 2, 0xB: 4, 0xC: 8}[d[o] & 0xF]
        elif c == ord("L"):
            o += 1
    return 0
