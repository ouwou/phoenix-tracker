"""A Mach-O reader (64-bit, little-endian, thin or universal) that reads an
executable the way pe.Pe does. Chained fixups are applied, so a pointer in
the data holds the address it points at. It only reads bytes; nothing in
the file is executed."""

import struct

import pe

FAT = 0xCAFEBABE
MH_MAGIC_64 = 0xFEEDFACF
CPUS = {0x01000007: "x64", 0x0100000C: "arm64"}
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_FUNCTION_STARTS = 0x26
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
DYLIBS = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB)
PTR_64, PTR_64_OFFSET = 2, 6


def thin(data, arch):
    """The slice of a universal binary for `arch`, or data if it is thin."""
    if struct.unpack_from(">I", data, 0)[0] != FAT:
        return data
    n, = struct.unpack_from(">I", data, 4)
    for i in range(n):
        cpu, _sub, off, size, _align = struct.unpack_from(">iiIII", data, 8 + 20 * i)
        if CPUS.get(cpu & 0xFFFFFFFF) == arch:
            return data[off:off + size]
    raise ValueError(f"the universal binary has no {arch} slice")


def _uleb(d, o):
    r = s = 0
    while True:
        x = d[o]
        o += 1
        r |= (x & 0x7F) << s
        s += 7
        if x < 0x80:
            return r, o


class Image:
    """`data` is the memory image from the __TEXT segment (`base`), so a file
    offset is an rva. The sections carry PE names: .text (__TEXT,__text),
    .rdata (__TEXT,__const and __cstring, and __DATA_CONST,__const, where the
    &str tables are) and .data (__DATA,__data)."""

    def __init__(self, data, arch=None):
        d = thin(data, arch)
        magic, cpu, _sub, _ft, ncmds, _size, _flags = struct.unpack_from("<IiiIIII", d, 0)
        if magic != MH_MAGIC_64 or (cpu & 0xFFFFFFFF) not in CPUS:
            raise ValueError("not a 64-bit x64 or ARM64 Mach-O file")
        self.arch = CPUS[cpu & 0xFFFFFFFF]
        self.abi = "sysv"
        self.segments, secs, self.dylibs, cmds = [], {}, [], {}
        o = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", d, o)
            if cmd == LC_SEGMENT_64:
                name = d[o + 8:o + 24].rstrip(b"\0").decode()
                vm, vs, fo, fs = struct.unpack_from("<QQQQ", d, o + 24)
                self.segments.append((name, vm, vs, fo, fs))
                ns, = struct.unpack_from("<I", d, o + 64)
                for i in range(ns):
                    s = o + 72 + 80 * i
                    sname = d[s:s + 16].rstrip(b"\0").decode()
                    addr, ssize = struct.unpack_from("<QQ", d, s + 32)
                    secs[(name, sname)] = (addr, ssize)
            elif cmd in DYLIBS:
                at, = struct.unpack_from("<I", d, o + 8)
                self.dylibs.append(d[o + at:d.index(b"\0", o + at)].decode())
            elif cmd in (LC_FUNCTION_STARTS, LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE):
                cmds[cmd] = struct.unpack_from("<II", d, o + 8)
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                raise ValueError("dyld info opcodes instead of chained fixups")
            o += size
        self.base = next(vm for name, vm, _, _, _ in self.segments if name == "__TEXT")
        mem = bytearray(max(vm + vs for name, vm, vs, _, _ in self.segments if name != "__PAGEZERO") - self.base)
        for name, vm, _vs, fo, fs in self.segments:
            if name not in ("__PAGEZERO", "__LINKEDIT"):
                mem[vm - self.base:vm - self.base + fs] = d[fo:fo + fs]
        self.file, self.cmds = d, cmds
        self._imports = self._fixup(mem) if LC_DYLD_CHAINED_FIXUPS in cmds else []
        self.data = bytes(mem)

        def sec(seg, name):
            a, n = secs.get((seg, name), (self.base, 0))
            return a - self.base, n

        self.sections = [pe.Spans(".text", [sec("__TEXT", "__text")]),
                         pe.Spans(".rdata", [sec("__TEXT", "__const"), sec("__TEXT", "__cstring"),
                                             sec("__DATA_CONST", "__const")]),
                         pe.Spans(".data", [sec("__DATA", "__data")])]

    def _fixup(self, mem):
        """Rewrites each chained rebase in mem to the address it points at and
        each bind to 0. Returns the imports as [(library, symbol)]."""
        d = self.file
        off, _ = self.cmds[LC_DYLD_CHAINED_FIXUPS]
        _ver, starts, imps, syms, count, fmt, _sfmt = struct.unpack_from("<IIIIIII", d, off)
        size = {1: 4, 2: 8, 3: 16}[fmt]
        imports = []
        for i in range(count):
            e = off + imps + size * i
            if fmt == 3:
                lib, name = struct.unpack_from("<HxxI", d, e)
                lib = struct.unpack("<h", struct.pack("<H", lib))[0]
            else:
                v, = struct.unpack_from("<I", d, e)
                lib, name = struct.unpack("<b", bytes([v & 0xFF]))[0], v >> 9
            n = off + syms + name
            imports.append((self._library(lib), d[n:d.index(b"\0", n)].decode()))
        segs = off + starts
        nseg, = struct.unpack_from("<I", d, segs)
        for i in range(nseg):
            info, = struct.unpack_from("<I", d, segs + 4 + 4 * i)
            if not info:
                continue
            s = segs + info
            _sz, page_size, ptr_fmt, seg_off, _max, pages = struct.unpack_from("<IHHQIH", d, s)
            if ptr_fmt not in (PTR_64, PTR_64_OFFSET):
                raise ValueError(f"chained pointer format {ptr_fmt}")
            for p, start in enumerate(struct.unpack_from(f"<{pages}H", d, s + 22)):
                if start == 0xFFFF:
                    continue
                at = seg_off + p * page_size + start
                while True:
                    v, = struct.unpack_from("<Q", mem, at)
                    nxt = (v >> 51) & 0xFFF
                    if v >> 63:
                        w = 0
                    else:
                        w = (v & 0xFFFFFFFFF) | ((v >> 36) & 0xFF) << 56
                        if ptr_fmt == PTR_64_OFFSET:
                            w += self.base
                    struct.pack_into("<Q", mem, at, w)
                    if not nxt:
                        break
                    at += 4 * nxt
        return imports

    def _library(self, ordinal):
        if 0 < ordinal <= len(self.dylibs):
            return self.dylibs[ordinal - 1]
        return {0: "self", -1: "main-executable", -2: "flat-lookup", -3: "weak-lookup"}.get(ordinal, str(ordinal))

    def section(self, name):
        return next((s for s in self.sections if s.name == name), None)

    def off(self, rva):
        return rva if 0 <= rva < len(self.data) else None

    def file_version(self):
        return None

    def imports(self):
        """(dylib, symbol) for each import the chained fixups name."""
        return list(self._imports)

    def exports(self):
        """The names in the exports trie."""
        if LC_DYLD_EXPORTS_TRIE not in self.cmds:
            return []
        off, size = self.cmds[LC_DYLD_EXPORTS_TRIE]
        t = self.file[off:off + size]
        out, todo = [], [(0, b"")]
        while todo:
            node, prefix = todo.pop()
            info, o = _uleb(t, node)
            if info:
                out.append(prefix.decode())
            o += info
            n, o = t[o], o + 1
            for _ in range(n):
                end = t.index(b"\0", o)
                child, nxt = _uleb(t, end + 1)
                todo.append((child, prefix + t[o:end]))
                o = nxt
        return out

    def functions(self):
        """(start, end) rvas from LC_FUNCTION_STARTS, each ending where the
        next starts, the last at the end of __text."""
        off, size = self.cmds[LC_FUNCTION_STARTS]
        t = self.file[off:off + size]
        text = self.section(".text")
        starts, a, o = [], 0, 0
        while o < len(t) and t[o]:
            delta, o = _uleb(t, o)
            a += delta
            starts.append(a)
        starts = [s for s in starts if s in text]
        return list(zip(starts, starts[1:] + [text.va + text.vsize]))
