"""A minimal PE reader: sections, the version resource and imports. Also the
pieces the ELF and Mach-O readers share with it: a section made of several
ranges, and the &str pattern for an image's base."""

import functools
import re
import struct

MACHINES = {0x8664: "x64", 0xAA64: "arm64", 0x14C: "x86"}


class Section:
    def __init__(self, name, va, vsize, raw, rsize):
        self.name, self.va, self.vsize, self.raw, self.rsize = name, va, vsize, raw, rsize

    def __contains__(self, rva):
        return self.va <= rva < self.va + min(self.vsize, self.rsize)


class Spans(Section):
    """Several ranges [(rva, size)] read as one section, in an image whose
    file offsets are its rvas (the flat images of elf.Image and macho.Image).
    va and vsize cover them all, and the gaps between them are not in it."""

    def __init__(self, name, parts):
        self.parts = sorted(p for p in parts if p[1])
        lo, hi = self.parts[0][0], max(v + n for v, n in self.parts)
        super().__init__(name, lo, hi - lo, lo, hi - lo)

    def __contains__(self, rva):
        return any(v <= rva < v + n for v, n in self.parts)


def spans(sec):
    """[(start, end)] file offsets of a section's bytes."""
    parts = getattr(sec, "parts", None) or [(sec.va, min(sec.vsize, sec.rsize))]
    return [(v - sec.va + sec.raw, v - sec.va + sec.raw + n) for v, n in parts]


def mask(sec, rvas):
    """Which of a numpy array of rvas are in the section."""
    parts = getattr(sec, "parts", None) or [(sec.va, sec.vsize)]
    out = (rvas >= parts[0][0]) & (rvas < parts[0][0] + parts[0][1])
    for v, n in parts[1:]:
        out |= (rvas >= v) & (rvas < v + n)
    return out


@functools.lru_cache
def _slice_re(high, tail):
    return re.compile(rb"(?s)(.{4})" + re.escape(struct.pack("<I", high)) + tail)


def slice_re(img, tail=rb"([\x01-\xff])\x00{7}"):
    """A &str: an 8-byte absolute pointer into the image (its high half is the
    image base's), then the length, by default one under 256."""
    return _slice_re(img.base >> 32, tail)


class Pe:
    def __init__(self, data):
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("not a PE file")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("not a PE file")
        machine, nsec = struct.unpack_from("<HH", data, pe + 4)
        opt_size = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        plus = struct.unpack_from("<H", data, opt)[0] == 0x20B
        self.arch = MACHINES.get(machine, hex(machine))
        self.base = struct.unpack_from("<Q" if plus else "<I", data, opt + (24 if plus else 28))[0]
        dirs = opt + (112 if plus else 96)
        ndirs = struct.unpack_from("<I", data, dirs - 4)[0]
        self.dirs = [struct.unpack_from("<II", data, dirs + 8 * i) for i in range(ndirs)]
        self.sections = []
        for i in range(nsec):
            o = opt + opt_size + 40 * i
            name = data[o:o + 8].rstrip(b"\0").decode("latin1")
            vsize, va, rsize, raw = struct.unpack_from("<IIII", data, o + 8)
            self.sections.append(Section(name, va, vsize, raw, rsize))

    def section(self, name):
        return next((s for s in self.sections if s.name == name), None)

    def off(self, rva):
        for s in self.sections:
            if rva in s:
                return rva - s.va + s.raw
        return None

    def cstr(self, rva):
        o = self.off(rva)
        return self.data[o:self.data.index(b"\0", o)].decode("latin1")

    def file_version(self):
        """dwFileVersion of VS_FIXEDFILEINFO in .rsrc, as a dotted string."""
        rsrc = self.section(".rsrc")
        if rsrc is None:
            return None
        o = self.data.find(b"\xbd\x04\xef\xfe", rsrc.raw, rsrc.raw + rsrc.rsize)
        if o < 0:
            return None
        ms, ls = struct.unpack_from("<II", self.data, o + 8)
        return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"

    def imports(self):
        """(dll, name) for every import by name, and (dll, '#ordinal') by ordinal."""
        rva, size = self.dirs[1]
        out = []
        o = self.off(rva)
        while o is not None:
            ilt, _, _, name, iat = struct.unpack_from("<IIIII", self.data, o)
            if not name:
                break
            dll = self.cstr(name).lower()
            t = self.off(ilt or iat)
            while True:
                e = struct.unpack_from("<Q", self.data, t)[0]
                if not e:
                    break
                if e >> 63:
                    out.append((dll, f"#{e & 0xFFFF}"))
                else:
                    out.append((dll, self.cstr((e & 0x7FFFFFFF) + 2)))
                t += 8
            o += 20
        return out

    def exports(self):
        rva, size = self.dirs[0]
        if not rva:
            return []
        o = self.off(rva)
        n, names = struct.unpack_from("<I", self.data, o + 24)[0], struct.unpack_from("<I", self.data, o + 32)[0]
        no = self.off(names)
        return [self.cstr(struct.unpack_from("<I", self.data, no + 4 * i)[0]) for i in range(n)]
