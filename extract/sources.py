"""Source files the build names, read from the records that carry them.

A core::panic::Location is a file &str (pointer, length) then the line and
column as u32s. A tracing callsite's metadata holds the file as an
Option<&str>. Both leave an 8-aligned (pointer, length) in .rdata whose
bytes are a .rs path; every such slice is read here."""

import re
import struct

# A pointer into the image (high half 1, image base 0x140000000) and a length under 64 KiB.
SLICE = re.compile(rb"(?s)(.{4})\x01\x00\x00\x00(..)\x00{6}")


def files(img):
    """Every .rs path an 8-aligned &str in .rdata names, with / separators."""
    d = img.data
    rdata = img.section(".rdata")
    lo, hi = rdata.raw, rdata.raw + min(rdata.vsize, rdata.rsize)
    seen = {}
    for m in SLICE.finditer(d, lo, hi):
        s = m.start()
        if (s - lo) & 7:
            continue
        key = m.group(0)
        if key in seen:
            continue
        rva = struct.unpack_from("<Q", d, s)[0] - img.base
        o = rva - rdata.va + rdata.raw
        n = struct.unpack_from("<H", d, s + 8)[0]
        b = d[o:o + n] if rva in rdata else b""
        seen[key] = b.decode().replace("\\", "/") if b.endswith(b".rs") and b.isascii() else None
    return {f for f in seen.values() if f}


SRC = "external/+desktop_crates+ld_desktop_src/"
LIBDISCORD = re.compile(r".*?/(libdiscord/.+)")
VENDOR = "libdiscord/desktop/vendor/"


def split(paths):
    """Discord's own files and its vendored GPUI fork's, each sorted.

    Own files start at libdiscord/, or after the Bazel prefix for the few
    outside it. The fork's start at the crate under desktop/vendor/. Registry
    crates, the standard library and bare file names are left out."""
    own, fork = set(), set()
    for p in paths:
        m = LIBDISCORD.match(p)
        if m and m.group(1).startswith(VENDOR):
            fork.add(m.group(1)[len(VENDOR):])
        elif m:
            own.add(m.group(1))
        elif p.startswith(SRC):
            own.add(p[len(SRC):])
    return sorted(own), sorted(fork)
