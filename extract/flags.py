"""Flag bits and channel types.

The flag types are `bitflags!` types. Each one compiles to a table of
24-byte entries, `{name: &str, value: u64}`, one per named flag, with a
single bit set in each value. The tables carry no type name, so each one
is picked by a flag only it names (`ADMINISTRATOR` for permissions).

The channel types are an enum's names in a table indexed by the wire
value: a pointer per value, null for unused ones. The lengths sit in a
table of their own a qword or two before it.
"""

import re
import struct

UPPER = re.compile(rb"[A-Z][A-Z0-9_]*[A-Z0-9]")
CAMEL = re.compile(rb"[A-Z][A-Za-z0-9]*")
SLICE = re.compile(rb"(?s)(.{4})\x01\x00\x00\x00([\x01-\xff])\x00{7}")
# The flag only that type names.
FLAGS = {"permission": "ADMINISTRATOR", "message": "CROSSPOSTED", "user": "STAFF", "channel": "REQUIRE_TAG"}
STRIDE = 24
MIN_RUN = 4
CHANNEL_TYPES = b"GuildTextDm"


def _bit_tables(code):
    """Every run of {&str, single-bit u64} entries in .rdata and .data, as [(name, bit)]."""
    d = code.d
    names = {}
    for sec in (code.rdata, code.img.section(".data")):
        for m in SLICE.finditer(d, sec.raw, sec.raw + min(sec.vsize, sec.rsize)):
            if (m.start() - sec.raw) % 8:
                continue
            s = code.str_at(struct.unpack_from("<Q", d, m.start())[0], m.group(2)[0], UPPER)
            if s is not None:
                names[m.start()] = s
    runs, seen = [], set()
    for o in sorted(names):
        if o in seen:
            continue
        run = []
        while o in names:
            v = struct.unpack_from("<Q", d, o + 16)[0]
            seen.add(o)
            if not v or v & (v - 1):
                break
            run.append((names[o], v.bit_length() - 1))
            o += STRIDE
        if len(run) >= MIN_RUN:
            runs.append(run)
    return runs


def _channel_types(code):
    """[(value, name)] from the value-indexed table whose first name is GuildText."""
    found = set()
    for va in code.literal_vas(CHANNEL_TYPES):
        for p in code.find_qwords(va):
            n = 0
            while n < 256 and (code.qword(p + 8 * n) == 0 or code.str_at(code.qword(p + 8 * n), 1)):
                n += 1
            while n and code.qword(p + 8 * (n - 1)) == 0:
                n -= 1
            for gap in (0, 1, 2):
                lens = p - 8 * (n + gap)
                rows = []
                for i in range(n):
                    ptr, ln = code.qword(p + 8 * i), code.qword(lens + 8 * i)
                    if not ptr and not ln:
                        continue
                    name = code.str_at(ptr, ln, CAMEL) if ptr and ln else None
                    if name is None:
                        break
                    rows.append((i, name))
                else:
                    if rows and rows[0] == (0, "GuildText"):
                        found.add(tuple(rows))
                        break
    return found.pop() if len(found) == 1 else None


def read(reader):
    """Lines of flags.tsv: table, bit or value, name. None if a table isn't found once."""
    code = reader.code
    runs = _bit_tables(code)
    out = []
    for table, anchor in FLAGS.items():
        hits = [run for run in runs if anchor in {n for n, _ in run}]
        if len(hits) != 1:
            return None
        out += [f"{table}\t{bit}\t{name}" for name, bit in sorted(hits[0], key=lambda e: (e[1], e[0]))]
    types = _channel_types(code)
    if types is None:
        return None
    out += [f"channel-type\t{v}\t{name}" for v, name in types]
    return out
