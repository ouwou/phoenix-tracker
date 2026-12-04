"""Flag bits and channel types.

The flag types are `bitflags!` types. Each one compiles to a table of
24-byte entries, `{name: &str, value: u64}`, one per named flag, with a
single bit set in each value. The tables carry no type name, so each one
is picked by a flag only it names (`ADMINISTRATOR` for permissions).

The channel types are an enum's names in a table indexed by the wire
value: a pointer per value, null for unused ones. The lengths sit in a
table of their own a qword or two before it. From 2.0.3 the names are one
string, separated by spaces ("GuildText Dm GuildVoice ..."), and a byte
table indexed by the value holds each name's offset in it. The code loads
the byte table a few instructions before the string. Unused values hold
offset 0, and value -1 is Unknown.
"""

import re
import struct

import pe

UPPER = re.compile(rb"[A-Z][A-Z0-9_]*[A-Z0-9]")
CAMEL = re.compile(rb"[A-Z][A-Za-z0-9]*")
# The flag only that type names.
FLAGS = {"permission": "ADMINISTRATOR", "message": "CROSSPOSTED", "user": "STAFF", "channel": "REQUIRE_TAG"}
STRIDE = 24
MIN_RUN = 4
CHANNEL_TYPES = b"GuildTextDm"
CHANNEL_WORDS = re.compile(r"GuildText Dm( [A-Z][A-Za-z0-9]*)+")
NEAR = 32  # bytes between the code's loads of the offsets table and the names


def _bit_tables(code):
    """Every run of {&str, single-bit u64} entries in .rdata and .data, as [(name, bit)]."""
    d = code.d
    names = {}
    for lo, hi in pe.spans(code.rdata) + pe.spans(code.img.section(".data")):
        for m in pe.slice_re(code.img).finditer(d, lo, hi):
            if (m.start() - lo) % 8:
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


def _channel_words(reader):
    """[(value, name)] from the space-separated names and their byte table of offsets."""
    code = reader.code
    strs = {s for s in reader.args() if CHANNEL_WORDS.fullmatch(s)}
    if len(strs) != 1:
        return None
    s = strs.pop()
    if len(s) > 255:
        return None
    starts, at = {}, 0
    for w in s.split(" "):
        starts[at] = w
        at += len(w) + 1
    first = sorted(starts)[:3]
    sites = code.lea_sites()
    uses = [u for va in code.literal_vas(s.encode()) for u in sites.get(va - code.img.base, [])]
    found = set()
    for t, ls in sites.items():
        if not any(abs(a - u) <= NEAR for a in ls for u in uses):
            continue
        for k in range(9):
            o = code.roff(t) + k
            if list(code.d[o:o + 3]) != first:
                continue
            rows, used = [], set()
            for v in range(256):
                off = code.d[o + v]
                if off in starts and ((off == 0 and v) or starts[off] == "Unknown"):
                    continue
                if off not in starts or off in used:
                    break
                used.add(off)
                rows.append((v, starts[off]))
            found.add(tuple(rows))
    return found.pop() if len(found) == 1 else None


def read(reader):
    """Rows of flags.json and channel-types.json as "table<TAB>bit or
    value<TAB>name". None if a table isn't found once."""
    code = reader.code
    runs = _bit_tables(code)
    out = []
    for table, anchor in FLAGS.items():
        hits = [run for run in runs if anchor in {n for n, _ in run}]
        if len(hits) != 1:
            return None
        out += [f"{table}\t{bit}\t{name}" for name, bit in sorted(hits[0], key=lambda e: (e[1], e[0]))]
    types = _channel_types(code) or _channel_words(reader)
    if types is None:
        return None
    out += [f"channel-type\t{v}\t{name}" for v, name in types]
    return out
