"""Keybind actions and built-in slash commands.

The keybind actions are a protobuf enum (`UNASSIGNED`, `PUSH_TO_TALK` and
on). Its names compile to two tables: their lengths (u64, or u8 from
2.0.3's rustc), then i32 offsets from the start of that second table, one
per value. The offsets table follows the names in .rdata, so it is found
by searching forward from the names for an entry that points back at the
first one. Some macOS builds (2.0.101582) hold only a table of absolute
addresses instead, found from the code that loads it.

The built-in slash commands are `&[&str]` tables in .rdata. A typed
command is checked against them, so every run of `&str` entries that
holds `tableflip` is read, and their names merged.
"""

import re
import struct

UPPER = re.compile(rb"[A-Z][A-Z0-9_]*[A-Z0-9]")
LOWER = re.compile(rb"[a-z][a-z0-9_-]*")
KEYBINDS = b"UNASSIGNEDPUSH_TO_TALK"
FIRST_KEYBIND = "UNASSIGNED"
SEARCH = 0x40000
COMMAND = "tableflip"


def _rel_table(code, t):
    """Names of the lengths-then-offsets table whose offsets start at rva t.
    The lengths are u64s, or u8s from 2.0.3's rustc."""
    d, to = code.d, code.roff(t)
    rel = []
    while len(rel) < 1024:
        x = struct.unpack_from("<i", d, to + 4 * len(rel))[0]
        if t + x not in code.rdata or not -SEARCH <= x < 0:
            break
        rel.append(x)
    for n in range(len(rel), 0, -1):
        for lens in [t - 8 * n] + [t - n - pad for pad in range(8)]:
            names = code.lut(lens, t)
            if names and len(names) == n and names[0] == FIRST_KEYBIND and all(
                    UPPER.fullmatch(s.encode()) for s in names):
                return names
    return None


def keybind_actions(code):
    found = set()
    for va in code.literal_vas(KEYBINDS):
        rva = va - code.img.base
        start = (rva + 3) & ~3
        o = code.roff(start)
        for i, (x,) in enumerate(struct.iter_unpack("<i", code.d[o:o + SEARCH])):
            t = start + 4 * i
            if t + x == rva:
                names = _rel_table(code, t)
                if names:
                    found.add(tuple(names))
    if not found and code.arch == "x64":
        found = {tuple(names) for names in code.ptr_luts().values() if names[0] == FIRST_KEYBIND
                 and len(names) > 1 and all(UPPER.fullmatch(s.encode()) for s in names)}
    return list(found.pop()) if len(found) == 1 else None


def _str(code, off):
    p, n = struct.unpack_from("<QQ", code.d, off)
    return code.str_at(p, n, LOWER) if 0 < n < 64 else None


def slash_commands(code):
    names = set()
    for va in code.literal_vas(COMMAND.encode()):
        for off in code.find_qwords(va, len(COMMAND)):
            lo = off
            while _str(code, lo - 16) is not None:
                lo -= 16
            while _str(code, lo) is not None:
                names.add(_str(code, lo))
                lo += 16
    return sorted(names) or None


def read(reader):
    """Rows of keybinds.json ("keybind<TAB>value<TAB>name") and
    slash-commands.txt ("slash<TAB>name"), or None if either table isn't found."""
    code = reader.code
    keys, cmds = keybind_actions(code), slash_commands(code)
    if keys is None or cmds is None:
        return None
    return [f"keybind\t{i}\t{k}" for i, k in enumerate(keys)] + [f"slash\t{c}" for c in cmds]
