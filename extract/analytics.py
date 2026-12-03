"""The names of the analytics events the client tracks.

Before an event is tracked, the client checks its name with one function:
`(self, name: &str) -> bool`. While two flags in `self` are set, it lets
through only the names in a short `&[&str]` (`app_opened`,
`gateway_connected` and the rest). Each call site passes the
name as a literal: `lea rdx` of the text, its length in r8 (`mov r8d` or
`push`/`pop r8`), then the call. The function is found as the callee of
that shape whose body loads such a list.
"""

import collections
import re
import struct

NAME = re.compile(rb"[a-z][a-z0-9_]*[a-z0-9]")
# lea rdx, [rip+name]; mov r8d, len | push len; pop r8; call rel32
CALL = re.compile(rb"(?s)\x48\x8d\x15(.{4})(?:\x41\xb8(.{4})|\x6a(.)\x41\x58)\xe8(.{4})")
# Inside the check: lea rdx, [rip+list]; lea rcx, [rsp+disp8]; mov r8d, len
LIST = re.compile(rb"(?s)\x48\x8d\x15(.{4})\x48\x8d\x4c\x24.\x41\xb8(.{4})")
BODY = 0x40


def _calls(code):
    """{callee rva: {name}} for every call site of the shape above."""
    d, lo, hi = code.d, *code._text_span()
    out = collections.defaultdict(set)
    for m in CALL.finditer(d, lo, hi):
        at = code._text_rva(m.start())
        name = at + 7 + struct.unpack("<i", m.group(1))[0]
        n = struct.unpack("<I", m.group(2))[0] if m.group(2) is not None else m.group(3)[0]
        callee = code._text_rva(m.end()) + struct.unpack("<i", m.group(4))[0]
        if name in code.rdata and 0 < n < 256:
            b = d[code.roff(name):code.roff(name) + n]
            if NAME.fullmatch(b):
                out[callee].add(b.decode())
    return out


def _always(code, fn):
    """The &[&str] of event names the function at `fn` loads, if it loads one."""
    o = fn - code.text.va + code.text.raw
    m = LIST.search(code.d, o, o + BODY)
    if not m:
        return None
    rva = code._text_rva(m.start() + 7) + struct.unpack("<i", m.group(1))[0]
    n = struct.unpack("<I", m.group(2))[0]
    if rva not in code.rdata or not 0 < n < 64:
        return None
    names = []
    for i in range(n):
        p, ln = struct.unpack_from("<QQ", code.d, code.roff(rva) + 16 * i)
        s = code.str_at(p, ln, NAME)
        if s is None:
            return None
        names.append(s)
    return names


def read(reader):
    """(names, always) or None: every event name the check is called with,
    plus the ones in its list, and that list."""
    code = reader.code
    if code.arch != "x64":
        return None
    found = [(fn, names, _always(code, fn)) for fn, names in _calls(code).items() if len(names) > 1]
    found = [f for f in found if f[2] is not None]
    if len(found) != 1:
        return None
    _, names, always = found[0]
    return sorted(names | set(always)), sorted(always)
