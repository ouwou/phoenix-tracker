"""Discord's user-settings protobuf schema, read from the prost code that decodes it.

prost generates a `merge_field` for each message: a match on the field number,
where each arm calls the decoder for its field's type and, on error, calls
`DecodeError::push(message name, field name)`. Those push calls are the only
places the names appear with their message. The field number is the match
value on the path to the push, and the type is read from what the arm calls.

Protobuf's varint integer types (int32, uint32 and enums; int64 and uint64)
decode with the same code, so the type names only the width: varint32 or
varint64. A google.protobuf wrapper (BoolValue, UInt32Value and so on) is
`wrapper<type>`, since prost decodes it with its own impl for the primitive.
A oneof is listed under the oneof's name, one row per member number, because
the build doesn't name its members.
"""

import bisect
import collections
import re
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

from peflow import R64

ROOTS = ("PreloadedUserSettings", "FrecencyUserSettings")
# lea rdx, [rip+name]; lea r9, [rip+field]; lea rcx, [rbp-x]; mov r8d, len; call push.
# From 2.0.101012 lea rcx comes before the names and the length is push len; pop r8.
PUSH_SHAPE = re.compile(rb"(?s)\x48\x8d\x15.{4}\x4c\x8d\x0d.{4}(?:\x48\x8d\x4d.|\x41\xb8.{4}|\x6a.\x41\x58){1,2}"
                        rb"\xe8(.{4})")
# A Vec's grow_one: mov rdx, [rcx]; mov qword [rsp+0x20], size; mov r8d, 1; mov r9d, align; call
GROW_SHAPE = re.compile(rb"(?s)\x48\x8b\x11\x48\xc7\x44\x24\x20.{4}\x41\xb8\x01\x00\x00\x00\x41\xb9.{4}\xe8")
IMM = r"(-?0x[0-9a-f]+|-?\d+)"
RIP = re.compile(r"\[rip ([+-]) 0x([0-9a-f]+)\]")
VOLATILE = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")
ORDER = ("string", "bool", "float", "double", "fixed64", "fixed32", "varint32", "varint64", "bytes")
STEPS = 20000
LEAF = 0x400
# How many calls down from a field's arm its message decoder is looked for. From 2.0.101012
# a repeated message's merge_field is three calls down.
DEEP = 3
# prost's DecodeError kind for "recursion limit reached"
RECURSION = "0x8000000000000002"


class _Reader:
    def __init__(self, code):
        self.d, self.text, self.rdata = code.d, code.text, code.rdata
        self.funcs = code.functions()
        self.starts = [a for a, _ in self.funcs]
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self._dis = {}

    def toff(self, rva):
        return rva - self.text.va + self.text.raw

    def func(self, rva, leaf=False):
        """(start, instructions, {address: index}) of the function holding rva.
        With leaf, an rva outside every listed function starts one that runs
        to the next listed function: a leaf function has no unwind entry, and
        from 2.0.100844 some field decoders are leaves."""
        i = bisect.bisect_right(self.starts, rva) - 1
        if i < 0 or not self.funcs[i][0] <= rva < self.funcs[i][1]:
            if not leaf or i + 1 >= len(self.starts) or not self.text.va <= rva < self.starts[i + 1]:
                return None
            a, b = rva, min(self.starts[i + 1], rva + LEAF)
        else:
            a, b = self.funcs[i]
        if a not in self._dis:
            ins = list(self.cs.disasm_lite(self.d[self.toff(a):self.toff(b)], a))
            self._dis[a] = (a, ins, {x[0]: k for k, x in enumerate(ins)})
        return self._dis[a]

    def rstr(self, rva, n):
        o = rva - self.rdata.va + self.rdata.raw
        return self.d[o:o + n].decode()


def _calls_to(r, lo, hi, target):
    """The rvas of every call rel32 to target in the text span."""
    d, delta = r.d, r.text.va - r.text.raw
    out = []
    for m in re.finditer(rb"(?s)\xe8(.{4})", d[lo:hi]):
        rva = lo + m.start() + delta
        if rva + 5 + struct.unpack("<i", m.group(1))[0] == target:
            out.append(rva)
    return out


def _rip(a, sz, op):
    m = RIP.search(op)
    v = int(m.group(2), 16)
    return a + sz + (v if m.group(1) == "+" else -v)


def _push_args(ins, k):
    """(message, field) pointers and lengths set up before the push at index k."""
    got = {}
    run = ins[max(0, k - 14):k]
    for i in range(len(run) - 1, -1, -1):
        a, sz, mn, op = run[i]
        if mn == "lea" and op.startswith(("rdx,", "r9,")) and "rip" in op:
            got.setdefault(op[:op.index(",")], _rip(a, sz, op))
        elif mn == "mov" and re.fullmatch(r"r8d, " + IMM, op):
            got.setdefault("r8", int(op.split(", ")[1], 0))
        elif mn == "pop" and op == "r8" and i and run[i - 1][2] == "push" and re.fullmatch(IMM, run[i - 1][3]):
            # From 2.0.100844 a short length can be set with push imm; pop r8.
            got.setdefault("r8", int(run[i - 1][3], 0))
        elif mn == "mov" and re.fullmatch(r"qword ptr \[rsp \+ 0x20\], " + IMM, op):
            got.setdefault("s20", int(op.split(", ")[1], 0))
    return got if len(got) == 4 else None


def _walk(r, start, push, pushes, tag_regs, wt_regs):
    """Follow the code from start, tracking the field number and the wire
    type through the dispatch. Returns {(message, field): {(number, wire
    type, arm entry)}} for the pushes reached, {number: {arm entries}}, and
    {arm entry: {wire types it checks for}}."""
    _, ins, ix = r.func(start, True)
    found = collections.defaultdict(set)
    arms = collections.defaultdict(set)
    wts = collections.defaultdict(set)
    stack = [(start, tuple(tag_regs.items()), None, tuple(wt_regs), None, None, None, None)]
    seen = set()
    steps = 0
    while stack and steps < STEPS:
        pc, tregs, tval, wregs, wt, cmpi, tbl, ent = stack.pop()
        tregs, wregs = dict(tregs), set(wregs)

        def fork(target, tv, w, keep_tbl=True):
            stack.append((target, tuple(tregs.items()), tv, tuple(wregs), w, None,
                          tbl if keep_tbl else None, ent))

        while pc in ix and steps < STEPS:
            if tval is not None and ent is None:
                ent = pc
                arms[tval].add(pc)
            if ent is not None and wt is not None:
                wts[ent].add(wt)
            key = (pc, tval, wt)
            if key in seen:
                break
            seen.add(key)
            steps += 1
            _, sz, mn, op = ins[ix[pc]]
            nxt = pc + sz
            ops = [s.strip() for s in op.split(",")] if op else []
            dst = R64.get(ops[0]) if ops else None
            if mn == "call":
                if pc in pushes:
                    found[pushes[pc]].add((tval, wt, ent))
                    break
                for v in VOLATILE:
                    tregs.pop(v, None)
                    wregs.discard(v)
                pc = nxt
                continue
            if mn == "ret":
                break
            if mn == "jmp":
                if op.startswith("0x"):
                    pc = int(op, 16)
                    continue
                if tbl:
                    base, off, n = tbl
                    o = base - r.rdata.va + r.rdata.raw
                    for c in range(n + 1):
                        fork(base + struct.unpack_from("<i", r.d, o + 4 * c)[0], c - off, wt, False)
                break
            if mn.startswith("j"):
                target = int(op, 16) if op.startswith("0x") else None
                if target is not None and cmpi and mn in ("je", "jne"):
                    kind, v = cmpi
                    eq = (v, wt) if kind == "t" else (tval, v)
                    ne = (tval, wt)
                    taken, fall = (eq, ne) if mn == "je" else (ne, eq)
                    fork(target, *taken)
                    tval, wt = fall
                    pc = nxt
                    continue
                if target is not None:
                    fork(target, tval, wt)
                # From 2.0.100844 a wire type's range check (cmp, ja) can precede the je on the
                # field number. A field number's range check stays for its jump table.
                if cmpi and cmpi[0] == "w":
                    cmpi = None
                pc = nxt
                continue
            if mn == "cmp" and len(ops) == 2 and re.fullmatch(IMM, ops[1]):
                reg, v = R64.get(ops[0]), int(ops[1], 0)
                cmpi = ("t", v - tregs[reg]) if reg in tregs else ("w", v) if reg in wregs else None
                pc = nxt
                continue
            if mn in ("test", "cmp", "bt"):
                cmpi = None
                pc = nxt
                continue
            if mn == "lea" and "rip" in op and dst:
                tregs["table:" + dst] = _rip(pc, sz, op)
                pc = nxt
                continue
            if mn == "movsxd":
                m = re.search(r"\[(\w+) \+ (\w+)\*4\]", op)
                if m and R64.get(m.group(2)) in tregs and "table:" + R64.get(m.group(1)) in tregs \
                        and cmpi and cmpi[0] == "t":
                    idx = R64[m.group(2)]
                    tbl = (tregs["table:" + R64[m.group(1)]], tregs[idx], cmpi[1] + tregs[idx])
                    cmpi = None
            if dst and mn in ("mov", "movzx") and len(ops) == 2 and R64.get(ops[1]):
                src = R64[ops[1]]
                if src in tregs:
                    tregs[dst] = tregs[src]
                else:
                    tregs.pop(dst, None)
                if src in wregs:
                    wregs.add(dst)
                else:
                    wregs.discard(dst)
                pc = nxt
                continue
            m = re.fullmatch(r"(\w+), \[(\w+) ([+-]) (0x[0-9a-f]+|\d+)\]", op) if mn == "lea" else None
            if m and R64.get(m.group(2)) in tregs and dst:
                tregs[dst] = tregs[R64[m.group(2)]] + int(m.group(4), 0) * (1 if m.group(3) == "+" else -1)
                pc = nxt
                continue
            if dst in tregs and mn in ("dec", "inc", "add", "sub"):
                if mn in ("dec", "inc"):
                    tregs[dst] += 1 if mn == "inc" else -1
                elif re.fullmatch(IMM, ops[1]):
                    tregs[dst] += int(ops[1], 0) * (1 if mn == "add" else -1)
                else:
                    tregs.pop(dst)
                pc = nxt
                continue
            if mn == "shr" and dst and ops[1] == "3":
                tregs[dst] = 0
            elif mn == "and" and dst and ops[1] == "7":
                wregs.add(dst)
            elif dst and mn != "push":
                tregs.pop(dst, None)
                wregs.discard(dst)
            pc = nxt
    return found, arms, wts


def _features(r, xs, skip):
    """Counted features of a run of instructions, and the functions it calls."""
    f = collections.Counter()
    calls = []
    wreg = None
    for k, (_, _, mn, op) in enumerate(xs):
        if mn == "and" and op.endswith(", 7"):
            wreg = R64.get(op.split(",")[0])
        elif mn == "test" and wreg and [R64.get(x.strip()) for x in op.split(",")] == [wreg, wreg]:
            # From 2.0.100844 an inlined read can check the wire type it split from the key.
            f["wt0"] += 1
        if mn in ("call", "jmp") and op.startswith("0x"):
            c = int(op, 16)
            if c not in skip and (mn == "call" or r.func(c) is None or r.func(c)[0] == c):
                calls.append(c)
        m = re.fullmatch(r"(cl|r8b), ([0-5])", op)
        if mn == "cmp" and m:
            f["wt" + m.group(2)] += 1
        # From 2.0.100844 the expected wire type is passed to a shared check.
        if mn == "mov" and m and any(y[2] == "call" for y in xs[k + 1:k + 3]):
            f["wt" + m.group(2)] += 1
        if mn == "test" and op in ("cl, cl", "r8b, r8b"):
            f["wt0"] += 1
        if mn == "setne":
            f["setne"] += 1
        if mn in ("movss", "movsd") and op.startswith(("dword ptr", "qword ptr")):
            f[mn] += 1
        if "0x800000000000000a" in op:  # prost's "invalid string value: data is not UTF-8 encoded"
            f["utf8"] += 1
        if mn == "mov" and re.fullmatch(r"dword ptr \[r\w+\], (e\w+|r\d+d)", op):
            f["st32"] += 1
        if mn == "shr" and op.endswith(", 3"):
            f["shr3"] += 1
        if mn == "cmp" and re.fullmatch(r"(e\w\w|r\d+d), 1", op):
            f["c1"] += 1
        if mn == "cmp" and re.fullmatch(r"(e\w\w|r\d+d), 2", op):
            f["c2"] += 1
    return f, calls


def _region(r, start, push, stop=()):
    """The instructions reachable from start without leaving its function,
    stopping at a return, a push, or another arm's entry."""
    _, ins, ix = r.func(start, True)
    seen, todo, out = set(), [start], []
    while todo:
        pc = todo.pop()
        while pc in ix and pc not in seen and (pc == start or pc not in stop):
            seen.add(pc)
            x = ins[ix[pc]]
            out.append(x)
            mn, op = x[2], x[3]
            if mn == "ret" or (mn == "call" and op == hex(push)):
                break
            if mn.startswith("j"):
                if not op.startswith("0x"):
                    break
                if mn == "jmp":
                    pc = int(op, 16)
                    continue
                todo.append(int(op, 16))
            pc = x[0] + x[1]
    return out


def _scalar(f):
    if f["utf8"]:
        return "string"
    if f["setne"]:
        return "bool"
    if f["movss"]:
        return "float"
    if f["movsd"]:
        return "double"
    if f["wt1"]:
        return "fixed64"
    if f["wt5"]:
        # From 2.0.100844 a float is read as its bits, with fixed32's code. Up to then,
        # when the two could be told apart, every 32-bit fixed field was a float.
        return "float"
    if f["wt0"]:
        return "varint32" if f["st32"] else "varint64"
    if f["wt2"]:
        return "bytes"
    return None


class _Schema:
    def __init__(self, code):
        r = self.r = _Reader(code)
        lo, hi = r.text.raw, r.text.raw + min(r.text.vsize, r.text.rsize)
        shapes = collections.Counter(
            m.end() + r.text.va - r.text.raw + struct.unpack("<i", m.group(1))[0]
            for m in PUSH_SHAPE.finditer(r.d, lo, hi))
        self.push = None
        if shapes and shapes.most_common(1)[0][1] >= 50:
            self.push = shapes.most_common(1)[0][0]
        if self.push is None:
            return
        self.grow = set()
        for m in GROW_SHAPE.finditer(r.d, lo, hi):
            f = r.func(m.start() - r.text.raw + r.text.va)
            if f and m.start() - r.toff(f[0]) < 16:
                self.grow.add(f[0])
        self.pushes = collections.defaultdict(dict)
        for rva in _calls_to(r, lo, hi, self.push):
            f = r.func(rva)
            if not f or rva not in f[2]:
                continue
            got = _push_args(f[1], f[2][rva])
            if got:
                try:
                    self.pushes[f[0]][rva] = (r.rstr(got["rdx"], got["r8"]), r.rstr(got["r9"], got["s20"]))
                except UnicodeDecodeError:
                    pass
        self.msgof = {a: {m for m, _ in p.values()} for a, p in self.pushes.items()}
        self.skip = {self.push} | self._error_fns() | self._key_fns()
        self._deep = {}

    def _error_fns(self):
        """DecodeError::new and its kin: the functions called with a just-built
        prost error kind (0x8000...000N)."""
        out = collections.Counter()
        for a in self.pushes:
            _, ins, _ = self.r.func(a)
            for k, x in enumerate(ins):
                if x[2] == "call" and x[3].startswith("0x") and any(
                        "0x80000000000000" in y[3] for y in ins[max(0, k - 5):k]):
                    out[int(x[3], 16)] += 1
        return {c for c, n in out.items() if n >= 10}

    def _key_fns(self):
        """The decoders of a field's key: the functions a merge loop calls
        before splitting the key into its number (shr 3) and wire type (and 7).
        A field's arm can jump back into the loop, and from 2.0.100844 the key
        decoder reads as a length-delimited type."""
        out = collections.Counter()
        for a in self.pushes:
            _, ins, _ = self.r.func(a)
            for k, x in enumerate(ins):
                if x[2] == "call" and x[3].startswith("0x") and any(
                        y[2] == "and" and y[3].endswith(", 7") for y in ins[k + 1:k + 10]):
                    out[int(x[3], 16)] += 1
        return {c for c, n in out.items() if n >= 10}

    def deep(self, c, depth=0):
        """(features, messages reached, grows a Vec, callee features) of the function c."""
        if c in self.msgof:
            return collections.Counter(), set(self.msgof[c]), False, []
        if c in self.grow:
            return collections.Counter(), set(), True, []
        key = (c, depth)
        if key not in self._deep:
            g = self.r.func(c, True)
            if not g or g[0] != c:
                self._deep[key] = (collections.Counter(), set(), False, [])
            else:
                f, calls = _features(self.r, _region(self.r, c, self.push), self.skip)
                msgs, grow, subs = set(), False, []
                if depth < DEEP:
                    for cc in set(calls):
                        sf, sm, sg, _ = self.deep(cc, depth + 1)
                        msgs |= sm
                        grow |= sg
                        subs.append(sf)
                self._deep[key] = (f, msgs, grow, subs)
        return self._deep[key]

    def kind(self, owner, entry, wts, stop=()):
        """The type of the arm starting at entry."""
        region = _region(self.r, entry, self.push, stop)
        f, calls = _features(self.r, region, self.skip)
        if not calls and any(RECURSION in op for _, _, _, op in region):
            # From 2.0.100844 a decoder has a copy of its loop for when the recursion limit is
            # reached, whose arm for a message field only returns that error.
            return None
        for w in wts:
            f["wt%d" % w] += 1
        msgs, grow, leaves = set(), False, []
        for c in set(calls):
            if c in self.msgof:
                msgs |= self.msgof[c]
            elif c in self.grow:
                grow = True
            else:
                sf, sm, sg, subs = self.deep(c)
                msgs |= sm
                grow |= sg
                leaves.append((c, sf, subs))
        msgs.discard(owner)
        for c, sf, subs in leaves:
            # From 2.0.101012 the map entry's decoder can sit two calls down.
            near = [cc for cc in self._callees(c) if cc not in self.msgof]
            for fn in [c] + near + [x for cc in near for x in self._callees(cc) if x not in self.msgof]:
                mf = self.deep(fn)[0]
                if mf["shr3"] and mf["c1"] and mf["c2"]:
                    return self._map(fn)
        if len(msgs) > 1:
            return None
        if msgs:
            return ("repeated " if grow else "") + msgs.pop()
        for c, sf, subs in leaves:
            if sf["shr3"] and sf["c1"] and not sf["c2"]:
                # From 2.0.3 the wrapper's store and its varint read can sit in different callees,
                # and from 2.0.100844 the wire type check of the read one call further down.
                inner = _scalar(sum(subs, collections.Counter(sf))) or _scalar(self._tree(c, 3))
                return "wrapper<%s>" % inner if inner else None
        for c, sf, subs in leaves:
            t = self._tree(c, 3)
            if t["shr3"] and t["c1"] and not t["c2"] and not self.deep(c)[2]:
                # From 2.0.100844 a wrapper's loop and its merge_field can be separate functions.
                inner = _scalar(t)
                return "wrapper<%s>" % inner if inner else None
        if grow:
            # A repeated scalar's length-delimited arm is its packed form. From 2.0.100844 the
            # element's read can sit three calls down.
            t = sum((self._tree(c, 3) for c, _, _ in leaves), collections.Counter(f))
            t.pop("wt2", None)
            s = _scalar(t)
            if s:
                return "repeated " + s
        total = collections.Counter(f)
        for _, sf, _ in leaves:
            total += sf
        # From 2.0.3 the UTF-8 check can sit one call deeper, in code the
        # compiler outlined from the string decoder.
        if any(x["utf8"] for _, _, subs in leaves for x in subs):
            total["utf8"] += 1
        s = _scalar(total)
        if s is None:
            for _, _, subs in leaves:
                for x in subs:
                    total += x
            s = _scalar(total)
        return s and ("repeated " if grow else "") + s

    def _tree(self, c, depth):
        """The features of c and of the functions it reaches within depth calls."""
        total, seen, todo = collections.Counter(), set(), [(c, 0)]
        while todo:
            fn, d = todo.pop()
            g = self.r.func(fn, True)
            if fn in seen or fn in self.msgof or not g or g[0] != fn:
                continue
            seen.add(fn)
            f, calls = _features(self.r, _region(self.r, fn, self.push), self.skip)
            total += f
            if d < depth:
                todo += [(x, d + 1) for x in calls]
        return total

    def _callees(self, c):
        g = self.r.func(c, True)
        if not g or g[0] != c:
            return []
        return set(_features(self.r, _region(self.r, c, self.push), self.skip)[1])

    def _map(self, fn):
        """map<key, value> from a map entry's decoder, whose arms are numbers 1 and 2."""
        _, arms, wts = _walk(self.r, fn, self.push, {}, {}, ())
        if not arms.get(1) or not arms.get(2):
            return None
        entries = set().union(*arms.values())
        kv = []
        for n in (1, 2):
            ks = {self.kind(None, e, wts[e], entries) for e in arms[n]} - {None}
            if len(ks) != 1:
                return None
            kv.append(ks.pop())
        return "map<%s, %s>" % tuple(kv)

    def fields(self):
        """{message: {(field, number): type}} for every merge_field in the build."""
        out = collections.defaultdict(dict)
        for a, pushes in self.pushes.items():
            found, _, _ = _walk(self.r, a, self.push, pushes, {"rdx": 0}, ("r8",))
            for (msg, field), paths in found.items():
                numbers = {n for n, _, _ in paths}
                if None in numbers:
                    continue
                if len(numbers) > 1:
                    self._oneof(out, msg, field, paths)
                    continue
                n = numbers.pop()
                entries = {e for _, _, e in paths}
                kinds = {self.kind(msg, e, {w for _, w, e2 in paths if e2 == e and w is not None})
                         for e in entries}
                prev = out[msg].get((field, n), set())
                out[msg][(field, n)] = prev | kinds
        return out

    def _oneof(self, out, msg, field, paths):
        """A oneof: its merge takes the number in edx and dispatches on it."""
        for e in {e for _, _, e in paths}:
            calls = _features(self.r, _region(self.r, e, self.push), self.skip)[1]
            for c in set(calls):
                if c in self.msgof or c in self.grow or self.r.func(c) is None:
                    continue
                _, arms, wts = _walk(self.r, c, self.push, {}, {"rdx": 0}, ("r8",))
                numbers = {n for n, _, _ in paths}
                if set(arms) != numbers:
                    continue
                stop = set().union(*arms.values())
                for n, es in arms.items():
                    kinds = {self.kind(msg, x, (), stop) for x in es}
                    out[msg][(field, n)] = out[msg].get((field, n), set()) | kinds


def _rank(kind):
    """How weak a type's evidence is, when copies of a decoder disagree. bytes
    is what a length-delimited arm reads as when its decoder isn't
    recognised, varint32 and varint64 what a float or a wrapper's numeric
    type reads as when its store is missed, and varint32 what varint64 reads
    as when an unrelated 32-bit store is counted."""
    for i, weak in enumerate(("bytes", "varint32", "varint64")):
        if weak in kind:
            return 3 - i
    return 0


def _pick(kinds):
    """The type of a field from what each copy of its decoder reads it as:
    the one with the strongest evidence, or None if two tie. From 2.0.3 the
    compiler outlines parts of some copies, which then read as a weaker type."""
    kinds = {k for k in kinds if k}
    if not kinds:
        return None
    best = min(map(_rank, kinds))
    top = [k for k in kinds if _rank(k) == best]
    return top[0] if len(top) == 1 else None


def read(code):
    """[(message, field, number, type)] for the messages reachable from the
    settings roots, or None if the build has no prost settings decoder."""
    if getattr(code, "arch", "x64") != "x64" or getattr(code, "sysv", False):
        return None
    s = _Schema(code)
    if s.push is None:
        return None
    fields = s.fields()
    if not all(root in fields for root in ROOTS):
        return None
    rows, todo, done = [], list(ROOTS), set()
    while todo:
        msg = todo.pop()
        if msg in done or msg not in fields:
            continue
        done.add(msg)
        for (field, n), kinds in fields[msg].items():
            kind = _pick(kinds) or "-"
            rows.append((msg, field, n, kind))
            for name in re.findall(r"[A-Z]\w*", kind):
                todo.append(name)
    return sorted(rows, key=lambda x: (x[0], x[2]))


PACKAGE = "discord_protos.discord_users.v1"
PROTO_DIR = PACKAGE.replace(".", "/")
SCALARS = {"varint32": "int32", "varint64": "int64"}
WRAPPERS = {"bool": "BoolValue", "string": "StringValue", "bytes": "BytesValue", "float": "FloatValue",
            "double": "DoubleValue", "varint32": "Int32Value", "varint64": "Int64Value"}


def _type(kind):
    """The .proto type of a recovered kind, or None for one that can't be written."""
    if kind.startswith("repeated "):
        inner = _type(kind[len("repeated "):])
        return inner and "repeated " + inner
    m = re.fullmatch(r"map<(\w+), (\w+(?:<\w+>)?)>", kind)
    if m:
        k, v = _type(m.group(1)), _type(m.group(2))
        return k and v and f"map<{k}, {v}>"
    m = re.fullmatch(r"wrapper<(\w+)>", kind)
    if m:
        w = WRAPPERS.get(m.group(1))
        return w and "google.protobuf." + w
    if kind == "-":
        return None
    return SCALARS.get(kind, kind)


def _reach(fields, root):
    seen, todo = set(), [root]
    while todo:
        msg = todo.pop()
        if msg in seen or msg not in fields:
            continue
        seen.add(msg)
        for _, _, kind in fields[msg]:
            todo += re.findall(r"[A-Z]\w*", kind)
    return seen


def _message(name, rows):
    """A message's text. Rows sharing a field name are a oneof."""
    by_name = collections.defaultdict(list)
    for field, n, kind in rows:
        by_name[field].append((n, kind))
    out, done = [f"message {name} {{"], set()
    for field, n, kind in sorted(rows, key=lambda r: r[1]):
        if field in done:
            continue
        members = by_name[field]
        if len(members) > 1:
            done.add(field)
            out.append(f"  oneof {field} {{")
            for mn, mk in sorted(members):
                t = _type(mk)
                line = f"{t} {field}_{mn} = {mn};"
                out.append(f"    {line}" if t else f"    // {field}_{mn} = {mn}; type not recovered")
            out.append("  }")
            continue
        t = _type(kind)
        out.append(f"  {t} {field} = {n};" if t else f"  // {field} = {n}; type not recovered")
    out.append("}")
    return "\n".join(out)


def protos(rows):
    """{path: text} of the .proto files for rows from read(): one file per root
    message holding the messages only it reaches, and common.proto for the
    ones both reach, all in the package named by the build's generated file."""
    fields = collections.defaultdict(list)
    for msg, field, n, kind in rows:
        # prost writes a field named after a Rust keyword as a raw identifier (r#type).
        fields[msg].append((field.removeprefix("r#"), n, kind))
    reach = {root: _reach(fields, root) for root in ROOTS}
    shared = set.intersection(*reach.values())
    files = {root: sorted(reach[root] - shared) for root in ROOTS}
    if shared:
        files["common"] = sorted(shared)
    out = {}
    for stem, msgs in files.items():
        body = [_message(m, fields[m]) for m in ([stem] if stem in msgs else []) + [m for m in msgs if m != stem]]
        text = "\n\n".join(body)
        imports = []
        if "google.protobuf." in text:
            imports.append("google/protobuf/wrappers.proto")
        if stem != "common" and any(re.search(rf"\b{m}\b", text) for m in shared):
            imports.append(f"{PROTO_DIR}/common.proto")
        head = ['syntax = "proto3";', "", f"package {PACKAGE};", ""]
        if imports:
            head += [f'import "{i}";' for i in imports] + [""]
        out[f"proto/{PROTO_DIR}/{stem}.proto"] = "\n".join(head) + "\n" + text + "\n"
    return out
