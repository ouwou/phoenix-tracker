"""The strings a function compares a &str with, read from its comparisons.

rustc compiles `match name { "a.b" => .. }` to a jump on the length and then,
per name, either a memcmp call with the literal and its length, or loads from
the name compared with constants. The loads cover the name's whole length,
the last ones overlapping, so the constants put back at their offsets give
the text:

- x64: xor or cmp of 1 to 8 bytes with an immediate or a movabs, and pcmpeqb
  (pxor on macOS) of 16 bytes with .rdata or a constant built by movq and
  punpcklqdq;
- arm64: cmp, then a ccmp per further load, with movz and movk constants.

The length of a memcmp can also be the name's own, which is known from the
case of the jump on the length (x64).

A constant can be loaded before a branch and used after it, so values are
kept until a jump target. On x64 the constants are also carried along the
forward jumps to it, path by path, and a test of a known flag drops the paths
that can't take the jump. Where the rest disagree, the possible values are
kept. The comparisons of one name end at a branch.

rustc copies a short literal into a new string the same way, storing
constants at offsets from its start. strings() reads those too.
"""

import struct

from capstone import CS_AC_WRITE, CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_64, CS_MODE_ARM, Cs, arm64, x86

import peflow

LONGEST = 256
PATHS = 256  # more paths than this to one place are merged


class _Names:
    """The compared bytes by the register that points at the name."""

    def __init__(self):
        self.found, self.seen = set(), {}
        self.passed, self.read = set(), set()  # rvas of literals passed to a call, and of those with a length
        self.made, self.stored = set(), {}  # strings stored piece by piece, and the bytes by base register

    def meet(self, a, b):
        """Two values compared: ("const", bytes) and ("load", base, offset, size)."""
        if not a or not b or {a[0], b[0]} != {"const", "load"}:
            return
        (_, base, off, size), (_, text) = (a, b) if a[0] == "load" else (b, a)
        if 0 <= off < LONGEST and len(text) >= size:
            self.seen.setdefault(base, {}).update(zip(range(off, off + size), text))

    def literal(self, code, ptr, n):
        """A literal passed with its length."""
        if ptr and ptr[0] == "ptr" and n and n[0] == "const":
            self.read.add(ptr[1])
            n = int.from_bytes(n[1], "little")
            if 0 < n < LONGEST:
                self.found.add(bytes(code.d[code.roff(ptr[1]):code.roff(ptr[1]) + n]))

    def store(self, base, off, v, size):
        # A string's bytes are on the heap. Stores to the stack are spilled constants and locals.
        if v and v[0] == "const" and len(v[1]) >= size and base not in ("rsp", "rbp", "sp", "x29"):
            self.stored.setdefault(base, {}).update(zip(range(off, off + size), v[1]))

    def moved(self, base):
        """The register `base` is written: what was stored through it is done."""
        at = self.stored.pop(base, {})
        run = bytearray()
        for i in sorted(at):
            if i - 1 not in at:
                run.clear()
            run.append(at[i])
            if i + 1 not in at:
                self.made.add(bytes(run))

    def end(self):
        for at in self.seen.values():
            if len(at) == max(at) + 1:
                self.found.add(bytes(at[i] for i in range(len(at))))
        self.seen.clear()
        for base in list(self.stored):
            self.moved(base)


def _x64(code, start, body):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(body, start))
    targets = {i.operands[0].imm for i in ins if i.mnemonic[0] == "j" and i.operands[0].type == x86.X86_OP_IMM}
    back = {i.operands[0].imm for i in ins if i.mnemonic[0] == "j" and i.operands[0].type == x86.X86_OP_IMM
            and i.operands[0].imm <= i.address}
    args = (peflow.SYSV if code.sysv else peflow.WIN)[0]
    names, regs = _Names(), {}
    saved = {"rbx", "rbp", "r12", "r13", "r14", "r15"} | (set() if code.sysv else {"rdi", "rsi"})
    # Constants by register for each jump to a target, the last cmp's
    # (register, immediate), and whether the code before runs into this.
    edges, bound, falls = {}, None, True
    # The paths that met last with what they merged to, and the (register, size) last tested for zero.
    met, zero = ([], {}), None

    def reg(i, r):
        n = i.reg_name(r)
        return peflow.R64.get(n, n)

    def spill(i, o):
        """A stack slot, kept in regs like a register."""
        stack = x86.X86_REG_RBP, x86.X86_REG_RSP
        if o.type == x86.X86_OP_MEM and o.size == 8 and not o.mem.index and o.mem.base in stack:
            return reg(i, o.mem.base), o.mem.disp
        return None

    def value(i, o):
        if o.type == x86.X86_OP_IMM:
            return "const", (o.imm & ((1 << 8 * o.size) - 1)).to_bytes(o.size, "little")
        if o.type == x86.X86_OP_REG:
            return regs.get(reg(i, o.reg))
        if o.mem.index or not o.mem.base:
            return None
        if (slot := spill(i, o)) in regs:
            return regs[slot]
        if o.mem.base == x86.X86_REG_RIP:
            rva = i.address + i.size + o.mem.disp
            return ("const", code.d[code.roff(rva):code.roff(rva) + o.size]) if rva in code.rdata else None
        return "load", reg(i, o.mem.base), o.mem.disp, o.size

    def consts():
        return {r: v for r, v in regs.items() if v and v[0] in ("const", "any")}

    def merge(paths):
        """The constants where paths meet: ("any", values) unless all agree on one."""
        out = {}
        for r in set().union(*paths):
            vs = [p.get(r) for p in paths]
            every = frozenset().union(*({v[1]} if v[0] == "const" else v[1] for v in vs if v))
            same = len(every) == 1 and all(v and v[0] == "const" for v in vs)
            out[r] = vs[0] if same else ("any", every)
        return out

    def paths():
        """The constants on each path to here."""
        now, (before, merged) = consts(), met
        if not before:
            return [now]
        out = []
        for p in before:
            q = {r: p.get(r) if v is merged.get(r) else v for r, v in now.items()}
            if q not in out:
                out.append(q)
        return out

    def can(p, jumps):
        """Whether a path can leave the last zero test with ZF as `jumps` says."""
        v = p.get(zero[0]) if zero else None
        return not v or v[0] != "const" or (not any(v[1][:zero[1]])) == jumps

    def switch(v):
        """Note the value the switched register has at each target of a jump table."""
        _, table, index, base, disp = v
        if not bound or bound[0] != index or not 0 <= bound[1] < LONGEST:
            return
        at = code.roff(table)
        to = [table + x for x in struct.unpack_from(f"<{bound[1] + 1}i", code.d, at)]
        for p in paths():
            for k, t in enumerate(to):
                n = ("const", (k - disp).to_bytes(8, "little")) if k >= disp else None
                known = p.get(base)
                if n and (not known or known == n or known[0] == "any" and n[1] in known[1]):
                    edges.setdefault(t, []).append({**p, base: n})

    # Names whose memcmp calls were merged reach the one call by a jump or by
    # running into its label, with the arguments set.
    def literals():
        for a, b in zip(args[:2], args[1:3]):
            names.literal(code, regs.get(a), regs.get(b))
        names.end()

    for i in ins:
        mn, ops = i.mnemonic, i.operands
        if i.address in targets or i.address in edges:
            literals()
            here = edges.get(i.address, []) + (paths() if falls else [])
            regs.clear()
            met, zero = ([], {}), None
            # A jump back to here comes from code not read yet.
            if here and i.address not in back:
                regs.update(merge(here))
                if len(here) <= PATHS:
                    met = here, dict(regs)
        falls = mn not in ("jmp", "ret", "ud2")
        if mn == "call":
            literals()
            for v in map(regs.get, args[:2]):
                if v and v[0] == "ptr":
                    names.passed.add(v[1])
            kept = {r: v for r, v in consts().items() if r in saved or type(r) is tuple}
            regs.clear()
            regs.update(kept)
            zero = None
            continue
        if mn == "jmp":
            literals()
            v = regs.get(reg(i, ops[0].reg)) if ops[0].type == x86.X86_OP_REG else None
            if v and v[0] == "case":
                switch(v)
        if mn[0] == "j" and ops[0].type == x86.X86_OP_IMM:
            here = paths()
            if mn in ("je", "jne"):
                stay = [p for p in here if can(p, mn != "je")]
                here = [p for p in here if can(p, mn == "je")]
                falls = bool(stay)
                for r in consts():
                    del regs[r]
                if stay:
                    regs.update(merge(stay))
                met = stay, dict(regs)
            edges.setdefault(ops[0].imm, []).extend(here)
        if mn in ("jmp", "ret"):
            regs.clear()
            met = [], {}
        if mn[0] == "j" or mn == "ret":
            names.end()
            continue
        if mn == "test":
            same = all(o.type == x86.X86_OP_REG for o in ops) and ops[0].reg == ops[1].reg
            zero = (reg(i, ops[0].reg), ops[0].size) if same else None
        elif mn[:3] not in ("mov", "lea"):
            zero = None
        if ops and (slot := spill(i, ops[0])) and ops[0].access & CS_AC_WRITE:
            v = value(i, ops[1]) if mn == "mov" else None
            regs[slot] = v if v and v[0] in ("const", "any") else None
        dst = reg(i, ops[0].reg) if ops and ops[0].type == x86.X86_OP_REG else None
        if mn[:3] == "mov" and ops[0].type == x86.X86_OP_MEM and not ops[0].mem.index and ops[0].mem.base:
            names.store(reg(i, ops[0].mem.base), ops[0].mem.disp, value(i, ops[1]), ops[0].size)
        if dst in names.stored and ops[0].access & CS_AC_WRITE:
            names.moved(dst)
        if len(ops) == 2 and dst:
            if mn == "lea" and ops[1].mem.base == x86.X86_REG_RIP:
                rva = i.address + i.size + ops[1].mem.disp
                regs[dst] = ("ptr" if rva in code.rdata else "table", rva)
                continue
            if mn == "lea" and ops[1].mem.base and not ops[1].mem.index:
                regs[dst] = "sum", reg(i, ops[1].mem.base), ops[1].mem.disp
                continue
            if mn == "movsxd" and ops[1].type == x86.X86_OP_MEM and ops[1].mem.index and ops[1].mem.scale == 4:
                table, index = (regs.get(reg(i, r)) for r in (ops[1].mem.base, ops[1].mem.index))
                known = table and index and table[0] in ("ptr", "table") and index[0] == "sum"
                regs[dst] = ("case", table[1], reg(i, ops[1].mem.index), *index[1:]) if known else None
                continue
            if mn == "add" and ops[1].type == x86.X86_OP_REG:
                v, t = regs.get(dst), regs.get(reg(i, ops[1].reg))
                if v and t and v[0] == "case" and t[0] in ("ptr", "table") and t[1] == v[1]:
                    continue
            if mn in ("mov", "movabs", "movzx", "movd", "movq", "movups", "movdqu", "movaps", "movdqa"):
                v = value(i, ops[1])
                # A 32-bit move clears the upper half.
                regs[dst] = ("const", v[1].ljust(8, b"\0")) if v and v[0] == "const" else v
                continue
            if mn == "punpcklqdq":
                a, b = value(i, ops[0]), value(i, ops[1])
                both = a and b and a[0] == b[0] == "const"
                regs[dst] = ("const", a[1][:8] + b[1][:8]) if both else None
                continue
            if mn == "xor" and ops[1].type == x86.X86_OP_REG and ops[0].reg == ops[1].reg:
                regs[dst] = ("const", bytes(8))
                continue
        if len(ops) == 2 and mn in ("cmp", "xor", "sub", "pcmpeqb", "pxor"):
            names.meet(value(i, ops[0]), value(i, ops[1]))
        if mn == "cmp" and dst and ops[1].type == x86.X86_OP_IMM:
            bound = dst, ops[1].imm
        if mn not in ("cmp", "test"):
            for o in ops:
                if o.type == x86.X86_OP_REG and o.access & CS_AC_WRITE:
                    regs.pop(reg(i, o.reg), None)
    names.end()
    return names


# arm64 loads, by the size of one register where the mnemonic gives it.
_LOADS = {"ldr": 0, "ldur": 0, "ldp": 0, "ldrb": 1, "ldurb": 1, "ldrh": 2, "ldurh": 2}
_STORES = {"str": 0, "stur": 0, "stp": 0, "strb": 1, "sturb": 1, "strh": 2, "sturh": 2}


def _arm64(code, start, body):
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    md.skipdata = True
    ins = list(md.disasm(body, start))
    targets = {i.operands[-1].imm for i in ins if i.id and i.operands
               and (i.mnemonic[:2] in ("b.", "cb", "tb") or i.mnemonic == "b")
               and i.operands[-1].type == arm64.ARM64_OP_IMM}
    index, _, rvas = code.adds()
    lo, hi = ((r - code.text.va) // 4 for r in (start, start + len(body)))
    a, b = index.searchsorted((lo, hi))
    adds = {code.ins_rva(i): r for i, r in zip(index[a:b].tolist(), rvas[a:b].tolist())}
    names, regs = _Names(), {}

    def reg(i, r):
        n = i.reg_name(r)
        return "x" + n[1:] if n[0] == "w" and n[1:].isdigit() else n

    def value(i, o):
        if o.type == arm64.ARM64_OP_IMM:
            return "const", (o.imm & (2**64 - 1)).to_bytes(8, "little")
        return regs.get(reg(i, o.reg)) if o.type == arm64.ARM64_OP_REG else None

    for i in ins:
        mn = i.mnemonic
        leaves = mn in ("bl", "blr", "b", "br")
        if leaves or i.address in targets:
            for k in range(2):
                names.literal(code, regs.get(f"x{k}"), regs.get(f"x{k + 1}"))
                if mn == "bl" and (regs.get(f"x{k}") or "?")[0] == "ptr":
                    names.passed.add(regs[f"x{k}"][1])
            names.end()
            regs.clear()
        if leaves or not i.id:  # without an id, data between instructions
            continue
        ops = i.operands
        if mn[:2] in ("b.", "cb", "tb") or mn == "ret":
            names.end()
            continue
        if mn in ("cmp", "ccmp", "eor"):
            x, y = ops[-2:] if mn == "eor" else ops[:2]
            names.meet(value(i, x), value(i, y))
        if mn in _LOADS and ops[-1].type == arm64.ARM64_OP_MEM and not ops[-1].mem.index:
            mem = ops[-1].mem
            base = reg(i, mem.base)
            for k, o in enumerate(ops[:-1]):
                size = _LOADS[mn] or {"w": 4, "x": 8, "d": 8, "q": 16}.get(i.reg_name(o.reg)[0], 0)
                regs[reg(i, o.reg)] = ("load", base, mem.disp + k * size, size) if size else None
            continue
        if mn in _STORES and ops[-1].type == arm64.ARM64_OP_MEM and not ops[-1].mem.index:
            mem = ops[-1].mem
            for k, o in enumerate(ops[:-1]):
                size = _STORES[mn] or {"w": 4, "x": 8}.get(i.reg_name(o.reg)[0], 0)
                names.store(reg(i, mem.base), mem.disp + k * size, value(i, o), size)
            continue
        if ops and ops[0].type == arm64.ARM64_OP_REG and reg(i, ops[0].reg) in names.stored:
            names.moved(reg(i, ops[0].reg))
        if mn in ("mov", "movz") and len(ops) == 2:
            v = value(i, ops[1])
            if v and v[0] == "const" and ops[1].shift.value:
                v = "const", (ops[1].imm << ops[1].shift.value).to_bytes(8, "little")
            regs[reg(i, ops[0].reg)] = v
            continue
        if mn == "movk":
            dst = reg(i, ops[0].reg)
            v = regs.get(dst)
            if v and v[0] == "const":
                at = ops[1].shift.value // 8
                regs[dst] = "const", v[1][:at] + ops[1].imm.to_bytes(2, "little") + v[1][at + 2:]
            continue
        if i.address in adds and adds[i.address] in code.rdata:
            regs[reg(i, ops[0].reg)] = "ptr", adds[i.address]
            continue
        if mn not in ("cmp", "ccmp", "cmn", "tst") and mn[:2] != "st" and ops and ops[0].type == arm64.ARM64_OP_REG:
            regs.pop(reg(i, ops[0].reg), None)
    names.end()
    return names


def _names(code, start, end):
    o = start - code.text.va + code.text.raw
    return (_arm64 if code.arch == "arm64" else _x64)(code, start, code.d[o:o + end - start])


def compared(code, start, end):
    """The byte strings the function at rvas start to end compares a string with,
    or passes to a call with their length, and the rvas of the literals it
    passes to a call without one certain length."""
    names = _names(code, start, end)
    return names.found, names.passed - names.read


def strings(code, start, end):
    """The text among the byte strings the function at rvas start to end
    compares a string with, passes to a call with their length or stores
    piece by piece."""
    names = _names(code, start, end)
    return {b.decode("ascii") for b in names.found | names.made if b.isascii() and b.decode("ascii").isprintable()}
