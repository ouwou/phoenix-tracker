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

A constant can be loaded before a branch and used after it, so values are
kept until a jump target. The comparisons of one name end at a branch.
"""

from capstone import CS_AC_WRITE, CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_64, CS_MODE_ARM, Cs, arm64, x86

import peflow

LONGEST = 256


class _Names:
    """The compared bytes by the register that points at the name."""

    def __init__(self):
        self.found, self.seen = set(), {}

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
            n = int.from_bytes(n[1], "little")
            if 0 < n < LONGEST:
                self.found.add(bytes(code.d[code.roff(ptr[1]):code.roff(ptr[1]) + n]))

    def end(self):
        for at in self.seen.values():
            if len(at) == max(at) + 1:
                self.found.add(bytes(at[i] for i in range(len(at))))
        self.seen.clear()


def _x64(code, start, body):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(body, start))
    targets = {i.operands[0].imm for i in ins if i.mnemonic[0] == "j" and i.operands[0].type == x86.X86_OP_IMM}
    args = (peflow.SYSV if code.sysv else peflow.WIN)[0]
    names, regs = _Names(), {}

    def reg(i, r):
        n = i.reg_name(r)
        return peflow.R64.get(n, n)

    def value(i, o):
        if o.type == x86.X86_OP_IMM:
            return "const", (o.imm & ((1 << 8 * o.size) - 1)).to_bytes(o.size, "little")
        if o.type == x86.X86_OP_REG:
            return regs.get(reg(i, o.reg))
        if o.mem.index or not o.mem.base:
            return None
        if o.mem.base == x86.X86_REG_RIP:
            rva = i.address + i.size + o.mem.disp
            return ("const", code.d[code.roff(rva):code.roff(rva) + o.size]) if rva in code.rdata else None
        return "load", reg(i, o.mem.base), o.mem.disp, o.size

    for i in ins:
        mn, ops = i.mnemonic, i.operands
        # Names whose memcmp calls were merged reach the one call by a jump or
        # by running into its label, with the arguments set.
        leaves = mn in ("call", "jmp")
        if leaves or i.address in targets:
            for a, b in zip(args[:2], args[1:3]):
                names.literal(code, regs.get(a), regs.get(b))
            names.end()
            regs.clear()
        if leaves:
            continue
        if mn[0] == "j" or mn == "ret":
            names.end()
            continue
        dst = reg(i, ops[0].reg) if ops and ops[0].type == x86.X86_OP_REG else None
        if len(ops) == 2 and dst:
            if mn == "lea" and ops[1].mem.base == x86.X86_REG_RIP:
                rva = i.address + i.size + ops[1].mem.disp
                regs[dst] = ("ptr", rva) if rva in code.rdata else None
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
        if mn not in ("cmp", "test"):
            for o in ops:
                if o.type == x86.X86_OP_REG and o.access & CS_AC_WRITE:
                    regs.pop(reg(i, o.reg), None)
    names.end()
    return names.found


# arm64 loads, by the size of one register where the mnemonic gives it.
_LOADS = {"ldr": 0, "ldur": 0, "ldp": 0, "ldrb": 1, "ldurb": 1, "ldrh": 2, "ldurh": 2}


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
    return names.found


def compared(code, start, end):
    """The byte strings the function at rvas start to end compares a string with,
    or passes to a call with their length."""
    o = start - code.text.va + code.text.raw
    return (_arm64 if code.arch == "arm64" else _x64)(code, start, code.d[o:o + end - start])
