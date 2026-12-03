"""The length that goes with a &str literal, read from the code that uses it.

A literal without format arguments has no length byte in .rdata. Only the
code that uses it knows where it ends, so each use is disassembled with
capstone and the length is followed through registers and stack slots to
where it meets the pointer:

- a call or tail jump: the pointer in rcx, rdx or r8 and the length in the
  next argument register, or the pointer in r9 and the length at [rsp+0x20]
  (System V: rdi to r8, and r9 with [rsp]);
- a store: the pointer at [base+disp] and the length at [base+disp+8];
- a return: the pointer in rax and the length in rdx;
- an inlined copy: a buffer allocated by a call whose rcx (rdi) is a constant,
  filled with 8- or 16-byte loads from the literal. The allocation size is
  the length.

Each use is read from its function's .pdata start, so decoding starts on
an instruction boundary, but only a window around the use is decoded in
detail. Known values are forgotten at every jump target.
"""

import bisect
import collections
import re
import struct

from capstone import CS_AC_WRITE, CS_ARCH_X86, CS_MODE_64, Cs, x86

import pecode

# movdqu, movups or mov r64 from [rip+disp32]
LOAD = re.compile(rb"(?s)(?:\xf3[\x40-\x4f]?\x0f\x6f|[\x40-\x4f]?\x0f\x10|[\x48\x4c]\x8b)"
                  rb"[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](.{4})")
# Argument registers, the stack slot of the next argument, and the registers a call clobbers.
WIN = (("rcx", "rdx", "r8", "r9"), 0x20, ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"))
SYSV = (("rdi", "rsi", "rdx", "rcx", "r8", "r9"), 0,
        ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"))
BEFORE, AFTER = 0xC0, 0x100

R64 = {}
for _b in "abcd":
    for _n in (f"r{_b}x", f"e{_b}x", f"{_b}x", f"{_b}l", f"{_b}h"):
        R64[_n] = f"r{_b}x"
for _b in ("si", "di", "bp", "sp"):
    for _n in (f"r{_b}", f"e{_b}", _b, _b + "l"):
        R64[_n] = "r" + _b
for _i in range(8, 16):
    for _s in ("", "d", "w", "b"):
        R64[f"r{_i}{_s}"] = f"r{_i}"


def _sites(code, first):
    """Addresses of the instructions that load (lea) or read (mov, movups)
    an .rdata address whose first byte is `first`."""
    d, lo, hi = code.d, *code._text_span()
    out = []
    for pat in (pecode.LEA, LOAD):
        for m in pat.finditer(d, lo, hi):
            rva = code._text_rva(m.end()) + struct.unpack("<i", m.group(1))[0]
            if rva in code.rdata and d[code.roff(rva)] == first:
                out.append(code._text_rva(m.start()))
    return out


class _Flow:
    """Known register and stack-slot values in one window."""

    def __init__(self, code, first, uses):
        self.code, self.first, self.uses = code, first, uses
        self.regs, self.mem = {}, {}
        self.push = None
        self.args, self.stack, self.volatile = SYSV if code.sysv else WIN

    def starts(self, rva):
        return rva in self.code.rdata and self.code.d[self.code.roff(rva)] == self.first

    def pair(self, p, n, at):
        if p and p[0] == "ptr" and n and n[0] == "imm":
            self.uses[p[1]].append((n[1], at))

    def forget(self):
        self.regs.clear()
        self.mem.clear()
        self.push = None

    def forget_mem(self, base, lo, hi):
        for k in [k for k in self.mem if k[0] == base and lo < k[1] < hi]:
            del self.mem[k]

    def step(self, ins):
        regs, mem = self.regs, self.mem
        ops, mn = ins.operands, ins.mnemonic

        def rn(r):
            n = ins.reg_name(r)
            return R64.get(n, n)

        o0 = ops[0] if ops else None
        o1 = ops[1] if len(ops) > 1 else None
        if mn == "lea" and o1.mem.base == x86.X86_REG_RIP:
            t = ins.address + ins.size + o1.mem.disp
            regs[rn(o0.reg)] = ("ptr", t) if self.starts(t) else None
            return
        if (mn in ("mov", "movups", "movdqu", "movaps", "movdqa") and o0.type == x86.X86_OP_REG
                and o1.type == x86.X86_OP_MEM and o1.mem.base == x86.X86_REG_RIP and o0.size in (8, 16)):
            t = ins.address + ins.size + o1.mem.disp
            regs[rn(o0.reg)] = ("lit", t, o0.size) if t in self.code.rdata else None
            return
        if (mn in ("mov", "movups", "movdqu") and o0.type == x86.X86_OP_MEM and o0.mem.index == 0
                and o1.type == x86.X86_OP_REG and (regs.get(rn(o1.reg)) or ("",))[0] == "lit"):
            buf, v, disp = regs.get(rn(o0.mem.base)), regs[rn(o1.reg)], o0.mem.disp
            if buf and buf[0] == "buf" and 0 <= disp and disp + v[2] <= buf[1] and self.starts(v[1] - disp):
                self.uses[v[1] - disp].append((buf[1], ins.address))
            if mn != "mov":
                return
        if mn == "mov" and o0.type == x86.X86_OP_REG and o0.size in (4, 8):
            r = rn(o0.reg)
            if o1.type == x86.X86_OP_IMM:
                regs[r] = ("imm", o1.imm & 0xFFFFFFFFFFFFFFFF)
                return
            if o1.type == x86.X86_OP_REG and o0.size == 8:
                regs[r] = regs.get(rn(o1.reg))
                return
            if o1.type == x86.X86_OP_MEM and o1.mem.index == 0 and o0.size == 8 and o1.mem.base != x86.X86_REG_RIP:
                regs[r] = mem.get((rn(o1.mem.base), o1.mem.disp))
                return
        if mn == "mov" and o0.type == x86.X86_OP_MEM and o0.size == 8 and o0.mem.index == 0:
            key = (rn(o0.mem.base), o0.mem.disp)
            self.forget_mem(key[0], key[1] - 8, key[1] + 8)
            v = ("imm", o1.imm) if o1.type == x86.X86_OP_IMM else regs.get(rn(o1.reg))
            mem[key] = v
            self.pair(v, mem.get((key[0], key[1] + 8)), ins.address)
            self.pair(mem.get((key[0], key[1] - 8)), v, ins.address)
            return
        if mn == "xor" and o0.type == o1.type == x86.X86_OP_REG and o0.reg == o1.reg:
            regs[rn(o0.reg)] = ("imm", 0)
            return
        if mn == "push" and o0.type == x86.X86_OP_IMM:
            self.push = ("imm", o0.imm)
            return
        if mn == "pop" and self.push is not None:
            regs[rn(o0.reg)], self.push = self.push, None
            return
        if mn == "call" or (mn == "jmp" and o0.type == x86.X86_OP_IMM):
            args = self.args
            for i, r in enumerate(args):
                p = regs.get(r)
                if p and p[0] == "ptr":
                    self.pair(p, regs.get(args[i + 1]) if i < len(args) - 1 else mem.get(("rsp", self.stack)),
                              ins.address)
            n = regs.get(args[0])
            if mn == "jmp":
                self.forget()
                return
            for r in self.volatile:
                regs.pop(r, None)
            if n and n[0] == "imm" and 0 < n[1] < 4096:
                regs["rax"] = regs["rdx"] = ("buf", n[1])
            return
        if mn == "ret":
            self.pair(regs.get("rax"), regs.get("rdx"), ins.address)
            self.forget()
            return
        if mn in ("jmp", "ud2", "int3"):
            self.forget()
            return
        for w in ins.regs_access()[1]:
            r = rn(w)
            regs.pop(r, None)
            for k in [k for k in mem if k[0] == r]:
                del mem[k]
        for o in ops:
            if o.type == x86.X86_OP_MEM and o.access & CS_AC_WRITE and o.mem.base != x86.X86_REG_RIP:
                base = rn(o.mem.base) if o.mem.base else None
                if o.mem.index:
                    self.forget_mem(base, -2**63, 2**63)
                else:
                    self.forget_mem(base, o.mem.disp - 8, o.mem.disp + o.size)


def literal_uses(code, first=0x2F):
    """{literal rva: [(length, address of the use)]} for every literal
    starting with the byte `first` whose length a use pairs with it."""
    d, text = code.d, code.text
    funcs = code.functions()
    starts = [f[0] for f in funcs]
    by_func = collections.defaultdict(list)
    for s in _sites(code, first):
        i = bisect.bisect_right(starts, s) - 1
        if i >= 0 and funcs[i][0] <= s < funcs[i][1]:
            by_func[funcs[i]].append(s)
    lite = Cs(CS_ARCH_X86, CS_MODE_64)
    full = Cs(CS_ARCH_X86, CS_MODE_64)
    full.detail = True
    uses = collections.defaultdict(list)
    for (a, b), sites in by_func.items():
        off = a - text.va + text.raw
        body = d[off:off + (b - a)]
        bounds, targets = [], set()
        for addr, _, mn, ops in lite.disasm_lite(body, a):
            bounds.append(addr)
            if mn[0] == "j" and ops.startswith("0x"):
                targets.add(int(ops, 16))
        windows = []
        for s in sorted(sites):
            lo = bounds[max(bisect.bisect_left(bounds, s - BEFORE), 0)] if bounds else s
            hi = min(s + AFTER, b)
            if windows and lo <= windows[-1][1]:
                windows[-1][1] = max(windows[-1][1], hi)
            else:
                windows.append([lo, hi])
        for lo, hi in windows:
            flow = _Flow(code, first, uses)
            for ins in full.disasm(d[off + lo - a:off + hi - a], lo):
                if ins.address in targets:
                    flow.forget()
                flow.step(ins)
    return uses


def literals(code, rx, first=0x2F):
    """({str}, {rva: [lengths]}): the literals whose every use agrees on one
    length and whose text fullmatches rx, and the ones whose uses disagree."""
    found, conflicts = set(), {}
    uses = code.literal_uses(first) if code.arch == "arm64" else literal_uses(code, first)
    for rva, ls in uses.items():
        lens = sorted({n for n, _ in ls})
        if len(lens) > 1:
            conflicts[rva] = lens
            continue
        n = lens[0]
        if not 0 < n < 4096:
            continue
        o = code.roff(rva)
        try:
            s = code.d[o:o + n].decode()
        except UnicodeDecodeError:
            continue
        if rx.fullmatch(s):
            found.add(s)
    return found, conflicts
