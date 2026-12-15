"""Readers for the shapes rustc leaves in an ARM64 PE, beside pecode's x64 ones.

An ARM64 instruction is one little-endian u32, so .text is read as an array
of them with numpy. An address is built in two instructions, adrp for its
4 KiB page and an add of the low 12 bits.
"""

import struct

import numpy as np

import pe
import pecode

LOOK = 12  # instructions searched after an adrp for the adds of its page
BACK = 32  # instructions read back from a use for the values it uses
AHEAD = 64  # instructions followed forward from an add to its uses
LUT_GAP = 8  # instructions between the adds of an enum-to-&str table pair


def _sx(v, bits):
    return np.where(v & (1 << (bits - 1)), v - (1 << bits), v)


def _slots(x):
    """The 64-bit register stores among instructions x: [(mask, register,
    base, offset)], two slots for an stp. A post-indexed stp stores at
    [base] before it moves base."""
    st = (x & 0xFFC00000) == 0xF9000000
    stur = (x & 0xFFE00C00) == 0xF8000000
    one = np.where(st, ((x >> 10) & 0xFFF) * 8, _sx((x >> 12) & 0x1FF, 9))
    stp = np.isin(x & 0xFFC00000, (0xA9000000, 0xA9800000))
    post = (x & 0xFFC00000) == 0xA8800000
    two = np.where(post, 0, _sx((x >> 15) & 0x7F, 7) * 8)
    base = (x >> 5) & 31
    return [(st | stur, x & 31, base, one), (stp | post, x & 31, base, two),
            (stp | post, (x >> 10) & 31, base, two + 8)]


class Code(pecode.Code):
    arch = "arm64"

    def __init__(self, img):
        super().__init__(img)
        lo, hi = self._text_span()
        self.w = np.frombuffer(self.d, dtype="<u4", count=(hi - lo) // 4, offset=lo)
        self._adds = self._pairs = None

    def ins_rva(self, i):
        return self.text.va + 4 * i

    def adds(self):
        """(index of the add, register, rva) for each adrp and add pair."""
        if self._adds is None:
            w = self.w
            adrp = np.nonzero((w & 0x9F000000) == 0x90000000)[0]
            aw = w[adrp].astype(np.int64)
            imm = _sx((((aw >> 5) & 0x7FFFF) << 2) | ((aw >> 29) & 3), 21) << 12
            page = ((self.text.va + 4 * adrp) & ~0xFFF) + imm
            rd = aw & 31
            done = np.zeros(len(adrp), bool)
            out_i, out_r, out_v = [], [], []
            for k in range(1, LOOK + 1):
                j = adrp + k
                ok = (j < len(w)) & ~done
                j = np.minimum(j, len(w) - 1)
                x = w[j].astype(np.int64)
                hit = ok & ((x & 0xFF800000) == 0x91000000) & (((x >> 5) & 31) == rd)
                sh = (x >> 22) & 1
                out_i.append(j[hit])
                out_r.append((x & 31)[hit])
                out_v.append((page + (((x >> 10) & 0xFFF) << (12 * sh)))[hit])
                # The page register written again ends the search.
                store = ((x & 0x0A000000) == 0x08000000) & ((x >> 22) & 1 == 0)
                done |= ok & ((x & 31) == rd) & ~store
            i, r, v = (np.concatenate(a) for a in (out_i, out_r, out_v))
            order = np.argsort(i)
            self._adds = i[order], r[order], v[order]
        return self._adds

    def _targets(self):
        """A mask of the instructions a direct branch can reach."""
        w = self.w
        n = len(w)
        m = np.zeros(n, bool)
        for mask, op, shift, bits in ((0x7C000000, 0x14000000, 0, 26),   # b, bl
                                      (0xFF000010, 0x54000000, 5, 19),   # b.cond
                                      (0x7E000000, 0x34000000, 5, 19),   # cbz, cbnz
                                      (0x7E000000, 0x36000000, 5, 14)):  # tbz, tbnz
            i = np.nonzero((w & mask) == op)[0]
            t = i + _sx((w[i].astype(np.int64) >> shift) & ((1 << bits) - 1), bits)
            m[t[(t >= 0) & (t < n)]] = True
        return m

    @staticmethod
    def _writes(x, reg):
        """Whether instructions x (int64) write register reg, or leave the
        path (a jump), so that a value from before them doesn't reach past."""
        branch = (x & 0x1C000000) == 0x14000000
        call = ((x & 0xFC000000) == 0x94000000) | ((x & 0xFFFFFC1F) == 0xD63F0000)
        ldst = (x & 0x0A000000) == 0x08000000
        load = ldst & (((x >> 22) & 1) == 1)
        pair = load & ((x & 0x3A000000) == 0x28000000)
        rd = x & 31
        return ((~branch & ~ldst & (rd == reg)) | (load & (rd == reg)) | (pair & (((x >> 10) & 31) == reg))
                | (call & ((reg <= 18) | (reg == 30))) | (branch & ~call))

    def _values(self, at, reg, tgt):
        """What register `reg` holds just before instruction `at`, read back
        over the instructions before it: (kind, value) arrays, kind 1 for an
        address from an add, 2 for a constant from movz, 0 unknown."""
        w = self.w
        ai, ar, av = self.adds()
        kind = np.zeros(len(at), np.int8)
        val = np.zeros(len(at), np.int64)
        live = np.ones(len(at), bool)
        for k in range(1, BACK + 1):
            j = at - k
            live &= (j >= 0) & ~tgt[np.maximum(j + 1, 0)]
            j = np.maximum(j, 0)
            x = w[j].astype(np.int64)
            hit = live & self._writes(x, reg)
            rd = x & 31
            movz = hit & ((x & 0x7F800000) == 0x52800000) & (rd == reg)
            kind[movz] = 2
            val[movz] = ((x >> 5) & 0xFFFF)[movz] << (16 * ((x >> 21) & 3))[movz]
            add = hit & ((x & 0xFF800000) == 0x91000000) & (rd == reg)
            if add.any():
                p = np.minimum(np.searchsorted(ai, j[add]), len(ai) - 1)
                ok = (ai[p] == j[add]) & (ar[p] == reg[add])
                sel = np.nonzero(add)[0][ok]
                kind[sel] = 1
                val[sel] = av[p[ok]]
            live &= ~hit
        return kind, val

    def str_pairs(self):
        """(pointer rva, length) arrays for every &str the code builds next to
        its length: an stp of the two, or the two in consecutive argument
        registers at a call or tail jump. Each address an add makes is
        followed forward to its uses; the length is read back from each use."""
        if self._pairs is None:
            w = self.w
            n = len(w)
            tgt = self._targets()
            ai, ar, av = self.adds()
            keep = pe.mask(self.rdata, av)
            ai, ar, av = ai[keep], ar[keep], av[keep]
            ev_at, ev_reg, ev_p = [], [], []
            st_at, st_base, st_off, st_p = [], [], [], []
            live = np.ones(len(ai), bool)
            for k in range(1, AHEAD + 1):
                j = np.minimum(ai + k, n - 1)
                live &= (ai + k < n) & ~tgt[j]
                x = w[j].astype(np.int64)
                ret = (x & 0xFFFFFC1F) == 0xD65F0000
                jump = ((x & 0x7C000000) == 0x14000000) | np.isin(x & 0xFFFFFC1F, (0xD63F0000, 0xD61F0000))
                call = live & ((jump & (ar < 7)) | (ret & (ar == 0)))
                ev_at.append(j[call])
                ev_reg.append(ar[call] + 1)
                ev_p.append(av[call])
                for m, reg, base, off in _slots(x):
                    hit = live & m & (reg == ar)
                    st_at.append(j[hit])
                    st_base.append(base[hit])
                    st_off.append(off[hit])
                    st_p.append(av[hit])
                live &= ~self._writes(x, ar)
            # A stored pointer: the length is stored to the next 8 bytes nearby.
            at, base, off, p = (np.concatenate(a) for a in (st_at, st_base, st_off, st_p))
            found = np.zeros(len(at), bool)
            for k in range(-BACK, AHEAD + 1):
                j = np.clip(at + k, 0, n - 1)
                y = w[j].astype(np.int64)
                for m, reg, b, o in _slots(y):
                    hit = ~found & m & (b == base) & (o == off + 8)
                    ev_at.append(j[hit])
                    ev_reg.append(reg[hit])
                    ev_p.append(p[hit])
                    found |= hit
            at, reg, p = (np.concatenate(a) for a in (ev_at, ev_reg, ev_p))
            kind, val = self._values(at, reg, tgt)
            ok = kind == 2
            self._pairs = p[ok], val[ok]
        return self._pairs

    def leas(self):
        if self._leas is None:
            v = self.adds()[2]
            self._leas = {int(x) for x in v[pe.mask(self.rdata, v)]}
        return self._leas

    def text_constants(self):
        """(instruction index, 8 bytes) for each register movk fills with
        its fourth quarter, the other three having been set shortly before."""
        w = self.w
        last = np.nonzero((w & 0xFFE00000) == 0xF2E00000)[0]  # movk x, #imm, lsl #48
        x = w[last].astype(np.int64)
        rd, val = x & 31, ((x >> 5) & 0xFFFF) << 48
        have = np.full(len(last), 8)
        for k in range(1, LOOK + 1):
            j = np.maximum(last - k, 0)
            y = w[j].astype(np.int64)
            part = (y >> 21) & 3
            hit = ((y & 31) == rd) & np.isin(y & 0xFF800000, (0xF2800000, 0xD2800000)) & (have >> part & 1 == 0)
            # A 32-bit movz sets the first quarter too.
            hit |= ((y & 31) == rd) & ((y & 0xFFE00000) == 0x52800000) & (have & 1 == 0)
            val = np.where(hit, val | (((y >> 5) & 0xFFFF) << (16 * part)), val)
            have = np.where(hit, have | (1 << part), have)
        full = have == 15
        return [(i, v.to_bytes(8, "little")) for i, v in zip(last[full].tolist(), val[full].tolist()) if v >= 0]

    def inline_loads(self):
        # A literal isn't aligned, so the code makes its address with an add: leas() has it.
        return set()

    def arg_strs(self):
        out = set()
        d = self.d
        for p, n in set(zip(*(a.tolist() for a in self.str_pairs()))):
            if p not in self.rdata or not 0 < n < 4096:
                continue
            o = self.roff(p)
            try:
                out.add(d[o:o + n].decode())
            except UnicodeDecodeError:
                pass
        return out

    def literal_uses(self, first=0x2F):
        """{literal rva: [(length, None)]} for the pairs whose text starts with `first`."""
        uses = {}
        d = self.d
        for p, n in zip(*(a.tolist() for a in self.str_pairs())):
            if p in self.rdata and d[self.roff(p)] == first:
                uses.setdefault(p, []).append((n, None))
        return uses

    def functions(self):
        """(start, end) rvas of every function in .pdata, sorted. An ARM64
        entry is the start and either packed unwind data, which holds the
        length, or the rva of .xdata, whose first word holds it."""
        if not hasattr(self.img, "dirs"):
            return self.img.functions()
        rva, size = self.img.dirs[3]
        e = np.frombuffer(self.d, dtype="<u4", count=size // 4, offset=self.img.off(rva)).reshape(-1, 2)
        out = []
        for start, unwind in e.tolist():
            if unwind & 3:
                n = (unwind >> 2) & 0x7FF
            else:
                n = struct.unpack_from("<I", self.d, self.img.off(unwind))[0] & 0x3FFFF
            out.append((start, start + 4 * n))
        return sorted(out)

    def lea_sites(self):
        """{.rdata rva: [rva of each add in .text that makes it]}."""
        ai, _, av = self.adds()
        keep = pe.mask(self.rdata, av)
        out = {}
        for i, v in zip(ai[keep].tolist(), av[keep].tolist()):
            out.setdefault(v, []).append(self.ins_rva(i))
        return out

    def str_luts(self):
        """Enum-to-&str functions compiled to two tables, lengths (u64, or u8
        from 2.0.3's rustc) right before relative offsets (i32), whose
        addresses the code makes a few instructions apart. Returns {table
        rva: [names]}."""
        ai, _, av = self.adds()
        keep = pe.mask(self.rdata, av)
        ai, av = ai[keep], av[keep]
        found = {}
        for k in range(1, 4):
            near = (ai[k:] - ai[:-k]) <= LUT_GAP
            for a, b in ((av[:-k], av[k:]), (av[k:], av[:-k])):
                diff = b - a
                cand = near & (diff > 2) & (diff < 8 * 5000) & ((diff % 8 == 0) | ((diff < 4096 + 8) & (b % 4 == 0)))
                for lens, rel in set(zip(a[cand].tolist(), b[cand].tolist())):
                    if rel not in found and (names := self.lut(lens, rel)) is not None:
                        found[rel] = names
        return found

    def imm64s(self):
        """Every 64-bit constant the code builds with a movz and three movk."""
        w = self.w
        n = len(w)
        z = np.nonzero((w & 0xFFE00000) == 0xD2800000)[0]  # movz x, #imm (lsl 0)
        x = w[z].astype(np.int64)
        rd, val = x & 31, (x >> 5) & 0xFFFF
        seen = np.zeros(len(z), np.int8)
        for k in range(1, 9):
            j = np.minimum(z + k, n - 1)
            y = w[j].astype(np.int64)
            hw = (y >> 21) & 3
            hit = ((y & 0xFF800000) == 0xF2800000) & ((y & 31) == rd) & (hw > 0) & ((seen >> hw) & 1 == 0)
            val |= np.where(hit, ((y >> 5) & 0xFFFF) << (16 * hw), 0)
            seen |= np.where(hit, 1 << hw, 0).astype(np.int8)
        return {int(v) & ((1 << 64) - 1) for v in val[seen == 0b1110]}
