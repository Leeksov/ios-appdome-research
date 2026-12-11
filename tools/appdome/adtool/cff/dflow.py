"""Flow-sensitive forward constant propagation (+ backward liveness) over a function CFG.

Lattice per location: absent = unknown (bottom); value = known.
  register values:  int            full 64-bit value known
                    ('L', v)       only low 32 bits known (from `cmp wN, #c` + b.eq refinement)
                    ('S', off)     sp-relative pointer: SP_at_entry + off
  memory:           ('m', off, size) -> int   (frame slots, offsets relative to SP at entry)
  flags:            'f' -> ('nzcv', n, z, c, v)          fully known flags
                           ('eq', reg, val, width)        last compare was `cmp reg, val`
Meet = keep only identical entries.  Unvisited blocks = top (optimistic), but every block that has
no known predecessor (landing pads, jump-table targets, unreachable cycles) is seeded with bottom,
and `br` (unknown indirect jumps) flow into every block.
Calls (bl/blr/svc) clobber x0-x18, x30, flags and all *escaped* frame slots.
A frame slot escapes when an sp-derived pointer reaches a call argument, memory, or untracked arithmetic;
stores through untracked pointers kill all escaped slots (offset >= lowest escaped offset).
"""
import struct
from capstone.arm64 import *

import os
VSETS = os.environ.get("CFF_NOVSET") != "1"
VCAP = 512
UNBOUNDED_SCAN = os.environ.get("CFF_UNBOUNDED_SCAN") == "1"
JTMOV = os.environ.get("CFF3_NOJTMOV") != "1"
DEADROOT = os.environ.get("CFF3_NODEADROOT") != "1"
SSLOT = os.environ.get("CFF3_NOSSLOT") != "1"
OPTBR = os.environ.get("CFF3_NOOPTBR") != "1"
ISLAND = os.environ.get("CFF_NOISLAND") != "1"
BITSET = os.environ.get("CFF3_NOBITSET") != "1"
VSPLIT = os.environ.get("CFF3_NOVSPLIT") != "1"
VMEM = os.environ.get("CFF3_NOVMEM") != "1"
VTRANS = os.environ.get("CFF3_NOVTRANS") != "1"
M32 = 0xffffffff
M64 = (1 << 64) - 1
CALLS = {"bl", "blr", "blraa", "blrab", "blraaz", "blrabz", "svc"}
UNCOND_END = {"ret", "retaa", "retab", "br", "braa", "brab", "braaz", "brabz", "eret"}
CONDBR = {"cbz", "cbnz", "tbz", "tbnz"}
CC = ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]


def regw(name):
    """capstone reg name -> (canon, width) or None"""
    if name is None: return None
    if name in ("sp", "wsp"): return ("sp", 64 if name == "sp" else 32)
    if name in ("xzr", "wzr"): return ("zr", 64 if name[0] == "x" else 32)
    if name in ("fp",): return (29, 64)
    if name in ("lr",): return (30, 64)
    if name[0] in "wx" and name[1:].isdigit(): return (int(name[1:]), 64 if name[0] == "x" else 32)
    return None


def condval(c, f):
    _, n, z, cy, v = f
    c = {"cs": "hs", "cc": "lo"}.get(c, c)
    r = {"eq": z, "ne": not z, "hs": cy, "lo": not cy, "mi": n, "pl": not n, "vs": v, "vc": not v,
         "hi": cy and not z, "ls": not (cy and not z), "ge": n == v, "lt": n != v,
         "gt": (not z) and n == v, "le": not ((not z) and n == v), "al": True, "nv": True}[c]
    return bool(r)


def flags_sub(a, b, w):
    m = M32 if w == 32 else M64; sb = 1 << (w - 1)
    a &= m; b &= m; r = (a - b) & m
    return ("nzcv", bool(r & sb), r == 0, a >= b, bool(((a ^ b) & (a ^ r)) & sb))


def flags_add(a, b, w):
    m = M32 if w == 32 else M64; sb = 1 << (w - 1)
    a &= m; b &= m; full = a + b; r = full & m
    return ("nzcv", bool(r & sb), r == 0, full > m, bool((~(a ^ b) & (a ^ r)) & sb))


def flags_logic(r, w):
    m = M32 if w == 32 else M64; r &= m
    return ("nzcv", bool(r >> (w - 1)), r == 0, False, False)


def shift_val(v, st, amt, w):
    m = M32 if w == 32 else M64
    v &= m
    if st == ARM64_SFT_LSL: return (v << amt) & m
    if st == ARM64_SFT_LSR: return v >> amt
    if st == ARM64_SFT_ASR:
        if v >> (w - 1): v -= 1 << w
        return (v >> amt) & m
    if st == ARM64_SFT_ROR: amt %= w; return ((v >> amt) | (v << (w - amt))) & m
    if st == ARM64_SFT_MSL: return ((v << amt) | ((1 << amt) - 1)) & m
    return None


def sext(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


class Flow:
    def __init__(self, F):
        self.F = F; self.I = F.ins; self.md = F.md; self.byaddr = F.byaddr
        self.vregs = {st for _, st, _ in getattr(F, "disps", [])}
        # registers that feed the state register (shared `csel wst, w9, ...` tails) also keep value sets
        self.vsrc = set()
        if self.vregs:
            for _it in range(4 if VTRANS else 1):
                n0 = len(self.vsrc)
                tgt_ = self.vregs | (self.vsrc if VTRANS else set())
                for x in self.I:
                    if not x.operands or x.operands[0].type != ARM64_OP_REG: continue
                    dn = self.md.reg_name(x.operands[0].reg)
                    rd_ = regw(dn)
                    if rd_ is None or rd_[0] not in tgt_: continue
                    if dn[0] != "w" and not (VTRANS and dn[0] == "x"): continue
                    wd = struct.unpack("<I", bytes(x.bytes))[0]
                    if (wd & 0x1fe00800) == 0x1a800000 or (x.mnemonic == "mov" and x.operands[1].type == ARM64_OP_REG):
                        for o in x.operands[1:]:
                            if o.type == ARM64_OP_REG:
                                rr = regw(self.md.reg_name(o.reg))
                                if rr and isinstance(rr[0], int): self.vsrc.add(rr[0])
                if len(self.vsrc) == n0: break
            self.vregs |= self.vsrc
        if JTMOV:
            # registers feeding jump-table indices (`add w8, w8, w23; ...; ldrb w10, [x19, x8]; add; br`) keep value sets
            for k, x in enumerate(self.I):
                if x.mnemonic != "br": continue
                for j in range(k - 1, max(-1, k - 10), -1):
                    y = self.I[j]
                    if y.mnemonic.startswith("b") or y.mnemonic in UNCOND_END: break
                    if y.mnemonic in ("ldrb", "ldrh", "ldrsw", "ldr") and y.operands[-1].type == ARM64_OP_MEM and y.operands[-1].mem.index:
                        ir = regw(self.md.reg_name(y.operands[-1].mem.index))
                        if ir and isinstance(ir[0], int):
                            self.vregs.add(ir[0])
                            for q in range(j - 1, max(-1, j - 10), -1):
                                z = self.I[q]
                                if z.mnemonic.startswith("b") or z.mnemonic in UNCOND_END: break
                                if ir[0] in self.F.rw(z)[1]:
                                    if z.mnemonic in ("add", "sub", "mov", "eor", "orr"):
                                        for o in z.operands[1:]:
                                            if o.type == ARM64_OP_REG:
                                                rr = regw(self.md.reg_name(o.reg))
                                                if rr and isinstance(rr[0], int): self.vregs.add(rr[0])
                                    break
                        break
        self.esc = None  # lowest escaped frame offset
        self._sem = {}
        self.extra_leaders = set()
        self.sslot = set(); self.esc_exact = set()
        self.sslot_ins = self.find_sslot_loads() if SSLOT else set()
        for _ in range(8):
            self.build_cfg()
            e0 = self.esc; nl = len(self.extra_leaders); ns = len(self.sslot); ne = len(self.esc_exact)
            self.solve()
            if self.esc == e0 and len(self.extra_leaders) == nl and len(self.sslot) == ns and len(self.esc_exact) == ne: break
        self._cache = {}

    def noret(self, x):
        return x.mnemonic == "bl" and x.operands[0].type == ARM64_OP_IMM and x.operands[0].imm in getattr(self.F.b, "noreturn", ())

    # ---------------- CFG ----------------
    def build_cfg(self):
        I = self.I; n = len(I); lead = {0} | self.extra_leaders
        for k, x in enumerate(I):
            m = x.mnemonic
            if m == "b" or m.startswith("b.") or m in CONDBR:
                t = x.operands[-1].imm if x.operands and x.operands[-1].type == ARM64_OP_IMM else None
                if t in self.byaddr: lead.add(self.byaddr[t])
                if k + 1 < n: lead.add(k + 1)
            elif m in UNCOND_END or self.noret(x):
                if k + 1 < n: lead.add(k + 1)
        L = sorted(lead); self.blocks = []; self.bof = [0] * n
        for i, s in enumerate(L):
            e = L[i + 1] if i + 1 < len(L) else n
            self.blocks.append((s, e))
            for k in range(s, e): self.bof[k] = i
        self.bstart = {s: i for i, (s, e) in enumerate(self.blocks)}
        self.succ = [[] for _ in self.blocks]; self.anybr = []
        for i, (s, e) in enumerate(self.blocks):
            x = I[e - 1]; m = x.mnemonic
            nxt = self.bstart.get(e)
            if m == "b":
                t = x.operands[0].imm if x.operands[0].type == ARM64_OP_IMM else None
                if t in self.byaddr: self.succ[i].append((self.bof[self.byaddr[t]], "u", None))
            elif m.startswith("b.") or m in CONDBR:
                t = x.operands[-1].imm
                if t in self.byaddr: self.succ[i].append((self.bof[self.byaddr[t]], "t", x))
                if nxt is not None: self.succ[i].append((nxt, "f", x))
            elif m in UNCOND_END or self.noret(x):
                if m.startswith("br"): self.anybr.append(i)
            else:
                if nxt is not None: self.succ[i].append((nxt, "u", None))
        self.preds = [[] for _ in self.blocks]
        for i, ss in enumerate(self.succ):
            for j, _, _ in ss: self.preds[j].append(i)

    # ---------------- transfer ----------------
    def rd(self, st, name, w=None, allow_s=False):
        rw = regw(name)
        if rw is None: return None
        r, ww = rw
        w = w or ww
        if r == "zr": return 0
        v = st.get(r)
        if v is None: return None
        if isinstance(v, int): return v & (M32 if w == 32 else M64)
        if v[0] == "L": return v[1] if w == 32 else None
        if v[0] == "S": return v if (allow_s and w == 64) else None
        return None

    def rdv(self, st, name, w=None):
        """value-set read: frozenset of ints (masked to width) or None"""
        rw = regw(name)
        if rw is None: return None
        r, ww = rw
        w = w or ww
        mm = M32 if w == 32 else M64
        if r == "zr": return frozenset([0])
        v = st.get(r)
        if v is None: return None
        if isinstance(v, int): return frozenset([v & mm])
        if v[0] == "L": return frozenset([v[1]]) if w == 32 else None
        if v[0] == "V":
            if w == 64 or v[2] == 32: return v[1]
            return frozenset(e & mm for e in v[1])
        return None

    def note_escape(self, v):
        if isinstance(v, tuple) and v[0] == "S":
            if self.esc is None or v[1] < self.esc: self.esc = v[1]
            self.esc_exact.add(v[1])

    def find_sslot_loads(self):
        """frame loads (sp/x29 base) whose value feeds a state register within the block (`ldur w8,[x29,#-0x74]`,
        `ldr w10,[sp,#c]; csel w8,w9,w10`): these slots hold obfuscator state constants"""
        I = self.I; md = self.md; out = set()
        if not self.vregs: return out
        for k, x in enumerate(I):
            if x.mnemonic not in ("ldr", "ldur") or len(x.operands) != 2 or x.operands[1].type != ARM64_OP_MEM: continue
            mem = x.operands[1].mem
            if mem.index or md.reg_name(mem.base) not in ("sp", "x29", "fp") or x.writeback: continue
            d = regw(md.reg_name(x.operands[0].reg))
            if d is None or not isinstance(d[0], int): continue
            if d[0] in self.vregs: out.add(x.address); continue
            for y in I[k + 1:k + 12]:
                r, w = self.F.rw(y)
                if d[0] in r and any(q in self.vregs for q in w if isinstance(q, int)): out.add(x.address); break
                if d[0] in w or y.mnemonic.startswith("b") or y.mnemonic in UNCOND_END: break
        return out

    def keep_sslot(self, k):
        if (k[1], k[2]) not in self.sslot: return False
        # an escaped pointer at / just below the slot may legitimately reach it
        return not any(k[1] - 8 < p <= k[1] for p in self.esc_exact)

    def kill_mem(self, st, lo=None, hi=None, escaped=False):
        for k in [k for k in st if isinstance(k, tuple) and k[0] == "m"]:
            if escaped:
                if self.esc is not None and k[1] + k[2] > self.esc and not (SSLOT and self.keep_sslot(k)): del st[k]
            elif lo is None or (k[1] < hi and lo < k[1] + k[2]): del st[k]

    def setreg(self, st, r, v, w):
        if r in ("zr", None): return
        if v is None: st.pop(r, None); return
        if isinstance(v, tuple):
            if v[0] == "S" and w == 64: st[r] = v
            elif v[0] == "V":
                fs = v[1]   # set producers mask to the operation width
                if len(fs) == 1: st[r] = next(iter(fs))
                elif 1 < len(fs) <= VCAP: st[r] = ("V", fs, w)
                else: st.pop(r, None)
            else: st.pop(r, None)
            return
        st[r] = v & (M32 if w == 32 else M64)

    def mem_access(self, st, x):
        """returns (addr or None, base_canon, wb_newval or 'nochange')"""
        mo = x.operands[-1] if x.operands[-1].type == ARM64_OP_MEM else None
        post = None
        if mo is None:
            # post-index: [base], #imm  -> mem operand is second-to-last
            if len(x.operands) >= 2 and x.operands[-2].type == ARM64_OP_MEM and x.operands[-1].type == ARM64_OP_IMM:
                mo = x.operands[-2]; post = x.operands[-1].imm
            else: return None, None, None, None
        mem = mo.mem
        bn = self.md.reg_name(mem.base)
        b = self.rd(st, bn, 64, allow_s=True)
        if mem.index:
            iv = self.rd(st, self.md.reg_name(mem.index), None)
            # any shift/extend on index -> give up on exact address
            if isinstance(b, tuple) and b[0] == "S": return "frame?", regw(bn), None, mo
            return None, regw(bn), None, mo
        pre = x.writeback and post is None
        if post is not None: addr = b; nb = (b[0], b[1] + post) if isinstance(b, tuple) else (None if b is None else b + post)
        else:
            addr = (b[0], b[1] + mem.disp) if isinstance(b, tuple) else (None if b is None else b + mem.disp)
            nb = addr if pre else "nochange"
        if not x.writeback: nb = "nochange"
        return addr, regw(bn), nb, mo

    def step(self, st, x):
        """apply instruction x to state dict st (in place)"""
        m = x.mnemonic; ops = x.operands
        R, W = self.F.rw(x)
        f = st.get("f")
        try:
            self._step(st, x, m, ops, R, W)
        except Exception:
            for d in W: st.pop(d, None)
            for o in ops:
                if o.type == ARM64_OP_REG:
                    rw = regw(self.md.reg_name(o.reg))
                    if rw and rw[0] != "sp": st.pop(rw[0], None)
            st.pop("f", None)
            self.kill_mem(st)
        if isinstance(f, tuple) and f[0] == "eq" and st.get("f") == f and f[1] in W:
            st.pop("f", None)

    def _step(self, st, x, m, ops, R, W):
        md = self.md
        # escape: sp-derived values read by instructions we don't model precisely
        def escape_reads():
            for q in R:
                v = st.get(q)
                if isinstance(v, tuple) and v[0] == "S": self.note_escape(v)
        if m in CALLS:
            for r in range(0, 9):
                v = st.get(r)
                if isinstance(v, tuple) and v[0] == "S": self.note_escape(v)
            for r in list(range(0, 19)) + [30]: st.pop(r, None)
            st.pop("f", None)
            self.kill_mem(st, escaped=True)
            return
        if m.startswith("ld") or m.startswith("st") or m in ("prfm", "prfum"):
            if not ops:
                for d in W: st.pop(d, None)
                return
            addr, base, nb, mo = self.mem_access(st, x)
            if mo is None:
                for d in W: st.pop(d, None)
                if m.startswith("st"): self.kill_mem(st)
                return
            regs = [o for o in ops if o.type == ARM64_OP_REG]
            isst = m.startswith("st")
            if m.startswith(("stxr", "stlxr", "stxp", "stlxp")):
                st.pop(regw(md.reg_name(regs[0].reg))[0], None); regs = regs[1:]
            # element size
            suf = m.rstrip("r")
            def esz(o):
                n = md.reg_name(o.reg)
                if m in ("strb", "ldrb", "sturb", "ldurb", "ldrsb", "ldursb", "stlrb", "ldarb", "ldxrb", "stxrb", "stlxrb", "ldaxrb"): return 1
                if m in ("strh", "ldrh", "sturh", "ldurh", "ldrsh", "ldursh", "stlrh", "ldarh", "ldxrh", "stxrh", "stlxrh", "ldaxrh"): return 2
                if m in ("ldrsw", "ldursw", "ldpsw"): return 4
                c = n[0]
                return {"w": 4, "x": 8, "q": 16, "d": 8, "s": 4, "h": 2, "b": 1, "v": 16}.get(c, 8)
            if m.startswith(("ld1", "ld2", "ld3", "ld4", "st1", "st2", "st3", "st4")):
                # vector structure ops: unknown size
                if isst:
                    if isinstance(addr, tuple) or addr == "frame?": self.kill_mem(st)
                    else: self.kill_mem(st, escaped=True)
                for d in W:
                    if d not in ("sp", 29) or not isinstance(nb, tuple): st.pop(d, None)
                if base and isinstance(nb, tuple) and base[0] in ("sp", 29) : st[base[0]] = nb
                elif base and nb not in ("nochange",): st.pop(base[0], None) if base[0] != "zr" else None
                return
            sizes = [esz(o) for o in regs]
            if isst:
                if addr == "frame?": self.kill_mem(st)
                elif isinstance(addr, tuple) and addr[0] == "S":
                    off = addr[1]
                    for o, sz in zip(regs, sizes):
                        self.kill_mem(st, off, off + sz)
                        rn = md.reg_name(o.reg); rwn = regw(rn)
                        if rwn is not None:
                            v = self.rd(st, rn, None, allow_s=True)
                            if isinstance(v, tuple): self.note_escape(v)
                            elif v is not None: st[("m", off, sz)] = v & ((1 << (8 * sz)) - 1)
                            elif VMEM and sz in (4, 8) and (off, sz) in self.sslot:
                                vs = self.rdv(st, rn, None)
                                if vs is not None and 1 < len(vs) <= VCAP:
                                    mk = (1 << (8 * sz)) - 1
                                    st[("m", off, sz)] = ("V", frozenset(e & mk for e in vs), 8 * sz)
                        off += sz
                else:
                    for o in regs:
                        v = st.get(regw(md.reg_name(o.reg))[0]) if regw(md.reg_name(o.reg)) else None
                        if isinstance(v, tuple) and v[0] == "S": self.note_escape(v)
                    if base and (base[0] in ("sp", 29) or st.get("nofr")): self.kill_mem(st)
                    else: self.kill_mem(st, escaped=True)
            else:
                off = addr[1] if isinstance(addr, tuple) and addr[0] == "S" else None
                if off is not None and x.address in self.sslot_ins and len(regs) == 1: self.sslot.add((off, sizes[0]))
                for o, sz in zip(regs, sizes):
                    rn = md.reg_name(o.reg); rwn = regw(rn)
                    if rwn is None: continue
                    v = None
                    if off is not None:
                        v = st.get(("m", off, sz))
                        if v is None:
                            for k, vv in st.items():
                                if isinstance(k, tuple) and k[0] == "m" and k[1] == off and k[2] > sz and isinstance(vv, int):
                                    v = vv & ((1 << (8 * sz)) - 1); break
                        if isinstance(v, tuple):
                            if not (v[0] == "V" and m in ("ldr", "ldur") and v[2] == 8 * sz): v = None
                        elif v is not None and m in ("ldrsw", "ldursw", "ldpsw", "ldrsb", "ldursb", "ldrsh", "ldursh"):
                            v = sext(v, 8 * sz)
                        off += sz
                    self.setreg(st, rwn[0], v, rwn[1])
            # base writeback
            if x.writeback and base is not None and base[0] != "zr":
                if isinstance(nb, tuple) and nb[0] == "S": st[base[0]] = nb
                elif isinstance(nb, int): st[base[0]] = nb & M64
                else: st.pop(base[0], None)
            # anything else written (status regs etc.)
            return
        # ------------- non-memory -------------
        if m in ("b",) or m.startswith("b.") or m in CONDBR or m in UNCOND_END or m in ("nop", "hint", "pacibsp", "autibsp", "paciasp", "autiasp", "bti", "isb", "dmb", "dsb", "brk", "udf"):
            for d in W:
                if d != "sp": st.pop(d, None)
            return
        fl = "nzcv" in W
        dst = None
        if ops and ops[0].type == ARM64_OP_REG and m not in self.F.CMPS:
            dst = regw(md.reg_name(ops[0].reg))
        w = dst[1] if dst else None
        res = None; newf = None
        def opv(o, width, allow_s=False):
            if o.type == ARM64_OP_IMM:
                v = o.imm
                if o.shift.type: v = shift_val(v, o.shift.type, o.shift.value, width)
                return v & (M32 if width == 32 else M64) if v is not None else None
            if o.type == ARM64_OP_REG:
                if o.ext: return None
                v = self.rd(st, md.reg_name(o.reg), width, allow_s=allow_s)
                if v is None: return None
                if isinstance(v, tuple):
                    return v if not o.shift.type else None
                if o.shift.type: v = shift_val(v, o.shift.type, o.shift.value, width)
                return v
            return None
        handled = True
        sres = self.set_op(st, x, m, ops, w) if VSETS and dst else None
        try:
            if sres is not None:
                res = sres; dst = sres[2] if len(sres) > 2 else dst
                res = ("V", sres[1])
            elif m in ("adr", "adrp"):
                res = ops[1].imm
            elif m == "mov" and len(ops) == 2:
                res = opv(ops[1], w, allow_s=True)
            elif m in ("movz",):
                res = opv(ops[1], w)
            elif m == "movn":
                v = opv(ops[1], w); res = None if v is None else (~v)
            elif m == "movk":
                old = self.rd(st, md.reg_name(ops[0].reg), w)
                sh = ops[1].shift.value if ops[1].shift.type else 0
                if old is not None and not isinstance(old, tuple):
                    res = (old & ~(0xffff << sh)) | ((ops[1].imm & 0xffff) << sh)
            elif m in ("add", "adds", "sub", "subs", "cmp", "cmn") and len(ops) >= 2:
                if m in ("cmp", "cmn"):
                    a_o, b_o = ops[0], ops[1]
                    w = regw(md.reg_name(a_o.reg))[1] if a_o.type == ARM64_OP_REG else 64
                else:
                    a_o, b_o = ops[1], ops[2]
                a = opv(a_o, w, allow_s=True); b = opv(b_o, w)
                sub = m in ("sub", "subs", "cmp")
                if isinstance(a, tuple):
                    if b is not None and not isinstance(b, tuple) and not fl:
                        res = ("S", a[1] - b if sub else a[1] + b)
                elif a is not None and b is not None:
                    res = (a - b) if sub else (a + b)
                    if fl: newf = flags_sub(a, b, w) if sub else flags_add(a, b, w)
                if fl and newf is None and m in ("cmp", "subs") and a_o.type == ARM64_OP_REG and b is not None and not isinstance(b, tuple):
                    ra = regw(md.reg_name(a_o.reg))
                    if ra and ra[0] not in ("zr", "sp"): newf = ("eq", ra[0], b, w)
            elif m in ("and", "ands", "orr", "eor", "bic", "bics", "orn", "eon", "tst"):
                if m == "tst": a_o, b_o = ops[0], ops[1]; w = regw(md.reg_name(a_o.reg))[1]
                else: a_o, b_o = ops[1], ops[2]
                a = opv(a_o, w); b = opv(b_o, w)
                if a is not None and b is not None and not isinstance(a, tuple) and not isinstance(b, tuple):
                    mm = M32 if w == 32 else M64
                    if m in ("bic", "bics", "orn", "eon"): b = (~b) & mm
                    res = {"and": a & b, "ands": a & b, "tst": a & b, "bic": a & b, "bics": a & b,
                           "orr": a | b, "orn": a | b, "eor": a ^ b, "eon": a ^ b}[m]
                    if fl: newf = flags_logic(res, w)
                if m == "tst": res = None
            elif m in ("mvn",):
                a = opv(ops[1], w); res = None if a is None or isinstance(a, tuple) else ~a
            elif m in ("neg", "negs"):
                a = opv(ops[1], w)
                if a is not None and not isinstance(a, tuple):
                    res = -a
                    if fl: newf = flags_sub(0, a, w)
            elif m in ("lsl", "lsr", "asr", "ror") and len(ops) == 3:
                a = opv(ops[1], w); b = opv(ops[2], w)
                if a is not None and b is not None and not isinstance(a, tuple):
                    st_ = {"lsl": ARM64_SFT_LSL, "lsr": ARM64_SFT_LSR, "asr": ARM64_SFT_ASR, "ror": ARM64_SFT_ROR}[m]
                    res = shift_val(a, st_, b % w, w)
            elif m in ("mul",) and len(ops) == 3:
                a = opv(ops[1], w); b = opv(ops[2], w)
                if a is not None and b is not None and not isinstance(a, tuple) and not isinstance(b, tuple): res = a * b
            elif m in ("ubfx", "sbfx", "ubfiz", "sbfiz") and len(ops) == 4:
                a = opv(ops[1], w); lsb = ops[2].imm; wid = ops[3].imm
                if a is not None and not isinstance(a, tuple):
                    if m in ("ubfx", "sbfx"):
                        f = (a >> lsb) & ((1 << wid) - 1)
                        res = sext(f, wid) if m == "sbfx" else f
                    else:
                        f = a & ((1 << wid) - 1)
                        res = (sext(f, wid) if m == "sbfiz" else f) << lsb
            elif m in ("sxtw", "sxth", "sxtb", "uxtb", "uxth", "uxtw"):
                a = opv(ops[1], 32)
                if a is not None:
                    bits = {"w": 32, "h": 16, "b": 8}[m[-1]]
                    res = sext(a, bits) if m[0] == "s" else a & ((1 << bits) - 1)
            elif (struct.unpack("<I", bytes(x.bytes))[0] & 0x1fe00800) == 0x1a800000:
                ww = struct.unpack("<I", bytes(x.bytes))[0]
                sf = ww >> 31; op = (ww >> 30) & 1; o2 = (ww >> 10) & 1; cond = (ww >> 12) & 15
                rn = (ww >> 5) & 31; rm = (ww >> 16) & 31; rdn = ww & 31
                w = 64 if sf else 32; mm = M32 if w == 32 else M64
                f = st.get("f")
                def rv(n):
                    if n == 31: return 0
                    return self.rd(st, ("x" if w == 64 else "w") + str(n), w)
                if isinstance(f, tuple) and f[0] == "nzcv":
                    if condval(CC[cond], f): res = rv(rn)
                    else:
                        t = rv(rm)
                        res = None if t is None else [t, t + 1, ~t, -t][op * 2 + o2]
                dst = (rdn, w) if rdn != 31 else ("zr", w)
            else:
                handled = False
        except Exception:
            res = None; newf = None
        if fl:
            if newf is not None: st["f"] = newf
            else: st.pop("f", None)
        if m not in self.F.CMPS and not (handled and isinstance(res, tuple)):
            escape_reads()
        if not handled and any(o.type == ARM64_OP_MEM for o in ops):
            self.kill_mem(st, escaped=True)
        for d in W:
            if d == "nzcv": continue
            if dst and d == dst[0]: continue
            st.pop(d, None)
        if dst and dst[0] != "zr" and m not in self.F.CMPS and m != "tst":
            if handled: self.setreg(st, dst[0], res, dst[1])
            else: st.pop(dst[0], None)
        f = st.get("f")
        if isinstance(f, tuple) and f[0] == "eq" and (f[1] in W or (dst and dst[0] == f[1])) and m not in self.F.CMPS:
            st.pop("f", None)

    def set_op(self, st, x, m, ops, w):
        """value-set transfer for simple ops; returns ('V', frozenset) or None (fall back to scalar path)"""
        md = self.md
        if w is None: return None
        mm = M32 if w == 32 else M64
        def sv(o):
            if o.type == ARM64_OP_IMM:
                v = o.imm
                if o.shift.type: v = shift_val(v, o.shift.type, o.shift.value, w)
                return None if v is None else frozenset([v & mm])
            if o.type == ARM64_OP_REG:
                if o.ext: return None
                s_ = self.rdv(st, md.reg_name(o.reg), w)
                if s_ is None: return None
                if o.shift.type:
                    s_ = frozenset(shift_val(e, o.shift.type, o.shift.value, w) for e in s_)
                return s_
            return None
        def anyset(*os_):
            for o in os_:
                if o.type == ARM64_OP_REG:
                    v = st.get(regw(md.reg_name(o.reg))[0]) if regw(md.reg_name(o.reg)) else None
                    if isinstance(v, tuple) and v[0] == "V": return True
            return False
        try:
            if BITSET and m in ("and", "ands") and len(ops) == 3 and ops[2].type == ARM64_OP_IMM and ops[1].type == ARM64_OP_REG \
                    and not anyset(ops[1]) and self.rd(st, md.reg_name(ops[1].reg), w) is None:
                # unknown value masked to a few bits: small value set (data bit -> state `eor w8, w8, w9`)
                mk = ops[2].imm & mm
                if 0 < bin(mk).count("1") <= 4:
                    bits = [1 << b for b in range(w) if mk >> b & 1]
                    vs = set()
                    for q in range(1 << len(bits)): vs.add(sum(bt for i_, bt in enumerate(bits) if q >> i_ & 1))
                    return ("V", frozenset(vs))
            if BITSET and m in ("ubfx",) and len(ops) == 4 and ops[3].imm <= 4 and self.rd(st, md.reg_name(ops[1].reg), w) is None and not anyset(ops[1]):
                return ("V", frozenset(range(1 << ops[3].imm)))
            if BITSET and m == "lsr" and len(ops) == 3 and ops[2].type == ARM64_OP_IMM and ops[2].imm >= w - 4 and ops[2].imm < w \
                    and self.rd(st, md.reg_name(ops[1].reg), w) is None and not anyset(ops[1]):
                return ("V", frozenset(range(1 << (w - ops[2].imm))))
            if m == "mov" and len(ops) == 2 and ops[1].type == ARM64_OP_REG and anyset(ops[1]):
                a = sv(ops[1]); return None if a is None else ("V", a)
            if m in ("add", "sub", "eor", "orr", "and") and len(ops) == 3 and anyset(ops[1], ops[2]):
                a = sv(ops[1]); b = sv(ops[2])
                if a is None or b is None or len(a) * len(b) > VCAP: return None
                f = {"add": lambda p, q: p + q, "sub": lambda p, q: p - q, "eor": lambda p, q: p ^ q,
                     "orr": lambda p, q: p | q, "and": lambda p, q: p & q}[m]
                return ("V", frozenset(f(p, q) & mm for p in a for q in b))
            wd = struct.unpack("<I", bytes(x.bytes))[0]
            if (wd & 0x1fe00800) == 0x1a800000:
                f = st.get("f")
                sf = wd >> 31; op = (wd >> 30) & 1; o2 = (wd >> 10) & 1; cond = (wd >> 12) & 15
                rn = (wd >> 5) & 31; rm = (wd >> 16) & 31
                ww = 64 if sf else 32; m2 = M32 if ww == 32 else M64
                def rs(n):
                    if n == 31: return frozenset([0])
                    return self.rdv(st, ("x" if ww == 64 else "w") + str(n), ww)
                if isinstance(f, tuple) and f[0] == "nzcv":
                    if cond >= 14 or condval(CC[cond], f):
                        a = rs(rn)
                        return ("V", a) if a is not None and len(a) > 1 else None
                    t = rs(rm)
                    if t is None or len(t) < 2: return None
                    return ("V", frozenset([(e, e + 1, ~e, -e)[op * 2 + o2] & m2 for e in t]))
                if (rn == 31 and rm == 31) or cond >= 14: return None
                a = rs(rn); t = rs(rm)
                if a is None or t is None: return None
                b = frozenset([(e, e + 1, ~e, -e)[op * 2 + o2] & m2 for e in t])
                u = a | b
                if len(u) > VCAP: return None
                return ("V", u)
        except Exception:
            return None
        return None

    # ---------------- edges ----------------
    def edge(self, st, kind, x):
        """refine state along an edge; return None if infeasible"""
        if kind == "u" or x is None: return st
        m = x.mnemonic; taken = kind == "t"
        if m.startswith("b."):
            c = m[2:]
            f = st.get("f")
            if isinstance(f, tuple) and f[0] == "nzcv":
                if condval(c, f) != taken: return None
                return st
            if isinstance(f, tuple) and f[0] == "eq" and isinstance(st.get(f[1]), tuple) and st[f[1]][0] == "V":
                _, r, v, w = f; mm = M32 if w == 32 else M64
                fs = frozenset(e for e in st[r][1] if condval(c, flags_sub(e & mm, v & mm, w)) == taken)
                if not fs: return None
                st = dict(st); st[r] = next(iter(fs)) if len(fs) == 1 else ("V", fs, st[r][2])
                return st
            if isinstance(f, tuple) and f[0] == "eq" and ((c == "eq" and taken) or (c == "ne" and not taken)):
                st = dict(st); _, r, v, w = f
                cur = st.get(r)
                if w == 64: st[r] = v & M64
                elif isinstance(cur, int) and (cur & M32) == (v & M32): pass
                else: st[r] = ("L", v & M32)
            return st
        if m in ("cbz", "cbnz"):
            rn = self.md.reg_name(x.operands[0].reg); rw = regw(rn)
            v = self.rd(st, rn, None)
            iszero_path = (m == "cbz") == taken
            if v is not None and not isinstance(v, tuple):
                if (v == 0) != iszero_path: return None
                return st
            if iszero_path and rw and rw[0] not in ("zr", "sp"):
                st = dict(st)
                if rw[1] == 64: st[rw[0]] = 0
                else:
                    cur = st.get(rw[0])
                    if not (isinstance(cur, int) and cur & M32 == 0): st[rw[0]] = ("L", 0)
            return st
        if m in ("tbz", "tbnz"):
            rn = self.md.reg_name(x.operands[0].reg); bit = x.operands[1].imm
            v = self.rd(st, rn, None)
            if v is not None and not isinstance(v, tuple):
                isz = ((v >> bit) & 1) == 0
                if isz != ((m == "tbz") == taken): return None
            return st
        return st

    # ---------------- jump tables ----------------
    def decode_br(self, i, IN):
        """decode `adr A; ldr{b,h,sw} E,[Tab,Idx(,lsl)]; add T,A,E,(lsl|sxtw #s); br T` with a bounds check
        `cmp Idx,#N; b.hi/b.hs` in every predecessor. Returns list of target addresses or None."""
        try:
            return self._decode_br(i, IN)
        except Exception:
            return None

    def _nb(self, ln):
        self.nb_why = ln
        return None

    def _decode_br(self, i, IN):
        md = self.md; I = self.I
        s, e = self.blocks[i]
        x = I[e - 1]
        if x.mnemonic != "br": return self._nb(600)
        tr = regw(md.reg_name(x.operands[0].reg))
        if tr is None: return self._nb(602)
        st = dict(IN); hist = []
        for k in range(s, e - 1):
            hist.append(dict(st)); self.step(st, I[k])
        def lastw(reg, before):
            for k in range(before - 1, s - 1, -1):
                if reg in self.F.rw(I[k])[1]: return k
            return self._nb(609)
        ka = lastw(tr[0], e - 1)
        if ka is None: return self._nb(611)
        ad = I[ka]
        if ad.mnemonic != "add" or len(ad.operands) != 3 or ad.operands[2].type != ARM64_OP_REG: return self._nb(613)
        A = self.rd(hist[ka - s], md.reg_name(ad.operands[1].reg), 64)
        if not isinstance(A, int): return self._nb(615)
        eo = ad.operands[2]; sh = 0; sx = False
        if eo.ext:
            if eo.ext == ARM64_EXT_SXTW: sx = True
            elif eo.ext != ARM64_EXT_UXTW: return self._nb(619)
            sh = eo.shift.value if eo.shift.type else 0
        elif eo.shift.type:
            if eo.shift.type != ARM64_SFT_LSL: return self._nb(622)
            sh = eo.shift.value
        er = regw(md.reg_name(eo.reg))
        kl = lastw(er[0], ka)
        if kl is None: return self._nb(626)
        ld = I[kl]
        esz = {"ldrb": 1, "ldrh": 2, "ldrsw": 4, "ldr": 4}.get(ld.mnemonic)
        if esz is None or len(ld.operands) != 2 or ld.operands[1].type != ARM64_OP_MEM or ld.writeback: return self._nb(629)
        if ld.mnemonic == "ldr" and md.reg_name(ld.operands[0].reg)[0] != "w": return self._nb(630)
        mem = ld.operands[1].mem
        if not mem.index or mem.disp: return self._nb(632)
        Tab = self.rd(hist[kl - s], md.reg_name(mem.base), 64)
        if not isinstance(Tab, int): return self._nb(634)
        mo = ld.operands[1]
        scale = mo.shift.value if mo.shift.type == ARM64_SFT_LSL else 0
        if (1 << scale) != esz and not (scale == 0 and esz == 1): return self._nb(637)
        if mo.ext and mo.ext != ARM64_EXT_UXTW: return self._nb(638)
        ir = regw(md.reg_name(mem.index))[0]
        if VSPLIT:
            iv = self.rd(hist[kl - s], md.reg_name(mem.index), 64)
            if isinstance(iv, int) and iv < 4096:
                # constant index: exactly one entry
                raw = self.F.b.read(Tab + iv * esz, esz)
                v = int.from_bytes(raw, "little")
                if ld.mnemonic == "ldrsw": v = sext(v, 32)
                if sx: v = sext(v, 32)
                t = (A + (v << sh)) & M64
                return [t] if t in self.byaddr else self._nb(9999)
        N = self._bound(i, ir) if lastw(ir, kl) is None else None
        masked = False
        if N is None and JTMOV:
            # index zero-extended by a 32-bit register move (`mov wI, wS`) from a register bounded in the predecessors
            kd = lastw(ir, kl)
            if kd is not None:
                y = I[kd]
                if y.mnemonic == "mov" and len(y.operands) == 2 and y.operands[1].type == ARM64_OP_REG \
                        and md.reg_name(y.operands[0].reg).startswith("w") and md.reg_name(y.operands[1].reg).startswith("w"):
                    sr = regw(md.reg_name(y.operands[1].reg))[0]
                    if isinstance(sr, int) and lastw(sr, kd) is None:
                        N = self._bound(i, sr, zext=True)
        if N is None:
            # index masked in this block: and #(2^k-1) / uxtb / ubfx -> N = 2^k (superset of the real table)
            kd = lastw(ir, kl)
            if kd is not None:
                y = I[kd]; ym = y.mnemonic
                if ym == "and" and len(y.operands) == 3 and y.operands[2].type == ARM64_OP_IMM:
                    mk = y.operands[2].imm
                    if mk > 0 and (mk & (mk + 1)) == 0 and mk < 4096: N = mk + 1; masked = True
                elif ym == "uxtb": N = 256; masked = True
                elif ym == "ubfx" and y.operands[3].imm <= 12: N = 1 << y.operands[3].imm; masked = True
        out = set()
        if N is not None:
            if N > 4096: return self._nb(664)
            raw = self.F.b.read(Tab, N * esz)
            for q in range(N):
                v = int.from_bytes(raw[q * esz:(q + 1) * esz], "little")
                if ld.mnemonic == "ldrsw": v = sext(v, 32)
                if sx: v = sext(v, 32)
                t = (A + (v << sh)) & M64
                if t not in self.byaddr:
                    if masked: continue
                    return self._nb(673)
                out.add(t)
            return sorted(out)
        # unbounded table: use the value set of the index register if known
        iset = self.rdv(hist[kl - s], md.reg_name(mem.index), 64)
        if iset is not None and len(iset) <= VCAP:
            for q in sorted(iset):
                try: raw = self.F.b.read(Tab + q * esz, esz)
                except KeyError: continue
                if len(raw) < esz: continue
                v = int.from_bytes(raw, "little")
                if ld.mnemonic == "ldrsw": v = sext(v, 32)
                if sx: v = sext(v, 32)
                t = (A + (v << sh)) & M64
                if t in self.byaddr: out.add(t)     # an index that yields a non-instruction cannot be executed
            self.vsetbr = getattr(self, "vsetbr", 0) + 1
            return sorted(out)
        if not UNBOUNDED_SCAN: return self._nb(690)
        # unbounded table: the index must be a zero-extended 32-bit value; read entries until the first
        # one that is not an instruction of this function (superset of the real table)
        kd = lastw(ir, kl)
        if kd is None or not md.reg_name(I[kd].operands[0].reg).startswith("w") or I[kd].mnemonic.startswith(("ld", "st")):
            return self._nb(695)
        for q in range(4097):
            try: raw = self.F.b.read(Tab + q * esz, esz)
            except KeyError: break
            if len(raw) < esz: break
            v = int.from_bytes(raw, "little")
            if ld.mnemonic == "ldrsw": v = sext(v, 32)
            if sx: v = sext(v, 32)
            t = (A + (v << sh)) & M64
            if t not in self.byaddr: break
            out.add(t)
        else:
            return self._nb(707)
        self.unbounded = getattr(self, "unbounded", 0) + 1
        return sorted(out)

    def addr_taken(self):
        """in-function code addresses materialised by adr / adrp+add (other than jump-table bases).
        Blocks without predecessors that are not address-taken are dead (no landing pads: the samples have
        no __gcc_except_tab)."""
        if getattr(self, "_taken", None) is not None: return self._taken
        I = self.I; md = self.md; out = set()
        lo, hi = I[0].address, I[-1].address + 4
        if getattr(self.F.b, "has_lsda", True) is True and not hasattr(self.F.b, "has_lsda"):
            try: self.F.b.has_lsda = any(sc.name == "__gcc_except_tab" for sc in self.F.b.b.sections)
            except Exception: self.F.b.has_lsda = True
        if self.F.b.has_lsda: self._taken = None; return None
        for k, x in enumerate(I):
            t = None
            if x.mnemonic == "adr": t = x.operands[1].imm
            elif x.mnemonic == "adrp" and k + 1 < len(I) and I[k + 1].mnemonic == "add" and I[k + 1].operands[1].type == ARM64_OP_REG \
                    and I[k + 1].operands[1].reg == x.operands[0].reg and I[k + 1].operands[2].type == ARM64_OP_IMM:
                t = x.operands[1].imm + I[k + 1].operands[2].imm
            if t is None or not (lo <= t < hi): continue
            r = x.operands[0].reg; jt = False
            for y in I[k + 1:k + 10]:
                if y.mnemonic == "br": jt = True; break
            if not jt: out.add(t)
        self._taken = out
        return out

    def vsplit(self, i, IN):
        """jump-table edge refinement: if one register holds a small value set at the `br` block entry (or at the
        entry of its single bounds-check predecessor), decode the table per value and send each target only the
        states of the values that select it"""
        r = self._vsplit(i, IN, None)
        if r is None and len(self.preds[i]) == 1:
            p = self.preds[i][0]
            kinds = [(kind, x) for j, kind, x in self.succ[p] if j == i]
            if len(kinds) == 1 and self._curIN[p] is not None:
                r = self._vsplit(i, self._curIN[p], (p, kinds[0]))
        return r

    def _vsplit(self, i, IN, pre):
        R = [r for r, v in IN.items() if isinstance(r, int) and r in self.vregs and isinstance(v, tuple) and v[0] == "V" and len(v[1]) <= 64]
        if len(R) != 1: return None
        r = R[0]; w = IN[r][2]
        s, e = self.blocks[i]
        groups = {}; gvals = {}
        for val in IN[r][1]:
            st0 = dict(IN); st0[r] = val
            if pre is not None:
                p, (kind, x) = pre
                ps, pe = self.blocks[p]
                for k in range(ps, pe): self.step(st0, self.I[k])
                st0 = self.edge(st0, kind, x)
                if st0 is None: continue
            d = self.decode_br(i, st0)
            if d is None or len(d) != 1: return None
            st1 = dict(st0)
            for k in range(s, e): self.step(st1, self.I[k])
            k0 = self.byaddr[d[0]]; j = self.bof[k0]
            if self.blocks[j][0] != k0: return None
            groups[j] = st1 if j not in groups else self.meet(groups[j], st1)
            gvals.setdefault(j, []).append(st1)
        if not groups: return None
        out = []
        for j, st1 in groups.items():
            # keep value sets of the split register family (a plain meet of single values would drop them)
            st1 = dict(st1)
            for q in self.vregs:
                vs = [g.get(q) for g in gvals[j]]
                if all(isinstance(v, int) for v in vs) and len(set(vs)) > 1 and len(set(vs)) <= VCAP:
                    st1[q] = ("V", frozenset(vs), 64 if any(v > M32 for v in vs) else 32)
            out.append((j, st1))
        self.nvsplit = getattr(self, "nvsplit", 0) + 1
        return out

    def tailbr(self, i):
        """`br xN` whose target is loaded from memory (or follows a frame teardown): leaves the function"""
        md = self.md; I = self.I
        s, e = self.blocks[i]; x = I[e - 1]
        tr = regw(md.reg_name(x.operands[0].reg))
        if tr is None: return False
        for k in range(e - 2, max(-1, e - 12), -1):
            y = I[k]; ym = y.mnemonic
            if ym in ("ldp", "ldr") and y.operands[-1].type == ARM64_OP_IMM and len(y.operands) >= 2 \
                    and y.operands[-2].type == ARM64_OP_MEM and md.reg_name(y.operands[-2].mem.base) == "sp":
                return True      # post-index pop from sp: epilogue
            if ym == "add" and len(y.operands) == 3 and md.reg_name(y.operands[0].reg) == "sp": return True
            if tr[0] in self.F.rw(y)[1]:
                if ym.startswith("ld") and y.operands[-1].type == ARM64_OP_MEM and md.reg_name(y.operands[-1].mem.base) not in ("pc",):
                    return True
                return False
            if ym in ("b", "ret", "br") or ym in CALLS: return False
        return False

    def _bound(self, i, ir, zext=False):
        md = self.md; I = self.I
        N = None
        if not self.preds[i]: return None
        for p in self.preds[i]:
            ps, pe = self.blocks[p]
            bx = I[pe - 1]
            if bx.mnemonic not in ("b.hi", "b.hs") or self.bstart.get(pe) != i: return None
            if any(t == i and kind == "t" for t, kind, _ in self.succ[p]): return None
            n_ = None
            for k in range(pe - 2, ps - 1, -1):
                y = I[k]
                if y.mnemonic == "cmp" and y.operands[0].type == ARM64_OP_REG \
                        and regw(md.reg_name(y.operands[0].reg))[0] == ir and y.operands[1].type == ARM64_OP_IMM:
                    if regw(md.reg_name(y.operands[0].reg))[1] == 32 and not zext and not JTMOV:
                        kd = None
                        for q in range(k - 1, ps - 1, -1):
                            if ir in self.F.rw(I[q])[1]: kd = q; break
                        if kd is None or not md.reg_name(I[kd].operands[0].reg).startswith("w"): return None
                    n_ = y.operands[1].imm + (1 if bx.mnemonic == "b.hi" else 0)
                    break
                if "nzcv" in self.F.rw(y)[1] or ir in self.F.rw(y)[1]: return None
            if n_ is None: return None
            N = n_ if N is None else max(N, n_)
        return N

    # ---------------- solver ----------------
    def meet(self, a, b):
        if a is None: return dict(b)
        out = {}
        for k, v in a.items():
            if k in b and b[k] == v: out[k] = v
            elif isinstance(v, tuple) and v[0] == "S": self.note_escape(v)
            elif VSETS and k in b and (k in self.vregs or (VMEM and isinstance(k, tuple) and k[0] == "m" and (k[1], k[2]) in self.sslot)):
                sa = v if isinstance(v, int) else (v[1] if v[0] == "V" else None)
                bv = b[k]
                sb = bv if isinstance(bv, int) else (bv[1] if isinstance(bv, tuple) and bv[0] == "V" else None)
                if sa is not None and sb is not None:
                    u = (frozenset([sa]) if isinstance(sa, int) else sa) | (frozenset([sb]) if isinstance(sb, int) else sb)
                    if len(u) <= VCAP:
                        wa = 32 if (isinstance(v, int) and v <= M32) or (isinstance(v, tuple) and v[2] == 32) else 64
                        wb = 32 if (isinstance(bv, int) and bv <= M32) or (isinstance(bv, tuple) and bv[2] == 32) else 64
                        out[k] = ("V", u, 32 if wa == 32 and wb == 32 else 64)
        for k, v in b.items():
            if k not in out and isinstance(v, tuple) and v[0] == "S": self.note_escape(v)
        if a.get("nofr") or b.get("nofr"): out["nofr"] = True
        return out

    def solve(self):
        """optimistic jump tables: a `br` whose table cannot be decoded is first assumed to have no successors;
        only if it still fails is it re-solved as `jumps anywhere` (stops one undecodable table from polluting
        every other table / dispatcher of the range)"""
        self.brfail = set(); self.island_exit = set()
        while True:
            nf = self._solve1()
            if not nf or not OPTBR: break
            self.brfail |= nf

    def _solve1(self):
        newfail = set()
        nb = len(self.blocks)
        IN = [None] * nb
        IN[0] = {"sp": ("S", 0)}
        taken = self.addr_taken() if DEADROOT else None
        def ok_root(i):
            if taken is None: return True
            x = self.I[self.blocks[i][0]]
            if x.address in taken: return True
            # dead only if the block is an orphan shell: nothing but constant moves, then `b` into this function
            s0, e0 = self.blocks[i]
            z = self.I[e0 - 1]
            last = e0 - 1 if z.mnemonic == "b" else e0
            if z.mnemonic == "b" and not (z.operands[0].type == ARM64_OP_IMM and z.operands[0].imm in self.byaddr): return True
            if last == e0 and not self.succ[i]: return True
            for y in self.I[s0:last]:
                if y.mnemonic == "nop": continue
                if y.mnemonic not in ("mov", "movk", "movz", "movn") or not y.operands or y.operands[-1].type != ARM64_OP_IMM: return True
            return False
        def prologue_root(i):
            x = self.I[self.blocks[i][0]]; m, o = x.mnemonic, x.op_str
            return m in ("pacibsp", "paciasp") or (m == "sub" and o.startswith("sp, sp, #")) or (m == "stp" and "[sp, #-" in o and o.endswith("]!"))
        # a prologue after a terminator is a (possibly externally called) function entry: always a root, even with preds
        def hidden_entry(i):
            s0 = self.blocks[i][0]
            if not (DEADROOT and i > 0 and prologue_root(i) and (self.I[s0 - 1].mnemonic in ("ret", "retab", "retaa", "b", "br") or self.noret(self.I[s0 - 1]))):
                return False
            if not self.preds[i]: return True
            # with predecessors only an unambiguous frame push counts (`sub sp` also allocates inside bodies)
            x = self.I[s0]
            return x.mnemonic in ("pacibsp", "paciasp") or (x.mnemonic == "stp" and x.op_str.endswith("]!"))
        roots = [i for i in range(nb) if i == 0 or hidden_entry(i) or (not self.preds[i] and not self.anybr and ok_root(i))]
        self.brsucc = {i: (None if i in self.brfail and i not in self.island_exit else set()) for i in self.anybr}
        self.roots = roots
        for r in roots:
            if r != 0: IN[r] = {"sp": ("S", 0)} if hidden_entry(r) else {"nofr": True}
        import heapq
        self._curIN = IN
        work = sorted(roots); inw = set(work)
        OUT = [None] * nb
        def run():
            while work:
                i = heapq.heappop(work); inw.discard(i)
                st = dict(IN[i])
                s, e = self.blocks[i]
                for k in range(s, e): self.step(st, self.I[k])
                OUT[i] = st
                tgts = []
                for j, kind, x in self.succ[i]:
                    es = self.edge(st, kind, x)
                    if es is None: continue
                    tgts.append((j, es))
                if i in self.brsucc and i not in self.island_exit:
                    if self.brsucc[i] is not None and JTMOV and not self.brsucc[i] and self.tailbr(i):
                        pass   # indirect tail call / jump out of the function: no successors
                    elif i in newfail: pass
                    elif self.brsucc[i] is not None:
                        d = self.decode_br(i, IN[i])
                        if d is None:
                            self.brwhy = getattr(self, 'brwhy', {}); self.brwhy[i] = getattr(self, 'nb_why', None)
                            if OPTBR: newfail.add(i)
                            else: self.brsucc[i] = None
                        else:
                            for a in d:
                                k = self.byaddr[a]
                                if self.blocks[self.bof[k]][0] != k: self.extra_leaders.add(k)
                                self.brsucc[i].add(self.bof[k])
                    sp_ = self.vsplit(i, IN[i]) if (VSPLIT and self.brsucc[i] and i not in newfail and i not in self.island_exit) else None
                    if sp_ is not None: tgts += sp_
                    else: tgts += [(j, st) for j in (range(1, nb) if self.brsucc[i] is None else self.brsucc[i])]
                for j, es in tgts:
                    old = IN[j]
                    new = self.meet(old, es) if old is not None else dict(es)
                    if old is None or new != old:
                        IN[j] = new
                        if j not in inw: heapq.heappush(work, j); inw.add(j)
        run()
        # unvisited blocks (unreachable cycles / only-by-unknown edges): seed bottom and continue
        while True:
            un = [i for i in range(nb) if IN[i] is None]
            if not un: break
            # blocks statically reachable from visited code but never reached are dead (pruned edges);
            # only code that is not reachable at all from analysed code is treated as an external entry
            R = set(); stk = [i for i in range(nb) if IN[i] is not None]
            while stk:
                i = stk.pop()
                for j, _, _ in self.succ[i]:
                    if j not in R: R.add(j); stk.append(j)
                bs = self.brsucc.get(i, ())
                for j in (range(nb) if bs is None else bs):
                    if j not in R: R.add(j); stk.append(j)
            ext = [i for i in un if i not in R and ok_root(i)]
            if not ext: break
            if ISLAND:
                # undecodable `br` in a code island not reachable from the entry (stub after a noreturn call
                # inside the same IDA range) leaves the function  [ported from agents/cff_marriot]
                isl = set(); stk = [ext[0]]
                while stk:
                    i = stk.pop()
                    if i in isl or i in R or IN[i] is not None: continue
                    isl.add(i); stk += [j for j, _, _ in self.succ[i]]
                for i in isl:
                    if i in self.brsucc and self.decode_br(i, {}) is None: self.island_exit.add(i); newfail.discard(i)
            IN[ext[0]] = {"nofr": True}; heapq.heappush(work, ext[0]); inw.add(ext[0]); run()
        self.dead = {i for i in range(nb) if IN[i] is None}
        self.IN = IN; self.OUT = OUT
        return newfail

    # ---------------- queries ----------------
    def state_at(self, k):
        """state before instruction index k"""
        if k in self._cache: return dict(self._cache[k])
        b = self.bof[k]; s, e = self.blocks[b]
        st = dict(self.IN[b] or {})
        for q in range(s, k): self.step(st, self.I[q])
        self._cache[k] = dict(st)
        return st

    def regs_at(self, k, full_only=True):
        st = self.state_at(k)
        return {r: v for r, v in st.items() if isinstance(r, int) and isinstance(v, int)}


class Live:
    """backward liveness of integer registers (canon ints) over the Flow CFG"""
    def __init__(self, fl):
        self.fl = fl; F = fl.F; I = fl.I
        nb = len(fl.blocks)
        self.use = []; self.dfn = []
        for i, (s, e) in enumerate(fl.blocks):
            U = set(); D = set()
            for k in range(s, e):
                r, w = self.rw(I[k])
                U |= (r - D); D |= w
            self.use.append(U); self.dfn.append(D)
        LIN = [set() for _ in range(nb)]
        allb = set(range(nb))
        changed = True
        while changed:
            changed = False
            for i in reversed(range(nb)):
                s, e = fl.blocks[i]; x = I[e - 1]
                out = set()
                for j, _, _ in fl.succ[i]: out |= LIN[j]
                m = x.mnemonic
                if m.startswith("br"):
                    bs = fl.brsucc.get(i, None)
                    for j in (range(nb) if bs is None else bs): out |= LIN[j]
                    out |= set(range(0, 9)) | set(range(19, 31))
                if m.startswith("ret") or m == "eret": out |= set(range(0, 8)) | set(range(19, 31))
                if m == "b" and (x.operands[0].type != ARM64_OP_IMM or x.operands[0].imm not in fl.byaddr):
                    out |= set(range(0, 31))  # tail call
                if not fl.succ[i] and not m.startswith(("ret", "br", "b")):
                    out |= set(range(0, 31))  # falls off the function
                new = self.use[i] | (out - self.dfn[i])
                if new != LIN[i]: LIN[i] = new; changed = True
        self.LIN = LIN

    def rw(self, x):
        F = self.fl.F; m = x.mnemonic
        r, w = F.rw(x)
        R = {q for q in r if isinstance(q, int) or q == "nzcv"}; Wd = {q for q in w if isinstance(q, int) or q == "nzcv"}
        if m in ("cbz", "cbnz", "tbz", "tbnz"): R.discard("nzcv")
        if m in CALLS:
            R |= set(range(0, 9)); Wd |= set(range(0, 19)) | {30, "nzcv"}
        # partial writes (movk/bfi/bfxil) read their destination
        if m in ("movk", "bfi", "bfxil", "bfc"): R |= Wd
        # 32-bit writes define the whole register; ok.
        return R, Wd

    def live_before(self, k, reg):
        fl = self.fl; I = fl.I
        b = fl.bof[k]; s, e = fl.blocks[b]
        for q in range(k, e):
            r, w = self.rw(I[q])
            if reg in r: return True
            if reg in w: return False
        x = I[e - 1]
        for j, _, _ in fl.succ[b]:
            if reg in self.LIN[j]: return True
        m = x.mnemonic
        if m.startswith("br") or (m == "b" and (x.operands[0].type != ARM64_OP_IMM or x.operands[0].imm not in fl.byaddr)): return True
        if m.startswith("ret"): return reg != "nzcv" and (reg < 8 or reg >= 19)
        if not fl.succ[b] and not m.startswith(("ret", "br", "b")): return True
        return False
