"""Appdome v6.27 CFF unflattener (assembly-level patcher).
Per function:
  1. find dispatcher head (most-targeted block) + state register (first reg compared there)
  2. constant environment: registers only ever written by MOV/MOVK pairs with one value
  3. emulate dispatcher (unicorn) for each state value -> real target block
  4. rewrite every "set state; b dispatcher" tail into direct b / b.cond
"""
import sys, json, struct, collections
from capstone import *
from capstone.arm64 import *
from unicorn import *
from unicorn.arm64_const import *
from adlib import Bin
import dflow
import os
USE_FLOW=os.environ.get('CFF_NOFLOW')!='1'
NOSEED=os.environ.get('CFF_SEED')!='1'
FAULT_STOP=os.environ.get('CFF_NOFAULTSTOP')!='1'
ALLOW_ENTRY=os.environ.get('CFF_NOENTRY')!='1'
CANON_FIX=os.environ.get('CFF_NOCANON')!='1'
SNAPFIX=os.environ.get('CFF_NOSNAP')!='1'
ENTRY_ENV=os.environ.get('CFF_NOENTRYENV')!='1'
JTCLEAN=os.environ.get('CFF_NOJTCLEAN')!='1'
MULTI=os.environ.get('CFF_NOMULTI')!='1'
MULTI_MAX=int(os.environ.get('CFF3_MULTI_MAX','16'))
REDISP=os.environ.get('CFF3_NOREDISP')!='1'
ROOM1=os.environ.get('CFF3_NOROOM1')!='1'
GUARD=os.environ.get('CFF_NOGUARD')!='1'
HEADMOV=os.environ.get('CFF_NOHEADMOV')!='1'
X30FIX=os.environ.get('CFF_NOX30')!='1'
CLOSED=os.environ.get('CFF3_NOCLOSED')!='1'
SEEDV=os.environ.get('CFF3_NOSEEDV')!='1'
XVOTE=os.environ.get('CFF3_NOXVOTE')!='1'
MULTI_C=os.environ.get('CFF3_NOMULTIC')!='1'
LEAVE_STOP=os.environ.get('CFF_NOLEAVE')!='1'
KEEPFIX=os.environ.get('CFF_NOKEEPFIX')!='1'
DBG=os.environ.get('CFF_DBG')=='1'

CCODE={"eq":0,"ne":1,"hs":2,"lo":3,"mi":4,"pl":5,"vs":6,"vc":7,"hi":8,"ls":9,"ge":10,"lt":11,"gt":12,"le":13}
def enc_b(pc,t):
    d=(t-pc)>>2; assert -(1<<25)<=d<(1<<25); return struct.pack("<I",0x14000000|(d&0x3ffffff))
def enc_bcond(pc,t,c):
    d=(t-pc)>>2; assert -(1<<18)<=d<(1<<18); return struct.pack("<I",0x54000000|((d&0x7ffff)<<5)|CCODE[c])
def mov_imm(r, v):
    """movz/movk sequence for x-reg r = v (64-bit)"""
    v&=0xffffffffffffffff; out=[]
    hw=[(v>>(16*i))&0xffff for i in range(4)]
    first=True
    for i,h in enumerate(hw):
        if h==0 and not (first and i==3): continue
        if first: out.append(struct.pack("<I",0xd2800000|(i<<21)|(h<<5)|r)); first=False
        else: out.append(struct.pack("<I",0xf2800000|(i<<21)|(h<<5)|r))
    if first: out.append(struct.pack("<I",0xd2800000|r))
    return out
def enc_adr(pc,t,rd,page=False):
    d=((t&~0xfff)-(pc&~0xfff))>>12 if page else t-pc
    assert -(1<<20)<=d<(1<<20)
    return struct.pack("<I",(0x90000000 if page else 0x10000000)|((d&3)<<29)|(((d>>2)&0x7ffff)<<5)|rd)

def regname(md, r): return md.reg_name(r)
def envreg(r): return isinstance(r,int) and (r<29 or (X30FIX and r==30))
def ucreg(r):
    return UC_ARM64_REG_X29 if r==29 else UC_ARM64_REG_X30 if r==30 else UC_ARM64_REG_X0+r
def canon(n):
    # w8/x8 -> 8 ; others keep name
    if n and n[0] in "wx" and n[1:].isdigit(): return int(n[1:])
    if CANON_FIX:
        if n=="fp": return 29
        if n=="lr": return 30
    return n

COND = {ARM64_CC_EQ:"eq",ARM64_CC_NE:"ne",ARM64_CC_HS:"hs",ARM64_CC_LO:"lo",ARM64_CC_MI:"mi",ARM64_CC_PL:"pl",
        ARM64_CC_VS:"vs",ARM64_CC_VC:"vc",ARM64_CC_HI:"hi",ARM64_CC_LS:"ls",ARM64_CC_GE:"ge",ARM64_CC_LT:"lt",
        ARM64_CC_GT:"gt",ARM64_CC_LE:"le"}

def enc_insn(x, pc):
    if isinstance(x,tuple): return x[1]
    if x.mnemonic in("adr","adrp"):
        n=x.reg_name(x.operands[0].reg); rd=30 if n in("lr","x30") else int(n[1:])
        t=x.operands[1].imm
        if x.mnemonic=="adrp": return enc_adr(pc,t,rd,True)
        if -(1<<20)<=t-pc<(1<<20): return enc_adr(pc,t,rd,False)
        return enc_adr(pc,t,rd,True)+struct.pack("<I",0x91000000|((t&0xfff)<<10)|(rd<<5)|rd)
    return bytes(x.bytes)
def fxkey(fx): return tuple(f[1] if isinstance(f,tuple) else (f.address,) for f in fx)
class Cave:
    def __init__(self, base): self.base=base; self.buf=bytearray(); self.memo={}; self.owner=None; self.chunks=[]
    def emit(self, fx):
        for x in fx: self.buf+=enc_insn(x, self.base+len(self.buf))
    def get(self, target, fx):
        if not fx: return target
        key=(target,fxkey(fx))
        if key in self.memo: return self.memo[key]
        a=self.base+len(self.buf)
        self.emit(fx)
        self.buf+=enc_b(self.base+len(self.buf), target)
        self.chunks.append((a,self.base+len(self.buf),self.owner))
        self.memo[key]=a; return a

def _cave_csel(self, c, ta, tb):
    key=("csel",c,ta[0],fxkey(ta[1]),tb[0],fxkey(tb[1]))
    if key in self.memo: return self.memo[key]
    a=self.base+len(self.buf)
    # b.cond +L ; fx_b ; b tb ; L: fx_a ; b ta   (encode fx_b first to know its real length)
    blen=sum(len(enc_insn(x, a+4)) for x in tb[1])   # adr may expand to adrp+add
    # encode fx_b at its real position
    self.buf+=b"\0\0\0\0"
    self.emit(tb[1])
    self.buf+=enc_b(self.base+len(self.buf),tb[0])
    la=self.base+len(self.buf)
    self.buf[a-self.base:a-self.base+4]=enc_bcond(a,la,c)
    self.emit(ta[1])
    self.buf+=enc_b(self.base+len(self.buf),ta[0])
    self.chunks.append((a,self.base+len(self.buf),self.owner))
    self.memo[key]=a; return a
Cave.get_csel=_cave_csel
def _cave_chain(self, prefix, kind, a_, b_=None, cond=None):
    """prefix insns, then (kind=='c': fx+b) or (kind=='s': b.cond L; fx_b; b tb; L: fx_a; b ta)"""
    a=self.base+len(self.buf)
    self.emit(prefix)
    if kind=="c":
        self.emit(a_[1]); self.buf+=enc_b(self.base+len(self.buf),a_[0])
    else:
        p=self.base+len(self.buf); self.buf+=b"\0\0\0\0"
        self.emit(b_[1]); self.buf+=enc_b(self.base+len(self.buf),b_[0])
        la=self.base+len(self.buf)
        self.buf[p-self.base:p-self.base+4]=enc_bcond(p,la,cond)
        self.emit(a_[1]); self.buf+=enc_b(self.base+len(self.buf),a_[0])
    self.chunks.append((a,self.base+len(self.buf),self.owner))
    return a
Cave.get_chain=_cave_chain
def _cave_multi(self, st, scr, tg, dflt):
    """for each (v,(tgt,fx)): mov scr,v; cmp wst,wscr; b.ne next; b trampoline ; finally b dflt"""
    tr=[(v,self.get(t[0],t[1])) for v,t in tg]
    key=("multi",st,scr,tuple(tr),dflt)
    if key in self.memo: return self.memo[key]
    a=self.base+len(self.buf)
    for n_,(v,ta) in enumerate(tr):
        if dflt is None and n_==len(tr)-1:
            self.buf+=enc_b(self.base+len(self.buf),ta); break
        for q in mov_imm(scr,v): self.buf+=q
        self.buf+=struct.pack("<I",0x6B000000|(scr<<16)|(st<<5)|31)
        p=self.base+len(self.buf); self.buf+=enc_bcond(p,p+8,"ne")
        self.buf+=enc_b(self.base+len(self.buf),ta)
    else:
        self.buf+=enc_b(self.base+len(self.buf),dflt)
    self.chunks.append((a,self.base+len(self.buf),self.owner))
    self.memo[key]=a; return a
Cave.get_multi=_cave_multi
def _cave_pmulti(self, prefix, st, scr, tg, dflt):
    """prefix insns, then compare chain on the state register (default: dflt)"""
    tr=[(v,self.get(t[0],t[1])) for v,t in tg]
    a=self.base+len(self.buf)
    self.emit(prefix)
    for n_,(v,ta) in enumerate(tr):
        if dflt is None and n_==len(tr)-1:
            self.buf+=enc_b(self.base+len(self.buf),ta); break
        for q in mov_imm(scr,v): self.buf+=q
        self.buf+=struct.pack("<I",0x6B000000|(scr<<16)|(st<<5)|31)
        p=self.base+len(self.buf); self.buf+=enc_bcond(p,p+8,"ne")
        self.buf+=enc_b(self.base+len(self.buf),ta)
    else:
        self.buf+=enc_b(self.base+len(self.buf),dflt)
    self.chunks.append((a,self.base+len(self.buf),self.owner))
    return a
Cave.get_pmulti=_cave_pmulti
def _cave_gmulti(self, st, scr, tg, dflt, keepc):
    """guarded compare chain: if !keepc (state register was left unchanged by `csel st,X,st,keepc`) -> b dflt;
    else st==X: compare chain over the value set of X (default dflt)"""
    tr=[(v,self.get(t[0],t[1])) for v,t in tg]
    key=("gmulti",st,scr,tuple(tr),dflt,keepc)
    if key in self.memo: return self.memo[key]
    a=self.base+len(self.buf)
    self.buf+=enc_bcond(a,a+8,keepc)
    self.buf+=enc_b(self.base+len(self.buf),dflt)
    for v,ta in tr:
        for q in mov_imm(scr,v): self.buf+=q
        self.buf+=struct.pack("<I",0x6B000000|(scr<<16)|(st<<5)|31)
        p=self.base+len(self.buf); self.buf+=enc_bcond(p,p+8,"ne")
        self.buf+=enc_b(self.base+len(self.buf),ta)
    self.buf+=enc_b(self.base+len(self.buf),dflt)
    self.chunks.append((a,self.base+len(self.buf),self.owner))
    self.memo[key]=a; return a
Cave.get_gmulti=_cave_gmulti

class Func:
    cave_alloc=None
    def cave(self, t):
        tgt,fx=t
        return self.cave_alloc.get(tgt,fx)
    def __init__(self, b, s, e):
        self.b=b; self.s=s; self.e=e
        self.ins=b.dis(s,e); self.byaddr={i.address:k for k,i in enumerate(self.ins)}
        self.md=b.md
    CMPS={"cmp","cmn","tst","ccmp","ccmn","fcmp","fccmp"}
    def rw(self, i):
        c=getattr(self,"_rwc",None)
        if c is None: c=self._rwc={}
        if i.address in c: return c[i.address]
        try: r,w=i.regs_access()
        except CsError: r,w=[],[]
        R=set(canon(self.md.reg_name(x)) for x in r); W=set(canon(self.md.reg_name(x)) for x in w)
        if i.mnemonic in self.CMPS:
            for op in i.operands:
                if op.type==ARM64_OP_REG: R.add(canon(self.md.reg_name(op.reg)))
            W={"nzcv"}; R.discard("nzcv") if i.mnemonic in("cmp","cmn","tst","fcmp") else None
        c[i.address]=(R,W); return R,W

    def imm_moves(self):
        """yield (index, reg, value, n_insns) for mov[+movk] constant materialisation"""
        out=[]; i=0; I=self.ins
        while i<len(I):
            x=I[i]
            if x.mnemonic=="mov" and len(x.operands)==2 and x.operands[1].type==ARM64_OP_IMM and x.operands[0].type==ARM64_OP_REG:
                r=canon(self.md.reg_name(x.operands[0].reg)); v=x.operands[1].imm & 0xffffffffffffffff; n=1
                while i+n<len(I) and I[i+n].mnemonic=="movk" and canon(self.md.reg_name(I[i+n].operands[0].reg))==r:
                    op=I[i+n].operands[1]; sh=op.shift.value if op.shift.type else 0
                    v=(v & ~(0xffff<<sh)) | ((op.imm&0xffff)<<sh); n+=1
                out.append((i,r,v&0xffffffff,n)); i+=n
            elif x.mnemonic=="adrp" and i+1<len(I) and I[i+1].mnemonic=="add" and len(I[i+1].operands)==3 \
                 and I[i+1].operands[1].type==ARM64_OP_REG and I[i+1].operands[1].reg==x.operands[0].reg \
                 and I[i+1].operands[0].reg==x.operands[0].reg and I[i+1].operands[2].type==ARM64_OP_IMM:
                out.append((i,canon(self.md.reg_name(x.operands[0].reg)),x.operands[1].imm+I[i+1].operands[2].imm,2)); i+=2
            elif x.mnemonic=="adr":
                out.append((i,canon(self.md.reg_name(x.operands[0].reg)),x.operands[1].imm,1)); i+=1
            else: i+=1
        return out

    def cprop(self, x, vals, slots=None):
        """block-local constant propagation step; returns {reg: value} for regs defined by x"""
        m=x.mnemonic; ops=x.operands; nv={}
        R=lambda o: canon(self.md.reg_name(o.reg))
        M=0xffffffff
        def val(o):
            if o.type==ARM64_OP_IMM: return o.imm
            if o.type==ARM64_OP_REG:
                n=self.md.reg_name(o.reg)
                if n in("wzr","xzr"): return 0
                v=vals.get(canon(n))
                if v is None or o.shift.type: return None
                return v
            return None
        try:
            if m in("adrp","adr"):
                nv[R(ops[0])]=ops[1].imm
            elif m=="mov" and len(ops)==2:
                v=val(ops[1])
                if v is not None: nv[R(ops[0])]=v&M
            elif m=="movk":
                d=R(ops[0]); sh=ops[1].shift.value if ops[1].shift.type else 0
                if d in vals: nv[d]=((vals[d]&~(0xffff<<sh))|((ops[1].imm&0xffff)<<sh))&M
            elif m in("add","sub","orr","eor","and") and len(ops)==3:
                a=val(ops[1]); bv=val(ops[2])
                if a is not None and bv is not None:
                    MM=0xffffffffffffffff if self.md.reg_name(ops[0].reg).startswith("x") else M
                    nv[R(ops[0])]={"add":a+bv,"sub":a-bv,"orr":a|bv,"eor":a^bv,"and":a&bv}[m]&MM
            elif m in("ldr","ldur") and ops[-1].type==ARM64_OP_MEM and not ops[-1].mem.index and slots is not None:
                key=(self.md.reg_name(ops[-1].mem.base),ops[-1].mem.disp)
                if key in slots: nv[R(ops[0])]=slots[key]
        except Exception: pass
        return nv

    def succs(self, k):
        x=self.ins[k]; m=x.mnemonic; out=[]
        if m=="ret" or m=="br": return out
        if m=="b": return [x.operands[0].imm]
        if m.startswith("b.") or m in("cbz","cbnz","tbz","tbnz"):
            out.append(x.operands[-1].imm)
        if k+1<len(self.ins): out.append(self.ins[k+1].address)
        return out

    def reach(self, start):
        seen=set(); st=[self.byaddr[start]]
        while st:
            k=st.pop()
            if k in seen: continue
            seen.add(k)
            if self.ins[k].mnemonic=="br":   # jump table: assume all following code in region reachable via table
                pass
            for t in self.succs(k):
                if t in self.byaddr: st.append(self.byaddr[t])
        return seen

    def analyze(self):
        """populate self.disps = [(head, st, env)]"""
        I=self.ins
        tgt=collections.Counter()
        for x in I:
            if x.mnemonic=="b" and x.operands[0].type==ARM64_OP_IMM: tgt[x.operands[0].imm]+=1
            elif XVOTE and x.mnemonic.startswith("b.") and x.operands[0].type==ARM64_OP_IMM and x.operands[0].imm<x.address: tgt[x.operands[0].imm]+=1
        self.disps=[]
        mv_all=self.imm_moves()
        # epilogue instructions: from last ldp-restore run before ret
        epi=set()
        for k,x in enumerate(I):
            if x.mnemonic=="ret":
                j=k-1
                while j>=0 and I[j].mnemonic in("ldp","ldr","add","autibsp","retab"): epi.add(j); j-=1
        for head,cnt in tgt.most_common():
            if cnt<3 or head not in self.byaddr: break
            votes=collections.Counter()
            for j,x in enumerate(I):
                if x.mnemonic=="b" and x.operands[0].type==ARM64_OP_IMM and x.operands[0].imm==head:
                    xc=None
                    for y in reversed(I[max(0,j-6):j]):
                        if y.mnemonic in("csel","mov","add","sub","movk") and y.operands[0].type==ARM64_OP_REG:
                            n=self.md.reg_name(y.operands[0].reg)
                            if n[0]=="w": votes[canon(n)]+=1; xc=None; break
                            if XVOTE and xc is None and n[0]=="x" and n[1:].isdigit(): xc=canon(n)
                            if not XVOTE: break
                    if xc is not None: votes[xc]+=1
            if not votes: continue
            st,vc=votes.most_common(1)[0]
            if vc<(2 if XVOTE else 3): continue
            # head must read the state register within a few instructions (following b)
            k=self.byaddr[head]; ok=False; steps=0
            while k is not None and steps<10:
                x=I[k]; steps+=1
                if HEADMOV and x.mnemonic=="mov" and st in self.rw(x)[0] and st not in self.rw(x)[1]: k+=1; continue   # copy of the state reg
                if st in self.rw(x)[0]:
                    ok = x.mnemonic in ("cmp","cmn","sub","subs","add","adds","tst","eor","and","ands")
                    break
                if x.mnemonic.startswith("b") or x.mnemonic in("ret","br","cbz","cbnz","tbz","tbnz"): break
                k+=1
            if not ok: continue
            R=self.reach(head)
            # prologue path: function start .. head (linear) also counts
            region=R|set(range(0,self.byaddr[head]))
            region-=epi
            vals=collections.defaultdict(set); covered=set()
            for i,r,v,n in mv_all:
                if i in region: vals[r].add(v); covered.update(range(i,i+n))
            written=collections.Counter()
            for j in region:
                if j in covered: continue
                for r in self.rw(I[j])[1]: written[r]+=1
            env={r:next(iter(v)) for r,v in vals.items() if len(v)==1 and not written[r] and r!=st}
            # prologue simulation: regs computed from constants in entry->head path, never rewritten in loop region
            pv=dict(env); pslots={}
            for j in range(0,self.byaddr[head]):
                x=I[j]
                nv=self.cprop(x,pv,pslots)
                r_,w_=self.rw(x)
                if x.mnemonic in("bl","blr","blraa","blrab","blraaz","blrabz"):
                    for q in list(range(0,19))+[30]: pv.pop(q,None)
                    pslots.clear()
                for d in w_:
                    if d in nv: pv[d]=nv[d]
                    else: pv.pop(d,None)
                if x.mnemonic in("str","stur") and x.operands[-1].type==ARM64_OP_MEM and not x.operands[-1].mem.index:
                    rn=canon(self.md.reg_name(x.operands[0].reg)); key=(self.md.reg_name(x.operands[-1].mem.base),x.operands[-1].mem.disp)
                    if rn in pv: pslots[key]=pv[rn]
                    else: pslots.pop(key,None)
            # writes in loop region, ignoring re-materialisation of the same constant
            remat={}
            for i_,r_,v_,n_ in mv_all:
                for q in range(i_,i_+n_): remat[q]=(r_,v_)
            loopw=collections.defaultdict(set)
            for j in R:
                if j in epi: continue
                for d in self.rw(I[j])[1]:
                    if j in remat and remat[j][0]==d: loopw[d].add(("c",remat[j][1]))
                    else: loopw[d].add(("x",j))
            for r,v in pv.items():
                if r==st or not isinstance(r,int): continue
                lw=loopw.get(r,set())
                if all(t[0]=="c" and (t[1]&0xffffffff)==(v&0xffffffff) for t in lw):
                    env[r]=v
            # stack-slot constants
            slots=collections.defaultdict(set); bad=set()
            for j in sorted(region|set(range(0,self.byaddr[head]))):
                x=I[j]
                if x.mnemonic in("str","stur","stp","stnp","strb","strh","stlr","stlur") and x.operands[-1].type==ARM64_OP_MEM:
                    mem=x.operands[-1].mem; bn=self.md.reg_name(mem.base)
                    if bn not in("sp","x29") or mem.index: 
                        continue
                    regs=[o for o in x.operands[:-1] if o.type==ARM64_OP_REG]
                    sz=4 if self.md.reg_name(regs[0].reg)[0]=="w" else 8
                    for q,o in enumerate(regs):
                        key=(bn,mem.disp+q*sz)
                        rn=canon(self.md.reg_name(o.reg))
                        if x.mnemonic=="str" or x.mnemonic=="stur":
                            if rn in env: slots[key].add(env[rn]&((1<<(8*sz))-1)); continue
                        bad.add(key)
            self.disps.append((head,st,env))
            self.slotenv=getattr(self,"slotenv",{})
            se={k:next(iter(v)) for k,v in slots.items() if len(v)==1 and k not in bad}
            # add prologue slots that are never stored in the loop region
            loopst=set()
            for j in R:
                x=I[j]
                if x.mnemonic.startswith("st") and x.operands[-1].type==ARM64_OP_MEM:
                    mem=x.operands[-1].mem; n=len([o for o in x.operands[:-1] if o.type==ARM64_OP_REG])
                    for q in range(n): loopst.add((self.md.reg_name(mem.base),mem.disp+q*4)); loopst.add((self.md.reg_name(mem.base),mem.disp+q*8))
            for k,v in pslots.items():
                if k not in loopst and k not in se: se[k]=v
            self.slotenv[head]=se
        if self.disps and USE_FLOW:
            self.flow=dflow.Flow(self); self.livea=dflow.Live(self.flow)
            nd=[]
            for head,st,env in self.disps:
                S=self.flow.state_at(self.byaddr[head])
                nenv={r:v for r,v in S.items() if envreg(r) and r!=st and isinstance(v,int)}
                nd.append((head,st,nenv))
            self.disps=nd
        return bool(self.disps)

    def simulate(self, body, start, seed):
        """forward-simulate instructions `body` (first one is I[start]) from the dataflow state at start.
        returns (sv, tail_from, qcs)"""
        st=self.st; sv=None; tail_from=None; qcs=None
        if USE_FLOW:
            fl=self.flow; S=fl.state_at(start)
            for r,v in seed.items():
                if r not in S: S[r]=v
        else:
            _bw=set()
            for _x in body: _bw|=self.rw(_x)[1]
            vals={r:v for r,v in self.env.items() if r not in _bw}; vals.update(seed)
        for q,x in enumerate(body):
            r,w=self.rw(x); m=x.mnemonic
            if USE_FLOW:
                pre=dict(S); fl.step(S,x)
                nvst=S.get(st)
                if isinstance(nvst,tuple) and nvst[0]=="L": nvst=nvst[1]
                elif not isinstance(nvst,int): nvst=None
                csv=lambda n: 0 if n==31 else fl.rd(pre,"w%d"%n,32)
            else:
                newv=self.cprop(x,vals,self.slotenv.get(self.head,{}))
                nvst=newv.get(st)
                csv=lambda n: 0 if n==31 else vals.get(n)
            if st in w:
                wd=struct.unpack("<I",bytes(x.bytes))[0]
                if nvst is not None:
                    sv=("c",nvst&0xffffffff)
                    if not(m=="movk" and tail_from is not None): tail_from=q
                elif (wd & 0x1fe00800)==0x1a800000:   # CSEL/CSINC/CSINV/CSNEG (+aliases)
                    op=(wd>>30)&1; o2=(wd>>10)&1; cond=(wd>>12)&15
                    rn=(wd>>5)&31; rm=(wd>>16)&31
                    va=csv(rn); t=csv(rm)
                    if t is None: vb=None
                    elif op==0 and o2==0: vb=t
                    elif op==0 and o2==1: vb=(t+1)&0xffffffff
                    elif op==1 and o2==0: vb=(~t)&0xffffffff
                    else: vb=(-t)&0xffffffff
                    ccname=["eq","ne","hs","lo","mi","pl","vs","vc","hi","ls","ge","lt","gt","le","al","nv"][cond]
                    if cond>=14: va=vb=None
                    if va is None or vb is None: sv=None; tail_from=None
                    else:
                        sv=("s",ccname,va&0xffffffff,vb); qcs=q
                        if tail_from is None: tail_from=q
                else: sv=None; tail_from=None
            elif st in r and tail_from is not None:
                sv=None; tail_from=None
            if not USE_FLOW:
                for d in w:
                    if d in newv: vals[d]=newv[d]
                    else: vals.pop(d,None)
        return sv,tail_from,qcs

    # ---------- dispatcher emulation ----------
    def setup_uc(self):
        mu=Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        s=self.s&~0xfff; e=(self.e+0xfff)&~0xfff
        mu.mem_map(s,e-s); mu.mem_write(self.s, self.b.read(self.s,self.e-self.s))
        mu.mem_map(0x7f000000-0x10000,0x10000)
        # jump tables may live in __TEXT,__const: map lazily on fault
        def fault(uc, access, addr, size, value, ud):
            pg=addr&~0xfff
            try: data=self.b.read(pg,0x1000)
            except KeyError: return False
            uc.mem_map(pg,0x1000); uc.mem_write(pg,data); return True
        mu.hook_add(UC_HOOK_MEM_UNMAPPED, fault)
        self.mu=mu

    FRAME={"x19","x29","sp","x20","x21","x22","x23","x24","x25","x26","x27","x28",19,29,20,21,22,23,24,25,26,27,28}
    def resolve(self, val, start=None, seed=None):
        """emulate from head with state=val; return (body_addr, [sidefx insn bytes]) or None"""
        mu=self.mu
        ENV=self.env
        if start is not None and USE_FLOW and ENTRY_ENV:
            S=self.flow.state_at(self.byaddr[start])
            ENV={r:v for r,v in S.items() if envreg(r) and r!=self.st and isinstance(v,int)}
        if seed: ENV=dict(ENV); ENV.update(seed)
        for r in range(29): mu.reg_write(UC_ARM64_REG_X0+r,0)
        if X30FIX: mu.reg_write(UC_ARM64_REG_X30,0)
        for r,v in ENV.items():
            if envreg(r): mu.reg_write(ucreg(r), v)
        mu.reg_write(UC_ARM64_REG_X29, 0x7f000000-0x4000)
        if 19 not in ENV: mu.reg_write(UC_ARM64_REG_X19, 0x7f000000-0x4000)
        for r,v in ENV.items():
            if envreg(r): mu.reg_write(ucreg(r), v)
        mu.reg_write(ucreg(self.st), val); mu.reg_write(UC_ARM64_REG_SP, 0x7f000000-0x8000)
        tainted={self.st}; ptemp=set(); pend=[]; fx=[]; result=[None]; steps=[0]; dwr=set(); seenhead=[0]
        env=set(ENV)
        pdwr=set(); pdirty=set(); snap=[None]
        if SNAPFIX: dwr.add(self.st)
        def commit():
            fx.extend(pend); pend.clear()
            if SNAPFIX: dwr.difference_update(pdirty); pdirty.clear()
            dwr.update(pdwr); pdwr.clear()
        def regsnap():
            return [mu.reg_read(ucreg(i)) for i in range(31)]+[mu.reg_read(UC_ARM64_REG_NZCV)]
        def addpend(x):
            if not pend: snap[0]=regsnap()
            pend.append(x)
        dirty=set(); lastaddr=[None]; flagsrc=[None]; snapprev=[None]
        def hook(uc, addr, size, ud):
            steps[0]+=1
            k=self.byaddr.get(addr)
            if k is None and LEAVE_STOP and lastaddr[0] is not None and steps[0]<=600:
                # left the function (tail call after an epilogue): everything uncommitted is body code
                result[0]=pend[0].address if pend else lastaddr[0]
                if not pend: snap[0]=snapprev[0]
                uc.emu_stop(); return
            if steps[0]>600 or k is None: result[0]=None; uc.emu_stop(); return
            snapprev[0]=None
            lastaddr[0]=addr
            x=self.ins[k]; r,w=self.rw(x); m=x.mnemonic
            def body():
                result[0]=(pend[0].address if pend else addr)
                if not pend: snap[0]=regsnap()
                uc.emu_stop()
            if addr==self.head: seenhead[0]+=1
            if seenhead[0]>1 and addr==self.head:
                if REDISP and seenhead[0]<=4 and self.st not in dirty and self.st not in tainted and not any(
                        q.mnemonic.startswith(("st","ld")) or ({"sp",29} & set(self.rw(q)[0])) for q in pend):
                    # dispatcher re-entered with a state the dispatcher itself set (two-hop dispatch):
                    # replay everything executed so far and dispatch again on the new state value
                    commit(); tainted.add(self.st)
                elif pend: return body()
            if m in("bl","blr","ret","blraa","blrab"): return body()
            if m=="b":
                if LEAVE_STOP and x.operands[0].type==ARM64_OP_IMM and x.operands[0].imm==addr: return body()   # `b .` trap
                if LEAVE_STOP and x.operands[0].type==ARM64_OP_IMM and x.operands[0].imm not in self.byaddr and not pend:
                    snapprev[0]=regsnap()
                return
            reads={q for q in r if q not in ("sp","xzr","wzr")}
            if m.startswith("b.") or m in("cbz","cbnz","tbz","tbnz"):
                if (reads|({"nzcv"} if m.startswith("b.") else set())) <= (tainted|env) and not (reads & dirty): commit(); return
                return body()
            if m=="br":
                if (reads & tainted) and not (reads & dirty): commit(); return
                return body()
            clean = tainted|env|(ptemp-dirty)|{"sp"}
            if m.startswith(("ld","st")) and x.operands[-1].type==ARM64_OP_MEM:
                mem=x.operands[-1].mem
                base=canon(self.md.reg_name(mem.base)); idx_=canon(self.md.reg_name(mem.index)) if mem.index else None
                if m.startswith("ld") and (base in tainted or idx_ in tainted) and not ({base,idx_} & dirty) and (not JTCLEAN or {q for q in (base,idx_) if q is not None} <= (tainted|env)):
                    commit(); tainted.update(w); dwr.update(q for q in w if isinstance(q,int)); return   # jump-table load
                if base in self.FRAME and not (reads & tainted):
                    addpend(x); ptemp.update(w); dirty.update(w); tainted.difference_update(w)
                    pdirty.update(q for q in w if isinstance(q,int)); pdwr.difference_update(w); return   # spill
                return body()
            if m.startswith("st"): return body()
            if reads & tainted:
                if reads & dirty: return body()
                if reads <= clean:
                    if "nzcv" in w: flagsrc[0]="t"
                    commit(); tainted.update(w); dirty.difference_update(w); dwr.update(q for q in w if isinstance(q,int)); return
                return body()
            # no state-derived input: tentatively dispatcher side effect
            addpend(x); ptemp.update(w); tainted.difference_update(w)
            if "nzcv" in w: flagsrc[0]="p"
            if reads <= clean:
                dirty.difference_update(w); (pdwr if SNAPFIX else dwr).update(q for q in w if isinstance(q,int)); pdirty.difference_update(w)
            else:
                dirty.update(w); pdirty.update(q for q in w if isinstance(q,int)); pdwr.difference_update(w)
        h=mu.hook_add(UC_HOOK_CODE, hook)
        try: mu.emu_start(start or self.head, self.e, count=800)
        except UcError:
            # memory fault inside a (tentative) body: everything not yet committed is body code
            if result[0] is None and lastaddr[0] is not None and FAULT_STOP:
                result[0]=pend[0].address if pend else lastaddr[0]
                if not pend: snap[0]=regsnap()
        mu.hook_del(h)
        self.why=None
        if result[0] is None: self.why="steps>600/left" if steps[0]>600 else "left-func/uc-error"; return None
        if result[0]==self.head: self.why="returns-to-head"; return None
        if result[0] in getattr(self,"entries",()) and not (USE_FLOW and ALLOW_ENTRY): self.why="entry"; return None
        if result[0]==start: self.why="start"; return None
        if any(x.mnemonic=="ldr" and x.operands[1].type==ARM64_OP_IMM for x in fx): self.why="ldr-literal"; return None
        out=list(fx)
        # loads in side effects also define registers (dispatcher temps); materialise the rest
        ldregs=set()
        for x in fx: ldregs|={q for q in self.rw(x)[1] if isinstance(q,int)}
        tgt=result[0]
        RV=(lambda r: snap[0][r]) if (SNAPFIX and snap[0] is not None) else (lambda r: mu.reg_read(ucreg(r)))
        NZ=snap[0][31] if (SNAPFIX and snap[0] is not None) else mu.reg_read(UC_ARM64_REG_NZCV)
        self.last_regs={r:RV(r) for r in dwr if envreg(r)}
        for r in sorted(q for q in dwr-{self.st}-(set() if SNAPFIX else ldregs) if envreg(q)):
            v=RV(r)
            if (r in ENV and (ENV[r]&0xffffffffffffffff)==v) or not self.live_at(tgt, r): continue
            out+=[("raw",q) for q in mov_imm(r, v)]
        fxw=set()
        for x in fx: fxw|={q for q in self.rw(x)[1] if isinstance(q,int)}
        if USE_FLOW and (self.st in dwr if SNAPFIX else self.st not in fxw) and self.live_at(tgt, self.st):
            self.stats_stlive=getattr(self,"stats_stlive",0)+1
            out+=[("raw",q) for q in mov_imm(self.st, RV(self.st))]
        if USE_FLOW and flagsrc[0]=="t" and self.live_at(tgt, "nzcv"):
            nz=(NZ>>28)&15
            self.stats_flags=getattr(self,"stats_flags",0)+1
            out+=[("raw",struct.pack("<I",0xEB1F03FF)),("raw",struct.pack("<I",0xFA5F13E0|nz))]
        return (tgt, out)

    def live_at(self, addr, reg, limit=40):
        if USE_FLOW and addr in self.byaddr: return self.livea.live_before(self.byaddr[addr], reg)
        return self.live_at_old(addr, reg, limit)
    def live_at_old(self, addr, reg, limit=40):
        """conservative: is reg read before written starting at addr (straight-line, follow b)"""
        k=self.byaddr.get(addr); n=0
        while k is not None and n<limit:
            x=self.ins[k]; r,w=self.rw(x); n+=1
            if reg in r: return True
            if reg in w and x.mnemonic not in("movk","bfi","bfxil"): return False
            m=x.mnemonic
            if m=="b": k=self.byaddr.get(x.operands[0].imm); continue
            if m.startswith("b.") or m in("cbz","cbnz","tbz","tbnz","br","blr","ret"): return True
            if m=="bl": return reg>=0 and reg<=18 and False or (reg>=19)  # callee clobbers x0-x18
            k+=1
        return True

    # ---------- rewriting ----------
    def plan(self):
        self.setup_uc()
        # dry pass: resolve everything to learn body starts (leaders)
        real=self.cave_alloc; self.body_targets=set()
        class Dummy:
            def get(s,t,fx): return t
            def get_csel(s,*a): return self.s
            def get_chain(s,*a): return self.s
            def get_multi(s,*a): return self.s
            def get_pmulti(s,*a): return self.s
            def get_gmulti(s,*a): return self.s
        self.cave_alloc=Dummy()
        for head,st,env in self.disps:
            self.head,self.st,self.env=head,st,env
            try: self.plan1(collect=True)
            except Exception: pass
        self.cave_alloc=real
        try: real.owner=self.s
        except Exception: pass
        P=[];FL=[]
        for head,st,env in self.disps:
            self.head,self.st,self.env=head,st,env
            p,f=self.plan1(); P+=p; FL+=f
        # sanity: no overlapping patch regions
        P.sort(); clean=[]; last=-1
        for a,bs in P:
            if a<last:
                # the same site patched again from another dispatcher view: already covered
                if USE_FLOW and a+len(bs)<=last: FL.append((a,"dup-covered"))
                else: FL.append((a,"overlap"))
                continue
            clean.append((a,bs)); last=a+len(bs)
        return clean,FL

    def plan1(self, collect=False):
        cache={}; regs={}; self.whyc={}
        I=self.ins
        # tail blocks: straight-line, no state write / no flag write, ending in "b head"
        if not hasattr(self,"direct_targets"):
            dt=set()
            for x in I:
                m=x.mnemonic
                if (m=="b" or m.startswith("b.") or m in("cbz","cbnz","tbz","tbnz")) and x.operands[-1].type==ARM64_OP_IMM: dt.add(x.operands[-1].imm)
            self.direct_targets=dt
        leaders=set(self.direct_targets)|getattr(self,"body_targets",set())
        if USE_FLOW:
            fl=self.flow
            for bi,bs in fl.brsucc.items():
                if bs: leaders|={self.ins[fl.blocks[q][0]].address for q in bs}
        self.leaders=leaders
        entries={self.head}
        for j,x in enumerate(I):
            if x.mnemonic=="b" and x.operands[0].type==ARM64_OP_IMM and x.operands[0].imm==self.head:
                k=j-1
                while k>=0:
                    y=I[k]; r_,w_=self.rw(y)
                    if y.mnemonic.startswith("b") or y.mnemonic in("ret","br","cbz","cbnz","tbz","tbnz") or self.st in w_ or self.st in r_ or "nzcv" in w_: break
                    k-=1
                for q in range(k+1,j):
                    if I[q].address in leaders: entries.add(I[q].address)
        self.entries=entries
        def T(v, start=None):
            key=(v,start)
            if key not in cache:
                cache[key]=self.resolve(v,start); regs[key]=dict(getattr(self,"last_regs",{})); self.whyc[key]=self.why
            return cache[key]
        def TS(v, start, seed):
            key=(v,start,tuple(sorted(seed.items())))
            if key not in cache: cache[key]=self.resolve(v,start,seed)
            return cache[key]
        sites=[]
        for j,x in enumerate(I):
            if x.mnemonic=="b" and x.operands[0].type==ARM64_OP_IMM and x.operands[0].imm in entries:
                sites.append((j,x.operands[0].imm))
        for ent in entries:
            hk=self.byaddr[ent]
            if hk>0 and I[hk-1].mnemonic not in("b","ret","br") and not (I[hk-1].address+4==ent and I[hk-1].address in entries):
                sites.append((-hk,ent))
        def eval_site(js, seed):
            j,ent=js
            estart=None if ent==self.head else ent
            ft = j<0; jend = (-j) if ft else j      # index of b (or of head when fallthrough)
            # walk back to block start (stop at branch targets/branches)
            k=jend-1; seq=[]
            vals={}
            start=k
            while k>=0:
                x=I[k]
                if x.mnemonic.startswith("b") or x.mnemonic in("ret","br","cbz","cbnz","tbz","tbnz"): break
                start=k
                if x.address in self.leaders: break
                k-=1
            # forward simulate state reg through block
            st=self.st; sv=None; tail_from=None; flagset=None; qcs=None
            body=I[start:jend]
            if USE_FLOW and self.flow.bof[start] in self.flow.dead:
                return ('fail',(I[jend].address,"dead-block-covered"))   # unreachable by dataflow: nothing to rewrite
            sv,tail_from,qcs=self.simulate(body, start, seed)
            if sv is None:
                if not any(st in self.rw(x)[1] for x in body): return None   # dispatcher-internal edge
                return ('fail',(I[jend].address,"unresolved"))
            # instructions in tail that are not state writes must be kept, in order
            tail=body[tail_from:]
            # only instructions whose sole effect is writing the state register may be dropped
            # (e.g. `ldp w8, w9, [sp]` also defines w9 and must stay)
            keep=[x for x in tail if st not in self.rw(x)[1] or (KEEPFIX and set(self.rw(x)[1])!={st})]
            if sv[0]=="s" and any("nzcv" in self.rw(x)[1] for x in body[qcs+1:]):
                return ('fail',(body[0].address,"flags clobbered"))
            if any(x.mnemonic in("adr","adrp","ldr") and "#" in x.op_str and x.mnemonic!="ldr" for x in keep):
                pass
            region_start=tail[0].address if tail else (I[jend].address)
            region_end = I[jend].address + (0 if ft else 4)
            slots=(region_end-region_start)//4
            out=b""; pc=region_start
            ok=True
            for x in keep:
                if x.mnemonic in ("adr","adrp"):
                    rn=self.md.reg_name(x.operands[0].reg); rd=30 if rn in("lr","x30") else int(rn[1:]); enc=enc_adr(pc,x.operands[1].imm,rd,x.mnemonic=="adrp")
                elif x.mnemonic=="ldr" and x.operands[1].type==ARM64_OP_IMM: ok=False; break
                else: enc=bytes(x.bytes)
                out+=enc; pc+=4
            if not ok: return ('fail',(region_start,"pcrel"))
            if sv[0]=="c":
                t=T(sv[1],estart)
                if t is None and SEEDV and USE_FLOW and len(keep)+1<=slots:
                    # the dispatcher derives the next state from another register (`mov x11, x8` in a nested
                    # dispatcher) that holds a small value set here: compare chain on that register
                    r2=seeded(sv[1],estart,start,jend,ent)
                    if r2 is not None:
                        out+=enc_b(pc,r2); pc+=4
                        while pc<region_end: out+=struct.pack("<I",0xd503201f); pc+=4
                        self.nseedv=getattr(self,"nseedv",0)+1
                        return ('ok',(region_start,out))
                if t is None: return ('fail',(region_start,"noresolve %x %s"%(sv[1],self.whyc.get((sv[1],estart)))))
                if len(keep)+1>slots: return ('fail',(region_start,"noroom"))
                out+=enc_b(pc,self.cave(t)); pc+=4
            else:
                ta,tb=T(sv[2],estart),T(sv[3],estart)
                if ta is None or tb is None: return ('fail',(region_start,"noresolve csel %s"%(self.whyc.get((sv[2],estart)) if ta is None else self.whyc.get((sv[3],estart)))))
                if len(keep)+(1 if ROOM1 else 2)>slots: return ('fail',(region_start,"noroom2"))
                if not ta[1] and not tb[1] and len(keep)+2<=slots and -(1<<20)<=ta[0]-pc<(1<<20):
                    out+=enc_bcond(pc,ta[0],sv[1]); pc+=4
                    out+=enc_b(pc,tb[0]); pc+=4
                else:
                    out+=enc_b(pc,self.cave_alloc.get_csel(sv[1],ta,tb)); pc+=4
            while pc<region_end: out+=struct.pack("<I",0xd503201f); pc+=4   # nop pad
            return ('ok',(region_start,out))

        def try_multi(js):
            """site whose next state is one of a small value set: replace `b head` with a jump to a
            compare chain in the cave (default: the original dispatcher)"""
            j,ent=js
            if j<0: return None
            estart=None if ent==self.head else ent
            k=j-1; start=j
            while k>=0:
                x=I[k]
                if x.mnemonic.startswith("b") or x.mnemonic in("ret","br","cbz","cbnz","tbz","tbnz"): break
                start=k
                if x.address in self.leaders: break
                k-=1
            fl=self.flow; S=fl.state_at(start); pres=[]
            for x in I[start:j]: pres.append(dict(S)); fl.step(S,x)
            v=S.get(self.st); guard=None
            if GUARD and not (isinstance(v,int) or (isinstance(v,tuple) and v[0] in ("L","V"))):
                # `csel wst, wX, wst, c` (state kept when !c) followed only by insns that touch neither
                # the state register nor the flags: guard on c, then a compare chain over the value set of X
                ws=[q for q in range(start,j) if self.st in self.rw(I[q])[1]]
                if not ws: return None
                q=ws[-1]; y=I[q]
                if any("nzcv" in self.rw(I[q2])[1] or self.st in self.rw(I[q2])[0] for q2 in range(q+1,j)): return None
                wd=struct.unpack("<I",bytes(y.bytes))[0]
                if (wd & 0x7fe00c00)!=0x1a800000: return None     # plain 32-bit CSEL only
                cond=(wd>>12)&15; rn=(wd>>5)&31; rm=(wd>>16)&31
                if cond>=14: return None
                cc=["eq","ne","hs","lo","mi","pl","vs","vc","hi","ls","ge","lt","gt","le"]
                if rm==self.st and rn!=self.st: xr=rn; keepc=cc[cond]
                elif rn==self.st and rm!=self.st: xr=rm; keepc=cc[cond^1]
                else: return None
                if xr==31: return None
                xs=fl.rdv(pres[q-start],"w%d"%xr,32)
                if not xs: return None
                v=("V",xs); guard=keepc
            if isinstance(v,int): vals=[v&0xffffffff]
            elif isinstance(v,tuple) and v[0]=="L": vals=[v[1]]
            elif isinstance(v,tuple) and v[0]=="V": vals=sorted({e&0xffffffff for e in v[1]})
            else: return None
            if len(vals)>MULTI_MAX:
                if DBG: print("multi-big",hex(I[j].address),len(vals))
                return None
            tg=[]
            for val in vals:
                t=T(val,estart)
                if t: tg.append((val,t))
            if DBG: print("multi",hex(I[j].address),[hex(v_) for v_ in vals],[(hex(a_),hex(t_[0])) for a_,t_ in tg])
            if not tg: return None
            dflt=ent
            scr=pick_scratch(tg,dflt)
            if scr is None: return None
            if CLOSED and not guard and len(tg)==len(vals): dflt=None
            if guard:
                ca=self.cave_alloc.get_gmulti(self.st,scr,[(val,t) for val,t in tg],dflt,guard)
                self.nguard=getattr(self,"nguard",0)+1
            else:
                ca=self.cave_alloc.get_multi(self.st,scr,[(val,t) for val,t in tg],dflt)
            self.nmulti=getattr(self,"nmulti",0)+1
            return ('ok',(I[j].address,enc_b(I[j].address,ca)))

        def seeded(v,estart,start,jend,ent):
            fl=self.flow; S=fl.state_at(start)
            for y in I[start:jend]: fl.step(S,y)
            for R,rv in S.items():
                if not (isinstance(R,int) and R<29 and R!=self.st and isinstance(rv,tuple) and rv[0]=="V" and len(rv[1])<=MULTI_MAX): continue
                vals=sorted({e&0xffffffff for e in rv[1]}) if rv[2]==32 else None
                if vals is None: continue
                tg=[]
                for e in vals:
                    t=TS(v,estart,{R:e})
                    if not t: break
                    tg.append((e,t))
                else:
                    dflt=self.cave_alloc.get(ent,[("raw",q) for q in mov_imm(self.st,v)])
                    scr=pick_scratch(tg,ent,avoid=R)
                    if scr is None: continue
                    return self.cave_alloc.get_multi(R,scr,tg,None if CLOSED else dflt)
            return None

        def pick_scratch(tg,dflt,avoid=None):
            FM=("raw",struct.pack("<I",0xEB1F03FF))
            if self.live_at(dflt,"nzcv") or any(self.live_at(t[0],"nzcv") and FM not in t[1] for _,t in tg): return None
            scr=None
            for c in (16,17,9,10,11,12,13,14,15,8,7,6,5,4,3,2,1,0):
                if c==self.st or c==avoid: continue
                if self.live_at(dflt,c) or any(self.live_at(t[0],c) for _,t in tg): continue
                def rbw(fx_):
                    for f in fx_:
                        if isinstance(f,tuple): continue
                        r_,w_=self.rw(f)
                        if c in r_: return True
                        if c in w_ and f.mnemonic not in ("movk","bfi","bfxil"): return False
                    return False
                if any(rbw(t[1]) for _,t in tg): continue
                scr=c; break
            return scr

        def flow_vals(seq,start):
            fl=self.flow; S=fl.state_at(start)
            for y in seq: fl.step(S,y)
            v=S.get(self.st)
            if isinstance(v,int): return [v&0xffffffff]
            if isinstance(v,tuple) and v[0]=="L": return [v[1]]
            if isinstance(v,tuple) and v[0]=="V":
                vs=sorted({e&0xffffffff for e in v[1]})
                return vs if len(vs)<=MULTI_MAX else None
            return None

        res={}
        for j in sites:
            res[j]=eval_site(j,{})
            if USE_FLOW and MULTI and (res[j] is None or res[j][0]=="fail"):
                r2=try_multi(j)
                if r2: res[j]=r2
        # pass 2..3: seed current state for unresolved sites
        for it in range(0 if (USE_FLOW and NOSEED) else 2):
            pend=[j for j in sites if res[j] and res[j][0]=="fail"]
            if not pend: break
            # map site -> set of state values whose body reaches it (without passing head)
            reach=collections.defaultdict(set); wrote=collections.defaultdict(set)
            siteidx={(-js[0] if js[0]<0 else js[0]):js for js in sites}
            for (v,_st),t in list(cache.items()):
                if not t: continue
                st=[self.byaddr.get(t[0])]; seen=set()
                while st:
                    k=st.pop()
                    if k is None or k in seen: continue
                    if I[k].address==self.head: 
                        continue
                    seen.add(k)
                    if k in siteidx: reach[siteidx[k]].add(v)
                    for q in self.succs(k):
                        if q in self.byaddr: st.append(self.byaddr[q])
                wr=set()
                for k in seen: wr|=self.rw(I[k])[1]
                wrote[v]=wr
            changed=False
            for j in pend:
                vs=reach.get(j)
                if not vs or len(vs)!=1: continue
                v=next(iter(vs))
                # registers written on any path from body start to this site's block (excluding the block itself)
                jj,ent=j; jend=(-jj) if jj<0 else jj
                kb=jend-1
                while kb>0 and not (I[kb-1].mnemonic.startswith("b") or I[kb-1].mnemonic in("ret","br","cbz","cbnz","tbz","tbnz")) and I[kb].address not in self.leaders: kb-=1
                blockset=set(range(kb,jend+1))
                tgt=[t for (vv,_s),t in cache.items() if vv==v and t]
                if not tgt: continue
                stk=[self.byaddr.get(tgt[0][0])]; seen=set(); wr=set()
                while stk:
                    k=stk.pop()
                    if k is None or k in seen or k in blockset or I[k].address==self.head: continue
                    seen.add(k); wr|=self.rw(I[k])[1]
                    for q in self.succs(k):
                        if q in self.byaddr: stk.append(self.byaddr[q])
                seed={}
                if self.st not in wr: seed[self.st]=v
                for r,val in next((rg for (vv,_),rg in regs.items() if vv==v),{}).items():
                    if r!=self.st and r not in wr: seed[r]=val&0xffffffff
                if not seed: continue
                r2=eval_site(j,seed)
                if r2 and r2[0]=="ok": res[j]=r2; changed=True
            if not changed: break
        # ---------- pass C: path sites through shared straight-line tails ----------
        done=[(r[1][0],r[1][0]+len(r[1][1])) for r in res.values() if r and r[0]=="ok"]
        def overl(a,b): return any(not(b<=x or a>=y) for x,y in done)
        BR=("ret","br","cbz","cbnz","tbz","tbnz","bl","blr")
        def chain(A, lim=24):
            out=[]; k=self.byaddr.get(A); n=0
            while k is not None and n<lim:
                x=I[k]; m=x.mnemonic
                if x.address==self.head: return out
                if m=="b":
                    t=x.operands[0].imm
                    if t==self.head: return out
                    k=self.byaddr.get(t); n+=1; continue
                if m.startswith("b.") or m in BR or m.startswith("bl"): return None
                if x.mnemonic=="ldr" and x.operands[1].type==ARM64_OP_IMM: return None
                out.append(x); k+=1; n+=1
            return None
        cres=[]
        if not collect or True:
            for j,x in enumerate(I):
                ft=False
                if x.mnemonic=="b" and x.operands[0].type==ARM64_OP_IMM:
                    A=x.operands[0].imm
                    if A==self.head or A not in self.byaddr: continue
                    if A in self.entries and not (USE_FLOW and (j,A) in res and res[(j,A)] and res[(j,A)][0]=="fail"): continue
                    slot=j
                elif j+1<len(I) and I[j+1].address in self.leaders and not (x.mnemonic.startswith("b") or x.mnemonic in BR) \
                     and I[j+1].address!=self.head and I[j+1].address not in self.entries:
                    A=I[j+1].address; slot=j; ft=True
                else: continue
                ch=chain(A)
                if not ch or (not USE_FLOW and not any(self.st in self.rw(y)[1] for y in ch+[x])): continue
                if overl(I[slot].address, I[slot].address+4): continue
                if ft and x.mnemonic in("adr","adrp") : pass
                if ft and (x.mnemonic=="ldr" and x.operands[1].type==ARM64_OP_IMM): continue
                # P block
                k=slot-1 if not ft else slot
                start=k
                while k>=0:
                    y=I[k]
                    if y.mnemonic.startswith("b") or y.mnemonic in BR: break
                    start=k
                    if y.address in self.leaders: break
                    k-=1
                P=I[start:slot] if not ft else I[start:slot+1]
                seq=P+ch
                if not any(self.st in self.rw(y)[1] for y in seq): continue
                sv,_tf,qcs=self.simulate(seq, start, {})
                prefix=([x] if ft else [])+ch
                spec=None
                if sv is None: pass
                elif sv[0]=="s" and any("nzcv" in self.rw(y)[1] for y in seq[qcs+1:]): pass
                elif sv[0]=="c":
                    t=T(sv[1])
                    if t: spec=("c",prefix,t)
                else:
                    ta,tb=T(sv[2]),T(sv[3])
                    if ta and tb: spec=("s",prefix,ta,tb,sv[1])
                if spec is None and USE_FLOW and MULTI_C:
                    # path-split: the state after this predecessor + shared tail is a small value set
                    vs=flow_vals(seq,start)
                    if vs:
                        tg=[(v_,T(v_)) for v_ in vs]; tg=[(v_,t_) for v_,t_ in tg if t_]
                        if tg:
                            scr=pick_scratch(tg,self.head)
                            if scr is not None and not any(self.rw(y)[1]&{scr} for y in []):
                                spec=("m",prefix,scr,tg,CLOSED and len(tg)==len(vs))
                                self.npmulti=getattr(self,"npmulti",0)+1
                if spec is None: continue
                cres.append((I[slot].address,spec))
                done.append((I[slot].address,I[slot].address+4))
        cpatches=[]
        if not collect:
            for addr,spec in cres:
                if spec[0]=="m": ca=self.cave_alloc.get_pmulti(spec[1],self.st,spec[2],spec[3],None if spec[4] else self.head)
                elif spec[0]=="c": ca=self.cave_alloc.get_chain(spec[1],"c",spec[2])
                else: ca=self.cave_alloc.get_chain(spec[1],"s",spec[2],spec[3],spec[4])
                cpatches.append((addr,enc_b(addr,ca)))
        if collect:
            for t in cache.values():
                if t: self.body_targets.add(t[0])
        patches=[r[1] for r in res.values() if r and r[0]=="ok"]+cpatches
        fails=[r[1] for r in res.values() if r and r[0]=="fail"]
        # sites whose block is only entered through chain-patched branches are fully handled by pass C
        cp={a_ for a_,_ in cres}
        pa={p_[0] for p_ in patches}
        if fails:
            nf=[]
            for js,r in res.items():
                if not (r and r[0]=="fail"): continue
                jj,ent=js; jend=(-jj) if jj<0 else jj
                kb=jend-1
                while kb>0 and not (I[kb-1].mnemonic.startswith("b") or I[kb-1].mnemonic in("ret","br","cbz","cbnz","tbz","tbnz")) and I[kb].address not in self.leaders: kb-=1
                A=I[kb].address; preds=[]
                for y in I:
                    if y.mnemonic=="b" or y.mnemonic.startswith("b.") or y.mnemonic in ("cbz","cbnz","tbz","tbnz"):
                        if y.operands[-1].type==ARM64_OP_IMM and y.operands[-1].imm==A: preds.append(y.address)
                if kb>0 and not (I[kb-1].mnemonic in ("b","ret","br") ): preds.append(I[kb-1].address)
                # fall-through into an entry whose `b head` got a compare-chain (multi) patch
                fc=False
                if jj<0:
                    q=self.byaddr.get(ent)
                    while q is not None and q<len(I) and not (I[q].mnemonic.startswith("b") or I[q].mnemonic in ("ret","br","cbz","cbnz","tbz","tbnz")): q+=1
                    if q is not None and q<len(I) and I[q].mnemonic=="b" and I[q].address in pa: fc=True
                if (preds and all(p_ in cp for p_ in preds)) or (jj>=0 and I[jend].address in cp): nf.append((r[1][0],"chain-covered"))
                elif fc: nf.append((r[1][0],"multi-covered"))
                else: nf.append(r[1])
            fails=nf
        return patches, fails

CAVE_BASE=None
def run(binp, funcs, addrs, outp=None):
    b=Bin(binp, funcs); allp=[]; stats=collections.Counter(); per={}
    import lief
    lb=lief.parse(binp)
    end=max(sg.virtual_address+sg.virtual_size for sg in lb.segments if sg.name!="__LINKEDIT")
    Func.cave_alloc=Cave((end+0xfff)&~0xfff)
    for a in addrs:
        f=b.func(a)
        if not f: continue
        F=Func(b,*f)
        if not F.analyze(): stats["nocff"]+=1; continue
        p,fl=F.plan()
        per[f[0]]=(len(p),fl)
        stats["patched_sites"]+=len(p); stats["failed_sites"]+=len(fl); stats["funcs"]+=1
        allp+=p
    stats["cave_bytes"]=len(Func.cave_alloc.buf)
    return allp, stats, per

if __name__=="__main__":
    binp,funcs=sys.argv[1],sys.argv[2]
    addrs=[int(x,16) for x in sys.argv[3:]]
    p,s,per=run(binp,funcs,addrs)
    print(s)
    for f,(n,fl) in per.items(): print(hex(f), n, fl[:8])

def apply(binp, patches, outp, cave=None):
    import lief
    lb=lief.parse(binp)
    cave=cave or Func.cave_alloc
    if cave and cave.buf:
        size=(len(cave.buf)+0x3fff)&~0x3fff
        seg=lief.MachO.SegmentCommand("__CFF", list(bytes(cave.buf)+b"\x00"*(size-len(cave.buf))))
        seg.init_protection=5; seg.max_protection=5
        sg=lb.add(seg)
        assert sg.virtual_address==cave.base, (hex(sg.virtual_address),hex(cave.base))
    for va,bs in patches: lb.patch_address(va, list(bs))
    lb.write(outp)
