"""Differential test: original vs deflattened, per function, random inputs, calls stubbed."""
import sys, os, json, random, collections; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from adlib import Bin
from unicorn import *; from unicorn.arm64_const import *
orig, patched, funcs = sys.argv[1:4]
_out=os.environ.get('AD_DIFFTEST_OUT')
limit=int(sys.argv[4]) if len(sys.argv)>4 else 10**9
rep=json.load(open(patched+".report.json"))
B0=Bin(orig); B1=Bin(patched)
CAVE=[sg[0] for sg in B1.segs if sg[3]=='__CFF'][0]
HEAP=0x40000000; RET=0x60000000
def mk(b, extra=None):
    mu=b.uc(); mu.mem_map(0x7f000000-0x200000,0x200000); mu.mem_map(HEAP,0x400000); mu.mem_map(RET,0x1000)
    if extra and extra[1]: mu.mem_write(*extra)
    cnt=[0]
    def fault(uc,acc,addr,size,v,u):
        cnt[0]+=1
        if cnt[0]>64: return False
        try: uc.mem_map(addr&~0xfff,0x1000); return True
        except UcError: return False
    mu.hook_add(UC_HOOK_MEM_UNMAPPED, fault)
    return mu
import os
_pv=os.environ.get("AD_POOL_VA"); _pf=os.environ.get("AD_POOL_BIN")
data1=(int(_pv,16),open(_pf,'rb').read()) if _pv and _pf and os.path.getsize(_pf) else (0,b'')

def run(mu, s, e, seed, cave_hi):
    rnd=random.Random(seed)
    mu.mem_write(HEAP, bytes(rnd.getrandbits(8) for _ in range(0x2000)))
    for r in range(8): mu.reg_write(UC_ARM64_REG_X0+r, rnd.choice([0,1,HEAP+rnd.randrange(0,0x1000,8),rnd.randrange(2,0x400),0x1230000000+rnd.getrandbits(24)]))
    for r in range(8,29): mu.reg_write(UC_ARM64_REG_X0+r, 0)
    mu.reg_write(UC_ARM64_REG_SP,0x7f000000-0x1000); mu.reg_write(UC_ARM64_REG_LR,RET); mu.reg_write(UC_ARM64_REG_X29,0)
    W=[]; calls=[0]; jump=[None]
    def code(uc,a,sz,u):
        if not (s<=a<e or a>=cave_hi or a==RET):
            calls[0]+=1; W.append(("call",a))
            uc.reg_write(UC_ARM64_REG_X0, calls[0]*7)
            jump[0]=uc.reg_read(UC_ARM64_REG_LR); uc.emu_stop()
    def wr(uc,acc,a,sz,v,u):
        if 0x7f000000-0x200000<=a<0x7f000000: return
        W.append((a,sz,v&((1<<(8*sz))-1)))
    h1=mu.hook_add(UC_HOOK_BLOCK,code); h2=mu.hook_add(UC_HOOK_MEM_WRITE,wr)
    err=None; pc=s; budget=8
    while budget:
        budget-=1; jump[0]=None
        try: mu.emu_start(pc,RET,count=30000)
        except UcError as ex: err=str(ex); break
        if jump[0] is None or calls[0]>60: break
        pc=jump[0]
    exhausted = err is None and mu.reg_read(UC_ARM64_REG_PC)!=RET
    if exhausted: err="EXHAUSTED"
    mu.hook_del(h1); mu.hook_del(h2)
    return W, mu.reg_read(UC_ARM64_REG_X0), err
fl=sorted(map(tuple,json.load(open(funcs))))
bad=[]; n=0; st=collections.Counter()
for s,e in fl:
    r=rep.get(hex(s))
    if not r or r[0]=="exc" or r[0]==0: continue
    n+=1
    if n>limit: break
    for seed in range(int(os.environ.get('AD_SEED0','0')),int(os.environ.get('AD_SEED0','0'))+int(os.environ.get('AD_NSEEDS','3'))):
        M0=mk(B0,data1); M1=mk(B1,data1)
        w0,x0,e0=run(M0,s,e,seed,CAVE); w1,x1,e1=run(M1,s,e,seed,CAVE)
        if e0=="EXHAUSTED" or e1=="EXHAUSTED":
            n_=min(len(w0),len(w1))
            if w0[:n_]==w1[:n_]: continue
        if w0!=w1 or x0!=x1 or (e0 is None)!=(e1 is None):
            k=next((i for i,(a,b) in enumerate(zip(w0,w1)) if a!=b), min(len(w0),len(w1)))
            bad.append((hex(s),seed,k,len(w0),len(w1),e0,e1)); st["bad"]+=1; break
    else: st["ok"]+=1
print(st, n)
json.dump(bad,open(_out or patched+".difftest.json","w"))
for x in bad[:20]: print(x)
