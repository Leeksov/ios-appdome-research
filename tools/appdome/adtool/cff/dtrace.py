"""usage: dtrace.py <func_va> <seed> <ctx_lines> <baseline.bin> <patched.bin> <funcs.json>  -- first divergence trace"""
import sys, json, random; sys.path.insert(0,__import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from adlib import Bin
from unicorn import *; from unicorn.arm64_const import *
HEAP=0x40000000; RET=0x60000000
import os
_pv=os.environ.get('AD_POOL_VA'); _pf=os.environ.get('AD_POOL_BIN')
data1=(int(_pv,16),open(_pf,'rb').read()) if _pv and _pf else (0,b'')
CAVE=int(os.environ.get('CAVE','0x6d0000'),16)
def mk(b):
    mu=b.uc(); mu.mem_map(0x7f000000-0x200000,0x200000); mu.mem_map(HEAP,0x400000); mu.mem_map(RET,0x1000); (mu.mem_write(*data1) if data1[1] else None)
    cnt=[0]
    def fault(uc,acc,addr,size,v,u):
        cnt[0]+=1
        if cnt[0]>64: return False
        try: uc.mem_map(addr&~0xfff,0x1000); return True
        except UcError: return False
    mu.hook_add(UC_HOOK_MEM_UNMAPPED, fault); return mu
def run(b,s,e,seed):
    mu=mk(b); rnd=random.Random(seed)
    mu.mem_write(HEAP, bytes(rnd.getrandbits(8) for _ in range(0x2000)))
    for r in range(8): mu.reg_write(UC_ARM64_REG_X0+r, rnd.choice([0,1,HEAP+rnd.randrange(0,0x1000,8),rnd.randrange(2,0x400),0x1230000000+rnd.getrandbits(24)]))
    mu.reg_write(UC_ARM64_REG_SP,0x7f000000-0x1000); mu.reg_write(UC_ARM64_REG_LR,RET); mu.reg_write(UC_ARM64_REG_X29,0)
    T=[]; calls=[0]; jump=[None]
    def code(uc,a,sz,u):
        if not (s<=a<e or a>=CAVE or a==RET):
            calls[0]+=1; T.append(("CALL",a)); uc.reg_write(UC_ARM64_REG_X0, calls[0]*7); jump[0]=uc.reg_read(UC_ARM64_REG_LR); uc.emu_stop(); return
        T.append(a)
    def wr(uc,acc,a,sz,v,u):
        if not 0x7f000000-0x200000<=a<0x7f000000: T.append(("W",a,v&((1<<(8*sz))-1)))
    mu.hook_add(UC_HOOK_CODE,code); mu.hook_add(UC_HOOK_MEM_WRITE,wr)
    pc=s
    for _ in range(8):
        jump[0]=None
        try: mu.emu_start(pc,RET,count=30000)
        except UcError as ex: T.append(("ERR",str(ex))); break
        if jump[0] is None: break
        pc=jump[0]
    return T
if __name__=="__main__":
    s=int(sys.argv[1],16); seed=int(sys.argv[2]); N=int(sys.argv[3]) if len(sys.argv)>3 else 40
    fl=json.load(open(sys.argv[6])); e=[f[1] for f in fl if f[0]==s][0]
    b0=Bin(sys.argv[4]); b1=Bin(sys.argv[5])
    T0=run(b0,s,e,seed); T1=run(b1,s,e,seed)
    E0=[x for x in T0 if isinstance(x,tuple)]; E1=[x for x in T1 if isinstance(x,tuple)]
    k=next((i for i,(x,y) in enumerate(zip(E0,E1)) if x!=y), min(len(E0),len(E1)))
    print("first event diff #%d"%k, E0[k] if k<len(E0) else None, E1[k] if k<len(E1) else None)
    def show(b,T,ev):
        n=-1
        for i,x in enumerate(T):
            if isinstance(x,tuple): n+=1
            if n==ev: idx=i; break
        else: idx=len(T)
        for x in T[max(0,idx-N):idx+1]:
            if isinstance(x,tuple): print("    ",x if x[0]!="W" else ("W",hex(x[1]),hex(x[2])))
            else:
                ins=next(b.md.disasm(b.read(x,4),x),None); print("  %x %s"%(x, ins and ins.mnemonic+" "+ins.op_str))
    print("== orig"); show(b0,T0,k); print("== patched"); show(b1,T1,k)
