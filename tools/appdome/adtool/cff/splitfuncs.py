"""Split IDA function ranges that actually contain several functions.
A cut is placed before a prologue (`pacibsp` / `sub sp,sp,#N` / `stp ..,[sp,#-N]!`) that follows an
unconditional terminator (ret, b, br, or a call to a noreturn import), provided that no branch crosses
the cut in either direction (so the pieces are independent control-flow graphs)."""
from capstone.arm64 import ARM64_OP_IMM
def is_prologue(x):
    m=x.mnemonic; o=x.op_str
    if m=="pacibsp": return True
    if m=="sub" and o.startswith("sp, sp, #"): return True
    if m=="stp" and "[sp, #-" in o and o.endswith("]!"): return True
    return False
def term(b,x):
    m=x.mnemonic
    if m in ("ret","retab","retaa","br","braa","brab","braaz","brabz"): return True
    if m=="b": return True
    if m=="bl" and x.operands[0].type==ARM64_OP_IMM and x.operands[0].imm in b.noreturn: return True
    return False
def split(b, fl):
    out=[]
    for s,e in fl:
        try: I=b.dis(s,e)
        except Exception: out.append((s,e)); continue
        tg=[]
        for x in I:
            m=x.mnemonic
            if (m=="b" or m.startswith("b.") or m in ("cbz","cbnz","tbz","tbnz")) and x.operands[-1].type==ARM64_OP_IMM:
                tg.append((x.address,x.operands[-1].imm))
        cuts=[]
        for k,x in enumerate(I[:-1]):
            if not term(b,x): continue
            q=k+1
            while q<len(I) and I[q].mnemonic=="nop": q+=1
            if q<len(I) and is_prologue(I[q]): cuts.append(I[q].address)
        bounds=[s]
        for c in cuts:
            lo=bounds[-1]
            if c-lo<8: continue
            # no branch may cross c within [s,e)
            if any((a<c)!=(t<c) and s<=t<e for a,t in tg): continue
            bounds.append(c)
        bounds.append(e)
        out+= [(bounds[i],bounds[i+1]) for i in range(len(bounds)-1)]
    return out
if __name__=="__main__":
    import sys,json,os; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
    from adlib import Bin
    b=Bin(sys.argv[1],sys.argv[2]); fl=json.load(open(sys.argv[2]))
    o=split(b,fl); print(len(fl),len(o))
    if len(sys.argv)>3: json.dump(o,open(sys.argv[3],"w"))
