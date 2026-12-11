import sys, json, time, collections; sys.path.insert(0,__import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import cff
from adlib import Bin
binp, funcs, outp = sys.argv[1:4]
excl=set()
if len(sys.argv)>4:
    for f in sys.argv[4:]: excl|={int(x[0],16) for x in json.load(open(f))}
fl=json.load(open(funcs))
t=time.time()
b=Bin(binp, funcs)
import os
if os.environ.get("AD_SPLIT","1")!="0":
    import splitfuncs
    fl=splitfuncs.split(b, fl)
json.dump(fl, open(outp+".funcs.json","w"))
import lief
lb=lief.parse(binp)
end=max(sg.virtual_address+sg.virtual_size for sg in lb.segments if sg.name!="__LINKEDIT")
cff.Func.cave_alloc=cff.Cave((end+0xfff)&~0xfff)
allp=[]; st=collections.Counter(); rep={}; fails={}
for s,e in fl:
    if e-s<64 or s in excl: continue
    try:
        F=cff.Func(b,s,e)
        if not F.analyze(): continue
        p,f=F.plan()
    except Exception as ex:
        st["exc"]+=1; rep[hex(s)]=("exc",str(ex)[:80]); continue
    st["funcs"]+=1; st["sites"]+=len(p); st["fail"]+=len(f)
    if p: st["funcs_patched"]+=1
    rep[hex(s)]=(len(p),len(f))
    if f: fails[hex(s)]=[(hex(a),str(r)) for a,r in f]
    allp+=p
st["cave"]=len(cff.Func.cave_alloc.buf)
cff.apply(binp, allp, outp)
json.dump(cff.Func.cave_alloc.chunks, open(outp+".chunks.json","w"))
json.dump(rep, open(outp+".report.json","w"))
json.dump(fails, open(outp+".fails.json","w"))
print(st, "%.1fs"%(time.time()-t))
