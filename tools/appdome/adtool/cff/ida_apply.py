"""Apply Appdome libloader deobfuscation results to an IDA database.
Works headless (idalib) or from IDA GUI (File > Script file) with CONFIG path set below / env ADCFG.
config json: {"chunks":..., "imports":..., "pool_va":..., "pool_bin":..., "strings":[[calls.json, strings.json, decryptor_va, name]], "names":{va:name}}
"""
import json, os, struct
import ida_funcs, ida_bytes, ida_name, idc, ida_auto, idautils, ida_segment
CFG=os.environ.get("ADCFG") or globals().get("CONFIG")
cfg=json.load(open(CFG)); base=os.path.dirname(CFG)
P=lambda p: os.path.join(base,p)
log=[]
# 1) decrypted data pool
if cfg.get("pool_bin"):
    ida_bytes.patch_bytes(cfg["pool_va"], open(P(cfg["pool_bin"]),"rb").read()); log.append("pool patched")
# 2) cave segment code + attach as function tails
seg=ida_segment.get_segm_by_name("__CFF")
if seg:
    ida_segment.set_segm_class(seg,"CODE")
chunks=json.load(open(P(cfg["chunks"]))) if cfg.get("chunks") else []
ok=0
for s,e,owner in chunks:
    a=s
    while a<e:
        idc.create_insn(a); a+=4
# rebuild owner functions: remove spurious functions inside original bounds, recreate owner, attach caves
orig=dict(map(tuple,json.load(open(P(cfg["funcs"]))))) if cfg.get("funcs") else {}
owners=sorted(set(o for _,_,o in chunks))
bycave={}
for s,e,o in chunks: bycave.setdefault(o,[]).append((s,e))
for o in owners:
    end=orig.get(o)
    if end:
        for fs in list(idautils.Functions(o, end)):
            ida_funcs.del_func(fs)
    ida_funcs.del_func(o)
    for s,e in bycave.get(o,[]):
        f2=ida_funcs.get_func(s)
        if f2: ida_funcs.del_func(f2.start_ea)
for o in owners:
    ida_funcs.add_func(o)
    f=ida_funcs.get_func(o)
    if not f: continue
    for s,e in bycave.get(o,[]):
        if ida_funcs.append_func_tail(f,s,e): ok+=1
    # re-add so that flow from caves into the original body gets followed
    ida_funcs.reanalyze_function(f)
ida_auto.auto_wait()
# second pass: body blocks reached only via caves -> append as tails
added=0
for o in owners:
    f=ida_funcs.get_func(o); end=orig.get(o)
    if not f or not end: continue
    for fs in list(idautils.Functions(o+1, end)):
        g=ida_funcs.get_func(fs)
        if g and g.start_ea!=o:
            s_,e_=g.start_ea,g.end_ea; ida_funcs.del_func(fs)
            if ida_funcs.append_func_tail(f,s_,e_): added+=1
    ida_funcs.reanalyze_function(f)
ida_auto.auto_wait()
log.append("tails %d/%d, body-chunks %d"%(ok,len(chunks),added))
# 3) import stubs: "mov x16,#idx ; b tramp"
if cfg.get("imports"):
    names={int(l.split()[0]):l.split()[1] for l in open(P(cfg["imports"]))}
    st=ida_segment.get_segm_by_name("__stubs")
    n=0
    if st:
        a=st.start_ea
        while a<st.end_ea:
            w=ida_bytes.get_dword(a)
            if (w&0xffe0001f)==0xd2800010:
                idx=(w>>5)&0xffff; nm=names.get(idx)
                if nm:
                    f=ida_funcs.get_func(a)
                    if f and f.start_ea!=a: ida_funcs.del_func(f.start_ea)
                    ida_funcs.add_func(a, a+12 if ida_bytes.get_dword(a+4)>>24==0xf2 else a+8)
                    ida_name.set_name(a, nm.lstrip("_"), ida_name.SN_NOWARN|ida_name.SN_NOCHECK|ida_name.SN_FORCE); n+=1
                a+=4
            else: a+=4
    log.append("imports named %d"%n)
# 4) strings/selectors at call sites
for calls,strs,dva,label in cfg.get("strings",[]):
    S=json.load(open(P(strs),encoding="utf-8")); C=json.load(open(P(calls)))
    n=0
    for c in C:
        v=S.get(str(c["src"]))
        if v is None or v.startswith("<ERR"): continue
        idc.set_cmt(c["call"], '%s: "%s"'%(label,v[:200]), 0)
        idc.set_cmt(c["src"], 'enc %s: "%s"'%(label,v[:200]), 1); n+=1
    ida_name.set_name(int(dva,16) if isinstance(dva,str) else dva, "ad_%s_decrypt"%label, ida_name.SN_NOWARN)
    log.append("%s comments %d"%(label,n))
for va,nm in cfg.get("names",{}).items():
    ida_name.set_name(int(va,16), nm, ida_name.SN_NOWARN|ida_name.SN_FORCE)
ida_auto.auto_wait()
print("[ad-apply]", "; ".join(log))
