import lief, json, bisect
from capstone import *
from capstone.arm64 import *
class Bin:
    def __init__(self, path, funcs=None):
        self.b = lief.parse(path); self.path=path
        self.segs=[]
        for s in self.b.segments:
            if s.virtual_size and s.name!="__PAGEZERO":
                self.segs.append((s.virtual_address, bytes(s.content), s.file_offset, s.name, s.virtual_size))
        self.md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); self.md.detail=True
        self.funcs = sorted(map(tuple,json.load(open(funcs)))) if funcs else []
        self._fs=[f[0] for f in self.funcs]
        self.noreturn=set()
        try: self._find_noreturn()
        except Exception: pass
    NORET={"___stack_chk_fail","_abort","___assert_rtn","_objc_exception_throw","_exit","__exit","___cxa_throw",
           "___cxa_rethrow","__Unwind_Resume","__ZSt9terminatev","_longjmp","_siglongjmp","_pthread_exit","_err","_errx",
           "__ZNKSt3__120__vector_base_commonILb1EE20__throw_length_errorEv",
           "__ZNKSt3__121__basic_string_commonILb1EE20__throw_length_errorEv"}
    def _find_noreturn(self):
        import os, re
        imp=os.environ.get("AD_IMPORTS")
        if not imp:
            # auto: <work>/<sample>_imports.txt next to the funcs list
            return
        names={int(l.split()[0]):l.split()[1] for l in open(imp) if l.strip()}
        st=[s for s in self.b.sections if s.name=="__stubs"][0]
        slot={}
        try:
            for bi in self.b.dyld_info.bindings:
                if bi.symbol: slot[bi.address]=bi.symbol.name
        except Exception: pass
        I=self.dis(st.virtual_address, st.virtual_address+st.size)
        for k,x in enumerate(I):
            nm=None
            if x.mnemonic=="mov" and x.op_str.startswith("x16, #"): nm=names.get(x.operands[1].imm)
            elif x.mnemonic=="adrp" and k+1<len(I) and I[k+1].mnemonic=="ldr":
                nm=slot.get(x.operands[1].imm+I[k+1].operands[1].mem.disp)
            if nm in self.NORET: self.noreturn.add(x.address)
    def read(self, va, n):
        for base,data,_,_,_ in self.segs:
            if base<=va<base+len(data): return data[va-base:va-base+n]
        raise KeyError(hex(va))
    def fileoff(self, va):
        for base,data,fo,_,_ in self.segs:
            if base<=va<base+len(data): return fo+va-base
    def func(self, va):
        i=bisect.bisect_right(self._fs, va)-1
        return self.funcs[i] if i>=0 and self.funcs[i][0]<=va<self.funcs[i][1] else None
    def dis(self, s, e):
        return list(self.md.disasm(self.read(s,e-s), s))
    def uc(self):
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
        mu=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        for base,data,_,n,vs in self.segs:
            s=base&~0xfff; e=(base+max(vs,len(data))+0xfff)&~0xfff; mu.mem_map(s,e-s); mu.mem_write(base,data)
        return mu
