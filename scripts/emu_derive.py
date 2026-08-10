#!/usr/bin/env python3
"""Emulate the Appdome key-derivation leaf function sub_8ABA10 in libloader.

sub_8ABA10 has NO callees (leaf) -> pure arithmetic on embedded constants.
It returns a struct with two 24-byte key buffers (pointers ~ROR8(ptr, qword_BF0000)).
We map libloader, auto-map any other touched page as zero, run the function, and
dump X0 + the returned struct + scratch, to recover the key material statically.
"""
import struct, sys
from pathlib import Path
from unicorn import *
from unicorn.arm64_const import *

LIB = sys.argv[1] if len(sys.argv) > 1 else "oxide_1.13.1019_libloader/libloader"
FUNC = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x8ABA10

data = Path(LIB).read_bytes()
assert struct.unpack_from('<I', data, 0)[0] == 0xFEEDFACF, "need 64-bit Mach-O"
ncmds = struct.unpack_from('<I', data, 16)[0]
segs = []
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from('<II', data, off)
    if cmd == 0x19:  # LC_SEGMENT_64
        name = data[off+8:off+24].split(b'\x00')[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', data, off+24)
        segs.append((name, vmaddr, vmsize, data[fileoff:fileoff+filesize]))
    off += cmdsize

mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
PAGE = 0x1000
mapped = set()
def mapreg(base, size):
    base &= ~(PAGE-1)
    size = (size + (PAGE-1)) & ~(PAGE-1)
    for a in range(base, base+size, PAGE):
        if a not in mapped:
            mu.mem_map(a, PAGE, UC_PROT_ALL); mapped.add(a)

for name, vmaddr, vmsize, seg in segs:
    if vmsize == 0: continue
    mapreg(vmaddr, vmsize)
    if seg: mu.mem_write(vmaddr, seg)
    print(f"  seg {name:14s} @ {vmaddr:#010x} size={vmsize:#x}")

# stack
STACK = 0x7f000000
mapreg(STACK-0x200000, 0x200000)
mu.reg_write(UC_ARM64_REG_SP, STACK)
# scratch for struct-return (X8) and output pointers
SCRATCH = 0x60000000
mapreg(SCRATCH, 0x10000)
mu.reg_write(UC_ARM64_REG_X8, SCRATCH)

# auto-map any unmapped access as zero page (leaf touches various globals)
def on_unmapped(uc, access, address, size, value, ud):
    mapreg(address, size or 8)
    return True
mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, on_unmapped)

# return trampoline
RET = 0x50000000
mapreg(RET, PAGE)
mu.reg_write(UC_ARM64_REG_LR, RET)

count = [0]
def on_code(uc, addr, size, ud):
    count[0]+=1
    if count[0] > 3_000_000:
        uc.emu_stop()
mu.hook_add(UC_HOOK_CODE, on_code)

def run_once(bf_rot):
    # reset the touched globals region by re-writing __DATA from file? keep simple: set BF0000
    mu.mem_write(0xBF0000, struct.pack('<Q', bf_rot))
    mu.reg_write(UC_ARM64_REG_SP, STACK)
    mu.reg_write(UC_ARM64_REG_X8, SCRATCH)
    mu.reg_write(UC_ARM64_REG_LR, RET)
    for a in range(SCRATCH, SCRATCH+0x1000, 8):
        mu.mem_write(a, b'\0'*8)
    count[0] = 0
    try:
        mu.emu_start(FUNC, RET, count=3_000_000)
    except UcError as e:
        return None, f"{e}@{mu.reg_read(UC_ARM64_REG_PC):#x}"
    return mu.reg_read(UC_ARM64_REG_X0), None

print(f"[*] brute-forcing qword_BF0000 in [2..16] for sub_{FUNC:X}")
for rot in range(2, 17):
    x0, err = run_once(rot)
    tag = f"rot={rot:2d}"
    if err:
        print(f"  {tag}: stop {err}"); continue
    # dump candidate output
    try:
        st = bytes(mu.mem_read(x0, 48)) if 0x100000 < (x0 or 0) < 0xd00000 else b''
    except Exception:
        st = b''
    sc = bytes(mu.mem_read(SCRATCH, 48))
    print(f"  {tag}: X0={x0:#x} struct={st.hex()} scratch={sc[:16].hex()}")
bf0000 = struct.unpack('<Q', mu.mem_read(0xBF0000, 8))[0]
x0 = mu.reg_read(UC_ARM64_REG_X0)
print(f"  final X0={x0:#x} qword_BF0000={bf0000:#x}")

def dump(addr, n, tag):
    try:
        b = mu.mem_read(addr, n)
        print(f"  {tag} @{addr:#x}: {b.hex()}")
        return bytes(b)
    except Exception as e:
        print(f"  {tag} @{addr:#x}: <unreadable {e}>")
        return b""

def dec_ptr(p):
    # ~ROR8(p, k) inverse candidates
    return p
# dump the struct region and scratch
dump(x0, 64, "X0struct")
dump(SCRATCH, 64, "scratch")
# if X0 holds encrypted pointers, try to follow first two qwords
try:
    st = mu.mem_read(x0, 16)
    for i in range(2):
        p = struct.unpack_from('<Q', st, i*8)[0]
        print(f"  struct[{i}] raw ptr={p:#x}")
        for k in range(0,64,8):
            cand = (~(((p>>k)|(p<<(64-k)))&0xFFFFFFFFFFFFFFFF))&0xFFFFFFFFFFFFFFFF
            if 0x100000 < cand < 0xd00000:
                dump(cand, 24, f"  cand ptr ror{k}")
except Exception as e:
    print("follow err", e)
