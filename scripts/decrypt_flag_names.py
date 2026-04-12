#!/usr/bin/env python3
"""
Decrypt detection flag names from sub_358670.

The 14 flag names are inline-AES encrypted in sub_358670.
They live in the B2E4xx-B2E5AB gap (not covered by the main 588-string scan).
sub_2123CC can decrypt them since they use the same T-tables/key.

Strategy: scan every 16-byte boundary in 0xB2E400..0xB2E5AB,
call sub_2123CC on each, keep ASCII results.
"""

import sys
import os
import json
import struct
from pathlib import Path

try:
    from unicorn import *
    from unicorn.arm64_const import *
except ImportError:
    sys.exit("[!] pip install unicorn")

BINARY_PATH     = "/Users/leeksov/Desktop/Il2CppDumper/oxide/libloader"
DECRYPT_FUNC    = 0x2123CC
IMPORT_RESOLVER = 0x8A8BEC
SLOT_MALLOC     = 0x16E

STACK_BASE  = 0x0D000000
STACK_SIZE  = 0x00200000
HEAP_BASE   = 0x0F000000
HEAP_SIZE   = 0x00400000
OUTBUF_ADDR = 0x10000000
OUTBUF_SIZE = 0x00001000
MAGIC_RETURN = 0x12345678
PAGE_SIZE   = 0x1000

# Also try the exact address found in disasm
KNOWN_FLAG_ADDR = 0xB2E4A4

def align_up(v, a):
    return (v + a - 1) & ~(a - 1)

def parse_macho(path):
    with open(path, "rb") as f:
        raw = f.read()
    magic = struct.unpack_from("<I", raw, 0)[0]
    assert magic == 0xFEEDFACF
    ncmds = struct.unpack_from("<I", raw, 16)[0]
    segments = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", raw, off)
        if cmd == 0x19:
            segname = raw[off+8:off+24].rstrip(b"\x00").decode("utf-8", errors="replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", raw, off+24)
            if filesize > 0:
                seg_data = raw[fileoff:fileoff+filesize]
            else:
                seg_data = b"\x00" * vmsize
            segments.append((segname, vmaddr, vmsize, seg_data))
        off += cmdsize
    return segments

def map_binary(mu, segments):
    regions = []
    for _, va, vsz, _ in segments:
        if vsz > 0:
            pa = va & ~(PAGE_SIZE-1)
            pe = align_up(va+vsz, PAGE_SIZE)
            regions.append((pa, pe))
    regions.sort()
    merged = []
    for pa, pe in regions:
        if merged and pa <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], pe))
        else:
            merged.append([pa, pe])
    for pa, pe in merged:
        mu.mem_map(pa, pe-pa, UC_PROT_ALL)
    for _, va, vsz, data in segments:
        if len(data) > 0:
            mu.mem_write(va, data[:vsz])

class BumpAllocator:
    def __init__(self, mu, base, size):
        self.mu, self.base, self.size, self.ptr = mu, base, size, base
        mu.mem_map(base, size, UC_PROT_ALL)
        mu.mem_write(base, b"\x00"*size)
    def alloc(self, size):
        if size <= 0: size = 64
        ptr = self.ptr
        self.ptr = align_up(self.ptr+size, 16)
        self.mu.mem_write(ptr, b"\x00"*size)
        return ptr
    def reset(self):
        self.ptr = self.base

class Decryptor:
    def __init__(self, binary_path):
        self.mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        segs = parse_macho(binary_path)
        map_binary(self.mu, segs)
        self.mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
        self.mu.mem_write(STACK_BASE, b"\x00"*STACK_SIZE)
        self.mu.mem_map(OUTBUF_ADDR, OUTBUF_SIZE, UC_PROT_ALL)
        magic_page = MAGIC_RETURN & ~(PAGE_SIZE-1)
        self.mu.mem_map(magic_page, PAGE_SIZE, UC_PROT_ALL)
        self.heap = BumpAllocator(self.mu, HEAP_BASE, HEAP_SIZE)
        self.mu.hook_add(UC_HOOK_CODE, self._on_code)
        self.mu.hook_add(UC_HOOK_MEM_INVALID, self._on_mem)
        self._stopped = False
        self._err = None

    def _on_code(self, mu, addr, size, _):
        if addr == MAGIC_RETURN:
            self._stopped = True
            mu.emu_stop()
        elif addr == IMPORT_RESOLVER:
            slot = mu.reg_read(UC_ARM64_REG_X16)
            lr   = mu.reg_read(UC_ARM64_REG_LR)
            x0   = mu.reg_read(UC_ARM64_REG_X0)
            if slot == SLOT_MALLOC:
                ptr = self.heap.alloc(max(x0, 16))
                mu.reg_write(UC_ARM64_REG_X0, ptr)
            else:
                mu.reg_write(UC_ARM64_REG_X0, 0)
            mu.reg_write(UC_ARM64_REG_PC, lr)

    def _on_mem(self, mu, access, addr, size, val, _):
        pc = mu.reg_read(UC_ARM64_REG_PC)
        self._err = f"mem fault @ 0x{addr:X} PC=0x{pc:X}"
        mu.emu_stop()
        return True

    def decrypt(self, src):
        self._stopped = False
        self._err = None
        self.heap.reset()
        self.mu.mem_write(OUTBUF_ADDR, b"\x00"*OUTBUF_SIZE)
        sp = STACK_BASE + STACK_SIZE - 0x200
        self.mu.reg_write(UC_ARM64_REG_SP, sp)
        for reg in (UC_ARM64_REG_X19, UC_ARM64_REG_X20, UC_ARM64_REG_X21,
                    UC_ARM64_REG_X22, UC_ARM64_REG_X23, UC_ARM64_REG_X24,
                    UC_ARM64_REG_X25, UC_ARM64_REG_X26, UC_ARM64_REG_X27,
                    UC_ARM64_REG_X28, UC_ARM64_REG_X29):
            self.mu.reg_write(reg, 0)
        self.mu.reg_write(UC_ARM64_REG_X0, OUTBUF_ADDR)
        self.mu.reg_write(UC_ARM64_REG_X1, src)
        self.mu.reg_write(UC_ARM64_REG_X2, 0)
        self.mu.reg_write(UC_ARM64_REG_LR, MAGIC_RETURN)
        try:
            self.mu.emu_start(DECRYPT_FUNC, MAGIC_RETURN, timeout=2_000_000, count=0)
        except UcError:
            pass
        if self._err:
            return None
        raw = bytes(self.mu.mem_read(OUTBUF_ADDR, OUTBUF_SIZE))
        null = raw.find(b"\x00")
        if null > 0:
            s = raw[:null].decode("utf-8", errors="replace")
            return s
        return None

def main():
    print(f"[*] Loading binary...")
    dec = Decryptor(BINARY_PATH)

    results = {}

    # Scan B2E4A4 (flag 0 known addr) and surrounding 16-byte-aligned addresses
    # Gap in JSON: 0xB2E400 to 0xB2E5AB
    scan_start = 0xB2E400
    scan_end   = 0xB2E5C0

    print(f"[*] Scanning 0x{scan_start:X}..0x{scan_end:X} for flag names...")
    for addr in range(scan_start, scan_end, 16):
        s = dec.decrypt(addr)
        if s and len(s) >= 2 and s.isprintable():
            results[hex(addr)] = s
            print(f"  0x{addr:X} → {s!r}")

    # Also try the specific known address (may not be 16-byte aligned)
    for addr in [KNOWN_FLAG_ADDR]:
        if hex(addr) not in results:
            s = dec.decrypt(addr)
            if s:
                results[hex(addr)] = s
                print(f"  0x{addr:X} → {s!r} [specific]")

    print(f"\n[+] Found {len(results)} strings in flag name region")

    # Save
    out = Path(__file__).parent.parent / "data" / "flag_names.json"
    with open(out, "w") as f:
        json.dump({"flag_region": results}, f, indent=2, ensure_ascii=False)
    print(f"[+] Written to {out}")

if __name__ == "__main__":
    main()
