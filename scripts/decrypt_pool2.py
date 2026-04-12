#!/usr/bin/env python3
"""
Appdome String Pool 2 Decryptor — Unicorn Engine ARM64
=======================================================
Decrypts the second encrypted string pool (B20xxx–B3Bxxx) by emulating
sub_215020 (the second AES decryption engine) against each source address.

Pool 1 (sub_2123CC) is handled by appdome_unicorn_decrypt.py.
Pool 2 (sub_215020) uses a different key derived from BDB590.

sub_215020 signature: bool sub_215020(__int64 dst, __int64 src, int flags)
  - Writes null-terminated decrypted string to dst (same as sub_2123CC)
  - Also performs Swift-based integrity validation after decryption

Prerequisites:
    pip install unicorn

Usage:
    python decrypt_pool2.py /path/to/libloader
    # Results → data/decrypted_strings_pool2.json
"""

import argparse
import json
import os
import struct
import sys
from pathlib import Path

try:
    from unicorn import *
    from unicorn.arm64_const import *
except ImportError:
    sys.exit("[!] unicorn-engine not installed.  Run: pip install unicorn")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BINARY_PATH       = "/Users/leeksov/Desktop/Il2CppDumper/oxide/libloader"
DECRYPT_FUNC      = 0x215020       # sub_215020 — pool-2 string decryption engine
IMPORT_RESOLVER   = 0x8A8BEC       # appdome_import_resolver_aes_decrypt_dlsym

SLOT_MALLOC       = 0x16E          # malloc-like slot

# Standard Mach-O stubs range — ADRP+LDR+BR X16, bypass the Appdome resolver.
STUBS_START       = 0x8CF718
STUBS_END         = 0x8D2F50

# Functions to skip (return X0=0 immediately):
#   sub_26A5C4 / sub_26A82C / sub_26AD60 — Foundation-dependent callees of
#     sub_26AAB0 (key-schedule init); call Swift Calendar/URL/CocoaSet.
#   sub_21FFB8 @ 0x21FFB8 — Swift hash-set lookup (result-cache).
#     Always returning 0 ("not found") forces the full decrypt path.
#   sub_2200CC @ 0x2200CC — Swift hash-set insert; skip to avoid crash.
SKIP_FUNCS        = frozenset({0x26A5C4, 0x26A82C, 0x26AD60, 0x21FFB8, 0x2200CC})

# Globals zeroed before each call: DYLD chained-fixup 0xFF…FF sentinels and
# qword_C04380 (hash-set cache pointer) — must be reset per call so the CFF
# runs the "first-time init" path every time.
ZERO_GLOBALS      = [0xC04380, 0xB50538, 0xB50558]

# Pool 2 source address range
SRC_RANGE_START   = 0xB20000
SRC_RANGE_END     = 0xB40000

# Memory layout
STACK_BASE        = 0x0D000000
STACK_SIZE        = 0x00200000     # 2 MB
HEAP_BASE         = 0x0F000000
HEAP_SIZE         = 0x00400000     # 4 MB
FAKE_OBJ          = HEAP_BASE + HEAP_SIZE - 0x1000   # stable non-null fake ptr
OUTBUF_ADDR       = 0x10000000     # per-call output buffer
OUTBUF_SIZE       = 0x00001000     # 4 KB
MAGIC_RETURN      = 0x12345678     # sentinel LR — triggers emu_stop

PAGE_SIZE         = 0x1000

# ---------------------------------------------------------------------------
# Mach-O parser
# ---------------------------------------------------------------------------

def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def parse_macho(path: str):
    with open(path, "rb") as f:
        raw = f.read()

    magic = struct.unpack_from("<I", raw, 0)[0]
    assert magic == 0xFEEDFACF, f"Not a 64-bit Mach-O (magic=0x{magic:08X})"

    ncmds = struct.unpack_from("<I", raw, 16)[0]
    segments = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", raw, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = raw[off + 8: off + 24].rstrip(b"\x00").decode("utf-8", errors="replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", raw, off + 24)
            if filesize > 0:
                seg_data = raw[fileoff: fileoff + filesize]
            else:
                seg_data = b"\x00" * vmsize
            segments.append((segname, vmaddr, vmsize, seg_data))
        off += cmdsize

    return segments


# ---------------------------------------------------------------------------
# Unicorn memory mapping
# ---------------------------------------------------------------------------

def map_binary(mu: Uc, segments):
    regions: list[tuple[int, int]] = []
    for _, va, vsz, _ in segments:
        pa = va & ~(PAGE_SIZE - 1)
        pe = align_up(va + vsz, PAGE_SIZE)
        if vsz > 0:
            regions.append((pa, pe))

    regions.sort()
    merged: list[tuple[int, int]] = []
    for pa, pe in regions:
        if merged and pa <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], pe))
        else:
            merged.append((pa, pe))

    for pa, pe in merged:
        mu.mem_map(pa, pe - pa, UC_PROT_ALL)

    for _, va, vsz, data in segments:
        if len(data) > 0:
            mu.mem_write(va, data[:vsz])


# ---------------------------------------------------------------------------
# Heap allocator
# ---------------------------------------------------------------------------

class BumpAllocator:
    def __init__(self, mu: Uc, base: int, size: int):
        self.mu   = mu
        self.base = base
        self.size = size
        self.ptr  = base
        mu.mem_map(base, size, UC_PROT_ALL)
        mu.mem_write(base, b"\x00" * size)

    def alloc(self, size: int) -> int:
        if size <= 0:
            size = 64
        ptr = self.ptr
        self.ptr = align_up(self.ptr + size, 16)
        if self.ptr > self.base + self.size:
            raise MemoryError(f"Heap overflow: ptr=0x{self.ptr:X}")
        self.mu.mem_write(ptr, b"\x00" * size)
        return ptr

    def reset(self):
        self.ptr = self.base


# ---------------------------------------------------------------------------
# Emulator
# ---------------------------------------------------------------------------

class Pool2Decryptor:

    def __init__(self, binary_path: str):
        self.binary_path = binary_path
        self.segments = parse_macho(binary_path)
        self._call_count  = 0
        self._error_count = 0
        self._skip_count  = 0
        self._stub_count  = 0

        self.mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

        map_binary(self.mu, self.segments)

        self.mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
        self.mu.mem_write(STACK_BASE, b"\x00" * STACK_SIZE)

        self.mu.mem_map(OUTBUF_ADDR, OUTBUF_SIZE, UC_PROT_ALL)

        magic_page = MAGIC_RETURN & ~(PAGE_SIZE - 1)
        self.mu.mem_map(magic_page, PAGE_SIZE, UC_PROT_ALL)

        self.heap = BumpAllocator(self.mu, HEAP_BASE, HEAP_SIZE)

        # Zero DYLD chained-fixup sentinels once at init
        for addr in ZERO_GLOBALS:
            self.mu.mem_write(addr, b"\x00" * 8)

        self.mu.hook_add(UC_HOOK_CODE, self._on_code)
        self.mu.hook_add(UC_HOOK_MEM_INVALID, self._on_invalid_mem)

        self._stopped    = False
        self._last_error: str | None = None

    def _on_code(self, mu: Uc, address: int, size: int, user_data):
        # Sentinel: clean function return
        if address == MAGIC_RETURN:
            self._stopped = True
            mu.emu_stop()
            return

        # Layer 1: skip Foundation-dependent and hash-set cache functions
        if address in SKIP_FUNCS:
            lr = mu.reg_read(UC_ARM64_REG_LR)
            mu.reg_write(UC_ARM64_REG_X0, 0)
            mu.reg_write(UC_ARM64_REG_PC, lr)
            self._skip_count += 1
            return

        # Layer 2: intercept standard Mach-O stub sled (ADRP+LDR+BR X16)
        # GOT entries are 0xFF…FF (DYLD unresolved) in static binary.
        # Allocate if X0 looks like a size; otherwise return stable fake ptr.
        if STUBS_START <= address <= STUBS_END:
            lr = mu.reg_read(UC_ARM64_REG_LR)
            x0 = mu.reg_read(UC_ARM64_REG_X0)
            if 1 <= x0 <= 65536:
                try:
                    ptr = self.heap.alloc(x0)
                except MemoryError:
                    ptr = FAKE_OBJ
                mu.reg_write(UC_ARM64_REG_X0, ptr)
            else:
                mu.reg_write(UC_ARM64_REG_X0, FAKE_OBJ)
            mu.reg_write(UC_ARM64_REG_PC, lr)
            self._stub_count += 1
            return

        # Layer 3: Appdome encrypted-import resolver
        if address == IMPORT_RESOLVER:
            slot = mu.reg_read(UC_ARM64_REG_X16)
            lr   = mu.reg_read(UC_ARM64_REG_LR)
            x0   = mu.reg_read(UC_ARM64_REG_X0)
            self._call_count += 1
            if slot == SLOT_MALLOC:
                try:
                    ptr = self.heap.alloc(max(x0, 16))
                except MemoryError:
                    ptr = FAKE_OBJ
                mu.reg_write(UC_ARM64_REG_X0, ptr)
            else:
                mu.reg_write(UC_ARM64_REG_X0, FAKE_OBJ)
            mu.reg_write(UC_ARM64_REG_PC, lr)

    def _on_invalid_mem(self, mu: Uc, access: int, address: int, size: int,
                        value: int, user_data) -> bool:
        pc = mu.reg_read(UC_ARM64_REG_PC)
        lr = mu.reg_read(UC_ARM64_REG_LR)
        self._last_error = f"mem fault @ 0x{address:X}  PC=0x{pc:X}  LR=0x{lr:X}"
        self._error_count += 1
        mu.emu_stop()
        return True

    def decrypt(self, src_addr: int) -> str | None:
        self._stopped    = False
        self._last_error = None
        self._skip_count = 0
        self._stub_count = 0
        self.heap.reset()

        # Re-zero cache pointer and fixup sentinels before each call.
        # qword_C04380 holds the result-cache hash set from the previous call;
        # zeroing it forces the CFF to run the "first-time init" path so that
        # sub_21FFB8 sees an empty hash set and returns 0 cleanly.
        for addr in ZERO_GLOBALS:
            self.mu.mem_write(addr, b"\x00" * 8)

        self.mu.mem_write(OUTBUF_ADDR, b"\x00" * OUTBUF_SIZE)

        sp = STACK_BASE + STACK_SIZE - 0x200
        self.mu.reg_write(UC_ARM64_REG_SP, sp)

        for reg in (UC_ARM64_REG_X19, UC_ARM64_REG_X20, UC_ARM64_REG_X21,
                    UC_ARM64_REG_X22, UC_ARM64_REG_X23, UC_ARM64_REG_X24,
                    UC_ARM64_REG_X25, UC_ARM64_REG_X26, UC_ARM64_REG_X27,
                    UC_ARM64_REG_X28, UC_ARM64_REG_X29):
            self.mu.reg_write(reg, 0)

        self.mu.reg_write(UC_ARM64_REG_X0, OUTBUF_ADDR)
        self.mu.reg_write(UC_ARM64_REG_X1, src_addr)
        self.mu.reg_write(UC_ARM64_REG_X2, 0)
        self.mu.reg_write(UC_ARM64_REG_LR, MAGIC_RETURN)

        try:
            self.mu.emu_start(
                DECRYPT_FUNC,
                MAGIC_RETURN,
                timeout=5_000_000,
                count=0,
            )
        except UcError:
            pass

        raw = bytes(self.mu.mem_read(OUTBUF_ADDR, OUTBUF_SIZE))
        null = raw.find(b"\x00")
        if null > 0:
            text = raw[:null].decode("utf-8", errors="replace")
            if all(0x20 <= ord(c) < 0x80 or c in "\t\n\r" for c in text):
                return text
        return None


# ---------------------------------------------------------------------------
# Scanner — finds all BL sub_215020 call sites
# ---------------------------------------------------------------------------

def _scan_for_sources(binary_path: str) -> list[int]:
    """Scan __text for ADRP X1 + ADD X1, X1, #imm12 + BL 0x215020 pattern."""
    DECRYPT_VA = DECRYPT_FUNC

    with open(binary_path, "rb") as f:
        raw = f.read()

    ncmds = struct.unpack_from("<I", raw, 16)[0]
    off = 32
    va_to_file: list[tuple[int, int, int]] = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", raw, off)
        if cmd == 0x19:
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", raw, off + 24)
            if filesize > 0:
                va_to_file.append((vmaddr, fileoff, filesize))
        off += cmdsize

    def va_to_off(va):
        for vmaddr, fileoff, filesize in va_to_file:
            if vmaddr <= va < vmaddr + filesize:
                return fileoff + (va - vmaddr)
        return None

    def off_to_va(file_off):
        for vmaddr, fileoff, filesize in va_to_file:
            if fileoff <= file_off < fileoff + filesize:
                return vmaddr + (file_off - fileoff)
        return None

    seen: set[int] = set()
    file_len = len(raw)
    text_start = va_to_off(0x4000) or 32

    i = text_start
    while i < file_len - 15:
        word = struct.unpack_from("<I", raw, i)[0]
        if (word >> 26) == 0x25:  # BL
            imm26 = word & 0x3FFFFFF
            if imm26 & (1 << 25):
                imm26 |= ~0x3FFFFFF
            bl_va = off_to_va(i)
            if bl_va is not None:
                target = bl_va + imm26 * 4
                if target == DECRYPT_VA:
                    src_addr = None
                    for back in range(1, 7):
                        j = i - back * 4
                        if j < 0:
                            break
                        pw = struct.unpack_from("<I", raw, j)[0]
                        # ADD X1, X1, #imm12
                        if (pw & 0xFF8003FF) == 0x91000021:
                            imm12 = (pw >> 10) & 0xFFF
                            adrp_j = j - 4
                            if adrp_j >= 0:
                                aw = struct.unpack_from("<I", raw, adrp_j)[0]
                                if (aw & 0x9F00001F) == 0x90000001:  # ADRP X1
                                    immhi = (aw >> 5) & 0x7FFFF
                                    immlo = (aw >> 29) & 3
                                    imm21 = (immhi << 2) | immlo
                                    if imm21 & (1 << 20):
                                        imm21 |= ~0x1FFFFF
                                    adrp_va = off_to_va(adrp_j)
                                    if adrp_va is not None:
                                        page = (adrp_va & ~0xFFF) + imm21 * 0x1000
                                        src_addr = page + imm12
                                        break
                    if src_addr and SRC_RANGE_START <= src_addr < SRC_RANGE_END:
                        seen.add(src_addr)
        i += 4

    return sorted(seen)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Appdome pool-2 string decryptor (Unicorn)")
    ap.add_argument("binary", nargs="?", default=BINARY_PATH)
    ap.add_argument("--out", default=None)
    ap.add_argument("--addrs", default=None,
                    help="Comma-separated hex addresses to decrypt (skip scan)")
    args = ap.parse_args()

    binary = args.binary
    if not os.path.exists(binary):
        sys.exit(f"[!] Binary not found: {binary}")

    script_dir = Path(__file__).resolve().parent
    data_dir   = script_dir.parent / "data"
    data_dir.mkdir(exist_ok=True)
    out_path   = Path(args.out) if args.out else data_dir / "decrypted_strings_pool2.json"

    if args.addrs:
        src_addrs = [int(a.strip(), 16) for a in args.addrs.split(",")]
        print(f"[*] Using {len(src_addrs)} manually provided addresses")
    else:
        print(f"[*] Scanning {binary} for BL sub_215020 call sites...")
        src_addrs = _scan_for_sources(binary)
        print(f"[*] Found {len(src_addrs)} unique source addresses")

    if not src_addrs:
        sys.exit("[!] No source addresses found.")

    print(f"[*] Setting up Unicorn ARM64 emulator for sub_215020...")
    dec = Pool2Decryptor(binary)

    results = []
    failed  = []

    for i, src in enumerate(sorted(set(src_addrs))):
        if i % 50 == 0:
            print(f"  [{i:4d}/{len(src_addrs)}] decrypting 0x{src:X}...")

        text = dec.decrypt(src)
        if text:
            results.append({"src_addr": hex(src), "decrypted": text})
        else:
            failed.append(hex(src))

    print(f"\n[+] Decrypted {len(results)}/{len(src_addrs)} strings")
    print(f"[!] Failed:   {len(failed)}")
    print(f"[*] Appdome resolver calls:    {dec._call_count}")
    print(f"[*] Standard stub intercepts:  {dec._stub_count}")
    print(f"[*] Foundation skip intercepts:{dec._skip_count}")
    print(f"[*] Mem fault events:          {dec._error_count}")

    if results:
        print("\n--- Sample decrypted strings ---")
        for r in results[:20]:
            print(f"  0x{int(r['src_addr'], 16):08X} → {r['decrypted']!r}")
        if len(results) > 20:
            print(f"  ... and {len(results) - 20} more")

    output = {
        "summary": {
            "total_sources":              len(src_addrs),
            "decrypted":                  len(results),
            "failed":                     len(failed),
            "appdome_resolver_calls":     dec._call_count,
            "std_stub_intercepts":        dec._stub_count,
            "foundation_skip_intercepts": dec._skip_count,
            "error_count":                dec._error_count,
        },
        "strings": results,
        "failed_addrs": failed,
    }
    with open(out_path, "w") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)
    print(f"\n[+] Results written to {out_path}")


if __name__ == "__main__":
    main()
