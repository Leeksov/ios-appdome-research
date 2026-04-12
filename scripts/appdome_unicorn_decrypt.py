#!/usr/bin/env python3
"""
Appdome Encrypted String Decryptor - Unicorn Engine ARM64
=========================================================
Emulates sub_2123CC against all 588 encrypted source addresses to recover
the plaintext detection strings (jailbreak paths, dylib names, env vars, etc.).

Prerequisites:
    pip install unicorn

Usage:
    # Step 1: Dump encrypted string addresses from IDA (run ida_dump_encrypted_strings.py)
    #         → produces /tmp/appdome_strings_dump.json

    # Step 2: Run this script
    python appdome_unicorn_decrypt.py /path/to/libloader [--json /tmp/appdome_strings_dump.json]

    # Step 3: Results written to appdome-analysis/data/decrypted_strings.json

Technical details:
    - Binary:           /Users/leeksov/Desktop/Il2CppDumper/oxide/libloader
    - Image base:       0x0 (IDA shows real file VAs)
    - Decrypt fn:       sub_2123CC @ 0x2123CC  (size 11348 bytes)
    - AES T-tables:     0xBD934C / 0xBD974C / 0xBD9B4C / 0xBD9F4C  (in __data)
    - Import resolver:  appdome_import_resolver_aes_decrypt_dlsym @ 0x8A8BEC
    - Slot 0x16E:       malloc-like allocator (hooked → heap alloc)
    - All other slots:  hooked → return 0 (not needed for decryption)
    - Stack:            0x0D000000 (2 MB)
    - Heap:             0x0F000000 (4 MB)
    - Output buffer:    0x10000000 (per-call scratch)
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
DECRYPT_FUNC      = 0x2123CC       # sub_2123CC — string decryption engine
IMPORT_RESOLVER   = 0x8A8BEC       # appdome_import_resolver_aes_decrypt_dlsym
STUBS_START       = 0x8CF718       # __stubs segment start
STUBS_END         = 0x8D2F50       # __stub_helper segment end

SLOT_MALLOC       = 0x16E          # Slot that behaves like malloc(size) → ptr

# Additional memory layout (above the binary's 0xC2DDD8 max_ea)
STACK_BASE        = 0x0D000000
STACK_SIZE        = 0x00200000     # 2 MB
HEAP_BASE         = 0x0F000000
HEAP_SIZE         = 0x00400000     # 4 MB
OUTBUF_ADDR       = 0x10000000     # per-call output buffer
OUTBUF_SIZE       = 0x00001000     # 4 KB (more than enough for any string)
MAGIC_RETURN      = 0x12345678     # sentinel LR value — triggers emu_stop

PAGE_SIZE         = 0x1000

# ---------------------------------------------------------------------------
# Mach-O parser
# ---------------------------------------------------------------------------

def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def parse_macho(path: str):
    """Return list of (name, vmaddr, vmsize, data) for every LC_SEGMENT_64."""
    with open(path, "rb") as f:
        raw = f.read()

    magic = struct.unpack_from("<I", raw, 0)[0]
    assert magic == 0xFEEDFACF, f"Not a 64-bit Mach-O (magic=0x{magic:08X})"

    # mach_header_64: magic cputype cpusubtype filetype ncmds sizeofcmds flags reserved
    ncmds = struct.unpack_from("<I", raw, 16)[0]

    segments = []
    off = 32  # sizeof(mach_header_64)
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", raw, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            # segname(16) vmaddr vmsize fileoff filesize maxprot initprot nsects flags
            segname = raw[off + 8: off + 24].rstrip(b"\x00").decode("utf-8", errors="replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", raw, off + 24)
            if filesize > 0:
                seg_data = raw[fileoff: fileoff + filesize]
            else:
                seg_data = b"\x00" * vmsize  # BSS / zerofill
            segments.append((segname, vmaddr, vmsize, seg_data))
        off += cmdsize

    return segments


# ---------------------------------------------------------------------------
# Unicorn memory mapping
# ---------------------------------------------------------------------------

def map_binary(mu: Uc, segments):
    """Map all Mach-O segments into Unicorn memory, merging adjacent pages."""
    # Collect page-aligned regions
    regions: list[tuple[int, int]] = []
    for _, va, vsz, _ in segments:
        pa = va & ~(PAGE_SIZE - 1)
        pe = align_up(va + vsz, PAGE_SIZE)
        if vsz > 0:
            regions.append((pa, pe))

    # Sort and merge
    regions.sort()
    merged: list[tuple[int, int]] = []
    for pa, pe in regions:
        if merged and pa <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], pe))
        else:
            merged.append((pa, pe))

    # Map merged regions
    for pa, pe in merged:
        mu.mem_map(pa, pe - pa, UC_PROT_ALL)

    # Write segment data
    for _, va, vsz, data in segments:
        if len(data) > 0:
            mu.mem_write(va, data[:vsz])


# ---------------------------------------------------------------------------
# Heap allocator
# ---------------------------------------------------------------------------

class BumpAllocator:
    """Simple bump-pointer allocator in Unicorn memory."""

    def __init__(self, mu: Uc, base: int, size: int):
        self.mu    = mu
        self.base  = base
        self.size  = size
        self.ptr   = base
        mu.mem_map(base, size, UC_PROT_ALL)
        mu.mem_write(base, b"\x00" * size)

    def alloc(self, size: int) -> int:
        if size <= 0:
            size = 64
        ptr = self.ptr
        self.ptr = align_up(self.ptr + size, 16)
        if self.ptr > self.base + self.size:
            raise MemoryError(f"Heap overflow: ptr=0x{self.ptr:X}")
        # Zero the allocation in Unicorn
        self.mu.mem_write(ptr, b"\x00" * size)
        return ptr

    def reset(self):
        self.ptr = self.base


# ---------------------------------------------------------------------------
# Emulator
# ---------------------------------------------------------------------------

class AppdomeDecryptor:

    def __init__(self, binary_path: str):
        self.binary_path = binary_path
        self.segments = parse_macho(binary_path)
        self._call_count = 0
        self._error_count = 0

        # Build Unicorn instance
        self.mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

        # Map binary
        map_binary(self.mu, self.segments)

        # Map stack (zero-initialised)
        self.mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
        self.mu.mem_write(STACK_BASE, b"\x00" * STACK_SIZE)

        # Map output buffer
        self.mu.mem_map(OUTBUF_ADDR, OUTBUF_SIZE, UC_PROT_ALL)

        # Map a tiny stub page so MAGIC_RETURN is valid readable memory
        magic_page = MAGIC_RETURN & ~(PAGE_SIZE - 1)
        self.mu.mem_map(magic_page, PAGE_SIZE, UC_PROT_ALL)

        # Heap
        self.heap = BumpAllocator(self.mu, HEAP_BASE, HEAP_SIZE)

        # Install hooks
        self.mu.hook_add(UC_HOOK_CODE, self._on_code)
        self.mu.hook_add(UC_HOOK_MEM_INVALID, self._on_invalid_mem)

        # Per-call state
        self._stopped   = False
        self._last_error: str | None = None

    # ------------------------------------------------------------------
    # Hook: intercept every instruction
    # ------------------------------------------------------------------

    def _on_code(self, mu: Uc, address: int, size: int, user_data):
        # ① Stop at magic return address
        if address == MAGIC_RETURN:
            self._stopped = True
            mu.emu_stop()
            return

        # ② Intercept import resolver (all external stub calls)
        if address == IMPORT_RESOLVER:
            slot = mu.reg_read(UC_ARM64_REG_X16)
            lr   = mu.reg_read(UC_ARM64_REG_LR)
            x0   = mu.reg_read(UC_ARM64_REG_X0)

            self._call_count += 1

            if slot == SLOT_MALLOC:
                # malloc(size) → bump-allocate from our heap
                try:
                    ptr = self.heap.alloc(max(x0, 16))
                except MemoryError:
                    ptr = 0
                mu.reg_write(UC_ARM64_REG_X0, ptr)
            else:
                # Unknown stub → return NULL (acceptable for detection-only paths)
                mu.reg_write(UC_ARM64_REG_X0, 0)

            # Return to caller (skip entire resolver)
            mu.reg_write(UC_ARM64_REG_PC, lr)

    # ------------------------------------------------------------------
    # Hook: invalid memory access
    # ------------------------------------------------------------------

    def _on_invalid_mem(self, mu: Uc, access: int, address: int, size: int,
                        value: int, user_data) -> bool:
        pc = mu.reg_read(UC_ARM64_REG_PC)
        lr = mu.reg_read(UC_ARM64_REG_LR)
        self._last_error = f"mem fault @ 0x{address:X}  PC=0x{pc:X}  LR=0x{lr:X}"
        self._error_count += 1
        mu.emu_stop()
        return True   # handled (suppress Unicorn exception)

    # ------------------------------------------------------------------
    # Decrypt one string
    # ------------------------------------------------------------------

    def decrypt(self, src_addr: int) -> str | None:
        """
        Call sub_2123CC(outbuf, src_addr, 0) and return the null-terminated
        decrypted string, or None on failure / empty result.
        """
        # Reset per-call state
        self._stopped     = False
        self._last_error  = None
        self.heap.reset()

        # Clear output buffer
        self.mu.mem_write(OUTBUF_ADDR, b"\x00" * OUTBUF_SIZE)

        # Stack pointer (leave 256-byte red zone at top)
        sp = STACK_BASE + STACK_SIZE - 0x200
        self.mu.reg_write(UC_ARM64_REG_SP, sp)

        # Clear callee-saved registers to avoid stale state
        for reg in (UC_ARM64_REG_X19, UC_ARM64_REG_X20, UC_ARM64_REG_X21,
                    UC_ARM64_REG_X22, UC_ARM64_REG_X23, UC_ARM64_REG_X24,
                    UC_ARM64_REG_X25, UC_ARM64_REG_X26, UC_ARM64_REG_X27,
                    UC_ARM64_REG_X28, UC_ARM64_REG_X29):
            self.mu.reg_write(reg, 0)

        # Function arguments: X0=dst, X1=src, W2=0
        self.mu.reg_write(UC_ARM64_REG_X0, OUTBUF_ADDR)
        self.mu.reg_write(UC_ARM64_REG_X1, src_addr)
        self.mu.reg_write(UC_ARM64_REG_X2, 0)

        # LR = sentinel — triggers emu_stop when function returns
        self.mu.reg_write(UC_ARM64_REG_LR, MAGIC_RETURN)

        # Emulate
        try:
            self.mu.emu_start(
                DECRYPT_FUNC,
                MAGIC_RETURN,
                timeout=2_000_000,   # 2 s hard timeout
                count=0,
            )
        except UcError as exc:
            # UcError from hitting MAGIC_RETURN is expected (it's unmapped code)
            pass

        if self._last_error:
            return None

        # Read null-terminated result from output buffer
        raw = bytes(self.mu.mem_read(OUTBUF_ADDR, OUTBUF_SIZE))
        null = raw.find(b"\x00")
        if null > 0:
            return raw[:null].decode("utf-8", errors="replace")
        return None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Appdome string decryptor (Unicorn)")
    ap.add_argument("binary", nargs="?", default=BINARY_PATH,
                    help="Path to the libloader Mach-O binary")
    ap.add_argument("--json", default="/tmp/appdome_strings_dump.json",
                    help="JSON dump from ida_dump_encrypted_strings.py")
    ap.add_argument("--out", default=None,
                    help="Output JSON file (default: appdome-analysis/data/decrypted_strings.json)")
    args = ap.parse_args()

    binary = args.binary
    if not os.path.exists(binary):
        sys.exit(f"[!] Binary not found: {binary}")

    # Determine output path relative to this script's location
    script_dir = Path(__file__).resolve().parent
    data_dir   = script_dir.parent / "data"
    data_dir.mkdir(exist_ok=True)
    out_path   = Path(args.out) if args.out else data_dir / "decrypted_strings.json"

    # Load source addresses
    if os.path.exists(args.json):
        with open(args.json) as f:
            dump = json.load(f)
        entries = dump.get("entries", [])
        src_addrs = [int(e["src"], 16) for e in entries if e.get("src")]
    else:
        # Fall back: try to scan the binary ourselves for ADRP+ADD X1; BL patterns
        print(f"[!] JSON dump not found at {args.json}. Run ida_dump_encrypted_strings.py first.")
        print("[*] Attempting fallback scan...")
        src_addrs = _fallback_scan(binary)

    if not src_addrs:
        sys.exit("[!] No source addresses found.")

    print(f"[*] Binary:   {binary}")
    print(f"[*] Strings:  {len(src_addrs)} unique encrypted addresses")
    print(f"[*] Setting up Unicorn ARM64 emulator...")

    dec = AppdomeDecryptor(binary)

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
    print(f"[*] Import stub calls handled: {dec._call_count}")

    # Pretty-print top results
    if results:
        print("\n--- Sample decrypted strings ---")
        for r in results[:20]:
            print(f"  0x{int(r['src_addr'], 16):08X} → {r['decrypted']!r}")
        if len(results) > 20:
            print(f"  ... and {len(results) - 20} more")

    # Write output JSON
    output = {
        "summary": {
            "total_sources":   len(src_addrs),
            "decrypted":       len(results),
            "failed":          len(failed),
            "stub_calls":      dec._call_count,
            "error_count":     dec._error_count,
        },
        "strings": results,
        "failed_addrs": failed,
    }
    with open(out_path, "w") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)
    print(f"\n[+] Results written to {out_path}")


# ---------------------------------------------------------------------------
# Fallback scanner (no IDA required)
# ---------------------------------------------------------------------------

def _fallback_scan(binary_path: str) -> list[int]:
    """
    Scan the binary for the ARM64 pattern:
        ADRP  X1, page
        ADD   X1, X1, #off
        [MOV  W2, #0]
        BL    0x2123CC

    Returns list of unique source addresses.
    """
    DECRYPT_VA = DECRYPT_FUNC
    with open(binary_path, "rb") as f:
        raw = f.read()

    # We need the file offset of sub_2123CC
    # The binary maps at VA 0 so file_offset ≈ VA (for __TEXT)
    # Walk LC_SEGMENT_64 to find the file→VA mapping
    segments = parse_macho(binary_path)

    # Build VA→file offset map
    va_to_file: list[tuple[int, int, int]] = []  # (va, file_off, size)
    with open(binary_path, "rb") as f:
        hdr = f.read()
    ncmds = struct.unpack_from("<I", hdr, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", hdr, off)
        if cmd == 0x19:
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", hdr, off + 24)
            if filesize > 0:
                va_to_file.append((vmaddr, fileoff, filesize))
        off += cmdsize

    def va_to_off(va):
        for vmaddr, fileoff, filesize in va_to_file:
            if vmaddr <= va < vmaddr + filesize:
                return fileoff + (va - vmaddr)
        return None

    decrypt_off = va_to_off(DECRYPT_VA)
    if decrypt_off is None:
        print(f"[!] Cannot locate sub_2123CC (0x{DECRYPT_VA:X}) in file")
        return []

    # BL encoding in ARM64: 0x94000000 | (offset >> 2) where offset is signed 26-bit
    # We search for BL targets near 0x2123CC
    seen = set()
    text_start_off = va_to_off(0x4000)  # __text starts at VA 0x4000

    i = text_start_off
    file_len = len(raw)

    while i < file_len - 15:
        word = struct.unpack_from("<I", raw, i)[0]
        # BL instruction: bits [31:26] = 100101
        if (word >> 26) == 0x25:
            # Signed 26-bit offset × 4
            imm26 = word & 0x3FFFFFF
            if imm26 & (1 << 25):
                imm26 |= ~0x3FFFFFF  # sign extend
            offset = imm26 * 4
            # VA of this BL
            # We need to recover VA from file offset i
            # Reverse-map: find segment containing file offset i
            bl_va = None
            for vmaddr, fileoff, filesize in va_to_file:
                if fileoff <= i < fileoff + filesize:
                    bl_va = vmaddr + (i - fileoff)
                    break
            if bl_va is not None:
                target_va = bl_va + offset + 4  # BL is PC-relative from next instruction
                # Actually: target = PC + SignExtend(imm26)*4, and PC = current instruction VA
                target_va = bl_va + imm26 * 4

                if target_va == DECRYPT_VA:
                    # Found a BL to decrypt fn — scan back for ADRP X1
                    # Look at the 4 instructions before this BL
                    src_addr = None
                    for back in range(1, 5):
                        j = i - back * 4
                        if j < 0:
                            break
                        prev_word = struct.unpack_from("<I", raw, j)[0]
                        # ADD X1, X1, #off   0x91 in bits[31:23], rd=1, rn=1
                        # Encoding: 1 0 0 1 0 0 0 1 sh imm12 Rn Rd
                        # bits[31:29]=100, [28:23]=100001 → 0x91000021
                        if (prev_word & 0xFF8003FF) == 0x91000021:
                            imm12 = (prev_word >> 10) & 0xFFF
                            # The preceding instruction should be ADRP X1
                            adrp_word = struct.unpack_from("<I", raw, j - 4)[0]
                            if (adrp_word & 0x9F00001F) == 0x90000001:  # ADRP X1
                                immhi = (adrp_word >> 5) & 0x7FFFF
                                immlo = (adrp_word >> 29) & 3
                                imm21 = (immhi << 2) | immlo
                                if imm21 & (1 << 20):
                                    imm21 |= ~0x1FFFFF
                                adrp_va = bl_va - back * 4  # VA of ADD
                                # VA of ADRP = va of ADD - 4
                                adrp_instr_va = adrp_va - 4
                                page = (adrp_instr_va & ~0xFFF) + imm21 * 0x1000
                                src_addr = page + imm12
                                break
                    if src_addr and 0xA00000 <= src_addr <= 0xC00000:
                        seen.add(src_addr)
        i += 4

    print(f"[*] Fallback scan found {len(seen)} unique source addresses")
    return sorted(seen)


if __name__ == "__main__":
    main()
