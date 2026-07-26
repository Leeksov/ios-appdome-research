#!/usr/bin/env python3
"""
EFS Key Extractor — Unicorn-based emulation of Appdome rulebase decryption.

Emulates the rulebase initialization chain to extract the UnityEncIosEncodedKey
from the encrypted rulebase config file.

Usage:
    python efs_key_extract.py <libloader_binary> <rulebase_file>

Approach:
    1. Map libloader __TEXT + __DATA into Unicorn ARM64
    2. Map rulebase file at a known address
    3. Emulate sub_281DA8 (rulebase init) → populates qword_C05658
    4. Emulate sub_283C38("UnityEncIosEncodedKey") → lookup value
    5. Base64 decode → raw key
"""

import struct
import sys
from pathlib import Path

try:
    from unicorn import *
    from unicorn.arm64_const import *
except ImportError:
    print("ERROR: pip install unicorn")
    sys.exit(1)

# Addresses from IDA analysis
RULEBASE_INIT   = 0x281DA8   # sub_281DA8
CONFIG_LOOKUP   = 0x283C38   # sub_283C38
KEY_RESOLVER    = 0x8BDC78   # sub_8BDC78
CONFIG_READER   = 0x8BCB40   # sub_8BCB40

# Globals
QWORD_C05658    = 0xC05658   # rulebase dictionary pointer
QWORD_C1DE90    = 0xC1DE90   # UnityEncIosEncodedKey config name
BYTE_C05660     = 0xC05660   # rulebase blob (decrypted name)
BYTE_C05673     = 0xC05673   # init flag

# Rulebase file will be mapped here
RULEBASE_MAP    = 0x1000000  # 16MB — arbitrary address for rulebase data

STACK_BASE      = 0x7F00000000
STACK_SIZE      = 0x100000


def load_macho(path):
    """Load Mach-O segments for Unicorn mapping."""
    data = Path(path).read_bytes()
    magic = struct.unpack_from('<I', data, 0)[0]
    if magic != 0xFEEDFACF:
        raise ValueError("Not a 64-bit Mach-O")

    ncmds = struct.unpack_from('<I', data, 16)[0]
    segments = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[off+8:off+24].split(b'\x00')[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', data, off+24)
            segments.append({
                'name': segname, 'vmaddr': vmaddr, 'vmsize': vmsize,
                'fileoff': fileoff, 'filesize': filesize,
                'data': data[fileoff:fileoff+filesize]
            })
        off += cmdsize
    return segments


def setup_emulator(binary_path, rulebase_path):
    """Set up Unicorn with binary and rulebase mapped."""
    segments = load_macho(binary_path)
    rulebase_data = Path(rulebase_path).read_bytes()

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)

    # Map binary segments
    for seg in segments:
        if seg['vmsize'] == 0:
            continue
        base = seg['vmaddr'] & ~0xFFF
        size = ((seg['vmaddr'] + seg['vmsize'] - base + 0xFFF) & ~0xFFF)
        perms = UC_PROT_ALL  # simplified
        try:
            mu.mem_map(base, size, perms)
            if seg['filesize'] > 0:
                mu.mem_write(seg['vmaddr'], seg['data'][:seg['filesize']])
            print(f"  Mapped {seg['name']:16s} @ {seg['vmaddr']:#x} size={seg['vmsize']:#x}")
        except UcError as e:
            print(f"  Skip {seg['name']}: {e}")

    # Map rulebase
    rb_size = ((len(rulebase_data) + 0xFFF) & ~0xFFF)
    mu.mem_map(RULEBASE_MAP, rb_size, UC_PROT_ALL)
    mu.mem_write(RULEBASE_MAP, rulebase_data)
    print(f"  Mapped rulebase @ {RULEBASE_MAP:#x} size={len(rulebase_data):#x}")

    # Map stack
    mu.mem_map(STACK_BASE - STACK_SIZE, STACK_SIZE, UC_PROT_ALL)
    mu.reg_write(UC_ARM64_REG_SP, STACK_BASE - 0x100)

    return mu


def main():
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <libloader> <rulebase_file>")
        sys.exit(1)

    binary = sys.argv[1]
    rulebase = sys.argv[2]

    print("[*] Setting up Unicorn emulator...")
    mu = setup_emulator(binary, rulebase)

    print("[*] Emulator ready")
    print(f"    Binary: {binary}")
    print(f"    Rulebase: {rulebase}")
    print(f"    Next: emulate rulebase init chain")

    # TODO: Hook imported functions (malloc, memcpy, etc.)
    # TODO: Emulate sub_281DA8
    # TODO: Extract key

    print("\n[!] Full emulation requires hooking ~20 imports (malloc, free, memcpy,")
    print("    ObjC runtime, etc.). This is the Unicorn harness skeleton.")
    print("    For immediate results, use runtime extraction on JB device.")


if __name__ == '__main__':
    main()
