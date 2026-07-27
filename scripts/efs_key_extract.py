#!/usr/bin/env python3
"""
EFS Key Extractor — Chomper-based emulation of Appdome rulebase key derivation.

Uses Chomper (Unicorn + iOS system libraries) to emulate the full RSA key
derivation chain natively, then extracts the rulebase decryption key.

Usage:
    python efs_key_extract.py <libloader_binary> [ios_rootfs_path]
"""

import struct
import sys
import os
from pathlib import Path

from chomper import Chomper
from chomper.const import ARCH_ARM64, OS_IOS


# Addresses from IDA
FUNC_281D58 = 0x281D58    # RSA key derive: parse PEM → derive → qword_C05650
FUNC_281DA8 = 0x281DA8    # rulebase init (full chain)
QWORD_C05650 = 0xC05650   # derived crypto context
QWORD_C05658 = 0xC05658   # parsed rulebase dictionary
BYTE_C05673 = 0xC05673    # init flag
DWORD_BDC348 = 0xBDC348   # page size
DWORD_C1E048 = 0xC1E048   # hw crypto bitmask (0 = all SW)


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <libloader> [rootfs_path]")
        sys.exit(1)

    binary = sys.argv[1]
    rootfs = sys.argv[2] if len(sys.argv) > 2 else None

    print(f"[*] Setting up Chomper emulator...")

    emu = Chomper(
        arch=ARCH_ARM64,
        os_type=OS_IOS,
        rootfs_path=rootfs,
        trace_symbol_calls=False,
    )

    # Suppress libc++ iostream init (hangs in locale) — try both C++ mangled names
    for sym in ["__ZNSt3__18ios_base4InitC2Ev", "__ZNSt3__19DoIOSInitC2Ev"]:
        try:
            emu.add_interceptor(sym, lambda emu: None)
        except Exception:
            pass

    # Pre-register hooks that need to be active DURING module loading
    # (Chomper loads libloader, ObjC +load may call into crypto)

    print(f"[*] Loading {binary}...")
    module = emu.load_module(binary, exec_init_array=False)
    base = module.base

    print(f"[+] Module loaded at {base:#x}")
    print(f"    sub_281D58 = {base + FUNC_281D58:#x}")

    # Initialize globals
    emu.write_u8(base + BYTE_C05673, 0)        # init flag = not done
    emu.write_u32(base + DWORD_BDC348, 0x4000)  # page size
    # Force SW crypto path: dword_C1E048 = 0 (no HW crypto features)
    emu.write_u32(base + DWORD_C1E048, 0)       # disable all HW crypto
    # Set feature flags — SET bit 0 for EVP crypto path (with full import cache)
    flags = emu.read_u64(base + 0xBDB796)
    emu.write_u64(base + 0xBDB796, flags | 1)

    # ── Hook rulebase file reader ──
    # sub_28285C reads rulebase blob from file. Hook it to return data from disk.
    rulebase_path = "/Users/leeksov/Downloads/AyuGram Desktop/Payload/OXIDE.app/j1O1pP4cpnaLPxs2xoSf/uTPEauDexK34zwVRiCRp"
    rulebase_data = Path(rulebase_path).read_bytes() if os.path.exists(rulebase_path) else None

    if rulebase_data:
        print(f"[*] Rulebase loaded: {len(rulebase_data)} bytes")

        def hook_blob_reader(*args):
            """Hook sub_28285C: (a1=dest_buf, a2=&size_out) → returns blob ptr"""
            # Figure out which arg is the emu context
            emu_ref = emu  # use outer emu reference
            a2 = emu_ref.get_arg(1)  # &size_out

            # Allocate buffer and copy rulebase data
            buf = emu_ref.create_buffer(len(rulebase_data))
            emu_ref.write_bytes(buf, rulebase_data)

            # Write size to output pointer
            if a2 != 0:
                emu_ref.write_u64(a2, len(rulebase_data))

            # Return buffer pointer
            emu_ref.set_retval(buf)

        emu.add_interceptor(base + 0x28285C, hook_blob_reader)

        # Hook sub_283668 (blob decrypt — might be called separately)
        emu.add_interceptor(base + 0x283668, lambda *a: None)

    # Hook task_info (sub_8D0A38) — needed by stack scanner sub_212278
    # Without it, crypto init crashes reading uninitialized stack pointer
    def hook_task_info(*args):
        # sub_212278 passes: (task, &addr, &info, flavor=9, info_out, &info_count, &exception)
        # We need to write valid stack bounds to the output pointer
        # addr_ptr = arg 1, info_ptr = arg 2
        addr_ptr = emu.get_arg(1)
        info_ptr = emu.get_arg(2)
        # Write fake stack bounds: a valid mapped range
        if addr_ptr:
            emu.write_u64(addr_ptr, 0x7F000000)  # stack base
        if info_ptr:
            emu.write_u64(info_ptr, 0x100000)     # stack size
        emu.set_retval(0)  # KERN_SUCCESS

    emu.add_interceptor(base + 0x8D0A38, hook_task_info)
    # Also hook sub_29DAF4 directly — the stack scanner that crashes
    def hook_stack_scanner(*args):
        # sub_29DAF4 scans stack for return addresses — not needed for key derive
        # Just return the input argument (a1 = thread handle) as success
        emu.set_retval(emu.get_arg(0))
    emu.add_interceptor(base + 0x29DAF4, hook_stack_scanner)

    # And the caller sub_29F0CC
    def hook_stack_init(*args):
        emu.set_retval(7)  # return "success" (non-zero)
    emu.add_interceptor(base + 0x29F0CC, hook_stack_init)

    # Pre-populate ALL import resolver cache entries from data/Appdome_imports.txt
    # Parse the full import table (570 symbols)
    import re
    imports_file = os.path.join(os.path.dirname(__file__), "..", "data", "Appdome_imports.txt")
    import_by_idx = {}
    with open(imports_file) as f:
        for line in f:
            m = re.match(r'0x[0-9a-f]+ index: (\d+), (.+)', line.strip())
            if m:
                import_by_idx[int(m.group(1))] = m.group(2)

    # Allocate cache buffer for all indices
    max_idx = max(import_by_idx.keys()) + 1
    cache_buf = emu.create_buffer(max_idx * 8)
    emu.write_u64(base + 0xC0A390, cache_buf)
    emu.write_u64(base + 0xC0A398, cache_buf)

    # Map C function names to their Chomper-resolved addresses
    resolved = 0
    failed_syms = []
    for idx, sym_name in sorted(import_by_idx.items()):
        # Try with and without leading underscore
        addr = None
        for prefix in ["_", ""]:
            try:
                sym = emu.get_symbol(prefix + sym_name)
                if sym:
                    addr = sym.address
                    break
            except Exception:
                pass
        if addr:
            emu.write_u64(cache_buf + idx * 8, addr)
            resolved += 1
        else:
            failed_syms.append(sym_name)

    print(f"    Import cache: {resolved}/{len(import_by_idx)} resolved, {len(failed_syms)} missing")
    if failed_syms[:10]:
        print(f"    Missing (first 10): {', '.join(failed_syms[:10])}")

    # Suppress logging and error handler
    emu.add_interceptor(base + 0x2240DC, lambda *a: None)
    def hook_err(*a): emu.set_retval(0)
    emu.add_interceptor(base + 0xE43C0, hook_err)

    from unicorn import UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_LR, UC_ARM64_REG_PC
    import hashlib

    # libsystem_kernel's memcpy/memmove uses platform-specific ARM64 instructions
    # (DC ZVA etc.) that Unicorn can't emulate. Override memcpy stubs with a
    # simple Python implementation.
    def hook_memcpy(*args):
        dst = emu.get_arg(0)
        src = emu.get_arg(1)
        n = emu.get_arg(2)
        if dst and src and 0 < n < 0x10000000:
            data = emu.read_bytes(src, n)
            emu.write_bytes(dst, data)
        emu.set_retval(dst)
    emu.add_interceptor(base + 0x8D0A74, hook_memcpy)  # memcpy
    # Also hook the bzero stub
    def hook_bzero(*args):
        dst = emu.get_arg(0)
        n = emu.get_arg(1)
        if dst and 0 < n < 0x10000000:
            emu.write_bytes(dst, b'\x00' * n)
        emu.set_retval(dst)
    emu.add_interceptor(base + 0x8D036C, hook_bzero)  # bzero

    print(f"    memcpy/bzero interceptors installed")

    # Both SHA-256 and SHA-512 compress functions use ARMv8 SHA crypto extension
    # instructions (SHA256H, SHA256SU0, etc.) that Unicorn cannot emulate.
    # Implement ALL SHA variants in Python and patch out native functions.
    sha_states = {}  # ctx_addr → hashlib hash object

    MOV1_RET = b'\x20\x00\x80\x52\xC0\x03\x5F\xD6'  # MOV W0, #1; RET

    # Replace SHA-256 compress (sub_130F40) with Python implementation.
    # sub_130F40 signature: (state_ptr, data_ptr, num_blocks)
    # state_ptr → 8 × uint32 (H[0..7]) in big-endian
    # data_ptr → num_blocks × 64 bytes of message data
    # After processing, updates H[0..7] at state_ptr
    # Use interceptors for compress functions (more reliable than hook+patch)
    # ARM64 stores H state in LITTLE-ENDIAN uint32/uint64 (native byte order)
    # but SHA-256 spec processes message words in BIG-ENDIAN
    compress_log = []
    def sha256_compress_interceptor(*args):
        state_ptr = emu.get_arg(0)
        data_ptr = emu.get_arg(1)
        num_blocks = emu.get_arg(2)
        compress_log.append(('sha256', state_ptr, data_ptr, num_blocks))
        if state_ptr > 0x10000 and data_ptr > 0x10000 and 0 < num_blocks < 10000:
            state_bytes = emu.read_bytes(state_ptr, 32)
            state = struct.unpack('<8I', state_bytes)  # LE state on ARM64
            for i in range(num_blocks):
                block = emu.read_bytes(data_ptr + i * 64, 64)
                state = _sha256_compress(state, block)
            emu.write_bytes(state_ptr, struct.pack('<8I', *state))  # LE state back
        emu.set_retval(0)
    emu.add_interceptor(base + 0x130F40, sha256_compress_interceptor)

    def sha512_compress_interceptor(*args):
        state_ptr = emu.get_arg(0)
        data_ptr = emu.get_arg(1)
        num_blocks = emu.get_arg(2)
        compress_log.append(('sha512', state_ptr, data_ptr, num_blocks))
        if state_ptr > 0x10000 and data_ptr > 0x10000 and 0 < num_blocks < 10000:
            state_bytes = emu.read_bytes(state_ptr, 64)
            state = struct.unpack('<8Q', state_bytes)  # LE state on ARM64
            for i in range(num_blocks):
                block = emu.read_bytes(data_ptr + i * 128, 128)
                state = _sha512_compress(state, block)
            emu.write_bytes(state_ptr, struct.pack('<8Q', *state))  # LE state back
        emu.set_retval(0)
    emu.add_interceptor(base + 0x133280, sha512_compress_interceptor)

    # SHA-256 constants
    SHA256_K = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    def _sha256_compress(state, block):
        """Pure Python SHA-256 compression function."""
        M = 0xFFFFFFFF
        def rr(x, n): return ((x >> n) | (x << (32 - n))) & M
        def ch(x, y, z): return (x & y) ^ (~x & z) & M
        def maj(x, y, z): return (x & y) ^ (x & z) ^ (y & z)
        def sig0(x): return rr(x, 2) ^ rr(x, 13) ^ rr(x, 22)
        def sig1(x): return rr(x, 6) ^ rr(x, 11) ^ rr(x, 25)
        def gam0(x): return rr(x, 7) ^ rr(x, 18) ^ (x >> 3)
        def gam1(x): return rr(x, 17) ^ rr(x, 19) ^ (x >> 10)

        W = list(struct.unpack('>16I', block))
        for i in range(16, 64):
            W.append((gam1(W[i-2]) + W[i-7] + gam0(W[i-15]) + W[i-16]) & M)

        a, b, c, d, e, f, g, h = state
        for i in range(64):
            t1 = (h + sig1(e) + ch(e, f, g) + SHA256_K[i] + W[i]) & M
            t2 = (sig0(a) + maj(a, b, c)) & M
            h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M, c, b, a, (t1 + t2) & M

        return tuple((s + v) & M for s, v in zip(state, (a, b, c, d, e, f, g, h)))

    def sha256_compress_hook(uc, address, size, user_data):
        state_ptr = uc.reg_read(UC_ARM64_REG_X0)
        data_ptr = uc.reg_read(UC_ARM64_REG_X1)
        num_blocks = uc.reg_read(UC_ARM64_REG_X2)

        if state_ptr < 0x10000 or data_ptr < 0x10000 or num_blocks == 0:
            return

        # Read current state (8 × uint32, big-endian on ARM64)
        state_bytes = bytes(uc.mem_read(state_ptr, 32))
        state = struct.unpack('>8I', state_bytes)

        # Process each 64-byte block
        for i in range(num_blocks):
            block = bytes(uc.mem_read(data_ptr + i * 64, 64))
            state = _sha256_compress(state, block)

        # Write back updated state
        uc.mem_write(state_ptr, struct.pack('>8I', *state))

    # (compress handled by interceptors above, code hook not needed)

    # SHA-512 compress also needs Python implementation
    SHA512_K = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ]

    def _sha512_compress(state, block):
        M = 0xFFFFFFFFFFFFFFFF
        def rr(x, n): return ((x >> n) | (x << (64 - n))) & M
        def ch(x, y, z): return (x & y) ^ (~x & z) & M
        def maj(x, y, z): return (x & y) ^ (x & z) ^ (y & z)
        def sig0(x): return rr(x, 28) ^ rr(x, 34) ^ rr(x, 39)
        def sig1(x): return rr(x, 14) ^ rr(x, 18) ^ rr(x, 41)
        def gam0(x): return rr(x, 1) ^ rr(x, 8) ^ (x >> 7)
        def gam1(x): return rr(x, 19) ^ rr(x, 61) ^ (x >> 6)

        W = list(struct.unpack('>16Q', block))
        for i in range(16, 80):
            W.append((gam1(W[i-2]) + W[i-7] + gam0(W[i-15]) + W[i-16]) & M)
        a, b, c, d, e, f, g, h = state
        for i in range(80):
            t1 = (h + sig1(e) + ch(e, f, g) + SHA512_K[i] + W[i]) & M
            t2 = (sig0(a) + maj(a, b, c)) & M
            h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M, c, b, a, (t1 + t2) & M
        return tuple((s + v) & M for s, v in zip(state, (a, b, c, d, e, f, g, h)))

    def sha512_compress_hook(uc, address, size, user_data):
        state_ptr = uc.reg_read(UC_ARM64_REG_X0)
        data_ptr = uc.reg_read(UC_ARM64_REG_X1)
        num_blocks = uc.reg_read(UC_ARM64_REG_X2)
        if state_ptr < 0x10000 or data_ptr < 0x10000 or num_blocks == 0:
            return
        state_bytes = bytes(uc.mem_read(state_ptr, 64))
        state = struct.unpack('>8Q', state_bytes)
        for i in range(num_blocks):
            block = bytes(uc.mem_read(data_ptr + i * 128, 128))
            state = _sha512_compress(state, block)
        uc.mem_write(state_ptr, struct.pack('>8Q', *state))

    # (SHA-512 compress handled by interceptor above)

    print(f"    SHA-256/512 compress hooks installed (Python implementations)")

    # ── Step 1: RSA key derive ──
    print(f"\n[*] Step 1: RSA key derivation...")
    try:
        emu.call_address(base + FUNC_281D58)
        print(f"[+] sub_281D58 returned")
    except Exception as e:
        print(f"[-] sub_281D58 failed: {e}")
        return

    result = emu.read_u64(base + QWORD_C05650)
    print(f"    qword_C05650 = {result:#x}")

    # Trace key sub_281DA8 internal calls
    def trace_call(name):
        def hook(uc, address, size, user_data):
            x0 = uc.reg_read(UC_ARM64_REG_X0)
            x1 = uc.reg_read(UC_ARM64_REG_X1)
            lr = uc.reg_read(UC_ARM64_REG_LR) - base
            print(f"  [{name}] x0={x0:#x} x1={x1:#x} from={lr:#x}")
        return hook

    # Trace error handler and key functions
    emu.uc.hook_add(UC_HOOK_CODE, trace_call("ERR_282B5C"),
                    begin=base + 0x282B5C, end=base + 0x282B5C + 4)
    emu.uc.hook_add(UC_HOOK_CODE, trace_call("sub_28285C"),
                    begin=base + 0x28285C, end=base + 0x28285C + 4)
    emu.uc.hook_add(UC_HOOK_CODE, trace_call("sub_288410"),
                    begin=base + 0x288410, end=base + 0x288410 + 4)
    emu.uc.hook_add(UC_HOOK_CODE, trace_call("sub_29E314"),
                    begin=base + 0x29E314, end=base + 0x29E314 + 4)
    emu.uc.hook_add(UC_HOOK_CODE, trace_call("sub_F7160"),
                    begin=base + 0xF7160, end=base + 0xF7160 + 4)
    emu.uc.hook_add(UC_HOOK_CODE, trace_call("AES_2A1704"),
                    begin=base + 0x2A1704, end=base + 0x2A1704 + 4)

    # ── Step 2: Full rulebase init (with Python SHA compress) ──
    print(f"\n[*] Step 2: Calling sub_281DA8 (full rulebase init)...")
    emu.write_u8(base + BYTE_C05673, 0)
    try:
        emu.call_address(base + FUNC_281DA8)
        print(f"[+] sub_281DA8 returned successfully!")
    except Exception as e:
        print(f"[-] sub_281DA8 failed: {e}")

    dict_ptr = emu.read_u64(base + QWORD_C05658)
    print(f"    qword_C05658 (dictionary) = {dict_ptr:#x}")
    print(f"    SHA compress calls: {len(compress_log)}")
    for algo, sp, dp, nb in compress_log[:20]:
        print(f"      {algo}: state={sp:#x} data={dp:#x} blocks={nb}")

    if dict_ptr != 0:
        print(f"\n[+] *** DICTIONARY POPULATED! ***")
        for config_key in ["UnityEncIosEncodedKey", "GlobalMetadataRelativePath",
                           "HiddenMetadataPath", "DisableMetadataMagicCorruption"]:
            try:
                ks = emu.create_string(config_key)
                vp = emu.call_address(base + 0x283C38, ks, 0)
                if vp != 0:
                    v = emu.read_string(vp)
                    print(f"    {config_key} = {v}")
            except Exception as e:
                print(f"    {config_key}: error {e}")
    else:
        print("[-] Dictionary not populated — rulebase init failed")
        print("[*] Checking RSA key for debugging...")
        inner = emu.read_u64(result + 24)
        if inner > 0x10000:
            bn_d = emu.read_u64(inner)
            bn_top = emu.read_u32(inner + 8)
            if bn_d > 0x10000 and 0 < bn_top < 100:
                key_raw = emu.read_bytes(bn_d, bn_top * 8)
                print(f"    RSA key ({bn_top*8}B): {key_raw[:32].hex()}...")

    print("\n[*] Done")


if __name__ == '__main__':
    main()
