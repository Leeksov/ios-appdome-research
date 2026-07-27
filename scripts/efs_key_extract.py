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
    # Set feature flags — CLEAR bit 0 to force direct crypto path (non-EVP)
    flags = emu.read_u64(base + 0xBDB796)
    emu.write_u64(base + 0xBDB796, flags & ~1)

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

    # Strategy: patch the COMPRESS functions to RET (they use crypto extensions),
    # but let update/finalize run natively for buffer management.
    # Use interceptors on update/finalize to capture data in Python hashlib.
    # The finalize interceptor writes the correct hash to the output buffer.
    MOV1_RET = b'\x20\x00\x80\x52\xC0\x03\x5F\xD6'  # MOV W0, #1; RET

    # Patch COMPRESS functions (crypto extension code) to return immediately:
    # SHA-256 compress: sub_130F40
    # SHA-512 compress: sub_133280
    emu.write_bytes(base + 0x130F40, MOV1_RET)
    emu.write_bytes(base + 0x133280, MOV1_RET)

    # Now update/finalize will run natively (memcpy buffers, update bit counts)
    # but compression is skipped → state stays at IV.
    # We capture ALL data going into update via Unicorn hooks on update entry,
    # and override the finalize output with the correct Python hash.

    # Use Unicorn CODE hooks (not interceptors) on the update/finalize entries
    from unicorn import UC_HOOK_CODE

    def sha256_update_hook(uc, address, size, user_data):
        ctx_val = uc.reg_read(UC_ARM64_REG_X0)
        data_ptr = uc.reg_read(UC_ARM64_REG_X1)
        data_len = uc.reg_read(UC_ARM64_REG_X2)
        if ctx_val not in sha_states:
            sha_states[ctx_val] = hashlib.new('sha256')
        if data_ptr and 0 < data_len < 0x10000000:
            data = bytes(uc.mem_read(data_ptr, data_len))
            sha_states[ctx_val].update(data)
            print(f"  [sha256 UPD] ctx={ctx_val:#x} len={data_len}")

    def sha512_update_hook(uc, address, size, user_data):
        ctx_val = uc.reg_read(UC_ARM64_REG_X0)
        data_ptr = uc.reg_read(UC_ARM64_REG_X1)
        data_len = uc.reg_read(UC_ARM64_REG_X2)
        if ctx_val not in sha_states:
            sha_states[ctx_val] = hashlib.new('sha512')
        if data_ptr and 0 < data_len < 0x10000000:
            data = bytes(uc.mem_read(data_ptr, data_len))
            sha_states[ctx_val].update(data)
            print(f"  [sha512 UPD] ctx={ctx_val:#x} len={data_len}")

    def sha256_final_hook(uc, address, size, user_data):
        output = uc.reg_read(UC_ARM64_REG_X0)
        ctx_val = uc.reg_read(UC_ARM64_REG_X1)
        digest = None
        if ctx_val in sha_states:
            digest = sha_states[ctx_val].digest()
        else:
            for k, v in sha_states.items():
                if v.digest_size == 32:
                    digest = v.digest()
                    ctx_val = k
                    break
        if digest and output:
            uc.mem_write(output, digest)
            print(f"  [SHA256 FINAL] ctx={ctx_val:#x} → {digest.hex()}")

    def sha512_final_hook(uc, address, size, user_data):
        output = uc.reg_read(UC_ARM64_REG_X0)
        ctx_val = uc.reg_read(UC_ARM64_REG_X1)
        digest = None
        if ctx_val in sha_states:
            digest = sha_states[ctx_val].digest()
        else:
            for k, v in sha_states.items():
                if v.digest_size == 64:
                    digest = v.digest()
                    ctx_val = k
                    break
        if digest and output:
            uc.mem_write(output, digest)
            print(f"  [SHA512 FINAL] ctx={ctx_val:#x} → {digest.hex()}")

    # SHA init hooks — reset Python state when context is (re-)initialized
    def sha256_init_hook(uc, address, size, user_data):
        ctx_val = uc.reg_read(UC_ARM64_REG_X0)
        sha_states[ctx_val] = hashlib.new('sha256')
        print(f"  [sha256 INIT] ctx={ctx_val:#x}")

    def sha512_init_hook(uc, address, size, user_data):
        ctx_val = uc.reg_read(UC_ARM64_REG_X0)
        sha_states[ctx_val] = hashlib.new('sha512')
        print(f"  [sha512 INIT] ctx={ctx_val:#x}")

    # SHA-256 init: sub_132E24
    emu.uc.hook_add(UC_HOOK_CODE, sha256_init_hook,
                    begin=base + 0x132E24, end=base + 0x132E24 + 4)
    # SHA-512 init: sub_134C54
    emu.uc.hook_add(UC_HOOK_CODE, sha512_init_hook,
                    begin=base + 0x134C54, end=base + 0x134C54 + 4)
    # SHA-256 update/finalize
    emu.uc.hook_add(UC_HOOK_CODE, sha256_update_hook,
                    begin=base + 0x132EE4, end=base + 0x132EE4 + 4)
    emu.uc.hook_add(UC_HOOK_CODE, sha256_final_hook,
                    begin=base + 0x132FE8, end=base + 0x132FE8 + 4)
    # SHA-512 update/finalize
    emu.uc.hook_add(UC_HOOK_CODE, sha512_update_hook,
                    begin=base + 0x134E90, end=base + 0x134E90 + 4)
    emu.uc.hook_add(UC_HOOK_CODE, sha512_final_hook,
                    begin=base + 0x134C90, end=base + 0x134C90 + 4)

    print(f"    SHA-256 + SHA-512 patches installed (Python impl, crypto ext bypass)")

    # ── Step 1: sub_281D58 (RSA key derive) ── THEN full sub_281DA8 ──
    print(f"\n[*] Step 1: Calling sub_281D58 (RSA key derive)...")
    try:
        emu.call_address(base + FUNC_281D58)
        print(f"[+] sub_281D58 returned")
    except Exception as e:
        print(f"[-] sub_281D58 failed: {e}")
        return

    result = emu.read_u64(base + QWORD_C05650)
    print(f"[*] qword_C05650 = {result:#x}")

    # Verify resolver cache works by calling memcpy stub
    print(f"\n[*] Testing resolver cache...")
    cache_base = emu.read_u64(base + 0xC0A398)
    print(f"    Cache base: {cache_base:#x}")
    if cache_base:
        memcpy_addr = emu.read_u64(cache_base + 369 * 8)
        print(f"    Cache[369] (memcpy): {memcpy_addr:#x}")
    # Test: call memcpy stub
    try:
        test_src = emu.create_buffer(16)
        test_dst = emu.create_buffer(16)
        emu.write_bytes(test_src, b"HELLO WORLD!\x00\x00\x00\x00")
        emu.call_address(base + 0x8D0A74, test_dst, test_src, 12)
        result_bytes = emu.read_bytes(test_dst, 12)
        print(f"    memcpy test: {result_bytes}")
    except Exception as e:
        print(f"    memcpy test FAILED: {e}")

    # Skip sub_281DA8 (full rulebase init) — crypto extensions crash in Unicorn.
    # Instead, extract intermediate key and do everything in pure Python.

    # ── Step 2: Extract RSA intermediate key bytes ──
    print(f"\n[*] Step 2: Extracting RSA intermediate key...")
    result = emu.read_u64(base + QWORD_C05650)

    # qword_C05650 points to an RSA BIGNUM structure
    # BIGNUM layout: { qword *d, int top, int dmax, int neg, int flags }
    # d = pointer to limb array, top = number of limbs used
    bn_d = emu.read_u64(result + 0)      # pointer to data
    bn_top = emu.read_u32(result + 8)    # number of 64-bit limbs
    bn_dmax = emu.read_u32(result + 12)
    bn_neg = emu.read_u32(result + 16)
    bn_flags = emu.read_u32(result + 20)
    print(f"    BIGNUM: d={bn_d:#x} top={bn_top} dmax={bn_dmax} neg={bn_neg} flags={bn_flags:#x}")

    # But this might not be a simple BIGNUM — it could be a larger struct
    # Let me try reading what sub_125B64 computes: (BN_num_bits(*(result+24)) + 7) / 8
    # result + 24 = pointer to the actual BIGNUM
    inner_ptr = emu.read_u64(result + 24)
    print(f"    *(result+24) = {inner_ptr:#x}")
    if inner_ptr > 0x10000:
        bn_d2 = emu.read_u64(inner_ptr + 0)
        bn_top2 = emu.read_u32(inner_ptr + 8)
        print(f"    Inner BIGNUM: d={bn_d2:#x} top={bn_top2}")
        if bn_d2 > 0x10000 and bn_top2 > 0 and bn_top2 < 100:
            key_bytes = emu.read_bytes(bn_d2, bn_top2 * 8)
            # BIGNUM stores in little-endian limbs but big-endian byte order per limb
            import binascii
            # Convert from LE limb array to big-endian byte string
            limbs = struct.unpack(f'<{bn_top2}Q', key_bytes)
            value = 0
            for i in range(bn_top2 - 1, -1, -1):
                value = (value << 64) | limbs[i]
            key_hex = format(value, f'0{bn_top2 * 16}x')
            print(f"    RSA output ({len(key_hex)//2} bytes): {key_hex[:64]}...")
            intermediate_key = bytes.fromhex(key_hex)
        else:
            intermediate_key = None
    else:
        # Try direct interpretation
        bn_d = emu.read_u64(result)
        if bn_d > 0x10000:
            raw = emu.read_bytes(bn_d, 256)
            print(f"    Raw key data: {raw[:32].hex()}...")
            intermediate_key = raw
        else:
            intermediate_key = None

    if not intermediate_key:
        print("[-] Could not extract intermediate key")
        return

    # ── Step 3: Decrypt rulebase in pure Python ──
    print(f"\n[*] Step 3: Rulebase decryption in Python...")
    print(f"    Intermediate key ({len(intermediate_key)} bytes): {intermediate_key[:32].hex()}...")

    # Rulebase structure from sub_281DA8:
    # v14 = key_len = (BN_num_bits+7)/8 = 256 (RSA-2048)
    # v59 = total - key_len - 64 = body length
    # Blob layout: [body_to_decrypt (v59 bytes)] [key_data (256 bytes)] [signature (64 bytes)]
    key_len = len(intermediate_key)
    total = len(rulebase_data)
    body_len = total - key_len - 64

    print(f"    Rulebase: {total} bytes, body={body_len}, key_area={key_len}, sig=64")

    # The AES key is likely derived from the intermediate key via SHA-256 or SHA-512
    # Let's try several common derivations:
    from Crypto.Cipher import AES

    # Try 1: SHA-256(intermediate_key) as AES key
    aes_key_sha256 = hashlib.sha256(intermediate_key).digest()
    print(f"    SHA-256(key): {aes_key_sha256.hex()}")

    # Try 2: SHA-512(intermediate_key)[:32] as AES key
    aes_key_sha512 = hashlib.sha512(intermediate_key).digest()[:32]
    print(f"    SHA-512(key)[:32]: {aes_key_sha512.hex()}")

    # Try 3: raw first 32 bytes
    aes_key_raw = intermediate_key[:32]
    print(f"    Raw key[:32]: {aes_key_raw.hex()}")

    # Try 4: last 32 bytes
    aes_key_last = intermediate_key[-32:]
    print(f"    Raw key[-32:]: {aes_key_last.hex()}")

    # The rulebase header (first 5 bytes) has a format indicator:
    # byte[0] = format version, dword[1..4] = body size
    rb_header = rulebase_data[:8]
    print(f"    Rulebase header: {rb_header.hex()}")
    rb_body = rulebase_data[5:]  # skip 5-byte header for TLV parse

    # In sub_281DA8, the decrypt sequence:
    # 1. sub_29E324(ctx, v56, v58) → decrypt key_data area (last 256 bytes before sig)
    # 2. sub_29E320(ctx, v60, v59) → decrypt body
    # v56 = blob_ptr + total - key_len = pointer to key_data area
    # v58 = key_len = 256
    # v60 = blob pointer (start)
    # v59 = total - key_len - 64

    key_area = rulebase_data[total - key_len - 64: total - 64]
    body_area = rulebase_data[:total - key_len - 64]
    signature = rulebase_data[total - 64:]

    print(f"    Key area ({len(key_area)} bytes): {key_area[:32].hex()}...")
    print(f"    Body area ({len(body_area)} bytes)")
    print(f"    Signature: {signature[:32].hex()}...")

    # Try decrypting with various key+IV combinations
    # AES-256-CBC needs 32-byte key + 16-byte IV
    # IV might be first 16 bytes of key_area, or zeros, or from intermediate key
    for name, aes_key in [("SHA256(key)", aes_key_sha256),
                          ("SHA512(key)[:32]", aes_key_sha512),
                          ("raw[:32]", aes_key_raw),
                          ("raw[-32:]", aes_key_last)]:
        for iv_name, iv in [("zeros", b'\x00' * 16),
                            ("key_area[:16]", key_area[:16]),
                            ("inter_key[:16]", intermediate_key[:16])]:
            try:
                cipher = AES.new(aes_key, AES.MODE_CBC, iv)
                # Try decrypting the key area first
                pt = cipher.decrypt(key_area[:16])
                # Check if decrypted data looks valid (not random)
                entropy = len(set(pt)) / 16.0
                if entropy < 0.7:  # low entropy = likely valid
                    print(f"    [{name} + {iv_name}] key_area decrypt: {pt.hex()} (entropy={entropy:.2f}) ***")
                # Also check for TLV magic in body
                cipher2 = AES.new(aes_key, AES.MODE_CBC, iv)
                pt2 = cipher2.decrypt(body_area[:16])
                if pt2[0:1] in [b'\x01', b'\x02', b'\x04', b'\x08', b'\x30']:
                    print(f"    [{name} + {iv_name}] body decrypt: {pt2.hex()} ***TLV-like***")
            except Exception:
                pass

    print("\n[*] Done")


if __name__ == '__main__':
    main()
