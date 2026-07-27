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
    # Set feature flags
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

    # Hook sub_132F6C — crypto hw init that makes syscall
    def hook_crypto_hw(*args):
        emu.set_retval(0)  # return success
    # Pre-populate import resolver cache so stubs resolve without encryption
    # The stubs do: MOV X16, #idx; B resolver_dispatcher
    # Resolver at 0x8A8BEC reads cache at unk_C0A398: cache[idx] → function ptr
    # We need to map each stub's idx to the real libc function address

    # Find stub indices and map to chomper-resolved symbols
    import_map = {
        0x8D0A74: "_memcpy",    # memcpy — CRITICAL for SHA-256 update
        0x8D0A50: "_malloc",
        0x8D018C: "_malloc",
        0x8D036C: "_bzero",
        0x8D0174: "_free",
        0x8D0F30: "_dispatch_once_f",
        0x8D0228: "___cxa_throw",
        0x8D1218: "_strlen",
        0x8D11DC: "_strcmp",
        0x8D0378: "_calloc",
        0x8D06E4: "_free",
        0x8D07C8: "_dlsym",
        0x8D0B28: "_mmap",
        0x8D13BC: "_vm_allocate",
    }

    # Read each stub's X16 index from its first instruction
    for stub_addr, sym_name in import_map.items():
        insn_bytes = emu.read_bytes(base + stub_addr, 4)
        insn = struct.unpack('<I', insn_bytes)[0]
        if (insn & 0xFFE0001F) == 0xD2800010:  # MOVZ X16, #imm
            idx = (insn >> 5) & 0xFFFF
            # Find the real function address in chomper's loaded modules
            try:
                sym = emu.get_symbol(sym_name)
                if sym:
                    real_addr = sym.address
                    # Write to resolver cache: cache_base + idx*8 = real_addr
                    cache_base = emu.read_u64(base + 0xC0A398)
                    if cache_base == 0:
                        cache_buf = emu.create_buffer(987 * 8)
                        emu.write_u64(base + 0xC0A390, cache_buf)
                        emu.write_u64(base + 0xC0A398, cache_buf)
                        cache_base = cache_buf
                    emu.write_u64(cache_base + idx * 8, real_addr)
                    print(f"    Resolved {sym_name}: idx={idx} → {real_addr:#x}")
            except Exception as e:
                print(f"    Failed {sym_name}: {e}")

    # Suppress logging and error handler
    emu.add_interceptor(base + 0x2240DC, lambda *a: None)
    def hook_err(*a): emu.set_retval(0)
    emu.add_interceptor(base + 0xE43C0, hook_err)

    # Fix crypto init functions: sub_29C1D0 and sub_29C0FC return 1 (success code)
    # but caller uses return value as pointer. Need them to properly init SHA ctx.
    # sub_134C54 copies SHA-256 H values into the context struct.
    # We intercept sub_29C1D0/sub_29C0FC to call sub_134C54 on the input context
    # and return it (not 1).
    def hook_crypto_init_fix(*args):
        ctx = emu.get_arg(0)
        if ctx and ctx > 0x10000:
            # Call the actual struct initializer
            emu.call_address(base + 0x134C54, ctx)
            emu.set_retval(ctx)
        else:
            emu.set_retval(0)
    emu.add_interceptor(base + 0x29C1D0, hook_crypto_init_fix)

    def hook_crypto_init2_fix(*args):
        ctx = emu.get_arg(0)
        if ctx and ctx > 0x10000:
            emu.call_address(base + 0x132E24, ctx)
            emu.set_retval(ctx)
        else:
            emu.set_retval(0)
    emu.add_interceptor(base + 0x29C0FC, hook_crypto_init2_fix)

    # Intercept SHA-256 update (sub_132EE4 / sub_29BC48) with Python implementation
    import hashlib
    sha_states = {}  # ctx_addr → hashlib.sha256 object

    def hook_sha256_update(*args):
        ctx = emu.get_arg(0)
        data_ptr = emu.get_arg(1)
        data_len = emu.get_arg(2)
        if ctx not in sha_states:
            sha_states[ctx] = hashlib.sha256()
        if data_ptr and 0 < data_len < 0x10000000:
            data = emu.read_bytes(data_ptr, data_len)
            sha_states[ctx].update(data)
        emu.set_retval(1)
    # Instead of interceptors (which fail on tail-called functions),
    # use add_hook with code callback for SHA-256 functions
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_LR, UC_ARM64_REG_PC

    def sha256_update_hook(uc, address, size, user_data):
        ctx_val = uc.reg_read(UC_ARM64_REG_X0)
        data_ptr = uc.reg_read(UC_ARM64_REG_X1)
        data_len = uc.reg_read(UC_ARM64_REG_X2)

        if ctx_val not in sha_states:
            sha_states[ctx_val] = hashlib.sha256()
        if data_ptr and 0 < data_len < 0x10000000:
            data = bytes(uc.mem_read(data_ptr, data_len))
            sha_states[ctx_val].update(data)
            print(f"  [SHA update] ctx={ctx_val:#x} len={data_len} total={sha_states[ctx_val].digest()[:4].hex()}")

        # Set return value; patched RET will execute after this
        uc.reg_write(UC_ARM64_REG_X0, 1)

    emu.add_hook(base + 0x132EE4, sha256_update_hook)

    # Patch SHA-256 update and finalize to RET (our hooks handle them)
    # BUT keep sub_130F40 (compress) NATIVE — it's self-contained ARM64 code
    # that computes the actual SHA-256 rounds. The EVP chain calls it via vtable.
    RET_INSN = b'\xC0\x03\x5F\xD6'  # ARM64 RET
    for addr in [0x132EE4, 0x132FE8]:
        emu.write_bytes(base + addr, RET_INSN)
    # Patch thunks too
    emu.write_bytes(base + 0x29BC48, RET_INSN)
    emu.write_bytes(base + 0x29BC50, RET_INSN)
    print(f"    SHA patches applied (update+finalize=RET, compress=NATIVE)")

    # Hook sub_2A1704 (custom AES engine) — log key schedule input
    def aes_engine_hook(uc, address, size, user_data):
        # sub_2A1704 args: (key_schedule, rounds?, buf, ...)
        a0 = uc.reg_read(UC_ARM64_REG_X0)
        a1 = uc.reg_read(UC_ARM64_REG_X1)
        a2 = uc.reg_read(UC_ARM64_REG_X2)
        lr = uc.reg_read(UC_ARM64_REG_LR)
        # Read key schedule (first 32 bytes)
        try:
            ks = bytes(uc.mem_read(a0, 64))
            print(f"  [AES ENGINE] schedule={ks[:32].hex()} args=({a0:#x},{a1:#x},{a2:#x})")
        except:
            print(f"  [AES ENGINE] args=({a0:#x},{a1:#x},{a2:#x}) (can't read)")
    emu.add_hook(base + 0x2A1704, aes_engine_hook)

    def sha256_final_hook(uc, address, size, user_data):
        output = uc.reg_read(UC_ARM64_REG_X0)
        ctx_val = uc.reg_read(UC_ARM64_REG_X1)

        if ctx_val in sha_states:
            digest = sha_states[ctx_val].digest()
            uc.mem_write(output, digest)
            print(f"  [SHA-256 FINAL] ctx={ctx_val:#x} → {digest.hex()}")
        else:
            # Try ALL contexts — maybe ctx_val is wrong
            for k, v in sha_states.items():
                digest = v.digest()
                uc.mem_write(output, digest)
                print(f"  [SHA-256 FINAL] fallback ctx={k:#x} → {digest.hex()}")
                break

        uc.reg_write(UC_ARM64_REG_X0, 1)

    emu.add_hook(base + 0x132FE8, sha256_final_hook)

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

    # Now call full sub_281DA8
    print(f"\n[*] Calling sub_281DA8 (full rulebase init)...")
    emu.write_u8(base + BYTE_C05673, 0)
    try:
        emu.call_address(base + FUNC_281DA8)
        print(f"[+] sub_281DA8 returned!")
    except Exception as e:
        print(f"[-] sub_281DA8 failed: {e}")

    dict_ptr = emu.read_u64(base + QWORD_C05658)
    print(f"[*] qword_C05658 (dictionary) = {dict_ptr:#x}")

    if dict_ptr != 0:
        print(f"\n[+] *** DICTIONARY POPULATED! ***")
        # Lookup UnityEncIosEncodedKey
        try:
            key_str = emu.create_string("UnityEncIosEncodedKey")
            value_ptr = emu.call_address(base + 0x283C38, key_str, 0)
            if value_ptr != 0:
                value = emu.read_string(value_ptr)
                print(f"[+] UnityEncIosEncodedKey = {value}")
                import base64
                raw_key = base64.b64decode(value)
                print(f"[+] AES KEY: {raw_key.hex()} ({len(raw_key)} bytes)")
        except Exception as e:
            print(f"[-] Lookup failed: {e}")
        return

    print("[-] Dictionary still NULL after sub_281DA8")
    result = emu.read_u64(base + QWORD_C05650)
    print(f"[*] qword_C05650 = {result:#x} (may have been updated)")

    # ── Step 2: Call crypto init functions one by one ──
    print(f"\n[*] Step 2: Crypto context setup...")

    # v13 = sub_29E314(qword_C05650) → deref → key_len
    try:
        v13 = emu.call_address(base + 0x29E314, result)
        print(f"    sub_29E314(ctx) = {v13:#x} (key_len)")
    except Exception as e:
        print(f"    sub_29E314 failed: {e}")
        v13 = 0

    # v17 = sub_29E3CC(v13) → create 216-byte context
    try:
        v17 = emu.call_address(base + 0x29E3CC, v13)
        print(f"    sub_29E3CC({v13:#x}) = {v17:#x} (SHA ctx)")
    except Exception as e:
        print(f"    sub_29E3CC failed: {e}")
        v17 = 0

    # v20 = sub_29C1D0(v17) → init SHA
    try:
        v20 = emu.call_address(base + 0x29C1D0, v17)
        print(f"    sub_29C1D0({v17:#x}) = {v20:#x} (SHA init)")
    except Exception as e:
        print(f"    sub_29C1D0 failed: {e}")
        v20 = 0

    # v55 = sub_29E3A0(v20) → create 112-byte state
    try:
        v55 = emu.call_address(base + 0x29E3A0, v20)
        print(f"    sub_29E3A0({v20:#x}) = {v55:#x} (hash state)")
    except Exception as e:
        print(f"    sub_29E3A0 failed: {e}")
        v55 = 0

    # v23 = sub_29C0FC(v55) → init hash state
    try:
        v23 = emu.call_address(base + 0x29C0FC, v55)
        print(f"    sub_29C0FC({v55:#x}) = {v23:#x} (state init)")
    except Exception as e:
        print(f"    sub_29C0FC failed: {e}")
        v23 = 0

    if v17 == 0 or v55 == 0:
        print("[-] Crypto setup failed — can't run KDF")
        return

    # ── Step 3: Read context data for KDF loop ──
    print(f"\n[*] Step 3: Reading KDF inputs...")

    # v25[5] = qword at offset 40 in SHA context (raw value, not pointer)
    # sub_29E45C(v25, 5) = v17 + 8*5 = v17 + 40 → returns pointer to qword
    # Then *v23 = value at that pointer → this IS the dword value
    v25_5_addr = v17 + 40
    v25_5_val = emu.read_u32(v25_5_addr)  # read as dword (used as dword in ~v26)
    print(f"    v25[5] (SHA ctx+40) = {v25_5_val:#x}")

    # Also read full SHA context for inspection
    sha_ctx = emu.read_bytes(v17, 64)
    print(f"    SHA ctx: {sha_ctx.hex()}")

    # v55[0..7] = 8 dwords at hash state
    state_vals = []
    for i in range(8):
        val = emu.read_u32(v55 + i * 4)
        state_vals.append(val)
    print(f"    state[0..7] = {[hex(v) for v in state_vals]}")

    # ── Step 4: Run 64-iteration KDF in Python ──
    print(f"\n[*] Step 4: Running 64-iter KDF...")

    v26 = 2142444140  # seed from decompilation
    for v24 in range(64):
        v32 = (v26 >> 12) & 0x60
        if v32 != 0:
            v33 = 270565392
        else:
            v33 = 1880096768
        v26 |= v33
        v26 &= 0xFFFFFFFF

        if (v32 & (v32 - 1)) == 0:
            # v23 = sub_29E45C(v25, 5) → v25 + 8*5 → read dword
            v26 = (v25_5_val + (~v26 & 0xFFFFFFFF)) & 0xFFFFFFFF

        mult = (0xAAAAAAAB * v26) & 0xFFFFFFFFFFFFFFFF
        if (mult >> 9) & 0xFFFFFFFF <= 0x2AAAAA:
            # v23 = sub_29E464(v55, v24 & 7) → v55 + 4*(v24&7)
            v26 = (v26 + state_vals[v24 & 7]) & 0xFFFFFFFF

        if (v26 & 3) != 0:
            v26 = (~(2 * v26)) & 0xFFFFFFFC

    print(f"    KDF result (v26) = {v26:#x}")

    # ── Step 5: Try using KDF result to derive rulebase key ──
    print(f"\n[*] Step 5: Derive rulebase key...")

    # The KDF result (v26) is used by sub_29BC70 to finalize the hash.
    # But the real question is: what gets passed to sub_288410 (TLV parser)?
    # In sub_281DA8: sub_288410(dict, blob+1, size-5, v8, v62[0])
    # v8 = sub_8AD198(sub_8ABA10()) = deref crypto context = key pointer
    # v62[0] = sub_8ABA10() result
    #
    # v8 is the RSA-derived key POINTER. Let's read what it points to.
    # qword_C05650 = crypto context. sub_8AD198 = deref → *ctx
    ctx_ptr = emu.read_u64(result)  # deref qword_C05650
    print(f"    *qword_C05650 = {ctx_ptr:#x}")
    if ctx_ptr > 0x10000:
        key_data = emu.read_bytes(ctx_ptr, 64)
        print(f"    Key material (64B): {key_data.hex()}")

    # Also try finalize with v17 (SHA context that has actual state)
    try:
        final_result = emu.call_address(base + 0x29BC70, v17)
        print(f"    sub_29BC70(SHA_ctx) = {final_result:#x}")
        if final_result > 0x10000:
            final_data = emu.read_bytes(final_result, 64)
            print(f"    Finalized: {final_data[:32].hex()}")
    except Exception as e:
        print(f"    sub_29BC70 failed: {e}")

    # Try sub_29E414 — crypto_verify(result, qword_C05650)
    try:
        verify = emu.call_address(base + 0x29E414, final_result if final_result else v17, result)
        print(f"    sub_29E414 (verify) = {verify:#x}")
    except Exception as e:
        print(f"    sub_29E414 failed: {e}")

    # Try sub_29E344 — crypto_extract(result)
    try:
        extracted = emu.call_address(base + 0x29E344, final_result if final_result else v17)
        print(f"    sub_29E344 (extract) = {extracted:#x}")
        if extracted > 0x10000:
            ext_data = emu.read_bytes(extracted, 32)
            print(f"    Extracted: {ext_data.hex()}")
    except Exception as e:
        print(f"    sub_29E344 failed: {e}")

    # Read results
    dict_ptr = emu.read_u64(base + QWORD_C05658)
    print(f"\n[*] qword_C05658 (dictionary) = {dict_ptr:#x}")

    if dict_ptr == 0:
        print("[-] Dictionary not populated — rulebase init failed")
        if result != 0:
            print("[*] But crypto context exists — trying raw key extraction...")
            ctx = emu.read_bytes(result, 128)
            for off in range(0, 128, 8):
                ptr = struct.unpack_from('<Q', ctx, off)[0]
                if ptr > 0x10000:
                    try:
                        data = emu.read_bytes(ptr, 32)
                        print(f"    +{off}: {data.hex()}")
                    except:
                        pass
        return

    # ── Step 2: Lookup UnityEncIosEncodedKey via sub_283C38 ──
    print(f"\n[+] Dictionary populated! Looking up UnityEncIosEncodedKey...")

    # Create the lookup key string
    key_str = emu.create_string("UnityEncIosEncodedKey")

    try:
        # sub_283C38(key_string, NULL) → returns config value
        value_ptr = emu.call_address(base + 0x283C38, key_str, 0)
        print(f"[*] sub_283C38 returned: {value_ptr:#x}")

        if value_ptr != 0:
            value = emu.read_string(value_ptr)
            print(f"[+] UnityEncIosEncodedKey = {value}")

            # Base64 decode
            import base64
            try:
                raw_key = base64.b64decode(value)
                print(f"[+] Base64 decoded: {raw_key.hex()} ({len(raw_key)} bytes)")

                # Try decrypt metadata
                meta_path = "/Users/leeksov/Downloads/AyuGram Desktop/Payload/OXIDE.app/Data/f998689c79049b"
                if os.path.exists(meta_path):
                    from Crypto.Cipher import AES
                    meta = Path(meta_path).read_bytes()
                    meta_iv = meta[0x20:0x30]
                    meta_ct = meta[0x3C:]
                    meta_ct_aligned = meta_ct[:len(meta_ct) - (len(meta_ct) % 16)]

                    cipher = AES.new(raw_key, AES.MODE_CBC, meta_iv)
                    pt = cipher.decrypt(meta_ct_aligned[:64])
                    print(f"[*] Metadata decrypt attempt:")
                    print(f"    First 16 bytes: {pt[:16].hex()}")
                    print(f"    As u32[0]: {struct.unpack_from('<I', pt, 0)[0]:#x}")
                    if pt[:4] == b'\xAF\x1B\xB1\xFA':
                        print(f"    *** IL2CPP MAGIC FOUND! Metadata decrypted! ***")
                    else:
                        print(f"    (not IL2CPP magic — might need sub_2B3E90 derivation)")
            except Exception as e:
                print(f"[-] Base64 decode failed: {e}")
    except Exception as e:
        print(f"[-] Lookup failed: {e}")

    # Also try other config keys
    for config_key in ["GlobalMetadataRelativePath", "HiddenMetadataPath",
                       "DisableMetadataMagicCorruption"]:
        try:
            ks = emu.create_string(config_key)
            vp = emu.call_address(base + 0x283C38, ks, 0)
            if vp != 0:
                v = emu.read_string(vp)
                print(f"    {config_key} = {v}")
        except:
            pass

    print("\n[*] Done")


if __name__ == '__main__':
    main()
