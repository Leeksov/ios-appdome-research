#!/usr/bin/env python3
"""
Direct TLV parser call: skip sub_281DA8 entirely, call sub_288410 directly
with the RSA-derived key context. Hook sub_2A1704 (AES engine) to capture
the actual key schedule used for decryption.
"""

import struct, sys, os, re, hashlib
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import *

from chomper import Chomper
from chomper.const import ARCH_ARM64, OS_IOS


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "oxide_1.13.1019_libloader/libloader"
    rootfs = sys.argv[2] if len(sys.argv) > 2 else "/Users/leeksov/rootfs/ios"

    emu = Chomper(arch=ARCH_ARM64, os_type=OS_IOS, rootfs_path=rootfs, trace_symbol_calls=False)
    for sym in ["__ZNSt3__18ios_base4InitC2Ev", "__ZNSt3__19DoIOSInitC2Ev"]:
        try: emu.add_interceptor(sym, lambda emu: None)
        except: pass

    module = emu.load_module(binary, exec_init_array=False)
    base = module.base
    print(f"[+] Loaded at {base:#x}")

    # Full import cache
    import_by_idx = {}
    with open("data/Appdome_imports.txt") as f:
        for line in f:
            m = re.match(r'0x[0-9a-f]+ index: (\d+), (.+)', line.strip())
            if m: import_by_idx[int(m.group(1))] = m.group(2)
    max_idx = max(import_by_idx.keys()) + 1
    cache_buf = emu.create_buffer(max_idx * 8)
    emu.write_u64(base + 0xC0A390, cache_buf)
    emu.write_u64(base + 0xC0A398, cache_buf)
    resolved = 0
    for idx, sym_name in import_by_idx.items():
        for prefix in ['_', '']:
            try:
                sym = emu.get_symbol(prefix + sym_name)
                if sym:
                    emu.write_u64(cache_buf + idx * 8, sym.address)
                    resolved += 1
                    break
            except: pass
    print(f"    Imports: {resolved}/{len(import_by_idx)}")

    # Critical hooks
    def hook_memcpy(*a):
        d, s, n = emu.get_arg(0), emu.get_arg(1), emu.get_arg(2)
        if d and s and 0 < n < 0x10000000:
            emu.write_bytes(d, emu.read_bytes(s, n))
        emu.set_retval(d)
    emu.add_interceptor(base + 0x8D0A74, hook_memcpy)
    def hook_bzero(*a):
        d, n = emu.get_arg(0), emu.get_arg(1)
        if d and 0 < n < 0x10000000:
            emu.write_bytes(d, b'\x00' * n)
        emu.set_retval(d)
    emu.add_interceptor(base + 0x8D036C, hook_bzero)
    emu.add_interceptor(base + 0xE43C0, lambda *a: emu.set_retval(0))
    emu.add_interceptor(base + 0x2240DC, lambda *a: None)
    emu.add_interceptor(base + 0x29DAF4, lambda *a: emu.set_retval(emu.get_arg(0)))
    emu.add_interceptor(base + 0x29F0CC, lambda *a: emu.set_retval(7))
    emu.add_interceptor(base + 0x8D0A38, lambda *a: emu.set_retval(0))

    # Patch SHA compress (crypto extensions)
    MOV1_RET = b'\x20\x00\x80\x52\xC0\x03\x5F\xD6'
    emu.write_bytes(base + 0x130F40, MOV1_RET)  # SHA-256 compress
    emu.write_bytes(base + 0x133280, MOV1_RET)  # SHA-512 compress

    # Globals
    emu.write_u8(base + 0xC05673, 0)
    emu.write_u32(base + 0xBDC348, 0x4000)
    emu.write_u32(base + 0xC1E048, 0)
    emu.write_u64(base + 0xBDB796, emu.read_u64(base + 0xBDB796) & ~1)

    # RSA derive
    print(f"[*] RSA key derivation...")
    emu.call_address(base + 0x281D58)
    rsa_ctx = emu.read_u64(base + 0xC05650)
    print(f"    qword_C05650 = {rsa_ctx:#x}")

    # Hook AES engine to capture key schedule
    aes_calls = []
    def aes_hook(uc, address, size, user_data):
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        x3 = uc.reg_read(UC_ARM64_REG_X3)
        lr = uc.reg_read(UC_ARM64_REG_LR) - base
        try:
            data_in = bytes(uc.mem_read(x2, min(64, 4096)))
            ks = bytes(uc.mem_read(x0, 32)) if x0 > 0x10000 else b''
            aes_calls.append({
                'ks_ptr': x0, 'x1': x1, 'data_ptr': x2, 'x3': x3,
                'lr': lr, 'data_preview': data_in[:32], 'ks_preview': ks[:32]
            })
        except:
            aes_calls.append({'ks_ptr': x0, 'x1': x1, 'data_ptr': x2, 'lr': lr})
    emu.uc.hook_add(UC_HOOK_CODE, aes_hook,
                    begin=base + 0x2A1704, end=base + 0x2A1704 + 4)

    # Load rulebase
    rb_path = "/Users/leeksov/Downloads/AyuGram Desktop/Payload/OXIDE.app/j1O1pP4cpnaLPxs2xoSf/uTPEauDexK34zwVRiCRp"
    rb_data = Path(rb_path).read_bytes()
    print(f"[*] Rulebase: {len(rb_data)} bytes")

    # Get key container
    container = emu.call_address(base + 0x8ABA10)
    v8 = emu.read_u64(container)  # deref → isa pointer (wrong in Chomper)
    print(f"    Container: {container:#x}, *container = {v8:#x}")

    # The RSA context has the actual key. In real code, sub_8AD198(container)
    # would return the key data pointer. Let's try using rsa_ctx directly.

    # Create buffer with rulebase data (skip first byte, sub_288410 expects blob+1)
    blob = emu.create_buffer(len(rb_data))
    emu.write_bytes(blob, rb_data)

    # Alloc dict structure (0x28 bytes = 5 qwords)
    dict_buf = emu.create_buffer(0x28)

    # Try calling sub_288410 directly with the RSA context as key
    print(f"\n[*] Calling sub_288410 (TLV parser)...")
    print(f"    data = blob + 1, size = {rb_data[0] - 5 if rb_data[0] > 5 else len(rb_data) - 5}")

    # What size does sub_288410 expect?
    # From decompiled: v10 = sub_288410(v9, v60+1, *v60-5, v8, v62[0])
    # If v60 is char*: size = rb_data[0] - 5 = 0xE1 - 5 = 220
    # If v60 is int*: size = 0x10FF1CE1 - 5 = way too big
    # Let's try 220

    try:
        result = emu.call_address(base + 0x288410,
                                  dict_buf,        # a1 = dict
                                  blob + 1,         # a2 = data (skip 1st byte)
                                  220,              # a3 = size (0xE1 - 5 = 220)
                                  rsa_ctx,          # a4 = key context
                                  container)        # a5 = key container
        print(f"    sub_288410 returned: {result:#x}")
    except Exception as e:
        print(f"    sub_288410 failed: {e}")

    # Print AES engine calls
    if aes_calls:
        print(f"\n[*] AES engine was called {len(aes_calls)} times!")
        for i, call in enumerate(aes_calls[:5]):
            print(f"  [{i}] ks={call.get('ks_ptr', 0):#x} data={call.get('data_preview', b'').hex()[:32]} from={call.get('lr', 0):#x}")
    else:
        print(f"\n[-] AES engine never called — key expansion likely failed")

    # Check dictionary
    dict_ptr = emu.read_u64(dict_buf)
    print(f"\n[*] dict_buf[0] = {dict_ptr:#x}")
    if dict_ptr > 0x10000:
        try:
            data = emu.read_bytes(dict_ptr, 64)
            print(f"    Dict data: {data[:32].hex()}")
        except:
            pass


if __name__ == '__main__':
    main()
