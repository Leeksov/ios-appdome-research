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

    print(f"[*] Loading {binary}...")
    module = emu.load_module(binary, exec_init_array=False)
    base = module.base

    print(f"[+] Module loaded at {base:#x}")
    print(f"    sub_281D58 = {base + FUNC_281D58:#x}")

    # Initialize globals
    emu.write_u8(base + BYTE_C05673, 0)      # init flag = not done
    emu.write_u32(base + DWORD_BDC348, 0x4000)  # page size

    # ── Step 1: Emulate sub_281D58 (RSA key derivation) ──
    print(f"\n[*] Calling sub_281D58 (RSA key derive)...")
    try:
        emu.call_address(base + FUNC_281D58)
        print(f"[+] sub_281D58 returned")
    except Exception as e:
        print(f"[-] sub_281D58 failed: {e}")

    # Read result
    result = emu.read_u64(base + QWORD_C05650)
    print(f"[*] qword_C05650 = {result:#x}")

    if result == 0:
        print("[-] Derivation returned NULL")
        return

    # Read crypto context — walk all pointers deep
    print(f"[+] Crypto context at {result:#x}")
    ctx = emu.read_bytes(result, 128)
    print(f"    Context: {ctx[:64].hex()}")

    all_key_candidates = []

    # Extract key bytes from context — follow pointers 2 levels deep
    for off in range(0, 128, 8):
        ptr = struct.unpack_from('<Q', ctx, off)[0]
        if ptr > 0x10000:
            try:
                data = emu.read_bytes(ptr, 128)
                print(f"    +{off}: ptr={ptr:#x} → {data[:32].hex()}")
                all_key_candidates.append((f"ctx+{off}", data))
                # Follow sub-pointers
                for off2 in range(0, 128, 8):
                    ptr2 = struct.unpack_from('<Q', data, off2)[0]
                    if ptr2 > 0x10000:
                        try:
                            data2 = emu.read_bytes(ptr2, 64)
                            if any(b != 0 for b in data2[:32]):
                                all_key_candidates.append((f"ctx+{off}+{off2}", data2))
                                print(f"      +{off2}: ptr={ptr2:#x} → {data2[:32].hex()}")
                        except:
                            pass
            except:
                pass

    # ── Step 2: Try to validate against rulebase ──
    rulebase_path = None
    for candidate in [
        "/Users/leeksov/Downloads/AyuGram Desktop/Payload/OXIDE.app/j1O1pP4cpnaLPxs2xoSf/uTPEauDexK34zwVRiCRp",
    ]:
        if os.path.exists(candidate):
            rulebase_path = candidate
            break

    if rulebase_path:
        from Crypto.Cipher import AES
        rb = Path(rulebase_path).read_bytes()
        iv = rb[0x20:0x30]
        ct = rb[0x3C:]
        ct_aligned = ct[:len(ct) - (len(ct) % 16)]

        print(f"\n[*] Validating against rulebase ({len(ct)} bytes)...")

        # Try ALL candidates from context walk
        import hashlib
        for label, data in all_key_candidates:
            for start in range(0, min(len(data), 96), 8):
                for klen in [32, 16]:
                    if start + klen > len(data):
                        continue
                    key = data[start:start+klen]
                    if all(b == 0 for b in key):
                        continue
                    # Also try SHA-256 of key
                    for test_key in [key, hashlib.sha256(key).digest()[:klen]]:
                        for test_iv in [iv, b'\x00' * 16]:
                            try:
                                cipher = AES.new(test_key, AES.MODE_CBC, test_iv)
                                pt = cipher.decrypt(ct_aligned[:64])
                                printable = sum(1 for b in pt if 32 <= b <= 126)
                                if printable > 48:
                                    print(f"    *** HIT: {label}+{start} ({klen}B)")
                                    print(f"        key = {test_key.hex()}")
                                    print(f"        pt  = {pt[:48]}")
                                    print(f"        printable = {printable}/64")
                            except:
                                pass

    print("\n[*] Done")


if __name__ == '__main__':
    main()
