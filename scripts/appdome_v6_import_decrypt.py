#!/usr/bin/env python3
"""
Appdome v6.26 Import Decryptor

Decrypts all import symbols from the XOR-encrypted blob.
Requires IDA Pro dump of the __ASSETS_hidden segment (decrypted at load time).

Usage:
    1. In IDA Python console, run:
       import ida_bytes
       open('/tmp/assets_hidden.bin','wb').write(ida_bytes.get_bytes(0x780000, 0x4000))
    2. Then run:
       python3 scripts/appdome_v6_import_decrypt.py /tmp/assets_hidden.bin
"""

import struct, sys

def decrypt_imports(assets_data):
    # XOR key (hardcoded at 0x57C518 in __const, NOT in __ASSETS_hidden)
    XOR_KEY = bytes.fromhex('c7347f1d175528182932c41726062890b2aa10f683608f20586f4faff7c4276d')
    
    # Index table: first 490*4 = 1960 bytes of assets_data
    # Blob: starts at offset 0x7A8 (= 0x7807A8 - 0x780000)
    IDX_OFF = 0
    BLOB_OFF = 0x7A8  # 0x7807A8 - 0x780000
    NUM_IMPORTS = 490
    
    offsets = [struct.unpack_from('<I', assets_data, IDX_OFF + i*4)[0] for i in range(NUM_IMPORTS + 1)]
    
    imports = []
    for i in range(NUM_IMPORTS):
        start = offsets[i]
        end = offsets[i + 1]
        if end <= start or end > 0x299C:
            continue
        length = end - start
        # XOR decrypt: key index = (global_blob_offset) % 32
        dec = bytearray(length)
        for j in range(length):
            dec[j] = assets_data[BLOB_OFF + start + j] ^ XOR_KEY[(start + j) % 32]
        dec = dec.rstrip(b'\x00')
        try:
            name = dec.decode('ascii')
            imports.append((i, name))
        except:
            imports.append((i, f'<binary:{dec[:20].hex()}>'))
    
    return imports

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <assets_hidden.bin>")
        print("Dump from IDA: ida_bytes.get_bytes(0x780000, 0x4000)")
        sys.exit(1)
    
    with open(sys.argv[1], 'rb') as f:
        data = f.read()
    
    imports = decrypt_imports(data)
    print(f"Decrypted {len(imports)} imports:")
    for idx, name in imports:
        print(f"  [{idx:3d}] {name}")
    
    # Save
    out = sys.argv[1].rsplit('.', 1)[0] + '_decrypted.txt'
    with open(out, 'w') as f:
        for idx, name in imports:
            f.write(f"{idx}\t{name}\n")
    print(f"\nSaved to {out}")
