#!/usr/bin/env python3
"""
Appdome v6.26 Rulebase Decryptor

Derives the AES-256-CBC key from the original (unpatched) libloader binary
and decrypts the rulebase EFS container.

KDF chain:
  1. HMAC(__text section, label) → integrity_hash
  2. HMAC-SHA256(integrity_hash, seed) → authenticated_seed
  3. RSA_public(authenticated_seed) → 32-byte raw_key
  4. SHA-512(salt) + 64-round HMAC-SHA256 KDF → AES-256 key
  5. AES-256-CBC decrypt(key, IV, rulebase_body)

Historical 6.26.11471 model; the shipped 6.26.10882 / 6.27 files decrypt with `adtool config` instead.

Usage:
    python3 appdome_v6_rulebase_decrypt.py <libloader> <rulebase_file> [--seed <64 hex>]
    (default seed: the 6.26.11471 KDF seed)
"""

import argparse, struct, sys, hashlib, hmac
from pathlib import Path
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA

# ── Constants from binary ──

SALT = b'ClLMDAwblMZhGFdHsQuNOYDolsnPNLti'

LABEL_INTEGRITY = bytes.fromhex('67100a2063caf7264f431936aa64a1fd73a09eff9063e881ab94974c3b38bb96')
LABEL_VALIDATION = bytes.fromhex('72a1c5b49822dc9e946b352bf5d74d7dd579312ecc43207095 89dbcdb04f46ef'.replace(' ', ''))

SHA256_IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
             0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

MIXING_SEED = 0x7FCA0A7C
DEFAULT_SEED = 'c51e30d5a1f637b750776b7ef99d1455c6f2a83971c2f8c14646ee990fcdd091'   # 6.26.11471


def extract_text_section(binary_data):
    """Extract __TEXT,__text section from Mach-O binary."""
    ncmds = struct.unpack_from('<I', binary_data, 16)[0]
    off = 32  # past mach_header_64
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', binary_data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = binary_data[off+8:off+24].split(b'\x00')[0]
            if segname == b'__TEXT':
                nsects = struct.unpack_from('<I', binary_data, off+64)[0]
                sect_off = off + 72
                for s in range(nsects):
                    sectname = binary_data[sect_off:sect_off+16].split(b'\x00')[0]
                    if sectname == b'__text':
                        sect_addr = struct.unpack_from('<Q', binary_data, sect_off+32)[0]
                        sect_size = struct.unpack_from('<Q', binary_data, sect_off+40)[0]
                        sect_offset = struct.unpack_from('<I', binary_data, sect_off+48)[0]
                        return binary_data[sect_offset:sect_offset+sect_size]
                    sect_off += 80
        off += cmdsize
    return None


def compute_integrity_hmac(binary_data, label):
    """Stage 1: HMAC of __text section with given label as key."""
    text_section = extract_text_section(binary_data)
    if text_section is None:
        raise ValueError("Could not find __TEXT,__text section")
    return hmac.new(label, text_section, hashlib.sha256).digest()


def hmac_sha256_seed(integrity_hash, seed):
    """Stage 2: HMAC-SHA256(key=integrity_hash, msg=seed)."""
    return hmac.new(integrity_hash, seed, hashlib.sha256).digest()


def rsa_public_operation(pem_data, authenticated_seed):
    """Stage 3: RSA public-key operation on authenticated seed."""
    key = RSA.import_key(pem_data)
    # RSA "encrypt" with public key = modular exponentiation
    seed_int = int.from_bytes(authenticated_seed, 'big')
    # Pad to modulus size if needed
    mod_size = (key.n.bit_length() + 7) // 8
    result_int = pow(seed_int, key.e, key.n)
    result_bytes = result_int.to_bytes(mod_size, 'big')
    return result_bytes[:32]  # First 32 bytes


def mixing_loop_64():
    """64-round mixing loop — determines hash path selection."""
    # SHA-512 IV qword[5] low dword (LE on ARM64)
    sha512_iv5_lo = 0x2B3E6C1F  # low 32 bits of SHA-512 H[5]

    state = MIXING_SEED
    for i in range(64):
        bits = (state >> 12) & 0x60
        if bits != 0:
            state |= 0x10202010
        else:
            state |= 0x70020000
        state &= 0xFFFFFFFF

        if (bits & (bits - 1)) == 0:  # power of 2 or 0
            state = (sha512_iv5_lo + (~state & 0xFFFFFFFF)) & 0xFFFFFFFF

        div3 = (0xAAAAAAAB * state) & 0xFFFFFFFFFFFFFFFF
        if (div3 >> 9) & 0xFFFFFFFF <= 0x2AAAAA:
            state = (state + SHA256_IV[i & 7]) & 0xFFFFFFFF

        if (state & 3) != 0:
            state = (~(2 * state)) & 0xFFFFFFFC

    return state


def kdf_derive_key(raw_key_32, salt):
    """Stage 4: SHA-512(salt) + HMAC-SHA256 KDF expansion."""
    # Compute SHA-512 of salt as intermediate
    sha512_salt = hashlib.sha512(salt).digest()

    # HMAC-SHA256 expansion (up to 64 rounds)
    derived = raw_key_32
    for i in range(64):
        derived = hmac.new(sha512_salt[:32], derived + salt, hashlib.sha256).digest()

    return derived[:32]


def decrypt_rulebase(seed, binary_path, rulebase_path):
    """Full KDF chain → AES-256-CBC decrypt."""
    binary_data = Path(binary_path).read_bytes()
    rulebase_data = Path(rulebase_path).read_bytes()

    print(f"[*] Binary: {len(binary_data)} bytes")
    print(f"[*] Rulebase: {len(rulebase_data)} bytes")

    # Extract RSA PEM from binary
    pem_start = binary_data.find(b'-----BEGIN PUBLIC KEY-----')
    pem_end = binary_data.find(b'-----END PUBLIC KEY-----') + len(b'-----END PUBLIC KEY-----')
    if pem_start < 0:
        raise ValueError("RSA PEM not found in binary")
    pem_data = binary_data[pem_start:pem_end]
    print(f"[+] RSA PEM found at offset {pem_start:#x}")

    # Parse rulebase header
    magic = struct.unpack_from('<I', rulebase_data, 0)[0]
    version = struct.unpack_from('<I', rulebase_data, 4)[0]
    header_size = struct.unpack_from('<I', rulebase_data, 8)[0]
    iv = rulebase_data[0x20:0x30]
    print(f"[+] Rulebase: magic={magic:#x} version={version} header={header_size:#x}")
    print(f"    IV: {iv.hex()}")

    # Stage 1: Integrity HMAC
    print(f"\n[*] Stage 1: Computing integrity HMAC of __text section...")
    integrity = compute_integrity_hmac(binary_data, LABEL_INTEGRITY)
    print(f"    integrity = {integrity.hex()}")

    # Stage 2: HMAC-SHA256(integrity, seed)
    print(f"[*] Stage 2: HMAC-SHA256(integrity, seed)...")
    auth_seed = hmac_sha256_seed(integrity, seed)
    print(f"    auth_seed = {auth_seed.hex()}")

    # Stage 3: RSA public operation
    print(f"[*] Stage 3: RSA public key operation...")
    raw_key = rsa_public_operation(pem_data, auth_seed)
    print(f"    raw_key = {raw_key.hex()}")

    # Stage 4: KDF
    print(f"[*] Stage 4: KDF expansion...")
    mixing_result = mixing_loop_64()
    print(f"    mixing_loop result = {mixing_result:#010x}")
    aes_key = kdf_derive_key(raw_key, SALT)
    print(f"    AES key = {aes_key.hex()}")

    # Stage 5: AES-256-CBC decrypt
    print(f"\n[*] Stage 5: AES-256-CBC decrypting rulebase body...")
    ciphertext = rulebase_data[header_size:]
    # Align to 16 bytes
    ct_aligned = ciphertext[:len(ciphertext) - (len(ciphertext) % 16)]

    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    plaintext = cipher.decrypt(ct_aligned[:64])

    first_int = struct.unpack('<I', plaintext[:4])[0]
    printable = sum(1 for b in plaintext[4:20] if 32 <= b < 127)

    print(f"    first_int = {first_int} ({first_int:#x})")
    print(f"    printable chars in [4:20] = {printable}")
    print(f"    first 32 bytes: {plaintext[:32].hex()}")

    if first_int < len(rulebase_data) and printable >= 4:
        print(f"\n[+] *** DECRYPTION LOOKS VALID! ***")
        # Full decrypt
        plaintext_full = cipher.decrypt(ct_aligned)

        # Search for config keys
        import re
        strings = re.findall(b'[A-Za-z][A-Za-z0-9_]{6,}', plaintext_full[:4096])
        if strings:
            print(f"    Config keys found:")
            for s in strings[:20]:
                print(f"      {s.decode()}")

        out_path = rulebase_path + '.dec'
        Path(out_path).write_bytes(plaintext_full)
        print(f"\n[+] Saved decrypted rulebase to {out_path}")
    else:
        print(f"\n[-] Decryption may have wrong key (high entropy output)")
        print(f"    Trying alternative KDF parameters...")

        # Try raw_key directly as AES key
        cipher2 = AES.new(raw_key, AES.MODE_CBC, iv)
        pt2 = cipher2.decrypt(ct_aligned[:64])
        fi2 = struct.unpack('<I', pt2[:4])[0]
        if fi2 < len(rulebase_data):
            print(f"    raw_key direct: first_int={fi2}")

        # Try auth_seed as AES key
        cipher3 = AES.new(auth_seed, AES.MODE_CBC, iv)
        pt3 = cipher3.decrypt(ct_aligned[:64])
        fi3 = struct.unpack('<I', pt3[:4])[0]
        if fi3 < len(rulebase_data):
            print(f"    auth_seed direct: first_int={fi3}")


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description="6.26.11471 rulebase KDF chain (historical)")
    ap.add_argument("libloader")
    ap.add_argument("rulebase")
    ap.add_argument("--seed", default=DEFAULT_SEED, help="32-byte KDF seed of the build, hex (default: 6.26.11471)")
    a = ap.parse_args()
    seed = bytes.fromhex(a.seed)
    if len(seed) != 32:
        ap.error("--seed must be 64 hex characters")
    decrypt_rulebase(seed, a.libloader, a.rulebase)
