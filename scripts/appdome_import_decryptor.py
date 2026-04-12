#!/usr/bin/env python3
"""
Appdome Encrypted Import Decryptor
===================================
Decrypts obfuscated system imports in Appdome-protected iOS Mach-O binaries.

Appdome stores real symbol names in an AES-256-CBC encrypted blob.
This script extracts the key, IV, and ciphertext from the binary,
decrypts them, and maps encrypted import names to their real names.

Usage:
    python appdome_import_decryptor.py <path_to_macho_binary>
    python appdome_import_decryptor.py <path_to_macho_binary> --ida-script  # Generate IDA Python rename script
    python appdome_import_decryptor.py <path_to_macho_binary> --json        # Output as JSON

Requirements:
    pip install pycryptodome
"""

import struct
import sys
import json
import argparse
from pathlib import Path

try:
    from Crypto.Cipher import AES
except ImportError:
    print("ERROR: pycryptodome required. Install: pip install pycryptodome")
    sys.exit(1)


# ─── Mach-O Parsing ──────────────────────────────────────────────────────────

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
MH_MAGIC_64 = 0xFEEDFACF


def read_uleb128(data, pos):
    result = 0
    shift = 0
    while pos < len(data):
        b = data[pos]; pos += 1
        result |= (b & 0x7f) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, pos


def parse_macho_segments(f, ncmds, offset):
    """Parse LC_SEGMENT_64 commands to build virtual address map."""
    segments = []
    sections = {}
    for _ in range(ncmds):
        f.seek(offset)
        cmd, cmdsize = struct.unpack('<II', f.read(8))
        if cmd == LC_SEGMENT_64:
            f.seek(offset + 8)
            segname = f.read(16).split(b'\x00')[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack('<QQQQ', f.read(32))
            maxprot, initprot, nsects, flags = struct.unpack('<IIII', f.read(16))
            segments.append({
                'name': segname, 'vmaddr': vmaddr, 'vmsize': vmsize,
                'fileoff': fileoff, 'filesize': filesize
            })
            for _ in range(nsects):
                sect = f.read(80)
                sname = sect[:16].split(b'\x00')[0].decode()
                sseg = sect[16:32].split(b'\x00')[0].decode()
                saddr, ssize, soff = struct.unpack('<QQI', sect[32:52])
                sections[sname] = {
                    'addr': saddr, 'size': ssize, 'offset': soff, 'segment': sseg
                }
        offset += cmdsize
    return segments, sections


def find_dyld_info(f, ncmds, offset):
    """Find LC_DYLD_INFO / LC_DYLD_INFO_ONLY and return bind/lazy_bind info."""
    for _ in range(ncmds):
        f.seek(offset)
        cmd, cmdsize = struct.unpack('<II', f.read(8))
        if cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            f.seek(offset)
            data = f.read(48)
            fields = struct.unpack('<IIIIIIIIIIII', data)
            return {
                'bind_off': fields[4], 'bind_size': fields[5],
                'lazy_bind_off': fields[8], 'lazy_bind_size': fields[9]
            }
        offset += cmdsize
    return None


def va_to_fileoff(segments, va):
    """Convert virtual address to file offset."""
    for seg in segments:
        if seg['vmaddr'] <= va < seg['vmaddr'] + seg['vmsize']:
            return seg['fileoff'] + (va - seg['vmaddr'])
    return None


# ─── Appdome Crypto Blob Finder ──────────────────────────────────────────────

def find_aes_params_by_pattern(f, segments, text_seg):
    """
    Find AES key, IV, and encrypted blob by scanning for the decryption pattern.

    The Appdome resolver typically:
    1. Allocates 0x100000 bytes
    2. Copies encrypted data from a known offset
    3. Calls AES decrypt with key + IV

    We search for the encrypted blob (large block of high-entropy data)
    and the key/IV (referenced nearby in code).
    """
    # Strategy: scan __DATA segment for the encrypted blob
    # The blob is 0x100000 bytes and starts right after __TEXT content
    data_seg = None
    for seg in segments:
        if seg['name'] == '__DATA':
            data_seg = seg
            break

    if not data_seg:
        return None, None, None

    # Read portions of DATA to find high-entropy regions
    # The encrypted blob and key/IV are typically in __DATA or end of __TEXT
    return None, None, None


def find_aes_params_heuristic(f, file_size, segments):
    """
    Heuristic search for AES-256-CBC parameters in Appdome binaries.

    Known layout pattern:
    - Encrypted blob: large (0x100000) high-entropy block in __TEXT or __DATA
    - AES key: 32 bytes, typically 0x100000 bytes after blob start
    - AES IV: 16 bytes, follows key area or is nearby

    Returns: (key_offset, iv_offset, blob_offset, blob_size) as file offsets
    """
    # Scan for references to 0x100000 in ARM64 code (MOV instructions)
    # Pattern: MOV Xn, #0x100000 -> encoding contains this immediate

    # Alternative: brute-force search for the blob by trying candidate
    # key/IV/blob combinations and checking if decryption yields printable strings

    return None


# ─── Encrypted Import Extraction ─────────────────────────────────────────────

def extract_encrypted_imports_from_lazy_bind(f, dyld_info):
    """Parse lazy_bind_info to extract encrypted import names."""
    if not dyld_info or dyld_info['lazy_bind_size'] == 0:
        return []

    f.seek(dyld_info['lazy_bind_off'])
    data = f.read(dyld_info['lazy_bind_size'])

    imports = []
    pos = 0
    cur_sym = ""
    cur_lib = 0
    cur_seg = 0
    cur_off = 0

    while pos < len(data):
        byte = data[pos]; opcode = byte & 0xF0; imm = byte & 0x0F; pos += 1

        if opcode == 0x00:  # DONE
            cur_sym = ""
        elif opcode == 0x10:  # SET_DYLIB_ORDINAL_IMM
            cur_lib = imm
        elif opcode == 0x20:  # SET_DYLIB_ORDINAL_ULEB
            cur_lib, pos = read_uleb128(data, pos)
        elif opcode == 0x30:  # SET_DYLIB_SPECIAL_IMM
            cur_lib = -imm if imm else 0
        elif opcode == 0x40:  # SET_SYMBOL_TRAILING_FLAGS
            end = data.index(0, pos)
            cur_sym = data[pos:end].decode('ascii', errors='replace')
            pos = end + 1
        elif opcode == 0x50:  # SET_TYPE_IMM
            pass
        elif opcode == 0x60:  # SET_ADDEND_SLEB
            _, pos = read_uleb128(data, pos)
        elif opcode == 0x70:  # SET_SEGMENT_AND_OFFSET_ULEB
            cur_seg = imm
            cur_off, pos = read_uleb128(data, pos)
        elif opcode == 0x80:  # ADD_ADDR_ULEB
            val, pos = read_uleb128(data, pos)
            cur_off += val
        elif opcode == 0x90:  # DO_BIND
            if cur_sym:
                is_encrypted = not cur_sym.startswith('_')
                imports.append({
                    'name': cur_sym,
                    'lib_ordinal': cur_lib,
                    'encrypted': is_encrypted
                })
            cur_off += 8

    # Deduplicate (Appdome duplicates each entry)
    seen = set()
    unique = []
    for imp in imports:
        if imp['name'] not in seen:
            seen.add(imp['name'])
            unique.append(imp)

    return unique


# ─── Main Decryptor ──────────────────────────────────────────────────────────

class AppdomeDecryptor:
    def __init__(self, binary_path):
        self.path = Path(binary_path)
        self.segments = []
        self.sections = {}
        self.dyld_info = None
        self.ncmds = 0

        # AES parameters (file offsets)
        self.key_va = None
        self.iv_va = None
        self.blob_va = None
        self.blob_size = 0x100000

        # Results
        self.decrypted_symbols = []
        self.encrypted_imports = []
        self.mapping = {}  # encrypted_name -> decrypted_name

    def parse(self):
        """Parse the Mach-O binary and extract all needed info."""
        with open(self.path, 'rb') as f:
            magic = struct.unpack('<I', f.read(4))[0]
            if magic != MH_MAGIC_64:
                raise ValueError(f"Not a 64-bit Mach-O (magic: {hex(magic)})")

            f.seek(0)
            header = f.read(32)
            _, _, _, _, self.ncmds, _, _, _ = struct.unpack('<IIIIIIII', header)

            self.segments, self.sections = parse_macho_segments(f, self.ncmds, 32)

            # Re-read for dyld info
            self.dyld_info = find_dyld_info(f, self.ncmds, 32)

            # Extract encrypted imports
            self.encrypted_imports = extract_encrypted_imports_from_lazy_bind(f, self.dyld_info)

    def set_crypto_params(self, key_va, iv_va, blob_va, blob_size=0x100000):
        """
        Set AES decryption parameters (virtual addresses).

        Find these by looking at the Appdome resolver function in IDA:
        - The function that calls AES decrypt with a 0x100000-byte buffer
        - key_va: address of the 32-byte AES key
        - iv_va: address of the 16-byte AES IV
        - blob_va: address of the encrypted symbol blob
        """
        self.key_va = key_va
        self.iv_va = iv_va
        self.blob_va = blob_va
        self.blob_size = blob_size

    def auto_find_crypto_params(self):
        """
        Attempt to automatically find AES parameters.

        Searches for the pattern: large encrypted blob referenced with 0x100000 size,
        followed by 32-byte key and 16-byte IV nearby.
        """
        with open(self.path, 'rb') as f:
            # Read entire file for scanning
            f.seek(0)
            file_data = f.read()

        # Strategy 1: Find cross-references to known Appdome strings
        appdome_marker = b'AppdomeInitSecret'
        marker_pos = file_data.find(appdome_marker)

        # Strategy 2: Search for the 0x100000 immediate in ARM64 code
        # MOV X2, #0x100000 is a common pattern before memcpy of the blob
        # ARM64: MOVZ Xn, #imm16, LSL #shift

        # Strategy 3: Entropy-based search
        # The encrypted blob is 1MB of high-entropy data
        # Scan in 0x1000 chunks, find regions with consistently high entropy

        import math

        def entropy(data):
            if not data:
                return 0
            freq = [0] * 256
            for b in data:
                freq[b] += 1
            ent = 0.0
            for c in freq:
                if c > 0:
                    p = c / len(data)
                    ent -= p * math.log2(p)
            return ent

        # Find high-entropy region of ~1MB
        chunk = 0x10000  # 64KB chunks
        candidates = []

        for off in range(0, len(file_data) - chunk, chunk):
            ent = entropy(file_data[off:off + chunk])
            if ent > 7.9:  # Very high entropy = likely encrypted
                candidates.append(off)

        if not candidates:
            print("[-] Could not find encrypted blob by entropy")
            return False

        # Find contiguous high-entropy region
        blob_start = candidates[0]
        blob_end = blob_start
        for i in range(1, len(candidates)):
            if candidates[i] == candidates[i-1] + chunk:
                blob_end = candidates[i] + chunk
            else:
                if blob_end - blob_start >= 0x80000:  # At least 512KB
                    break
                blob_start = candidates[i]
                blob_end = candidates[i]

        actual_size = blob_end - blob_start + chunk
        if actual_size < 0x80000:
            print(f"[-] Largest high-entropy region is only {actual_size:#x} bytes")
            return False

        print(f"[+] Found encrypted blob candidate: file offset {blob_start:#x}, size {actual_size:#x}")

        # Convert file offset to VA
        blob_va = None
        for seg in self.segments:
            if seg['fileoff'] <= blob_start < seg['fileoff'] + seg['filesize']:
                blob_va = seg['vmaddr'] + (blob_start - seg['fileoff'])
                break

        if not blob_va:
            print("[-] Could not convert blob offset to VA")
            return False

        # Try to find key and IV near the blob
        # Key is typically 0x100000 bytes after blob in the same segment,
        # or in the __DATA segment
        # Try common offsets
        test_blob_size = min(actual_size, 0x100000)

        # Search for key/IV by trying decryption with candidate key/IV locations
        # Key is 32 bytes, IV is 16 bytes
        # They're typically within a few MB of the blob

        search_start = max(0, blob_start - 0x200000)
        search_end = min(len(file_data), blob_start + test_blob_size + 0x200000)

        blob_data = file_data[blob_start:blob_start + test_blob_size]

        # Try key positions at aligned addresses
        print("[*] Searching for AES key and IV (this may take a moment)...")

        for key_off in range(blob_start + test_blob_size, search_end - 48, 0x10):
            key = file_data[key_off:key_off + 32]

            # Skip all-zero or low-entropy keys
            if key == b'\x00' * 32 or len(set(key)) < 8:
                continue

            # Try IV at common positions relative to key
            for iv_delta in [0x40000, 0x20000, 0x10000, 32, 48, -16, -32]:
                iv_off = key_off + iv_delta
                if iv_off < 0 or iv_off + 16 > len(file_data):
                    continue
                iv = file_data[iv_off:iv_off + 16]
                if iv == b'\x00' * 16:
                    continue

                try:
                    cipher = AES.new(key, AES.MODE_CBC, iv)
                    pt = cipher.decrypt(blob_data[:64])
                    # Check if decryption looks like symbol names
                    if pt[0:1] == b'_' and 0 in pt[:32]:
                        printable = sum(1 for b in pt[:64] if 32 <= b <= 126 or b == 0)
                        if printable > 55:
                            key_va_found = None
                            iv_va_found = None
                            for seg in self.segments:
                                if seg['fileoff'] <= key_off < seg['fileoff'] + seg['filesize']:
                                    key_va_found = seg['vmaddr'] + (key_off - seg['fileoff'])
                                if seg['fileoff'] <= iv_off < seg['fileoff'] + seg['filesize']:
                                    iv_va_found = seg['vmaddr'] + (iv_off - seg['fileoff'])

                            self.key_va = key_va_found
                            self.iv_va = iv_va_found
                            self.blob_va = blob_va
                            self.blob_size = test_blob_size

                            sample = pt[:32].split(b'\x00')[0].decode('ascii', errors='replace')
                            print(f"[+] Found AES key at VA {key_va_found:#x} (file {key_off:#x})")
                            print(f"[+] Found AES IV at VA {iv_va_found:#x} (file {iv_off:#x})")
                            print(f"[+] Blob VA: {blob_va:#x}, size: {test_blob_size:#x}")
                            print(f"[+] Decryption sample: {sample}")
                            return True
                except:
                    continue

        print("[-] Auto-detection failed. Use --key-va, --iv-va, --blob-va manually.")
        return False

    def decrypt(self):
        """Decrypt the symbol blob using AES-256-CBC."""
        if not all([self.key_va, self.iv_va, self.blob_va]):
            raise ValueError("Crypto parameters not set. Call set_crypto_params() or auto_find_crypto_params() first.")

        with open(self.path, 'rb') as f:
            key_off = va_to_fileoff(self.segments, self.key_va)
            iv_off = va_to_fileoff(self.segments, self.iv_va)
            blob_off = va_to_fileoff(self.segments, self.blob_va)

            f.seek(key_off); key = f.read(32)
            f.seek(iv_off); iv = f.read(16)
            f.seek(blob_off); ct = f.read(self.blob_size)

        cipher = AES.new(key, AES.MODE_CBC, iv)
        pt = cipher.decrypt(ct)

        # Extract null-terminated symbol strings
        self.decrypted_symbols = []
        i = 0
        while i < len(pt):
            if pt[i] == 0:
                i += 1
                continue
            end = pt.index(0, i) if 0 in pt[i:] else len(pt)
            if all(32 <= c <= 126 for c in pt[i:end]):
                self.decrypted_symbols.append(pt[i:end].decode('ascii'))
            else:
                break
            i = end + 1

        print(f"[+] Decrypted {len(self.decrypted_symbols)} symbols")

    def build_mapping(self):
        """Map encrypted import names to decrypted symbols (sequential order)."""
        enc_only = [imp for imp in self.encrypted_imports if imp['encrypted']]

        for i, imp in enumerate(enc_only):
            if i < len(self.decrypted_symbols):
                self.mapping[imp['name']] = self.decrypted_symbols[i]

        print(f"[+] Mapped {len(self.mapping)} encrypted imports to real names")

    def print_mapping(self):
        """Print the encrypted -> decrypted mapping."""
        print(f"\n{'='*80}")
        print(f"  APPDOME ENCRYPTED IMPORT MAPPING ({len(self.mapping)} symbols)")
        print(f"{'='*80}\n")

        # Group by category
        categories = {
            'ObjC Runtime': [], 'Security/Crypto': [], 'System': [],
            'CoreFoundation': [], 'Swift': [], 'C Standard': [], 'Other': []
        }

        for enc, dec in sorted(self.mapping.items(), key=lambda x: x[1]):
            if 'objc_' in dec or 'class_' in dec or 'sel_' in dec or 'method_' in dec:
                categories['ObjC Runtime'].append((enc, dec))
            elif 'CC_' in dec or 'CCH' in dec or 'Sec' in dec or 'kSec' in dec:
                categories['Security/Crypto'].append((enc, dec))
            elif dec.startswith('_$s'):
                categories['Swift'].append((enc, dec))
            elif dec.startswith('_CF') or dec.startswith('_kCF'):
                categories['CoreFoundation'].append((enc, dec))
            elif any(dec.startswith(p) for p in ['_malloc', '_free', '_mem', '_str', '_printf',
                    '_open', '_close', '_read', '_write', '_mmap', '_munmap', '_dlsym',
                    '_dlopen', '_pthread', '_dispatch', '_sysctl', '_getpid', '_fork',
                    '_exit', '_abort', '_kill', '_ptrace', '_stat', '_access']):
                categories['System'].append((enc, dec))
            elif any(dec.startswith(p) for p in ['_log', '_exp', '_sin', '_cos', '_sqrt',
                    '_fmod', '_ceil', '_floor', '_pow', '_fopen', '_fclose', '_fread',
                    '_fwrite', '_fseek', '_sscanf', '_sprintf']):
                categories['C Standard'].append((enc, dec))
            else:
                categories['Other'].append((enc, dec))

        for cat, items in categories.items():
            if items:
                print(f"\n  --- {cat} ({len(items)}) ---")
                for enc, dec in items:
                    print(f"    {enc:40s} -> {dec}")

    def print_security_symbols(self):
        """Print security-related symbols that indicate tampering checks."""
        print(f"\n{'='*80}")
        print(f"  SECURITY / ANTI-TAMPERING SYMBOLS")
        print(f"{'='*80}\n")

        security_keywords = [
            'sysctl', 'ptrace', 'getpid', 'getppid', 'fork', 'kill',
            'csops', 'task_', 'mach_', 'thread_', 'exception',
            'dlsym', 'dlopen', 'dladdr', '_exit', 'abort',
            'CC_SHA', 'CC_MD5', 'CCCrypt', 'CCHmac',
            'SecKey', 'SecItem', 'SecAccess',
            'stat', 'access', 'open', 'lstat', 'readlink',
            'IOKit', 'sandbox'
        ]

        for sym in self.decrypted_symbols:
            for kw in security_keywords:
                if kw.lower() in sym.lower():
                    # Find the encrypted name
                    enc_name = next((e for e, d in self.mapping.items() if d == sym), "N/A")
                    print(f"  {sym:45s}  (was: {enc_name})")
                    break

    def generate_ida_script(self, output_path=None):
        """Generate an IDA Python script that renames all encrypted imports."""
        lines = [
            '"""',
            'Appdome Encrypted Import Renamer - Auto-generated',
            'Run this script in IDA Pro to rename all encrypted imports.',
            '"""',
            'import ida_name, idaapi',
            '',
            '# Encrypted name -> Decrypted name mapping',
            'IMPORT_MAP = {',
        ]

        for enc, dec in sorted(self.mapping.items()):
            lines.append(f'    {enc!r}: {dec!r},')

        lines.extend([
            '}',
            '',
            'class IC:',
            '    def __init__(self): self.entries = []',
            '    def cb(self, ea, name, ordinal):',
            '        self.entries.append((ea, name)); return True',
            '',
            'def rename_imports():',
            '    c = IC()',
            '    renamed = 0',
            '    nimps = idaapi.get_import_module_qty()',
            '    for i in range(nimps):',
            '        c.entries = []',
            '        idaapi.enum_import_names(i, c.cb)',
            '        for ea, name in c.entries:',
            '            if name in IMPORT_MAP:',
            '                real = IMPORT_MAP[name]',
            '                if ida_name.set_name(ea, real, ida_name.SN_FORCE | ida_name.SN_NOWARN):',
            '                    renamed += 1',
            '    print(f"[+] Renamed {renamed} imports")',
            '',
            'rename_imports()',
        ])

        script = '\n'.join(lines)

        if output_path:
            Path(output_path).write_text(script)
            print(f"[+] IDA script saved to: {output_path}")

        return script

    def to_json(self):
        """Export mapping as JSON."""
        return json.dumps({
            'binary': str(self.path),
            'crypto': {
                'key_va': hex(self.key_va) if self.key_va else None,
                'iv_va': hex(self.iv_va) if self.iv_va else None,
                'blob_va': hex(self.blob_va) if self.blob_va else None,
                'blob_size': hex(self.blob_size),
            },
            'total_decrypted': len(self.decrypted_symbols),
            'total_encrypted_imports': len(self.encrypted_imports),
            'total_mapped': len(self.mapping),
            'mapping': self.mapping,
            'all_decrypted_symbols': self.decrypted_symbols,
        }, indent=2)


# ─── CLI ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description='Decrypt Appdome-obfuscated iOS imports',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Auto-detect and decrypt:
  %(prog)s UnityFramework

  # With known addresses (from IDA):
  %(prog)s UnityFramework --key-va 0xAD4A80 --iv-va 0xB14AA0 --blob-va 0x9D4A80

  # Generate IDA rename script:
  %(prog)s UnityFramework --ida-script rename_imports.py

  # Output JSON mapping:
  %(prog)s UnityFramework --json > imports.json
"""
    )

    parser.add_argument('binary', help='Path to Appdome-protected Mach-O binary')
    parser.add_argument('--key-va', type=lambda x: int(x, 0), help='AES key virtual address')
    parser.add_argument('--iv-va', type=lambda x: int(x, 0), help='AES IV virtual address')
    parser.add_argument('--blob-va', type=lambda x: int(x, 0), help='Encrypted blob virtual address')
    parser.add_argument('--blob-size', type=lambda x: int(x, 0), default=0x100000,
                        help='Encrypted blob size (default: 0x100000)')
    parser.add_argument('--ida-script', metavar='PATH', help='Generate IDA Python rename script')
    parser.add_argument('--json', action='store_true', help='Output as JSON')
    parser.add_argument('--security', action='store_true', help='Show only security-related symbols')

    args = parser.parse_args()

    if not Path(args.binary).exists():
        print(f"ERROR: File not found: {args.binary}")
        sys.exit(1)

    dec = AppdomeDecryptor(args.binary)

    print(f"[*] Parsing Mach-O: {args.binary}")
    dec.parse()
    print(f"[+] Segments: {len(dec.segments)}, Encrypted imports: {sum(1 for i in dec.encrypted_imports if i['encrypted'])}")

    # Set or find crypto params
    if args.key_va and args.iv_va and args.blob_va:
        dec.set_crypto_params(args.key_va, args.iv_va, args.blob_va, args.blob_size)
        print(f"[+] Using provided crypto params")
    else:
        print(f"[*] Auto-detecting AES parameters...")
        if not dec.auto_find_crypto_params():
            print("\n[!] Auto-detection failed. Please provide addresses manually.")
            print("    In IDA, find the Appdome resolver function that calls AES decrypt.")
            print("    Look for: memcpy(buf, encrypted_blob, 0x100000)")
            print("              AES_decrypt(buf, 0x100000, key, iv, buf)")
            sys.exit(1)

    # Decrypt
    dec.decrypt()
    dec.build_mapping()

    # Output
    if args.json:
        print(dec.to_json())
    elif args.ida_script:
        dec.generate_ida_script(args.ida_script)
        dec.print_security_symbols()
    elif args.security:
        dec.print_security_symbols()
    else:
        dec.print_mapping()
        dec.print_security_symbols()


if __name__ == '__main__':
    main()
