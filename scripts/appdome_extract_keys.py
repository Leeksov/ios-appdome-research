#!/usr/bin/env python3
"""
Appdome AES Key/IV/Blob Auto-Extractor
=======================================
Automatically extracts AES-256-CBC crypto parameters from any Appdome
libloader v5.x binary by signature-scanning for the resolver cache
dispatcher, then disassembling the resolver function to find ADRP+ADD
pairs that reference the key, IV, and encrypted blob.

Works across per-app re-keyed builds — code is identical, only crypto
material changes.

Usage:
    python appdome_extract_keys.py <path_to_libloader>
    python appdome_extract_keys.py <path_to_libloader> --json
    python appdome_extract_keys.py <path_to_libloader> --dump-key

Requirements: none (pure stdlib)
"""

import struct
import sys
import json
import argparse
from pathlib import Path

def log(msg):
    print(msg, file=sys.stderr)

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19

# 20-byte resolver cache tail — matches exactly once per binary on both v5 and v6
CACHE_SIGNATURE = bytes([
    0x0A, 0xF2, 0x7D, 0xD3,  # LSL  X10, X16, #3
    0x2B, 0x69, 0x6A, 0xF8,  # LDR  X11, [X9, X10]
    0x4B, 0x00, 0x00, 0xB5,  # CBNZ X11, +8
    0x02, 0x00, 0x00, 0x14,  # B    +8
    0x60, 0x01, 0x1F, 0xD6,  # BR   X11
])


def parse_segments(data):
    magic = struct.unpack_from('<I', data, 0)[0]
    if magic != MH_MAGIC_64:
        raise ValueError(f"Not a 64-bit Mach-O (magic: {magic:#x})")
    ncmds = struct.unpack_from('<I', data, 16)[0]
    segments = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd == LC_SEGMENT_64:
            segname = data[off+8:off+24].split(b'\x00')[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', data, off+24)
            segments.append({
                'name': segname, 'vmaddr': vmaddr, 'vmsize': vmsize,
                'fileoff': fileoff, 'filesize': filesize
            })
        off += cmdsize
    return segments


def va_to_fileoff(segments, va):
    for seg in segments:
        if seg['vmaddr'] <= va < seg['vmaddr'] + seg['vmsize']:
            return seg['fileoff'] + (va - seg['vmaddr'])
    return None


def fileoff_to_va(segments, foff):
    for seg in segments:
        if seg['fileoff'] <= foff < seg['fileoff'] + seg['filesize']:
            return seg['vmaddr'] + (foff - seg['fileoff'])
    return None


def decode_adrp(insn, pc):
    """Decode ADRP Xd, #imm → target page address."""
    if (insn & 0x9F000000) != 0x90000000:
        return None, None
    rd = insn & 0x1F
    immlo = (insn >> 29) & 0x3
    immhi = (insn >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= (1 << 21)
    page = (pc & ~0xFFF) + (imm << 12)
    return rd, page


def decode_add_imm(insn):
    """Decode ADD Xd, Xn, #imm12 → (rd, rn, imm)."""
    if (insn & 0x7F800000) != 0x11000000:
        return None, None, None
    sf = (insn >> 31) & 1
    if sf == 0:
        return None, None, None
    sh = (insn >> 22) & 1
    imm12 = (insn >> 10) & 0xFFF
    if sh:
        imm12 <<= 12
    rn = (insn >> 5) & 0x1F
    rd = insn & 0x1F
    return rd, rn, imm12


def decode_ldr_unsigned(insn):
    """Decode LDR Xt/Qt, [Xn, #imm] → (rt, rn, offset, size)."""
    opc = (insn >> 30) & 0x3
    v = (insn >> 26) & 1
    if (insn & 0x3B000000) == 0x39000000:
        imm12 = (insn >> 10) & 0xFFF
        size = (insn >> 30) & 0x3
        if v:
            scale = ((opc & 1) << 2) | size
        else:
            scale = size
        offset = imm12 << scale
        rn = (insn >> 5) & 0x1F
        rt = insn & 0x1F
        return rt, rn, offset, 1 << scale
    return None, None, None, None


def resolve_adrp_sequence(data, segments, sig_fileoff, search_back=256):
    """
    Look backwards from sig_fileoff for an ADRP+ADD or ADRP+LDR pair
    that loads X9 (the cache base register).
    """
    start = max(0, sig_fileoff - search_back)
    results = []

    for off in range(start, sig_fileoff, 4):
        insn = struct.unpack_from('<I', data, off)[0]
        rd, page = decode_adrp(insn, fileoff_to_va(segments, off))
        if rd is None:
            continue

        next_insn = struct.unpack_from('<I', data, off + 4)[0]

        add_rd, add_rn, add_imm = decode_add_imm(next_insn)
        if add_rd is not None and add_rn == rd:
            va = page + add_imm
            results.append((rd, va, off))
            continue

        ldr_rt, ldr_rn, ldr_off, ldr_sz = decode_ldr_unsigned(next_insn)
        if ldr_rt is not None and ldr_rn == rd:
            va = page + ldr_off
            results.append((rd, va, off))

    return results


def find_resolver_function(data, segments, cache_sig_foff):
    """
    The cache dispatcher sits at the end of the resolver function.
    Walk backwards to find the function prologue (SUB SP, SP, #imm
    or STP X29, X30, ...).
    """
    # The cache miss path after BR X11 does STP Q0,Q1,[SP,...] then BL sub_XXXX
    # The BL target is sub_8A9F9C (the actual per-index resolver).
    # But the main resolver is sub_8A8904, which CONTAINS the cache dispatcher.
    # Let's find the function start by scanning backward for SUB SP, SP, #
    start = max(0, cache_sig_foff - 0x400)
    for off in range(cache_sig_foff - 4, start, -4):
        insn = struct.unpack_from('<I', data, off)[0]
        # SUB SP, SP, #imm → 0xD10003FF mask
        if (insn & 0xFF0003FF) == 0xD10003FF:
            return off
    return None


def scan_function_for_adrp_add(data, segments, func_foff, func_size=0x400):
    """
    Scan a function body for all ADRP+ADD/ADRP+NOP+LDR sequences.
    Returns list of (register, va, instruction_foff).
    """
    results = []
    end = func_foff + func_size

    off = func_foff
    while off < end - 4:
        insn = struct.unpack_from('<I', data, off)[0]
        pc = fileoff_to_va(segments, off)
        if pc is None:
            off += 4
            continue

        rd, page = decode_adrp(insn, pc)
        if rd is not None and off + 4 < end:
            # Try ADD at +4
            next_insn = struct.unpack_from('<I', data, off + 4)[0]
            add_rd, add_rn, add_imm = decode_add_imm(next_insn)
            if add_rd is not None and add_rn == rd:
                va = page + add_imm
                results.append((rd, va, off))
                off += 8
                continue

            # Try NOP at +4, then ADD/LDR at +8 (ADRL pattern via linker relaxation)
            if next_insn == 0xD503201F and off + 8 < end:  # NOP
                third = struct.unpack_from('<I', data, off + 8)[0]
                ldr_rt, ldr_rn, ldr_off, _ = decode_ldr_unsigned(third)
                if ldr_rt is not None and ldr_rn == rd:
                    va = page + ldr_off
                    results.append((rd, va, off))
                    off += 12
                    continue

            # Try LDR at +4 (ADRP+LDR for __got style)
            ldr_rt, ldr_rn, ldr_off, _ = decode_ldr_unsigned(next_insn)
            if ldr_rt is not None and ldr_rn == rd:
                va = page + ldr_off
                results.append((rd, va, off))
                off += 8
                continue

        off += 4
    return results


def classify_addresses(data, segments, addrs):
    """
    Given a list of (reg, va, foff), classify each VA as blob/key/iv/cache/other
    by reading the data at that VA and checking properties.
    """
    result = {
        'blob_va': None,
        'key_va': None,
        'iv_va': None,
        'offset_table_va': None,
        'cache_va': None,
    }

    # Find __const section bounds (largest read-only data section)
    const_start = None
    const_end = None
    bss_start = None
    for seg in segments:
        if seg['name'] == '__TEXT':
            # __const is typically the largest chunk in TEXT after __text
            pass

    # Sort addresses by VA
    sorted_addrs = sorted(set(va for _, va, _ in addrs))

    # Check for 0x100000 immediate nearby — that's the blob size
    # In the resolver: MOV W0/W2, #0x100000 appears twice
    blob_size = 0x100000

    # Strategy: look for the pattern in the disassembly
    # blob = ADRL X1, addr    → the source for memcpy (read-only, high entropy)
    # key  = ADRL X8, addr    → 32 bytes loaded via LDP Q0,Q1
    # iv   = ADRP+LDR Q0, addr → 16 bytes loaded
    # cache = ADRL X9, addr   → in BSS, writable, initially zero
    # offset_table = ADRL X9, addr → right after key (key+0x20)

    for _, va, foff in addrs:
        fo = va_to_fileoff(segments, va)
        if fo is None:
            continue

        # Read a sample
        sample = data[fo:fo+32] if fo + 32 <= len(data) else b''

        # Check if in BSS (beyond file data — all zeros or not backed by file)
        in_bss = False
        for seg in segments:
            if seg['vmaddr'] <= va < seg['vmaddr'] + seg['vmsize']:
                if va >= seg['vmaddr'] + seg['filesize']:
                    in_bss = True
                break

        if in_bss:
            if result['cache_va'] is None:
                result['cache_va'] = va
            continue

        # Check for zero-heavy data (stack canary, GOT pointer)
        zero_count = sample.count(0)
        if zero_count > 24:
            continue

    # Among non-BSS, non-zero addresses in __const range:
    # The blob is the one that's followed by 0x100000 bytes of high-entropy data
    # The key is blob + 0x100000
    # The IV is the remaining address that's 16 bytes after the key region
    const_addrs = []
    for _, va, foff in addrs:
        fo = va_to_fileoff(segments, va)
        if fo is None:
            continue
        in_bss = False
        for seg in segments:
            if seg['vmaddr'] <= va < seg['vmaddr'] + seg['vmsize']:
                if va >= seg['vmaddr'] + seg['filesize']:
                    in_bss = True
                break
        if not in_bss:
            const_addrs.append(va)

    const_addrs = sorted(set(const_addrs))

    # Find blob: it's the VA such that va+0x100000 is also a referenced VA (the key)
    for va in const_addrs:
        key_candidate = va + blob_size
        if key_candidate in const_addrs:
            result['blob_va'] = va
            result['key_va'] = key_candidate
            # offset table is at key + 0x20
            ot_candidate = key_candidate + 0x20
            if ot_candidate in const_addrs:
                result['offset_table_va'] = ot_candidate
            break

    # IV: remaining address that's not blob, key, offset_table, or GOT-related
    used = {result['blob_va'], result['key_va'], result['offset_table_va']}
    for va in const_addrs:
        if va not in used:
            fo = va_to_fileoff(segments, va)
            if fo and fo + 16 <= len(data):
                sample = data[fo:fo+16]
                if len(set(sample)) >= 8:  # reasonable entropy for an IV
                    result['iv_va'] = va
                    break

    result['_const_addrs'] = const_addrs
    return result


def extract_keys(binary_path):
    """Main extraction routine. Returns dict with all crypto params."""
    data = Path(binary_path).read_bytes()
    segments = parse_segments(data)

    # Step 1: Find the 20-byte resolver cache signature
    sig_pos = data.find(CACHE_SIGNATURE)
    if sig_pos == -1:
        raise RuntimeError("Cache dispatcher signature not found — not an Appdome v5 binary?")

    sig_va = fileoff_to_va(segments, sig_pos)
    log(f"[+] Cache dispatcher signature at file:{sig_pos:#x} VA:{sig_va:#x}")

    # Step 2: Find the resolver function start
    func_foff = find_resolver_function(data, segments, sig_pos)
    if func_foff is None:
        raise RuntimeError("Could not find resolver function prologue")

    func_va = fileoff_to_va(segments, func_foff)
    func_size = sig_pos - func_foff + 0x80  # extend past signature
    log(f"[+] Resolver function at VA:{func_va:#x} size:{func_size:#x}")

    # Step 3: Scan the resolver for all ADRP+ADD pairs
    adrp_refs = scan_function_for_adrp_add(data, segments, func_foff, func_size)
    log(f"[+] Found {len(adrp_refs)} ADRP+ADD/LDR references in resolver")

    # Step 4: Classify addresses
    params = classify_addresses(data, segments, adrp_refs)
    const_addrs = params.pop('_const_addrs', [])

    # v6 fallback: no blob+0x100000 pattern — try brute-force trial decryption
    if not params['key_va'] or not params['blob_va']:
        print("[*] blob+key pair not found by offset — trying trial decryption (v6 layout?)...")
        try:
            from Crypto.Cipher import AES
            # Try every pair of const addresses as key+IV against every other as blob
            for key_va in const_addrs:
                key_fo = va_to_fileoff(segments, key_va)
                if not key_fo or key_fo + 32 > len(data):
                    continue
                key_bytes = data[key_fo:key_fo+32]
                if len(set(key_bytes)) < 8:
                    continue
                for iv_va in const_addrs:
                    if iv_va == key_va:
                        continue
                    iv_fo = va_to_fileoff(segments, iv_va)
                    if not iv_fo or iv_fo + 16 > len(data):
                        continue
                    iv_bytes = data[iv_fo:iv_fo+16]
                    if len(set(iv_bytes)) < 4:
                        continue
                    for blob_va in const_addrs:
                        if blob_va in (key_va, iv_va):
                            continue
                        blob_fo = va_to_fileoff(segments, blob_va)
                        if not blob_fo or blob_fo + 64 > len(data):
                            continue
                        try:
                            cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
                            pt = cipher.decrypt(data[blob_fo:blob_fo+64])
                            if pt[0:1] == b'_' and 0 in pt[:32]:
                                printable = sum(1 for b in pt[:64] if 32 <= b <= 126 or b == 0)
                                if printable > 50:
                                    params['key_va'] = key_va
                                    params['iv_va'] = iv_va
                                    params['blob_va'] = blob_va
                                    # estimate blob size
                                    params['blob_size'] = min(0x100000, len(data) - blob_fo)
                                    log(f"[+] Found by trial: key=0x{key_va:X} iv=0x{iv_va:X} blob=0x{blob_va:X}")
                                    break
                        except Exception:
                            continue
                    if params['key_va']:
                        break
                if params['key_va']:
                    break
        except ImportError:
            pass

    if not params['key_va'] or not params['blob_va']:
        # Print what we found for debugging
        log(f"[!] const_addrs: {[f'0x{a:X}' for a in const_addrs]}")
        raise RuntimeError("Could not identify key/blob addresses — may be v6 (inline encryption, no blob)")

    # Step 5: If IV not found by classification, try fixed offset
    if not params['iv_va']:
        # Try well-known offset: key + 0x40020
        candidate = params['key_va'] + 0x40020
        fo = va_to_fileoff(segments, candidate)
        if fo and fo + 16 <= len(data):
            sample = data[fo:fo+16]
            if len(set(sample)) >= 6:
                params['iv_va'] = candidate

    if not params['iv_va']:
        raise RuntimeError("Could not identify IV address")

    # Step 6: Read actual key and IV bytes
    key_foff = va_to_fileoff(segments, params['key_va'])
    iv_foff = va_to_fileoff(segments, params['iv_va'])
    blob_foff = va_to_fileoff(segments, params['blob_va'])

    key_bytes = data[key_foff:key_foff+32]
    iv_bytes = data[iv_foff:iv_foff+16]

    # Step 7: Validate by trial decryption
    try:
        from Crypto.Cipher import AES
        cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
        pt = cipher.decrypt(data[blob_foff:blob_foff+64])
        if pt[0:1] == b'_' and 0 in pt[:32]:
            sample = pt[:pt.index(0)].decode('ascii', errors='replace')
            params['validated'] = True
            params['first_symbol'] = sample
            log(f"[+] Decryption validated — first symbol: {sample}")
        else:
            params['validated'] = False
            log(f"[!] Trial decryption produced unexpected data (key/IV may be wrong)")
    except ImportError:
        params['validated'] = None
        log(f"[*] pycryptodome not installed — skipping validation")

    # Step 8: Extract version string
    version_marker = b'LIBLOADER_VERSION='
    vpos = data.find(version_marker)
    if vpos != -1:
        vend = data.index(0, vpos)
        params['version'] = data[vpos:vend].decode()
    else:
        params['version'] = None

    params['key_hex'] = key_bytes.hex()
    params['iv_hex'] = iv_bytes.hex()
    params['key_bytes'] = key_bytes
    params['iv_bytes'] = iv_bytes
    params['blob_size'] = 0x100000
    params['resolver_va'] = func_va
    params['cache_sig_va'] = sig_va
    params['binary'] = str(binary_path)

    return params


def format_hex_block(raw, width=16):
    lines = []
    for i in range(0, len(raw), width):
        chunk = raw[i:i+width]
        hexstr = ' '.join(f'{b:02X}' for b in chunk)
        lines.append(f"  {hexstr}")
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(
        description='Auto-extract AES-256-CBC keys from Appdome libloader',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s libloader
  %(prog)s libloader --json
  %(prog)s libloader --json > keys.json
  %(prog)s libloader --decrypt   # also decrypt all imports
"""
    )
    parser.add_argument('binary', help='Path to Appdome libloader binary')
    parser.add_argument('--json', action='store_true', help='Output as JSON')
    parser.add_argument('--decrypt', action='store_true',
                        help='Also decrypt imports (requires pycryptodome)')

    args = parser.parse_args()

    if not Path(args.binary).exists():
        print(f"ERROR: {args.binary} not found", file=sys.stderr)
        sys.exit(1)

    try:
        params = extract_keys(args.binary)
    except RuntimeError as e:
        log(f"FATAL: {e}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        out = {
            'binary': params['binary'],
            'version': params['version'],
            'key_va': f"0x{params['key_va']:X}",
            'iv_va': f"0x{params['iv_va']:X}",
            'blob_va': f"0x{params['blob_va']:X}",
            'blob_size': f"0x{params['blob_size']:X}",
            'offset_table_va': f"0x{params['offset_table_va']:X}" if params.get('offset_table_va') else None,
            'cache_va': f"0x{params['cache_va']:X}" if params.get('cache_va') else None,
            'resolver_va': f"0x{params['resolver_va']:X}",
            'key_hex': params['key_hex'],
            'iv_hex': params['iv_hex'],
            'validated': params.get('validated'),
            'first_symbol': params.get('first_symbol'),
        }
        print(json.dumps(out, indent=2))
    else:
        print(f"\n{'='*60}")
        print(f"  Appdome libloader Crypto Parameters")
        print(f"{'='*60}")
        if params['version']:
            print(f"\n  Version:  {params['version']}")
        print(f"\n  Blob VA:  0x{params['blob_va']:X}  (size: 0x{params['blob_size']:X})")
        print(f"  Key VA:   0x{params['key_va']:X}  (32 bytes)")
        print(f"  IV VA:    0x{params['iv_va']:X}  (16 bytes)")
        if params.get('offset_table_va'):
            print(f"  Offsets:  0x{params['offset_table_va']:X}")
        if params.get('cache_va'):
            print(f"  Cache:    0x{params['cache_va']:X}  (resolver cache in BSS)")
        print(f"  Resolver: 0x{params['resolver_va']:X}")
        print(f"\n  AES-256 Key:")
        print(format_hex_block(params['key_bytes']))
        print(f"\n  AES IV:")
        print(format_hex_block(params['iv_bytes']))
        if params.get('validated'):
            print(f"\n  [OK] Validated — first symbol: {params['first_symbol']}")
        print()

    if args.decrypt:
        try:
            from Crypto.Cipher import AES
        except ImportError:
            print("ERROR: --decrypt requires pycryptodome: pip install pycryptodome",
                  file=sys.stderr)
            sys.exit(1)

        data = Path(args.binary).read_bytes()
        segments = parse_segments(data)
        blob_foff = va_to_fileoff(segments, params['blob_va'])
        ct = data[blob_foff:blob_foff + params['blob_size']]
        cipher = AES.new(params['key_bytes'], AES.MODE_CBC, params['iv_bytes'])
        pt = cipher.decrypt(ct)

        symbols = []
        i = 0
        while i < len(pt):
            if pt[i] == 0:
                i += 1
                continue
            end = pt.index(0, i) if 0 in pt[i:] else len(pt)
            if all(32 <= c <= 126 for c in pt[i:end]):
                symbols.append(pt[i:end].decode('ascii'))
            else:
                break
            i = end + 1

        log(f"[+] Decrypted {len(symbols)} import symbols")
        for s in symbols:
            print(f"  {s}")


if __name__ == '__main__':
    main()
