#!/usr/bin/env python3
"""Oxide 1.13.1019 (iOS, Appdome v5.26) -- ROUTE C artifacts.

Contains three verified pieces:
  1. appdome_import_map(libloader)  -> {index:int -> symbol_name}
     Cracks Appdome's import-hiding trampoline.  Every hidden call is
       MOVZ X16,#idx ; MOVK X16,#0 ; B 0x8A8BEC(resolver sub_8A9F9C)
     resolver: name = string_table[ offset_table[idx] ]
       offset_table base   = *(u64*)0xB14AC0   (VA 0xC28000, __ASSETS)
       string_table base   = *(u64*)0xB14AB8   (VA 0xC288F0)
       string_table length = *(u64*)0xB14AB0   (0x2ED3)
       string_table is XOR-encrypted, key = 32 bytes @ VA 0xB1FA99,
       decrypt: plain[i] = enc[i] ^ key[i & 0x1F]
     __ASSETS VAs map to file offset (VA - 0x34000).  VERIFIED: idx
     0x16e=_malloc 0x171=_memcpy 0x211=_strlen 0x1e6=_random 0x22d=_time.

  2. walk_tlv(buf)  -> iterator of (tag:int, name:str, value:bytes)
     Rulebase records (verified from parser sub_288410 / sub_288974):
        record = [tag:u8][name:NUL-terminated ASCII][value...]
        parser: namelen = strlen(name); cursor += namelen + 2  (tag+NUL)
                then value is parsed by tag (sub_288974) which returns the
                number of value bytes consumed.
     Value framing per tag family:
        tags 0x1C..0x65 (jumptable @0x9D3EA6), 0xD4(212), 0x66(102):
              value = [u32 LE total_len][ nested TLV records ]  (recursion)
        tag 0xF6 (246) = PER-VALUE-ENCRYPTED:
              value = [u32 LE N][ N bytes ciphertext ]
              decoded by sub_8AA1B4(context=a5, ptr, N)
        other scalar tags (0x7E,0x9A,0x66,...) hold fixed-width scalars.
     NOTE: because value length is tag-dependent, a fully-general walker
     needs the tag->size table.  For the single job of locating
     UnityEncIosEncodedKey we scan for the name then read its tag-246
     [u32 len][ct] frame directly (find_unity_enc_key below), which does
     not require the whole tag table.

  3. tag246 decode (documented; keystream source NOT yet fully reversed):
     sub_8AA1B4 -> sub_2afb30(ct, N, 1, 0, keystream = a5_context + off)
     Additive stream combine over GF(256):  out[i] = ct[i] (+/-) ks[i].
     The keystream is DETERMINISTIC bytes taken from the "secure key
     struct" (parser arg a5), NOT from random().  The random()+time()
     buffer filled by sub_2b0b78 is a decoy scratch / vm_remap anti-tamper
     nonce and does NOT enter the plaintext.
     out (base64 string) -> base64decode -> 32-byte K_meta.
"""
import struct, base64, re, sys

LIBLOADER = "/Users/leeksov/Desktop/researches/appdome-research/oxide_1.13.1019_libloader/libloader"

# ---------------------------------------------------------------- import map
def _va2off(va):
    # __TEXT(0..0xb50000) & __DATA(..0xc28000): fileoff == vmaddr
    # __ASSETS/__LINKEDIT (vm>=0xc28000): fileoff = vm - 0x34000
    return va if va < 0xC28000 else va - 0x34000

def appdome_import_map(path=LIBLOADER):
    f = open(path, "rb").read()
    def rd(va, n): return f[_va2off(va):_va2off(va)+n]
    xk  = rd(0xB1FA99, 32)
    L   = struct.unpack_from("<Q", f, 0xB14AB0)[0]
    sb  = struct.unpack_from("<Q", f, 0xB14AB8)[0]
    ot  = struct.unpack_from("<Q", f, 0xB14AC0)[0]
    st  = bytearray(rd(sb, L))
    for i in range(L): st[i] ^= xk[i & 0x1F]
    n = (sb - ot) // 4
    m = {}
    for idx in range(n):
        o = struct.unpack_from("<I", f, _va2off(ot) + idx*4)[0]
        if 0 <= o < L:
            e = st.find(b"\x00", o)
            m[idx] = st[o:e].decode("latin1")
    return m

# ---------------------------------------------------------------- tag-246 grab
def find_unity_enc_key(rulebase_plaintext, name=b"UnityEncIosEncodedKey"):
    """Locate the tag-246 record for `name` in DECRYPTED rulebase plaintext.
    Record layout: [tag=0xF6][name\\0][u32 LE N][N bytes ciphertext].
    Returns (ciphertext_bytes, N) or None. Requires Route A/B to supply the
    decrypted selector-8 rulebase container first."""
    buf = rulebase_plaintext
    i = buf.find(name)
    while i != -1:
        # tag byte precedes the name string
        if i >= 1 and buf[i-1] == 0xF6:
            j = i + len(name)
            if j < len(buf) and buf[j] == 0x00:      # NUL terminator
                p = j + 1
                if p + 4 <= len(buf):
                    N = struct.unpack_from("<I", buf, p)[0]
                    ct = buf[p+4:p+4+N]
                    if 0 < N <= len(buf) - (p+4):
                        return ct, N
        i = buf.find(name, i+1)
    return None

def additive_decode(ct, keystream, subtract=False):
    """out[i] = (ct[i] - ks[i]) & 0xFF  (subtract=True)  or  (ct[i]+ks[i])&0xFF.
    keystream MUST be the deterministic bytes from the secure-key-struct
    (parser arg a5), length >= len(ct). Sign to be confirmed against oracle."""
    if subtract:
        return bytes((ct[i]-keystream[i]) & 0xFF for i in range(len(ct)))
    return bytes((ct[i]+keystream[i]) & 0xFF for i in range(len(ct)))

def kmeta_from_unity_b64(b64_string):
    k = base64.b64decode(b64_string)
    assert len(k) == 32, f"K_meta must be 32 bytes, got {len(k)}"
    return k

if __name__ == "__main__":
    m = appdome_import_map()
    print("import map entries:", len(m))
    for idx in (0x16e, 0x171, 0x211, 0x1e6, 0x22d, 0x1ce, 0x0, 0x1, 0x2, 0x205):
        print(f"  {idx:#5x} -> {m.get(idx)}")
    if len(sys.argv) > 1:  # optional: path to decrypted rulebase plaintext
        pt = open(sys.argv[1], "rb").read()
        r = find_unity_enc_key(pt)
        print("UnityEncIosEncodedKey tag-246:", None if not r else f"N={r[1]} ct[:16]={r[0][:16].hex()}")
