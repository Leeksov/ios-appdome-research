"""Encrypted strings, selectors and CFStrings (libloader 6.26 / 6.27): static AES-256-CTR.

K      = first 32 code bytes of the last `__mod_init_func` entry
ks(a)  = AES256_K(LE128(((u32)a) >> 4))[a & 15]           (depends only on the absolute VA)
pt[i]  = ct[src + i] ^ ks(src + i), up to the first decrypted NUL

Three views of the same cipher:
  * sweep      the whole ciphertext section (fake ObjC name, e.g. `__TEXT,__objc_ctorinfo`)
  * call sites `BL decryptor` with `x1 = &ct` (adrp/add or adr) and `w2 = mode` -> per-decryptor maps
  * cfstrings  every `__cfstring` entry {isa, flags, ptr, len} (lazily decrypted NSString subclass)
Mode != 0 (code-bound) uses K = SHA1(__text)[0:20] || LE64(fp64) || SHA1(__text)[8:12] (see code_bound()).
"""
from __future__ import annotations

import unicodedata

import collections
import hashlib
import struct
from dataclasses import dataclass, field

from . import arm64
from .crypto import AddressCtr
from .errors import AdError
from .macho import MachO, Section

#: standard __TEXT sections that never hold the encrypted literals
_STD_TEXT = {"__text", "__stubs", "__stub_helper", "__cstring", "__unwind_info", "__eh_frame", "__const",
             "__init_offsets", "__auth_stubs", "__objc_methname", "__objc_classname", "__objc_methtype"}
M64 = (1 << 64) - 1


def string_key(m: MachO) -> tuple[int, bytes]:
    """(VA of the last __mod_init_func entry, its first 32 code bytes = AES key)."""
    inits = m.init_funcs()
    if not inits:
        raise AdError(f"{m.path}: no __mod_init_func entries")
    return inits[-1], m.read(inits[-1], 32)


def _text_ratio(b: bytes) -> float:
    return sum(32 <= c < 127 or c in (0, 9, 10) for c in b) / max(len(b), 1)


def _plausible(s: bytes) -> bool:
    if not s:
        return False
    try:
        t = s.decode("utf-8")
    except UnicodeDecodeError:
        return False
    # Unicode format characters (Cf, e.g. U+202A/U+202C bidi embedding) occur in real UI strings.
    return all(c.isprintable() or c in "\t\r\n" or unicodedata.category(c) == "Cf" for c in t)


def _decode(b: bytes) -> str:
    return b.decode("utf-8", "backslashreplace")


class StringDecryptor:
    """Address-keyed decryptor bound to one image."""

    def __init__(self, m: MachO, key: bytes | None = None):
        self.m = m
        self.key_va, k = string_key(m) if key is None else (None, key)
        self.key = k
        self.ctr = AddressCtr(k)

    def decrypt_range(self, va: int, n: int) -> bytes:
        return self.ctr.decrypt(va, self.m.read(va, n))

    def decrypt_str(self, va: int, maxlen: int = 0x4000) -> bytes:
        out = bytearray()
        while len(out) < maxlen:
            chunk = self.decrypt_range(va + len(out), 64)
            if not chunk:
                break
            z = chunk.find(b"\0")
            if z >= 0:
                return bytes(out + chunk[:z])
            out += chunk
        return bytes(out)

    # ------------------------------------------------------------------ sweep
    def find_section(self) -> Section:
        """__TEXT section whose decryption is the most printable (the ciphertext section)."""
        best: tuple[float, Section] | None = None
        for s in self.m.sections:
            if s.segname != "__TEXT" or s.name in _STD_TEXT or s.size < 64:
                continue
            r = _text_ratio(self.decrypt_range(s.addr, min(s.size, 0x2000)))
            if best is None or r > best[0]:
                best = (r, s)
        if best is None or best[0] < 0.9:
            raise AdError(f"{self.m.path}: no __TEXT section decrypts to text with the init-func key")
        return best[1]

    def sweep(self, sec: Section | None = None) -> dict[str, str]:
        """Every NUL-terminated string of the ciphertext section, keyed by decimal VA."""
        sec = sec or self.find_section()
        pt = self.decrypt_range(sec.addr, sec.size)
        res: dict[str, str] = {}
        start = 0
        for i, b in enumerate(pt):
            if b == 0:
                if i > start:
                    res[str(sec.addr + start)] = _decode(pt[start:i])
                start = i + 1
        return res


# ---------------------------------------------------------------------- call sites
@dataclass
class CallSite:
    call: int
    src: int | None
    flag: int          # w2 (0 = default key, != 0 = code-bound key, -1 = not a constant)


@dataclass
class Decryptor:
    va: int
    calls: list[CallSite]
    kind: str = "str"                 # "str" or "sel"
    strings: dict[str, str] = field(default_factory=dict)
    plausible: int = 0


def _words(m: MachO) -> tuple[int, tuple[int, ...]]:
    t = m.require_section("__TEXT", "__text")
    raw = m.section_bytes(t)
    return t.addr, struct.unpack("<%dI" % (len(raw) // 4), raw[: len(raw) // 4 * 4])


def _is_branch(w: int) -> bool:
    """B, BL, B.cond, CBZ/CBNZ, TBZ/TBNZ, BR/BLR/RET."""
    return ((w & 0x7C000000) == 0x14000000 or (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000
            or (w & 0x7E000000) == 0x36000000 or (w & 0xFE000000) == 0xD6000000)


def _writes_reg(w: int, reg: int) -> bool:
    """Conservative: Rd/Rt field == reg, except stores (load/store class with L = 0)."""
    if w & 31 != reg and not ((w & 0x3B400000) == 0x29400000 and (w >> 10) & 31 == reg):   # LDP Rt2
        return False
    if (w & 0x0A000000) == 0x08000000 and not (w & (1 << 22)):                             # store
        return False
    return True


def _block_start(code: tuple[int, ...], i: int, window: int = 24) -> int:
    """First index searched before the BL at index i: at most `window` back, never past a branch."""
    lo = max(i - window, 0)
    for k in range(i - 1, lo - 1, -1):
        if _is_branch(code[k]):
            return k + 1
    return lo


def _x1_source(code: tuple[int, ...], base: int, i: int) -> int | None:
    """Value of x1 at the BL at index i when it is set by adr or adrp + add (same basic block)."""
    start = _block_start(code, i)
    lo = None
    for k in range(i - 1, start - 1, -1):
        w, pc = code[k], base + k * 4
        r = arm64.adr(w, pc)
        if r and r[0] == 1:
            return r[1] if lo is None else None
        r = arm64.adrp(w, pc)
        if r and r[0] == 1:
            return r[1] + lo if lo is not None else None
        if (w & 0xFFC003FF) == 0x91000021 and lo is None:        # add x1, x1, #imm (no shift)
            lo = (w >> 10) & 0xFFF
            continue
        if _writes_reg(w, 1):
            return None
    return None


def _w2_flag(code: tuple[int, ...], i: int) -> int:
    start = _block_start(code, i)
    for k in range(i - 1, start - 1, -1):
        w = code[k]
        if (w & 0xFFE0001F) == 0x52800002:                       # movz w2, #imm
            return (w >> 5) & 0xFFFF
        if w in (0x2A1F03E2, 0xAA1F03E2):                         # mov w2, wzr / mov x2, xzr
            return 0
        if _writes_reg(w, 2):
            return -1                                            # not a constant
    return 0


def find_decryptors(m: MachO, dec: StringDecryptor, top: int = 12, min_calls: int = 200) -> list[Decryptor]:
    """Call-site view: BL targets whose call sites pass x1 = ciphertext and decrypt to text (>90%)."""
    base, code = _words(m)
    calls_by_target: dict[int, list[int]] = collections.defaultdict(list)
    for i, w in enumerate(code):
        t = arm64.bl_target(w, base + i * 4)
        if t is not None:
            calls_by_target[t].append(i)
    ranked = sorted(calls_by_target.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:top]
    out: list[Decryptor] = []
    for target, idxs in ranked:
        if len(idxs) < min_calls:
            continue
        head = idxs[:200]
        if sum(1 for i in head if _x1_source(code, base, i)) < 0.75 * len(head):
            continue
        sites = [CallSite(base + i * 4, _x1_source(code, base, i), _w2_flag(code, i)) for i in idxs]
        d = Decryptor(target, sites)
        srcs = sorted({s.src for s in sites if s.src is not None and s.flag == 0})
        good = 0
        for src in srcs:
            try:
                b = dec.decrypt_str(src)
            except AdError:
                continue
            if _plausible(b):
                good += 1
            d.strings[str(src)] = _decode(b)
        d.plausible = good
        if good <= len(srcs) * 0.9:
            continue
        sel = sum(1 for v in d.strings.values() if v.endswith(":") or v in ("init", "class", "alloc"))
        d.kind = "sel" if sel > len(d.strings) * 0.15 else "str"
        out.append(d)
    return out


# ---------------------------------------------------------------------- CFStrings
def cfstrings(m: MachO, dec: StringDecryptor) -> dict[str, dict[str, str]]:
    """Decrypt every `__cfstring` literal; keyed by the hex VA of the CFString object."""
    res: dict[str, dict[str, str]] = {}
    for sec in (s for s in m.sections if s.name == "__cfstring"):
        raw = m.section_bytes(sec)
        for k in range(len(raw) // 32):
            isa, flags, ptr, ln = struct.unpack_from("<QQQQ", raw, 32 * k)
            ptr = m.ptr_target(ptr)
            try:
                s = dec.decrypt_range(ptr, ln) if ln else b""
            except AdError:
                continue
            res[hex(sec.addr + 32 * k)] = {"flags": hex(flags), "isa": hex(m.ptr_target(isa)),
                                           "str": s.decode("latin1")}
    return res


# ---------------------------------------------------------------------- code-bound mode
def fingerprint64(m: MachO, registry: Section) -> int:
    """Image fingerprint (6.27.1 0x309B90), image-base relative.

    XOR of 2383589193*(entry_va + rel64) over the 24-byte self-relative registry table,
    464047181*ptr over __mod_init_func and 3266489917*LE64 over __TEXT,__ad_fuse_const.
    """
    h = 0
    for i in range(registry.size // 24):
        a = registry.addr + 24 * i
        q = struct.unpack("<q", m.read(a, 8))[0]
        h ^= (2383589193 * ((a + q) & M64)) & M64
    for p in m.init_funcs():
        h ^= (464047181 * p) & M64
    fc = m.require_section("__TEXT", "__ad_fuse_const")
    b = m.section_bytes(fc)
    for i in range(0, fc.size, 8):
        h ^= (3266489917 * int.from_bytes(b[i:i + 8], "little")) & M64
    return h


def text_hash_key(m: MachO, fp64: int) -> bytes:
    t = m.require_section("__TEXT", "__text")
    h = hashlib.sha1(m.section_bytes(t)).digest()
    return h + struct.pack("<Q", fp64) + h[8:12]


def code_bound(m: MachO) -> dict | None:
    """Decrypt `__TEXT,__objc_varinfo` (watchdog canary) with the code-bound key, if the build has one."""
    vi = m.section("__TEXT", "__objc_varinfo")
    if vi is None or m.section("__TEXT", "__ad_fuse_const") is None:
        return None
    for sg in m.sections:
        if sg.segname != "__DATA" or not sg.size or sg.size % 24 or sg.name in ("__bss", "__common"):
            continue
        fp = fingerprint64(m, sg)
        k = text_hash_key(m, fp)
        pt = StringDecryptor(m, k).decrypt_range(vi.addr, vi.size)
        if pt[:1] != b"\0" and all(32 <= c < 127 or c == 0 for c in pt):
            return {"registry_section": f"{sg.segname},{sg.name}", "fp64": hex(fp), "key": k.hex(),
                    "section": f"__TEXT,__objc_varinfo@{vi.addr:#x}",
                    "strings": [x.decode() for x in pt.split(b"\0") if x]}
    return None
