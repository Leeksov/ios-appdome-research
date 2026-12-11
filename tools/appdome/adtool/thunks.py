"""Import-redirection trampolines (6.26, 6.27.12320): `mov x0,#id ; bl resolver ; br x16`.

The resolver decrypts a 1 MiB AES-256-CBC name blob and indexes it with a u32 offset table.
The resolver is the most-called BL target whose callers are `movz x0,#id` thunks. Blob, key, IV and
table are among the adrp-based constants of the resolver (adrp + add / ldr / ldp; 6.26 resolvers are
flattened and load key and IV with ldp/ldr); each role is identified by trial decryption.
"""
from __future__ import annotations

import collections
import struct
from dataclasses import dataclass, field

from . import arm64
from .crypto import aes_cbc_decrypt
from .errors import AdError
from .macho import MachO
from .strings import _words

BLOB_SIZE = 0x100000
MIN_THUNKS = 1000


@dataclass
class ThunkTable:
    resolver: int
    blob: int
    key: bytes
    iv: bytes
    table: int
    thunks: dict[str, list] = field(default_factory=dict)   # hex(mov x0 address) -> [id, name]


def _ldst_offset(w: int) -> int | None:
    """Unsigned / signed immediate offset of LDR / LDP (integer or SIMD) forms, else None."""
    if (w & 0x3B000000) == 0x39000000 and (w >> 22) & 1:            # LDR (unsigned imm)
        size = (w >> 30) & 3
        scale = 4 if (w >> 26) & 1 and (w >> 23) & 1 else size     # 128-bit q register
        return ((w >> 10) & 0xFFF) << scale
    if (w & 0x3BC00000) == 0x29400000:                              # LDP (signed offset)
        opc, simd = (w >> 30) & 3, (w >> 26) & 1
        scale = (2 + opc) if simd else (2 + (opc >> 1))
        imm = (w >> 15) & 0x7F
        return (imm - 128 if imm & 64 else imm) << scale
    return None


def _resolver_consts(m: MachO, va: int, n: int = 0x200) -> list[int]:
    """Addresses formed from an ADRP and a following add / load using the same base register."""
    raw = m.read(va, n * 4)
    words = struct.unpack("<%dI" % (len(raw) // 4), raw)
    out: set[int] = set()
    for k, w in enumerate(words):
        a = arm64.adrp(w, va + 4 * k)
        if not a:
            continue
        for w2 in words[k + 1:k + 9]:
            if (w2 >> 5) & 31 != a[0]:
                continue
            add = arm64.add_imm(w2)
            off = add[2] if add else _ldst_offset(w2)
            if off is not None:
                out.add(a[1] + off)
            break
    return sorted(out)


def _readable(m: MachO, va: int, n: int) -> bytes | None:
    try:
        b = m.read(va, n)
    except AdError:
        return None
    return b if len(b) == n else None


def _text_score(b: bytes) -> float:
    return sum(32 <= c < 127 or c == 0 for c in b) / max(len(b), 1)


def decode_thunks(m: MachO) -> ThunkTable | None:
    """Decode the trampoline table; None if the build has no thunk layer (6.27.1)."""
    base, code = _words(m)
    calls: dict[int, list[int]] = collections.defaultdict(list)
    for i, w in enumerate(code):
        t = arm64.bl_target(w, base + i * 4)
        if t is not None:
            calls[t].append(i)
    if not calls:
        return None
    res, idxs = max(calls.items(), key=lambda kv: (len(kv[1]), -kv[0]))
    ids: dict[int, int] = {}
    for i in idxs:
        if i and (code[i - 1] & 0xFFE0001F) == 0xD2800000:          # movz x0, #imm16
            ids[base + (i - 1) * 4] = (code[i - 1] >> 5) & 0xFFFF
    if len(ids) < MIN_THUNKS:
        return None
    consts = _resolver_consts(m, res)
    found = None
    for blob_va in consts:
        blob = _readable(m, blob_va, BLOB_SIZE)
        if blob is None:
            continue
        for kv in consts:
            key = _readable(m, kv, 32)
            # CBC: block i decrypts with block i-1 as IV, so the key is testable without the IV
            if key and _text_score(aes_cbc_decrypt(key, blob[:16], blob[16:16 + 256])) > 0.95:
                found = blob_va, blob, kv, key
                break
        if found:
            break
    if not found:
        raise AdError(f"{m.path}: thunk resolver {res:#x}: name blob / key not identified")
    blob_va, blob, kv, key = found
    iv = next((b for c in [kv + 32] + consts if (b := _readable(m, c, 16))
               and _text_score(aes_cbc_decrypt(key, b, blob[:16])) == 1.0), None)
    if iv is None:
        raise AdError(f"{m.path}: thunk resolver {res:#x}: IV not identified")
    pt = aes_cbc_decrypt(key, iv, blob)
    n = max(ids.values()) + 1
    table_va = None
    for c in consts:
        tb = _readable(m, c, 4 * min(n, 256))
        if tb is None:
            continue
        offs = struct.unpack("<%dI" % (len(tb) // 4), tb)
        if all(o < BLOB_SIZE and (o == 0 or pt[o - 1] == 0) for o in offs):
            table_va = c
            break
    if table_va is None:
        raise AdError(f"{m.path}: thunk resolver {res:#x}: offset table not identified")
    tab = struct.unpack("<%dI" % n, m.read(table_va, 4 * n))
    t = ThunkTable(res, blob_va, key, iv, table_va)
    for site in sorted(ids):
        o = tab[ids[site]]
        t.thunks[hex(site)] = [ids[site], pt[o:pt.index(b"\0", o)].decode("latin1")]
    return t
