"""`__DATA` string pool (new in 6.27).

desc = { u8 tbl[64]; u64 offset; u64 length }        (6.27.1 @ 0x681478)
key[i] = InitFunc[i] ^ tbl[32 + i]   pool = __DATA.vmaddr + offset   pool[j] ^= key[j & 31]

The descriptor is found by brute force: every 8-aligned (offset, length) candidate in `__DATA`
is tried with every `__mod_init_func` entry; the most printable decryption wins.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from .crypto import xor_bytes
from .macho import MachO

_PRINTABLE = bytes(range(32, 127)) + b"\0"
SCORE_THRESHOLD = 0.9


@dataclass
class Pool:
    desc_va: int
    pool_va: int
    length: int
    init_func: int
    key: bytes
    score: float
    data: bytes = b""


def _xor_rep(data: bytes, key: bytes) -> bytes:
    rep = key * (len(data) // 32 + 1)
    return xor_bytes(data, rep[:len(data)])


def _score(b: bytes) -> float:
    return (len(b) - len(b.translate(None, _PRINTABLE))) / max(len(b), 1)


def find_pool(m: MachO) -> Pool | None:
    """Locate and decrypt the pool; None if no candidate scores above SCORE_THRESHOLD."""
    seg = m.segment("__DATA")
    if seg is None:
        return None
    dd = m.data[seg.fileoff:seg.fileoff + seg.filesize]
    codes = []
    for f in m.init_funcs():
        try:
            codes.append((f, m.read(f, 32)))
        except Exception:
            continue
    best: Pool | None = None
    for p in range(0, len(dd) - 0x50, 8):
        off, ln = struct.unpack_from("<QQ", dd, p + 0x40)
        if not (0x1000 < ln < 0x200000 and 0 < off and off % 16 == 0 and off + ln <= len(dd)):
            continue
        tbl = dd[p + 32:p + 64]
        sample = dd[off:off + min(ln, 4096)]
        for f, code in codes:
            key = xor_bytes(code, tbl)
            s = _score(_xor_rep(sample, key))
            if best is None or s > best.score:
                best = Pool(seg.vmaddr + p, seg.vmaddr + off, ln, f, key, s)
    if best is None or best.score <= SCORE_THRESHOLD:
        return None
    off = best.pool_va - seg.vmaddr
    best.data = _xor_rep(dd[off:off + best.length], best.key)
    return best


def pool_strings(data: bytes, base_va: int, min_len: int = 4) -> dict[str, str]:
    """NUL-separated printable strings of a decrypted pool, keyed by decimal VA."""
    out: dict[str, str] = {}
    start = 0
    for i, b in enumerate(data):
        if b == 0:
            s = data[start:i]
            if len(s) >= min_len and all(32 <= c < 127 or c in (9, 10, 13) for c in s):
                out[str(base_va + start)] = s.decode("ascii")
            start = i + 1
    return out
