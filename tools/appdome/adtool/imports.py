"""XOR-32 import-name table in the `__ASSETS` segment (6.26 / 6.27).

Layout: u32 offsets[N] followed by the name blob; name[j] = blob[off+j] ^ key[(off+j) & 31].
The key is recovered from known plaintext (names start with '_' and end with NUL); a relative
index (j & 31) is tried as well and the more consistent decoding wins.
"""
from __future__ import annotations

import collections
import struct
from dataclasses import dataclass

from .errors import AdError
from .macho import MachO


@dataclass
class ImportTable:
    names: list[str]
    key: bytes
    mode: str          # "abs" (key index = blob offset) or "rel" (index within the name)
    segment_va: int
    count_ok: int


def _offsets(d: bytes) -> list[int]:
    n = 1
    while 4 * (n + 1) <= len(d):
        o, p = struct.unpack_from("<II", d, 4 * (n - 1))
        if not (o < p < len(d) - 4 * (n + 1)):
            break
        n += 1
    return list(struct.unpack_from("<%dI" % n, d, 0))


def _decode(blob: bytes, idx: list[int], key: bytes, absolute: bool) -> list[str]:
    out = []
    for i, o in enumerate(idx):
        e = idx[i + 1] if i + 1 < len(idx) else len(blob)
        raw = bytes(blob[o + j] ^ key[((o + j) if absolute else j) & 31] for j in range(e - o))
        out.append(raw.split(b"\0")[0].decode("latin1"))
    return out


def decrypt_imports(m: MachO) -> ImportTable:
    seg = m.segment("__ASSETS")
    if seg is None or not seg.filesize:
        raise AdError(f"{m.path}: no __ASSETS segment (not a 6.2x libloader?)")
    d = m.data[seg.fileoff:seg.fileoff + seg.filesize]
    idx = _offsets(d)
    blob = d[4 * len(idx):]
    best: ImportTable | None = None
    for absolute in (True, False):
        votes = [collections.Counter() for _ in range(32)]
        for i, o in enumerate(idx):
            if o >= len(blob):
                continue
            kp = (lambda j: (o + j) & 31) if absolute else (lambda j: j & 31)
            votes[kp(0)][blob[o] ^ ord("_")] += 1
            if i + 1 < len(idx):
                e = idx[i + 1]
                votes[kp(e - o - 1)][blob[e - 1]] += 1
        key = bytes(v.most_common(1)[0][0] if v else 0 for v in votes)
        names = _decode(blob, idx, key, absolute)
        ok = sum(1 for n in names if n.isprintable() and n.startswith("_"))
        if best is None or ok > best.count_ok:
            best = ImportTable(names, key, "abs" if absolute else "rel", seg.vmaddr, ok)
    assert best is not None
    if best.count_ok < len(idx) * 0.9:
        raise AdError(f"{m.path}: import table did not decode ({best.count_ok}/{len(idx)} names plausible)")
    return best
