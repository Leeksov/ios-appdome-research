"""Builders for synthetic Mach-O images, containers and BSON used by the unit tests."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

PAGE = 0x4000


@dataclass
class Sect:
    name: str
    data: bytes
    align: int = 16


@dataclass
class Seg:
    name: str
    sections: list[Sect] = field(default_factory=list)
    raw: bytes | None = None          # segment without sections


def build_macho(segs: list[Seg], extra_cmds: list[bytes] = (), base: int = 0) -> tuple[bytes, dict[str, int]]:
    """Thin arm64 MH_DYLIB image; returns (bytes, {"SEG,sect" or "SEG": vmaddr})."""
    ncmds = len(segs) + len(extra_cmds)
    hdr_size = 32 + sum(72 + 80 * len(s.sections) for s in segs) + sum(len(c) for c in extra_cmds)
    addrs: dict[str, int] = {}
    layout = []
    va = base
    fo = 0
    for i, s in enumerate(segs):
        body = bytearray()
        sect_info = []
        start = hdr_size if i == 0 else 0
        body += b"\0" * start
        for sc in s.sections:
            while len(body) % sc.align:
                body.append(0)
            sect_info.append((sc, va + len(body), fo + len(body)))
            addrs[f"{s.name},{sc.name}"] = va + len(body)
            body += sc.data
        if s.raw is not None:
            body += s.raw
        size = (len(body) + PAGE - 1) // PAGE * PAGE or PAGE
        body += b"\0" * (size - len(body))
        addrs[s.name] = va
        layout.append((s, va, fo, bytes(body), sect_info))
        va += size
        fo += size
    cmds = b""
    for s, sva, sfo, body, sect_info in layout:
        c = struct.pack("<II16s4Q4I", 0x19, 72 + 80 * len(sect_info), s.name.encode(), sva, len(body), sfo, len(body),
                        7, 7, len(sect_info), 0)
        for sc, a, o in sect_info:
            c += struct.pack("<16s16sQQI4I3I", sc.name.encode(), s.name.encode(), a, len(sc.data), o, 4, 0, 0, 0, 0, 0, 0)
        cmds += c
    cmds += b"".join(extra_cmds)
    header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, ncmds, len(cmds), 0, 0)
    image = bytearray(b"".join(x[3] for x in layout))
    image[:len(header) + len(cmds)] = header + cmds
    return bytes(image), addrs


def lc_str(cmd: int, s: str, extra: bytes = b"") -> bytes:
    """Load command whose string follows a fixed part (LC_RPATH: no extra; LC_LOAD_DYLIB: 16 bytes)."""
    off = 12 + len(extra)
    body = s.encode() + b"\0"
    size = (off + len(body) + 7) // 8 * 8
    return struct.pack("<III", cmd, size, off) + extra + body + b"\0" * (size - off - len(body))


def lc_dylib(name: str, weak: bool = False) -> bytes:
    return lc_str(0x80000018 if weak else 0xC, name, struct.pack("<III", 2, 0x10000, 0x10000))


# ---------------------------------------------------------------- AArch64 encoders
def enc_adrp(rd: int, pc: int, target: int) -> int:
    imm = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    imm &= (1 << 21) - 1
    return 0x90000000 | ((imm & 3) << 29) | ((imm >> 2) << 5) | rd


def enc_add(rd: int, rn: int, imm: int) -> int:
    return 0x91000000 | (imm << 10) | (rn << 5) | rd


def enc_bl(pc: int, target: int) -> int:
    return 0x94000000 | (((target - pc) >> 2) & 0x3FFFFFF)


def enc_movz(rd: int, imm: int, x: bool = False) -> int:
    return (0xD2800000 if x else 0x52800000) | (imm << 5) | rd


NOP = 0xD503201F
RET = 0xD65F03C0


# ---------------------------------------------------------------- scrambled BSON
TAG = {"str": 246, "doc": 212, "arr": 28, "bool": 65, "null": 154, "i32": 126, "dbl": 33, "i64": 56}


def bson(doc, names=lambda k: k) -> bytes:
    """Encode dict/list with libloader's scrambled tags; `names` maps element names."""
    items = list(doc.items()) if isinstance(doc, dict) else [(str(i), v) for i, v in enumerate(doc)]
    body = b""
    for k, v in items:
        nm = (names(k) if isinstance(doc, dict) else k).encode() + b"\0"
        if isinstance(v, bool):
            body += bytes([TAG["bool"]]) + nm + bytes([v])
        elif v is None:
            body += bytes([TAG["null"]]) + nm
        elif isinstance(v, int):
            body += bytes([TAG["i32"]]) + nm + struct.pack("<i", v)
        elif isinstance(v, float):
            body += bytes([TAG["dbl"]]) + nm + struct.pack("<d", v)
        elif isinstance(v, str):
            b = v.encode() + b"\0"
            body += bytes([TAG["str"]]) + nm + struct.pack("<i", len(b)) + b
        elif isinstance(v, dict):
            body += bytes([TAG["doc"]]) + nm + bson(v, names)
        elif isinstance(v, list):
            body += bytes([TAG["arr"]]) + nm + bson(v, names)
        else:
            raise TypeError(type(v))
    return struct.pack("<i", len(body) + 5) + body + b"\0"


def container(plain: bytes, key: bytes, key_type: int, iv: bytes = bytes(range(16)), magic: int = 0x10FF1CE1) -> bytes:
    """0x10FF1CE1 config container (header 0x3C bytes, TLV 3 = key type)."""
    from adtool.crypto import ctr_le
    tlv = struct.pack("<III", 3, 4, key_type)
    hdr = struct.pack("<IIII", magic, 1, 0x3C, 2) + bytes(8) + struct.pack("<II", 2, 16) + iv + tlv
    assert len(hdr) == 0x3C
    return hdr + ctr_le(key, iv, plain)


# ---------------------------------------------------------------- synthetic libloader
SALT = "QwErTyUiOpAsDfGhJkLzXcVbNmQwErTy"
STRINGS = ["mainBundle", "objectForInfoDictionaryKey:", "%s/if9rflTffx", "CFBundleIdentifier",
           "rootcheck_ios_jailbreak_paths", "init", "alloc", "stringWithFormat:"]
IMPORTS = ["_objc_msgSend", "_dlsym", "_strlen", "_CCRandomGenerateBytes", "_ptrace", "_sysctl"] + \
    ["_sym%d%s" % (i, "x" * (i % 7)) for i in range(90)]
POOL_TEXT = b"X25519MLKEM768\0secp256r1\0" * 300
INIT_CODE = bytes.fromhex("ff031f8a1f2003d5ff031f8a001c00f000203691611500101f2003d563ad0614")
N_CALLS = 240


@dataclass
class SynthLib:
    data: bytes
    addrs: dict[str, int]
    strings: dict[int, str]          # VA -> plaintext of the encrypted literals
    import_key: bytes
    pool_key_tbl: bytes
    dec_str: int
    dec_sel: int


def _import_assets(key: bytes) -> bytes:
    n = len(IMPORTS)
    offs, blob = [], b""
    for name in IMPORTS:
        offs.append(len(blob))
        blob += name.encode() + b"\0"
    enc = bytes(b ^ key[j & 31] for j, b in enumerate(blob))
    return struct.pack("<%dI" % n, *offs) + enc


def build_libloader() -> SynthLib:
    """Small 6.27-style libloader: init func key, encrypted strings + call sites, pool, CFStrings, imports."""
    from adtool.crypto import AddressCtr
    lits = b"".join(s.encode() + b"\0" for s in STRINGS)
    n_text = 64 + 16 * N_CALLS + 8
    cfs_n = 2
    imp_key = bytes((7 * i + 3) & 0xFF for i in range(32))
    tbl = bytes((11 * i + 5) & 0xFF for i in range(64))

    def segs(text=b"\0" * n_text, ct=b"\0" * len(lits), inits=b"\0" * 8, data_raw=b"\0" * 0x80, cfs=b"\0" * 32 * cfs_n,
             pool=b"\0" * len(POOL_TEXT)):
        cstr = b"LIBLOADER_VERSION=6.27.99.12345\0\0" + SALT.encode() + b"\0"
        return [
            Seg("__TEXT", [Sect("__text", text), Sect("__cstring", cstr), Sect("__objc_ctorinfo", ct, 1)]),
            Seg("__DATA", [Sect("__mod_init_func", inits, 8), Sect("__cfstring", cfs, 8),
                           Sect("__const", data_raw, 16), Sect("__data", pool, 16)]),
            Seg("__ASSETS", raw=_import_assets(imp_key)),
        ]

    _, a = build_macho(segs())
    text_va, ct_va = a["__TEXT,__text"], a["__TEXT,__objc_ctorinfo"]
    init_va = text_va
    dec_str, dec_sel = text_va + 32, text_va + 40
    va2str, off = {}, 0
    for s in STRINGS:
        va2str[ct_va + off] = s
        off += len(s) + 1
    srcs = list(va2str)
    words = list(struct.unpack("<8I", INIT_CODE)) + [RET, RET] + [NOP] * 6
    for i in range(N_CALLS):
        pc = text_va + 4 * len(words)
        src = srcs[i % len(srcs)]
        target = dec_sel if va2str[src].endswith(":") or va2str[src] in ("init", "alloc") else dec_str
        words += [enc_adrp(1, pc, src), enc_add(1, 1, src & 0xFFF), enc_movz(2, 0), enc_bl(pc + 12, target)]
    words += [RET, RET]
    text = struct.pack("<%dI" % len(words), *words)
    ctr = AddressCtr(INIT_CODE)
    ct = ctr.decrypt(ct_va, lits)
    # pool descriptor in __DATA,__const; pool in __DATA,__data
    pool_va = a["__DATA,__data"]
    key = bytes(c ^ t for c, t in zip(INIT_CODE, tbl[32:]))
    pool = bytes(b ^ key[j & 31] for j, b in enumerate(POOL_TEXT))
    desc = tbl + struct.pack("<QQ", pool_va - a["__DATA"], len(POOL_TEXT))
    data_raw = desc + b"\0" * (0x80 - len(desc))
    cfs = b"".join(struct.pack("<QQQQ", 0x1234, 0x7C8, srcs[k], len(STRINGS[k])) for k in range(cfs_n))
    data, a2 = build_macho(segs(text, ct, struct.pack("<Q", init_va), data_raw, cfs, pool))
    assert a2 == a
    return SynthLib(data, a, va2str, imp_key, tbl, dec_str, dec_sel)
