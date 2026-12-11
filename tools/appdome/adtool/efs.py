"""Data at rest: EFS files and EUD (encrypted NSUserDefaults), libloader 6.26 / 6.27.

EFS file: u32 magic 0xB16B00B5 | u32 version (1 = encrypted, 0 = passthrough) | u32 header length |
u32 TLV count | u64 0 | TLVs {u32 type, u32 len, value}: 2 IV(16), 3 key type (u32), 4 salt(16, optional),
5 u32 flag. Body = AES-256-CTR(key, counter = LE128(IV) + (offset >> 4)); no MAC, no padding.

Keys (raw 32 bytes): pad0(s) = (s + "0"*32)[:32]
  type 0: K0 ^ pad0(bundleId) ^ pad0(installUUID) ^ salt     (installUUID = <sandbox>/Library/if9rflTffx)
  type 5: K5 ^ pad0(bundleId) ^ salt
  no salt (cfg bit 0x2000 in 6.27 / 0x4000 in 6.26, and every EUD blob): base = K0 ^ pad0(bundleId)
          for both types; the third term (pad0(installUUID) for type 0, the 32-byte constant S5 for
          type 5) is XORed only into the bytes before the first NUL of base
  type 1: SHA256(bundleId || "whitelist"); type 3: external app secret (not derivable offline)
  types 2/4/6/7: static libloader constants
K0, K5 and S5 (identical in 6.26.10882 and 6.27.12320) and the static keys of 6.27.12320 (oxide) are
built in. Other builds can override them with --consts FILE (JSON {"K5": hex64, "S5": "32 chars",
"static": {"2": hex64, ...}}) or the EFS_CONSTS environment variable.

EUD shadow store <Library>/EN2UH9DZF3.plist = IV(16) || AES-256-CTR(no-salt key type 0 (5 if cfg 0x20),
binary plist). Legacy NSUserDefaults values "EUD$"+key (type 5) / "EUD2$"+key (type 0) use the same layout.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import key_type1
from .crypto import ctr_le
from .errors import AdError

EFS_MAGIC = 0xB16B00B5
APPDOME_MAGICS = {0x10FF1CE1: "config container", 0x26010000: "key blob container",
                  0xBE4EADED: "container", 0x26DF5CAA: "container", EFS_MAGIC: "EFS file"}
K0 = b"jpg;png;tif;gif;bmp;doc;xls;ppt;"
K5_HINT = ("280a174b", "466d")       # prefix / suffix shared by all known builds, validates a supplied K5
BUILTIN_CONSTS = {                    # extracted by emulating ad_get_key_by_type (oxide 0x3B71DC, Marriott 0x28F188)
    "K5": "280a174b282503613a1f2b580d28174a563a11502e08077f4d1802492934466d",
    "S5": "BzppXKdZNvMcjAqq4WakJgdD5tqrYD2V",
    "static": {                       # 6.27.12320 (oxide); other builds differ (see docs/features/crypto-keys-6.27.md)
        "2": "a132aa27a1b3eb97e024b412b1eef1981215b0d09c018b45feac84b7f3fa4978",
        "4": "630d5b7a736e4579604c4b42664548136c3f7238235671396e670d050b7f7234",
        "6": "630d5b7a736e4579604c4b42664548136c3f7238235671396e670d050b7f7234",
        "7": "724f793e78766e5077435663426d7f291b5b703118646f112a765718185c0128",
    },
}


@dataclass
class Consts:
    """Libloader constants supplied by the user."""
    k5: bytes | None = None
    s5: bytes | None = None
    static: dict[int, bytes] | None = None

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> "Consts":
        k5 = s5 = None
        if d.get("K5"):
            h = d["K5"].lower()
            if not (len(h) == 64 and h.startswith(K5_HINT[0]) and h.endswith(K5_HINT[1])):
                raise AdError("K5 does not match the expected prefix/suffix %s...%s" % K5_HINT)
            k5 = bytes.fromhex(h)
        if d.get("S5"):
            s = d["S5"]
            s5 = s.encode() if len(s) == 32 else bytes.fromhex(s)
            if len(s5) != 32:
                raise AdError("S5 must be 32 characters (or 64 hex digits)")
        static = {int(k): bytes.fromhex(v) for k, v in (d.get("static") or {}).items()}
        return cls(k5, s5, static)


def pad0(s: str | bytes) -> bytes:
    b = s.encode() if isinstance(s, str) else bytes(s)
    return (b + b"0" * 32)[:32]


def xor32(*parts: bytes) -> bytes:
    o = bytearray(32)
    for b in parts:
        for i in range(min(32, len(b))):
            o[i] ^= b[i]
    return bytes(o)


def derive_key(key_type: int, consts: Consts, bundle_id: str | None = None, install_uuid: str | None = None,
               salt: bytes | None = None) -> bytes:
    """32-byte key for an EFS / EUD key type (salt None = no-salt variant)."""
    if key_type in (0, 5) and not bundle_id:
        raise AdError(f"key type {key_type} needs --bundle-id")
    if key_type == 0 and not install_uuid:
        raise AdError("key type 0 needs --uuid (contents of Library/if9rflTffx)")
    if key_type == 5 and salt is not None and consts.k5 is None:
        raise AdError("key type 5 needs K5 (--consts FILE / EFS_CONSTS)")
    if salt is None and key_type in (0, 5):
        base = xor32(K0, pad0(bundle_id))           # K0 for both types (emulation-verified)
        n = base.index(0) if 0 in base else 32
        if key_type == 0:
            third = pad0(install_uuid)
        elif consts.s5 is None:
            raise AdError("no-salt key type 5 needs S5 (--consts FILE / EFS_CONSTS)")
        else:
            third = consts.s5
        return bytes(base[i] ^ (third[i] if i < n else 0) for i in range(32))
    if key_type == 0:
        return xor32(K0, pad0(bundle_id), pad0(install_uuid), salt or b"")
    if key_type == 5:
        return xor32(consts.k5, pad0(bundle_id), salt or b"")
    if key_type == 1:
        if not bundle_id:
            raise AdError("key type 1 needs --bundle-id")
        return key_type1(bundle_id)
    if consts.static and key_type in consts.static:
        return consts.static[key_type]
    raise AdError(f"key type {key_type} cannot be derived offline: pass --key (3 = external secret, 8 = binary hash)"
                  " or a static key in --consts")


@dataclass
class EfsHeader:
    version: int
    hdrlen: int
    key_type: int
    iv: bytes | None
    salt: bytes | None
    flag5: int | None
    u64: int
    tlv: dict[int, bytes]

    def to_json(self) -> dict[str, Any]:
        return {"version": self.version, "hdrlen": self.hdrlen, "key_type": self.key_type,
                "iv": self.iv.hex() if self.iv else None, "salt": self.salt.hex() if self.salt else None,
                "flag5": self.flag5, "u64": self.u64, "tlv": {str(k): v.hex() for k, v in self.tlv.items()}}


def parse_efs(b: bytes) -> EfsHeader:
    if len(b) < 24:
        raise AdError("file too short for an EFS header")
    magic, ver, hlen, n = struct.unpack_from("<IIII", b, 0)
    if magic != EFS_MAGIC:
        raise AdError(f"not an EFS file (magic {magic:#x})")
    if n > 6 or hlen > len(b):
        raise AdError("corrupt EFS header")
    tl: dict[int, bytes] = {}
    o = 24
    for _ in range(n):
        t, ln = struct.unpack_from("<II", b, o)
        tl[t] = b[o + 8:o + 8 + ln]
        o += 8 + ln
    kt = struct.unpack("<I", tl[3])[0] if len(tl.get(3, b"")) == 4 else 0
    f5 = struct.unpack("<I", tl[5])[0] if len(tl.get(5, b"")) == 4 else None
    return EfsHeader(ver, hlen, kt, tl.get(2), tl.get(4), f5, struct.unpack_from("<Q", b, 16)[0], tl)


def decrypt_efs(b: bytes, consts: Consts, bundle_id: str | None = None, install_uuid: str | None = None,
                key: bytes | None = None) -> tuple[EfsHeader, bytes]:
    h = parse_efs(b)
    if h.version == 0:
        return h, b[h.hdrlen:]
    if h.iv is None:
        raise AdError("EFS header has no IV (TLV 2)")
    k = key or derive_key(h.key_type, consts, bundle_id, install_uuid, h.salt)
    return h, ctr_le(k, h.iv, b[h.hdrlen:])


def encrypt_efs(plain: bytes, consts: Consts, key_type: int = 0, bundle_id: str | None = None,
                install_uuid: str | None = None, iv: bytes | None = None, salt: bytes | None = b"") -> bytes:
    """Writer re-implementation (oxide 0x3D6DD0 / 0x3D8954) for tests; salt b"" = random, None = no salt."""
    iv = iv or os.urandom(16)
    if salt == b"":
        salt = os.urandom(16)
    tl = [(2, iv), (3, struct.pack("<I", key_type))] + ([(4, salt)] if salt is not None else [])
    body = b"".join(struct.pack("<II", t, len(v)) + v for t, v in tl)
    hdr = struct.pack("<IIIIQ", EFS_MAGIC, 1, 24 + len(body), len(tl), 0) + body
    return hdr + ctr_le(derive_key(key_type, consts, bundle_id, install_uuid, salt), iv, plain)


def eud_decrypt(blob: bytes, consts: Consts, key_type: int = 0, bundle_id: str | None = None,
                install_uuid: str | None = None, key: bytes | None = None, skip: int = 0) -> bytes:
    """EUD blob = [skip] || IV(16) || AES-256-CTR(no-salt key, IV, data)."""
    blob = blob[skip:]
    if len(blob) < 16:
        raise AdError("EUD blob shorter than its IV")
    k = key or derive_key(key_type, consts, bundle_id, install_uuid, None)
    return ctr_le(k, blob[:16], blob[16:])


def scan(root: str | Path) -> list[tuple[str, str]]:
    """Files under `root` that start with an Appdome magic: [(path, kind)]."""
    out = []
    for dp, _, fs in os.walk(root):
        for f in sorted(fs):
            p = os.path.join(dp, f)
            try:
                with open(p, "rb") as fh:
                    h = fh.read(4)
            except OSError:
                continue
            if len(h) == 4 and struct.unpack("<I", h)[0] in APPDOME_MAGICS:
                out.append((p, APPDOME_MAGICS[struct.unpack("<I", h)[0]]))
    return sorted(out)


def consts_from(path: str | None) -> Consts:
    """Built-in constants, overridden by `path` or $EFS_CONSTS (keys given there replace the built-in ones)."""
    from .config import load_consts
    user = load_consts(path or os.environ.get("EFS_CONSTS"))
    merged = {**BUILTIN_CONSTS, **{k: v for k, v in user.items() if k != "static"}}
    merged["static"] = {**BUILTIN_CONSTS["static"], **(user.get("static") or {})}
    return Consts.from_json(merged)


def read_uuid(arg: str | None) -> str | None:
    """--uuid accepts the UUID string or a path to the if9rflTffx file."""
    if arg and Path(arg).is_file():
        return Path(arg).read_bytes().split(b"\0")[0].decode().strip()
    return arg
