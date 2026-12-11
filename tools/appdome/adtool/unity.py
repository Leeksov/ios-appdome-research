"""Hidden Unity IL2CPP metadata (6.27.12320, oxide).

The libloader mmap hook serves `HiddenMetadataPath` instead of `GlobalMetadataRelativePath`:
  unity key  = first 32 bytes of decrypt(base64(UnityEncIosEncodedKey), type-1 key)   (key type 21, raw)
  file       = container (hdrlen, IV at +0x20) -> AES-256-CTR (LE128 counter from IV)
               -> u32 raw size || raw deflate stream
  magic      = replaced with 0x7CCFD0C3 unless DisableMetadataMagicCorruption; restored to 0xFAB11BAF.
"""
from __future__ import annotations

import base64
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path

from .config import DecodedConfig, key_type1, load_app
from .crypto import ctr_le
from .errors import AdError

IL2CPP_MAGIC = 0xFAB11BAF


@dataclass
class UnityResult:
    key: bytes
    hidden_path: str
    stored_magic: int
    size: int
    data: bytes


def _container(b: bytes) -> tuple[int, bytes, int]:
    if len(b) < 0x20:
        raise AdError("container too short")
    hlen = struct.unpack_from("<I", b, 8)[0]
    cipher, ivlen = struct.unpack_from("<II", b, 0x18)
    if cipher != 2:
        raise AdError(f"unsupported container cipher {cipher}")
    return hlen, b[0x20:0x20 + ivlen], cipher


def unity_key(encoded_b64: str, bundle_id: str) -> bytes:
    """Key type 21: decrypt the base64 key blob with the type-1 key, keep the first 32 bytes."""
    blob = base64.b64decode(encoded_b64)
    hlen, iv, _ = _container(blob)
    return ctr_le(key_type1(bundle_id), iv, blob[hlen:])[:32]


def decrypt_metadata(raw: bytes, key: bytes, fix_magic: bool = True) -> tuple[bytes, int]:
    """(metadata, magic as stored) of a hidden metadata file."""
    hlen, iv, _ = _container(raw)
    pt = ctr_le(key, iv, raw[hlen:])
    size = struct.unpack_from("<I", pt, 0)[0]
    try:
        d = zlib.decompressobj(-15)
        out = bytearray(d.decompress(pt[4:]) + d.flush())
    except zlib.error as e:
        raise AdError(f"metadata did not inflate ({e}); wrong key?") from None
    if len(out) != size:
        raise AdError(f"inflated size {len(out)} != declared {size}")
    stored = struct.unpack_from("<I", out, 0)[0]
    if fix_magic:
        struct.pack_into("<I", out, 0, IL2CPP_MAGIC)
    return bytes(out), stored


def decrypt_app_metadata(app: str | Path, cfg: DecodedConfig | None = None, key_b64: str | None = None,
                         hidden: str | None = None, fix_magic: bool = True) -> UnityResult:
    """Decrypt the hidden metadata of an app, taking key and path from the decoded config."""
    a = load_app(app)
    if cfg is not None:
        key_b64 = key_b64 or cfg.get("UnityEncIosEncodedKey")[0]
        hidden = hidden or cfg.get("HiddenMetadataPath")[0]
    if not key_b64:
        raise AdError("UnityEncIosEncodedKey not found in the config (not a Unity app protected by 6.27?)")
    if not hidden:
        raise AdError("HiddenMetadataPath not found; pass --hidden")
    p = a.path / hidden
    if not p.is_file():
        raise AdError(f"hidden metadata file not found: {p}")
    key = unity_key(key_b64, a.bundle_id)
    data, stored = decrypt_metadata(p.read_bytes(), key, fix_magic)
    return UnityResult(key, hidden, stored, len(data), data)
