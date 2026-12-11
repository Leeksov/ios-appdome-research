"""AES helpers shared by every command (backend: `cryptography`, fallback `pycryptodome`)."""
from __future__ import annotations

import hashlib
import struct
from typing import Callable

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    def _ecb(key: bytes) -> Callable[[bytes], bytes]:
        return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update

    def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return d.update(data) + d.finalize()
except ImportError:  # pragma: no cover - exercised only without `cryptography`
    from Crypto.Cipher import AES

    def _ecb(key: bytes) -> Callable[[bytes], bytes]:
        return AES.new(key, AES.MODE_ECB).encrypt

    def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        return AES.new(key, AES.MODE_CBC, iv).decrypt(data)

M128 = (1 << 128) - 1


def aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    """Raw AES-ECB encryption of whole blocks."""
    return _ecb(key)(data)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings, truncated to the shorter one."""
    n = min(len(a), len(b))
    return (int.from_bytes(a[:n], "little") ^ int.from_bytes(b[:n], "little")).to_bytes(n, "little")


def ctr_keystream(key: bytes, counter: int, nblocks: int) -> bytes:
    """AES keystream for a 128-bit little-endian counter incremented by one per block."""
    blocks = b"".join(((counter + i) & M128).to_bytes(16, "little") for i in range(nblocks))
    return _ecb(key)(blocks)


def ctr_le(key: bytes, iv: bytes, data: bytes, offset: int = 0) -> bytes:
    """AES-256-CTR with the IV as a little-endian 128-bit counter; `offset` = plaintext position of data[0]."""
    skip = offset & 15
    nblocks = (skip + len(data) + 15) // 16
    ks = ctr_keystream(key, int.from_bytes(iv, "little") + (offset >> 4), nblocks)
    return xor_bytes(data, ks[skip:skip + len(data)])


class AddressCtr:
    """Address-indexed AES-CTR used by libloader string layers.

    ks(a) = AES_K(LE128(((u32)a) >> 4))[a & 15]; the keystream depends only on the absolute VA.
    """

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("AES-256 key must be 32 bytes")
        self.key = key
        self._enc = _ecb(key)

    def keystream(self, va: int, n: int) -> bytes:
        first, last = va >> 4, (va + n - 1) >> 4
        blocks = b"".join(struct.pack("<I", c & 0xFFFFFFFF) + b"\0" * 12 for c in range(first, last + 1))
        ks = self._enc(blocks)
        return ks[va & 15:(va & 15) + n]

    def decrypt(self, va: int, ct: bytes) -> bytes:
        return xor_bytes(ct, self.keystream(va, len(ct)))


def md5(b: bytes) -> bytes:
    return hashlib.md5(b).digest()


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()
