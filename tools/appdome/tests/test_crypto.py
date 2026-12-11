import struct

from adtool.crypto import AddressCtr, aes_cbc_decrypt, aes_ecb_encrypt, ctr_le, xor_bytes

KEY = bytes(range(32))


def test_aes256_fips197_vector():
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert aes_ecb_encrypt(KEY, pt).hex() == "8ea2b7ca516745bfeafc49904b496089"


def test_ctr_le_counter_is_little_endian_and_increments():
    iv = bytes(range(1, 17))
    ks = ctr_le(KEY, iv, bytes(32))
    c0 = int.from_bytes(iv, "little")
    exp = aes_ecb_encrypt(KEY, c0.to_bytes(16, "little")) + aes_ecb_encrypt(KEY, (c0 + 1).to_bytes(16, "little"))
    assert ks == exp


def test_ctr_le_offset_matches_full_stream():
    iv = bytes(range(16, 32))
    data = bytes(range(256)) * 3
    full = ctr_le(KEY, iv, data)
    for off in (0, 1, 15, 16, 17, 100):
        assert ctr_le(KEY, iv, data[off:], offset=off) == full[off:]


def test_address_ctr_keystream():
    c = AddressCtr(KEY)
    va = 0x5EB96B
    ks = c.keystream(va, 40)
    exp = b"".join(aes_ecb_encrypt(KEY, struct.pack("<I", b) + bytes(12)) for b in range(va >> 4, ((va + 40) >> 4) + 1))
    assert ks == exp[va & 15:(va & 15) + 40]
    assert c.decrypt(va, c.decrypt(va, b"hello world")) == b"hello world"


def test_cbc_and_xor():
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    iv = bytes(16)
    pt = b"A" * 64
    enc = Cipher(algorithms.AES(KEY), modes.CBC(iv)).encryptor()
    assert aes_cbc_decrypt(KEY, iv, enc.update(pt) + enc.finalize()) == pt
    assert xor_bytes(b"\x0f\xf0", b"\xff\xff\x00") == b"\xf0\x0f"
