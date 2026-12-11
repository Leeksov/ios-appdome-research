"""Tagged fusion blocks of libloader: <2-char tag> || 13 71 11 e9 49 0c 3e 5f || u32 length || value."""
from __future__ import annotations

FUSION_SIG = bytes.fromhex("137111e9490c3e5f")

#: `at` word bits that gate main-executable integrity features (6.26 / 6.27)
AT_BITS: dict[int, tuple[str, str]] = {
    0x4: ("__DATA,__secstring in-place decryption of the main executable", "set=skip"),
    0x40000: ("__DATA,__objc_methdefs in-place decryption of the main executable", "set=skip"),
    0x80000: ("objc_getClass GOT-slot remap", "set=skip"),
    0x100000: ("__TEXT,__text checksum (AntampAppTextHash)", "set=skip"),
    0x200000: ("selrefs_checksums check", "set=run"),
}


def fusion_blocks(data: bytes) -> dict[str, dict]:
    """{tag: {"offset": file offset of the value, "value": bytes}} for every fusion block."""
    out: dict[str, dict] = {}
    i = 0
    while True:
        i = data.find(FUSION_SIG, i)
        if i < 0:
            return out
        n = int.from_bytes(data[i + 8:i + 12], "little")
        out[data[i - 2:i].decode("latin1")] = {"offset": i + 12, "value": data[i + 12:i + 12 + n]}
        i += 1


def at_gating(data: bytes) -> dict:
    """Decode the `at` (and `bs`) fusion words: which integrity features are active."""
    fb = fusion_blocks(data)
    if "at" not in fb:
        return {"present": False}
    at = int.from_bytes(fb["at"]["value"][:4], "little")
    bs = int.from_bytes(fb["bs"]["value"][:8], "little") if "bs" in fb else None
    bits = {}
    for b, (feature, pol) in AT_BITS.items():
        s = bool(at & b)
        active = s if pol == "set=run" else not s
        bits[hex(b)] = {"set": s, "feature": feature, "effect": "ACTIVE" if active else "inactive"}
    return {"present": True, "at": hex(at), "bs": hex(bs) if bs is not None else None,
            "dp": fb["dp"]["value"][0] if "dp" in fb else None, "li": fb["li"]["value"][0] if "li" in fb else None,
            "bits": bits, "unreferenced_set_bits": hex(at & ~sum(AT_BITS)),
            "key_type_for_decryptors": 16 if (bs is not None and bs & 0x20000000) else 8}
