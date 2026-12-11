# Unity IL2CPP metadata encryption — 5.26, Oxide 1.13.1019 (legacy)

> **Legacy (5.26).** For 6.27.12320 the
> scheme changed (AES-256-CTR with a little-endian counter, raw-deflate layer, `UnityEncIosEncodedKey`
> is a type-1 key container, `mmap` hook): see [unity-metadata-6.27](unity-metadata-6.27.md).
> See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

## Summary

**Oxide: Survival Island 1.13.1019** (`com.catsbit.oxidesurvivalisland`, Unity 6000.3.18f1) is wrapped with **Appdome SDK v5.26.9654.71427**. The metadata (`global-metadata.dat`, 11.8 MB) is no longer encrypted by the game's old custom cipher (wrapper + 7 sections, plaintext body). The entire file is now encrypted by Appdome's **Unity IL2CPP encryption** feature (part of EFS — Encrypted File System).

- Fully high-entropy (7.8 uniformly, 0 unencrypted windows out of 2890).
- Non-repeating XOR (frequency analysis over periods 8..1024 does not reduce entropy) — block/stream cipher, consistent with Appdome's AES-256-CBC engine.
- Magic is corrupted (`DisableMetadataMagicCorruption` = off) — standard `0xFAB11BAF` / old `0x274159DA` not present under any simple transformation.

## Config Keys (decrypted libloader strings)

| String | src_addr | Purpose |
|---|---|---|
| `UnityEncIosEncodedKey` | 0xB3B02A | Unity encryption key (base64-encoded in rulebase) |
| `GlobalMetadataRelativePath` | 0xB3B00F | Relative path to metadata |
| `HiddenMetadataPath` | 0xB3AFDD | Hidden path (actual encrypted file) |
| `DisableMetadataMagicCorruption` | 0xB3AFF0 | Magic corruption toggle |
| `efs_crypt_file_in_place_lock` | 0xB26434 | EFS encrypts files in-place |

## Functions (libloader)

| Function | Role |
|---|---|
| `sub_8BDC78` (0x2C0) | Resolves key (`UnityEncIosEncodedKey`) → `qword_C1DE90` and path (`GlobalMetadataRelativePath`) → `qword_C1DE80`. CFF-obfuscated. |
| `sub_8BDAB0` (0x1C8) | Decodes key: `sub_8BCB40(key, buf, &len)` (config read) → `sub_2B3E90(buf, len, 1, ...)` (decode/derive). |
| `sub_8BD35C` (0x754) | Resolves `HiddenMetadataPath` + `DisableMetadataMagicCorruption`, opens and reads file. Path logic under CFF. |
| `sub_2A1704` | AES-256 engine (standard, 14 rounds). T-tables obfuscated: `stored = reverse(standard) XOR 0x55`. |

## Real Metadata Location

Appdome hides the real metadata via `HiddenMetadataPath`. The file at the standard path (`Data/Managed/Metadata/global-metadata.dat`, 11.8 MB) is a **decoy**. The real one is `Data/f998689c79049b` (24.16 MB).

Format — **Appdome EFS container**:

```
offset  size  field
0x00    4     magic (00 00 01 26)
0x04    4     version = 1
0x08    4     header_len = 0x3C (60)
0x0C    4     = 2
0x10    8     = 0
0x18    4     TLV type = 2
0x1C    4     TLV len  = 0x10 (16)
0x20    16    IV = db ce ab 5c 0f 08 c6 64 4e 85 3d 8c 58 2f a0 ca
0x30    4     TLV type = 3
0x34    4     TLV len  = 4
0x38    4     value = 0x15 (21)
0x3C    ...   ciphertext (24,160,180 bytes)
```

## Cipher — Standard AES-256 (obfuscated constants)

`sub_2A1704` is **standard AES-256** (14 rounds, Nk=8, key loaded as 8 words with bswap). T-tables at BD934C/BD974C/BD9B4C/BD9F4C and Rcon at BDB44C are stored **obfuscated**: `stored = reverse(standard_Te0_word) XOR 0x55`. Mask `0x5555555555555555` in code confirms. **Verified on all entries at BD934C.**

The entire Appdome SDK uses **standard crypto** (AES-256 + RSA), obfuscation is only in CFF code + XOR-0x55 on constant tables.

## Key Architecture

- **Imports**: hardcoded key @0xAD4A80 → AES-256-CBC. Fully decrypted.
- **EFS files** (rulebase, metadata, assets): derived EFS master key (unknown). Read through `sub_28285C → sub_283668`.
- **Rulebase TLV values**: key from `sub_8ABA10` (passed to `sub_288974`).
- **Metadata Unity layer**: `UnityEncIosEncodedKey` from rulebase dictionary → base64 decode → AES key.

Each layer requires the previous one. Root = EFS master key / rulebase.

## Full Key Derivation Chain

```
1. Rulebase file: j1O1pP4cpnaLPxs2xoSf/uTPEauDexK34zwVRiCRp
   ├── Format: EFS container (magic e1 1c ff 10, header 60 bytes)
   ├── IV: 23 32 ad d9 db 9b 46 e7 f0 97 68 b4 35 f4 ad b5
   ├── Size: 361,503 bytes (encrypted key-value config)
   └── Encrypted with AES using derived key

2. sub_281DA8 (rulebase_init):
   ├── sub_2123CC(byte_C05660, "uTPEauDexK34zwVRiCRp") → decrypt filename
   ├── sub_28285C(byte_C05660, &size) → read blob from file
   ├── sub_8ABA10() + sub_8AD198() → derive decryption key
   ├── sub_288410(dict, blob+1, size-5, derived_key, ctx) → parse TLV blob
   └── qword_C05658 = parsed dictionary (rb-tree)

3. sub_283C38("UnityEncIosEncodedKey") → dictionary lookup
   └── sub_2859B8(qword_C05658, key) → rb-tree search → base64-encoded value

4. sub_8BCB40 (config_reader):
   └── base64 decode → raw key bytes (16 or 32 bytes)

5. sub_8BDAB0 (key_decoder):
   └── sub_2B3E90(raw_bytes, len, 1, ...) → final AES key for metadata decryption
```

## Remaining Steps

1. Extract EFS master key (emulate `sub_8ABA10 → sub_8AD198 → arithmetic loop` or trace on device)
2. Decrypt rulebase → parse TLV → extract `UnityEncIosEncodedKey` value
3. Base64 decode → `sub_2B3E90` → final AES key
4. Decrypt `Data/f998689c79049b` (24 MB) with key + IV from header
