# Rulebase key derivation (KDF) chain — 6.26.11471 (legacy)

> **Legacy (6.26.11471).** The shipped config files of 6.26.10882 and 6.27 decrypt with the type-1 / type-8 keys described in [fused-config](fused-config.md), not with this chain.
> See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

Static reverse engineering of the 6.26.11471 rulebase key derivation.

## Inputs

| Input | Location | Value/Size |
|---|---|---|
| RSA-2048 PEM public key | `0x70D2CA` | Parsed by `sub_200D04` → `qword_74DDE8[0]` |
| 32-byte seed | `0x7434CF` (__adcfgvars) | `c51e30d5a1f637b750776b7ef99d1455c6f2a83971c2f8c14646ee990fcdd091` |
| Salt string (32 chars) | `0x70D2A9` | `ClLMDAwblMZhGFdHsQuNOYDolsnPNLti` |
| Rulebase IV | File offset 0x20 | 16 bytes from EFS container header |

## Pipeline (6 stages)

### Stage 1: RSA Key Init
`sub_200D04` (dispatch_once via `sub_1F7800`)
- Parses PEM RSA-2048 public key
- Stores key object at `qword_74DDE8[0]`
- Modulus size: 256 bytes (`sub_126B64`: `(bit_count + 7) / 8`)

### Stage 2: Seed Decode
`sub_1F7E28` → `sub_29789C` → `sub_296D94`
- Takes 32-byte seed + mode flag (1/8/16 based on `qword_70DAEE`)
- Expands into binary blob containing:
  - RSA-processable data
  - 64-byte hash signature
  - modulus_size bytes of key material

### Stage 3: Core Key Extraction
`sub_201538` (3904 bytes, 156 basic blocks)

**3a. Seed validation**: `sub_1F7B88` checks seed against 6-byte prefix at `unk_7434C9`

**3b. Hash context init**:
- SHA-512: `sub_2826EC` → `sub_135C54` (standard IV, 128-byte blocks)
- SHA-256: `sub_2826D4` → init (64-byte blocks via `sub_131F40`)

**3c. 64-iteration scrambling loop** (`0x2018BC`-`0x20190C`):
```
state = 0x7FB8326C
for i in 0..63:
    bits = (state >> 12) & 0x60
    state |= (0x10212010 if bits else 0x70020000)
    if popcount(bits) <= 1:
        state = sha512_ctx[5] + ~state
    if (0xAAAAAAAB * state >> 9) <= 0x2AAAAA:
        state += sha256_ctx[i & 7]
    if state & 3:
        state = ~(2 * state) & 0xFFFFFFFC
```

**3d. RSA public-key operation** (`0x201BD8`-`0x201E18`):
- `sub_2841E0` — allocate RSA buffer
- `sub_29F0B4` — bind to RSA key
- `sub_29EF08` → `sub_F6A14` — RSA encrypt (public key operation)
- Extract output chunks

**3e. Hash verification**:
- SHA-256(rsa_output || salt) → 32-byte digest
- SHA-512(rsa_output || salt) → 64-byte digest
- Compare against embedded signature in blob

**3f. Key material extraction** (`0x2021D8`):
```
raw_key = blob[blob_size - RSA_modulus_size - 64 :]
```
The key sits 64 bytes before the RSA modulus in the decoded blob.

### Stage 4: KDF Wrapping
`sub_200DD4` (dispatch_once from `sub_1F8638`)
- Calls `sub_201538` for raw key material
- Creates KDF context: `sub_1F7570(key_ptr, key_len, sub_1FB898, salt, salt_len)`
- `sub_1FB898` is lazy callback wrapper
- Stores context at `qword_74DDE8[3]` via atomic store

### Stage 5: AES Key Schedule
- `sub_45540`: AES-256 key expansion (standard)
- `sub_45760`: Applies `vaesimcq_u8` (InvMixColumns) → converts to **decryption** schedule
- Cipher mode: `dword_775C38 & 4` (bit 2 = AES)

### Stage 6: Rulebase Decryption
- Cipher dispatch via vtables at `0x6D1688`-`0x6D1D68`
- `sub_E9934` / `sub_EA7B8` / `sub_EB46C` — encrypt/decrypt setup
- IV from EFS container header (file offset 0x20)
- AES-256-CBC decryption of rulebase body (offset 0x3C onwards)

## Algorithm Summary

```python
RSA_key      = parse_PEM(pem_at_0x70D2CA)
blob         = decode_seed(seed_32bytes, mode)
scrambled    = scramble_64_rounds(blob, state=0x7FB8326C)
rsa_out      = RSA_public_encrypt(RSA_key, scrambled)
digest       = SHA256(rsa_out || salt)
assert digest == blob.embedded_signature
raw_key      = blob[size - 256 - 64:]
aes_key      = KDF_wrap(raw_key, salt)
plaintext    = AES256_CBC_decrypt(aes_key, iv_from_header, ciphertext)
```

## Function Address Table

| Function | Address | Size | Role |
|---|---|---|---|
| `sub_200D04` | `0x200D04` | 0xD0 | RSA PEM parser |
| `sub_1F7800` | `0x1F7800` | 0x388 | dispatch_once RSA init |
| `sub_1F7E28` | `0x1F7E28` | — | Seed decoder |
| `sub_201538` | `0x201538` | 0xF40 | Core key extraction |
| `sub_200DD4` | `0x200DD4` | 0x430 | KDF orchestrator |
| `sub_1F7570` | `0x1F7570` | 0x290 | KDF context constructor |
| `sub_1FF0CC` | `0x1FF0CC` | — | KDF state builder |
| `sub_1FB898` | `0x1FB898` | 0x30 | Lazy callback wrapper |
| `sub_1F7128` | `0x1F7128` | 0x320 | Atomic key storage |
| `sub_131F40` | `0x131F40` | 0x1EB0 | SHA-256 compress |
| `sub_134280` | `0x134280` | — | SHA-512 compress |
| `sub_45540` | `0x045540` | 0x208 | AES-256 key expansion |
| `sub_45760` | `0x045760` | — | AES-256 decrypt schedule |
| `sub_E9934` | `0x0E9934` | — | Cipher dispatch |
| `sub_F6A14` | `0x0F6A14` | — | RSA public encrypt |
| `sub_296D94` | `0x296D94` | — | Seed expansion |

## Globals

| Address | Name | Role |
|---|---|---|
| `0x74DDE8` | `qword_74DDE8` | Key storage array: [0]=RSA key, [3]=KDF context |
| `0x70DAEE` | `qword_70DAEE` | Feature flags (seed decode mode selector) |
| `0x775C38` | `dword_775C38` | Cipher mode bitmask (bit 2 = AES) |
| `0x7434CF` | seed | 32-byte KDF seed (__adcfgvars) |
| `0x7434C9` | seed_prefix | 6-byte seed validation prefix |

## Anti-Tamper Binding (Stage 2.5)

The KDF is **integrity-bound** to the binary code sections. This is the key anti-RE measure.

### Binary Integrity HMAC
`sub_24DE00` @ `0x24DE00`
- Scans Mach-O segment/section headers
- Computes HMAC over code sections (integrity measurement)
- Stores results in globals: `unk_74D96D`, `unk_74DB7D`, `unk_74DE4A`
- Keyed by labels at `unk_691A86`, `unk_691C96`, `unk_691EFD`

### Seed Authentication
`sub_1D4B24` @ `0x1D4B24`
- Computes **HMAC-SHA256(key=binary_integrity_hash, message=seed)**
- If the binary is patched → integrity HMAC changes → wrong authenticated seed → decryption silently fails
- This prevents extracting the key from a modified binary

### RSA Decrypt of Authenticated Seed  
`sub_1F96E4` @ `0x1F96E4`
- Takes HMAC'd seed, iterates RSA key slots at `qword_74DDE8[2]` and `[3]`
- `sub_201204` → `sub_285C48` → `sub_2852F0` → RSA public-key operation
- Extracts exactly **32 bytes** from RSA result
- Verified by `sub_1B6620`

### Full Algorithm (Updated)

```
BINARY CODE SECTIONS
    |
    v
sub_24DE00 → HMAC(code_sections) → integrity_hash
    |
    v
HMAC-SHA256(key=integrity_hash, msg=seed_32bytes) → authenticated_seed
    |
    v  
RSA_public(authenticated_seed) → 32-byte raw_key
    |
    v
KDF: SHA-512(salt) + 64 rounds HMAC-SHA256 expansion → AES-256 key
    |
    v
AES-256-CBC decrypt(key, IV_from_header, rulebase_body)
```

### Implication for Static Key Extraction

Since the KDF uses binary integrity as input, the key CANNOT be extracted from a patched binary. Options:
1. Use the ORIGINAL unmodified binary for key derivation
2. Hook at runtime (Frida/tweak) on an unmodified app to capture the derived key
3. Replicate the exact HMAC computation on the original binary in Python
