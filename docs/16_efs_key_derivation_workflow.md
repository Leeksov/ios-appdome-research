# EFS Key Derivation — Static Reverse Engineering Workflow

## Goal

Extract the rulebase decryption key purely from static analysis of the binary,
then decrypt `UnityEncIosEncodedKey` → decrypt game metadata.

## Known Facts

| What | Status |
|------|--------|
| AES engine | Standard AES-256-CBC (`pycryptodome` compatible) |
| T-tables | Standard AES, stored as `reverse(Te0) XOR 0x55` |
| RSA public key | PEM @ `0xBDBAC2` (RSA-2048, e=65537) |
| Salt | 32 bytes @ `0xBC8D16` |
| 256-byte blob | @ `0xBC8C16` (high entropy, possibly RSA ciphertext) |
| Rulebase file | `j1O1pP4.../uTPEauDexK34zwVRiCRp` (361KB EFS container) |
| Rulebase IV | `23 32 ad d9 db 9b 46 e7 f0 97 68 b4 35 f4 ad b5` |
| Import key | Works with standard AES-256-CBC ✅ |
| Brute force | RSA raw, SHA-256, MD5, N-bytes in CBC/CTR → 0 hits |

## Chain (5 layers)

```
Layer 1: RSA Key Parse
    PEM @ 0xBDBAC2 → sub_620E4 (parse) → sub_29BBA8 wrapper
    Output: crypto handle with (N, e, key_bytes)

Layer 2: Symmetric Key Derivation
    handle → sub_29BCB8 → sub_110710 → sub_113620:
        sub_111A1C(handle, salt, &out) → ASN.1 re-parse
        sub_154D6C(key_data, &derived, size) → callback
            sub_55CA0 → create AES context from key data
    Output: qword_C05650 = derived crypto context

Layer 3: KDF Loop (64 iterations)
    qword_C05650 → sub_29E314 (deref) → key_len
    sub_29E3CC(key_len) → SHA-256 context (216 bytes)
    sub_29C1D0 → init SHA context
    sub_29E3A0 → hash state (112 bytes)
    sub_29C0FC → init hash state
    64-iteration arithmetic loop:
        seed = 2142444140
        uses context[5] (qword) and state[i & 7] (dword)
    sub_29BC70 → finalize → rulebase key bytes
    Output: 32-byte rulebase decryption key

Layer 4: Rulebase Decrypt + Parse
    key + rulebase_blob → sub_2B3518:
        sub_33D410 → SHA-256 hash of key material
        sub_2A1704 → AES-256 key expansion
        sub_2AEAFC → AES-256-CBC decrypt rulebase
    sub_288410 → parse decrypted TLV blob
    Output: qword_C05658 = key-value dictionary

Layer 5: Metadata Key Extract
    sub_283C38("UnityEncIosEncodedKey") → base64 value
    sub_8BCB40 → base64 decode → raw key bytes
    sub_8BDAB0 → sub_2B3E90 → final AES key
    Output: AES-256 key for f998689c metadata
```

## Workflow — Step by Step

### Step 1: Determine what sub_111A1C extracts from the RSA handle

**Function**: `sub_111A1C` @ 0x111A1C (already decompiled, 3859 chars)
**What to look for**: It calls `sub_112C88` (ASN.1 decoder) to parse the RSA
key structure. Then calls `sub_112880` + `sub_1126A4` to extract components.

**Action**: Decompile `sub_112C88` and `sub_1126A4` with deflattener.
Determine: does it extract modulus N? exponent e? Or the raw DER bytes?

**Expected output**: Pointer to key component bytes + length.
This is what gets passed to the callback `sub_154D6C`.

### Step 2: Understand the callback sub_154D6C

**Already decompiled** (604 chars). It calls:
```c
sub_55CA0(NULL, &key_data, size, &AES_CONFIG_B708B8)
```

**AES_CONFIG** @ `0xB708B8`: `{type=1, key_len=16, algo=2}` → AES-128 context.

**Action**: Decompile `sub_55D74` (inner context creation, 9381 chars).
Determine: how does it transform `key_data` into an AES key?
Is it: truncation? hash? raw copy? PKCS padding removal?

**Key question**: Is `key_data` = raw RSA modulus bytes, and the AES key
is just the first 16/32 bytes of the modulus?

### Step 3: Test RSA modulus truncation hypothesis

```python
from Crypto.PublicKey import RSA
key = RSA.import_key(pem)
N_bytes = key.n.to_bytes(256, 'big')

# Hypothesis 1: AES key = first 32 bytes of N
test_key = N_bytes[:32]

# Hypothesis 2: AES key = last 32 bytes of N
test_key = N_bytes[-32:]

# Hypothesis 3: AES key = SHA-256(N)
import hashlib
test_key = hashlib.sha256(N_bytes).digest()

# Hypothesis 4: AES key = SHA-256(PEM)
test_key = hashlib.sha256(pem.encode()).digest()

# Try decrypt rulebase (skip 60-byte header)
from Crypto.Cipher import AES
iv = bytes.fromhex("2332add9db9b46e7f09768b435f4adb5")
ct = open("rulebase_file", "rb").read()[0x3C:]
for test in [h1, h2, h3, h4]:
    try:
        cipher = AES.new(test, AES.MODE_CBC, iv)
        pt = cipher.decrypt(ct[:64])
        printable = sum(1 for b in pt if 32 <= b <= 126 or b == 0)
        if printable > 40:
            print(f"HIT: {test.hex()} → {pt[:32]}")
    except: pass
```

### Step 4: If hypotheses fail — trace sub_55D74

**Function**: `sub_55D74` — 9381 chars decompiled. This is where the AES
context is created from key_data.

**Action**: Read the decompiled code and identify:
1. Where are the key bytes copied into the AES context?
2. Is there a hash/KDF step?
3. What is the key schedule input?

The AES context is 240 bytes (standard AES-256 expanded key schedule).
`sub_2A1704` does key expansion — its input IS the raw key.
Trace backward from `sub_2A1704` call in `sub_55D74`.

### Step 5: Trace the 64-iteration KDF loop

**Already decompiled** in rulebase_init (lines 178-202).

**Action**: Determine what `context[5]` and `state[i & 7]` contain.
These come from:
- `v25 = sub_29E3CC(key_len)` → SHA-256 context → context[5] = ?
- `v55 = sub_29E3A0(hash_result)` → hash state → state[0..7] = ?

Decompile `sub_29E3CC` initialization to see how context[5] is set.
Then `sub_29C1D0` → `sub_134C54` or `sub_29BC50` (conditional on hw flag)
to see what the SHA produces.

### Step 6: Identify the SHA-256 primitive

`sub_33D410` — already decompiled (10691 chars), looks like SHA-256.

**Action**: Verify by checking:
1. Initial hash values (H0-H7): `6a09e667 bb67ae85 3c6ef372 a54ff53a...`
2. Round constants (K): `428a2f98 71374491...`
3. Message schedule + 64 rounds

If standard SHA-256 → Python's `hashlib.sha256` works directly.

### Step 7: Put it all together

Once Steps 1-6 determine the exact transformations:

```python
# Pseudocode for full key derivation
rsa_key = RSA.import_key(pem)
key_material = extract_component(rsa_key)  # Step 1-2
derived = apply_kdf(key_material, salt)      # Step 5
rulebase_key = sha256_finalize(derived)      # Step 6

# Decrypt rulebase
rulebase_ct = open("rulebase", "rb").read()[0x3C:]
cipher = AES.new(rulebase_key, AES.MODE_CBC, rulebase_iv)
rulebase_pt = cipher.decrypt(rulebase_ct)

# Parse TLV, extract UnityEncIosEncodedKey
metadata_key = base64.b64decode(lookup(rulebase_pt, "UnityEncIosEncodedKey"))

# Decrypt metadata
meta_ct = open("f998689c", "rb").read()[0x3C:]
cipher = AES.new(metadata_key, AES.MODE_CBC, metadata_iv)
metadata = cipher.decrypt(meta_ct)
```

### Step 8: Validate

Decrypted rulebase should contain readable key-value pairs.
Decrypted metadata should start with IL2CPP magic `0xFAB11BAF`.

## Priority Order

1. **Step 3 first** — test simple hypotheses (free, 5 minutes)
2. Step 2 — read sub_55D74 decompilation (1 hour)
3. Step 4 — trace key schedule input (1 hour)
4. Step 5-6 — KDF loop + SHA (2 hours)
5. Step 7 — implement (1 hour)

Total estimated: **5 hours** of focused RE if Steps 1-3 don't shortcut it.

## Files

- Decompiled functions: `/tmp/efs_deflat/`, `/tmp/efs_trace/`, `/tmp/efs_deep/`, `/tmp/efs_rsa/`
- Script skeleton: `scripts/efs_key_extract.py`
- Binary: `oxide_1.13.1019_libloader/libloader`
- Rulebase: in IPA at `j1O1pP4cpnaLPxs2xoSf/uTPEauDexK34zwVRiCRp`
