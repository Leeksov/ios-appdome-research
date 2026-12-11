# Cryptography and key management — 6.27

Addresses are 6.27.1.80302 (8ballpool) unless noted. Static decryption: `adtool strings`,
`adtool selectors`, `adtool pool` ([tools/appdome/README.md](../../tools/appdome/README.md)).
Config-file keys are in [fused-config](fused-config.md#3-keys); the older 6.26.11471 chain is in
[kdf-chain-v6.26](kdf-chain-v6.26.md).

## 1. String, selector and CFString encryption: AES-256-CTR

```
K      = first 32 code bytes of the LAST __mod_init_func entry
         6.27.1 InitFunc_1 0x2EF1F0 · 6.27.12320 0x350CE8 · 6.26.10882 InitFunc_2 0x1E188C
ks(a)  = AES256_K( LE32((u32)a >> 4) || 00 × 12 )[a & 15]       ; 128-bit LE counter, standard key schedule
pt[i]  = ct[src+i] ^ ks(src+i)    until the first decrypted NUL
```

* The keystream depends only on the absolute (unslid) address, so a whole section can be decrypted in
  one pass. That also recovers strings used by the ~104 functions that **inline** the decryptor.
* Decryptors: strings `ad_str_decrypt` `0x301E18`, selectors `ad_sel_decrypt` `0x3033B0` (adds an
  `unordered_map` cache `qword_6A9FA8`); oxide `0x315BAC` / `0x31711C`; Marriott `0x207718` / `0x20A26C`.
  The same cipher is used for the 131 encrypted CFStrings (`0x2F330C` → `0x34DA68`), the `+load`
  selectors, `"objc_getClass"` and the external-key names.
* AES tables are stored **XOR `0x55`** (5.26: reversed and XOR `0x55`): Te0–3 `0x6730E0`/`0x6734E0`/
  `0x6738E0`/`0x673CE0`, Td0–3 `0x6740E0`…`0x674CE0`, inverse S-box `0x6750E0`, rcon `0x6751E0`.
  Unmasked once by `ad_aes_tables_unmask_once` `0x31ABE0` (spinlock `byte_6B00A8`, flag `dword_6B00AC`).
  Round keys are wiped after use.
* Ciphertext section: 6.27.1 `__TEXT,__objc_ctorinfo` `0x5EB96B` (+`0xC019`); 6.27.12320
  `__TEXT,__objc_propinfo`; 6.26.10882 `__TEXT,__objc_ctorinfo` `0xCA01E0`.

| Build | via call sites (emulation) | whole-section sweep |
|---|---|---|
| 6.27.1 | 1 088 strings + 950 selectors | 2 413 (+375) |
| 6.27.12320 | 1 791 + 3 503 | 6 054 (+370 CFStrings) |
| 6.26.10882 | 1 155 + 4 502 | 6 611 (+509 CFStrings) |

The static decryption reproduces the per-call-site emulation results for every call site (1088/1088,
950/950; oxide and Marriott as well). The `__DATA` string pool (6.27) is a separate XOR-32 layer whose key is
`InitFunc_1[i] ^ tbl[32+i]` ([6.27 §2](../versions/6.27.md#2-__data-string-pool-new-in-627)).

## 2. Code-bound mode

Layout: see [structures.md#init-registry-entry](../structures.md#init-registry-entry), [structures.md#ad-fuse-const](../structures.md#ad-fuse-const).

Third argument ≠ 0 selects a key bound to libloader's own code:

```
K = SHA1(__TEXT,__text)[0:20] || LE64(fp) || SHA1(__TEXT,__text)[8:12]        fp = 0x309B90()
```

No direct call site uses it; it is inlined in `0x2D74B8`, `0x2D9038`, `0x356A54` and `0x357F58` to
decrypt `__objc_varinfo` `0x5F89A4`: `"iwerhg984hgsa0dg929b"` (watchdog canary) and `"syslog"`
(`ad_kill_app`). Verified on 8ballpool and oxide by static decryption.

**Image fingerprint `0x309B90`** (image-base relative, ASLR-invariant):

```
h  = XOR 2383589193 * (entry_va + rel64)   over the 24-byte self-relative registry
                                            (__objc_varlist, 143 entries; 12320: __objc_ctorrefs)
h ^= XOR 464047181 * ptr                   over __mod_init_func
h ^= XOR 3266489917 * LE64(chunk)          over __ad_fuse_const
```

8ballpool `0x17000918945D4D`, oxide `0xE22146F3C7CE1D77`. **Correction:** earlier notes described
`0x309B90` as a bounds check of `__ad_fuse_const`; it hashes those bytes into the fingerprint.

## 3. Key manager

`ad_get_key_by_type` `0x341224` (oxide `0x3B71DC`). The table below was confirmed by decrypting every
shipped config file:

```mermaid
flowchart TD
    REQ["ad_get_key_by_type(type)"] --> SW{"type"}
    SW -- "1, 16" --> B1["bundleId = mainAppBundleId or CFBundleIdentifier"]
    B1 --> B2["strlcat(bundleId, 'whitelist')"] --> H["SHA-256 0x342AFC"]
    SW -- "8" --> M1["M = MD5(R(main) + R(libloader) + first half of R(libloader))"]
    M1 --> M2["buffer = M + M (cached, guard byte_6CB3AE)"]
    SW -- "21" --> U1["base64 UnityEncIosEncodedKey, type-1 container"] --> U2["first 32 bytes"]
    SW -- "2" --> S2["blob 0x5DF104 XOR 0x55"]
    SW -- "4, 6, 7" --> S4["mixing 0x343654 (constants)"]
    SW -- "0, 5, 9" --> S0["mixing 0x343654 + app value (bundle-ID dependent)"]
    SW -- "3" --> S3["external key 0x323374 (initAppdomeSecret)"]
    H --> TAIL["common tail 0x342F50: memcpy(out, buf, 32), no hash"]
    M2 --> TAIL
    U2 --> TAIL
    S2 --> TAIL
    S4 --> TAIL
    S0 --> TAIL
    S3 --> TAIL
    TAIL --> USE["AES-256-CTR key: config files, persistence, analytics blob, selrefs checks, Unity metadata"]
```

`R(img)` = bytes from the start of `__TEXT,__text` to the end of the `__TEXT` segment.



| Type | Source | Notes |
|---|---|---|
| 1, 16 | `SHA256(bundleId ‖ "whitelist")`, `bundleId` = `mainAppBundleId` or `CFBundleIdentifier` | not a plist secret (earlier "16-byte obfuscated Info.plist key" reading superseded). Users: config tokens `0x671F4C`/`0x671FB0`, analytics blob `0x675248`, signing-data file |
| 8 | `M = MD5(R(main) ‖ R(libloader) ‖ R(libloader)[:len/2])`, key `M ‖ M` | earlier "MD5+SHA1 of `__text`" superseded: `ad_md5_final` writes `M` to `0x6CB3AF` and `xmmword_6CB3BF = xmmword_6CB3AF` makes the cached 32-byte key `M ‖ M` (guard `byte_6CB3AE`); the SHA-1 digest written to `0x6CB3BF` is overwritten by that copy. Users: almost all config files, selrefs checksums |
| 21 | Unity: base64 `UnityEncIosEncodedKey` → type-1 container → first 32 bytes, **raw** | oxide `0xBB7580` → `0xBB8280` ([unity-metadata-6.27](unity-metadata-6.27.md)); in 8ballpool (no Unity) case 21 only logs `ad_keytype_unsupported` |
| 2 | static blob `0x5DF104` XOR `0x55` | static key, final (not hashed); values below |
| 4, 6 | `0x343654` mixing | static key, final; type 4 equals type 6 while config bit `0x10` is clear; values below |
| 7 | `0x343654` | static key, final; values below |
| 0, 5, 9 | `0x343654` mixed with an app value (bundle-ID dependent) | PersistDict / event store (type 0) |
| 3 | external encryption key (`0x323374`) | none provisioned in the samples |
| other | unsupported (logs) | |

**Only types 1 and 16 are hashed.** The key manager has a single SHA-256 call, `0x342AF4`/`0x342AFC`
(`ad_digest_md5_or_sha256(buf, strlen(buf), buf, EVP_sha256)`, `0x340710`), in the block that follows the
`strlcat(…, "whitelist")` of the bundle-ID string builder; only the type-1/16 path reaches it (the
`LABEL_202` block of an earlier decompile is this block, not a common epilogue). Every type ends in the
common tail `0x342F50` (`LABEL_92` in the final IDB: `memcpy(out, buf, 32)`), which copies the first 32 bytes of the buffer to
the caller **without hashing**. Consequences:

* type 8 = `M ‖ M` raw, type 21 (Unity) raw, types 2/4/6/7 = the static values below (emulating
  the whole of `0x341224` returns exactly these 32 bytes; type 2 = bytes `0x5DF104..+0x20` XOR `0x55`);
* verified on every shipped config file (115 files): all 109 type-8 files decrypt with raw `M ‖ M` and
  none with `SHA256(M ‖ M)`; all 6 type-1 files decrypt with `SHA256(bundleId ‖ "whitelist")`
  (`adtool config` key derivation plus a SHA-256 variant).

**Static keys** (32-byte output of `ad_get_key_by_type`, obtained by emulating 8ballpool `0x341224` and
oxide `0x3B71DC`; the values differ between builds):

| Type | 8ballpool 6.27.1.80302 | oxide 6.27.12320.80479 |
|---|---|---|
| 2 | `2f96dd17c824141805482e8bffc3c9c19a3115612e58cf7be88833b41783549c` | `a132aa27a1b3eb97e024b412b1eef1981215b0d09c018b45feac84b7f3fa4978` |
| 4 | `71754a0c65794d4c707d504a656000572f0c115a52030b551f02266a4118337e` | `630d5b7a736e4579604c4b42664548136c3f7238235671396e670d050b7f7234` |
| 6 | `71754a0c65794d4c707d504a656000572f0c115a52030b551f02266a4118337e` | `630d5b7a736e4579604c4b42664548136c3f7238235671396e670d050b7f7234` |
| 7 | `724e7b3d7c7368577f4a5c684e6000572f0c115a52030b551f02266a4118337e` | `724f793e78766e5077435663426d7f291b5b703118646f112a765718185c0128` |

**Per-app config keys** (types 1 and 8; type 8 is `M ‖ M`, the 16-byte `M` repeated). They decrypt every
shipped config file of the three samples ([fused-config §3](fused-config.md#3-keys)):

| App (build) | `bundleId` | Type 1 = `SHA256(bundleId ‖ "whitelist")` | Type 8 `M` (key = `M ‖ M`) |
|---|---|---|---|
| 8ballpool (6.27.1.80302) | `com.miniclip.8ballpoolmult` | `521f38bc2ff4abc64008bbcc29151caed57317281650d87ad98e564b92f087de` | `d887eacae7c4939c7792f3112ac09529` |
| oxide (6.27.12320.80479) | `com.catsbit.oxidesurvivalisland` | `6cf161988b6e389fcbd2d030e32824445fc75da98a30d9e840e8649f37827fa9` | `aba7b86c2c3a9c23d16a47c4681f9f05` |
| Marriott (6.26.10882.75861) | `com.marriott.iphoneprod` | `e81413b61cdda1c852354bce72c33479c217a91abdd1b72a82e6b61addf4af0d` | `632e9fc55f4fa8bbfed7516a64437d3c` |

The type-8 key changes whenever the main executable or libloader `__TEXT` changes, so it is only valid
for these exact (FairPlay-decrypted, thin arm64) binaries.

**Embedded constants** (8ballpool 6.27.1; XOR `0x42`, decoder `0x34B0C8`):

| Address | Plaintext | Use |
|---|---|---|
| `0x672016` | `a71f95e9-5566-444d-8590-c78efcc13175` | UUID |
| `0x672044` | `fusion` | |
| `0x672077` | `c61178d5-8d77-464c-8d19-b8b1e0cdaa1a` | UUID; password of the `#$AD` envelope below |

**`#$AD` envelope** (`0x2E7294`, fused-app token): 8 random salt bytes; `key, iv = EVP_BytesToKey(SHA256,
password = string at 0x672077, salt, 1)`; AES-256-CBC; output `"#$AD" + (salt[0] & 7) + "$#" +
hex(salt ‖ ct)`. *Reconstructed, not verified on a real token.*

**External key** (`initAppdomeSecret:` `0x2CE920` → `0x323374`): `external_encryption_key_base64`,
`…_offline_base64`, `…_offline_folder`, `…_offline_timeout`, `…_offline_timestamp`; expiry →
`"expired"`, event `8bbc13ee4eb62e97`.

**Keychain**: class `oJCrgEdTxyBzW` stores blobs as `kSecClassKey` / `kSecAttrKeyClassPublic` tagged
items (`0x310A80`/`0x310CD0`/`0x310F78`); `0x3193A0` generic passwords `AfterFirstUnlockThisDeviceOnly`
(26 callers).

## 4. OpenSSL APIs used by Appdome code

Identified by NID / size / mode: `EVP_md5` `0x147F14`, `EVP_sha1` `0x1481C4`, `EVP_sha256` `0x1481E4`,
`EVP_sha512` `0x14824C`, `EVP_aes_256_cbc` `0x125E38`, `EVP_aes_256_ecb` `0x125E50`. Inferred
(*hypothesis*): Digest init/update/final `0x1235C0`/`0x1235D0`/`0x12385C`; Cipher
init/update/final/set_padding/reset `0x1395C4`/`0x13834C`/`0x138D20`/`0x13AAB0`/`0x136F28`;
`EVP_DigestVerify*` `0x1497F4`/`0x149ABC`/`0x14A73C`; `MD_CTX` new/free `0x122CAC`/`0x122CC4`;
`RAND_bytes` `0x1B0A08`.

Appdome wrappers: hashes `0x33D350`…`0x33F464` (internal implementations when config bits
`0x800000000000000` / `0x400000` are set); digest helper `0x340710`; AES-256-CBC `0x34B6B0`;
AES-256-ECB block `0x34DA68`; AES-256-CTR `0x34E2B0`; CTR keyed by type `0x349AE0`/`0x349EC8`;
random `0x34A12C`; `EVP_BytesToKey`-like SHA-256 `0x34B140`.

Imports: `SecKey*`, `SecTrust*` and CommonCrypto hashing are gone; only `SecItemAdd`/`CopyMatching`/
`Delete` and `CCRandomGenerateBytes` remain. The Secure Enclave key of 6.26 is gone.

## 5. Fused-config signature (vs 6.26 notes)

RSA PEM now in plaintext at `0x6721FA` (parsed by OpenSSL); signature = `EVP_DigestVerify` SHA-256.
The 64-round scramble of the 6.26.11471 notes is still present, seed `2142444140` = `0x7FB31A6C`
(the old doc's `0x7FB8326C` is a typo), but the shipped files decrypt with the type-1 / type-8 keys of
§3 — no HMAC seed binding. No key was captured with the 6.26.11471 approach
([`data/6.26/captured_keys.json`](../../data/6.26/captured_keys.json) is empty).

## 6. Open questions

1. Pure-Python port of the `0x343654` mixing (types 0/4/5/6/7/9). 2. Info of type-3 external keys
(none provisioned). 3. `#$AD` envelope on a real token. (Whether types 2/4/6/7 are hashed is
resolved: they are not, §3.)
