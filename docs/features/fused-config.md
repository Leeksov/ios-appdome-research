# Fused config — format, keys and decoding (6.26.10882 / 6.27)

Everything libloader is configured with at fuse time — detection lists, thresholds, event descriptors,
reactions, certificates, binding tables, integrity references — lives in encrypted files inside the
app bundle. Appdome's strings and older notes call this the *rulebase*; this repository calls it the
**fused config**. All files of the three samples decode (8ballpool 22 files, oxide 42, Marriott 51).
Command: `adtool config` ([tools/appdome/README.md](../../tools/appdome/README.md)).

This replaces the 6.26.11471 description in [kdf-chain-v6.26](kdf-chain-v6.26.md) and
[efs-key-derivation](efs-key-derivation.md): the key derivation shown there (seed → RSA → scramble →
SHA → AES) is not what decrypts the shipped files of 6.26.10882 / 6.27.

## 1. Location

```
<MainApp>.app/j1O1pP4cpnaLPxs2xoSf/
    uTPEauDexK34zwVRiCRp          main config (BSON)               loader 0x2CC5D0 → 0x2CCC6C (8)
    lYP4xmYbqW3nBGyIZ1JN          original signing data (type-1)   0x477890 → 0x2C4A58
    YI6PrmvQYdfheVKfyt0r          Info.plist snapshot (type-1)     oxide, Marriott
    a28327275e93bc9e89a7          post-fuse integrity table        oxide, Marriott
    <uuid>                        files referenced by string values of config keys
```

All files start with `e1 1c ff 10 01 00 00 00 3c 00 00 00 02 00 00 00`.

## 2. Container

Layout: see [structures.md#fused-config-container](../structures.md#fused-config-container), [structures.md#fused-bson-record](../structures.md#fused-bson-record).

| Offset | Field |
|---|---|
| `+0x00` | `u32` magic `0x10FF1CE1` |
| `+0x04` | `u32` version 1 |
| `+0x08` | `u32` header length `0x3C` |
| `+0x0C` | `u32` 2 |
| `+0x18` | `u32` cipher 2 (AES-256-CTR) |
| `+0x1C` | `u32` IV length (16) |
| `+0x20` | IV |
| `+0x30` | TLVs `{u32 type, u32 len, value}` up to the header length; **TLV 3 = key type** |

```mermaid
classDiagram
    class ContainerHeader {
        +0x00 u32 magic = 0x10FF1CE1
        +0x04 u32 version = 1
        +0x08 u32 headerLength = 0x3C
        +0x0C u32 field = 2
        +0x18 u32 cipher = 2, AES-256-CTR
        +0x1C u32 ivLength = 16
        +0x20 u8 iv[16]
        +0x30 TLV tlvs[]
    }
    class TLV {
        u32 type
        u32 length
        u8 value[length]
    }
    class Plaintext {
        body: scrambled BSON, JSON, ZIP or text
        char digest[64], hex
        u8 rsaSignature[256]
    }
    ContainerHeader *-- TLV : type 3 = key type
    ContainerHeader ..> Plaintext : AES-256-CTR of the bytes after the header
```

Read path (loader `0x2CC5D0` → `0x2CCC6C`, parser `0x34A7E0`; 8ballpool):

```mermaid
flowchart LR
    F["file in j1O1pP4cpnaLPxs2xoSf/"] --> MG{"magic 0x10FF1CE1?"}
    MG -- no --> KILL["ad_kill_app(1)"]
    MG -- yes --> TLV3["TLV 3: key type"]
    TLV3 --> KEY["ad_get_key_by_type 0x341224"]
    KEY --> CTR["AES-256-CTR, LE128 counter from IV 0x34E2B0"]
    CTR --> PT["body + 64-hex digest + RSA signature"]
    PT --> BSON["scrambled BSON: names = SHA256(key + salt)"]
    BSON --> GET["getters: ad_config_get_* (section 6)"]
```

Ciphertext = `file[hdrlen:]`. Cipher: AES-256-CTR with a **128-bit little-endian counter** starting at
the IV (`0x34E2B0`). Parser `0x34A7E0`. Other container magics accepted by the EFS reader (oxide
`0x3C0354`): `0x26010000` (key blob, e.g. `UnityEncIosEncodedKey`), `0xB16B00B5`, `0xBE4EADED`,
`0x26DF5CAA`.

Plaintext = body ‖ 64 hex characters ‖ 256-byte RSA signature (the 320-byte trailer sometimes appears
twice). No compression in the shipped files; the `u32 size + raw deflate` path of `0x34A7E0` is only
used for EFS-encrypted assets ([unity-metadata-6.27](unity-metadata-6.27.md)). The RSA signature
(`EVP_DigestVerify` SHA-256, PEM in plaintext at `0x6721FA`) and the 64-hex digest were not verified.

## 3. Keys

Key manager `ad_get_key_by_type` (8 `0x341224`; oxide `0x3B71DC`). The key type comes from the
container's TLV 3, not from flags.

| Type | Derivation | Used for |
|---|---|---|
| **1** | `SHA256(bundleId ‖ "whitelist")`; `bundleId` = `Info.plist` `mainAppBundleId`, else `CFBundleIdentifier` | `lYP4…` (signing data), oxide/Marriott `YI6P…`, `a2832…`; `UnityEncIosEncodedKey` blob |
| **8** | `M = MD5(R(main) ‖ R(libloader) ‖ R(libloader)[:len/2])`, key = `M ‖ M`; `R(img)` = bytes from the start of `__TEXT,__text` to the end of the `__TEXT` segment | almost every other file; `selrefs_checksums` |
| 21 | Unity key: base64 `UnityEncIosEncodedKey` → type-1 container → first 32 bytes, **used raw** | oxide IL2CPP metadata |
| 0, 2–7, 9, 16 | see [crypto-keys](crypto-keys-6.27.md#3-key-manager) | persistence, analytics blob, … |

* The **main image** is the dyld image whose name contains the fused, XOR-encoded 257-byte name
  (8 `0x672B00`, here `"pool"`; oxide `"OXIDE"`, Marriott `"Marriott"`) — equal to `CFBundleExecutable`
  for all three apps (`0x2DB880`).
* The type-8 derivation was obtained by emulating `0x341224` with the real main executable mapped (the
  MD5 context receives exactly these three updates) and is confirmed by decrypting every file.
  Because it hashes the code of both images, any patch to the main executable's or libloader's
  `__TEXT` makes the config undecryptable → `ad_kill_app(1)`.
* No Appdome keys are added to `Info.plist` (no `mainAppBundleId`), so type 1 depends only on the
  bundle ID; changing the bundle ID makes the type-1 files undecryptable.
* Hashing: only types 1/16 go through SHA-256 (`0x342AFC` → `0x340710(…, EVP_sha256)`, right after the
  `"whitelist"` `strlcat`). There is no common SHA-256 epilogue: type 8 is used as `M ‖ M`, the Unity
  key raw, and types 2/4/6/7 as listed in [crypto-keys](crypto-keys-6.27.md#3-key-manager). Checked on
  all 115 shipped files (type 8 raw: 109/109; `SHA256(M ‖ M)`: 0/109; type 1: 6/6).

Per-app keys of the three samples (`adtool config` derives them from the app bundle; type 8 only matches
the exact FairPlay-decrypted, thin arm64 binaries):

| App (build) | `bundleId` | Type 1 = `SHA256(bundleId ‖ "whitelist")` | Type 8 `M` (key = `M ‖ M`) |
|---|---|---|---|
| 8ballpool (6.27.1.80302) | `com.miniclip.8ballpoolmult` | `521f38bc2ff4abc64008bbcc29151caed57317281650d87ad98e564b92f087de` | `d887eacae7c4939c7792f3112ac09529` |
| oxide (6.27.12320.80479) | `com.catsbit.oxidesurvivalisland` | `6cf161988b6e389fcbd2d030e32824445fc75da98a30d9e840e8649f37827fa9` | `aba7b86c2c3a9c23d16a47c4681f9f05` |
| Marriott (6.26.10882.75861) | `com.marriott.iphoneprod` | `e81413b61cdda1c852354bce72c33479c217a91abdd1b72a82e6b61addf4af0d` | `632e9fc55f4fa8bbfed7516a64437d3c` |

## 4. Files per app

Layout: see [structures.md#fused-bson-record](../structures.md#fused-bson-record), [structures.md#trigger-table-entry](../structures.md#trigger-table-entry), [structures.md#binding-record](../structures.md#binding-record).

**Body format.** BSON with **scrambled type tags** (246 string, 212 document, 28 array, 89 binary,
65 bool, 154 null, 126 int32, 33 double, 56/102 int64). Element names are
`HEX_UPPER(SHA256(key ‖ salt))` (`sub_2CE344`) with a per-build salt:

| Build | Salt |
|---|---|
| 6.27.1 (8ballpool) | `fAOMrDJBOUUVcGiKDrReMXTrZzjHWWZX` (`0x6721D9`) |
| 6.27.12320 (oxide) | `PlKvQvBPcBkhkLhqviHfXcflPixgkLis` |
| 6.26.10882 (Marriott) | `SNvlzpWryxCxOtISqfIaLuYFNYIQFpoR` |
| 6.26.11471 (old notes) | `ClLMDAwblMZhGFdHsQuNOYDolsnPNLti` |

Every document is padded with **decoy entries** (random doubles, ints and 10-character strings) that
no getter reads; they stay as `#<hash>`. Many real keys are themselves random 32-letter names
(`VBvyupolsanqVxfyGVctQMrzArFUldbT`); Marriott's 6.26 config uses readable names for the same
settings, which gives an alias map (`VBvyupols…` = `AntampAppTextHash`, `htrrDB…` =
`AntiSwizzlingAppSelrefs`, `PzVV…` = `AntiSwizzlingKnownMaliciousSwizzlingLibs`, `lHkX…` =
`fusetime_libs`, `ElyIC…` = `AnalyticsEndpointURL`, `XxuawctQ…` = `AntiInjectionLibsWhitelist`,
`tKREk…` = `AppNonLazyBindingInfo`). Other payloads are JSON text, ZIP (CA certificates) or raw text.

Named entries: 8ballpool main 143 entries / 55 named; oxide 100 named; Marriott 91 named.

**8ballpool (6.27.1)**

| File | Referenced by | Content |
|---|---|---|
| `uTPEauDexK34zwVRiCRp` | — | root config |
| `55cd3dcb…` | `nLInokdQ…` | event descriptors (29 families) |
| `f38e0fcc…` | `PkBgTt…` (`fingerprint_scheme`) | device-fingerprint scheme |
| `0ccd86f2…` | hard-coded | security-check trigger table (17 tasks × 2 parameters) |
| `865a2079…` | `CA-certs` | ZIP with `CA-certs-iOS.pem` |
| `a85d820f…` | `AntampFrameworksDylibCommands` | dylib hash list |
| `2d291b79…` | `BindingUIApplicationMainLazyData` | `{addr_low 0x440FA30, UIKit, UIApplicationMain}` |
| `809e7d92…` | `tKREk…` (non-lazy binding) | per-library `_dlsym` hook offsets |
| `c9e4be97…` | `XxuawctQ…` (`AntiInjectionLibsWhitelist`) | `*/AllowMeSDK*`, `*/USDK*`, `*/UnicoSdk*` |
| `df0e1c9b…` | `openssl_errors` | OpenSSL error messages |
| `4f88fe8a…`, `3871e92c…` | `JAILBREAK_CHECK`, `JAILBREAK_BYPASS` | per-feature docs (decoy keys only) |
| `87d6b45b…`, `5dfa2b46…` | — | `fips=false`, `enable_extended_metadata_for_all_events=false` |
| `lYP4…` | type 1 | `1` ‖ `7a1604ae-1a9b-4587-914c-bb5d0ea6d817` ‖ `HLSX4DMBX6.com.miniclip.8ballpoolmult` (flag ‖ profile UUID ‖ application-identifier) |
| 9 `#`-keyed files | — | locale files |

**Oxide (6.27.12320)** adds: feature documents `ANTI_FRIDA`, `EVENTS_SCORE`, `IOS_NETWORK_HOOKS`,
`LAZIZ`, `MOBILEBOT_DEFENSE` (+ `_HEADERS_HIGHLEVEL`, `_SECURITY_CHECK`), `ProxyConfig`,
`IosNetworkHooksRulebaseJson`, `AppNonLazyBindingInfo` (`f42953ff…`, 5 records), Unity
(`GlobalMetadataRelativePath`, `HiddenMetadataPath = Data/e51288db`, `DisableMetadataMagicCorruption =
false`, `UnityEncIosEncodedKey`), post-fuse table and Info.plist snapshot; 55 event descriptors.

**Marriott (6.26.10882)** adds: `CertificateValidatorConfig`, `CertificateValidatorSslTermCert`,
`SSL_INSPECT`, `PROXY_DETECT`, `ProxyConfig`, `SslInspectAllowHttpConfig`, `mobileBotConfig`,
`fingerprint_scheme`, `EfsRulebaseJson`, `IosImpHooksOffsetsFile`, `adconfig_devevents`,
`EVENTS_METADATA_IMPL`, `AppNonLazyBindingInfo` (`2d6c1dd0…`, 828 KB, 4 308 records); 46 descriptors.

## 5. Notable key values

| Key | 8ballpool | oxide | Marriott |
|---|---|---|---|
| `ADFuseDate` | 2026-11-24 | 2026-12-04 | 2026-12-02 |
| `AnalyticsEndpointURL` | `https://analytics.appdome.com` | same | same |
| `SecurityChecksMaxTestRecur` | 2 | 2 | 2 |
| `EventsDisableEventsLocationAndWifiMetadata` | true | true | true |
| `ios_binding_new_format` / `scramble_non_lazy_imports_new_format` | true / — | — / true | — / true |
| `detect_hook_frameworks_whitelist_libs` | `[]` | `[]` | — |
| `roothide_*` | 90 / 30 / 3 | 90 / 30 / 3 | — |
| `fingerprint_events_{APP,DEVICE}_COMPROMISED` | `[]` / `[]` | 13 / 5 families | `[]` / `[]` |
| `secure_all_signatures` | — (default) | true | — |
| `DisableAccessibilitySignals` | — | false | — |
| `disable_active_anti_debugging_spam_lldb` | — | — | true |
| `disable_branch_into_libloader`, `disable_main_scramble` | — | — | true, true |
| `events_debug_mode`, `events_disable_message_extra_data`, `disable_event_registration_hooks` | — | — | false |
| `XJtW…` (conditional-exit delay) / `events_sleep_time_before_exit` | null | — | null |
| `selrefs_checksums` | 3 765 | 1 | 1 045 |
| `AppObjcClasses` | 2 760 | — | — |

Absent from 8ballpool (code defaults apply): `anti_debugging_only_detection`,
`secure_minimum_os_version*`, `secure_all_signatures`, `enforce_detect_roothide`, `disable_detect_roothide`.

Detection lists (JB paths, bypass lists, RootHide files, swizzling and injection whitelists) are
reproduced in [jailbreak-6.27 §5](../detections/jailbreak-6.27.md#5-decoded-configuration-values) and
[anti-hook-frida](../detections/anti-hook-frida-6.27.md#5-objc-method-swizzling).

**Trigger table** (8ballpool `0ccd86f2…`): all 17 tasks enabled, two parameters each, recurrence /
first-run delay in seconds ([modules-and-scheduling §3](modules-and-scheduling.md#3-security-check-trigger-tables)): swizzle-lib 60/5, swizzle-all 60/8, swizzle-app 15/5, hook
frameworks 15/1, one-time enforcement 15/27, root check 0/4, JB history 0/2, others 0/3…0/6.
Lookup `ad_task_schedule_lookup` `0x483C34`.

## 6. Getters

| Address (8) | Name | Type | Scope |
|---|---|---|---|
| `0x2C78C0` | `ad_config_get_string_array(key, &count)` | string array | global |
| `0x2CA0F8` | `ad_config_get_bool` | bool | global |
| `0x2CA3A4` | `ad_config_get_int` | int32 | global |
| `0x2C597C` | `ad_config_get_string` | string | global |
| `0x2C566C` | `ad_config_get_file_by_key` | string → file | global |
| `0x2C5034` | `ad_config_load_named_file` | file | file |
| `0x2C78FC` | `ad_config_load_bson_file` | BSON file (missing / bad → `ad_kill_app(1)`) | file |
| `0x2C88E8`, `0x2C9AE4`, `0x2C94BC`, `0x2C6ABC`, `0x2C7D50` | `ad_cfgdoc_get_{string_dup,int,bool,string_array,?}` | | document |
| `0x2C93D8`, `0x2C9A00`, `0x2CA014`, `0x2C6848` | `ad_bson_doc_get_*` | | document |
| `0x426170` … `0x4292DC` | descriptor accessors | | descriptor |
| `0x483C34` | `ad_task_schedule_lookup` | trigger table | task |

161 keys with their getter, call site and hashed name for 8ballpool:
[`data/6.27/1.80302/config_keys.json`](../../data/6.27/1.80302/config_keys.json).

## 7. How to decode

`adtool config` decodes a whole app bundle: it derives the type-1 and type-8 keys, detects the salt,
and writes one JSON file per config file plus an index; it also decodes single files with a known key
and computes the hashed name of a key. Usage: [tools/appdome/README.md](../../tools/appdome/README.md).

Inputs must be the **FairPlay-decrypted, thin arm64** binaries (the type-8 key hashes code bytes).
Hashed element names are resolved against a dictionary of about 760 known key names; more candidate
strings can be added. Filtered summaries of the three decoded configs (file references
by UUID; values as found in the shipped configs) are in `data/<ver>/<build>/detection_summary.json` and `events_summary.json`
([data/README](../../data/README.md)).
