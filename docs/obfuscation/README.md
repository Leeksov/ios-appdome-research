# Obfuscation

libloader stacks several independent layers. Each is described once, in the page listed in the last
column; the commands refer to `python3 -m adtool` ([tools/appdome/README.md](../../tools/appdome/README.md)).

| Document | Builds | Content |
|---|---|---|
| [cff](cff.md) | 6.26.10882, 6.27 | binary-level CFF unflattener, difftest verification, results |
| [6.27 § obfuscation layers](../versions/6.27.md#obfuscation-layers-and-how-to-remove-them) | 6.26.10882, 6.27 | import table, `__DATA` pool, inline strings, import-redirection trampolines |
| [crypto-keys-6.27](../features/crypto-keys-6.27.md) | 6.27 | string cipher and integrity-bound keys |
| [imports-v5.26](imports-v5.26.md) | legacy 5.26 | AES-256-CBC import-name blob |
| [strings-v5.26](strings-v5.26.md) | legacy 5.26 | the two 5.26 string pools and their plaintext |

## Layer stack per version

```mermaid
flowchart TB
    subgraph V526["5.26"]
        direction TB
        a1["Import names: AES-256-CBC blob (1 MB)"]
        a2["Strings: custom AES, two pools"]
        a3["CFF (~1 000 functions)"]
        a4["Crypto traps inside AES (sysctl key poisoning, _kill_debugger)"]
        a5["Fake section names, rotated per app"]
        a1 --- a2 --- a3 --- a4 --- a5
    end
    subgraph V626["6.26"]
        direction TB
        b1["Import names: XOR-32 table, random bind names"]
        b2["Import-redirection trampolines (65 535 exports)"]
        b3["Strings, selectors, CFStrings: AES-256-CTR, key = InitFunc_2 code"]
        b4["Fused config: 0x10FF1CE1, AES-256-CTR, scrambled BSON"]
        b5["CFF (~820 functions)"]
        b1 --- b2 --- b3 --- b4 --- b5
    end
    subgraph V627["6.27"]
        direction TB
        c1["Import names: XOR-32, same key as 6.26"]
        c2["Trampolines: none (6.27.1) or 65 535 (6.27.12320)"]
        c3["__DATA pool: XOR-32, key from InitFunc_1 code"]
        c4["Strings, selectors, CFStrings: AES-256-CTR, key = InitFunc_1 code"]
        c5["Fused config + code-bound key mode"]
        c6["CFF (~3 500 / ~4 200 functions), junk instructions, zeroed log formats"]
        c1 --- c2 --- c3 --- c4 --- c5 --- c6
    end
    V526 --> V626 --> V627
```

## Layer matrix

| Layer | 5.26 | 6.26 | 6.27 | Document / command |
|---|---|---|---|---|
| Import names | AES-256-CBC blob (~1 MB) | XOR-32 table in `__ASSETS` | same, **same key** | [imports-v5.26](imports-v5.26.md), [6.27 §1](../versions/6.27.md#1-import-name-table-unchanged-algorithm-since-626), `adtool imports` |
| Bind-table symbol names | — | random alnum, same length | same | [6.27 §1](../versions/6.27.md#1-import-name-table-unchanged-algorithm-since-626) |
| Import-redirection trampolines (exports `a<hex>`) | primary import path | 65 535; main exe redirects 4 307 imports to them (Marriott) | 6.27.1: none (1 export `b0`); 12320: 65 535, main exe uses 5. GOT patched at init from fused binding files | [6.27 §4](../versions/6.27.md#4-import-redirection-trampolines-formerly-per-callsite-aes-thunks), [app-side](../architecture/app-side.md#2-import-redirection), `adtool imports` |
| `__DATA` string pool | — | — | XOR-32, key = `InitFunc_1` code ⊕ table | [6.27 §2](../versions/6.27.md#2-__data-string-pool-new-in-627), `adtool pool` |
| Inline strings / selectors | 588 strings, custom AES (decrypted by emulation) | **AES-256-CTR**, key = `InitFunc_2` code | AES-256-CTR, key = `InitFunc_1` code; 12320 adds rwlock + hash-map cache | [strings-v5.26](strings-v5.26.md), [crypto-keys](../features/crypto-keys-6.27.md), `adtool strings`, `adtool selectors` |
| CFStrings | plaintext | encrypted, `isa` = custom `NSString` subclass, lazy AES-CTR | same | [boot-and-modules §5](../architecture/boot-and-modules-6.27.md#5-encrypted-cfstrings) |
| AES tables | reverse(Te) ⊕ `0x55` | Te ⊕ `0x55` | Te ⊕ `0x55`, unmasked once at runtime | [crypto-keys](../features/crypto-keys-6.27.md) |
| Fused config | rulebase ([efs-key-derivation](../features/efs-key-derivation.md)) | `0x10FF1CE1` container, AES-256-CTR, scrambled BSON, hashed names | same | [fused-config](../features/fused-config.md), `adtool config` |
| Log format strings | present | not checked | zeroed (`__objc_proplist`) | [6.27 §3](../versions/6.27.md#3-inline-strings-and-objc-selectors) |
| CFF | ~1 000 functions | ~820 (1 384 after splitting merged ranges; 1 383 / 24 078 transitions unflattened by v2.1) | ~3 500 (8ballpool) / ~4 200 (oxide), jump-table + compare-tree, dirty dispatchers | [cff](cff.md), `adtool deflat` |
| Junk instructions | not checked | not checked | `mov/and/eor xzr,…` | — |
| Fake section names | yes ([5.26-oxide-builds-delta](../versions/5.26-oxide-builds-delta.md)) | yes | `__objc_proplist`, `__objc_ctorinfo` (strings), `__objc_varlist` (8ballpool) / `__objc_ctorrefs` (oxide, Marriott) (registry), `__objc_objrefs` (event hub), … hold data | [6.27](../versions/6.27.md), [objc-surface](../architecture/objc-surface-6.27.md) |
| Integrity-bound keys | `kill_debugger` key poisoning | string key = `InitFunc_2` code | string key = `InitFunc_1` code; code-bound key `SHA1(__text)` ‖ fingerprint; config key type 8 = MD5 of main exe + libloader code | [crypto-keys](../features/crypto-keys-6.27.md), [integrity §3](../detections/integrity-6.27.md#3-silent-code-binding) |
| Main-exe anti-static | — | decoy libc-named symbols, corrupted `LC_FUNCTION_STARTS` (Marriott) | same in oxide, not in 8ballpool | [app-side](../architecture/app-side.md) |

## Deobfuscation results

Measured on the three 6.26 / 6.27 samples. "Whole-section sweep" decrypts the entire ciphertext section
statically, which also recovers strings used by functions that inline the decryptor.

| Build | Imports | Strings (call sites) | Selectors | Whole-section sweep | Pool strings | CFF functions / transitions (verified) | Event IDs |
|---|---|---|---|---|---|---|---|
| 6.26.10882 | 524 | 1 155 | 4 502 | 6 611 | — | 1 383 / 24 078 (v2.1) | 160 |
| 6.27.1 | 335 | 1 088 | 950 | 2 413 | 6 083 | 3 483 / 54 246 (v2); 3 505 / 55 067 (v2.1) | ~90 |
| 6.27.12320 | 374 | 1 791 | 3 503 | 6 054 | 6 190 | 4 203 / 73 645 (v2) | 148 |

Oxide has not been re-run with unflattener v2.1. Outputs for each build are in
[`data/`](../../data/README.md).
