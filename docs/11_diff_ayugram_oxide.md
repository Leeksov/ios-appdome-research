# Delta — libloader v5.26 (OXIDE / oxd_libloader) vs AyuGram OXIDE build

## Binaries compared

| Field | Old (oxd_libloader) | New (AyuGram / OXIDE) |
|-------|--------------------|-----------------------|
| Source | `oxd_libloader/libloader` | `AyuGram Desktop / OXIDE.app / Frameworks / libloader.framework / libloader` |
| SHA-256 | `e88e41c8423f745a227d895c25b2605ed58e4576e328203383b71d585f4addf3` | `e649531ebf583197cfdad5edde371dd11d4a1474cc118a2567bced16f7e23518` |
| Size | 12,963,376 bytes (12.36 MB) | 12,978,016 bytes (12.38 MB) |
| File delta | — | **+14,640 bytes** (entirely in LINKEDIT) |
| Version string | `LIBLOADER_VERSION=5.26.9654.71427` | `LIBLOADER_VERSION=5.26.9654.71427` **(identical)** |
| Identifier | `com.appdome.libloader` | `com.appdome.libloader` |
| CodeDirectory hashes | 3083 | 3086 (+3 page hashes for the larger LINKEDIT) |

## Executive summary

The two binaries are **the same Appdome SDK build** (v5.26.9654.71427) with **per-app re-encryption**. All executable code is byte-identical. The only differences are:

1. **Crypto re-keying** — the encrypted import blob, AES-256 key, AES T-tables, and ~22% of the encrypted string pool were re-generated with fresh key material.
2. **Section name shuffling** — Appdome randomizes Mach-O section names as an anti-analysis layer (e.g. `__objc_objinfo` ↔ `__objc_varrefs`).
3. **LINKEDIT growth** — code signature grew by +14,640 bytes (3 extra page hashes + padding).

**All existing analysis, function VAs, code logic, and bypass techniques from the project remain 100% valid.** Only the decryption keys/IVs differ.

## Byte-level diff

### Identical (0 byte differences)

| Section | VA range | Size | Notes |
|---------|----------|------|-------|
| Mach-O header (excl. section names) | `0x0 – 0x3FFF` | 16 KB | Load commands, segment metadata |
| `__text` (executable code) | `0x4000 – 0x8CF717` | 9.2 MB | **Every instruction identical** |
| `__stubs` | `0x8CF718 – 0x8D1427` | 7.4 KB | Import stub trampolines |
| `__stub_helper` | `0x8D1428 – 0x8D2F4B` | 6.9 KB | Lazy binding helpers |
| `__const` prefix | `0x8D2F50 – 0x9D3F83` | 1,028 KB | Non-encrypted constants |
| `__const` suffix | `0xAD6A6B – 0xB14AD8` | 248 KB | Non-encrypted constants |
| `__objc_classname` | `0xB14AD8 – 0xB15C3E` | 4.5 KB | ObjC class names |
| `__objc_methtype` | `0xB15C3F – 0xB18CFB` | 12.4 KB | ObjC method type encodings |
| `__cstring` | `0xB18CFC – 0xB1FAB9` | 27.7 KB | All cleartext strings |
| `__gcc_except_tab` | `0xB1FABC – 0xB20183` | 1.7 KB | Exception tables |
| Detection flag ciphertext | `0xB2E4A4 – 0xB2E598` | 244 B | **Flag names NOT re-keyed** |
| `__objc_varlist` | `0xB3C44C – 0xB44032` | 31.6 KB | ObjC var lists |
| `__objc_ctorinfo` | `0xB44727 – 0xB44750` | 42 B | Constructor info |
| `__DATA` prefix | `0xB50000 – 0xBA9963` | 358 KB | GOT, la_symbol_ptr, ObjC metadata |
| Exports trie | — | — | 124 exports, identical names+addresses |
| Bindings | — | — | 124 bind entries, identical |

### Changed — crypto re-keying

| Region | VA range | Size | Diff bytes | % changed |
|--------|----------|------|-----------|-----------|
| Encrypted import blob + AES key | `0x9D3F84 – 0xAD6A6A` | ~1,049 KB | ~1,048,770 | **~100%** |
| `__objc_varrefs` (encrypted strings pool) | `0xB21195 – 0xB3C44B` | 111 KB | 25,506 | **22.1%** |
| `__DATA` (AES T-tables + encrypted data) | `0xBA9964 – 0xBEC617` | 270 KB | 124,563 | **46.1%** |

Key addresses affected:
- `0x9D4A80` — encrypted import name blob (fully re-encrypted)
- `0xAD4A80` — AES-256 key (changed)
- `0xB14AA0` — AES IV (**unchanged** — sits in the clean suffix zone)
- `0xBD934C / BD974C / BD9B4C / BD9F4C` — AES T-tables (re-generated)

### Changed — cosmetic

| What | Details |
|------|---------|
| Section names | 8 `__TEXT` section names and 3 `__DATA` section names shuffled (e.g. `__objc_objinfo` → `__objc_varrefs`, `__objc_ctorrefs` → `__objc_ctorinfo`) |
| LINKEDIT | +14,640 bytes (code signature padding; 3 additional page hashes) |

## Section name mapping (old → new)

| Old name | New name | Segment |
|----------|----------|---------|
| `__objc_objinfo` | `__objc_varrefs` | `__TEXT` |
| `__objc_objlist` | `__objc_typelist` | `__TEXT` |
| `__objc_ctorrefs` | `__objc_ctorinfo` | `__TEXT` |
| `__objc_ctorlist` | `__objc_typerefs` | `__TEXT` |
| `__objc_typelist` | `__objc_proprefs` | `__TEXT` |
| `__objc_proprefs` | `__objc_objinfo` | `__DATA` |
| `__objc_varinfo` | `__objc_ctorlist` | `__DATA` |
| `__objc_objrefs` | `__objc_propinfo` | `__DATA` |

All section **sizes, offsets, and addresses** remain identical — only the names rotate.

## Impact on existing analysis

### Still valid (no changes needed)

- **All function VAs** — `__text` is byte-identical, every address in docs 01–09 resolves to the same code
- **Import resolver** at `0x8A8904` — same code, same cache at `0xC0A390`
- **Resolver cache signature scan** — the 20-byte tail at `0x8A8BF8` is unchanged
- **String decryptors** — pool-1 (`sub_2123CC`) and pool-2 (`sub_215020`) are the same code
- **Anti-debug checks** — `_kill_debugger`, `sysctl` poison, exception ports — all at same VAs
- **Secure Enclave attestation** — unchanged
- **Event reporting** — `_send_gating_event` at same VA
- **Detection flag names** — ciphertext at `0xB2E4A4` is byte-identical (same encrypted DobbyHook/Substrate/Frida-Gum names)
- **dladdr** (9242 calls), **getenv** (155 calls) — same call sites
- **ObjC swizzling** (53 methods) — unchanged
- **Network endpoints** — still encrypted, same ciphertext locations
- **tweak/AppdomeHide** — all bypass techniques work unmodified

### Needs adaptation per-app

- **AES-256-CBC decryption key** at `0xAD4A80` — must be re-extracted from each build
- **AES T-tables** at `0xBD934C` region — re-generated per build
- **Encrypted string pool ciphertexts** — ~22% of pool entries have different ciphertext (same plaintext after decryption with the correct per-app key)
- **Scripts** (`appdome_import_decryptor.py`, `appdome_unicorn_decrypt.py`) — will work but need the new key/IV extracted from the specific binary

### Not affected

- **v6 (6.6 MB binary)** analysis in `10_libloader_v6_26_1.md` is a completely different build; this diff does not apply to it

## Conclusion

Appdome's per-app re-encryption is a **key-rotation-only** scheme on v5.26 builds:
- Same compiler output (identical `__text`)
- Same linker output (identical stubs, stub_helper, exports, bindings)
- Same cleartext data (identical `__cstring`, ObjC metadata)
- Fresh AES key material per protected app
- Randomized section names as a cosmetic anti-analysis layer

The protection strength is unchanged between builds — once the per-app AES key at `0xAD4A80` is extracted, the full analysis from docs 01–09 applies directly.
