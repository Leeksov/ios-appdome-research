# Import encryption — 5.26 (legacy)

> **Legacy (5.26).** 6.26 / 6.27 use an XOR-32 table: [6.27 §1](../versions/6.27.md#1-import-name-table-unchanged-algorithm-since-626). See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

## Mechanism

Appdome replaces the names of all system APIs with random Base62-like strings at build time. The real names are stored in an AES-256-CBC encrypted blob of 1MB in size.

## Encryption Parameters

| Parameter | VA | Value |
|---|---|---|
| AES-256 key (32 bytes) | `0xAD4A80` | `0d98d16e c30a4155 268263cd ddc7ce06 8c1f726b b061ad9b 89bc41db bfa31848` |
| IV (16 bytes) | `0xB14AA0` | `73a9f7d7 d43f53c1 930cfe12 ba5766e0` |
| Encrypted blob | `0x9D4A80` | 0x100000 bytes (1MB) |
| Mode | — | AES-256-CBC |

## Resolver Function

**Address**: `appdome_import_resolver_aes_decrypt_dlsym` @ 0x8A8904

### Algorithm:
1. On first call: decrypt the entire blob with AES-256-CBC
2. Result is stored in `qword_C0A390` — pointer to current position
3. Read a null-terminated string from the current position
4. If it starts with `_` — skip the underscore character
5. Call `dlsym(RTLD_DEFAULT, symbol_name)` 
6. Return the address of the resolved function
7. Advance the pointer to the next string

### Resolver Obfuscation:
- Control flow flattening (state-machine)
- Call to `+[NzgnOEHM load]_0()` for initialization
- Trampoline via `sub_8D0228` → JUMPOUT

## Mapping

573 encrypted imports are mapped **sequentially** to the first 573 symbols from the decrypted blob. The order is determined by the GOT address (sorted in ascending order).

## Additional Obfuscation

1. **Library spoofing** — all encrypted imports are attributed to incorrect libraries (libobjc instead of libSystem, etc.)
2. **Symbol stripping** — LC_SYMTAB and indirect symbol table are zeroed out
3. **Duplication** — each import is duplicated in lazy_bind_info
4. **GOT = 0xFFFFFFFF** — GOT entries are unresolved (static analysis sees -1)

## Examples of Decrypted Imports

| # | Encrypted Name | Real Name | Library |
|---|---|---|---|
| 0 | `VEDdOsO75d3UtWtE` | `_log` | libSystem |
| 2 | `cwuEvrsTvPWZPnrOA7` | `_exit` | libSystem |
| 7 | `DbP7t9nSYmfA4lUrXAfr0` | `_mmap` | libSystem |
| 11 | `6xq2QI4svlfofE` | `_dlsym` | libSystem |
| 29 | — | `_CC_MD5` | libcommonCrypto |
| 33 | — | `_getpid` | libSystem |
| 38 | — | `_sysctl` | libSystem |
| 40 | — | `_dlopen` | libSystem |
| 49 | — | `_CCCrypt` | libcommonCrypto |
| 95 | — | `_objc_msgSend` | libobjc |
| 188 | — | `__dyld_image_count` | libdyld |
| 290 | — | `__dyld_get_image_header` | libdyld |
| 416 | — | `__dyld_register_func_for_add_image` | libdyld |

## Statistics by Decrypted Symbol Category

| Category | Count | Examples |
|---|---|---|
| ObjC runtime | 13 | `_objc_msgSend`, `_objc_alloc`, `_class_getInstanceMethod` |
| Crypto (CC) | 10 | `_CCCrypt`, `_CCHmac`, `_CC_SHA256`, `_SecItemAdd` |
| DYLD | 3 | `__dyld_image_count`, `__dyld_get_image_header`, `__dyld_register_func_for_add_image` |
| System | 20+ | `_sysctl`, `_getpid`, `_dlsym`, `_dlopen`, `_mmap`, `_getenv` |
| Swift | 200+ | `_$sSaMa`, `_swift_task_alloc`, etc. |
| SQLite | 15+ | `_sqlite3_open_v2`, `_sqlite3_exec` |
| C stdlib | 30+ | `_malloc`, `_free`, `_memcpy`, `_strlen` |
| StoreKit | 40+ | `_$s8StoreKit...` (purchases) |

## AES-CBC Decryption Engine — appdome_aes_cbc_decrypt_impl @ 0x2B5BFC

The actual AES-256-CBC decryption for the import blob is implemented in `appdome_aes_cbc_decrypt_impl`. It uses:
- `sub_F2558` / `sub_F2A9C` — low-level block cipher operations (ARM64 Crypto Extension or software fallback)
- `sub_E8814` — round key expansion
- `sub_29F440` — working buffer allocator
- `j___s10Foundation8TimeZoneVMa` — Swift Foundation type witness (structural overhead from Swift interop layer)

The implementation is state-machine obfuscated with 5+ nested while loops. Hardware path selection (AESE vs software) is based on `dword_C1E048` set by `appdome_InitFunc_hw_crypto_check` (see antidebug doc).

## Second String Encryption System — sub_215020 @ 0x215020

Appdome uses **two separate string decryption engines** with different T-tables and encrypted data ranges:

| Engine | Address | T-table | Encrypted range | Size |
|---|---|---|---|---|
| `sub_2123CC` | 0x2123CC | `BD934C/BD974C/BD9B4C/BD9F4C` | `unk_B2xxxx` | ~93KB |
| `sub_215020` | 0x215020 | `unk_BDB590` | `unk_B23xxx`, `unk_B3Bxxx` | ~93KB |

Both have identical stack frame layout and are similarly obfuscated with state-machine control flow. `sub_215020` additionally calls `sub_26AAB0` as an initializer and uses `unk_BDB590` as its T-table base.

### sub_215020 call sites:
- `sub_225EB4` (CFPreferences validator) — decrypts preference key/domain (`unk_B23C3A`, `unk_B23AA9`, `unk_B23C61`)
- `sub_8C660C` (GCD main queue dispatch) — decrypts detection context strings (`unk_B3BBDC`, `unk_B3BBEF`, `unk_B3BC05`, `unk_B3BC10`)
- Various internal security checks using the `B3Bxxx` range

### What each pool contains:
- `sub_2123CC` pool (`B2xxxx`): SDK config, API endpoints, thread names, ObjC method names — 588 strings, all decrypted by Unicorn
- `sub_215020` pool (`B23xxx`/`B3Bxxx`): security check contexts, CFPreferences keys/domains, detection event names — **not yet decrypted**; same Unicorn Engine approach applies

## Usage

```bash
# Decryption:
python ../../tools/legacy/appdome_import_decryptor.py binary --key-va 0xAD4A80 --iv-va 0xB14AA0 --blob-va 0x9D4A80

# Generate IDA script:
python ../../tools/legacy/appdome_import_decryptor.py binary --ida-script rename.py
```
