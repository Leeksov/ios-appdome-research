# Appdome SDK Protection — Full Reverse Engineering

Full reverse engineering of Appdome SDK v5.26.9654.71427 protection on iOS ARM64 Mach-O binaries (libloader).

## Structure

```
appdome-research/
├── README.md
├── docs/
│   ├── en/                                        # English documentation
│   │   ├── 01_overview.md                          # Architecture overview
│   │   ├── 02_imports.md                           # Import encryption (AES-256-CBC)
│   │   ├── 03_antidebug.md                         # Anti-debug (sysctl, kill_debugger, crypto-traps)
│   │   ├── 04_dyld_checks.md                       # DYLD checks, dladdr (9242), getenv (155)
│   │   ├── 05_strings.md                            # 588 strings decrypted (Unicorn Engine)
│   │   ├── 06_secure_enclave.md                     # Hardware attestation (ECDSA P-256 SEP)
│   │   ├── 07_network.md                            # SSL pinning, hook detection, STM
│   │   ├── 08_events.md                             # Event reporting
│   │   ├── 09_objc_classes.md                       # Obfuscated ObjC classes
│   │   ├── 10_libloader_v6_26_1.md                  # libloader version diff analysis
│   │   ├── 11_diff_ayugram_oxide.md                 # OXIDE binary diff
│   │   ├── 13_threat_scope.md                       # Threat Scope dynamic enforcement
│   │   ├── 14_runtime_killswitch.md                 # Runtime killswitch (sub_4012A4 gate)
│   │   ├── 15_anti_frida_ssl_init.md                # Anti-Frida, SSL, InitFunc_1 modules
│   │   └── 16_efs_key_derivation_workflow.md        # EFS key extraction workflow
│   └── ru/                                        # Русская документация
│       ├── 01_обзор.md — 09_objc_классы.md          # Основные направления (зеркало en/)
│       ├── 11_дифф_ayugram_oxide.md                 # Дифф OXIDE бинарников
│       └── 12_unity_metadata_шифрование.md          # EFS/Unity metadata шифрование
├── scripts/
│   ├── cff_deflat.py                               # ★ CFF deflattener (IDA microcode optblock_t)
│   ├── deobfuscate_cff.py                          # CFF reading aid (ctree-based, DOT export)
│   ├── appdome_import_decryptor.py                 # AES-256-CBC import decryptor
│   ├── appdome_extract_keys.py                     # Auto AES key extractor (signature scan)
│   ├── appdome_unicorn_decrypt.py                  # Unicorn ARM64: decrypt all 588 strings
│   ├── ida_dump_encrypted_strings.py               # IDA script: dump encrypted string addrs
│   ├── efs_key_extract.py                          # Chomper-based EFS key extraction
│   ├── efs_direct_decrypt.py                       # Direct TLV parser call approach
│   ├── decrypt_flag_names.py                       # Threat Scope flag name decryptor
│   └── decrypt_pool2.py                            # Secondary string pool decryptor
├── data/
│   ├── decrypted_strings.json                      # 588 decrypted strings with addresses
│   ├── decrypted_strings_pool2.json                # Secondary string pool
│   ├── cff_functions.json                          # Catalog of 1039 CFF-obfuscated functions
│   ├── flag_names.json                             # Threat Scope flag names
│   ├── flag_names_full.json                        # Full flag name mapping
│   └── Appdome_imports.txt                         # 570 resolved import symbols
└── notes/
    └── tampering_checks.md                         # Legacy combined analysis
```

## CFF Deflattener

The main tool: `scripts/cff_deflat.py` — IDA Hex-Rays microcode optimizer that removes OLLVM/Hikari-style Control Flow Flattening.

- Works as `optblock_t` callback at `MMAT_LOCOPT` maturity
- 89% effective coverage (829/917 deflattable functions), 0 regressions
- Handles 200+ state monsters with binary-search dispatchers
- Recursive dispatcher tree walker with range narrowing
- Forward dataflow + micro-emulator for state resolution

```python
# In IDA Python console:
exec(compile(open('scripts/cff_deflat.py', encoding='utf-8').read(), 'cff_deflat.py', 'exec'))
d = CFFDeflattener()
d.install()
# Now decompile any function — CFF will be automatically removed
```

## Key Numbers

| Metric | Value |
|--------|-------|
| Appdome SDK version | v5.26.9654.71427 |
| CFF-obfuscated functions | **1039** (deflattener handles 89%) |
| Encrypted imports | 573 (AES-256-CBC, key at 0xAD4A80) |
| Decrypted symbols | 754 |
| Encrypted strings | 588 unique (custom AES, 1042 calls) — **100% decrypted** |
| `dladdr` calls | **9242** (every ObjC method) |
| `getenv` calls | **155** (DYLD_INSERT_LIBRARIES etc.) |
| Protection modules | 11+ (Anti-Frida, Enclave, SSL, Threat Scope, etc.) |
| Swizzled ObjC methods | **53** (NSData/NSString file I/O, UI) |
| Threat Scope event types | 30+ (graduated scoring enforcement) |

## Protection Directions Reversed

| Direction | Status | Doc |
|-----------|--------|-----|
| Import encryption (AES-256-CBC) | Fully reversed | `02_imports` |
| Anti-debug (sysctl, crypto-traps) | Fully reversed | `03_antidebug` |
| DYLD integrity checks | Fully reversed | `04_dyld_checks` |
| String encryption | 100% decrypted | `05_strings` |
| Secure Enclave attestation | Fully reversed | `06_secure_enclave` |
| SSL pinning / hook detection | Fully reversed | `07_network` |
| Event reporting | Fully reversed | `08_events` |
| ObjC class obfuscation | Mapped | `09_objc_classes` |
| Threat Scope enforcement | Fully reversed | `13_threat_scope` |
| Runtime killswitch | Identified | `14_runtime_killswitch` |
| Anti-Frida / SSL / InitFunc_1 | Reversed | `15_anti_frida_ssl_init` |
| EFS metadata encryption | In progress | `16_efs_key_derivation` |
| CFF obfuscation | 89% deflattened | `cff_deflat.py` |

## Quick Start

```bash
pip install pycryptodome unicorn

# Decrypt all 573 imports:
python scripts/appdome_import_decryptor.py /path/to/binary \
    --key-va 0xAD4A80 --iv-va 0xB14AA0 --blob-va 0x9D4A80

# Decrypt all 588 strings via Unicorn:
python scripts/appdome_unicorn_decrypt.py /path/to/binary \
    --json /tmp/appdome_strings_dump.json \
    --out data/decrypted_strings.json

# EFS key extraction (requires Chomper + iOS rootfs):
python scripts/efs_key_extract.py /path/to/libloader /path/to/ios/rootfs
```

## Detection Matrix

| Check | Present | Method |
|-------|---------|--------|
| sysctl P_TRACED | **YES** | Poisons AES keys (not if/exit!) |
| _kill_debugger | **YES** | Embedded inside AES-CTR crypto |
| Exception ports | **YES** | Mach receive right check |
| Secure threads | **YES** | Embedded inside AES-ECB crypto |
| DYLD image count | **YES** | Counts & validates all loaded dylibs |
| DYLD add_image callback | **YES** | Realtime Mach port monitor |
| dladdr origin check | **YES** | 9242 calls — every ObjC method |
| getenv injection check | **YES** | 155 calls — DYLD_INSERT_LIBRARIES |
| Encrypted string checks | **YES** | 583 encrypted jailbreak paths/libs |
| Secure Enclave ECDSA | **YES** | P-256 hardware-bound attestation |
| SSL pinning | **YES** | SecTrust + certificate chain |
| Anti-Frida module | **YES** | Dedicated APPDOME_ANTI_FRIDA_CUSTOM |
| Threat Scope scoring | **YES** | Graduated min/max threshold enforcement |
| CFF obfuscation | **YES** | 1039 functions, OLLVM/Hikari-style |
| ptrace | **NO** | — |
| csops | **NO** | — |
| Apple DeviceCheck | **NO** | Replaced by Secure Enclave |
| Inline SVC syscalls | **NO** | — |
