# Appdome Protection Analysis / Анализ защиты Appdome

Full reverse engineering analysis of Appdome SDK protection on iOS Mach-O binaries.
Полный реверс-анализ защиты Appdome SDK на iOS Mach-O бинарниках.

## Structure / Структура

```
appdome-analysis/
├── README.md
├── docs/
│   ├── ru/                                    # Русская документация
│   │   ├── 01_обзор.md                        # Обзор архитектуры защиты
│   │   ├── 02_импорты.md                      # Шифрование импортов (AES-256-CBC)
│   │   ├── 03_антиотладка.md                  # Anti-debug (sysctl, kill_debugger, crypto-traps)
│   │   ├── 04_dyld_проверки.md                # DYLD checks, dladdr (9242), getenv (155)
│   │   ├── 05_строки.md                       # 588 строк расшифровано (Unicorn Engine)
│   │   ├── 06_secure_enclave.md               # Аппаратная аттестация (ECDSA P-256 SEP)
│   │   ├── 07_сеть.md                         # SSL pinning, hook detection, STM
│   │   ├── 08_события.md                      # Event reporting, Threat Scope
│   │   └── 09_objc_классы.md                  # Обфусцированные ObjC классы
│   └── en/                                    # English documentation
│       ├── 01_overview.md
│       ├── 02_imports.md
│       ├── 03_antidebug.md
│       ├── 04_dyld_checks.md
│       ├── 05_strings.md                      # 588 strings decrypted (Unicorn Engine)
│       ├── 06_secure_enclave.md               # Hardware attestation (ECDSA P-256 SEP)
│       ├── 07_network.md                      # SSL pinning, hook detection, STM
│       ├── 08_events.md                       # Event reporting, Threat Scope
│       └── 09_objc_classes.md                 # Obfuscated ObjC classes
├── scripts/
│   ├── appdome_import_decryptor.py            # AES-256-CBC import decryptor (standalone)
│   ├── ida_dump_encrypted_strings.py          # IDA script: dump all 588 encrypted string addrs
│   └── appdome_unicorn_decrypt.py             # Unicorn ARM64 emulator: decrypt all 588 strings
├── data/
│   └── decrypted_strings.json                 # 588 decrypted strings with addresses
└── notes/
    └── tampering_checks.md                    # Legacy combined analysis (reference)
```

## Key Numbers / Ключевые числа

| Metric | Value |
|--------|-------|
| Encrypted imports | 573 (AES-256-CBC, key at 0xAD4A80) |
| Decrypted symbols | 754 |
| Encrypted strings | 588 unique (custom AES, 1042 calls) — **100% decrypted** |
| Decrypted unique strings | 399 |
| `dladdr` calls | **9242** (every ObjC method) |
| `getenv` calls | **155** (DYLD_INSERT_LIBRARIES etc.) |
| `_kill_debugger` calls | 12 (inside AES-CTR/ECB) |
| `_send_gating_event` calls | 30+ (every detection) |
| `_CCCrypt` calls | 117 |
| Protection modules | 11 (Anti-Frida, Enclave, SSL, etc.) |
| Swizzled ObjC methods | **53** (NSData/NSString file I/O, NSFileHandle, UI) |
| Hardcoded network endpoints | 4 (mixpanel×2, appdome.sp.backtrace.io, checkip.amazonaws.com) |

## Quick Start

```bash
pip install pycryptodome unicorn

# Decrypt all 573 imports:
python scripts/appdome_import_decryptor.py /path/to/binary \
    --key-va 0xAD4A80 --iv-va 0xB14AA0 --blob-va 0x9D4A80

# Generate IDA rename script:
python scripts/appdome_import_decryptor.py /path/to/binary --ida-script rename.py

# Step 1: Dump encrypted string addresses (run inside IDA Pro):
# Load scripts/ida_dump_encrypted_strings.py
# → produces /tmp/appdome_strings_dump.json

# Step 2: Decrypt all 588 strings via Unicorn Engine ARM64 emulation:
python scripts/appdome_unicorn_decrypt.py /path/to/binary \
    --json /tmp/appdome_strings_dump.json \
    --out data/decrypted_strings.json
# → 588/588 decrypted in ~60s, results in data/decrypted_strings.json
```

## Detection Matrix / Матрица проверок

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
| dlopen/dlsym probing | **YES** | 5+1 calls — probe for known libs |
| Encrypted string checks | **YES** | 583 encrypted jailbreak paths/libs |
| Secure Enclave ECDSA | **YES** | P-256 hardware-bound attestation |
| SSL pinning | **YES** | SecTrust + certificate chain |
| Network hook detection | **YES** | 11 hook flags (URLSession, WebView...) |
| Anti-Frida module | **YES** | Dedicated APPDOME_ANTI_FRIDA_CUSTOM |
| Event reporting | **YES** | 30+ points → HTTPS → backend |
| ptrace | **NO** | — |
| csops | **NO** | — |
| Apple DeviceCheck | **NO** | Replaced by Secure Enclave |
| Apple App Attest | **NO** | Replaced by Secure Enclave |
| Inline SVC syscalls | **NO** | — |
| getppid | **NO** | — |
| IOKit checks | **NO** | — |
