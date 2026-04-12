# Appdome Protection Overview

## Summary

| Parameter | Value |
|-----------|-------|
| Platform | iOS ARM64 |
| SDK | Appdome (full suite) |
| Protection modules | 11 (Anti-Frida, Enclave, SSL, Threat Scope, etc.) |
| Encrypted imports | 573 out of 754 symbols |
| Encrypted strings (pool 1) | 588 unique addresses (399 unique values) — **100% decrypted** via Unicorn |
| Encrypted strings (pool 2) | 3265 calls / 812 unique ObjC selectors — **100% decrypted** via Unicorn |
| Detection flag names | 14 hooking framework names — **100% decrypted** (DobbyHook, Substrate, Frida-Gum, etc.) |
| dladdr call sites | 9242 |
| getenv call sites | 155 |
| String decryption calls | 1042 (pool 1) + 3265 (pool 2) |

## Protection Architecture

```
┌──────────────────── PROTECTION LAYERS ───────────────────┐
│                                                           │
│  Layer 1: Import Encryption (AES-256-CBC)                │
│  ├── 573 system APIs replaced with random names           │
│  ├── Real names in encrypted blob (1MB)                  │
│  └── Resolver: decrypt → dlsym(RTLD_DEFAULT, name)       │
│                                                           │
│  Layer 2: String Encryption (custom AES, 2 pools)        │
│  ├── Pool 1: 588 strings (SDK config/infra) — sub_2123CC │
│  ├── Pool 2: 812 ObjC selectors (EFS/network hooks)      │
│  │           sub_215020 — 3265 call sites                │
│  ├── Both pools share T-tables; different keys           │
│  └── NOT jailbreak paths — config/EFS/hook targets only  │
│                                                           │
│  Layer 3: Control Flow Flattening                        │
│  ├── State-machine obfuscation in all security functions │
│  └── Magic constants: 1586040266, -1979162109, etc.      │
│                                                           │
│  Layer 4: Crypto-traps (checks inside AES)               │
│  ├── _kill_debugger embedded in AES-CTR                  │
│  ├── _check_secure_threads embedded in AES-ECB           │
│  └── sysctl P_TRACED poisons AES key expansion           │
│                                                           │
│  Layer 5: Runtime Monitoring                             │
│  ├─��� dladdr in every ObjC method (9242 calls)            │
│  ├── getenv checks everywhere (155 calls)                │
│  ├── DYLD callback for new dylib loading                 │
│  └── Background secure monitoring threads                │
│                                                           │
│  Layer 6: Hardware Attestation (Secure Enclave)          │
│  ├── P-256 ECDSA key in SEP (non-exportable)            │
│  └── Signs every security event                          │
│                                                           │
│  Layer 7: Server-side Control (Threat Scope)             │
│  ├── 30+ event reporting points                          │
│  └── Dynamic enforcement: block/warn/monitor             │
│                                                           │
└───────────────────────────────────────────────────────────┘
```

## Full Call Map

```
┌─────────────────────────── INIT TIME ────────────────────────────┐
│                                                                   │
│  +[NzgnOEHM load]                                                │
│  ├── appdome_InitFunc_hw_crypto_check @ 0x46ADC                  │
│  │   └── Probes NEON/CNTPCT/AESE/SHA1H/SHA256SU0/PMULL          │
│  │       → bitmask in dword_C1E048 (selects hw vs sw crypto)     │
│  ├── InitFunc_1 → register callbacks                             │
│  ├── UIApplication_initAppdomeSecret                             │
│  └── Import resolver (AES-256-CBC → dlsym × 573)                │
│                                                                   │
│  __dyld_register_func_for_add_image → Mach port monitor          │
│  _create_secure_thread_impl → Background monitoring threads       │
│                                                                   │
├─────────────────────────── RUNTIME ──────────────────────────────┤
│                                                                   │
│  EVERY ObjC method call:                                         │
│  ├── _dladdr(caller) → verify code origin                        │
│  └── _getenv() → check injection variables                       │
│                                                                   │
│  EVERY crypto operation:                                         │
│  ├── AES-CTR → _kill_debugger trap                               │
│  ├── AES-ECB → _check_secure_threads trap                        │
│  └── AES key expansion → sysctl P_TRACED poison                  │
│                                                                   │
│  PERIODIC checks:                                                │
│  ├── __dyld_image_count → count loaded dylibs                    │
│  ├── __dyld_get_image_header → validate each dylib               │
│  ├── exception_port_has_receive_right → detect debugger           │
│  ├── Config integrity → CFPreferences validation                  │
│  └── Detection flags → encrypted string comparisons               │
│                                                                   │
│  ON DETECTION:                                                    │
│  ├── _send_gating_event(context, severity=6)                     │
│  ├── ios_sign_using_enclave → ECDSA sign report                  │
│  ├── HTTPS POST → Appdome Threat Scope                           │
│  └── handle_dynamic_enforcement → server decision                 │
│                                                                   │
└──────────────────────────────────────────────────────────────────┘
```

## Absent Techniques

The following techniques are **NOT present** in this binary:

| Technique | Status | Note |
|-----------|--------|------|
| `ptrace(PT_DENY_ATTACH)` | ❌ | Replaced by sysctl + kill_debugger |
| `csops` (code signing ops) | ❌ | — |
| Apple DeviceCheck | ❌ | Replaced by Secure Enclave ECDSA P-256 |
| Apple App Attest | ❌ | Replaced by Secure Enclave ECDSA P-256 |
| Inline `SVC #0x80` syscalls | ❌ | All calls via libc wrappers |
| `getppid()` (launchd check) | ❌ | — |
| `isatty()` (terminal check) | ❌ | — |
| `IOKit` service checks | ❌ | — |
| `SecCodeCopy` / `SecStaticCode` | ❌ | — |
| Direct `vm_protect` / `vm_read` | ❌ | — |
| `task_for_pid` self-check | ❌ | — |
| `posix_spawn` monitor | ❌ | — |

## Analysis Files

| File | Description |
|------|-------------|
| `docs/en/02_imports.md` | Import encryption and decryption |
| `docs/en/03_antidebug.md` | Anti-debug checks |
| `docs/en/04_dyld_checks.md` | DYLD and library loading checks |
| `docs/en/05_strings.md` | Encrypted detection strings |
| `docs/en/06_secure_enclave.md` | Hardware attestation |
| `docs/en/07_network.md` | Network protection |
| `docs/en/08_events.md` | Event system and reporting |
| `scripts/appdome_import_decryptor.py` | Import decryptor |
| `scripts/ida_dump_encrypted_strings.py` | Encrypted string dumper |
| `data/` | Data dumps |
