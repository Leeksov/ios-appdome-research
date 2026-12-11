# Protection overview — 5.26 (legacy)

> **Legacy (5.26.9654.71427).** Current model: [boot-and-modules-6.27](boot-and-modules-6.27.md).
> Corrections: [versions](../versions/README.md#corrections-to-legacy-notes).

## Summary

| Parameter | Value |
|---|---|
| Platform | iOS ARM64 |
| SDK | Appdome (full suite) |
| Protection modules | 11 (Anti-Frida, Enclave, SSL, Threat Scope, etc.) |
| Encrypted imports | 573 out of 754 symbols |
| Encrypted strings (pool 1) | 588 unique addresses (399 unique values) — all decrypted (Unicorn emulation) |
| Encrypted strings (pool 2) | 3265 calls / 812 unique ObjC selectors — all decrypted (Unicorn emulation) |
| Detection flag names | 14 hooking framework names — all decrypted (DobbyHook, Substrate, Frida-Gum, …) |
| dladdr call sites | 9242 |
| getenv call sites | 155 |
| String decryption calls | 1042 (pool 1) + 3265 (pool 2) |

## Protection layers

| # | Layer | Details |
|---|---|---|
| 1 | Import encryption (AES-256-CBC) | 573 system APIs replaced with random names; real names in a 1 MB encrypted blob; resolver decrypts and calls `dlsym(RTLD_DEFAULT, name)` |
| 2 | String encryption (custom AES, two pools) | pool 1: 588 strings (SDK configuration / infrastructure), `sub_2123CC`; pool 2: 812 ObjC selectors (EFS / network hooks), `sub_215020`, 3 265 call sites; both share the T-tables with different keys; jailbreak paths are not in these pools |
| 3 | Control-flow flattening | state-machine obfuscation in the security functions; magic constants such as `1586040266`, `-1979162109` |
| 4 | Crypto traps inside AES | `_kill_debugger` embedded in AES-CTR, `_check_secure_threads` in AES-ECB, `sysctl` `P_TRACED` poisons the AES key expansion |
| 5 | Runtime monitoring | `dladdr` in ObjC methods (9 242 calls), `getenv` checks (155 calls), dyld add-image callback, background monitoring threads |
| 6 | Hardware attestation | P-256 ECDSA key in the Secure Enclave (non-exportable) signs every security event |
| 7 | Server-side control (Threat Scope) | 30+ reporting points; dynamic enforcement: block / warn / monitor |

## Call map

```mermaid
flowchart TD
    subgraph INIT["Init time"]
        L["+[NzgnOEHM load]"] --> HW["appdome_InitFunc_hw_crypto_check 0x46ADC<br/>probes NEON, CNTPCT, AESE, SHA1H, SHA256SU0, PMULL<br/>bitmask dword_C1E048 selects hw or sw crypto"]
        L --> I1["InitFunc_1: register callbacks"]
        L --> SEC["UIApplication initAppdomeSecret"]
        L --> IR["import resolver: AES-256-CBC, dlsym x573"]
        DY["_dyld_register_func_for_add_image"] --> MP["Mach port monitor"]
        CT["_create_secure_thread_impl"] --> BG["background monitoring threads"]
    end
    subgraph RUN["Run time"]
        OBJ["ObjC method calls: dladdr(caller) verifies code origin, getenv checks injection variables"]
        CR["crypto operations: AES-CTR _kill_debugger trap, AES-ECB _check_secure_threads trap,<br/>key expansion sysctl P_TRACED poison"]
        PER["periodic: _dyld_image_count / _dyld_get_image_header, exception-port receive right,<br/>CFPreferences config integrity, encrypted detection flags"]
    end
    subgraph DET["On detection"]
        G["_send_gating_event(context, severity = 6)"] --> SIG["ios_sign_using_enclave: ECDSA signature"]
        SIG --> POST["HTTPS POST to Threat Scope"] --> DYN["handle_dynamic_enforcement: server decision"]
    end
    INIT --> RUN --> DET
```

## Absent Techniques

The following techniques are not present in this binary:

| Technique | Status | Note |
|---|---|---|
| `ptrace(PT_DENY_ATTACH)` | absent | Replaced by sysctl + kill_debugger |
| `csops` (code signing ops) | absent | — |
| Apple DeviceCheck | absent | Replaced by Secure Enclave ECDSA P-256 |
| Apple App Attest | absent | Replaced by Secure Enclave ECDSA P-256 |
| Inline `SVC #0x80` syscalls | absent | All calls via libc wrappers |
| `getppid()` (launchd check) | absent | — |
| `isatty()` (terminal check) | absent | — |
| `IOKit` service checks | absent | — |
| `SecCodeCopy` / `SecStaticCode` | absent | — |
| Direct `vm_protect` / `vm_read` | absent | — |
| `task_for_pid` self-check | absent | — |
| `posix_spawn` monitor | absent | — |

## Related 5.26 pages

| Document | Content |
|---|---|
| [imports-v5.26](../obfuscation/imports-v5.26.md) | import encryption and decryption |
| [strings-v5.26](../obfuscation/strings-v5.26.md) | encrypted strings |
| [anti-debug-v5.26](../detections/anti-debug-v5.26.md) | anti-debug checks |
| [dyld-checks](../detections/dyld-checks.md) | dyld and library-loading checks |
| [secure-enclave](../features/secure-enclave.md) | hardware attestation |
| [network](../detections/network.md) | network protection |
| [events](events.md) | event system and reporting |

Scripts: `tools/legacy/appdome_import_decryptor.py`, `tools/legacy/ida_dump_encrypted_strings.py`;
decoded data: [data/5.26](../../data/README.md#legacy-526-files-526965471427).
