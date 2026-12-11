# Anti-Frida, SSL pinning and `InitFunc_1` — 5.26 (legacy)

> **Legacy (5.26).** For 6.26.10882 / 6.27.12320 Frida and hook detection see [anti-hook-frida-6.27](anti-hook-frida-6.27.md).
> See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

## Anti-Frida Module (ID 11)

**Handler**: `0x1DE314`
**Main function**: `sub_38F920` — 39KB (0x98D0), 140K chars decompiled

The anti-frida module detects hooking frameworks by checking for their
signatures in loaded dylibs. Detection flags (from `../../data/5.26/flag_names.json`):

| Flag | Detected Framework |
|---|---|
| DobbyHook | DobbyHook framework |
| Substrate | Cydia Substrate (MSHookFunction) |
| Substitute | Substitute (modern Substrate replacement) |
| Ellekit | ElleKit (Swift-based hook framework) |
| Fishhook | Facebook's fishhook (rebind_symbols) |
| Frida-Gum | Frida's Gum engine |
| DobbyHook or Ellekit | Either detected |
| Frida-Gum, DobbyHook or Ellekit | Any combination |

**Detection method**: `sub_1DF5E4` (5.2KB, 453 xrefs) — string pattern matcher.
Called from anti-frida and many other detection functions. Compares loaded
dylib names and symbols against known hooking framework signatures.

**Additional check**: `__LINKEDIT` comparison (`0xB2E5A0`) — validates that
Mach-O `__LINKEDIT` segment hasn't been tampered with (hooking frameworks
often modify this segment).

**Hash check**: `dfe750c5340380de075f2b00c67` (`0xB2E5B0`) — likely a hash
of known-good `__LINKEDIT` content.

## SSL Pinning (Module ID 7)

**Main function**: `sub_312480` — 21KB (0x50F8), calls `send_gating_event` 6 times

SSL pinning implementation:
1. Swizzles `NSURLSession` delegate methods
2. Intercepts `URLSession:didReceiveChallenge:completionHandler:`
3. Validates server certificate against pinned certificates
4. Uses `SecTrust` API for certificate chain validation
5. On validation failure → `send_gating_event` with severity 6

Related ObjC classes (obfuscated):
- Network monitoring delegates (swizzled)
- WKWebView navigation policy handlers
- NSURLProtocol subclass for HTTP interception

**6 detection points** in SSL monitor:
1. Certificate chain validation failure
2. Public key pinning mismatch
3. Certificate transparency violation
4. Hostname verification failure
5. Expired/revoked certificate
6. Self-signed certificate detection

## InitFunc_1 Module Registration

**Address**: `0x292328` (in `__mod_init_func`)
**Module table**: `0xBF0098` – `0xBF09B0` (97 entries × 24 bytes)

Each entry: `{handler_addr, module_id, config_addr}`

Registration function `sub_291DC4`:
```c
for (entry = BF0098; entry < BF09B0; entry += 24) {
    if (entry->module_id == requested_id) {
        if (context == NULL)
            context = sub_1C1FA4(requested_id);  // create context
        sub_1C49A8(context, entry, 0, 0);          // activate module
    }
}
```

InitFunc_1 calls `sub_291DC4` for module IDs 1–14 sequentially.
Module 2 (BASE_PROTECTION) has the most handlers (4+).

### Self-Keyed Anti-Tamper (v6 only)

In v6.26.1, InitFunc_1 (`sub_23937C`) contains an **inline AES-CTR engine**
whose key is derived from InitFunc_1's own first 32 bytes. Patching any
instruction in InitFunc_1 changes the key → all subsequent decryptions
produce garbage → app fails silently.

This is not present in v5.26 (the current binary).

## Module map

| ID | Name | Handlers | Key Function | Size |
|---|---|---|---|---|
| 1 | CORE_INIT | 1 | `0x237770` | - |
| 2 | BASE_PROTECTION | 4+ | Various | - |
| 3 | MODULE_REG | 1 | `0x292668` | - |
| 7 | NETWORK_SSL | 1 | `0x26C3C8` | - |
| 8 | ANTI_DEBUG | 2 | `0x1DA0E4`, `0x2928F0` | - |
| 9 | DYLD_CHECKS | 2 | `0x1DA4F8`, `0x26DEEC` | - |
| 10 | EFS_MMAP | 1 | `0x2C8B90` | - |
| 11 | ANTI_FRIDA | 1 | `0x1DE314` | 39KB |
| 13 | THREAT_SCOPE | 2 | `0x1E4750`, `0x2928B8` | 15KB |
| 14 | ENCLAVE | 2 | `0x2929B8`, `0x29D8B8` | - |
