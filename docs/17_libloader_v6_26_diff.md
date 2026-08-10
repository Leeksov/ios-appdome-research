# Appdome libloader v5.26 vs v6.26 — Comprehensive Diff Analysis

This document provides a full technical comparison between Appdome SDK
libloader v5.26 (build 9654.71427) and v6.26 (build 11471.78009). Every
address, size, and behavioral difference listed here was verified through
static analysis in IDA Pro and Binary Ninja with MCP tooling.

---

## 1. Binary Metadata

| Property | v5.26 | v6.26 | Delta |
|----------|-------|-------|-------|
| Version string | `5.26.9654.71427` | `6.26.11471.78009` | major version bump |
| Oxide engine | 1.13.1019 | 1.13.1048 | +29 revisions |
| File size | 12.4 MB | 7.6 MB | **-38.7%** |
| `__TEXT` segment | 11.3 MB | 6.8 MB | **-40%** |
| Total functions | ~11,000+ (v5) | 11,197 | comparable count despite size reduction |
| Export trie | 22 KB | **0 bytes** | completely stripped — no exported symbols |
| ObjC classes | 140 | 56 | **-60%** |
| `__mod_init_func` entries | 2 | 3 | +1 new constructor |

### 1.1 New Dynamic Library Dependencies

v6.26 adds 15 new dylib dependencies not present in v5.26:

| Category | Libraries |
|----------|-----------|
| Swift runtime (11) | `libswiftCore`, `libswiftFoundation`, `libswiftDispatch`, `libswiftDarwin`, `libswiftObjectiveC`, `libswift_Concurrency`, `libswiftCoreFoundation`, `libswiftCoreGraphics`, `libswift_StringProcessing`, `libswift_RegexParser`, `libswiftIOKit` |
| Biometric auth | `LocalAuthentication.framework` |
| Contact data | `Contacts.framework` |
| Swift support (2) | `libswiftCoreImage`, `libswiftos` |

This confirms that significant portions of v6.26 have been rewritten in Swift,
and biometric authentication is a new first-class feature.

### 1.2 New Mach-O Sections

| Section | Size | Purpose |
|---------|------|---------|
| `__swift_hooks` | 184 bytes | Swift runtime method hooking table |
| `__swift51_hooks` | 184 bytes | Swift 5.1+ ABI-specific hooks |
| `__adcfgvars` | 157 bytes | Appdome configuration variables (new) |
| `__swift5_typeref` | varies | Swift type reflection metadata |
| `__swift5_proto` | varies | Swift protocol conformance records |

The `__swift_hooks` and `__swift51_hooks` sections are noteworthy — they
provide a mechanism for Appdome to intercept Swift runtime calls at the ABI
level, independent of Objective-C method swizzling.

---

## 2. Import Encryption — AES-256-CBC to XOR Downgrade

This is one of the most significant architectural changes and represents
a **security downgrade** in the import resolution subsystem.

### 2.1 v5.26: AES-256-CBC

```
Key:       0xAD4A80  (32 bytes, hardcoded in __const)
IV:        0xB14AA0  (16 bytes, hardcoded in __const)
Blob:      0x9D4A80  (~1 MB encrypted import name table)
Resolver:  sub_8A8BEC (CFF-obfuscated)
```

Each import name was individually decrypted via AES-256-CBC before being
passed to `dlsym`. The T-tables at `0xBD934C` / `0xBD974C` / `0xBD9B4C` /
`0xBD9F4C` implemented the AES core in software.

### 2.2 v6.26: 32-Byte Repeating XOR

```
XOR key:   0x57C518   c7 34 7f 1d 17 55 28 18 29 32 c4 17 26 06 28 90
                      b2 aa 10 f6 83 60 8f 20 58 6f 4f af f7 c4 27 6d
Blob:      0x7807A8   (encrypted import name table)
Index:     0x780000   (offset table into blob)
Resolver:  sub_4FFE20 (CFF-obfuscated, complexity 26)
Cache:     qword_7610B8
```

The decryption is now a simple byte-wise XOR with a 32-byte repeating key.
To decrypt import name `i`:

```c
// Pseudocode for v6.26 import resolver
uint32_t offset = index_table[i];
uint8_t *enc    = blob + offset;
for (int j = 0; enc[j]; j++)
    dec[j] = enc[j] ^ xor_key[j % 32];
void *sym = dlsym(RTLD_DEFAULT, dec);
```

### 2.3 Stub Pattern (Unchanged)

The lazy-binding stubs remain identical in structure across both versions:

```asm
MOV  X16, #<import_index>
B    0x4FEAC0            ; → trampoline → sub_4FFE20 (resolver)
```

### 2.4 Resolver Cache

The resolver still maintains a single-pointer cache at `qword_7610B8`. Once an
import is resolved, subsequent calls skip decryption entirely and return the
cached `dlsym` result. This cache remains the primary attack surface for
bypass — hooking `dlsym` or patching the cache pointer is sufficient to
redirect any resolved import.

### 2.5 Impact Assessment

| Property | v5.26 (AES-256-CBC) | v6.26 (XOR-32) |
|----------|---------------------|-----------------|
| Key length | 256 bits | 256 bits (but repeating) |
| Cipher strength | Computationally secure | Trivially breakable |
| Requires T-tables | Yes (16 KB) | No |
| Recovery method | Key extraction + AES impl | `key[i%32] ^ ciphertext[i]` |
| Known-plaintext attack | Infeasible | Single known import name reveals key |

The XOR cipher can be broken with a single known-plaintext pair. Since some
import names are predictable (e.g., `dlopen`, `objc_msgSend`), the full key
is recoverable with no cryptanalysis.

---

## 3. Anti-Debug — Architectural Overhaul

v6.26 represents a fundamental rethinking of the anti-debug subsystem. The
inline-syscall approach of v5.26 is entirely gone, replaced by an
event-driven detection model.

### 3.1 Removed Techniques

| Technique | v5.26 Status | v6.26 Status |
|-----------|-------------|-------------|
| `sysctl` P_TRACED check | Present (inline SVC #0x80) | **REMOVED** — no strings, no SVC |
| `ptrace` denial | Present (PT_DENY_ATTACH) | **REMOVED** |
| Inline `SVC #0x80` / `SVC #0` | 66,099+ BR instructions; inline syscalls throughout | **ZERO** found in entire binary |
| `kill_debugger` (key poisoning) | Poisons AES key material on detection | **REPLACED** (see below) |

The complete absence of inline `SVC` instructions is a major architectural
change. v5.26 relied heavily on inline syscalls to evade `ptrace`/`sysctl`
library-level hooks. v6.26 has abandoned this approach entirely.

### 3.2 New Detection Response: Event-Driven Dispatch

Instead of directly calling `kill()` or poisoning key material, v6.26 uses
an event-based system:

```
Detection fires → event_id = 82
                → handler table lookup at unk_745488
                → sleep_then_exit_critical_flow_handler
                → delayed process exit
```

The handler performs a delayed exit rather than immediate termination or key
poisoning. This makes the response harder to trace back to the detection
point, since the exit occurs asynchronously after an arbitrary sleep.

### 3.3 Exception Ports — Evolved

| Property | v5.26 | v6.26 |
|----------|-------|-------|
| API | `task_get_exception_ports` (direct) | Custom wrapper `exception_port_has_receive_right` |
| Implementation | Inline at detection site | `sub_335128` → resolves to `sub_3352CC` |
| Resolution | Direct Mach trap | Self-imported via the import resolver |

The exception port check now goes through the import resolver infrastructure,
making it subject to the same XOR decryption and cache mechanism as all other
imports. This means it can be intercepted at the resolver level.

---

## 4. CFF (Control Flow Flattening) Obfuscation

### 4.1 Quantitative Comparison

| Metric | v5.26 | v6.26 | Change |
|--------|-------|-------|--------|
| `BR Xn` instructions | 66,099 | 521 | **-99.2%** |
| CFF-obfuscated functions | ~1,039 | ~1 (import resolver) | **-99.9%** |
| `while(1){switch(state)}` patterns | Pervasive | **None found** | Fully removed |

### 4.2 Analysis of Remaining BR Instructions

All 521 `BR Xn` instructions in v6.26 are **legitimate** indirect branches:

- Switch jump tables (compiler-generated)
- Tail calls through function pointers
- Virtual table (vtable) dispatch
- ObjC `msgSend` trampolines

No `while(1){switch(state)}` CFF dispatcher patterns remain anywhere in the
binary, confirming that CFF obfuscation has been **completely removed** as a
protection strategy.

### 4.3 Exception: Import Resolver

The import resolver `sub_4FFE20` is one of the very few functions that retains
CFF-like obfuscation with a measured complexity of 26 (26 state-machine
transitions). This is likely preserved intentionally to protect the import
decryption logic.

### 4.4 Large Functions That Fail Decompilation

Two functions (~82 KB and ~80 KB) cause Hex-Rays decompilation timeouts. These
are **not CFF-obfuscated** — they contain zero `BR Xn` instructions. The
decompilation failure is due to algorithmic complexity (deeply nested
conditionals, large switch statements) rather than deliberate obfuscation.

---

## 5. Secure Enclave Integration

### 5.1 SEP Key Operations (Unchanged Core)

The Secure Enclave Processor integration remains fundamentally similar:

- Key type: ECDSA P-256 (`kSecAttrKeyTypeECSECPrimeRandom`)
- Token: `kSecAttrTokenIDSecureEnclave`
- Primary SEP function: `sub_236E70` (8.7 KB)

### 5.2 Symbol Obfuscation (New)

22 Security.framework `SecKey*` functions are now imported under **randomized
mangled names** rather than their real symbol names:

| Real Name (v5.26) | Obfuscated Name (v6.26) |
|-------------------|------------------------|
| `SecKeyCreateRandomKey` | e.g. `nR2rpi34CqH7UauW9jN1tostsPMtx90b` |
| `SecKeyCreateSignature` | (randomized 32-char alphanumeric) |
| `SecItemAdd` | (randomized) |
| ... (22 total) | ... |

These names are resolved at runtime through the import resolver after XOR
decryption. The keychain access class itself is obfuscated to
`HhCAThSHRGVlW`.

---

## 6. Biometric Authentication (New Feature)

v6.26 introduces biometric authentication support via `LocalAuthentication.framework`.
This is entirely new — v5.26 had no biometric integration.

### 6.1 Key Functions

| Function | Address | Role |
|----------|---------|------|
| Biometry capability check | `sub_407358` | Calls `canEvaluatePolicy:` + reads `biometryType` |
| Policy evaluation | `sub_407544` | Calls `evaluatePolicy:localizedReason:reply:` |

### 6.2 Implementation Details

```
LAContext import:     0x785028 (GOT slot)
Policy:              LAPolicyDeviceOwnerAuthentication (device passcode fallback)
Result storage:      qword_75D998 (success/failure)
                     qword_75D9A0 (error details)
```

`sub_407358` first checks `canEvaluatePolicy:error:` to determine if biometric
auth is available, then reads the `biometryType` property to distinguish
between Face ID (`LABiometryTypeFaceID = 2`) and Touch ID
(`LABiometryTypeTouchID = 1`).

`sub_407544` performs the actual authentication with
`LAPolicyDeviceOwnerAuthentication`, which allows device passcode as a
fallback if biometrics fail. Results are stored in two global pointers for
later consumption by the event dispatch system.

---

## 7. SSL / Network Layer

### 7.1 Retained Capabilities

The network interception layer is largely unchanged:

- `NSURLSession` delegate hooks (connection, authentication, redirect)
- `WKWebView` navigation delegate interception
- `NSURLConnection` legacy delegate hooks
- 16+ distinct network API hooks confirmed

### 7.2 Removed Components

| Component | v5.26 | v6.26 |
|-----------|-------|-------|
| Mixpanel SDK | Present (analytics telemetry) | **Removed entirely** |
| `backtrace.io` endpoint | Hardcoded string | **Gone** |
| `checkip.amazonaws.com` | Hardcoded string | **Gone** |
| Other hardcoded endpoints | Various | **None found** |

The removal of all hardcoded network endpoints suggests that v6.26 receives
its server configuration dynamically (likely through the encrypted config
blob or at init time from the host app).

---

## 8. Threat Scope / Scoring

### 8.1 Status: Not Found

The threat scoring subsystem documented in `docs/13_threat_scope.md` for v5.26
appears to be **entirely absent** from v6.26. Specifically:

- No string references to `"threat"`, `"scope"`, `"scoring"`, or `"gating_event"`
- No min/max threshold constants
- No scoring accumulator variables
- No gating decision functions

### 8.2 Sole Remnant

The only related artifact is `_gatingPhoneNumberKey`, which pertains to phone
number gating (a different feature) rather than threat scoring.

### 8.3 Possible Explanations

1. **Moved server-side**: Scoring logic now runs on Appdome's backend, with
   only detection events being reported
2. **String obfuscation**: The scoring strings may be encrypted and only
   decrypted at runtime (though no decrypted remnants were found)
3. **Genuinely removed**: Threat scoring may have been deprecated in favor of
   the event-driven detection model (event 82 pattern)

---

## 9. EFS / Key Derivation — Swift Rewrite

The Encrypted File System key derivation subsystem has been substantially
rewritten in Swift.

### 9.1 New Identifiers

| Artifact | v5.26 | v6.26 |
|----------|-------|-------|
| Session class | ObjC-based | `SwiftEfsSession` (Swift class) |
| Init method | Internal | `initAppdomeSecret:` / `AppdomeInitSecret` |

### 9.2 Changed Cryptographic Material

| Material | v5.26 | v6.26 |
|----------|-------|-------|
| RSA public key modulus | Old modulus at old VA | **Different modulus** at `0x70D2CA` |
| PBKDF2 salt | `YUfRbCpTTtNtYxjoMyBcnHsThYwCVJlh` | `ClLMDAwblMZhGFdHsQuNOYDolsnPNLti` at `0x70D2A9` |

Both the RSA key and the derivation salt have been rotated, meaning v5.26
and v6.26 produce incompatible key material. Apps built with v5.26 cannot
share encrypted storage with apps built with v6.26.

### 9.3 Key Derivation Flow

```
RSA PEM parse:      sub_200D04 → stores parsed key in qword_74DDE8
dispatch_once init: sub_200DD4 (ensures single initialization)
Key derivation:     sub_1F7570 (PBKDF2 + RSA encrypt)
  └─ callback:      sub_1FB898 (processes derived key material)
```

---

## 10. Initialization Functions

v6.26 has three `__mod_init_func` entries (up from two in v5.26).

### 10.1 InitFunc_0 — `0x4124`

**Empty NOP stub.** This function does nothing — it exists only to occupy the
first `__mod_init_func` slot. Likely a placeholder or a stripped-out
hardware-crypto probe that existed in v5.26.

### 10.2 InitFunc_1 — `0x47DDC`

The primary initialization function. This is the most important constructor
and orchestrates the entire Appdome SDK startup:

```
Guard:         byte_748280 (prevents re-entry)
Config:        sub_573774 (resolves runtime configuration)
Module init:   5+ sub-initializers, each gated by rulebase feature flags
Bitmask:       dword_775C38 (accumulates which modules were activated)
```

Each sub-initializer is conditionally invoked based on the app's rulebase
configuration. The accumulated bitmask in `dword_775C38` records which
protection modules are active for the current build.

### 10.3 InitFunc_2 — `0x25FA60` (New)

Registers a `dyld` image-added callback:

```
sub_25FA60 → _dyld_register_func_for_add_image(sub_25FDA8)
```

`sub_25FDA8` is called every time a new Mach-O image is loaded into the
process. This is the hook point for monitoring dynamically loaded libraries
(e.g., detecting injection of `FridaGadget.dylib` or `substrate.dylib`).

---

## 11. Summary of Security Posture Changes

### 11.1 Weakened

| Area | Change | Impact |
|------|--------|--------|
| Import encryption | AES-256-CBC → 32-byte XOR | Trivially breakable with known plaintext |
| Export trie | 22 KB → 0 (stripped) | No exported symbols to hook, but also no symbols to analyze |
| Threat scoring | Removed or deeply hidden | Reduced client-side threat assessment |

### 11.2 Strengthened

| Area | Change | Impact |
|------|--------|--------|
| CFF removal | 66K BR instructions → 521 | Paradoxically, code is *cleaner* but also *smaller* — harder to locate functions by pattern |
| Symbol obfuscation | 22 SecKey functions randomized | Static analysis of crypto operations is harder |
| Binary size | -38.7% | Smaller attack surface, fewer gadgets |
| Event-driven detection | Replaces inline kill | Harder to trace detection→response chain |
| Inline SVC removal | All syscalls gone | Eliminated an entire class of signature-based detection |
| Swift rewrite | EFS + hooks in Swift | Swift binaries are harder to reverse than ObjC |
| Biometric auth | New feature | Additional authentication factor |
| dyld image callback | New InitFunc_2 | Monitors runtime library injection |

### 11.3 Architectural Philosophy Shift

v5.26 was a "fortress" design: heavy obfuscation (CFF), strong encryption
(AES-256), and aggressive inline syscalls made static analysis extremely
difficult but created large, distinctive binary patterns.

v6.26 is a "stealth" design: minimal obfuscation, weaker encryption, no
syscalls, and event-driven responses make the binary look more like a
normal application while being significantly harder to *detect* as a
protection SDK. The 38.7% size reduction supports integration into
size-sensitive apps (especially those targeting App Store size limits).

The trade-off is clear: v6.26 sacrifices cryptographic strength for
operational stealth. The import encryption downgrade from AES-256-CBC to
XOR is the most concrete example — it makes the resolver faster and the
binary smaller, but the protection is now trivially reversible.

---

## 12. Quick Reference — Key Addresses (v6.26)

| Item | Address |
|------|---------|
| XOR key (32 bytes) | `0x57C518` |
| Import blob (encrypted) | `0x7807A8` |
| Import index table | `0x780000` |
| Import resolver | `sub_4FFE20` |
| Resolver cache pointer | `qword_7610B8` |
| InitFunc_0 | `0x4124` |
| InitFunc_1 | `0x47DDC` |
| InitFunc_2 | `0x25FA60` |
| dyld image callback | `sub_25FDA8` |
| Event handler table | `unk_745488` |
| Exception port checker | `sub_335128` → `sub_3352CC` |
| SEP primary function | `sub_236E70` |
| Keychain class (obfuscated) | `HhCAThSHRGVlW` |
| LAContext import | `0x785028` |
| Biometry check | `sub_407358` |
| Biometry evaluate | `sub_407544` |
| Biometry result | `qword_75D998` / `qword_75D9A0` |
| RSA key modulus | `0x70D2CA` |
| PBKDF2 salt | `0x70D2A9` |
| RSA PEM parse | `sub_200D04` → `qword_74DDE8` |
| Key derivation | `sub_1F7570` |
| Module bitmask | `dword_775C38` |
| Init guard | `byte_748280` |
| Config resolver | `sub_573774` |
