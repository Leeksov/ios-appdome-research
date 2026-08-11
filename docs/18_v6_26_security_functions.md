# Appdome libloader v6.26 — Security Function Map

Complete mapping of security-related functions: SecKey/Secure Enclave, biometric authentication, anti-debug mechanisms, and event-driven response system.

## 1. SecKey / Secure Enclave

| Stub | Idx | API | Primary Caller | Purpose | Bypass |
|------|-----|-----|---------------|---------|--------|
| `0x572CD0` | 55 | `SecKeyCreateRandomKey` | `0x48DF74` | SEP key pair generation | NOP call at 0x48DF74 |
| `0x572D0C` | 60 | `SecKeyCreateSignature` | `sub_22F168` | Signs integrity tokens | Patch to return pre-crafted sig |
| `0x572D24` | 62 | `SecKeyCopyExternalRepresentation` | 20+ key export fns | Exports public key bytes | Central: `sub_4D791C` |
| `0x572D30` | 63 | `SecKeyCreateDecryptedData` | `0x1E0CF8`, `sub_4C3D98` | RSA decrypt + swizzle detection proxy | NOP forwarding check at 0x1E0CF8 |
| `0x572D48` | 65 | `SecKeyVerifySignature` | `sub_2764A0` | Verifies integrity signatures | Patch branch at 0x276504 |
| `0x572DC0` | 75 | `SecItemCopyMatching` | `sub_236E70` (8.7KB) | Keychain key lookup | Patch return or hook |

## 2. Biometric Auth (LAContext)

| Address | Function | Purpose | Bypass |
|---------|----------|---------|--------|
| `0x407544` | Availability check | `canEvaluatePolicy:error:` (policy 2) | Force return `unk_7446DE` at 0x4075F0 |
| `0x407358` | Evaluation | `evaluatePolicy:localizedReason:reply:` → jump table `off_6F39E0` | Patch CFF branch at 0x40744C to force success |
| `0x407CD4` | Orchestrator | Calls both, stores in `qword_75D998`/`qword_75D9A0` | Patch globals post-init |

## 3. Anti-Debug

| Stub | Idx | API | Callers | Method | Bypass |
|------|-----|-----|---------|--------|--------|
| `0x573C84` | 390 | `ptrace` | `sub_23C7B0`, 5× `start` methods | **Lifecycle-driven**: registered on UIApplication notifications (launch, foreground, background) | NOP stub (patch to RET) |
| `0x573FF0` | 463 | `select` (fd monitor) | `sub_240D60` | Fd-based pipe relay / debugger socket detection | NOP call at 0x240FAC |
| `0x574008` | 465 | `task_get_exception_ports` | `sub_183BE4` (CC=90), 50+ callers | Mach exception port check, currently NOP'd (`nullsub_20`) | Lazy bind at `0x6C5918` → nullsub |

### Anti-Debug Architecture

```
UIApplication lifecycle events
    ├── DidFinishLaunching → ptrace(PT_DENY_ATTACH)
    ├── WillEnterForeground → ptrace(PT_DENY_ATTACH)
    └── DidEnterBackground → ptrace(PT_DENY_ATTACH)

Exception port checks:
    sub_182B94 (dispatcher, returns 0/1/2 = detection mode)
    └── sub_183BE4 (primary engine, 4232 bytes, CC=90)
        ├── Environment variable checks
        ├── Exception port iteration
        └── Integrity verification chain
```

## 4. Event-Driven Response System

| Address | Component | Role |
|---------|-----------|------|
| `0x2C08F0` | `+[hhonzLezpwqrHkOGeNEeW sharedInstance]` | Singleton response manager |
| `0x2C09D4` | `-[... init]` | Initializes ptrace + registers observer |
| `0x2C0B0C` | `-[... OpRozSxFDefHKlFm:]` (3680B, CC=65) | **Response dispatcher**: extracts event type, reads response data (up to 1025 bytes), dispatches to `sub_2B8D88` |
| `0x23C7B0` | `sub_23C7B0` | Registers ptrace on 3 lifecycle notifications |

### Response Flow

```
Detection event → NSNotification → OpRozSxFDefHKlFm: dispatcher
    → sub_2B8D88 (response action)
    → Returns 0 (no action) or 2 (response triggered)
```

**Primary bypass**: Patch `OpRozSxFDefHKlFm:` at `0x2C0B0C` to always return 0.

5 classes implement `onResponseInit:` protocol — handler registrations in ObjC method tables at:
`0x6FC370`, `0x7036E8`, `0x703DF8`, `0x704600`, `0x704B18`

## 5. Key Global Variables

| Address | Variable | Role |
|---------|----------|------|
| `0x75D998` | `qword_75D998` | Biometric availability result |
| `0x75D9A0` | `qword_75D9A0` | Biometric evaluation result |
| `0x70DAEE` | `qword_70DAEE` | Feature flags (bit 22 = anti-debug mode) |
| `0x74C1EB` | `byte_74C1EB` | Exception port check enable flag |
| `0x758050` | `qword_758050` | Cached signing key reference |
| `0x6C5918` | `off_6C5918` | Lazy bind for task_get_exception_ports (→ nullsub_20) |

## 6. Key Differences from v5.26

| Mechanism | v5.26 | v6.26 |
|-----------|-------|-------|
| sysctl P_TRACED | Inline SVC, key poisoning | **Removed** |
| ptrace | Present but simple | **Lifecycle-driven** (3 notifications) |
| kill_debugger | Embedded in AES-CTR | **Event dispatch** via NSNotification |
| Exception ports | task_get_exception_ports direct | **NOP'd at binary level** (nullsub_20) |
| SecKey names | Direct imports | Direct imports (NOT obfuscated despite earlier report) |
| Biometric | Not present | **NEW**: LAContext Face ID/Touch ID |
| Response system | Direct action | **ObjC protocol-based** (`onResponseInit:`) |
