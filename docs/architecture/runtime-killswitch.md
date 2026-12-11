# Runtime gate and module table — 5.26 (legacy)

> **Legacy (5.26).** In 6.27 there is no single killswitch; the only global gate is the Apple-internal trusted-environment flag `ad_is_trusted_environment` `0x3E8C20` ([environment-6.27](../detections/environment-6.27.md), [boot-and-modules-6.27](boot-and-modules-6.27.md)).
> See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

## Boot Sequence (reversed)

```
__mod_init_func[0]: InitFunc_0 @ 0x46ADC
    └── HW crypto probe (NEON/AES/SHA) → dword_C1E048 bitmask
        Safe, no protection logic.

__mod_init_func[1]: InitFunc_1 @ 0x292328
    └── sub_291DC4(id, 1, 0) × 13 → register protection modules
        Module table: BF0098–BF09B0 (97 entries)
        Module IDs: 2(BASE), 7(NET/SSL), 8(ANTIDEBUG), 9(DYLD),
                    10(EFS), 11(ANTI_FRIDA), 13(THREAT_SCOPE), 14(ENCLAVE)

+[jrYrqXov load] @ 0x22D864
    └── dispatch_once → sub_26C194:
        ├── sub_4012A4()          ← PRE-CHECK (returns 0 or 1)
        │   if (result != 0):
        │       sub_400E24(...)   ← PROTECTION INIT (all modules activated)
        └── JUMPOUT 0x22DB08      ← IMPORT RESOLVER (always runs)
```

## The Killswitch

**`sub_4012A4`** is the gate between import resolver and protection modules.

- If `sub_4012A4() != 0` → `sub_400E24()` runs → all protections active
- If `sub_4012A4() == 0` → `sub_400E24()` skipped → no protections
- Import resolver at `0x22DB08` runs regardless → app functions normally

### Control points

| Function | Role | Effect if it returns early (static reading) |
|---|---|---|
| `sub_4012A4` | pre-check gate | protection init is skipped; the import resolver still runs |
| `sub_400E24` | protection init | no module is activated |
| `sub_291DC4` | module register | `InitFunc_1` runs (its self-keyed AES-CTR trap included) but registers no module |
| `sub_1C49A8` | module activate | per-module: e.g. modules 8, 11, 13 (anti-debug, anti-Frida, Threat Scope) skipped while EFS, SSL and network keep working |

These effects were derived statically and not tested on a device. In 6.27 none of them exists in this
form ([boot-and-modules §6](boot-and-modules-6.27.md#6-corrections-to-the-526-model)).

## Module Table

| ID | Name | Handler | Purpose |
|---|---|---|---|
| 1 | CORE_INIT | var | Core initialization |
| 2 | BASE_PROTECTION | 4 handlers | Base checks (many sub-modules) |
| 3 | MODULE_REG | var | Module registration itself |
| 7 | NETWORK_SSL | var | SSL pinning, network hooks |
| 8 | ANTI_DEBUG | 0x1DA0E4 | sysctl, kill_debugger, exception ports |
| 9 | DYLD_CHECKS | 0x1DA4F8 | dladdr, getenv, dylib counting |
| 10 | EFS_MMAP | var | Encrypted File System |
| 11 | ANTI_FRIDA | 0x1DE314 | Frida detection |
| 13 | THREAT_SCOPE | 0x1E4750 | Dynamic enforcement |
| 14 | ENCLAVE | var | Secure Enclave attestation |

## Key Addresses (v5.26.9654.71427)

| Address | Purpose |
|---|---|
| `0x4012A4` | pre-check gate (0 = skip all protection) |
| `0x400E24` | protection init |
| `0x291DC4` | module register |
| `0x1C49A8` | module activate |
| `0x22DB08` | import resolver (required for the app to run) |
| `0x292328` | InitFunc_1 (constructor, runs before +load) |
| `0x46ADC` | InitFunc_0 (hw-crypto, safe) |

## Why the gate is separable

libloader's 5.26 start-up separates:
1. **import resolution**, required for the app to function (resolves `dlsym` names);
2. **protection modules**, an optional layer.

Both are reached from `+[jrYrqXov load]` sequentially: protection init first, then the import
resolver. `sub_4012A4` decides whether protection init runs; the import resolver at `0x22DB08` is an
unconditional tail call from `sub_26C194` and runs regardless.

## Notes

- The `InitFunc_1` self-keyed AES trap detects patches to `__TEXT`, so the control points above can
  only be observed at run time, not patched.
- `dladdr` checks in ObjC methods can detect injected dylibs.
