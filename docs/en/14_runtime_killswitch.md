# Appdome Runtime Killswitch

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
- If `sub_4012A4() == 0` → `sub_400E24()` SKIPPED → no protections
- Import resolver at `0x22DB08` runs REGARDLESS → app functions normally

### Runtime Stub Options

**Option 1: Hook `sub_4012A4` to return 0**
```objc
// In dylib constructor (priority > +load):
MSHookFunction((void*)slide + 0x4012A4, (void*)stub_return_0, NULL);

void* stub_return_0(void* a1) { return 0; }
```
Result: all protection modules never initialize. Import resolver works.
App runs with zero Appdome protection.

**Option 2: Hook `sub_400E24` to NOP**
```objc
MSHookFunction((void*)slide + 0x400E24, (void*)stub_nop, NULL);

void stub_nop() { return; }
```
Result: same effect — protection init becomes NOP.

**Option 3: Hook `sub_291DC4` (module_register) to NOP**
```objc
MSHookFunction((void*)slide + 0x291DC4, (void*)stub_nop, NULL);
```
Result: InitFunc_1 runs but registers zero modules. Even more surgical —
InitFunc_1's self-keyed AES-CTR trap still runs (integrity check passes)
but no modules are activated.

**Option 4: Selective module disable via `sub_1C49A8`**
```objc
// Only disable specific modules:
void* orig_activate;
void hooked_activate(int64_t a1, int64_t module_entry, ...) {
    int mod_id = *(int*)(module_entry + 8);
    // Skip anti-debug, anti-frida, threat scope
    if (mod_id == 8 || mod_id == 11 || mod_id == 13) return;
    orig_activate(a1, module_entry, ...);
}
MSHookFunction((void*)slide + 0x1C49A8, hooked_activate, &orig_activate);
```
Result: EFS, SSL, network still work. Only security checks disabled.

## Module Table

| ID | Name | Handler | Purpose |
|----|------|---------|---------|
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
|---------|---------|
| `0x4012A4` | Pre-check gate (return 0 = skip all protection) |
| `0x400E24` | Protection init (NOP = disable all) |
| `0x291DC4` | Module register (NOP = no modules) |
| `0x1C49A8` | Module activate (hook = selective disable) |
| `0x22DB08` | Import resolver (MUST NOT touch) |
| `0x292328` | InitFunc_1 (constructor, runs before +load) |
| `0x46ADC` | InitFunc_0 (hw-crypto, safe) |

## Why This Works

Appdome's architecture separates:
1. **Import resolution** — required for app to function (resolves dlsym names)
2. **Protection modules** — optional security layer

These are connected through `+[jrYrqXov load]` but called SEQUENTIALLY:
protection init first, then import resolver. The gate function `sub_4012A4`
controls whether protection init runs.

The import resolver at `0x22DB08` is a JUMPOUT (unconditional tail call)
from `sub_26C194` — it executes regardless of the protection init result.

## Caveats

- Binary integrity check (InitFunc_1 self-keyed AES) will detect __TEXT patches.
  Use RUNTIME hooks only (MSHookFunction / substrate / fishhook).
- dladdr check in ObjC methods may detect injected dylibs.
  Combine with dladdr hook from AppdomeHide tweak.
- The simplest approach: hook `sub_4012A4` → return 0.
  One hook, entire Appdome disabled, app works.
