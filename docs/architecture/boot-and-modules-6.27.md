# Boot sequence, init-phase registry and components — 6.27

Addresses are 6.27.1.80302 (8ballpool, deflattened IDB) unless noted; spot checks on 6.27.12320
(oxide) and 6.26.10882 (Marriott). The 5.26 model is in [overview-v5.26](overview-v5.26.md) and
[runtime-killswitch](runtime-killswitch.md); several of its assumptions are corrected in §6.

## Summary

1. Three independent one-shot entry points: `+[CrWIUKLd load]` (data-pool decryption + the
   encrypted-NSString class), `InitFunc_1` → `ad_init_main_once` (eager binds, `objc_getClass`
   remap, phased init scheduler) and `-[UIApplication initAppdomeSecret:]` (app-supplied secret →
   external / offline encryption key).
2. The 5.26 "module table" is an **init-phase registry**: 143 × 24-byte entries, phases 1..17. The real
   component identity is a TLS "module ID" (1..51) set around every handler.
3. Configuration is **not** read from `Info.plist`: four fusion-patched tagged blocks in `__DATA`
   plus the encrypted fused-config files ([fused-config](../features/fused-config.md)).
4. Every string layer is AES-256-CTR keyed by `InitFunc_1`'s first 32 code bytes
   ([crypto-keys](../features/crypto-keys-6.27.md)).
5. There is no single killswitch. Protections are spread over ~50 registry entries in ~20 components;
   hooking the scheduler breaks phase 2 (mutex creation) and crashes instead of disabling features.

## 1. Boot sequence

```mermaid
sequenceDiagram
    autonumber
    participant D as dyld
    participant L as CrWIUKLd (+load)
    participant I as InitFunc_1
    participant S as Scheduler
    participant W as Worker thread
    participant A as UIApplication
    D->>L: +[CrWIUKLd load] 0x2F0BA0 (before __mod_init_func)
    L->>L: pthread_once: ad_early_init_once 0x2C3BD4, ad_decrypt_data_pool 0x45425C
    L->>L: dispatch_once: class_addMethod x3, CFStrings now decrypt lazily
    D->>D: __mod_init_func[0] OPENSSL_cpuid_setup 0x164B68
    D->>I: __mod_init_func[1] InitFunc_1 0x2EF1F0
    I->>I: pthread_once: ad_init_main_once 0x2EF4B0 (steps 1-6 below)
    I->>S: ad_sched_create 0x2E8B44, run phases 1-12 synchronously
    S->>W: start worker 0x2E8CA0 (before phase 6)
    S->>S: after phase 11: detached thread 0x2EB024 runs phase 17
    S->>W: phases 13 and 14
    A-->>S: DidFinishLaunching: 0x31AA50 runs phases 15 and 16 once
    A->>L: initAppdomeSecret: 0x2CE920, then 0x326304, 0x325600
```

Details (addresses for 6.27.1.80302):

* `+[CrWIUKLd load]` → `pthread_once(0x6720D0, ad_early_init_once)`; the pool is decrypted only if
  `sub_454540() == 1` (a constant). Its tail `0x2F0D30` → `dispatch_once(0x6A9698, block 0x6654D8 →
  0x2F0E04)` AES-CTR-decrypts the selector names `length`, `characterAtIndex:`,
  `getCharacters:range:` and adds them to the class (`0x2F30BC` / `0x2F30D8` / `0x2F330C`); from then on
  all 131 `__cfstring` literals (`isa = CrWIUKLd`, flags `0x7C8`) decrypt on first use (§5).
* `InitFunc_1` is 0x20 bytes; its bytes are the string key. `ad_init_main_once` (`pthread_once(0x672D88)`):
  1. `ad_early_bind_libsystem` `0x471758`: plaintext table `0x683000`, `libSystem.B.dylib`, 10 symbols
     (`calloc free lstat mach_vm_region malloc realloc strcmp task_threads thread_get_state vsnprintf`)
     → `dlopen` / `dlsym` → `__got` / `__data`; `"objc_getClass"` → `ad_objc_getClass_remap`
     `0x377100` unless `li` bit 0 is set;
  2. `ad_patch_objc_getClass_slots` `0x37737C` (table `0x677000`; skipped if `at` bit `0x80000`);
  3. `dword_672D80 = getpagesize()`;
  4. `ad_shared_pool_init` `0x2F4BE4` (process-shared mutex; `bs` bit 38);
  5. validate that every phase ID is in 1..17, else wipe the own stack (`0x301B04`) → crash;
  6. `ad_sched_create` `0x2E8B44`: 18 × 64-byte phase slots, mutex / condition, pool (5, 5);
  7. phases 1..12 synchronously, 13 and 14 on the worker.
* Phase 9 handler `0x31A224` (component 1) observes `UIApplicationDidFinishLaunchingNotification` →
  `0x31AA50`, `WillEnterForeground` → `0x31AAFC` (`byte_6B0004 = 0`) and `DidEnterBackground` →
  `0x31AB14` (`= 1`). Phase 11 handlers `0x361378` (component 9) and `0x440EE0` (component 33) observe
  `DidBecomeActive`.
* `-[UIApplication(AppdomeInitSecret) initAppdomeSecret:]` reads `external_encryption_key_base64` and
  `external_encryption_key_offline_{base64,folder,timeout,timestamp}`.

6.26.10882 has the same shape but its last init function is `InitFunc_2` (`0x1E188C`). In oxide
`InitFunc_1` is `0x350CE8`.

Threads started during init (8): scheduler worker `0x2E8CA0`; phase-11 `0x2EB024`; phase 6: comp 1
`0x2FB954` (`mach_vm_region`/`vm_protect` monitor), comp 16 `0x3A4F74` (counter-frequency check),
comp 31 `0x42EA10`, comp 33 `0x440228`, comp 45 `0x4729D0`, comp 50 `0x489760`; phase 7 comp 1
`0x31BFA8` (Mach exception server, only if enabled); phase 10 comp 5 `0x3536F4`; phase 13 comp 1
`0x2E3598` (guard thread). Per-component `pthread_create` wrappers (`0x4979E4`…) and trampoline
`0x3B702C` propagate the TLS component ID.

Phase 7 also runs the **binding engine** that patches the main executable's GOT
(`ad_rebind_lazy_bindings` `0x3913C4`, header cache `0x390688`); see [app-side](app-side.md#2-import-redirection).

## 2. Registry and scheduler

Layout: see [structures.md#init-registry-entry](../structures.md#init-registry-entry), [structures.md#adsectests-entry](../structures.md#adsectests-entry).

* Entry `{int64 rel_handler; int64 rel_phase; int64 rel_slot}`, self-relative, in the fake section
  `__DATA,__objc_varlist` `0x6A0C60..0x6A19C8` (section size `0xD68` = 143 × 24; `__objc_typelist` is a
  different section, `0x685190`, `0x1BACF` bytes). Other builds: oxide `__DATA,__objc_ctorrefs`
  `0xF4C850` (`0x1068` = 175 × 24), Marriott `__DATA,__objc_ctorrefs` `0xD6698C` (`0x12F0` = 202 × 24).
* Phase histogram (8): ph1 1, ph2 94 (global mutexes/maps), ph3 1, ph4 1, ph6 6, ph7 4, ph8 2, ph9 4,
  ph10 5, ph11 5, ph13 13, ph14 4, ph15 1, ph16 2. Phases 12 and 17 are empty here but used by Marriott.
* `ad_sched_phase_ctx` `0x2E8C88`, `ad_sched_enqueue` `0x2EA078`, `ad_sched_run_phase` `0x2E92AC`
  (barrier `dword_6A9444 -= id`; at 0 `byte_6A9440 = 1` "all init done"), mark-ready `0x2E9E98`,
  `ad_init_entry_invoke` `0x2EE518` (phases ≥ 7 emit `"I"`/`"O"` traces), deferred `0x2EEC84`/`0x2EEE2C`.
  Async mask `0x16000` (phases 13, 14, 16).
* Handler wrapper: `old = ad_tls_get_module_id()` (`0x2DAED4`); `ad_tls_set_module_id(dword_6720E0[N-1])`
  (`0x2DAE5C`); body; restore. Zero entries in the ID table (components 7, 14, 17, 25, 26, 29, 32,
  35–39, 42, 44, 46, 47) are components not linked into this build (per-app feature stripping, *hyp.*).

After init, detectors are run by a second mechanism: **tasks** started from the event hub (hub topic 40
start / 80 stop in 8ballpool; trigger table file `0ccd86f2…` with two parameters per task) or, in
oxide, from the `__TEXT,__adsectests` registry: 31 × 24-byte self-relative `{start, stop, descriptor}`
entries (`0xE87A90`). Marriott 6.26 registers 24 **cleartext-named tests** through
`ad_test_register` (`0xA1E044`), e.g. `JailbreakCheckTest`, `AntiFrida`, `AssetsVerify`
([6.26 map](../versions/6.26.md#tests)).

| `__adsectests` slot (oxide) | Task | Slot | Task |
|---|---|---|---|
| 0 | `0x405C04` active anti-debug | 16 | `0x4BF518` hook-framework scanner |
| 1 | `0x408BBC` exit survival | 17 | `0x4EE02C` RootHide |
| 2 | `0x42CC30` dylib LCs | 18 | `0x54942C` fingerprint manipulation |
| 3 | `0x436D5C` get-task-allow | 19 | `0x5AEFC4` SSH |
| 4 | `0x447778` Frida | 20 | `0x5B077C` RWX + bypass modules |
| 5 | `0x44B9AC` `:frida:rpc` | 21 | `0x5B1F30` jbserver + jbroot |
| 6 | `0x452B5C` Frida attach | 22 | `0x5B36E4` JB history |
| 7 | `0x458584` injected threads | 23 | `0x5B4EC8` bypass files |
| 8 | `0x459D68` anti-dump | 24 | `0x5B8EF8` `cy:` |
| 9–11 | `0x4662F8`, `0x467AD8`, `0x47847C` swizzle | 25 | `0x5C4D90` root check |
| 12 | `0x483228` post-fuse integrity | 26 | `0xB8975C` MBD map |
| 13 | `0x4AC6CC` port sweep | 27 | `0xB95834` signature / OS |
| 14 | `0x4AE950` BRK scan | 28 | `0xB9D6B0` empty stub (trigger key absent → never runs) |
| 15 | `0x4B6888` Corellium | 29 / 30 | empty / `0xBB8544` `TASK_EXTMOD_INFO` |

## 3. Config and state

Layout: see [structures.md#fusion-blocks](../structures.md#fusion-blocks), [structures.md#ad-fuse-const](../structures.md#ad-fuse-const).

**Fusion blocks** in `__DATA`, format `tag[2] | 13 71 11 e9 49 0c 3e 5f | u32 len | payload`, patched
at fuse time:

| Tag | Address | Payload | Consumers |
|---|---|---|---|
| `bs` | `0x672DB8` | `qword_672DC6` = `0x0001C00008010000` (oxide `0x8010000`, Marriott `0x000E001010020000`) | 2 079 sites |
| `at` | `0x681028` | `dword_681036` = `0x240000` | anti-tamper (component 10), bit map in [integrity §1](../detections/integrity-6.27.md#1-main-executable-checks-component-10-anti-tamper): `0x4` skip `__secstring` decrypt `0x368A94`, `0x40000` skip `__objc_methdefs` decrypt `0x3635F8`, `0x80000` skip `objc_getClass` GOT remap `0x37737C`, `0x100000` skip `__text` checksum `0x372530`, `0x200000` run selrefs check `0x3654E0` (oxide same; Marriott `0x30240000`) |
| `dp` | `0x681170` | `byte_68117E` = 0 (all three apps) | bit 0 read once: 8 `0x3B2910` (keychain / persistence), oxide `0x4A7B6C`; it bypasses a `ctx+0xE18` flag (meaning unresolved) |
| `li` | `0x682000` | `byte_68200E` = 0 (all three apps) | `0x471758` (bit 0 = do not remap `objc_getClass`; sites 8 `0x471910`, oxide `0xB5F188`, Marriott `0x9CCFB0`) |

Marriott 6.26 already has `bs`/`at` (replacing the older `__adcfgvars`).

Known `bs` bits: 22 string-cache mode (933 uses, `0x2F09D4`); 42 `ad_log` enabled (737+); 59 crypto
backend switch in the decryptor helpers (*hyp.*); 41/40 scheduler force-sync / worker variant; 38 shared
pool off; 37 log via `NFLogvFormatted` (`0x2DE18C`); 18 log chunking `"T:%05zu"` (`0x2E8218`); 5/4
log-key init (`0x2EEFE4`); 15 (`0x8000`) Mach exception server; 1 external encryption key
(`0x323350` gates `0x326314` → `0x323374`). Set but unresolved: 16, 27, 46–48.
The layout differs per build: oxide matches 8ballpool for the string cache (22) and log (40) bits, while
Marriott's busiest bits are 23 and 44. EFS / EUD bits (oxide / Marriott masks): `0x2` external key
enabled, `0x10` / `0x20` key type 5 for new files, `0x2000` / `0x4000` no per-file salt, Marriott
`0x800000` sandbox upgrade walker; bit 29 selects the type-16 key in the `__objc_methdefs` decryptor
([encrypted-storage](../features/encrypted-storage.md#4-keys)).

**`__ad_fuse_const`** (8 `__TEXT` `0x5F89C0`, section size `0x25`; the next section starts at `0x5F89E8`,
so the extra 3 bytes are alignment padding, not part of the section): `A5` followed by 36 zero bytes.
Read by the JB-bypass checks (+0x21 file paths `0x458304`/fn `0x4581A0`, +0x22 module paths
`0x459030`/fn `0x458E84`, +0x23 RWX pages `0x45AF34`/fn `0x45AEFC`) and the root-check queue setup
(+0x24: `0x467094` in `0x466EE4`). The oxide copy is 0x18F0 bytes with UUID strings at +0x21 and
+0x61, so these bytes may be heads of "is fused" strings *(hypothesis)*. The whole block is hashed into
the image fingerprint `0x309B90` ([integrity §3](../detections/integrity-6.27.md#3-silent-code-binding)).

**`__adi`** (`0x5F8A26`, 0x374 bytes): magic `"Aesq"`, entropy ≈ 7.8, present in 6.26 and both 6.27
builds. No code or string references it; every key available (per-app type 1/8, fixed types 2/4/6/7,
`InitFunc_1` key, Unity key, their SHA-256, ECB/CBC/CTR variants) fails to decrypt it. Because its bytes
lie in the ranges hashed for the type-8 key and the `__text` checks, it acts as per-build key material
*(hypothesis)*.

`Info.plist` is read only for app facts: phase 9 `0x2DD324`, app-extension check `0x31A3EC`,
`MinimumOSVersion`, `CFBundleVersion`.

Globals: `0x6A9440`/`0x6A9444` init-done / barrier; `0x6A9448`..`0x6A9468` scheduler mutex, cond,
phase array, pool, worker; `0x6A9690` CFString cache association key; `0x6B0003` DidFinishLaunching
done; `0x6B0004` in background; `0x6CB548` real `objc_getClass`; `0x6B2418` class-name remap map.

## 4. Component map

Grouped by role (component IDs in parentheses; *hyp.* where the role is inferred from strings):

```mermaid
flowchart LR
    CFG[("Fused config and fusion blocks")]
    subgraph CORE["Core"]
        C1["core (1): strings, logging, scheduler, EFS key, exception server"]
        C15["syscall and binding hooks (15)"]
        C16["fusion info (16)"]
        C5["persistency (5)"]
    end
    subgraph DET["Detectors"]
        C10["anti-tamper (10)"]
        C11["anti-debug (11)"]
        C13["swizzle detection (13)"]
        C20["hook frameworks (20-23)"]
        C26["RootHide (26)"]
        C40["JB history and root check (40, 41)"]
        C45["min-OS and signature (45)"]
        C27["spoofing and fingerprint (27, 28, 31)"]
    end
    subgraph REACT["Policy and reporting"]
        C33["threat policy (33)"]
        C30["event metadata (30)"]
        C8["threat alert UI (8)"]
        C2["analytics (2)"]
    end
    CFG --> CORE
    CFG --> DET
    CORE --> DET
    DET -- "ad_report_threat_event" --> C33
    C30 --> C33
    C33 --> C8
    C33 --> C2
    C33 --> K["ad_kill_app"]
```

| ID | Role |
|---|---|
| 1 | core: strings, logging, scheduler, ObjC forwarding, EFS external key, exception server |
| 2 | analytics (`analytics.appdome.com`, `Threat Event`) |
| 4 | crash / whitelist (SHA-256) |
| 5 | persistency |
| 6 | identifiers / location |
| 8 | threat alert UI |
| 9 | dev events |
| 10 | anti-tamper (`selrefs_checksums`, `AppChecksumError`, dylib add/remove) |
| 11 | anti-debug |
| 13 | swizzle detection |
| 15 | syscall / binding hooks (`BindingUIApplicationMainLazyData`, `___open`, …) |
| 16 | fusion info (`fusedAppToken`, `engine_version`) |
| 18 | CA-certs |
| 19 | ObjC class inventory |
| 20–23 | hook-framework detection (Dobby, Substrate, ElleKit, Frida-Gum, shared cache) |
| 26 | RootHide |
| 27–28 | spoofing (`trueDeviceLanguage`, …) |
| 30 | event metadata |
| 31 | device fingerprint / ID |
| 33 | threat policy (`messagePolicy`, `conditionalExit`, `threatEventsScore`, `invalidateSecret`) |
| 34 | launch tracking |
| 40 | JB-bypass history |
| 41 | JB root check |
| 43 | build / installation ID |
| 45 | min-OS / signature integrity |
| 51 | UI enforcement hooks (`UIView hitTest:`, `beginAppearanceTransition:`) |

Which optional modules are present depends on the app: 8ballpool lacks Frida, active anti-debug,
injection, post-fuse integrity, network hooks and scoring; oxide and Marriott have them
([detection matrix §7](../detections/detection-matrix.md#7-presence-summary)).

## 5. Encrypted CFStrings

All `__cfstring` literals have `isa = CrWIUKLd` (an `NSString` subclass) and flags `0x7C8`. The class
gets `length`, `characterAtIndex:` and `getCharacters:range:` at `+load`; the first call decrypts the
literal with the same AES-CTR key and caches it (association key `0x6A9690`). 131 literals in 8ballpool,
370 in oxide, 509 in Marriott (6.26 already used this scheme).

## 6. Corrections to the 5.26 model

* `+load` runs **before** `InitFunc_1` (the 5.26 doc had it reversed).
* "Module IDs" are init phases; the old `module_register`/`activate` correspond to `ad_sched_enqueue` /
  `ad_sched_run_phase`.
* No single gate: the old 5.26 gate position is `sub_454540` (constant 1, only gates the pool decrypt).
  The closest thing to a global switch is the trusted-environment flag
  ([environment §1](../detections/environment-6.27.md#1-trusted-apple-internal-environment--the-kill-gate-e1)).
* `__adcfgvars` → tagged fusion blocks + `__ad_fuse_const`.
* Two `__mod_init_func` entries in 6.27 (no `InitFunc_2`).
* Threat Scope was not removed: components 2 and 33.

## 7. Open questions

1. Consumer of `__adi`. 2. `bs` bits 16, 27, 46–48; exact effect of bits 40/41. 3. Fuse bytes: booleans
or string heads? 4. What `0x325600` does with the app secret. 5. Why phases 12/17 are empty in 8ballpool.
