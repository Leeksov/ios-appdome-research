# Glossary

Terms as used throughout this repository. Where Appdome's own name differs from ours, both are given.
Function names such as `ad_kill_app` are names assigned during analysis, not symbols from the binary.
Field layouts of the structures named here (container, EFS header, descriptor, registry entries,
fusion blocks, …): [structures](structures.md).

## Builds and notation

| Term | Meaning |
|---|---|
| **libloader** | Appdome's runtime: an arm64 dylib shipped as `Frameworks/libloader.framework/libloader` and loaded by the protected app. |
| **Build** | A libloader version string `major.minor.<build>.<global counter>`, e.g. `6.27.12320.80479`. See [samples](../samples.md). |
| **M / 8 / O** | Column and address prefixes for the three main samples: **M** = Marriott, 6.26.10882.75861; **8** = 8ballpool, 6.27.1.80302; **O** = oxide, 6.27.12320.80479. |
| **Address** | Unslid virtual address in that build's own libloader, written `0x…` with upper-case hex digits. An address is only meaningful together with its build. |
| **Legacy** | Documents describing 5.26.9654 or 6.26.11471 / 6.26.1.75068. They are kept for history; where they conflict with a 6.26.10882 / 6.27 document, the newer one is correct. |
| **Confidence tags** | `emu` confirmed by emulation (Unicorn), `dec` read in decompiled code of a CFF-free build, `xref` attributed by string or cross-reference only, *hyp.* / *hypothesis* = inference not yet confirmed. |

## Obfuscation

| Term | Meaning |
|---|---|
| **CFF** | Control-flow flattening: function bodies are split into blocks selected by a state variable inside a loop. |
| **Dispatcher** | The CFF loop head and the compare tree or jump table that maps a state value to a block. A *dirty* dispatcher also spills or moves registers, which must be replayed when it is bypassed. |
| **Transition** | One `set state; b dispatcher` edge in a flattened function. The unflattener rewrites transitions into direct branches. |
| **Trampoline (CFF)** | Code stub in the `__CFF` segment added by the unflattener: it replays the dispatcher's side effects for one transition and branches to the target block. Unqualified "trampoline" always means this. |
| **Difftest** | Differential emulation of each original and patched function with identical inputs; a patch is kept only if memory writes and return value match. |
| **Import table** | Encrypted list of imported symbol names (XOR-32 in `__ASSETS` since 6.26), resolved with `dlsym` through `__stubs` → resolver → cache. |
| **Import-redirection trampoline** | Always written in full. One of the 65 535 libloader exports `a<hex>` (0x58 bytes each) that a protected main executable's imports are redirected to; it AES-256-CBC-decrypts a name blob and calls `dlsym`. Called "per-callsite thunks" in older notes. |
| **`__DATA` pool** | Region of `__DATA` XOR-encrypted in place (6.27); key = `InitFunc_1` code bytes ⊕ a table. |
| **String / selector decryptor** | The two functions called as `decrypt(dst, src, 0)` that decrypt inline strings and ObjC selector names (AES-256-CTR since 6.26). |
| **Code-bound mode** | Third decryptor argument ≠ 0: the key mixes `SHA1(__TEXT,__text)` with the image fingerprint, so patched code decrypts to garbage. |
| **Image fingerprint** | Hash `0x309B90` (8) over the init-phase registry, `__mod_init_func` and `__ad_fuse_const`. |
| **Hardened wrapper** | libloader's own wrapper for a libc / syscall function that resolves the `libsystem_kernel` stub and checks its second instruction is `svc #0x80`. |
| **Fake section name** | A section with an ObjC-like name (`__objc_varlist`, `__objc_ctorinfo`, …) that holds unrelated data. |

## Configuration

| Term | Meaning |
|---|---|
| **Fuse / fusing** | Appdome's build step that injects libloader into an app and writes per-app configuration. |
| **Fused config** | The encrypted configuration files in `<App>.app/j1O1pP4cpnaLPxs2xoSf/` (container magic `0x10FF1CE1`, AES-256-CTR, scrambled BSON). Older notes and Appdome strings call it the *rulebase*; in this repository *rulebase* is reserved for the EFS and network-hook rule lists. See [fused-config](features/fused-config.md). |
| **Fusion block** | A tagged block in libloader's `__DATA` patched at fuse time: `bs`, `at`, `dp`, `li`. |
| **`bs` / `at` bits** | Feature flag words in the `bs` and `at` fusion blocks; bit meanings in [boot-and-modules §3](architecture/boot-and-modules-6.27.md#3-config-and-state) and [integrity §1](detections/integrity-6.27.md#1-main-executable-checks-component-10-anti-tamper). |
| **Key type** | Selector passed to the key manager `ad_get_key_by_type` (types 0–9, 16, 21). Type 1 = `SHA256(bundleId ‖ "whitelist")`, type 8 = MD5 over main-executable and libloader code. See [crypto-keys §3](features/crypto-keys-6.27.md#3-key-manager). |
| **Decoy entry** | A fused-config element with a random name and value that no getter reads. |
| **Protected image** | The main executable named by the fused 257-byte XOR string (e.g. `pool`, `OXIDE`, `Marriott`); target of the `__TEXT` hash. |

## Runtime structure

| Term | Meaning |
|---|---|
| **Init phase** | One of 17 initialisation stages run by the scheduler at start-up. The 5.26 notes called these "module IDs". |
| **Init-phase registry** | Table of 24-byte self-relative `{handler, phase, slot}` entries (143 in 8, 175 in O, 202 in M). |
| **Component** | Functional unit identified by a thread-local "module ID" (1..51) set around each handler, e.g. component 10 = anti-tamper. |
| **Feature module** | A configurable feature with its own fused document, e.g. LAZIZ, EVENTS_SCORE, MOBILEBOT_DEFENSE. |
| **Task / test** | A detector run by the scheduler after init. 6.27 calls them tasks (registered through hub topics or `__adsectests`); 6.26 registers cleartext-named *tests* (`JailbreakCheckTest`, …). |
| **Trigger table** | Fused file that gives each task a recurrence, first-run delay and optional UI triggers. See [modules-and-scheduling §3](features/modules-and-scheduling.md#3-security-check-trigger-tables). |
| **Event hub** | Static table of `{topic, handler}` entries dispatched by `ad_notify_observers` (`0x2F5CE8` in 8). A *hub topic* is the numeric code (e.g. 40 = start tasks, 136 = event processed). |

## Events and reactions

| Term | Meaning |
|---|---|
| **Event ID** | `<family>_<sub-ID>`. 6.26: 32 + 32 hex digits; 6.27: truncated to 16 + 15 hex digits. Some events use the family alone. |
| **Event family** | The first part of the event ID; identifies the threat category (e.g. `68e8d8774d68dcb4` *JailbrokenDevice*). |
| **Sub-ID** | The second part; identifies the individual check or reason. |
| **External ID** | The readable name a descriptor assigns to a family (e.g. *JailbreakBypassDetected*). |
| **Event descriptor** | Per-family entry in a fused descriptor file: message, flags (`enforce`, `quitAfterMessage`, `showTheMessage`, `sendAnalytics`, `dispatchAppNotification`), score, … |
| **Reaction** | What a descriptor makes libloader do: `E` enforce, `Q` quit after message, `S` show alert, `A` send analytics, `N` notify the host app. |
| **Internal-error family** | `792e6e77d89a8f2b`: libloader's own failures (guard thread, task overdue, handle mismatch); always fatal. |
| **Kill path** | `ad_kill_app`: `syslog(LOG_INFO, "mka")` + `exit(-1)` through a hardened wrapper. |
| **Trusted environment** | Apple-internal device state detected by `0x3E4084` (8); when set, all kills are suppressed. |

## Features

| Term | Meaning |
|---|---|
| **EFS** | Encrypted File System: transparent per-file AES-256-CTR encryption of app files selected by the EFS rulebase (file magic `0xB16B00B5`). |
| **EUD** | Encrypted NSUserDefaults (6.26 Marriott only). |
| **MBD** | Mobile Bot Defense: RSA-encrypted request headers added to the app's traffic to a configured backend. |
| **LAZIZ** | Appdome feature module that scrambles parts of the main executable at fuse time and restores them at run time. |
| **EVENTS_SCORE** | Feature module that sums per-family threat weights into a reported score. |
| **Threat Scope** | Appdome's server-side analytics / enforcement (5.26 terminology). |
