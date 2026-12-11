# Config-driven modules and test scheduling — 6.26.10882 / 6.27.1 / 6.27.12320

Addresses: oxide 6.27.12320 unless marked; `[…]` = Marriott 6.26.10882; `8` = 8ballpool 6.27.1.
Static analysis (idalib on the CFF-free builds) plus the decoded fused configs
([fused-config](fused-config.md)). The init-phase registry and the task list are in
[boot & modules](../architecture/boot-and-modules-6.27.md).

## 1. LAZIZ — protection of the app binary (Marriott, oxide)

LAZIZ is the module that scrambles / encrypts parts of the **main executable** at fuse time and undoes
it at run time. 8ballpool does not use it (its single redirected import comes from
`BindingUIApplicationMainLazyData`, [app-side](../architecture/app-side.md)).

Reader `[0x53185C]`: nine booleans (default false) → globals `[0xDA2318–0xDA2321]`:
`scramble_text_section`, `encrypt_app_strings`, `encrypt_app_const_data`, `strip_app_exe`,
`strip_app_exe_exports`, `scramble_text_section_3rd`, `laziz_no_app_checksum_key`,
`scramble_non_lazy_imports`, `scramble_lazy_imports`.

| App | Flags set |
|---|---|
| Marriott | `scramble_text_section`, `encrypt_app_strings`, `encrypt_app_const_data`, `scramble_non_lazy_imports` |
| Oxide | `scramble_text_section`, `scramble_non_lazy_imports` (read at fuse time only, see below) |

Effects (Marriott):

| Flag | Run-time code | Effect |
|---|---|---|
| `scramble_non_lazy_imports` | `[0x532588]` | rebinds the main executable's GOT from `AppNonLazyBindingInfo` (4 308 records) |
| `scramble_lazy_imports` | `[0x53F848]` | same from `AppLazyBindingInfo` (file absent) |
| `encrypt_app_strings` | `[0x519EE0]` → `[0x519944]` | hooks `+[OCSwiftSecString alloc/allocWithZone:]` → class `tPibPRplqWl`; the class is absent in all three apps → no-op |
| `laziz_no_app_checksum_key` | `-[tPibPRplqWl characterAtIndex:]` `[0x51872C]` | the string key is a hash of main + libloader (`[0x519F88]`); the flag drops the main executable from it |
| `scramble_text_section_3rd` | `[0x524274]` | walks `/Frameworks/` + libloader (purpose *hyp.*) |
| `strip_app_exe_exports` | `[0x530B5C]` | export / GOT restore (`[0x524240]` → `[0x530B5C]`; oxide `0xB4F0C4`) from JSON `laziz_exports(_arm64)` / `got_restore_data(_arm64)` (name → offset + slide); files absent → inactive |

Oxide contains none of the LAZIZ flag strings and never reads the LAZIZ file; the flags only matter at
fuse time. It still has import rebinding (`scramble_non_lazy_imports_new_format`), the exports / GOT
path, and a missing file `63f09f4e-…` that would be decrypted with the `InitFunc_1` key at `0xB5A048`
(*hyp.*: the app's `__const` or third-party text). LAZIZ raises no events. Confidence: high for the keys,
medium for `_3rd` and `63f09f4e`.

## 2. EVENTS_SCORE

Layout: see [structures.md#event-descriptor](../structures.md#event-descriptor).

Present in oxide and Marriott. 8ballpool parses `messagePolicy.threatEventsScore` in its descriptor
parser (`8 0x444B24`) but has no engine. Re-implementation:
`adtool events` ([tools/appdome/README.md](../../tools/appdome/README.md)).

* **Config** `0x570840` `[0x4BC418]`, cached by `0x5707A4` `[0x4BC328]`: `dynamic_event_lifespan` = 60 s,
  `events_min_score` = 0, `events_max_score` = `0x7FFFFFFF`. The shipped files (oxide `eb0e2313…`,
  Marriott `24f692ed…`) contain only decoy keys, so the defaults apply.
* **Per-event weight**: `messagePolicy.threatEventsScore` at descriptor + 136 + 3604 (store
  `STR W0,[X8,#0xE9C]` at `0x5653B0`); −1 = not scored. It is **0 in every descriptor** of all three
  apps (oxide 48, Marriott 33, 8ballpool 25 descriptors). `dynamicEvent` at descriptor + 128
  (`0x5675F0`) is set for 1 oxide family and 8 Marriott families.
* **Registry** `0x56D134` → `0x55CB14`: map from event family (threat code up to the first `_`, split by
  `0xB60EF8`) to `{time, descriptor}`; a repeated report of the same family overwrites the entry.
* **Aggregate** `0x570CA0` `[0x4BCC3C]`: `total = 0`; skip dynamic events older than the lifespan; skip
  −1; if `score < max − total` add it, else `total = max` and stop; return `max(total, min)`.
* **State** `0x570F40`: JSON `{descriptor name: float score}` for every non-expired entry with score ≥ 0.

**Outputs** (reporting only — the score never drives a reaction and raises no events of its own):

| Output | Provider | Consumer |
|---|---|---|
| `threatEventsScore`, `appdomeScoreKey` (aggregate) | `0x570444`, `0x570614` | event metadata → analytics and host-app notification (`postNotificationName:object:userInfo:` `0xBB5798`) |
| `appdomeScoreStateKey` (state JSON) | `0x5706A0` | same |
| `currentThreatEventScore` (this event's weight) | `0x5704CC` | same |
| MBD header `THREATSCORE` = `base64(str(aggregate))` | oxide `0xB715A4`; `[0x9EC0DC]`, header list `[0x9ED698]` | [Mobile Bot Defense](mobilebot-defense.md#2-header-algorithm-0xb7a008--0xb6611c) |

With all weights at 0 the effective score is always **0**. See also
[events §3](../architecture/events-6.27.md#3-reactions).

## 3. Security-check trigger tables

Layout: see [structures.md#trigger-table-entry](../structures.md#trigger-table-entry).

Every detector task has a recurrence, a first-run delay and an optional list of UI triggers.

* Lookup / scheduling: oxide `0xBA9DF8` → `0xB9A37C`; `8 0x483C34` / `0x483D64` → `0x488080`;
  `[0xA1E234]`. Runner `8 0x488AA8` / `0x48B488` (clock = `CNTVCT` seconds).
* Per test: **recurrence** (default −1; next run = now + recurrence; ≤ 0 = no repeat; −1 = run only on
  triggers), **first-run delay** (default 0), **trigger list**. During init (phase < 11) the delay is
  `max(rec, 0)` and recurrence 0 becomes −1. A test with recurrence −1 and no trigger is never
  scheduled.
* Triggers: `{modulus (default 1), tests}`; the 6.26 trigger names are `UserInteraction`,
  `ViewDidAppear`, `WebviewLoad`. A missing table or a wrong magic is fatal (`0x40A32C(1)`).
* Marriott reads `SecurityChecksMaxTestRecur` = 2 but discards it (`[0xA239C4]`) and draws a random
  value 10–25 instead (*hyp.*).

| App | Table | Keys |
|---|---|---|
| Oxide | fused file `af405343…` | magic `LwmoPp…` = `vDbPJw…`; tests `qXnNp…`; per test `HHjv…` recurrence, `pAgA…` delay, `VJDi…` triggers; order `YUXGZ…`; triggers `yfWB…` (`BATT…` modulus, `MtAC…` tests), order `EsyY…` |
| 8ballpool | fused file `0ccd86f2…` | magic `ZJeMM…`; tests `zcoX…`; `KJIch…` recurrence, `YVJz…` delay; order `mvJm…`; no triggers |
| Marriott | main config | `<Test>SecurityTest{Recurrence,FirstRunDelay,Triggers,Indices}`, `<Trigger>SecurityTrigger{Modulus,Tests}` (58 hashed keys resolved by brute force) |

Machine-readable: [`data/trigger_tables.json`](../../data/trigger_tables.json).

Scheduling rule for one task (reconstructed from the lookup and runner above; the order of the init
adjustment and the never-scheduled test is *hyp.*):

```mermaid
flowchart TD
    L["trigger-table lookup for the task"] --> MISS{"table present, magic correct?"}
    MISS -- no --> FATAL["fatal 0x40A32C(1)"]
    MISS -- yes --> CFG["recurrence (default -1), first-run delay (default 0), triggers"]
    CFG --> NEV{"recurrence -1 and no trigger?"}
    NEV -- yes --> NEVER["never scheduled"]
    NEV -- no --> INIT{"scheduled during init (phase < 11)?"}
    INIT -- yes --> ADJ["delay = max(recurrence, 0); recurrence 0 becomes -1"]
    INIT -- no --> FIRST
    ADJ --> FIRST["first run at now + delay (clock: CNTVCT seconds)"]
    FIRST --> REC{"recurrence > 0?"}
    REC -- yes --> NEXT["next run = now + recurrence"] --> REC
    REC -- no --> TRIG["further runs only on UI triggers (modulus)"]
```

First run of each configured oxide task, in seconds after scheduling (recurrences in the table below):

```mermaid
timeline
    title Oxide 6.27.12320 first runs (s)
    2 : dylib load commands
    5 : fingerprint manipulation
    6 : get-task-allow
    10 : JB port sweep : hook-framework scan : JB history : bypass files
    11 : Frida : swizzle (App) : RootHide : JB SSH
    12 : post-fuse integrity : Corellium : RWX and bypass modules : jbserver / jbroot : cy lookup
    13 : injected threads : BRK scan
    14 : swizzle (Library) : swizzle (All / Custom) : root check : TASK_EXTMOD_INFO
    15 : active anti-debug : signature / provisioning
    17 : Frida getpeereid
    18 : MBD heartbeat
    26 : exit survival
    28 : anti-memdump
```

### Oxide (28 configured tests; recurrence / first delay in seconds)

| Task | Key | Entry | Rec. | Delay | Trigger |
|---|---|---|---|---|---|
| 0 active anti-debug | `LauaS…` | `0x4063C4` | 5 | 15 | |
| 1 conditional-exit survival | `FxIvL…` | `0x409350` | 15 | 26 | |
| 2 dylib LC check | `RsBTa…` | `0x42D3CC` | 0 | 2 | |
| 3 get-task-allow | `ZZBqX…` | `0x4374E8` | 0 | 6 | |
| 4 Frida (threads / regions / files / ports) | `LZHbj…` | `0x447F28` | 13 | 11 | |
| 6 Frida `getpeereid` | `qBtNU…` | `0x453320` | 11 | 17 | |
| 7 injected threads | `ICuno…` | `0x458D20` | 15 | 13 | `fsHGL…` (modulus 1; *hyp.* ViewDidAppear) |
| 8 anti-memdump | `SFeqK…` | `0x45A510` | 15 | 28 | |
| 9 swizzle (App) | `zwyqI…` | `0x466ABC` | 60 | 11 | |
| 10 swizzle (Library) | `LrNrO…` | `0x468290` | 60 | 14 | |
| 11 swizzle (All / Custom) | `lESjG…` | `0x478C30` | 15 | 14 | |
| 12 post-fuse integrity | `nusTr…` | `0x4839C8` | 0 | 12 | |
| 13 JB port sweep | `excjy…` | `0x4AD56C` | 0 | 10 | |
| 14 BRK scan | `oxrDG…` | `0x4AF0E8` | 5 | 13 | |
| 15 Corellium | `wjIds…` | `0x4B7030` | 0 | 12 | |
| 16 hook-framework scan | `RYPQF…` | `0x4C083C` | 15 | 10 | |
| 17 RootHide | `QzwAY…` | `0x4EE7C0` | 0 | 11 | |
| 18 fingerprint manipulation | `Apfug…` | `0x549BE4` | 15 | 5 | |
| 19 JB SSH | `CKsPT…` | `0x5AF754` | 0 | 11 | |
| 20 RWX + bypass modules | `BFjsU…` | `0x5B0F08` | 0 | 12 | |
| 21 jbserver / jbroot | `FfcrF…` | `0x5B26DC` | 0 | 12 | |
| 22 JB history | `UMvgV…` | `0x5B3E90` | 0 | 10 | |
| 23 bypass files | `FtDpv…` | `0x5B5668` | 0 | 10 | |
| 24 `cy:` lookup | `hurWS…` | `0x5B969C` | 0 | 12 | |
| 25 root check | `ihrdp…` | `0x5C553C` | 0 | 14 | |
| 26 MBD map / heartbeat | `NFreF…` | `0xB89F08` | 60 | 18 | |
| 27 signature / provisioning / min-OS | `tOKyt…` | `0xB95FE0` | 0 | 15 | |
| 30 `TASK_EXTMOD_INFO` | `dpObf…` | `0xBB8CE8` | 5 | 14 | |

Not configured → never run: task 28 (`yenqA…`, `0xB9DE50`, empty stub) and the `:frida:rpc` probe
(`0x44C158`, key `vmdCW…`).

### 8ballpool (17 tests)

| Task | Key | Entry | Rec. | Delay |
|---|---|---|---|---|
| exit survival / conditional exit | `UveSW…` | `0x355CB8` | 15 | 27 |
| dylib load-command check | `yVUyj…` | `0x375444` | 0 | 6 |
| anti-debug | `qYiiS…` | `0x37A7D4` | 0 | 4 |
| swizzle variant (*hyp.*) | `nkQEF…` | `0x37D1D0` | 15 | 5 |
| swizzle variant (*hyp.*) | `qzpOM…` | `0x38E2B8` | 60 | 8 |
| swizzle variant (*hyp.*) | `jGLgj…` | `0x37E5E0` | 60 | 5 |
| Frida ports / JB port sweep | `fYQgE…` | `0x3B7188` | 0 | 4 |
| hook frameworks | `BOChg…` | `0x3BB510` | 15 | 1 |
| environment / RootHide | `VrwIn…` | `0x3F32B0` | 0 | 3 |
| JB bypass files | `tZViy…` | `0x45FCEC` | 0 | 3 |
| JB bypass modules | `AAQqM…` | `0x4632D4` | 0 | 6 |
| JB `cy:` lookup | `FqSeS…` | `0x455448` | 0 | 4 |
| JB SSH | `aCyyG…` | `0x456FFC` | 0 | 5 |
| `jbserver` XPC | `QhXJA…` | `0x45623C` | 0 | 5 |
| JB history | `WcKSx…` | `0x454660` | 0 | 2 |
| root check | `zyGmB…` | `0x46E974` | 0 | 4 |
| signature / provisioning | `Vmpbh…` | `0x47FAAC` | 0 | 3 |

Not configured: `0x484028` (key `FZpLS…`).

### Marriott (22 tests, cleartext names)

| Test | Rec. | Delay | Trigger |
|---|---|---|---|
| ActiveAntiDebugging | 5 | 5 | |
| AntampLcIosTest | 0 | 3 | |
| AntiDebuggingTest | 0 | 6 | |
| AntiFrida | 13 | 5 | |
| AntiFridaCustomMemScan | 0 | 3 | |
| AntiFridaCustomSocket | 11 | 11 | |
| AntiInjectionIosTest | 15 | 5 | ViewDidAppear |
| AntiShellcode | 5 | 5 | |
| AntiSwizzlingAllClassesTest | 60 | 5 | |
| AntiSwizzlingAppClassesTest | 15 | 2 | |
| AntiSwizzlingCustomClassesTest | 60 | 4 | |
| AssetsVerify | 0 | 3 | |
| DetectBootstrapJBTest | −1 | 5 | ViewDidAppear |
| DetectBreakpointInstructionTest | 5 | 3 | |
| DetectHookFrameworksIOSTest | 15 | 5 | |
| DeviceAttrGeoCalculation | 15 | 3 | |
| JailBreakHidingLoadedModule | −1 | 2 | ViewDidAppear |
| JailBreakHidingToolsFile | −1 | 1 | ViewDidAppear |
| JailBreakLookup | −1 | 3 | ViewDidAppear |
| JailBreakSSH | −1 | 3 | ViewDidAppear |
| JailbreakCheckTest | 0 | 4 | |
| MemoryScan | 15 | 6 | |

Trigger `ViewDidAppear`: modulus 1. `MobileBotDefenseTest` and `SecurityTestCriticalFlowValidation`
are not in the table (*hyp.*: not timer-scheduled).

## 4. Module inventory

| Module | Apps | Entry / keys (shipped values) | Doc |
|---|---|---|---|
| LAZIZ | M, O | §1 | this page |
| EVENTS_SCORE | M, O | §2 | this page |
| SECURITY_CHECKS + trigger table | M (code), O (file `bf75ce0a…` missing), 8 (table) | `[0xA2D388]` / `0xBAE294` `security_checks_enable_webview_trigger` (default); §3 | this page, [ObjC surface](../architecture/objc-surface-6.27.md) (UI hooks) |
| EVENTS_METADATA_IMPL | M; O `2b4de2e4…`, 8 `5dfa2b46…` | `[0x4B8578]` `enable_extended_metadata_for_all_events` (false); field registry `0x4A4450` / `0x4A4C90` | [events](../architecture/events-6.27.md) |
| ANTI_FRIDA | M, O | `[0x33A31C]` `anti_frida_{only_active, disable_threads, disable_files, disable_ports, disable_unmapped_region(_tag), enable_anti_gadget_injection_thread}` (defaults); oxide never reads the file | [anti-hook](../detections/anti-hook-frida-6.27.md) |
| JAILBREAK_CHECK / _BYPASS | all | `[0x514ECC]` `jailbreak_check_disable_security_check`; `[0x50D90C]` `jailbreak_bypass_disable_{module, rwx_protection, file}_check` (defaults); oxide / 8ballpool never read them | [jailbreak](../detections/jailbreak-6.27.md) |
| MOBILEBOT_DEFENSE (+ HEADERS_HIGHLEVEL, + SECURITY_CHECK) | M, O | `mobilebotdefense_*` (defaults), `mobilebot_defnese_send_heartbeat_after_update` = true (oxide, `e844b79d` heartbeat) | [mobilebot-defense](mobilebot-defense.md) |
| IOS_NETWORK_HOOKS | M, O | `Omit*` switches + network-hook rulebase | [network §5](../architecture/network-6.27.md#5-network-hook-engine-oxide-62712320-marriott-626) |
| SSL_INSPECT, PROXY_DETECT, CERTIFICATE_VALIDATOR | M | 2 keys each, true | [network §3](../architecture/network-6.27.md#3-62610882-marriott-network-protection-modules) |
| EFS / EUD | M (both), O (EFS) | `EfsNs*`, EFS rulebase | [encrypted-storage](encrypted-storage.md) |
| fips | all | `fips = false` (never read in oxide) | [fused-config](fused-config.md) |

Oxide opens by file UUID only EVENTS_SCORE, IOS_NETWORK_HOOKS, MBD, MBD_HEADERS, the trigger table,
`63f09f4e…` and `bf75ce0a…`; all other feature options are compiled out.

## Open items

Content of `63f09f4e…`; purpose of `scramble_text_section_3rd`; field types 0/1/2 of `0x4A4450`;
whether `fsHGL…` is `ViewDidAppear`; the random 10–25 at `[0xA239C4]`.
