# Event pipeline and reactions — 6.27

Addresses are 6.27.1.80302 (8ballpool) unless noted. Oxide (6.27.12320) report entry is
`0x56D734` (223 call sites); Marriott (6.26.10882) `0x49BD30` (75 callers). The 5.26 / 6.26
description is in [events](events.md) and [threat-scope](threat-scope.md); the corrections are in §6.

## Summary — older docs vs 6.27.1

| Topic | 5.26 / 6.26 docs | 6.27.1 |
|---|---|---|
| Report entry | `sub_3AD5B4(ctx, severity, …)` | `ad_report_threat_event` `0x43DFEC(threatCode, nKV, k1, v1, …)` — 2nd argument is the KV count, not a severity |
| Event IDs | `792e6e77d89a8f2b98a0a6bc03e456fb_<32 hex>` | `<16 hex family>_<15 hex>` (truncated) |
| Dispatcher | EventDispatcher + NSURLSession | 64-slot queue `0x43FCBC` → callback `0x43D9E4` → static observer table `0x6A19C8` |
| Signing / encryption | ECDSA P-256 in the Secure Enclave, CCCrypt | none (no `SecKey`, `CCCrypt`, `sqlite` imports) |
| Transport | NSURLSession + SecTrust | raw sockets via hardened libc wrappers + static OpenSSL 3.5 ([network](network-6.27.md)) |
| Payload | JSON | Mixpanel-style `data=base64({"event","properties"})`, form-urlencoded |
| Offline queue | SQLite | Persistency group `ADAnalytics`, keys `ad_events` / `ad_events_inflight` |
| Reactions | server BLOCK / WARN / MONITOR | **local**, descriptor-driven: alert / quit / conditional exit |
| Host-app callback | `NSNotificationCenter` | absent in 6.27.1 (6.26 and oxide have `postNotificationName:object:userInfo:`) |
| Score engine | `EVENTS_SCORE`, `events_min_score` | absent in 6.27.1 (only per-descriptor `threatEventsScore`); oxide and Marriott have the engine (`events_min/max_score`, `dynamic_event_lifespan`, `appdomeScoreKey`), reporting only ([modules §2](../features/modules-and-scheduling.md#2-events_score)) |
| Kill gate | `sub_4012A4` | `ad_is_trusted_environment` `0x3E8C20` |

## 1. Pipeline

Layout: see [structures.md#threat-event](../structures.md#threat-event), [structures.md#event-descriptor](../structures.md#event-descriptor), [structures.md#event-hub-entry](../structures.md#event-hub-entry).

```mermaid
flowchart TD
    T["Detector task or check"] --> R["ad_report_threat_event 0x43DFEC<br/>(threatCode, nKV, k1, v1, ...)"]
    R --> B["ad_event_build_from_descriptor 0x43CF20<br/>descriptor 0x473A04, config"]
    B --> X{"config flags bit 1 (exit)?"}
    X -- yes --> CE["ad_conditional_exit 0x357F58"]
    B --> Q["ad_event_queue_push 0x43FCBC<br/>64-slot queue"]
    Q --> P["ad_event_process_cb 0x43D9E4"]
    P --> TE["trusted-environment rewrite 0x43E4C0"]
    TE --> M["message 0x4737FC"]
    M --> DD["dedup + UUID 0x441070<br/>group EventsDedup"]
    DD --> REG["registry 0x440B10"]
    REG --> H["ad_notify_observers 0x2F5CE8<br/>hub topics 135 / 136 / 137"]
    H -- "135" --> AN["analytics send 0x41A770 (hyp.)"]
    H -- "136" --> AB["analytics build / enqueue 0x3399D8"]
    H -- "136" --> UI["show message 0x3615D8"]
    H -- "137" --> FP["0x41B7B0, then topic 85 if ev[179]"]
    UI -- "OK, quit flag set" --> K["ad_kill_app 0x356A54"]
    CE --> K
    AB --> NET["OpenSSL transport (network-6.27)"]
```

| Address | Name | Role |
|---|---|---|
| `0x43DFEC` | `ad_report_threat_event` (~90 callers) | builds `unordered_map<string,string>` from `nKV/2` pairs; `0x43CF20`; `ad_event_queue_push(ev, 0x43D9E4, !(cfg[3600] & 2))`; if `cfg[3600] & 2` → `ad_conditional_exit(ev, cfg[3612], 0)` |
| `0x43CF20` | `ad_event_build_from_descriptor` | `ev[0]` = threat code, `ev[20]` = map; descriptor (`0x473A04`) → `ev[18]`, config → `ev[19]` |
| `0x43FCBC` | `ad_event_queue_push` | mutex `qword_6B4FE0`, array `qword_6B4FF8[64]`, count `qword_6B4FE8`, callback `off_6B4FF0` |
| `0x43D9E4` | `ad_event_process_cb` | `0x43E4C0` (trusted-env rewrite); `0x4737FC` message → `ev+8` (128 B); `0x441070` dedup / UUID; flags `ev+176..179`; `0x440B10` record; `ad_notify_observers(135/136/137)` |
| `0x441070` / `0x441694` | dedup + stamp | UUID, threat code; persisted in group `EventsDedup` (`0x442634` get / `0x442804` set) |
| `0x4408C0` / `0x440B10` | registry | name → `{timeval, ptr}` |
| `0x2F5CE8` | `ad_notify_observers(code, arg)` | 16-byte entries `{rel topic, rel handler}`, 85 entries at `0x6A19C8` (fake sections `__objc_objrefs`/`__objc_objlist`) |
| `0x44ED94` | field providers | `time_since_launch` `0x44F790`, `timestamp` `0x44F6B0`, UUID `0x44FC64`, `launch_id` `0x44F37C`, `time` `0x44FF90`, `eventID` `0x450290`; launch time via `clock_gettime(6)` |
| `0x444B24` | descriptor parser (206 KB) | keys below |

**Descriptor keys**: `threatCode`, `externalID`, `message`, `shortMessage`, `extendedMessageText`,
`messagePolicy`, `locales`, `showTheMessage`, `quitAfterMessage`, `conditionalExit`, `enforce`,
`enforce_feature`, `enforcement_fail_safe`, `threatEventsScore`, `sendAnalytics`,
`dispatchAppNotification`, `ignoreDuplication(AcrossSessions)`, `eventCodes`, `event_data_fields`,
`reasonData`, `reasonCode`, `extendedMetadata`, `ad_fingerprint`, `invalidateSecret`,
`invalidatingApis`, `internal`, `dynamicEvent`. The descriptors are fused files
([fused-config §4](../features/fused-config.md#4-files-per-app)).

**Observer topics**: 135 → `0x41A770` (analytics send, *hyp.*); 136 → `0x3399D8` (analytics build /
enqueue: `DeviceID`, `immutableDeviceID`, `"Detection Only"`) and `0x3615D8` (show message);
137 → `0x41B7B0` (if `ev[179]` → topic 85: `0x42CFE4`/`0x42DBA0`); 40 / 80 → ~20 detector tasks
start / stop; 142 → JailbreakBypassHistory recorder `0x45DEB4`; 63 → shared-cache module;
61 → swizzle whitelist; 75 / 76 → app lifecycle; 47, 138–142 init / lifecycle (*hyp.*).
Marriott: `ad_notify_code_handlers` `0x246D08`, 91 entries (38 test start, 80 stop, 45 late start,
82 event processing `0x4249D0`, 95/97/98 Frida status, 59 swizzle, 66 Swift hooks, 83–88 telemetry,
1/15/20–51 network/MBD).

**Event struct** (built by `0x43CF20`; config flags: bit 0 show message, bit 1 exit after report):

```mermaid
classDiagram
    class ThreatEvent {
        +0x00 threatCode
        +0x08 message[128]
        +0x90 descriptor ptr
        +0x98 config ptr
        +0xA0 kvMap ptr, unordered_map of strings
        +0xA8 dedup
        +0xB0 flags[4]
    }
    class EventConfig {
        +0 message
        +1800 secondText
        +3600 flags
        +3612 exitCode
    }
    class Descriptor {
        threatCode, externalID
        message, shortMessage, locales
        messagePolicy: showTheMessage, quitAfterMessage
        conditionalExit, enforce, threatEventsScore
        sendAnalytics, dispatchAppNotification
        ignoreDuplication, invalidateSecret
        +128 dynamicEvent
    }
    ThreatEvent --> Descriptor : descriptor
    ThreatEvent --> EventConfig : config
```

Offsets of `ThreatEvent` are in bytes (`+144` descriptor, `+152` config, `+160` KV map, `+168`
dedup, `+176..179` flags); `EventConfig` offsets are decimal as used in the code.

## 2. Event IDs

* 6.26: `<32 hex family>[_<32 hex sub-ID>]`. 6.27: the same values **truncated** to 16 hex + `_` +
  15 hex. 116 6.27 IDs match Marriott's full IDs by prefix.
* The hash is not derivable from names: ~14 000 name variants × MD5/SHA-1/SHA-2/SHA-3/BLAKE2 ×
  (no salt, the four BSON salts, `"appdome"`) give no family hit. They behave like opaque
  server-side 128-bit IDs.
* Counts: 8ballpool ~90 IDs; oxide 150 ID-shaped strings (148 events, `ed9d0e2eaae14a4bba0f853a071cd8d2`
  is the Persistency key and one is a file name); Marriott 162 strings, 160 events
  (`a28327275e93bc9e89a7` is the post-fuse table file name).
* The descriptor files assign each ID an external name, a numeric code (shown in the alert as
  *Support REF*) and a message. Full list for all three apps: [`data/events_all.txt`](../../data/events_all.txt);
  per build: `data/<ver>/<build>/event_map.tsv` and `events_summary.json`.

| Family | External ID | Meaning | Detail |
|---|---|---|---|
| `dbf40d1c4fbf5e2d` | AppIntegrityError | `__text` / selrefs / `__secstring` checksums, hooked syscall stub | [integrity](../detections/integrity-6.27.md) |
| `68faa0bdfcdfe01d` | AppIntegrityError | dylib injected / removed | [integrity](../detections/integrity-6.27.md) |
| `048f9d9ad21bc137` | — | `libsystem_kernel` integrity | [anti-hook](../detections/anti-hook-frida-6.27.md) |
| `3850ed6979e9bc7f` | DebuggerThreatDetected | native debugger | [anti-debug](../detections/anti-debug-6.27.md) |
| `12f07a24fe3c75ab` | DebuggableEntitlement | `get-task-allow` | anti-debug |
| `6023e37a1f400563` | SecurityThreadManipulationAnalytics | HW debug registers | anti-debug |
| `9b181374fd2d1159`, `51effd06768a26d6` | ActiveDebuggerThreatDetected | active anti-debug, BRK scan | anti-debug |
| `68e8d8774d68dcb4` | JailbrokenDevice | root-check bits (11 sub-IDs) | [jailbreak](../detections/jailbreak-6.27.md) |
| `9d89423e2abd318e` | JailbreakBypassDetected | JB probes / bypass tools | jailbreak |
| `8ff36bfd928515f5` | JailbreakBypassAnalytics | RootHide | jailbreak |
| `79a592ddc6015adf` | RootHideBootstrapDetected | port sweep | jailbreak |
| `30eb28f2bed79840` / `a2b88e464958a591` | SubstrateDetected / SubstituteDetected | substrated / seatbelt probes | jailbreak |
| `2b2c98ca9fb278a5` | HookFrameworkDetected | hook frameworks | [anti-hook](../detections/anti-hook-frida-6.27.md) |
| `62fb2dfe750c5340` | **HookFrameworkError** | scanner failures (not detections) | anti-hook |
| `bd63e6d74c0833fc`, `14730750a3da94b2`, `eb5f540f99f4613a`, `60444f01840f2c19` | Frida / FridaAttach / FridaSpawn / FridaCustom | Frida | anti-hook |
| `5d0c5b352c22a37e` | CodeInjectionDetected | injected threads | anti-hook |
| `ecc9dac88c78306c`, `e234b7eee9f35a3b` | InjectedShellCode(Analytics) | `TASK_EXTMOD_INFO` | anti-hook |
| `bbd82adb95281542` / `395ac3020f2124ef` | MethodSwizzlingDetected / …Informational | swizzling | anti-hook |
| `198dd70126fef28a` | RuntimeBundleValidationViolation | post-fuse integrity | integrity |
| `d245fc480314fc94` / `23f1d7050a5a9996` | SecureSignatureAppResigned / NotInstalledFromOfficialStore | signature, profile, min-OS | integrity |
| `4356840ff2192e1a` | MemdumpDetected | anti-dump | integrity |
| `1229571518efd390` | AdEnforcementAnalytics | exit survival | integrity |
| `03bff1ace72ccc18` | RunningUnderInstrumentationInternal | trusted environment | [environment](../detections/environment-6.27.md) |
| `083810089218709b`, `43aae83c8ed4e646`, `893af61b482f0fdb`, `c24224b5575a50ca`, `f4054dc65ca9c50b`, `34d84cc6a341917c` | Device Attributes, ImmutableDeviceID, DeviceFingerprintChanged/Heartbeat, DeviceAttributesIntegrityError(Analytics) | identity | environment |
| `8fcedd9e3039fc03`, `117ceecb3c383151`, `b58b5a38c8aebba6`, `a36234bb73fe76fb` | Corellium ×2, AppPlayerDetected, SpeedHackDetected | environment (oxide) | environment |
| `ac8a61195cf072c9` | NoLocationPermission | location authorization | environment |
| `8bbc13ee4eb62e97` | — | external key expired | environment |
| `47ef7b2f27fe830c` / `460693409adf7e5c` | First use / Upgrade Build | install lifecycle | environment |
| `718c00ca96c82881` | EncryptedFileAccessed | EFS file op without secret (dynamic); cannot fire in the shipped configs | [encrypted-storage](../features/encrypted-storage.md#7-events) |
| `35b9a1e3b23f1670` / `9a8494dba5ef93a8` | EncryptSharedPreferencesSavingFailed / …Upgrade | encrypted NSUserDefaults (EUD), 6.26 | [encrypted-storage](../features/encrypted-storage.md#6-encrypted-nsuserdefaults-eud--marriott-only) |
| `92da239b900f6f8b` | SslNonSslConnection | plain HTTP, 6.26 | network |
| `f73a398bc6d85af2`, `423e6624…`, `a1d973a7…`, `6f10050e…`, … | Proxy / SSL / pinning / MBD | 6.26 network | network |
| `e844b79d1f6483df`, `d5834ebadb8ce172`, `47e4b4e940965b33`, `9bab49484e5c4e7f`, `6f0275feeac01ce2` | MobileBotDefenseCheck (heartbeat), WAFRejectedMBDRequest, RateLimitReached, Initialized, UpdateMBDMap | Mobile Bot Defense (M, O) | [mobilebot-defense](../features/mobilebot-defense.md#5-events) |
| `1229571518efd390_e5a10aabefb5275` | conditional exit | `0x357F58` | §3 |
| `792e6e77d89a8f2b_*` | SecurityThreadManipulation | **internal errors** → `ad_fatal_error_kill` (52 sites in 8) | §4 |

Selected `792e` sub-IDs: `_358281609af8b83` guarded-handle failure; `_d7fbd5d89737329` JSON / config
library failure; `_0be6ae452d6277d` init / worker failure; `_319c221770a62c5` "data" diagnostic;
`_b5922f4d8082e7a` init hang; `_ebc09be57ebbfb5`/`_1ad2dcee992ce88` task overdue;
`_87f5d6f52ca77a7`/`_09d6fcb0477d7f7` guard thread; `_9799c8356ce5084`/`_afde6f032dbfedc` counter
frequency; oxide `_d1ef82bca3adf1b` per-test task-guard failure (e.g. the MBD task 26 state check).

## 3. Reactions

**Alert.** Topic 136 → `0x3615D8` → `0x361C74` → `0x3603CC` → `0x3604A4`: own `UIWindow` (scene-based on
iOS 13+), `windowLevel = DBL_MAX`, `UIAlertController`, auto-dismiss after 6 s (`0x360F4C`); OK handler
`0x360DD0` → `ad_kill_app(0)` if quit is set. Localised via `locales` (`0x35F6C8`);
`". Event Timestamp:"` appended if `DeveventDetailedErrorMessage` (`0x3623B8`); re-armed on
`DidBecomeActive` (`0x361378`).

**Kill — `ad_kill_app` `0x356A54`** (verified by static decryption and decompilation):

1. return immediately if `ad_is_trusted_environment()`;
2. `byte_6B1BBA = 1` (exit-survival marker);
3. decrypt, with the **code-bound key** (`SHA1(__text)` ‖ fingerprint ‖ `SHA1[8:12]`), the symbol name at
   `0x5F89B9` = `"syslog"`; the argument string at `0x6A0499` (data pool +0x1B309) = `"mka"`;
4. `dlsym(RTLD_DEFAULT, "syslog")(LOG_INFO /*6*/, "mka")`;
5. `___exit(-1)` through the hardened wrapper `0x396B70`;
6. stack wipe `0x301B04`.

If libloader's code was patched the decrypted name is garbage and the process crashes instead. There
are no `exit`/`kill`/`raise` imports. The `syslog` line `"mka"` is the only trace a killed app leaves.

**Conditional exit** `0x357F58`: reports `1229571518efd390_e5a10aabefb5275`, then kills (same literals).
**Fatal internal error** `ad_fatal_error_kill` `0x2F6C48`/`0x2F7100`: crash info in `qword_6A98E8`,
`sleep(5)`, `ad_kill_app(1)`.

**Trusted environment.** `0x43E4C0` clears flag bits 0, 1, 3, 4 and sets `enforcement_type="trusted"`
when `ad_is_trusted_environment` (`0x3E8C20`) is true; it is set only by the Apple-internal check
`0x3E4084` ([environment §1](../detections/environment-6.27.md#1-trusted-apple-internal-environment--the-kill-gate-e1)).
Oxide has no such gate.

**Host-app callbacks**: none in 6.27.1. Oxide and Marriott post `NSNotification`s
(`postNotificationName:object:userInfo:` `0xBB5798`; metadata includes the EVENTS_SCORE fields, see **Score** below). The MBD
heartbeat `e844b79d` is delivered this way so the host app can forward the headers ([mobilebot-defense](../features/mobilebot-defense.md)).
`dispatchAppNotification` is the per-descriptor switch (`N` in the matrix).

**Score** (EVENTS_SCORE, oxide `0x570CA0` / Marriott `0x4BCC3C`): the sum of the `threatEventsScore`
weights of the live event families, reported as event metadata and in the MBD header `THREATSCORE`.
It never triggers a reaction, and every shipped descriptor has weight 0, so the score is always 0.
Details: [modules-and-scheduling §2](../features/modules-and-scheduling.md#2-events_score).
`enforcement_fail_safe` is parsed.

Reaction profiles per app: [detection matrix §8](../detections/detection-matrix.md#8-reaction-profiles-per-app).

## 4. Guarded handles

`ad_guarded_handle_alloc` `0x3367EC` stores pointers in a hash map under scrambled handles;
`ad_guarded_handle_deref` `0x2BB7D8` (~110 callers) reports `792e…_358281609af8b83` /
`_319c221770a62c5` on mismatch and kills. Analytics, persistence and the trusted flag live behind
handles, so overwriting the globals directly is detected.

## 5. Persistence

`ad_persist_init` `0x352524`: directory `<dir>/Persistency`, files `PersistDictDflt`,
`PersistGroupMap`, `PersistGroupNames`, `ed9d0e2eaae14a4bba0f853a071cd8d2`. Accessors
`0x34F140`/`0x34F12C`/`0x351860`/`0x34FE6C`. Groups: `ADAnalytics`, `EventsDedup`, `Identity`,
`JailbreakBypassHistory`, … Keychain: class `oJCrgEdTxyBzW` (*KeychainStore*) uses `kSecClassKey`
public-key items as a blob store (`0x310A80`/`0x310CD0`/`0x310F78`); generic passwords
`AfterFirstUnlockThisDeviceOnly` (`0x319740`/`0x319CA4`); IDFV persisted (`0x40F94C`).

## 6. Corrections to older docs

* [events](events.md): `sub_3AD5B4`'s "severity" is the KV count; no SEP / ECDSA / CCCrypt / SQLite in 6.27.1.
* [threat-scope](threat-scope.md): no 601/615 codes and no server-side enforcement in 6.27.1.
* [network](../detections/network.md): SecTrust pinning → OpenSSL anchor pinning; proxy check and
  `wereUrlSession…Hooks` absent in 6.27.
* [runtime-killswitch](runtime-killswitch.md): the 6.27 gate is `ad_is_trusted_environment` `0x3E8C20`.
* `92da239b` = *SslNonSslConnection* (not a path guard); `35b9a1e3`/`9a8494db` = EUD save-failure /
  upgrade (not NSUserDefaults tamper); `718c00ca` = *EncryptedFileAccessed*; `62fb2dfe` = *HookFrameworkError*.

## 7. Open questions

Topics 47 and 138–142; wrappers `0x39C504`/`0x398EBC` usage; whether `dispatchAppNotification` is
delivered in 6.27.1; Mixpanel token source and the bool config key at `0x5EE7AA`.
