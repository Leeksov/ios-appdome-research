# Jailbreak detection — 6.27 (with 6.26.10882 comparison)

Addresses: `8` = 6.27.1.80302 (8ballpool), `O` = 6.27.12320.80479 (oxide), `M` = 6.26.10882.75861
(Marriott). Row IDs (J1…) refer to the [detection matrix](detection-matrix.md#2-jailbreak).
Older 6.26.11471 notes: [jailbreak-map-v6.26](jailbreak-map-v6.26.md).

## Summary

* Since 6.26 the **path lists are not in the binary**. They come from the fused configuration
  (`ad_config_get_string_array` `0x2C78C0` in 8) and are decoded in
  [fused-config](../features/fused-config.md). The real values are listed in §5.
* File checks never call libc `stat`/`open`. Every syscall goes through hardened wrappers that
  resolve the `libsystem_kernel` stub and first verify that its second instruction is
  `svc #0x80` ([anti-hook H1](anti-hook-frida-6.27.md#1-syscall-hardening)). Hooking libc `stat` or
  `access` therefore does not hide files.
* Two event families: `68e8d8774d68dcb4` *JailbrokenDevice* (classic root check, bitmask) and
  `9d89423e2abd318e` *JailbreakBypassDetected* (probes and anti-hiding tools). RootHide has its own
  analytics family `8ff36bfd928515f5` *JailbreakBypassAnalytics*.
* Every probe also stores a reason code via `ad_notify(142,…)` into the persistent group
  `JailbreakBypassHistory`, so a detection made on one launch is re-raised on later launches even if
  the jailbreak is hidden by then (J23).
* Reactions: Marriott and 8ballpool enforce (alert + quit); oxide only sends analytics with
  `ad_fingerprint` / `invalidateSecret` (MBD zero-trust policy).

## 1. Root-check bitmask (`68e8d8774d68dcb4`)

| Build | Producer | Bit word | Reporter | Task |
|---|---|---|---|---|
| M | `0x511040` … `0x514D08` | `dword_D86A64` | `0x510774`/`0x514D08`/`0x514EAC`/`0x515290` → `0xA0A1A0` | JailbreakCheckTest `0x515420`/`0x5162AC` |
| 8 | `0x46715C` | `dword_6B5CBC` | `0x4643E0` | `0x46E974` → `0x46EF40` → `0x4642C4` |
| O | (same layout) | — | `0x5BA9C0` | `0x5C4D90` → `0x5C53B4` → `0x5BA9C0` |

6.26 sends **one** event `68e8d877…` with `reasonData` built from reason strings (`0x5108B8`), gated by
`jailbreak_check_disable_security_check` (`0x514ECC`). 6.27 sends one sub-ID per bit with
`{compromisedDevice, rootCheckReason}`.

| Bit | 6.26 reason string | 6.27 technique | Sub-ID (`68e8d8774d68dcb4_…`) | Status 6.27 |
|---|---|---|---|---|
| `0x1` | "Jailbreak app found;" | raw `open`, then `stat` (EACCES = present) over `rootcheck_ios_jailbreak_paths`; index of the hit in bits 24..31 | `b55baefa81b3b6c` | emu |
| `0x400` | "Multiple Jailbreak apps;" | `0x467ED4` returns `0x401` on a branch | `70fe5293f3daab2` | emu (meaning hyp.) |
| `0x4` | "Jailbreak symlinks found;" | raw `lstat` `S_IFLNK` over `rootcheck_ios_jailbreak_symlinks` | `dfa971c91e5ce03` | emu |
| `0x8` | "Permissive sandbox;" | write `"test string"` to `/private/test_no2.txt`, remove on success. 8: raw fd; M, O: `NSFileManager` | `0ad5f2326e379e4` | emu |
| `0x10` | "Managed to open Jailbreak URL;" | `canOpenURL:` on `cydia:// sileo:// zbra:// activator:// filzila:// ifile://` | `a9b3c23e195b380` | emu |
| `0x40` | "Injected library;" | dyld add-image callback (`0x46D428`) + `dladdr`: `MobileSubstrate`, `CydiaSubstrate`, `substitute-inserter`, `substitute-loader`, `libcycript`, `cynject` | `d531bd245dbf280` | emu |
| `0x100` | "Compromised system library;" | GOT slot `0x604128` (IDA label `__os_log_default`, real target `lstat`): `*(u32*)(lstat+4) != 0x656B10B4 ^ 0xB16B00B5` — i.e. `lstat`'s second instruction is not `svc #0x80`. The mask constant is unmasked by `dispatch_once` `0x4681D8` | `3b4cf50698f549f` | dec + arithmetic |
| `0x800` | (env) `DYLD_INSERT_LIBRARIES` | `_NSGetEnviron` (`0x4681FC`): `DYLD_INSERT_LIBRARIES`, `JB_ROOT_PATH`, `JB_PINFO_FLAGS`, `JB_TWEAKLOADER_PATH`, `JB_SANDBOX_EXTENSIONS` | `4db0611932b2eca` | emu |
| `0x1000` | — | `__fcntl` stub hooked (`0x2E3A34`) | `189c7f1d84a745c` | emu |
| `0x20` | "Injected dyld libraries;" | no producer | `95af26e06a480a5` | dead |
| `0x200` | "Permissive syscalls;" | no producer | `173ed2b541834d7` | dead |
| `0x2`, `0x80`, ≥`0x2000` | — | no producer, no sub-ID | — | — |

The 6.26 reason strings above were confirmed by emulating Marriott's `rootcheck_reason_string`
`0x5108B8`. Marriott 6.26 has no per-bit sub-IDs: all four reporters (`0x510774`/`0x514D08`/`0x514EAC`/
`0x515290`) end in `0xA0A1A0` → the single event `68e8d8774d68dcb498d9a210bd48d0a0`
`{reasonData, internalError, rInternalErrorCode}`. Marriott producers: `0x1` and `0x400` (`0x401` at
`0x512400`) `rootcheck_paths` `0x512274`; `0x4` `0x51047C`; `0x8` and `0x20` (`getenv`) `0x511040`; `0x10`
`0x514D08`; `0x40` `0x514EAC`; `0x100` `0x511124` (GOT word `0xCECA00`+4 vs `dword_D45FC0` =
`0x656B10B4`; the GOT label `_in6addr_any` is probably a decoy name, *hyp.*); `0x200`: no producer in
6.26 either. `0x800`/`0x1000` exist only in 6.27.

The oxide bit map was confirmed bit by bit with Unicorn on `0x5BA9C0` and is identical to 8.

## 2. Jailbreak probes (`9d89423e2abd318e`)

| ID | Probe | 8 | O | M | Reason | Sub-ID |
|---|---|---|---|---|---|---|
| J11 | `bootstrap_look_up("cy:")` on the special bootstrap port (≠ 1100) | `0x459E30` | `0x5A914C` | `0x50C118` | 700000 | `_5217ef2fac590ad` |
| J12 | `task_get_special_port(task, 7)` (seatbelt) + raw MIG | `0x37C134` | `0x465C14` | `0x3614E4` | 1600000 | `_7ddd151c57e2366`, `30eb28f2bed79840` |
| J13 | `bootstrap_look_up("cy:com.saurik.substrated")` | `0x37B550` | — | `0x36021C` | 1500000 | `_200d74a4bf5f23d`, `a2b88e464958a591` |
| J14 | Dopamine `jbserver` over raw XPC: `mach_ports_lookup` → `xpc_pipe_create_from_port` → `{jb-domain: 1, action: 1}` → `xpc_pipe_routine_with_flags` → expects `"root-path"` | `0x460A70` | `0x5B6634` | — | 1000000 | `_4f16f3752ef2aae` |
| J15 | jbroot prefix + `jailbreak_bypass_jbroot_file_paths` | `0x462CE4`/`0x462FE8` | `0x5B885C` | — | 1100000 | `_45a0ef9ceb41872` |
| J16 | raw `bind(0.0.0.0:22)` returns `EADDRINUSE` | `0x45AB8C` | `0x5A9E58` | `0x50D308` | 800000 | `_7b5426b5089ae3d` |
| J17 | `vm_allocate` + `vm_protect(RWX)`, then `vm_region_64` reports prot 7 | `0x45AEFC` | `0x5AA19C` | `0x50D6EC` | 600000 | `_e09c266404c9ad5` |
| J18 | raw `bind` sweep 1001–65535; busy ports get a non-blocking `connect` + `poll` | `0x3B7750` | `0x4AC6CC` | `0x3B7528` | 900000 | `_d1003e2cff2aa35`, `79a592ddc6015adf` *RootHideBootstrapDetected* |

**Seatbelt MIG (J12).** Standard MIG client stubs `0x37C7BC`/`0x37CAB0`/`0x37CDB0`: subsystem 31337,
routines 31337/31338 (3 ints in, reply id +100, 36-byte reply with a return code) and subsystem 9000
(72-byte request with a port and two `u64`, reply 9100), sent to the task's special port 7
(`TASK_SEATBELT_PORT`). The descriptors name the events *Substrate Daemon Detected*, so the expected
peer is Cydia Substrate's `substrated`. The exact daemon build is not confirmed (no public source).
*Confidence: medium.*

**XPC (J14).** This explains the new `xpc_pipe_*` / `mach_ports_lookup` imports noted in
[6.27](../versions/6.27.md#new-mach--xpc-surface): they are used only for the Dopamine `jbserver`
probe.

## 3. RootHide and developer mode (J19, J20)

Layout: see [structures.md#roothide-report](../structures.md#roothide-report).

Driver `0x3E8F10` (8), task `0x3F32B0`; oxide `0x4E3AB0`/`0x4E5218`/`0x4EBDBC`, task `0x4EE02C`.
Disabled by `disable_detect_roothide=true`. Thresholds and files come from config (§5).

**Reboot-file rule (`0x3EA640`, emulated with 10 scenarios, high confidence):**

1. `kernelBT` = `sysctl(KERN_BOOTTIME)`.
2. For each file in `roothide_userspace_reboot_files`, raw `lstat` (`0x3955D0`): `mt` = `st_mtime`,
   `bt` = `st_birthtime`, `diff = time − kernelBT`.
3. A file is a *hit* if its time ≥ 1 and `diff > roothide_min_gap_from_boot_sec` (90 s), i.e. the file
   was (re)created well after the kernel booted, as happens after a userspace reboot.
4. Birth times first: if ≥ `roothide_min_files_to_detect` (3) hits, sort them (`qsort` `0x3F3230`) and
   detect if any 3 consecutive hits lie within `roothide_files_max_spread_sec` (30 s)
   (`difftime(a[i+2], a[i]) ≤ 30`). Otherwise the same test on `mt`. The two counts are never combined.
5. Result JSON (`qword_6B3640`): `{kernelBT, detectByMtAndBt: {<hash(path)>: {mt, bt, mtDiff, btDiff}, …,
   numberOfMtHits, numberOfBtHits, isDetected}}`, sent as `jailbreakBypassMtBtInfo`.

**Developer-mode contradiction (`0x3F1074`, emu):** iOS ≥ 16 (`0x49956C`) **and**
`security.mac.amfi.developer_mode_status == 0` **and** raw `statfs("/Developer")` succeeds with
`f_mntonname == "/Developer"` (a DDI is mounted although developer mode is off).

**Event selection (`0x3E8F10`, 12 emulated combinations):**

| Condition | Event |
|---|---|
| `enforce_detect_roothide=true` and iOS 15.0–15.8.x or 16.0–16.6.1, reboot-file hit | `9d89…_f57c8b779319016` "Jailbreak Bypass Detected By OS" |
| same, developer-mode mismatch only | `9d89…_b59486668b28110` "…Detected Mismatch" |
| otherwise, reboot-file hit | `8ff36bfd928515f5_eb14efac3089875` (analytics) |
| otherwise, developer-mode mismatch | `8ff36bfd928515f5_87f9979eb7648b4` (analytics) |

```mermaid
flowchart TD
    S["RootHide task (8: 0x3F32B0, O: 0x4EE02C)"] --> DIS{"disable_detect_roothide?"}
    DIS -- true --> NONE["no check"]
    DIS -- "false / absent" --> RB["reboot-file rule 0x3EA640:<br/>3 files re-created within 30 s, more than 90 s after KERN_BOOTTIME<br/>(birth times first, then modification times)"]
    DIS -- "false / absent" --> DM["developer-mode contradiction 0x3F1074:<br/>iOS 16+, developer_mode_status = 0, /Developer mounted"]
    RB --> ANY{"reboot-file hit?"}
    DM --> ANY2{"mismatch?"}
    ANY -- yes --> ESC{"enforce_detect_roothide and<br/>iOS 15.0-15.8.x or 16.0-16.6.1?"}
    ANY -- no --> ANY2
    ANY2 -- no --> CLEAN["no event"]
    ANY2 -- yes --> ESC2{"enforce_detect_roothide and<br/>iOS in range?"}
    ESC -- yes --> E1["9d89423e2abd318e_f57c8b779319016<br/>JailbreakBypassDetected (enforced)"]
    ESC -- no --> A1["8ff36bfd928515f5_eb14efac3089875<br/>analytics"]
    ESC2 -- yes --> E2["9d89423e2abd318e_b59486668b28110"]
    ESC2 -- no --> A2["8ff36bfd928515f5_87f9979eb7648b4<br/>analytics"]
```

If both fire, only the reboot-file event is sent. Neither `enforce_detect_roothide` nor
`disable_detect_roothide` is present in the 8ballpool / oxide configs, so in practice only the
analytics family `8ff36bfd` is emitted. The iOS ranges match the RootHide/Dopamine-supported range
*(hypothesis)*.

## 4. JB-bypass (anti-hiding) detection and history

Layout: see [structures.md#ad-fuse-const](../structures.md#ad-fuse-const).

| ID | What | 8 | O | M | Reason | Sub-ID |
|---|---|---|---|---|---|---|
| J21 | any `jailbreak_bypass_file_paths` exists | `0x4581A0` (t `0x45FCEC`) | `0x5A747C` | `0x50A9CC` | 400000/500000 | `_5a7f4f571eb8cb6`, `_4e2ae000d8e5a6d {data=paths}` |
| J22 | loaded image matches `jailbreak_bypass_module_paths` or contains a `…substring_module_paths` entry | `0x458E84` → `0x459254`/`0x4598B4` | `0x5A81AC` | `0x50B480` | 300000/200000 | `_5b6b2bd8f92c51e`, `_4e2ae000d8e5a6d` |
| J23 | `JailbreakBypassHistory` `{jb_detected, jb_detected_launch, jb_launch_number, jb_fused_token, jb_reason}`; recorder `0x45DEB4` (hub topic 142), re-raise `0x45B348` (t `0x454660`) | yes | `0x5AA60C` | — | 1400000 | `_4bbfe6a21acb632 {jbPersistInfo}` |

`__ad_fuse_const` bytes are read one each by the JB-bypass checks: +0x21 by the file-path check J21
(`0x458304` in `0x4581A0`), +0x22 by the module-path check J22 (`0x459030` in `0x458E84`), +0x23 by the
RWX-page check (`0x45AF34` in `0x45AEFC`), and +0x24 by the root-check queue setup (`0x467094` in
`ad_rootcheck_init_queue` `0x466EE4`). They are zero in 8ballpool; their
meaning is open ([boot-and-modules §3](../architecture/boot-and-modules-6.27.md#3-config-and-state)).

## 5. Decoded configuration values

Identical in 8ballpool and oxide (6.27). Marriott (6.26) differences are noted.

**`rootcheck_ios_jailbreak_paths`** (56 entries; Marriott 53 — lacks `palera1nLoader.app`,
`/Applications/Sileo.app`, `/var/jb`):

```
/Applications/Cydia.app                      /private/var/tmp/cydia.log
/usr/libexec/cydia/                          /var/lib/cydia/            /private/var/lib/cydia/
/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist
/Applications/checkra1n.app                  /private/var/checkra1n.dmg  /var/checkra1n.dmg
/cores/binpack/Applications/palera1nLoader.app
/.installed_unc0ver (×2)                     /usr/lib/libkrw/1_unc0ver.dylib (×2)
/usr/libexec/sftp-server  /bin/bash  /bin/sh
/Applications/{blackra1n,FakeCarrier,Icy,IntelliScreen,MxTube,RockApp,SBSettings,WinterBoard}.app
/private/var/lib/apt/  /var/cache/apt/  /var/lib/apt/  /var/log/syslog  /etc/apt/
/usr/bin/ssh  /usr/sbin/sshd  /etc/ssh/sshd_config  /usr/libexec/ssh-keysign  /var/dropbear
/private/var/mobile/Library/WebKit/org.coolstar.SileoStore
/private/var/mobile/Library/Sileo            /Applications/Sileo.app
/var/jb  /private/var/mobileLibrary/SBSettingsThemes/  /private/var/stash/
/System/Library/LaunchDaemons/com.ikey.bbot.plist
/var/log/jailbreakd-stderr.log  /var/log/jailbreakd-stdout.log  /var/lib/dpkg/status
/usr/bin/cycript  /usr/local/bin/cycript  /usr/lib/libcycript.dylib  /usr/sbin/frida-server
/var/containers/Bundle/tweaksupport/Applications
/Library/MobileSubstrate/MobileSubstrate.dylib  /Library/MobileSubstrate/DynamicLibraries
/usr/lib/substitute-inserter.dylib  /usr/lib/substitute-loader.dylib  /usr/lib/tweakloader.dylib
/Library/Frameworks/CydiaSubstrate.framework
```

**`rootcheck_ios_jailbreak_symlinks`** (16; Marriott 15, no `/var/jb`):
`/Applications`, `/var/stash/Library/Ringtones`, `/var/stash/Library/Wallpaper`,
`/var/stash/usr/{include,libexec,share,arm-apple-darwin9}`, `/var/profile`, `/var/Apps`, `/var/bin`,
`/var/sbin`, `/var/LIB`, `/var/ulb`, `/var/libexec`, `/var/lib/undecimus/apt`, `/var/jb`.

**`jailbreak_bypass_file_paths`** (86, identical in all three apps). Tools covered: A-Bypass
(`/Library/BawAppie/ABypass/`, `ABDYLD.dylib`, `ABSubLoader.dylib`), Liberty, tsProtector, Hestia,
`libkrw`, `mrybootstrap`/`libmryipc`, Shadow (`Shadow.dylib`, `Shadow.framework`, `/usr/local/bin/shdw`),
FlyJB (`FJDobby`, `FJHooker.dylib`), HideJB, AppSync Unified (`asu_inject`), Substrate / cycript
(`cynject`, `cycc`, `SubstrateBootstrap.dylib`, `libsubstrate.dylib`), SSL Kill Switch 1/2, Substitute,
in-app-purchase crackers (myiapcracker, LocalIAPStore(13), IAPFree, IAPCrazy), FLEX / Flex 3 / FlexList,
and SplashBoard snapshots / caches / preferences of `com.roothide.manager`, `com.roothide.patcher`,
`org.coolstar.SileoStore`, `ru.domo.cocoatop64`, `ws.hbang.Terminal`, `xyz.willy.Zebra`,
`com.hackermist.SDImageCache`. Full list: `data/6.27/<build>/detection_summary.json`.

**`jailbreak_bypass_module_paths`** (42): the dylib subset of the list above.

**`jailbreak_bypass_substring_module_paths`** (6.27 only): `/usr/lib/systemhook`, `/basebin/systemhook`,
`/usr/lib/roothideinit.dylib`, `fakelib/libobjc-trampolines.dylib`.

**`jailbreak_bypass_jbroot_file_paths`** (6.27 only): `/var/mobile/Library/RootHide/RootHideConfig.plist`.

**RootHide** (6.27 only): `roothide_userspace_reboot_files` =
`/private/var/mobile/Library/UserConfigurationProfiles/PublicInfo/Truth.plist`, `/private/var/run/syslog`,
`/private/var/preferences/Logging/Subsystems/com.apple.WiFiPolicy.plist`,
`/private/var/preferences/SystemConfiguration/preferences.plist`; `roothide_min_gap_from_boot_sec = 90`,
`roothide_files_max_spread_sec = 30`, `roothide_min_files_to_detect = 3`.

**Scheduling** (8ballpool trigger table `0ccd86f2…`): root-check `0/4`, JB history `0/2`, other JB
tasks `0/3`…`0/6` (recurrence / first-run delay in seconds;
[modules-and-scheduling §3](../features/modules-and-scheduling.md#3-security-check-trigger-tables)).

## 6. Changes vs older notes

| Topic | Older docs | 6.27 |
|---|---|---|
| JB path lists | hard-coded, `stat`/`access` | fused config, raw syscall wrappers |
| `ptrace` | 13 sites (6.26.11471) | 1 site, config-gated ([anti-debug](anti-debug-6.27.md)) |
| fork detection | present | gone |
| New in 6.27 | — | Dopamine `jbserver` XPC, jbroot paths, RootHide reboot heuristic, developer-mode check, JB env-var scan, `lstat` inline-hook bit, JB history with reason codes |
| 6.26.10882 already had | — | `cy:` lookup, seatbelt/substrated probe, SSH, RWX, port sweep, bypass files/modules |
