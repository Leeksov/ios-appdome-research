# Anti-hook, anti-Frida, injection and swizzling — 6.27 (with 6.26.10882)

Addresses: `8` = 6.27.1 (8ballpool), `O` = 6.27.12320 (oxide), `M` = 6.26.10882 (Marriott).
Rows H1–H18 in the [detection matrix](detection-matrix.md#3-anti-hook-anti-frida-injection).
Older notes: [anti-frida-ssl](anti-frida-ssl.md) (5.26), [dyld-checks](dyld-checks.md) (5.26).

## 1. Syscall hardening

There is no inline `svc` anywhere in `__text`, `__stubs` or `__CFF`. Sensitive libc calls go through
**hardened wrappers**: each wrapper resolves the `libsystem_kernel` symbol itself and checks that the
stub's second instruction is `svc #0x80` (`ad_resolve_libc_checked`, 8 `0x2E60B8`; O `0x348E9C`;
M `0x1E961C`). A mismatch reports `dbf40d1c4fbf5e2d_22a107ad70d4eeb {symbol, reason, addrHex}`
("Symbol is hooked since svc #80 instruction isn't the second instruction") and `048f9d9ad21bc137`
("The integrity of libsystem_kernel.dylib is compromised"). Both are enforced in all three apps.

| Wrapper (8) | Function |
|---|---|
| `0x39359C` | `statfs` |
| `0x394040` / `0x394B1C` | `__open` / `__close` |
| `0x3955D0` / `0x396094` | `lstat` / `stat` |
| `0x396B70` | `__exit` (used by `ad_kill_app`) |
| `0x39791C` / `0x3983D0` / `0x398EBC` | `socket` / `__connect` / `__bind` |
| `0x399998` / `0x39A45C` | `setsockopt` / `getsockopt` |
| `0x39AF48` | `__fcntl` (+ `__ioctl`) |
| `0x39C504` / `0x39DB2C` / `0x39E60C` | `poll` / `lseek` / `read` (+ `clonefileat`) |
| `0x39FC1C` / `0x3A0738` / `0x3A1284` | `sendmsg` / `__mmap` / `__munmap` |

Oxide adds `__proc_info`. `0x3A10E4` is not a wrapper but a split-off piece of the AES key expansion
used to decrypt the symbol name inside the `__mmap` wrapper. Consequence: hooking libc `open`, `stat`
or `fcntl` does not change what libloader sees; hooking the kernel stub is detected.

Decoy binds: `ad_early_bind_libsystem` (`0x471758`) overwrites several GOT slots whose bind-table
names are misleading (`0x604080`/`0x604128` labelled `__os_log_default` → `free`/`lstat`,
`0x604138` `_mach_task_self_` → `mach_vm_region`, `0x604140` → `strcmp`, `0x604148` → `task_threads`,
`0x604150` → `thread_get_state`). IDA's labels for these slots are wrong.

## 2. Hook-framework detection

**Signatures (H2).** 8 `0x3BBADC` → `0x3BCE78` (task `0x3BB510`), O `0x4BCAB0` (signatures `0x4B7FE4`;
oxide task 16 `0x4BF518` runs it, trigger `15/10`), M `0x3D1FB0` → `0x3C4808`/`0x3C54E8`. Raw
`lseek`/`read` of loaded images, matching code signatures of **Dobby, Substrate, Substitute, ElleKit,
Fishhook, Libhooker, Frida-Gum**. M additionally looks up exported hook symbols (`0x3EED8C`):
`_DobbyHook`, `_MSHookFunction`, `_substitute_hook_functions`, `_EKHookFunction`, `_rebind_symbols`,
`_LHHookFunctions`, `_gum_interceptor_replace`. Event `2b2c98ca9fb278a5` /
`_4b3c314755c8a68 {hookFramework, functionName, functionCount, libraryName, libraryCount}`.
Whitelist `detect_hook_frameworks_whitelist_libs` is empty in all apps. M also has
`f675b33dc35619b5` *HookDetectedWithoutFramework* (analytics).

**Disk-vs-memory code compare (H4).** Bus 63 handler `0x3D9C74` → `0x2E1850` → per image
`0x3D9DE4`:

* image in the dyld shared cache (`0x2DC290`, range from `task_info(TASK_DYLD_INFO)` `0x2DBBD0`) → compare
  with the on-disk `dyld_shared_cache_arm64[e]` and its subcaches (`com.apple.dyld` and the preboot
  Cryptex), via inline MIG `mach_vm_region` (`0x3A522C`, id 4816; used on iOS ≥ 15.7);
* otherwise raw `open`/`stat`/`mmap` of the image file (`0x3D7430`), `0x3D7604` walks `LC_SYMTAB` /
  `LC_DYSYMTAB` / `LC_SEGMENT_64`, **skips the `LC_ENCRYPTION_INFO_64` range**, and for every defined
  text symbol calls `0x3DAE54(disk, memory, symbol)` = per-function code compare. Hooked
  `(function, image)` pairs are collected by `0x3D4504` and reported as `2b2c98ca`.

Image set: `fusetime_libs` (8: `pool`, Firebase*, Google*, AppLovin, InMobi, Moloco, BigoADS, AdSurge,
`OMSDK_Appodeal`, `libloader`, …) plus `detect_frameworks_alternate_shared_cache_folders`.

**`62fb2dfe750c5340` is *HookFrameworkError*** ("Error detecting hook frameworks", analytics only in all
apps): every reason code is a **scanner failure**, not a detection.

| Reason | Where (8) | Meaning | Conf. |
|---|---|---|---|
| 2439 | `0x3D59B0` | embedded Capstone ARM64 init failed (`cs_open` `0x2B7BC4`, `cs_option` `0x2B7D94`) | high |
| 9863 | `0x3D9DE4` | per-image comparison returned false | high |
| 1847 | `0x3D8CD8` | exec segment is not one `mach_vm_region` / query failed | medium |
| 1928 | `0x3DFBF8` | address not inside a mapped exec region | medium |
| 5834 | `0x3E0AF0` (`_fd11ca1b9d30b97` + data) | `__LINKEDIT` check failure | low–medium |
| 5729 | `0x3DE1B0` | loaded-image enumeration (`0x2E09CC`/`0x3DEF28`, `fusetime_libs` filter) failed | low–medium |
| 3967, 2736 | `0x3DAE54` | per-function compare callback failures | low–medium |
| 9573, 3523 | `0x3C3FEC`, `0x3CAD20` | shared-cache stage: file unusable / header magic `dyld_v1` mismatch | low–medium |

## 3. Frida (M, O — absent from 8ballpool)

Oxide module task `0x447778`/`0x447F1C`; Marriott tests `AntiFrida` (`0x334874`/`0x3357D0`),
`AntiFridaCustomMemScan`, `AntiFridaCustomSocket`.

| ID | Check | O | M | Event |
|---|---|---|---|---|
| H5 | thread names `frida-main-loop`, `frida-gadget`, `frida-server`, `pool-frida`, `gum-js-loop`, `gum-exceptor-worker`, `pool-spawner`, `gmain`, `gdbus` | `0x43AE5C` → `0x43C8B0` | `0x336A9C` | `bd63e6d74c0833fc_48215c9c48d2e9e` |
| H6 | memory regions (`vm_region_recurse`, `dladdr`, `proc_regionfilename`): `*frida*.dylib`, `*frida-server*`, tagged anonymous exec regions | `0x4411A0` → `0x445B1C` | `0x33EFA4` | `bd63…_3677b6fff9324ab` |
| H7 | `opendir` of `/Library/Caches`, `/tmp`, `/usr/lib/frida`, app Data containers looking for `.dylib` | `0x445F24` → `0x446DB8` | `0x348104` | `bd63…_7314511e0d4376f` |
| H8 | localhost port probe: `GET /ws` with `Sec-WebSocket-Key: 8K3P8D93p3DrGQ8knveCog==` (User-Agent `Frida/15.1.14`, host `lolcathost`), expects `101 Switching Protocols` | `0x447138` → `0x4473C4`, `0x4493D8`/`0x4496B0` | `0x349AC4` (+`0x331584`) | `bd63…_0e18fbaf5b299b6` |
| H9 | in-memory `:frida:rpc` scan | `0x44E0E4` (task `0x44B9AC`), `0x44F750` | `0x34A680` | status, topic 104 |
| H10 | `getpeereid` + `proc_pidfdinfo` on socket fds | `0x451E30`/`0x454250` (task `0x452B5C`) | `0x353EF0`/`0x3542E8` | status, topics 101/103 |
| — | decoy thread `frida-gadget-tcp-%u` | `0x43CC48` | — | — |

**Status dispatcher (H11, emulated on O).** `0x44A134(eventId, status)`: reason 1 = "Frida spawn
detected", 2 = "attach", 3 = "server only", else unknown. Topic 104 (`:frida:rpc`, `getpeereid`) →
`0x449D98` → `14730750a3da94b2` *FridaAttachDetected*; topic 101 → `0x449BFC` → `14730750` with the
passed status; topic 103 → `0x454308` → `eb5f540f99f4613a` *FridaSpawnDetected*.
`60444f01840f2c19` *FridaCustomDetected* is accepted but **never produced** in 12320. M routes the same
through hub topic 95/97/98 (`0x34DE64`).

## 4. Injected code

| ID | Check | O | M | Event |
|---|---|---|---|---|
| H12 | each thread's start routine must lie in an allowed image (`AntiInjectionLibsWhitelist`) | `0x456FD0` → `0x457938` (task `0x458584`/`0x458D18`) | `0x357BA4` → `0x35BAC8` | `5d0c5b352c22a37e_2d0fd378244aabf` *CodeInjectionDetected* |
| H13 | thread start address outside every loaded image | `0x456B98` → `0x4580F4` | `0x35B414` | `5d0c5b35…_40e29de405a8742` |
| H14 | "Task Injection check was prevented from completing" | — | `0x357AE0` | `5d0c5b35…_8300…` (6.26 only) |
| H15 | `task_info(TASK_EXTMOD_INFO = 19)`: counts of `task_for_pid`, `thread_create`, `thread_set_state` performed by other processes | `0xBB9DE4` (task `0xBB8544`) | `0xA342E8` (AntiShellcode) | `ecc9dac88c78306c_9c1374e9609d1be` *InjectedShellCodeDetected*, `e234b7eee9f35a3b` analytics |

`AntiInjectionLibsWhitelist` values: 8ballpool `*/AllowMeSDK*`, `*/USDK*`, `*/UnicoSdk*`; oxide and
Marriott: `DTXConnectionServices`, `SFUIText.ttf`, `/Library/Caches/cy-*.dylib`,
`*/libobjc-trampolines.dylib`, `…/libloader.framework/libloader`, `PDFKit.axbundle`, `/*/lib/dyld`,
`…/Library/Caches/*`, `.plist-cache.*`, `/usr/libexec/substrated`, `/usr/lib/libsubstrate.dylib`.

## 5. ObjC method swizzling

H16: 8 `0x3823C4` + `0x384C4C` (tasks `0x37D1D0`, `0x37E5E0`, `0x38E2B8`), O `0x46EAB0` (tasks
`0x4662F8`, `0x467AD8`, `0x47847C`), M `0x362984`/`0x365594` (tests `AntiSwizzling{App,All,Custom}ClassesTest`).
Enumerates classes with `objc_copyRealizedClassList` / `objc_copyClassNamesForImage` /
`class_getImageName`, finds the image owning each IMP (`dladdr` `0x380558` or `proc_regionfilename`
`0x37F6FC`) and compares with the expected owner. Modes: App, Library, All, Custom.

Event selection (`0x384C4C`): if `input["libToClassMethods"]` is non-empty, an aggregated dict
("Detected %lu swizzled methods across %lu classes in %lu libraries") goes to `395ac3020f2124ef`
*MethodSwizzlingDetectedInformational* (analytics); otherwise `bbd82adb95281542_39d498aaeea12b2`
*MethodSwizzlingDetected* (enforced in M and 8). H17: tampering with the detector's own config →
`bbd82adb…_41b56e78a1669b2`.

Config (8ballpool, real names recovered from Marriott's 6.26 config):

| Key | Value |
|---|---|
| `AntiSwizzlingAppSelrefs` | per-class selector map of the app (2 760 classes; 4.9 MB) |
| `AntiSwizzlingKnownMaliciousSwizzlingLibs` | the 42 JB-bypass dylibs + `*MobileSubstrate*`, `*CydiaSubstrate*`, `*libcycript*`, `*cynject*`, `*substitute*` |
| `AntiSwizzlingAllowedLibs` (9) | `SFUIText.ttf`, `DTXConnectionServices`, `…/libloader.framework/libloader`, `/*/lib/dyld`, `…/Library/Caches/*` (root, mobile), `PDFKit.axbundle`, `.plist-cache.*`, `*/libobjc-trampolines.dylib` |
| `AntiSwizzlingStacktraceElements` | 10 |
| `AntiSwizzlingCustomClassesOnly` | false |
| `AntiSwizzlingAppLibs` / `…AppSignatureIdentifiers` / `…LoadLibCommands` | 30 / 30 / 139 entries |
| `IgnoredObjcClasses` | `Core_Ui.NavigationStackRouter` |
| oxide `SwizzledCustomClassSdkListFile` | `["DEVICE_FINGERPRINT_MANIPULATION"]` |

Appdome's own swizzles are whitelisted: the only `method_setImplementation` caller is
`ad_swizzle_method` (`0x309370`), reached through `ad_swizzle_and_record` (`0x30911C`), which posts an
`ADSwizzleRecord` to hub topic 61 (handler `0x38A758`). See [objc-surface](../architecture/objc-surface-6.27.md).

## 6. Robustness notes (static view)

* Hooking libc or the kernel stubs is detected (§1); patching libloader code corrupts all strings and
  the kill-path symbol name ([integrity](integrity-6.27.md#3-silent-code-binding)).
* A hook framework that is not one of the seven signatures can still be caught by the disk-vs-memory
  compare, but only for images in `fusetime_libs` / the shared cache.
* In oxide every hook/Frida/swizzle event is analytics-only; only the integrity family enforces.
