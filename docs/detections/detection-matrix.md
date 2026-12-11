# Detection matrix — 6.26.10882 / 6.27.1 / 6.27.12320

One row per detection mechanism found in the three analysed builds. This is the master
index. Each category links to a detail page:
[jailbreak](jailbreak-6.27.md) · [anti-debug](anti-debug-6.27.md) ·
[anti-hook / Frida](anti-hook-frida-6.27.md) · [integrity](integrity-6.27.md) ·
[environment](environment-6.27.md) · [network (6.26 / 6.27)](../architecture/network-6.27.md).

| Column | Build / app | Sample |
|---|---|---|
| **M** | 6.26.10882.75861 | `marriot` |
| **8** | 6.27.1.80302 | `8ballpool` |
| **O** | 6.27.12320.80479 | `oxide` |

* **Addresses** are unslid VAs in each build's own `libloader`. `→` = caller → worker; `(t …)` =
  the scheduler task / test entry that starts the check. `—` = mechanism absent from that build.
* **Event**: 6.27 ID format `<16-hex family>_<15-hex sub-ID>` (6.26 uses the same hashes at full
  32+32 hex; see [events-6.27](../architecture/events-6.27.md#2-event-ids)). A bare family is reported
  without a sub-ID.
* **Reaction** comes from each app's decoded event-descriptor file
  ([fused-config](../features/fused-config.md)), written as `E` enforce, `Q` quit after message,
  `S` show alert, `A` send analytics, `N` app notification only. Order is M / 8 / O.
  `·` = no descriptor for that family in that app (the event is created but nothing is configured
  for it). Kill path: `Q` → `ad_kill_app` (`syslog(LOG_INFO,"mka")` + `exit(-1)`); see
  [events-6.27 §3](../architecture/events-6.27.md#3-reactions).
* **Conf.**: `emu` = confirmed with Unicorn; `dec` = read in Hex-Rays on the deflattened IDB;
  `xref` = attributed by string/xref only; `hyp` = inference.

Machine-readable versions: [`data/detection_matrix.tsv`](../../data/detection_matrix.tsv) (mechanism × build),
`data/<ver>/<build>/event_map.tsv` (ID → emitter), [`data/events_all.txt`](../../data/events_all.txt)
(ID → descriptor name/code/message for all three apps).

## 1. Anti-debug

Detail: [anti-debug-6.27.md](anti-debug-6.27.md).

| # | Technique | M | 8 | O | Event | Config / input | Reaction M/8/O | Conf. |
|---|---|---|---|---|---|---|---|---|
| D1 | `task_get_exception_ports` (via `dlsym`, mask `0x3FE`): a port we hold no receive right for | `0x32DCE8`→`0x32DA80` | `0x378784`→`0x378378` | `0x438928`→`0x438544` | `3850ed6979e9bc7f_9a79c7cbc5ba3c5` `{reason=NativeDebuggerIsConnected}` | — | EQSA / EQSA / EQSA | emu |
| D2 | 1 s loop: `sysctl` `P_TRACED`, else `getppid()!=1`, else `isatty(1)` | `0x330968` | `0x379EF8` (thread `0x379EE0`) | `0x43A0B0` (loop `0x43A088`) | `3850ed69…_197debf77d5d0b2` | — | EQSA / EQSA / EQSA | emu |
| D3 | `ptrace(PT_DENY_ATTACH)` | BL `0x33117C` | `0x37A760` | `0x43A61C` | none | skipped if `anti_debugging_only_detection` | — | dec |
| D4 | `get-task-allow` entitlement | `0x32D694` | `0x37A464` (t `0x37A7D4`) | `0x43A638` (t `0x436D5C`) | `12f07a24fe3c75ab` DebuggableEntitlement | — | EQSA / EQSA / EQSA | dec |
| D5 | HW breakpoint/watchpoint watchdog: `task_threads` + `thread_get_state(ARM_DEBUG_STATE64)` bcr/bvr/wcr/wvr, canary thread name `iwerhg984hgsa0dg929b` | — | `0x2D74B8`→`0x2D9038`→`0x313908`/`0x312300`; report `0x2D9CA4` | `0x373B68`→`0x3748A4` | `6023e37a1f400563` `"HW debug state kind=… slot=… libloaderRva=…"` | — | · / A / A | dec |
| D6 | Prologue check of `thread_get_state` / `task_threads` (`vm_read_overwrite` + in-shared-cache test) | — | `0x311E74` | `0x39734C`, `0x399398` | `6023e37a…` kinds `thread_get_state_hooked`, `task_threads_hooked` | — | · / A / A | dec |
| D7 | **Active anti-debug**: `task_set_exception_ports(self,0x3FE,0)` kills debugger ports; 536-byte junk `mach_msg` to the debugger port (lldb spam); `EXC_BAD_INSTRUCTION` port; signal; `__dyld_debugger_notification` | `0x300DD8` (via `0x306448`), `0x302810`, `0x309DF0`→`0x30B510` (test ActiveAntiDebugging `0x307D48`) | — | `0x3FEA04` (t `0x405C04`), `0x404C9C`, `0x40891C`, `0x4072D4` | `9b181374fd2d1159`, `_ce481fb4e4ef4ce` | `disable_active_anti_debugging_{kill_mach_ports,spam_lldb,breakpoint_crash,hide_symbols,signal}` (M: `spam_lldb=true`) | EQSA / · / A | dec, parts hyp |
| D8 | `BRK` instruction scan in `__TEXT,__text` of loaded images | `0x3B9110` (DetectBreakpointInstructionTest) | — | `0x4B00D8`→`0x4B4D48` (t `0x4AE950`) | `51effd06768a26d6_98f1196c13bd4b0` | — | EQSA / · / A | dec |
| D9 | Mach exception server (`task_swap_exception_ports`, emulates faulting LDR/STR) | `0x22F180` (init phase 8) | `0x31BDFC`→`0x31BFA8`, **not started** (needs `bs` bit `0x8000`) | `0x34B684` | none | `bs` flag word | — | dec |
| D10 | Init hang guard: a once-init frozen > 20 s (debugger stop) | ? | `0x2E31D4`, `0x482814`, `0x35CD64` | present (IDs) | `792e6e77d89a8f2b_b5922f4d8082e7a` | — | EQA (kill) | dec |
| D11 | Task-overdue watchdog (`CNTVCT` deadlines of scheduler tasks) | ? | `0x2F99C0`/`0x2F84B0`→`0x2F8EE0`→`0x30A0A8`→`0x2F73D8` | present (IDs) | `792e…_ebc09be57ebbfb5`, `_1ad2dcee992ce88`; lock failures `_5cee888abc8f960`, `_504b748eae7ae73` | — | EQA (kill) | hyp (strong) |
| D12 | Guard thread: joiner kills the app if the worker thread exits | ? | `0x2E2C34`→`0x2E3598`→`0x2E37DC` | present (IDs) | `792e…_87f5d6f52ca77a7`, `_09d6fcb0477d7f7` | — | EQA (kill) | dec |
| D13 | Counter-frequency integrity: `CNTVCT` vs `gettimeofday`/`nanosleep`, `CNTFRQ_EL0` cached in a guarded handle | ? | `0x3A49F8` (thread `0x3A4F74`), calibrate `0x3A3F64` | (same code feeds Corellium check E6) | `792e…_9799c8356ce5084`, `_afde6f032dbfedc` | — | EQA (kill) | dec |

`792e6e77d89a8f2b_*` is the internal-error family (*SecurityThreadManipulation*); its descriptor is
`E Q A` without an alert in all three apps.

## 2. Jailbreak

Detail: [jailbreak-6.27.md](jailbreak-6.27.md).

### 2.1 Root-check bitmask — family `68e8d8774d68dcb4` (*JailbrokenDevice*)

6.26 reports **one** event with a reason string; 6.27 reports **one sub-ID per bit**. Producer /
reporter: M `0x511040`…`0x514D08` → `0xA0A1A0` (gated by `jailbreak_check_disable_security_check`);
8 producer `0x46715C` → `dword_6B5CBC`, reporter `0x4643E0` (t `0x46E974`); O reporter `0x5BA9C0`
(t `0x5C4D90`). Bit → sub-ID map is identical in 8 and O (emulated per bit on O).

| # | Bit | Technique | M | 8 | O | Sub-ID | Config | Reaction M/8/O | Conf. |
|---|---|---|---|---|---|---|---|---|---|
| J1 | `0x1` | JB files exist (raw `open`, then `stat`; `EACCES` = present) | `0x512274` | `0x467ED4` (filter `0x457DC0`) | `0x5C2430`/`0x5BE2D0` | `_b55baefa81b3b6c` `{jailbreakAppDetected, jailbreakApp}` | `rootcheck_ios_jailbreak_paths` (M 53, 8/O 56) | EQSA / EQSA / A | emu |
| J2 | `0x400` | more than one JB app (hyp.) | reason only | `0x467ED4` returns `0x401` | `0x5C2430` | `_70fe5293f3daab2` | same | same | emu (bit), hyp (meaning) |
| J3 | `0x4` | JB symlinks (raw `lstat`, `S_IFLNK`) | `0x51047C` (lstat `0x50A8E0`) | `0x464058`, `0x458128` | `0x5BA634` | `_dfa971c91e5ce03` | `rootcheck_ios_jailbreak_symlinks` (M 15, 8/O 16) | same | emu |
| J4 | `0x8` | sandbox write `/private/test_no2.txt` | `0x511040` (`NSFileManager`) | raw fd in `0x46715C` | `0x5BD548` (`NSFileManager`) | `_0ad5f2326e379e4` | — | same | emu |
| J5 | `0x10` | `canOpenURL` `cydia:// sileo:// zbra:// activator:// filzila:// ifile://` | `0x5125F4`/`0x514D08` | block `0x46E658` | `0x5C4AA0` | `_a9b3c23e195b380` | — | same | emu |
| J6 | `0x40` | dyld add-image callback + `dladdr`: MobileSubstrate, CydiaSubstrate, substitute-inserter/-loader, libcycript, cynject | `0x513928` | `0x46D428` | `0x5C388C` | `_d531bd245dbf280` | — | same | emu |
| J7 | `0x100` | inline hook of libc `lstat`: `*(u32*)(lstat+4) != 0x656B10B4 ^ 0xB16B00B5` (= `svc #0x80`) | reason "Compromised system library" (hyp.) | `0x46715C` @`0x4673A4` | same bit | `_3b4cf50698f549f` | — | same | dec + arithmetic |
| J8 | `0x800` | env vars `DYLD_INSERT_LIBRARIES`, `JB_ROOT_PATH`, `JB_PINFO_FLAGS`, `JB_TWEAKLOADER_PATH`, `JB_SANDBOX_EXTENSIONS` | `DYLD_INSERT_LIBRARIES` only | `0x4681FC` | `0x5BE5F8` | `_4db0611932b2eca` | — | same | emu |
| J9 | `0x1000` | `__fcntl` syscall stub hooked | — | check `0x2E3A34` | `0x5BD548` | `_189c7f1d84a745c` | — | same | emu |
| J10 | `0x2`, `0x20`, `0x200` | **no producer** in 6.27 (reporter branches dead) | reasons "Injected dyld libraries" / "Permissive syscalls" (hyp. mapping) | — | — | `_95af26e06a480a5` (0x20), `_173ed2b541834d7` (0x200) | — | — | dec |

### 2.2 Jailbreak probes and bypass detection — family `9d89423e2abd318e` (*JailbreakBypassDetected*)

Each probe also records a reason code via `ad_notify(142, …)` into *JailbreakBypassHistory*.

| # | Technique | M | 8 | O | Event | Reason | Config | Reaction M/8/O | Conf. |
|---|---|---|---|---|---|---|---|---|---|
| J11 | `bootstrap_look_up("cy:")` on the special bootstrap port | `0x50C118` (JailBreakLookup) | `0x459E30` (t `0x455448`) | `0x5A914C` (t `0x5B8EF8`) | `_5217ef2fac590ad` | 700000 | — | EQSA / EQSA / A | emu |
| J12 | `task_get_special_port(7)` (seatbelt) + raw MIG 31337/31338/9000 | `0x3614E4`/`0x36021C` | `0x37C134` | `0x465C14` | `_7ddd151c57e2366`, **`30eb28f2bed79840`** *SubstrateDetected* | 1600000 | — | A (Substrate) | dec |
| J13 | `bootstrap_look_up("cy:com.saurik.substrated")` | same | `0x37B550` | same | `_200d74a4bf5f23d`, **`a2b88e464958a591`** *SubstituteDetected* | 1500000 | — | A (Substitute) | dec |
| J14 | Dopamine `jbserver`: `mach_ports_lookup` → `xpc_pipe_create_from_port` → `{jb-domain:1, action:1}` → `"root-path"` | — | `0x460A70` (t `0x45623C`) | `0x5B6634` (t `0x5B1F30`) | `_4f16f3752ef2aae` | 1000000 | — | · / EQSA / A | dec |
| J15 | jbroot-prefixed files | — | `0x462CE4`/`0x462FE8` | `0x5B885C`→`0x5B8B58` | `_45a0ef9ceb41872` | 1100000 | `jailbreak_bypass_jbroot_file_paths` | · / EQSA / A | dec |
| J16 | raw `bind(0.0.0.0:22)` → `EADDRINUSE` (SSH) | `0x50D308` (JailBreakSSH) | `0x45AB8C` (t `0x456FFC`) | `0x5A9E58` (t `0x5AEFC4`) | `_7b5426b5089ae3d` | 800000 | — | EQSA / EQSA / A | emu |
| J17 | RWX `vm_allocate`+`vm_protect`, `vm_region_64` prot 7 | `0x50D6EC` | `0x45AEFC` (t `0x4632D4`) | `0x5AA19C` (t `0x5B077C`) | `_e09c266404c9ad5` | 600000 | — | same | dec |
| J18 | port sweep: raw `bind` 1001–65535, then non-blocking `connect`+`poll` on busy ports | `0x3B7528` (DetectBootstrapJBTest) | `0x3B7750` (t `0x3B7188`) | `0x4AC6CC`→`0x4AE504`/`0x4AE798` | `_d1003e2cff2aa35`, **`79a592ddc6015adf`** *RootHideBootstrapDetected* | 900000 | — | A (79a592dd) | emu |
| J19 | **RootHide** userspace-reboot heuristic: `KERN_BOOTTIME` vs raw-`lstat` birth/mod times | — | `0x3E8F10`/`0x3EA640` (t `0x3F32B0`) | `0x4E3AB0`/`0x4E5218` (t `0x4EE02C`) | `8ff36bfd928515f5_eb14efac3089875` (analytics) or `9d89…_f57c8b779319016` (escalated) | 1200000 | `roothide_userspace_reboot_files`, `roothide_min_gap_from_boot_sec=90`, `roothide_files_max_spread_sec=30`, `roothide_min_files_to_detect=3`, `enforce_detect_roothide`, `disable_detect_roothide` | 8ff36: · / A / A | emu |
| J20 | Developer-mode contradiction: iOS ≥ 16, `developer_mode_status==0`, but `/Developer` mounted | — | `0x3F1074` | `0x4EBDBC` | `8ff36bfd…_87f9979eb7648b4` or `9d89…_b59486668b28110` | 1300000 | same | same | emu |
| J21 | JB-bypass tool files exist | `0x50A9CC` (JailBreakHidingToolsFile) | `0x4581A0` (t `0x45FCEC`) | `0x5A747C` (t `0x5B4EC8`) | `_5a7f4f571eb8cb6`, `_4e2ae000d8e5a6d {data=paths}` | 400000/500000 | `jailbreak_bypass_file_paths` (86) | EQSA / EQSA / A | dec |
| J22 | JB-bypass modules loaded (exact + substring) | `0x50B480` (JailBreakHidingLoadedModule) | `0x458E84`→`0x459254`/`0x4598B4` | `0x5A81AC` | `_5b6b2bd8f92c51e`, `_4e2ae000d8e5a6d` | 300000/200000 | `jailbreak_bypass_module_paths` (42), `jailbreak_bypass_substring_module_paths` (4) | same | dec |
| J23 | **JailbreakBypassHistory**: re-raise a detection from an earlier launch | — | `0x45B348` (t `0x454660`), recorder `0x45DEB4` (hub topic 142) | `0x5AA60C` (t `0x5B36E4`) | `_4bbfe6a21acb632 {jbPersistInfo}` | 1400000 | — (`__ad_fuse_const` +0x21..+0x23 are read by J21/J22/RWX, not here) | · / EQSA / A | dec |

The `9d89` escalation in J19/J20 only happens with `enforce_detect_roothide=true` **and**
iOS 15.0–15.8.x or 16.0–16.6.1; neither key is present in the 8 / O configs, so only `8ff36bfd`
(*JailbreakBypassAnalytics*, analytics-only) is emitted there.

## 3. Anti-hook, anti-Frida, injection

Detail: [anti-hook-frida-6.27.md](anti-hook-frida-6.27.md).

| # | Technique | M | 8 | O | Event | Config | Reaction M/8/O | Conf. |
|---|---|---|---|---|---|---|---|---|
| H1 | `libsystem_kernel` stub: 2nd instruction must be `svc #0x80` (every hardened wrapper resolves through it) | `0x1E961C` | `0x2E60B8` (+`0x2E3B4C`, `0x2E3A34`) | `0x348E9C` | `dbf40d1c4fbf5e2d_22a107ad70d4eeb {symbol, reason, addrHex}`, `048f9d9ad21bc137` | — | EQSA / EQSA / EQSA | dec + emu |
| H2 | Hook-framework signatures (raw `lseek`/`read`): Dobby, Substrate, Substitute, ElleKit, Fishhook, Libhooker, Frida-Gum | `0x3D1FB0`→`0x3C4808`/`0x3C54E8`; exported hook symbols `0x3EED8C` | `0x3BBADC`→`0x3BCE78` (t `0x3BB510`) | `0x4BCAB0` (sigs `0x4B7FE4`; t 16 `0x4BF518`) | `2b2c98ca9fb278a5`, `_4b3c314755c8a68 {hookFramework, functionName/Count, libraryName/Count}` | `detect_hook_frameworks_whitelist_libs` (= `[]`) | EQSA / EQSA / A | dec |
| H3 | Hook found but no known framework | `0x3C4808` path | — | — | `f675b33dc35619b5` HookDetectedWithoutFramework | — | A / · / · | xref |
| H4 | Per-image disk-vs-memory code compare (own Capstone, on-disk Mach-O walk skipping `LC_ENCRYPTION_INFO`) and dyld shared cache disk-vs-memory (subcaches, Cryptex) | `0x3D5834`, `0x3E24F4`, `0x3D24FC`, `0x3EE8A4` | `0x3D9C74` (hub topic 63) → `0x3D9DE4` → `0x3D7604` → cb `0x3DAE54`; cache `0x3C2074`/`0x3C3FEC`/`0x3CAD20` | `0x4C1BB4` … `0x4E2A54` (paths `0x4C6FE4`) | hooks found → `2b2c98ca` (via `0x3D4504`); **scanner failures** → `62fb2dfe750c5340`, `_fd11ca1b9d30b97` (*HookFrameworkError*) | `fusetime_libs` (`lHkX…`), `detect_frameworks_alternate_shared_cache_folders` | 62fb: A / A / A | dec |
| H5 | Frida thread names (`frida-main-loop`, `frida-gadget`, `gum-js-loop`, `pool-spawner`, `gmain`, `gdbus`, …) | `0x336A9C` | — | `0x43AE5C`→`0x43C8B0` | `bd63e6d74c0833fc_48215c9c48d2e9e` | `ANTI_FRIDA` doc | EQSA / · / A | dec |
| H6 | Frida memory regions (`*frida*.dylib`, tagged anonymous exec) | `0x33EFA4` | — | `0x4411A0`→`0x445B1C` | `bd63…_3677b6fff9324ab` | | same | dec |
| H7 | Frida files in `/Library/Caches`, `/tmp`, `/usr/lib/frida`, app containers | `0x348104` | — | `0x445F24`→`0x446DB8` | `bd63…_7314511e0d4376f` | | same | dec |
| H8 | Frida ports: `127.0.0.1` scan + `GET /ws` WebSocket handshake expecting `101 Switching Protocols` | `0x349AC4` (+`0x331584`) | — | `0x447138`→`0x4473C4`, `0x4493D8`/`0x4496B0` | `bd63…_0e18fbaf5b299b6` | | same | dec |
| H9 | `:frida:rpc` in-memory scan | `0x34A680` (AntiFridaCustomMemScan) | — | `0x44E0E4` (t `0x44B9AC`), `0x44F750` | status → `14730750a3da94b2` FridaAttach (topic 104) | | EQSA / · / A | emu (O) |
| H10 | `getpeereid` + `proc_pidfdinfo` on socket fds | `0x353EF0`/`0x3542E8` (AntiFridaCustomSocket) | — | `0x451E30`/`0x454250` (t `0x452B5C`) | `14730750` attach; `eb5f540f99f4613a` FridaSpawn (topic 103) | | EQSA / · / A | emu (O) |
| H11 | Frida status dispatcher (1 spawn, 2 attach, 3 server-only) | hub topic 95/97/98 (`0x34DE64`) | — | `0x44A134`, `0x449BFC`, `0x449064`, `0x454308` | `14730750`, `eb5f540f`, `60444f01840f2c19` FridaCustom (**never produced in O**) | | EQSA / · / A | emu (O) |
| H12 | Injected threads: start routine's code not in an allowed image | `0x357BA4`→`0x35BAC8` | — | `0x456FD0`→`0x457938` (t `0x458584`) | `5d0c5b352c22a37e_2d0fd378244aabf` | `AntiInjectionLibsWhitelist` | EQSA / · / A | dec |
| H13 | Thread start address outside every image | `0x35B414` | — | `0x456B98`→`0x4580F4` | `5d0c5b35…_40e29de405a8742` | | same | dec |
| H14 | "Task Injection check was prevented from completing" | `0x357AE0` | — | — | `5d0c5b35…_8300…` | | EQSA / · / · | xref |
| H15 | `task_info(TASK_EXTMOD_INFO)` counters (`task_for_pid`, `thread_create`, `thread_set_state` by others) | `0xA342E8` (AntiShellcode) | — | `0xBB9DE4` (t `0xBB8544`) | `ecc9dac88c78306c_9c1374e9609d1be` InjectedShellCode; `e234b7eee9f35a3b` analytics | | EQSA / · / A | dec |
| H16 | ObjC swizzling: IMP owner image (`dladdr` / `proc_regionfilename`) for App / Library / All / Custom classes | `0x362984`/`0x365594` | `0x3823C4`+`0x384C4C` (t `0x37D1D0`, `0x37E5E0`, `0x38E2B8`) | `0x46EAB0` (t `0x4662F8`, `0x467AD8`, `0x47847C`) | `bbd82adb95281542_39d498aaeea12b2` (enforced) or `395ac3020f2124ef` (*Informational*, when `libToClassMethods` non-empty) | `AntiSwizzling{AppSelrefs,LoadLibCommands,AppLibs,AppSignatureIdentifiers,KnownMaliciousSwizzlingLibs,AllowedLibs,StacktraceElements,CustomClassesOnly}`, `IgnoredObjcClasses` | bbd8: EQSA / EQSA / A; 395a: · / A / A | dec |
| H17 | Swizzle-detector configuration tamper | `0x369A2C`…`0x36BFE0` | `0x38AF6C`…`0x38D804` | `0x474B48`…`0x4773E0` | `bbd82adb…_41b56e78a1669b2` | | as bbd8 | dec |
| H18 | Process memory scan (`vm_read_overwrite`) | `0x9D9594` (MemoryScan) | — | — | none | | — | xref |

Appdome's own swizzles are whitelisted: every `method_setImplementation` goes through
`ad_swizzle_and_record` and is posted to hub topic 61 ([objc-surface](../architecture/objc-surface-6.27.md)).

## 4. Code, image and package integrity

Detail: [integrity-6.27.md](integrity-6.27.md).

| # | Technique | M | 8 | O | Event | Config / reference | Reaction M/8/O | Conf. |
|---|---|---|---|---|---|---|---|---|
| I1 | Selector-name checksums: `__objc_selrefs` names in chunks of 20 → `hex(SHA256(AES-256-CTR(type-8 key, ctr 0, chunk)))` | `0x315790` | **`0x3654E0`** (caller `0x363580`; `0x3635F8` is the `__objc_methdefs` decryptor, skipped by `at` bit `0x40000`) | `0x42AAA8` | chunk hash mismatch → `0x368614` → `dbf40d1c…_9f9a8201518ea97` (*modifiedSelectorsNamesChunk*); chunk-count mismatch → `0x3682AC` → `dbf40d1c…_d99970598856f4e` (*AppChecksumError*); both called only from `0x3654E0` | `selrefs_checksums` (M 1 045, 8 3 765, O 1); runs when `at` bit `0x200000` set. Reproduced, PASS on all three apps | EQSA (family) | emu + reproduced |
| I2 | `__DATA,__secstring` in-place **decryptor** (not a check; no reference, no event; section absent in all three main executables → no-op; skipped if `at` bit `0x4`) | `0x312D40` (call `0x319734`) | `0x368A94` | `0x42B248` | none | — | — | dec |
| I3 | `base64(MD5(main exe __TEXT,__text start .. end of __TEXT))` | `0x326BFC` | `0x372530` → `0x373610` → `0x33F698` → `0x304D2C` | `0x420984` | `dbf40d1c…_af32354ba9ec7fe`, `_9d0e3e524dbf839`, `_82018789c0a3a2e` | `AntampAppTextHash` (8 `b4JIPuCjA71Pk3c8Hw0WUA==`); skipped if `at` bit `0x100000`. Reproduced, PASS | EQSA / EQSA / EQSA | reproduced |
| I4 | `base64(MD5(path))` per `LC_RPATH` (`0x37001C`), per dylib load command of the main exe (`0x36F498`→`0x36C6EC`) and of each framework (`0x36A51C`) vs fused sets | `0x31E028`/`0x3248D4`/`0x321B80` (family only) | `0x37001C`, `0x36F498`, `0x36A51C` → `0x36C6EC` (t `0x375444`) | `0x41ADD8`/`0x41E700` (t `0x42CC30`) | `68faa0bdfcdfe01d_8101e22725f68af` / `_5a324d668df80a8` (added), `_5fdc3e9c06e59d2` / `_8625441b2a7e85b` (removed) | `AntampRpathLoadCommands`, `AntampDylibLoadCommands`, `AntampFrameworksDylibCommands`; M: `disable_{dylib,rpath,all_frameworks_dylibs}_inject_validation=false`. Reproduced, PASS | EQSA / EQSA / EQSA | reproduced |
| I5 | **Post-fuse bundle integrity**: per-file SHA-256, `__text` SHA-256 of every Mach-O, Info.plist key diff | `0x37421C` → `0x3742B0`…`0x37E520` (AssetsVerify) | — | `0x47B1CC`, `0x47C6DC`, `0x47D744`, `0x47F9C0` (t `0x483228`) | `198dd70126fef28a_0a172fe808c9f30` (table), `_56684db0962787a` (plist key removed/changed), `_63d2d6380070aed`/`_7b63347a72366f2` (file modified / unreadable), `_b3aad2cf86061de`/`_b8e9bfc6f9cfbf4`/`_71dabfda88a1d09` (`__text`) | files `a28327275e93bc9e89a7` + `YI6PrmvQYdfheVKfyt0r` | EQSA / · / A | dec + verified |
| I6 | Signing `application-identifier` vs fused original | — | `0x477890` | `0xB8D5E0` (t `0xB95834`) | `d245fc480314fc94_4618c9ce3b7675c` *SecureSignatureAppResigned*, `23f1d7050a5a9996_145455ae80b2a79` *NotInstalledFromOfficialStore* | file `lYP4xmYbqW3nBGyIZ1JN` (type-1 key) | d245: · / A / A; 23f1: · / EQSA / A | dec |
| I7 | `embedded.mobileprovision` UUID vs fused original | — | `0x47EF30` | `0xB94CBC` | `d245…_20223852b7c7dac` / `_3d08e504945fcad`, `23f1…_2fbcbca9bce4826` | same file (flag ‖ UUID ‖ app-id) | as I6 | dec |
| I8 | Minimum-OS / OS-version spoof probe (class + selector) | — | `0x47B5DC` + `0x47EAF8` | `0xB91340` | `d245fc480314fc94` | `secure_minimum_os_version*` (absent → defaults) | · / A / A | dec |
| I9 | Anti-memory-dump: guard pages + `vm_region_64` extended page-access counters | — | — | `0x45B4F0`, `0x45BA28` (t `0x459D68`) | `4356840ff2192e1a_ce86dbf03b76975` (`is_data_dump`), `_ac528a9d81c982c` (`is_writable_data_dump`), `_1ce1e4e82dbeaaa` (`is_lib_data_dump`) | — | · / · / A | dec |
| I10 | **Exit survival**: still running after `ad_kill_app` → re-report and kill | — | `0x359648`/`0x359818` (t `0x355CB8`) | `0x40CF4C` (t `0x408BBC`) | `1229571518efd390_e5a10aabefb5275` *AdEnforcementAnalytics* | — | · / A / A (+ kill) | emu |
| I11 | Code-bound key: `SHA1(__text)` ‖ image fingerprint decrypts the kill-path literals | ? | `0x2D74B8`, `0x2D9038`, `0x356A54`, `0x357F58` | verified | none — patched code ⇒ garbage symbol ⇒ crash | — | silent crash | emu/static |
| I12 | `InitFunc_1` code bytes = key of every string layer | `InitFunc_2` `0x1E188C` | `0x2EF1F0` | `0x350CE8` | none — breakpoint/patch ⇒ garbage strings | — | silent | static |
| I13 | Image fingerprint `0x309B90` (registry handler addresses, `__mod_init_func`, `__ad_fuse_const`) mixed into the decryptors | ? | `0x309B90` | present | none | — | silent | static |

## 5. Environment, device and identity

Detail: [environment-6.27.md](environment-6.27.md).

| # | Technique | M | 8 | O | Event | Config | Reaction M/8/O | Conf. |
|---|---|---|---|---|---|---|---|---|
| E1 | **Trusted (Apple-internal) environment**: `kern.version` DEVELOPMENT, `CFNETWORK_DIAGNOSTICS` / `CFNETWORK_HAR_LOGGING` / `MallocEnableMSLAtLimitWarning`, images `_AppleInternal`, `EnhancedLogging.framework` → **suppresses all kills** | `0x3FB4C8` | `0x3E4084` → flag via `0x3E8C7C`, read `0x3E8C20` | — | `03bff1ace72ccc18_6da4a970ba29db3` *RunningUnderInstrumentationInternal* | — | A / A / · | dec |
| E2 | `deviceAttributes` integrity | — | `0x42E220` | `0x53F214` | `083810089218709b`, `_6a8aa5b7d51dd68` | — | · / A / A | dec |
| E3 | Device fingerprint event | `0x43C45C` (hub topic 87/88) | `0x419320`, `0x42CFFC`, `0x432928` | `0x53C3A0`/`0x540424` | `43aae83c8ed4e646` *ImmutableDeviceID* | fingerprint-scheme file | · / · / N | xref |
| E4 | ImmutableDeviceID changed / heartbeat | — | — | `0x53E63C` | `893af61b482f0fdb` *DeviceFingerprintChanged*, `c24224b5575a50ca` *Heartbeat* | — | · / · / A | dec |
| E5 | Fingerprint-API manipulation: IMP owner / swizzle of `UIAccessibility*`, `SecItem*` | — | — | `0x54B230`, `0x54C7FC` (t `0x54942C`) | `f4054dc65ca9c50b_*` (only this one is sent: selector `0x40EBE0` returns constant 1), `34d84cc6a341917c_*` (analytics variant, unused) | `DisableAccessibilitySignals`, `DisableAuthenticationSignals` | · / · / EQSA | dec |
| E6 | Corellium: `com.apple.corelliumd.plist`; `CNTFRQ_EL0` vs measured tick rate > 10 % | — | — | file `0x4B6888`; timer `0x488C78` → `0x4B4FC8` → `0x4B66D0` | `8fcedd9e3039fc03` *CorelliumFileFound*, `117ceecb3c383151` *CorelliumVirtualHardwareInconsistency* | — | · / · / A | asm |
| E7 | Mac / PlayCover: `isiOSAppOnMac` etc. IMP owned by `PlayTool`; bundle / executable path under `/Users` or `PlayCover` | — | — | `0x4322C8`, `0x43340C`, `0x434FF0` (context `0x42E38C`) | `b58b5a38c8aebba6_d7d8414d76615d7`, `_09de0740271fffe`, `_05e4607fc567899`, `_d503dbdd57fe3cf`, `_51ee7dfde6aae09` *AppPlayerDetected* | — | · / · / A | dec |
| E8 | Time manipulation: wall clock vs uptime, clock going back, vs location/timezone | — | — | `0x4EF9C8`, `0x4F04C0` | `a36234bb73fe76fb_47771af789e95e6`, `_3c457a70a42e244`, `_3514e025ea4e489` *SpeedHackDetected* | — | · / · / A | dec |
| E9 | Location authorization status | `0x30E588` | `0x35F6C8` | `0x415104` | `ac8a61195cf072c9` *NoLocationPermission* | — | N / N / N | dec |
| E10 | "true" device values (OS version, model, country, language, timezone, lat/long) vs reported | `0x466F20`, `0x4033B4` | `0x437824`, `0x3F546C`, `0x3F5E20`, `0x3F4074` | `0x5576A0` | none — event metadata (`trueOsVersion`, `trustDeviceModel`, …) | — | — | dec |
| E11 | External encryption key expired | `0x1CFA7C` | `0x323374` | `0x3610B8` | `8bbc13ee4eb62e97` | `external_encryption_key_offline_*` | · / · / · | dec |
| E12 | First launch / upgrade | `0x198F70`/`0x28459C` | `0x470830` | `0x5C7590` | `47ef7b2f27fe830c` *First use*, `460693409adf7e5c` *Upgrade Build* | — | A / A / A | dec |

## 6. Network and data protection (mostly 6.26-only)

Detail: [network-6.27.md](../architecture/network-6.27.md), [mobilebot-defense](../features/mobilebot-defense.md), [encrypted-storage](../features/encrypted-storage.md).

| # | Technique | M | 8 | O | Event | Config (M) | Reaction M/8/O | Conf. |
|---|---|---|---|---|---|---|---|---|
| N1 | System / per-domain proxy (`CFNetworkCopySystemProxySettings`, refresh on `com.apple.system.config.network_change`) | `0xA18A14`, `0xA167F4`, `0xA14EB4`, `0xA180A4` | — | — | `f73a398bc6d85af2`, `_3c32…` (configured), `_ca28…` (malicious) *NetworkProxyConfigured* | `PROXY_DETECT`, `ProxyConfig` (`proxy_block_malicious_proxies=true`) | EQSA / · / · | dec |
| N2 | HTTP `CONNECT` parse failure | `0x270CCC` | — | — | `ed8350552e0e7801` *NetworkHttpConnectFailed* | — | A / · / · | dec |
| N3 | Plain-HTTP request (non-localhost) | `0xA0FFD0`/`0xA0CBD0` | — | — | `92da239b900f6f8b` *SslNonSslConnection* | `SslInspectAllowHttpConfig` | EQSA / · / · | dec |
| N4 | TLS version ≠ 1.2 | `0xA0C634` | — | — | `bfb78557349e24a7` | `enforce_tls_1_2(_ATS)` | · (no descriptor) | dec |
| N5 | Cipher not allowed (`/cipher_list.txt`) | `0xA0E850` | — | — | `2d904310603eedaf` | `cipher_spec_whitelist` | · | dec |
| N6 | Certificate validator / pinning (SecTrust → DER → OpenSSL chain, leaf / public-key pins, min RSA/EC/SHA-2) | `0x3AA5B8`…`0x3B1EBC`, `0x3A771C`, `0x1E43F8` | — | keys only | `423e66247255eff9` *SslCertificateValidationFailed*, `a1d973a7bab60526` *SslServerCertificatePinningFailed*, `572770db1273e544`, `a8648a5df17daffb`, `be4f45fa77f3917c`, `1412db2329985a48`, `aa53df3cf8a93cac` | `CERTIFICATE_VALIDATOR`, `CertificateValidatorConfig` (`pin_type ca_custom_only`) | 423e: EQSA; a1d9: A | dec |
| N7 | Mobile Bot Defense pin-to-host / deprecated TLS | `0xA377E0`, `0xA393A4`, `0x9E7100` | — | descriptor only | `6f10050eb763f9d0` | `mobileBotConfig` | EQSA / · / A | dec |
| N8 | MBD lifecycle: init/headers, map update, WAF reject (`statusCode == waf_reject_http_status_code`, once per task), rate limit (once per host), heartbeat (headers delivered to the host app; re-sent after `UpdateMBDMap`) | `0x9F0470`, `0xA0184C`, `0x9FEA90`, `0xA021F4`, `0x9DFE30` | — | `0xB80A78`, `0xB88888`, `0xB8B864` (task 26 `0xB8975C`) | `9bab49484e5c4e7f` (N), `6f0275feeac01ce2` (A), `d5834ebadb8ce172` *WAFRejectedMBDRequest* (AN), `47e4b4e940965b33` *RateLimitReached* (O: A), `e844b79d1f6483df` *MobileBotDefenseCheck* (O: N, heartbeat) | `MOBILEBOT_DEFENSE*`, `mobileBotConfig` (O: `anXatY…`) | see IDs | dec |
| N9 | Analytics transport: OpenSSL, embedded CA anchors only, `X509_check_host` | NSURLSession | `0x3287F8` | same + `is_certificate_pinning` | none | `CA-certs` | — | dec |
| N10 | MBD header injection: RSA-encrypted headers (clean vs `signing_key_bad` key pair), SHA-256 signed message; task-guard state check of the MBD task | `0x9ED698`, `0x9E96EC` | — | `0xB87CE8` → `0xB7A008`, `0xB74AB4`; guard `0xB8975C` | no event for headers; guard failure `792e6e77d89a8f2b_d1ef82bca3adf1b` (fatal) | `headers_config`, `signing_key(_bad)` | — / · / fatal | dec ([MBD](../features/mobilebot-defense.md)) |
| P1 | Encrypted NSUserDefaults (EUD): shadow store `EN2UH9DZF3.plist` (IV ‖ AES-256-CTR, key type 0 no salt); `9a8494db` on migration of legacy `EUD$`/`EUD2$` values, `35b9a1e3` when the store write fails; Settings.bundle keys excluded | `0x490688`, `0x490298`, `0x491A70` | — | — | `35b9a1e3b23f1670` *EncryptSharedPreferencesSavingFailed*, `9a8494dba5ef93a8` *…Upgrade* | `eud_hooks_*`, `EUD_PROBLEMATIC_KEYS` | A / · / · | dec |
| P2 | EFS file op without secret (`{action:"noSecret"}`, once per process): a rulebase-protected file is touched while the external key (`bs` bit `0x2`) is enabled but not supplied — bit clear in both builds, so it cannot fire ([encrypted-storage](../features/encrypted-storage.md)) | `0x2BD570` | — | `0x3D21A8` (EFS hooks `0x3D2DD4`, `0x3D6144`, `0x3D6234`) | `718c00ca96c82881` *EncryptedFileAccessed* (dynamic) | EFS rulebase | A / · / A | dec |
| P3 | Secure-Enclave P-256 device key | `0x18D7AC`, probe `0x18D318` | — | — | none | — | — | dec |

## 7. Presence summary

| Group | M 6.26 | 8 6.27.1 | O 6.27.12320 |
|---|---|---|---|
| Core (D1–D4, H1, J1–J18, J21–J22, H2, H4, H16–H17, I1–I4, E9, E11, E12) | yes | yes | yes |
| Root-check report format | 1 event + reason | 11 sub-IDs | 11 sub-IDs |
| 6.26 + oxide only (D7, D8, H5–H15, I5; MBD N8, N10; EFS P2) | yes | — | yes |
| 6.26 + 8ballpool only (E1 trusted env) | yes | yes | — |
| 6.27 only (D5, D6, J14, J15, J19, J20, J23, I6–I8, I10, E2) | — | yes | yes |
| oxide only (I9, E4–E8) | — | — | yes |
| 6.26 only (N1–N7, P1, P3, H3, H14, Swift `URLSession` / file hooks) | yes | — | — |

Which optional modules are linked depends on the app's protection profile, not on the version:
8ballpool was built without Frida, active anti-debug, post-fuse or network modules; oxide and
Marriott have them ([boot-and-modules §4](../architecture/boot-and-modules-6.27.md#4-component-map)).

## 8. Reaction profiles per app

| Reaction | Marriott (6.26) | 8ballpool (6.27.1) | Oxide (6.27.12320) |
|---|---|---|---|
| enforce + quit + alert | almost every threat (JB, bypass, Frida ×4, hooks, swizzle, injection, debugger, integrity, proxy, SSL, MBD pinning) | integrity, debugger, debuggable, hooks, JB, JB bypass, swizzle, not-from-store, `048f9d9a` | integrity family only (AppIntegrityError ×4, debugger, debuggable, DeviceAttributesIntegrityError) |
| quit without alert | SecurityThreadManipulation (`792e`) | same | same |
| analytics only | Substrate/Substitute, RootHide, HookDetectedWithoutFramework, pinning-failed, EUD, EFS | resigned, RootHide, Substrate/Substitute, HookFrameworkError, JB-bypass analytics, AppIsDebuggable, swizzle-informational, trusted env, HW-debug | everything else, most with `ad_fingerprint` + `invalidateSecret` (JB → `mbdZeroTrustPolicy`, Frida → `mbdRuntimeTrustPolicy`) |
| `threatEventsScore` | 0 | 0 | 0 (scoring engine present) |

Alert text (8ballpool): *"8 Ball Pool detected a potential security threat to this app. To protect
you, the app will close. Support REF: &lt;code&gt;"*.
