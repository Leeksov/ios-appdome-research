# Anti-debug — 6.27 (with 6.26.10882 comparison)

Addresses: `8` = 6.27.1 (8ballpool), `O` = 6.27.12320 (oxide), `M` = 6.26.10882 (Marriott).
Rows D1–D13 in the [detection matrix](detection-matrix.md#1-anti-debug). The 5.26 description is in
[anti-debug-v5.26](anti-debug-v5.26.md).

## Summary

* Classic checks are still present in every build: exception ports, `P_TRACED`/`getppid`/`isatty`,
  `ptrace(PT_DENY_ATTACH)`, `get-task-allow`. **`ptrace` and `sysctl` were never removed** — older
  notes that say so are wrong.
* 6.27 adds a **hardware debug-register watchdog** and prologue checks of the APIs it relies on.
* The "active" anti-debug module (killing the debugger's exception ports, lldb message spam) and the
  `BRK` scanner exist in 6.26 and in oxide, not in 8ballpool: they are optional components.
* A set of timing / thread-integrity guards turns a stopped or frozen process into a crash
  (internal-error family `792e6e77d89a8f2b`, reaction "quit without alert").

## 1. Debugger presence

| ID | Check | 8 | O | M | Event |
|---|---|---|---|---|---|
| D1 | `dlsym("task_get_exception_ports")`, mask `0x3FE`; for each port `mach_port_type` (`0x3782FC`): a port we have no receive right for means a foreign exception handler | `0x378784` → `0x378378` | `0x438928` → `0x438544` | `0x32DCE8` → `0x32DA80` | `3850ed6979e9bc7f_9a79c7cbc5ba3c5 {reason=NativeDebuggerIsConnected}` |
| D2 | thread `0x379EE0` (started via `0x4985A4`) loops every 1 s: `sysctl kern.proc.pid` `p_flag & 0x800`, else `getppid() != 1`, else `isatty(1)` | `0x379EF8` | `0x43A0B0` | `0x330968` | `3850ed69…_197debf77d5d0b2` |
| D3 | `ptrace(31)` (PT_DENY_ATTACH), skipped when `anti_debugging_only_detection` is true (key absent in all three configs → runs) | `0x37A760` | `0x43A61C` | BL `0x33117C` | none |
| D4 | entitlements `get-task-allow` | `0x37A464` | `0x43A638` | `0x32D694` | `12f07a24fe3c75ab` *DebuggableEntitlement* |

Entry: in 8 these are reached from registry phase-10 handler `0x37940C` (entry `0x6A1260`, merged into
`0x378784` by IDA). In M they belong to the cleartext-named test `AntiDebuggingTest`
(`0x32B674`/`0x32C50C`). `task_get_exception_ports` is resolved with `dlsym` in 6.27 (it was an
import with ~50 xrefs in 6.26.11471); `task_set_exception_ports` is gone from 8ballpool but re-imported
in oxide for D7.

## 2. Hardware debug registers (6.27 only)

| ID | 8 | O | What |
|---|---|---|---|
| D5 | `0x2D74B8` → thread `0x2D9038` → `0x313908`/`0x312300`; report `0x2D9CA4` | `0x373B68` → `0x3748A4` | `task_threads` + `thread_get_state(ARM_DEBUG_STATE64)` on every thread; non-zero `bcr`/`bvr`/`wcr`/`wvr` → `6023e37a1f400563` `"HW debug state kind=… slot=… libloaderRva=…"` |
| D6 | `0x311E74` | `0x39734C`, `0x399398` | `vm_read_overwrite` of the prologues of `thread_get_state` / `task_threads` and check they lie in the shared cache → kinds `thread_get_state_hooked`, `task_threads_hooked` |

The watchdog thread is identified by the canary string `iwerhg984hgsa0dg929b`, which is itself
decrypted with the **code-bound** key (`SHA1(__text)` ‖ image fingerprint); see
[crypto-keys](../features/crypto-keys-6.27.md#2-code-bound-mode). Reaction: *SecurityThreadManipulationAnalytics*
(analytics only) in both 6.27 apps.

## 3. Active anti-debug (M, O)

| ID | O | M | Behaviour | Config switch |
|---|---|---|---|---|
| D7 | `0x3FEA04` (task `0x405C04`, stop `0x4063B0`) | `0x300DD8` (via `0x306448`), test `ActiveAntiDebugging` `0x307D48`/`0x308C58` | `task_set_exception_ports(mach_task_self(), 0x3FE, MACH_PORT_NULL)` drops the debugger's ports; owner check | `…_kill_mach_ports` |
| | same | same | 536-byte junk `mach_msg` to the debugger's exception port (lldb spam) | `…_spam_lldb` (M: **true**) |
| | `0x404C9C` | — | `__dyld_debugger_notification` (hide symbols, *hyp.*) | `…_hide_symbols` |
| | `0x40891C` | `0x309DF0` → `0x30B510` → `0x300CBC` | `EXC_BAD_INSTRUCTION` port (breakpoint crash, *hyp.*) / `mach_port_type` | `…_breakpoint_crash` |
| | `0x4072D4` | | signal | `…_signal` |

All switches are `disable_active_anti_debugging_*`. Event `9b181374fd2d1159` / `_ce481fb4e4ef4ce`
(*ActiveDebuggerThreatDetected*; M: enforce + quit + alert, O: analytics). M `0x302810` reports the
configured kill mode.

## 4. Breakpoint-instruction scan (M, O)

D8: O `0x4B00D8` → `0x4B4D48` (task 14, `0x4AE950`); M `0x3B9110` (test
`DetectBreakpointInstructionTest` `0x3BEF3C`/`0x3BFDDC`). Scans `__TEXT,__text` of loaded images
(System/PrivateFrameworks, `App.framework`, `ChromeWebView.framework`) for `BRK` instructions →
`51effd06768a26d6_98f1196c13bd4b0`.

## 5. Exception server

D9: `task_swap_exception_ports` + `mach_msg` loop that emulates faulting `LDR`/`STR`
(`thread_get_state`/`thread_set_state`). M `0x22F180` (init phase 8), 8 `0x31BDFC` → `0x31BFA8`,
O `0x34B684`. In 8 it starts only if `bs` flag bit `0x8000` is set (`TST X8,#0x8000` @`0x31BEEC`); it is
**not** set in any of the three apps. Purpose: page-guard / anti-dump support *(hypothesis; oxide's
anti-dump module I9 uses guard pages)*. No event.

## 6. Timing and thread-integrity guards (8ballpool)

| ID | Address | Mechanism | Event (`792e6e77d89a8f2b_…`) |
|---|---|---|---|
| D10 | `0x2E31D4`, `0x482814`, `0x35CD64` | once-init hang guard: other threads spin (5 ms) on an initialising `once`; if it stays busy > 20 s (`xmmword_5DEF90`) — e.g. a debugger stopped it — the app is killed | `b5922f4d8082e7a` |
| D11 | `0x2F99C0`, `0x2F84B0` → `0x2F8EE0` → `0x30A0A8` → `0x2F73D8` | task-overdue watchdog: scheduler tasks are stamped with `CNTVCT` (`0x3A4890`); a runner on hub topic 80 checks deadlines (`"%p %ld.%ld %ld.%ld %ld.%ld"`) | `ebc09be57ebbfb5`, `1ad2dcee992ce88`; lock failures `5cee888abc8f960`, `504b748eae7ae73` |
| D12 | `0x2E2C34` → `0x2E3598` → `0x2E37DC` | guard thread: a joiner kills the app if the worker exits | `87f5d6f52ca77a7`, `09d6fcb0477d7f7` |
| D13 | `0x3A49F8` (thread `0x3A4F74`, phase 6), `0x3A3F64` | counter-frequency integrity: calibrate `CNTVCT` against `gettimeofday` + `nanosleep`; cache `CNTFRQ_EL0` behind a guarded handle (`qword_6CB560`, `qword_6B2D48`); mismatch is fatal | `9799c8356ce5084`, `afde6f032dbfedc` |

All go to `ad_fatal_error_kill` (`0x2F6C48`/`0x2F7100`): crash info, `sleep(5)`, `ad_kill_app(1)`
([events-6.27 §3](../architecture/events-6.27.md#3-reactions)). The same timer calibration is used by
oxide's Corellium check (E6, [environment](environment-6.27.md)). Oxide has `792e…_d1ef82bca3adf1b`
(per-test task-guard failure); the other guards were not individually mapped in oxide.

## 7. Comparison with older notes

| Topic | Older docs | Now |
|---|---|---|
| `ptrace` | 13 sites (6.26.11471); "removed" in [5.26-to-6.26](../versions/5.26-to-6.26.md) | 1 site, config-gated, all builds |
| `sysctl P_TRACED` | "removed" | present + `getppid` / `isatty` fallbacks |
| exception ports | "NOP'd" in 6.26 | live in all builds |
| HW debug registers | — | 6.27 only |
| active anti-debug | — | 6.26.10882 + oxide |
