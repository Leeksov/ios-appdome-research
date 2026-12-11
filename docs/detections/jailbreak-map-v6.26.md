# Jailbreak detection map — 6.26.11471 (legacy)

> **Legacy (6.26.11471).** The complete 6.26.10882 / 6.27 map with real config values is in [jailbreak-6.27](jailbreak-6.27.md) and the [detection matrix](detection-matrix.md).
> See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

9 detection layers, 80+ check points. All JB strings encrypted.

## Layer 1: ptrace (13 call sites)
Stub: `0x573C84` (import 390)
- sub_23C7B0: lifecycle notifications (launch/foreground/background)
- sub_279CA8: foreground/background + P_TRACED check
- hhonzLezpwqrHkOGeNEeW init: creates detection thread
- 5x detection task `-start` methods (thunks via sub_2356C0)

## Layer 2: sysctl P_TRACED (1 call site)
Stub: `0x573FF0` (import 463)
- sub_240D60: select() + sysctl for kinfo_proc.p_flag P_TRACED

## Layer 3: Exception Ports (57 call sites)
- task_get_exception_ports `0x574008` (50 xrefs)
- task_set_exception_ports `0x57402C` (1 xref)
- task_swap_exception_ports `0x574038` (6 xrefs, including InitFunc_1)

## Layer 4: dladdr (1 call site)
Stub: `0x573540` (import ~235)
- sub_4AE7B8: checks function pointer origins

## Layer 5: Fork Detection
- validate_critical_flow_fork_util_handler: stub `0x572F88`
- sleep_then_exit_critical_flow_handler: stub `0x572F64`
- sub_1DB0D0: calls fork(), on JB fork() succeeds → detected

## Layer 6: Encrypted JB Strings
- sub_250200: XOR string decryptor (10.5KB, 196 complexity)
- ALL paths encrypted (cydia, sileo, substrate, ssh, etc.)
- Checked via stat/access/open after decryption

## Layer 7: Detection Task Infrastructure
7 ObjC NSOperation subclasses spawn detection tasks

## Layer 8: Central Validator
- sub_1E2718: 140+ callers, core security decision point

## Layer 9: Massive CFF Functions
- sub_425970 (83KB), sub_3BD9DC (80KB), sub_31F7E0 (50KB)

## Control points (stub addresses)
| Stub | Import | Action |
|---|---|---|
| 0x573C84 | ptrace | Return 0 when PT_DENY_ATTACH |
| 0x573FF0 | sysctl | Strip P_TRACED from p_flag |
| 0x574008 | task_get_exception_ports | Return clean (zeroed ports) |
| 0x57402C | task_set_exception_ports | NOP |
| 0x574038 | task_swap_exception_ports | Allow but sanitize |
| 0x572F88 | fork validator | Return "not jailbroken" |
| 0x572F64 | sleep_then_exit | NOP (don't exit) |
| 0x573540 | dladdr | Return original addresses |
| stat/access/open | file checks | Return ENOENT for JB paths |
