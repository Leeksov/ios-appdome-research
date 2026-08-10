# Anti-Debug System

## Debugger Detection Methods

### 1. sysctl P_TRACED (10 calls)

**Symbol**: `_sysctl` (decrypted #38)  
**Stub**: 0x8D0C00

#### How it works:
```c
int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
struct kinfo_proc info;
sysctl(mib, 4, &info, &size, NULL, 0);
if (info.kp_proc.p_flag & P_TRACED) {
    // Debugger attached
}
```

#### Key trap — AES key poisoning:

**Function**: `sub_2359B8` @ 0x2359B8

Instead of an explicit `if (debugged) exit()` check, Appdome **embeds sysctl into the AES key expansion**:

```
1. unw_step() — stack unwinding
2. sysctl(kern.proc.pid) — query P_TRACED
3. sysctl result is XOR'd with the AES round key
4. If P_TRACED=0 (clean) → XOR does not change the key → AES works correctly
5. If P_TRACED=1 (debug) → XOR corrupts the key → AES produces garbage
6. AES key expansion continues with a CORRUPTED key
7. ALL encryption in the application stops working
```

**Why it is impossible to bypass**:
- No explicit `if/exit` — nothing to patch
- sysctl result is used as part of the AES key
- Patching sysctl → different key → encryption broken
- Even hooking sysctl to return 0 → key will be XOR'd with 0 → may work, but the EXACT original value must be returned

### 2. _kill_debugger (12 calls)

**GOT**: 0xC2C3C0  
**Stub**: `stub_kill_debugger` @ 0x8D0984

#### Call distribution:

| Address | Context |
|-------|----------|
| 0x31C8AC | Inside AES-CTR (main crypto-trap) |
| 0x1C79D8 | Trampoline |
| 0x279B70 | Trampoline |
| 0x308B60 | Trampoline |
| 0x35427C | Trampoline |
| 0x3C57F0 | Trampoline |
| 0x881378 | Trampoline |
| 0x8A87D8 | Near import resolver |
| 0x8A8D84 | Near import resolver |
| 0x8BCB3C | Inside AES-ECB |
| 0x8BD004 | Trampoline |
| 0x8C12CC | Final check |

#### Crypto-trap AES-CTR:

**Function**: `appdome_aes_ctr_with_kill_debugger_trap` @ 0x31C818 (3012 bytes)

```
AES-CTR encryption (T-tables: BD934C/BD974C/BD9B4C/BD9F4C):
│
├─ Initialize round keys from v92 (unk_BBA120)
├─ ▶ BL stub_kill_debugger ◀ ← CALL AT THE BEGINNING
├─ Main loop:
│  ├─ SubBytes via T-tables
│  ├─ ShiftRows + MixColumns  
│  ├─ AddRoundKey
│  ├─ XOR plaintext with keystream (veorq_s8 / veor_s8)
│  ├─ Counter++ (big-endian)
│  └─ Repeat for each 16-byte block
├─ Finalization
└─ Cleanup via sub_8D0228
```

**If _kill_debugger is NOP'd out**:
- The function will continue executing
- But the AES state will be corrupted (the skipped instruction affects registers)
- Encryption will produce incorrect results
- The application will crash later at a random location

### 3. Exception Port Check — Thread Architecture

**Symbol**: `exception_port_has_receive_right` (self-import)  
**GOT**: 0xC2C078  
**Stub**: `stub_exception_port_has_receive_right` @ 0x8CFEC8

**Launcher**: `sub_3298B0` @ 0x3298B0 → spawns thread via `sub_8B2CC8` @ 0x8B3ACC  
**Thread function**: `appdome_exception_port_checker_main` @ 0x32A148 (0x3BA8 = 15,272 bytes)  
**Once guard**: `byte_C242F8` — prevents double execution

#### Thread launch flow (`sub_3298B0`):
```
1. Decrypt thread name unk_B2DA70 → unk_C077F2 (via sub_2123CC)
2. Set thread name via sub_2532D8
3. Conditional on byte_C07802 (already initialized flag)
4. sub_8B2CC8(&unk_C077B8, 16, appdome_exception_port_checker_main, &loc_32A14C)
   └── arg0 = thread name  arg1 = name length
       arg2 = thread function  arg3 = cleanup callback
```

Also performs Swift Set operations for framework whitelist checking during launch (same `j___sSh15minimumCapacityShyxGSi_tcfC` pattern as `sub_33D8E8`).

#### Main checker entry (0x32DC50):
```
1. Load byte_C242F8 (once guard)
2. If already set → return immediately
3. Else → call sub_8C660C(&_dispatch_main_q, &ptr__NSConcreteGlobalBlock)
         → dispatches checking loop to main GCD queue
```

#### `stub_exception_port_has_receive_right` — self-referential stub:
```
8cfec8  ADRP X16, off_B50C70@PAGE
8cfecc  LDR  X16, [X16, off_B50C70@PAGEOFF]  ; off_B50C70 → loc_32A150
8cfed0  BR   X16                              ; jumps BACK INTO exception checker
```

`off_B50C70` points to `loc_32A150` — a sub-function embedded **inside**
`appdome_exception_port_checker_main` itself. This self-referential pattern
fragments analysis.

#### `loc_32A150` — Mach port rights checker:
```
1. Stack canary setup (unk_B50538 guard)
2. Read W0 = [unk_B506B8]  ← mach_task_self_ port value (32-bit)
3. j__$ss6HasherV8_combineyys6UInt64VF(W0)  ← Swift Hasher._combine(port)
4. LDRB W8, [SP+6]                           ← read hasher state byte
5. TST W8, #2                                ← check bit 1
6. State machine → W14 = 0 or 1
7. Stack canary check → abort if overwritten
8. Return W14 & 1
```

Swift `Hasher._combine` is abused to obfuscate the port rights check —
the raw port name value is hashed to prevent static analysis of the exact comparison.

#### Runtime symbol resolution inside exception checker:
```
dlsym(RTLD_DEFAULT, symbol_at_[X19+0x38])  → stored in off_C07830
```
Resolves `task_get_exception_ports` (or related Mach API) **at runtime** to avoid
having it visible in the import table.

#### How it works (overall):
```c
// Mach exception ports — the exception handling mechanism in XNU
// A debugger (lldb/debugserver) installs an exception handler
// which creates a receive right on the exception port

// Symbol resolved at runtime via dlsym:
task_get_exception_ports(mach_task_self(), EXC_MASK_ALL, ...);

// Self-referential stub → loc_32A150:
if (exception_port_has_receive_right(port)) {
    // stub_send_gating_event OR sub_3AD5B4(context, severity=2)
}
```

**Why it is effective**:
- lldb MUST register an exception handler to function
- The exception handler cannot be removed without breaking debugging
- `task_get_exception_ports` resolved via dlsym — not in the static import table
- Self-referential stub defeats naive call-graph analysis

### 4. Secure Thread Integrity (11 calls)

**Symbol**: `_check_secure_threads` (self-import)  
**GOT**: 0xC2C368 / `off_B50F98`  
**Stub**: `stub_check_secure_threads` @ 0x8D0384 → `off_B50F98` → `nullsub_13` (static placeholder; GOT filled at runtime)

#### Crypto-trap AES-ECB:

**Function**: `appdome_aes_ecb_with_check_secure_threads_trap` @ 0x8BB3A4

```
AES-256 ECB encryption:
├─ Read InitFunc_1 for key material 
├─ bswap32() endian conversion
├─ AES-256 key schedule:
│  ├─ Nk=8 (256-bit key)
│  ├─ 14 rounds
│  ├─ RotWord + SubBytes (via T-tables)
│  ├─ XOR with Rcon
│  └─ 60 round keys
├─ AES block cipher (14 rounds)
├─ Result → sub_8B57B0 (thread registry check, see below)
└─ ▶ BL stub_check_secure_threads ◀ ← CALL AT THE END (only if error path triggered)
```

#### Thread Registry Architecture

The real work happens in `sub_8B57B0` and the supporting infrastructure:

**Global thread registry** (initialized by `sub_8B6278` error path):

| Global | Address | Role |
|--------|---------|------|
| `qword_C1DDB0` | 0xC1DDB0 | Doubly-linked list head of registered threads (0x18-byte node) |
| `qword_C1DDC8` | 0xC1DDC8 | Hash set / quick-lookup table for thread IDs (0x28-byte object) |
| `qword_C1DDA8` | 0xC1DDA8 | Swift collection of thread entries (0x28-byte object) |
| `qword_C1DDB8` | 0xC1DDB8 | Secondary thread context store (0x28-byte object) |
| `qword_C1DDA0` | 0xC1DDA0 | State anchor passed to `sub_26B330` |

**Thread entry structure** (~0x50 bytes):

| Offset | Type | Field |
|--------|------|-------|
| +24 | int32 | State/generation counter (negative = invalid) |
| +40 | 16 bytes | Last known state snapshot (replaced per check) |
| +48 | uint32 | Increment counter |
| +56 | uint8 | Activity flag (non-zero = skip this thread) |
| +64 | uint32 | Mach thread port / thread ID |

#### Thread Check Flow — `sub_8B57B0` @ 0x8B57B0

```
1. sub_26B330(buf, qword_C1DDA0)  → initialize cipher state
2. Swift Set via minimumCapacity(qword_C1DDC8)
3. sub_1FBCE0(qword_C1DDB8, &current_entry)  → look up current context
4. For each entry i in qword_C1DDA8 linked list:
   a. sub_1FBCE0(qword_C1DDA8, i+2)  → look up thread entry
   b. IF *(entry+56) == 0 (not flagged):
      → sub_8B6278(entry, 1, state_buf)  ← core thread check
      → accumulate result into v2
5. Return v2 (1 = some thread failed)
```

#### Core Thread Checker — `sub_8B6278` @ 0x8B6278

When called with `a2=1` (check mode):
```
1. Copy a3 (16-byte state) into thread_entry+40
2. v51 = sub_2921D8(*(uint32*)(entry+64), 11)
   → classifies thread ID into bucket (pure arithmetic, no calls)
3. if (v51 & 0xFFFFFFFE) == 2:
   → check qword_C1DDC8+24 (hash table depth)
   → lookup thread ID in hash set at qword_C1DDC8 via bucket chain
4. sub_8B7ACC(qword_C1DDB0, &entry, &entry)
   → insert/update thread in doubly-linked tree at qword_C1DDB0
5. Returns 1 if thread is no longer registered / has been modified
```

`sub_8B7ACC` is a sorted binary tree insert — inserts the thread node using `sub_8B7BDC` as comparator.

#### Static Stub Check — `sub_8C0C5C` @ 0x8C0C5C (the GOT caller)

This function wraps the static stubs and is called periodically:
```
1. sub_215020(buf1, &unk_B3B2FD, 0)  → decrypt thread descriptor string 1
2. sub_215020(buf2, &unk_B3B808, 0)  → decrypt thread descriptor string 2
3. sub_2123CC(buf3, &unk_B3B11C, 0)  → decrypt thread name
4. sub_8CF760()  → sub_8BDF40() → return 0  (placeholder — filled at runtime)
5. sub_8CF754()  → sub_29B438() → return 0  (placeholder)
6. sub_8CF718()  → 0x30A188 (MOV W0,0; RET) (placeholder)
7. Check byte_C1DF18 (set by sub_286AC0 — thread alive result)
8. On failure: stub_check_secure_threads()  → _send_gating_event
```

All three sub_8CF7xx functions are `return 0` in the static binary — their GOT entries (`off_B50F98`, etc.) are replaced at runtime by Appdome initialization with the real thread state checks.

#### Static vs Runtime state:

| Component | Static binary | At runtime |
|-----------|--------------|-----------|
| `stub_check_secure_threads` | → `nullsub_13` (RET) | → real liveness reporter |
| `sub_8CF760()` | → `return 0` | → real thread state check |
| `sub_8CF754()` | → `return 0` | → real thread state check |
| `sub_8CF718()` | → `return 0` | → real thread state check |

**Conclusion**: in the static binary, ALL thread checks are disabled (return 0). The protection is activated by the Appdome runtime initialization that fills the GOT entries with real implementations loaded from the encrypted import blob.

## Hardware Crypto Detection — appdome_InitFunc_hw_crypto_check @ 0x46ADC

Runs once at initialization (run-once guard at `byte_BF4198`). Probes ARM64 Crypto Extension instructions by catching SIGILL via exception handling — each instruction is attempted and if it executes without crashing, the corresponding bit is set in `dword_C1E048`.

| Function | Instruction | Feature | Bit in dword_C1E048 |
|----------|-------------|---------|---------------------|
| `sub_469C0` | `MOV V15.16B, V15.16B` | NEON | 0x01 |
| `sub_469C8` | `MRS X0, CNTPCT_EL0` | High-res timer | 0x02 |
| `sub_469D0` | `AESE V0.16B, V0.16B` | AES Crypto Extension | 0x04 |
| `sub_469D8` | `SHA1H S0, S0` | SHA1 Crypto Extension | 0x08 |
| `sub_469E0` | `SHA256SU0 V0.4S, V0.4S` | SHA256 Crypto Extension | 0x10 |
| `sub_469E8` | `PMULL V0.1Q, V0.1D, V0.1D` | PMULL / AES-GCM | 0x24 |

**What it is used for**: Selects between hardware-accelerated and software AES/SHA implementations at runtime. Also reads/modifies `CFPreferences` during probing. The result bitmask `dword_C1E048` is consulted by the crypto subsystem to choose the fastest available path.

**Anti-tamper relevance**: On emulators or heavily modified kernels, some ARM Crypto Extension instructions may be disabled. If `dword_C1E048` reads as 0, the protection modules may refuse to initialize or report a threat.

Also uses `j___availability_version_check` on `&unk_BBD9FB` — if the iOS version check fails, `dword_C1E048` is set from the version result and the function returns early, skipping the hardware probes.

## Crypto API Usage

| # in blob | Symbol | Usage | Calls |
|-----------|--------|-------|-------|
| 29 | `_CC_MD5` | Legacy hashes for compatibility | — |
| 41 | `_CCHmac` | HMAC-SHA256 for integrity tokens | 3 |
| 49 | `_CCCrypt` | AES encryption/decryption (primary) | **117** |
| 57 | `_CC_SHA1` | SHA1 hash | — |
| 68 | `_CC_SHA256` | SHA256 for code integrity | — |
| 73 | `_CC_SHA384` | SHA384 for signatures | — |

`_CCCrypt` (117 calls) is used throughout:
- Detection string decryption
- Network traffic encryption
- EFS (encrypted file system)
- Crypto-trap functions (sections 3.2, 4.1)

`_CCHmac` (3 calls) — integrity tokens:

| Function | Address |
|---------|---------|
| `sub_1BAE90` | 0x1BAE90 |
| `sub_27FD1C` | 0x27FD1C |
| `sub_280270` | 0x280270 |

## Mach VM / Memory Protection

- **`mach_vm_region`** — string found @ 0xBEE137, but **no xrefs** (dead code or reserved)
- **NOT present**: `vm_protect`, `vm_read`, `vm_write`, `task_for_pid`, `task_threads`, `task_info`
- **NOT present**: direct syscalls (`SVC #0x80`) for mach_vm operations

Appdome does **not** use direct VM operations for anti-tamper. Instead:
- `_dladdr` verifies code origin (9242 calls)
- AES T-table integrity (corrupted tables → corrupted output)
- Secure threads monitor memory state

## CCCrypt Anti-Tamper Method Instrumentation

Every instrumented ObjC method starts with a **fake CCCrypt call** — this is NOT real encryption.

### Pattern (in every hooked method):
```assembly
; 1. Store [self, classRef] on stack (dataOut)
STP  X0, X8, [SP]           ; self + OBJC_CLASS__foo → stack buffer

; 2. Load selector name as "algorithm" (garbage arg)
LDR  X1, [selRef_methodName]

; 3. FAKE CCCrypt call with SP as output, selector as algorithm
MOV  X0, SP
BL   j__CCCrypt              ; slot 0x19D — will fail with kCCParamError

; 4. dladdr chain — hook/origin detection
BL   j__dladdr(self, selector_string)
BL   j____error              ; get errno ptr → check libc origin
BL   j__dladdr(errno_ptr, another_selector)
BL   j__dladdr(self->ivar, setter_selector)

; 5. Cleanup
BL   j__$sScPMa(errno_result) ; slot 0x19F — likely CFRelease/os_release
```

### Purpose (what it actually detects):
1. **CCCrypt hook probe**: if `j__CCCrypt` has been replaced (fishhook/Substrate), the stub's GOT entry points to attacker code. The call itself fails (garbage args), but if it succeeds — CCCrypt was hooked to accept arbitrary input.
2. **Origin chain**: each `dladdr` verifies the calling address belongs to the expected module (`libloader`, UIKit, libSystem). An inline hook or Frida trampoline would show a different `dli_fname`.
3. **Anti-analysis padding**: makes static CFG and call-graph analysis much harder.

Both `j__CCCrypt` (slot `0x19D`) and `j__$sScPMa` (slot `0x19F`) are encrypted imports resolved through the AES import resolver at `0x8A8BEC`.

### Example callers of j__CCCrypt:
| Method | Address |
|--------|---------|
| `-[cYmBWSgXWJxYRCHINjHlzUVzCfUOmx viewDidLoad]` | 0x17DD30 |
| `-[DOCZQhrJogOEKjSlnvKzcqezNhmbTnZrTKmZuQmozQbG viewDidLoad]` | 0x17EB74 |
| `-[huebnXtyQVGszmbJGzZTvFnRyKWqPpwHhr viewDidLoad]` | 0x17F968 |
| `-[huebnXtyQVGszmbJGzZTvFnRyKWqPpwHhr viewWillAppear:]` | 0x17FBF8 |
| `-[huebnXtyQVGszmbJGzZTvFnRyKWqPpwHhr viewWillDisappear:]` | 0x17FCC0 |
| `-[huebnXtyQVGszmbJGzZTvFnRyKWqPpwHhr viewWillLayoutSubviews]` | 0x17FD68 |

## Module Registration — sub_29233C (InitFunc_1 callback) @ 0x29233C

Called as an `InitFunc_1` callback during SDK initialization. Registers all 12 Appdome security modules and encodes the SDK version string.

### Module membership bitset

Iterates the data range `ptr_sub_1C0E68..unk_BF09B0` (24-byte entries, in groups of 2):
```c
for each pair (v0, v18) in table:
    v56[v0]  = 1;  // mark module v0 as present
    v56[v18] = 1;  // mark module v18 as present
```
The result is a 32-byte local bitset `v56[32]` — one flag per module. This is passed to `sub_1C2DC4` before registration.

### Module registration loop

Calls `sub_291DC4(module_id, 1, 0)` for module IDs 1–12:
```c
for (v20 = 1; v20 != 13; v20++) {
    sub_291DC4(v20, 1, 0);   // register module as "available"
}
// Then pass-2: sub_291DC4(v0, 0, v1) for ids 13–14 (sub-modules)
```
`sub_291DC4` is the Appdome module registration API — each security feature (Anti-Frida, Secure Enclave, SSL, Threat Scope, etc.) registers itself with an ID.

### Version string encoding (anti-tamper probe)

Encodes the `aLibloaderVersi` string (33 bytes) using NEON `vaddq_s8`:
```c
// NEON path (16-byte blocks):
v36 = vaddq_s8(vdupq_n_s8(v31), xmmword_9D3F10);  // index-based offset
v38[i] = vaddq_s8(vaddq_s8(v36, src_block), 0x05050505...); // shift by 5

// Scalar tail:
v43[v35] = v35 + aLibloaderVersi[v35] + 5;  // byte = position + char + 5
```
The encoded version string is passed to `sub_2244F4` — this function validates the SDK version (the position-dependent encoding means a patched binary will produce a different encoded string, triggering a mismatch).

Sets `byte_C1E274 = 1` and `byte_C1E275 = 1` as initialization completion flags.

## Binary Section Hasher — sub_1BB1E8 @ 0x1BB1E8

Computes SHA-256 integrity hashes over specified binary sections. Called as part of the binary integrity verification pipeline.

### Calling convention
```c
sub_1BB1E8(context, a2, output_hash_buf)
```

### Algorithm
```c
v3 = *(DWORD**)(a2 + 64);  // load section descriptor array
// v3[0] = entry stride, v3[1] = entry count

for (v6 = 0; v6 < v3[1]; v6++) {
    entry = (char*)v3 + v3[0] * v6;  // entry = base + stride * index
    // entry layout:
    //   [+0]  stride (used for indexing)
    //   [+4]  length of section data (CC_LONG)
    //   [+8]  section VA / pointer to data

    CC_SHA256(entry + 8, entry_length, output_hash_buf);
    sub_8D039C(context, *(qword*)(entry+8), output_hash_buf, entry_length);
}
```

Each entry describes a binary section: the VA at `+8` and length at `+4`. SHA-256 is computed over the section bytes and forwarded to `sub_8D039C` (the integrity result accumulator). If any section has been patched, the hash will not match the expected value, triggering a detection event.

**Note**: `j___s10Foundation8TimeZoneVMa` is called after SHA-256 to release the temporary buffer — this is Swift Foundation overhead from the interop layer, not a functional integrity check.

## What is NOT Used

| Technique | Status |
|---------|--------|
| `ptrace(PT_DENY_ATTACH)` | NOT present |
| Inline `SVC #0x80` syscalls | NOT present (instruction not found) |
| `getppid() != 1` (launchd check) | NOT present |
| `isatty(STDOUT)` | NOT present |
| `csops` (code signing ops) | NOT present |
| `task_for_pid` | NOT present |

## Complete Anti-Debug Map

```
  [Every ObjC method]
  ├── CCCrypt(SP, sel, garbage)  ← stub hook probe  (slot 0x19D)
  ├── dladdr chain (self, errno, ivars) ← origin checks
  └── $sScPMa(cleanup)                              (slot 0x19F)

                    ┌─── On every crypto call ───┐
                    │                             │
┌──────────────┐    │  AES-CTR: _kill_debugger    │
│   sysctl     │────│  AES-ECB: _check_secure_threads│
│  P_TRACED    │    │  AES key: sysctl poison     │
└──────┬───────┘    └─────────────────────────────┘
       │
       │            ┌─── Thread (sub_3298B0 spawner) ──────────┐
       ▼            │                                           │
  Debugger? ───────▶│  Exception port check (appdome_excpt...) │
       │            │   └── stub → off_B50C70 → loc_32A150     │
       │            │   └── Swift Hasher._combine(task_port)   │
       │            │   └── dlsym(task_get_exception_ports)    │
       │            │  Secure thread validation                 │
       │            └──────────┬────────────────────────────────┘
       │                       │
       ▼                       ▼
  ┌─────────────┐    ┌──────────────────┐
  │ AES key     │    │ _send_gating_    │
  │ poisoned    │    │ event (severity  │
  │ (silent     │    │ 2/6, ECDSA      │
  │ corruption) │    │ signed)          │
  └─────────────┘    └──────────────────┘
```
