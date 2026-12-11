# dyld checks and library detection — 5.26 (legacy)

> **Legacy (5.26).** Current dyld / injection checks: [anti-hook-frida-6.27](anti-hook-frida-6.27.md) and [integrity-6.27](integrity-6.27.md). See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

## Discovered DYLD APIs

| # in blob | Symbol | GOT | Stub | Calls |
|---|---|---|---|---|
| 188 | `__dyld_image_count` | 0xC2CEE8 | 0x8CFD84 | 2 |
| 290 | `__dyld_get_image_header` | 0xC2D398 | 0x8D0300 | 1 |
| 416 | `__dyld_register_func_for_add_image` | 0xC2D7A0 | 0x8D0AEC | 1 |

## 1. Counting and Validating Loaded Dylibs

### Functions:
- `-[PjYhdaUenSU XLwnfKToiZ]` @ 0x1B4864
- `-[PjYhdaUenSU ZFIsWwbyomlafeNjURnp:PXhl:]` @ 0x1B7924

### Algorithm:
```
1. count = __dyld_image_count()
   → Returns the number of loaded Mach-O images

2. for i in 0..count:
   header = __dyld_get_image_header(i)
   → Returns struct mach_header* for image #i

3. dladdr(header, &info)
   → Fills in Dl_info:
     - dli_fname: full path to the dylib
     - dli_fbase: base address
     - dli_sname: nearest symbol
     - dli_saddr: symbol address

4. Compare dli_fname against the whitelist
   → The list is encrypted via sub_2123CC
   → Upon detecting an unknown dylib → assertion failure

5. __assert_rtn(function, file, line, message)
   → Crashes the application with diagnostics
```

### What is detected:
- `FridaGadget.dylib` — Frida inject
- `MobileSubstrate.dylib` — Cydia Substrate
- `SubstrateLoader.dylib` — Substrate loader  
- `substitute-loader.dylib` — Substitute (Chimera/Odyssey)
- `libcycript.dylib` — Cycript runtime
- `SSLKillSwitch.dylib` — SSL pinning bypass
- `MobileGestalt.dylib` — if injected in a non-standard way
- Any DYLD_INSERT_LIBRARIES dylibs

### Data format:
Encrypted strings are stored at addresses `0xB20xxx`, `0xB22xxx`, `0xB23xxx`.
Decryption via `sub_2123CC` on each check.

## 2. Realtime Monitoring via Callback

### Function: `sub_33D8E8` @ 0x33D8E8

### How it works:
```
1. __dyld_register_func_for_add_image(callback)
   → Registers a callback invoked by dyld upon loading
     EVERY new Mach-O image

2. When the callback fires:
   ├── Sets up a Mach port (msgh_bits = 5395)
   ├── Checks _voucher_mach_msg_set
   ├── Sends a Mach message for validation
   ├── Checks msg.msgh_id:
   │   ├── 71 → standard Mach-O (error code -308)  
   │   └── 4916 → ObjC runtime message
   ├── Validates msg.msgh_size
   │   ├── Must be 4*count + 68
   │   └── Or 36 for simple messages
   ├── Checks MACH_MSGH_BITS_COMPLEX (0x80000000)
   └── Returns code: 0=OK, -300=fail, -301=critical, -308=unknown

3. If code != 0:
   → Event reporting
   → Possible app termination
```

### Mach message validation protocol (from decompile of sub_33D8E8):

The callback sends a Mach message and validates the response structure:
```
msg.msgh_bits = 5395 (0x1513)
msg.msgh_voucher_port = 0x12D000000000 (versioning constant)

Validation checks:
  msg.msgh_id == 71     → code -308 (unexpected standard message)
  msg.msgh_id == 4916   → ObjC runtime path
  msg.msgh_size == 4*count + 68 → validates body length
  msg.msgh_bits & 0x80000000  → MACH_MSGH_BITS_COMPLEX check
  (HIDWORD & 0xFF0000) == 0x110000 → header magic

Error codes:
  0 = OK
  -300 = detection failure (known bad library detected)
  -301 = critical detection
  -308 = unknown/unexpected message id
```

The callback builds a **Swift `Set<AnyHashable>`** of loaded library identifiers:
- Creates set with `Set(minimumCapacity: 4*count)` (Swift runtime call)
- Compares each entry via `AnyHashable.==` (`j___ss11AnyHashableV2eeoiySbAB_ABtFZ`)
- Unknown library → `-300` error → `_send_gating_event`

### Why this works even with late injection:
- The callback is registered ONCE at startup
- dyld invokes it for every new load, including:
  - `dlopen()` from application code
  - `dlopen()` from injected code
  - Automatic dependency loading
- Even if injection happens via `DYLD_INSERT_LIBRARIES` — the callback sees the moment of loading

## 3. dladdr — Mass Monitoring (9242 calls)

**Symbol**: `_dladdr` (decrypted #48)  
**Stub**: 0x8D0C78  
**Calls**: 9242 — THE MOST CALLED API

### How it is used:

Appdome inserted a `_dladdr` call into practically **every ObjC method**:

```objc
// Original method:
- (void)viewDidLoad {
    [super viewDidLoad];
    // ... code ...
}

// After Appdome:
- (void)viewDidLoad {
    Dl_info info;
    dladdr(__builtin_return_address(0), &info);
    // info.dli_fname now contains the path to the calling module
    // If not from the main binary → hook detected
    
    [super viewDidLoad];
    // ... code ...
}
```

### Example calls:

| Method | Address |
|---|---|
| `-[...viewDidLoad]` | 0x17DD30 |
| `-[...viewWillLayoutSubviews]` | 0x17DDD8 |
| `-[...setPosition:]` | 0x17E174 |
| `-[...drawRect:]` | 0x17E19C |
| `-[...viewWillAppear:]` | 0x17FBF8 |
| `-[...viewWillDisappear:]` | 0x17FCC0 |
| `sub_1BAE90` (CCHmac caller) | 0x1BAE90 |
| ... | 9236 others |

### What it detects:
- **Method swizzling** — replacing ObjC method implementations (Substrate/fishhook)
- **Inline hooks** — overwriting function prologues with JMPs
- **PLT/GOT hooks** — replacement via fishhook/substitute
- **Frida script injection** — code from a Frida agent

## 4. _getenv — Environment Variable Checks (155 calls)

**Symbol**: `_getenv` (decrypted #36)  
**Stub**: 0x8D0BE8  
**Calls**: 155

### Checked variables:
- `DYLD_INSERT_LIBRARIES` — dylib injection via env var
- `DYLD_LIBRARY_PATH` — library path replacement
- `DYLD_FRAMEWORK_PATH` — framework replacement
- `_MSSafeMode` — Substrate safe mode indicator
- `SIMULATOR_DEVICE_NAME` — iOS Simulator
- `SIMULATOR_UDID` — Simulator device ID
- Others (encrypted)

### Usage pattern:
```
Every significant ObjC method:
├── dladdr(caller) → module check
├── getenv("DYLD_INSERT_LIBRARIES") → injection check
└── method continuation
```

## 5. _dlopen + _dlsym (5 + 1 calls)

### _dlopen:
| Function | Address | Purpose |
|---|---|---|
| `+[qLJQaIQvsEamla typeName]` | 0x1A841C | Attempts to load a library for verification |
| `-[qLJQaIQvsEamla GrqkUss]` | 0x1A84CC | Load verification |
| `-[qLJQaIQvsEamla stop]` | 0x1A857C | Unload/verification |
| `sub_2359B8` | 0x2359B8 | AES+sysctl combo |
| `sub_2367B8` | 0x2367B8 | Chain |

Used to attempt `dlopen()` on known inject libraries. If the library loads — it is already in memory or available → jailbreak/inject.

### _dlsym:
**Function**: `sub_1BB180` @ 0x1BB180

Integrity guard for internal callback structures. Checks `*(a2+40)` — if that pointer is non-null AND its first field (`**(a2+40)`) is non-zero, calls `exit()`. Used to detect overwritten internal function pointers (e.g. from Substrate method patches or fishhook GOT hooks).

## 6. _pthread_atfork — fork() Detection (symbol #120)

**Symbol**: `_pthread_atfork` (encrypted import #120)

iOS in normal conditions does **not support** `fork()` for sandboxed applications. Jailbreak environments (Unc0ver, Checkra1n, etc.) lift this restriction.

**How it is used**:
- Appdome registers a handler via `pthread_atfork(prepare, parent, child)`
- If `fork()` is called — the handler fires
- In a sandboxed iOS application, a working `fork()` → jailbreak detected

**Why it is effective**:
- On a clean iOS device, `fork()` in a normal app is not possible
- A working fork → sign of jailbreak
- Cannot be bypassed without patching the jailbreak itself

## Summary

```
DYLD Protection Flow:
                                                    
  [Startup]                                         
  ├── __dyld_register_func_for_add_image(callback)  ← Realtime monitor
  │                                                  
  [Every ObjC method]                               
  ├── dladdr(caller) → check origin                 ← 9242 calls
  ├── getenv("DYLD_INSERT_LIBRARIES") → check env   ← 155 calls
  │                                                  
  [Periodic]                                        
  ├── __dyld_image_count() → count dylibs           
  ├── __dyld_get_image_header(i) → get each header  
  ├── dladdr(header) → get dli_fname                
  ├── Compare with encrypted whitelist              
  │                                                  
  [On new dylib load]                               
  ├── callback fires                                
  ├── Mach message validation                       
  ├── msgh_id / msgh_size checks                    
  │                                                  
  [On detection]                                    
  └── _send_gating_event → Appdome backend          
```
