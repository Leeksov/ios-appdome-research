# Delta — libloader v5.26 vs v6.26

Two libloader builds were re-analysed via IDA MCP side by side:

| Build | MD5 | Size | Version string |
|-------|-----|------|----------------|
| **v5** (matches docs/en/) | `24bcbbdbf61fa37dd00db88ba40ad4d8` | `0xC2DDD8` ≈ 12.8 MB | `LIBLOADER_VERSION=5.26.9654.71427` |
| **v6** (newer)            | `1f722cd224ef5aa95afe55a621afccb4` | `0x689ED8` ≈ 6.6 MB  | `LIBLOADER_VERSION=6.26.1.75068`    |

The original analysis in `docs/en/01_overview.md` … `08_events.md` was done
on v5; every VA from those docs still resolves to a function of the expected
size in this v5 binary. v6 is a significantly leaner, more obfuscated build —
addresses moved, helpers were merged, and a new self-keyed crypto trap was
added in InitFunc_1.

The rest of this doc covers v6's changes and the **shared resolver-cache
attack surface** that lets a single fishhook strategy cover both.

## Identity

| Field | Value |
|-------|-------|
| Module | `libloader` (newer) |
| MD5 | `1f722cd224ef5aa95afe55a621afccb4` |
| SHA-256 | `8e64653e428b2be1ab22f3b7f3e8298fa954c9210724e8e6c236262bcc796ebb` |
| Image size | `0x689ED8` (≈ 6.6 MB — **down from ~10 MB+**) |
| Total functions | 11 056 (1 639 named) |
| Total strings | 11 522 |
| Version string | `LIBLOADER_VERSION=6.26.1.75068` (in `__cstring` @ `0x581188`) |

## Layout changes

| Element | Old VA | New VA | Note |
|---------|--------|--------|------|
| `__text` | up to ~`0x9D…` | `0x4000 – 0x47CAF4` | __text alone shrank by ~5 MB |
| `__la_symbol_ptr` | massive | `0x5BC8D0 – 0x5BDBD8` (609 slots) | smaller |
| `__got` | — | `0x5BC000 – 0x5BC8D0` (282 slots) | |
| `__bss` | — | `0x654000 – 0x67BB20` | resolver cache lives here |
| Encrypted import blob | `0x9D4A80` (1 MB) | **GONE** | inline-resolved instead |
| AES-256 key VA | `0xAD4A80` | n/a | |
| AES-256 IV VA | `0xB14AA0` | n/a | |
| AES T-tables | `0xBD934C/74C/B4C/F4C` | **`0x640CA0` / `0x6408A0` / `0x6410A0` / `0x6414A0`** | moved into `__data` |
| Detection-flag ciphertext | `0xB2E4A4 – 0xB2E598` | **not relocated yet** (encrypted strings still in `__objc_ctorinfo`-equiv region) | |

## Key function moves

| Role | Old | New |
|------|-----|-----|
| `InitFunc_0` (hw-crypto probe) | `0x46ADC` | `0x46ADC` (unchanged — same bit-mask `dword_67BB20`, was `dword_C1E048`) |
| `InitFunc_1` (module registration) | `sub_29233C` | **`sub_23937C`** — **rewritten to contain an inline AES-CTR engine** (see below) |
| String decryptor pool 1 (`sub_2123CC`) | separate | **merged** into `sub_20F7C0` (0x60E8 bytes ≈ 25 KB) |
| String decryptor pool 2 (`sub_215020`) | separate | **merged** into the same `sub_20F7C0` |
| AES-CBC import decryptor (`appdome_aes_cbc_decrypt_impl`) | `0x2B5BFC` | `sub_2B590C` (slightly different layout) |
| Import resolver (`appdome_import_resolver_aes_decrypt_dlsym`) | `0x8A8904` | **`sub_45B6E8`** (binary is smaller) |
| Resolver fast-path / cache lookup | implicit | **`sub_459FB0` @ `0x45A334`** — single shared dispatcher |
| **Runtime resolved-pointer cache** | `qword_C0A390` (single ptr) | **`unk_667E10`** — full `void *[N]` table in `__bss` |
| `sub_2359B8` (was sysctl/AES-key-poison trap) | giant | **shrunk to a 0x9C-byte bool stub** — old trap moved or removed |
| AES-CTR + `_kill_debugger` trap | `0x31C818` | `sub_31B684` |
| AES-ECB + `_check_secure_threads` trap | `0x8BB3A4` | not at that VA (binary smaller); equivalent likely inside merged crypto modules |
| Flag-names dispatcher | `0x358670` | `sub_356EDC` |
| Exception-port checker spawner | `0x3298B0` | `sub_323E24` |
| `_dyld_register_func_for_add_image` callback | `0x33D8E8` | `sub_339E98` (still huge) |
| `_send_gating_event` wrapper | `sub_3AD5B4` | `sub_39E91C` (now 125 KB — even more CFG-flattening) |
| Config integrity check | `0x2297C0` | `sub_229798` (much smaller — 0x130 vs 0x46ADC bytes) |
| Detection-flags init | `0x38F45C` | `sub_38E530` |
| `exception_port_has_receive_right` implementation | `loc_32A150` | **`sub_2FB4A8`** — still calls `task_get_exception_ports(mach_task_self_)` then reads `port_info[2] & 2` |
| Once-guard for hw-crypto probe | `byte_BF4198` | `byte_654198` |

## New technique #1 — `InitFunc_1` is itself an AES-CTR engine, self-keyed

`sub_23937C` (which `InitFunc_1` tail-calls) now contains an **inline AES-CTR
T-table implementation**. Magic numbers in the state-machine: `1772681847`,
`1919569424`, `822906128`, `1450973057`, etc.

Three new properties that did not exist in the old `InitFunc_1`:

1. **Module-registration loop survives in the same function** (registers
   modules 1–13 via `sub_238A74(id, 1, 0)`, then sub-modules 1–14 via
   `sub_238A74(id, 0, …)`).
2. **AES key material is read at the address `(uint64)InitFunc_1 & ~1ULL`** —
   i.e. the function's own first 32 bytes are used as AES round-key seed.
   Any inline patch of `InitFunc_1` changes the key → all subsequent
   decryptions corrupt → app fails silently.
3. **The whole function is one giant control-flow-flattened state machine** —
   ~250 named states; cannot be patched piecewise.

## New technique #2 — Single resolved-pointer cache `unk_667E10`

In the old build, every encrypted import had its own GOT/stub pair populated
by the resolver at first call. In the new build:

* The static import table contains **987 self-import slots** (vs 754 imports
  with library spoofing in old). Names are now **C++-mangled Appdome class
  symbols** (e.g.
  `__Z32exception_port_has_receive_rightj`,
  `__ZN18MapLockingIterator…`,
  `__ZZN28EventsMetadataCommonProvider…`)
  + a short tail of **random base62 strings** (the libc decoys), matching
  the old style.
* **All resolution flows through one shared dispatcher**:

  ```
  loc_45A334:                    ; entry point of every stub in __stubs
      ADRL X9, unk_667E10        ; cache base
      CBZ  X9, loc_45A354        ; (dead — addr is static)
      LSL  X10, X16, #3          ; idx*8
      LDR  X11, [X9, X10]        ; cache[idx]
      CBNZ X11, loc_45A350       ; hit → BR X11
      B    loc_45A354            ; miss → slow path
  loc_45A350:
      BR   X11                   ; tail-call into resolved fn
  loc_45A354:
      <save regs>
      MOV  X0, X16
      BL   sub_45B6E8            ; AES-decrypt name + dlsym + cache store
      MOV  X9, X0
      <restore regs>
      BR   X9                    ; tail-call result
  ```

* **`unk_667E10` is a `void *[N]` cache in `__bss`** — runtime-populated, one
  slot per import index. Slot indices observed up to at least `0x190 = 400`;
  with 987 total imports the table is presumably `void *[987]` (≈ 7900 bytes).

* Each `__stubs` entry is a 2-instruction trampoline:

  ```
  MOV  X16, #<idx>
  B    loc_45A334
  ```

### Consequence for hooking

Plain fishhook of libc symbols inside libloader is now **fully defeated by name**:

* fishhook walks libloader's `__la_symbol_ptr`/`__got` and compares stored
  symbol names against the hook list;
* but the stored names are **decoy C++ class names**, not `sysctl` /
  `dladdr` / etc.;
* so `rebind_symbols({"sysctl", …})` will never match any slot in libloader.

The genuine libc/dyld functions are reachable only through the runtime cache
`unk_667E10`. The remaining technique is:

> **Walk `unk_667E10` at runtime, call `dladdr()` on every non-null slot, match
> against `Dl_info.dli_sname`, and overwrite the slot in-place.** No
> `mprotect` needed (the table lives in `__bss`, which is already RW).

Implemented as `tweak/AppdomeHide/src/ah_appdome_table.m`.

## What stayed identical

* Hardware-crypto probe (`InitFunc_0` @ `0x46ADC`) — same bit assignment
  (NEON=1, CNTPCT=2, AESE=4, SHA1H=8, SHA256SU0=0x10, PMULL=0x24).
* `exception_port_has_receive_right` logic — still
  `task_get_exception_ports(mach_task_self_) → port_info[2] & 2`.
* `_send_gating_event` ↔ `EventDispatcher::getInstance()::instance` ↔
  `handle_dynamic_enforcement` triplet (all three present as self-imports at
  `0x688040`, `0x688058 / 0x688088`, `0x688048`).
* All 8 module-availability flags exposed as self-imports at `0x688000` —
  AIRWATCH, ANTI_FRIDA_CUSTOM, BACKTRACE, GOOD_SDK,
  IOS_NETWORK_SWIFT_EXTENSION, NETINFRA_SSL_TERM_CERT, SSL_INSPECT,
  THREAT_SCOPE.
* Network endpoints (`appdome.sp.backtrace.io`, `api.mixpanel.com`,
  `decide.mixpanel.com`, `checkip.amazonaws.com`) are **still encrypted** —
  zero cleartext hits in `__cstring`.

## Open questions

1. Where are the new pool-1/pool-2 ciphertext blocks? — they were at
   `0xB20xxx–0xB3Bxxx` in old. The new binary's `__objc_ctorinfo` equivalent
   needs locating (likely in `__objc_const` `0x5F5830 – 0x60DFA8`).
2. Is import-name encryption still AES-256-CBC with the same key/IV
   structure? The static blob is gone; the resolver inline-decrypts each
   name on demand inside `sub_45B6E8`. Names are likely encrypted in-place
   in `__cstring` adjacent to the decoy strings.
3. Does the new self-keyed `InitFunc_1` AES engine produce a value that is
   later consumed (e.g. as one of the AES round keys for the import
   resolver)? — strong suspicion: yes; this would mean any inline patch of
   `InitFunc_1` instantly bricks the import resolver too.

## Shared attack surface — universal cache-lookup signature

On **both v5 and v6** the only real-named libSystem imports are `_dlopen`
and `_dlsym`. Everything else — `sysctl`, `dladdr`, `getenv`, `_dyld_*`,
`pthread_atfork`, `task_get_exception_ports`, `stat`/`open`/`fopen`,
`getaddrinfo`/`connect` — is resolved at runtime via
`dlsym(RTLD_DEFAULT, decrypted_name)` from Appdome's import resolver.

That gives two complementary hooks via plain fishhook:

### Stage 1 — fishhook `_dlsym`

Implemented in `tweak/AppdomeHide/src/ah_dlsym_filter.m`. When the
Appdome resolver does `dlsym(RTLD_DEFAULT, "sysctl")` we return our
`hk_sysctl` trampoline; ditto for the ~20 other targets in the filter
table. The resolver writes our pointer into its per-index cache and
every subsequent libloader stub call ends up jumping into us.

### Stage 2 — signature-scan resolver cache

Implemented in `tweak/AppdomeHide/src/ah_appdome_table.m`. Each
libloader stub eventually reaches a cache-lookup dispatcher whose tail
is byte-identical on both v5 and v6:

```
LSL  X10, X16, #3         ; 0A F2 7D D3
LDR  X11, [X9, X10]       ; 2B 69 6A F8
CBNZ X11, +8              ; 4B 00 00 B5
B    +8                   ; 02 00 00 14
BR   X11                  ; 60 01 1F D6
```

This 20-byte tail matches **exactly once** per binary:

| Build | Match address | Found inside |
|-------|---------------|--------------|
| v5    | `0x8A8BF8`    | `sub_8A8904` (the import resolver itself) |
| v6    | `0x45A340`    | `loc_45A334` (standalone dispatcher, called from every `__stubs` entry) |

The twelve bytes immediately before the match encode the cache base:

```
ADRP X9, <page>
ADD  X9, X9, #<imm12>
CBZ  X9, miss
```

Decoding ADRP + ADD at runtime yields:

| Build | Cache base VA |
|-------|---------------|
| v5    | `0xC0A398`    (next to the `qword_C0A390` reported in docs §02) |
| v6    | `0x667E10`    (`unk_667E10` in `__bss`) |

The tweak walks the cache, calls `dladdr()` on every non-NULL slot, and
overwrites slots whose recovered `dli_sname` matches a hook target. No
`mprotect` is needed — both cache bases live in writable segments.

## TL;DR for the tweak

* Plain fishhook by name on `sysctl` / `dladdr` / `getenv` / `_dyld_*` /
  `pthread_atfork` / `task_get_exception_ports` will hit **zero** slots
  inside libloader — those names never appear in its static symbol
  table on either version.
* The two stages above cover both versions with **only fishhook**:
  Stage 1 hooks `_dlsym`, Stage 2 finds the resolver cache by signature
  and rewrites resolved slots.
* The remaining fishhook modules (`ah_sysctl.m`, `ah_dlfcn.m`, etc.)
  still serve a purpose: they hook host-app code that imports these
  libc symbols by their real names, and they own the replacement
  function bodies that both stages install / return.
