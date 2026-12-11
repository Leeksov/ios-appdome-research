# Event system and Threat Scope — 5.26 / 6.26.11471 (legacy)

> **Legacy (5.26 / 6.26.11471).** For 6.27 (local descriptor-driven reactions, OpenSSL transport, truncated IDs, `ad_kill_app`) see [events-6.27](events-6.27.md); corrections in its §6.
> See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

## Architecture

```
┌─ Detection ────────────────────────────────────────────────┐
│                                                            │
│  [Anti-debug] [DYLD check] [Hook detect] [JB detect]     │
│       │            │             │             │           │
│       ▼            ▼             ▼             ▼           │
│  ┌──────────────────────────────────────────────────┐     │
│  │         sub_3AD5B4(context, severity=6)          │     │
│  └──────────────────────┬───────────────────────────┘     │
│                          │                                 │
│                          ▼                                 │
│  ┌──────────────────────────────────────────────────┐     │
│  │         stub_send_gating_event @ 0x8D10EC        │     │
│  │         (_send_gating_event GOT 0xC2C3D8)       │     │
│  └──────────────────────┬───────────────────────────┘     │
│                          │                                 │
├─ Enrichment ─────────────┼─────────────────────────────────┤
│                          ▼                                 │
│  ┌──────────────────────────────────────────────────┐     │
│  │     EventsMetadataCommonProvider                  │     │
│  │     addNewEventBaseMetaData()                     │     │
│  │     → device_id, app_version, os_version, ts     │     │
│  └──────────────────────┬───────────────────────────┘     │
│                          │                                 │
│  ┌──────────────────────▼───────────────────────────┐     │
│  │     IosEventsMetadataProvider                     │     │
│  │     addNewEventExtendedMetaData()                 │     │
│  │     → platform_specific, hardware_info            │     │
│  └──────────────────────┬───────────────────────────┘     │
│                          │                                 │
│  ┌──────────────────────▼───────────────────────────┐     │
│  │     EventsScoreMetadataProvider                   │     │
│  │     addNewEventExtendedMetaData()                 │     │
│  │     → risk_score, threat_level                    │     │
│  └──────────────────────┬───────────────────────────┘     │
│                          │                                 │
├─ Signing ────────────────┼─────────────────────────────────┤
│                          ▼                                 │
│  ┌──────────────────────────────────────────────────┐     │
│  │     ios_sign_using_enclave                        │     │
│  │     ECDSA P-256 signature via SEP                 │     │
│  └──────────────────────┬───────────────────────────┘     │
│                          │                                 │
├─ Dispatch ───────────────┼─────────────────────────────────┤
│                          ▼                                 │
│  ┌──────────────────────────────────────────────────┐     │
│  │     EventDispatcher::getInstance()                │     │
│  │     dispatch(signed_event)                        │     │
│  │     → HTTPS POST to Appdome Threat Scope          │     │
│  └──────────────────────┬───────────────────────────┘     │
│                          │                                 │
├─ Enforcement ────────────┼─────────────────────────────────┤
│                          ▼                                 │
│  ┌──────────────────────────────────────────────────┐     │
│  │     handle_dynamic_enforcement @ 0xC2C070         │     │
│  │     Server response:                              │     │
│  │     ├── BLOCK → terminate application             │     │
│  │     ├── WARN → show UIAlertController             │     │
│  │     ├── MONITOR → log without action              │     │
│  │     └── CUSTOM → invoke handler                   │     │
│  └──────────────────────────────────────────────────┘     │
│                                                            │
└────────────────────────────────────────────────────────────┘
```

## _send_gating_event — call sites (30+)

### List of calling functions:

| Function | Address | Event context |
|---|---|---|
| `appdome_config_integrity_check_and_gating` | 0x2297C0 | Integrity violation |
| `sub_24E4FC` | 0x24ED4C, 0x24EDFC | Runtime check |
| `appdome_main_protection_engine` | 0x255E88 | Main engine detection |
| `sub_2CF6A0` | 0x2CF810 | Check result |
| `sub_2D0594` | 0x2D0908 | Check result |
| `sub_3072EC` | 0x3073AC, 0x30830C | Multi-check |
| `sub_312480` | 0x3131E4, 0x313994, 0x317128, 0x317158 | Large integrity checker |
| `sub_3179E0` | 0x317A74, 0x317E38, 0x318284 | Multi-point check |
| `sub_32007C` | 0x3223B4, 0x323870 | Validation |
| `appdome_exception_port_checker_main` | 0x32A30C, 0x32D4C0 | Debug detection |
| `sub_32DCF0` | 0x32DF54 | Post-check |
| `sub_32F000` | 0x32F310 | Verification |
| `sub_32FD40` | 0x3302A0 | Result reporting |
| `sub_3567CC` | 0x356940, 0x3569E4 | Check pair |
| `sub_36B5C0` | 0x36D580 | Large function |
| `appdome_detection_flags_init_and_report` | 0x38F45C | JB detection flags |
| `sub_39CA94` | 0x39CE04, 0x39CE40 | Pair check |
| `sub_3BE4C8` | 0x3BEB20 | Late check |
| `sub_8C12D0` | 0x8C1408 | Crypto context |

## Config Integrity Check — appdome_config_integrity_check_and_gating @ 0x2297C0

Decompiled and fully analyzed. This function validates the app's runtime configuration integrity:

**What it checks**:
1. Reads from **CFPreferences** via `CFPreferencesCopyKeyList` — validates the app's plist settings have not been modified
2. Compares `*(v24 + 4)` against hardcoded constant `dword_BDB6B8` = **`0xD3F15801`** (set by `sub_2261E8` @ 0x2261E8) — runtime value vs embedded checksum; mismatch → binary tampered
3. Decrypts and checks 6 detection flag pairs:

| Flag byte | Encrypted source | Description |
|---|---|---|
| `byte_C0448D` | `unk_B239DD` | Detection flag 1 |
| `byte_C04494` | `unk_B239E4` | Detection flag 2 |
| `byte_C044EE` | `unk_B23A33` | Detection flag 3 |
| `byte_C0450F` | `unk_B239BC` | Environment detection |
| `byte_C04551` | `unk_B2397A` | Config detection |
| `byte_C04599` | `unk_B239EB` | State detection |

**On detection**: calls `sub_3AD5B4(context, severity=6)` → `_send_gating_event`

**Key insight**: The CFPreferences check means that modifying the app's plist (e.g. feature flags, config values) is detected even without touching the binary.

**CFPreferences validation detail** (`sub_225EB4` @ 0x225EB4):
1. `dladdr(&OBJC_CLASS___NSMutableDictionary, &info)` — verifies `NSMutableDictionary` is loaded from the expected library (catches library substitution / class swizzle)
2. Decrypts preference key and domain via `sub_215020` (encrypted strings `unk_B23C3A`, `unk_B23AA9`, `unk_B23C61`)
3. `CFPreferencesCopyKeyList(key=qword_C044A8, domain=stru_B7F920)` — reads app preference
4. Checks `*(result + 4) == 0xD3F15801` — the preference must contain this exact 4-byte checksum
5. Returns 0/1; mismatch → integrity violation → `sub_3AD5B4` with severity 6

If the CFPreferences entry is missing or has been modified, OR if `NSMutableDictionary`'s `dli_fname` doesn't match the expected Foundation library path, the check fails.

## Detection Flags Init — appdome_detection_flags_init_and_report @ 0x38F45C

Initializes a second set of detection flags:

| Flag byte | Encrypted source | Note |
|---|---|---|
| `byte_C07FC2` | `"083q"` | 4-byte encrypted string |
| `byte_C07FC9` | `unk_B2E5DD` | Network-related check |
| `byte_C08008` | derived | Derived from C07FC9 |
| `byte_C08070` | `unk_BD0953` | Combined result |
| `byte_C08091` | `unk_B2E5AB` | Final gate flag |

Also calls a Swift Foundation function `__DataStorage._length` to check decrypted data length — verifies that a decrypted detection result is non-empty before reporting.

On detection: `sub_3AD5B4(&unk_C08051, severity=6)`

## EventDispatcher

### Singleton:

```
__ZZN15EventDispatcher11getInstanceEvE8instance @ 0xC2C0D0
→ ZGVZN15EventDispatcher11getInstanceEvE8instance @ 0xC2C080 (guard)
```

### Components:

| Class | Purpose |
|---|---|
| `EventDispatcher` | Singleton dispatcher |
| `EventDescriptor` | Event descriptor |
| `MapLockingIterator<string, pair<timeval, EventDescriptor*>>` | Thread-safe iterator |
| `IosEventsMetadataProvider` | iOS-specific metadata |
| `EventsScoreMetadataProvider` | Threat scoring |
| `EventsMetadataCommonProvider` | Common metadata |

### MessagePolicy:

The `MessagePolicy` parameter is passed to addNewEvent*MetaData — it defines:
- Send priority
- Retry policy
- Offline queueing
- Batching behavior

## Severity Levels

From analysis of `sub_3AD5B4(context, severity)` call sites:

| Level | Value | When used |
|---|---|---|
| 2 | Warning | Detection state report (sub_39CA94 — lib list + 15-flag bitmask) |
| 4 | High | Detection state report, secondary detection (sub_39CA94, sub_32007C) |
| 6 | Critical | Debugger, injection, hook, config integrity, JB detection flags |

## Detection State Reporter — sub_39CA94 @ 0x39CA94

Collects full detection state and reports it as a semicolon-delimited diagnostic string:

1. **Linked list at `a1+96`** — iterates all entries, reads string at `entry[4]`, builds `name1;name2;...` (max 256 bytes)
2. **Linked list at `a1+88`** — same format, separate list
3. **Bitmask at `a1+80` (15 bits, bits 0–14)** — for each set bit, calls `sub_358670(bit_index, buf, remaining)` to append a string representation

Then reports:
- `sub_3AD5B4(context, severity=2)` or `sub_3AD5B4(context, severity=4)` based on `byte_C0813D` flag

Severity 2 = non-critical detection (e.g. suspicious but not confirmed). Severity 4 = elevated. Severity 6 = critical (debugger/hook confirmed).

### 14 Named Detection Flags — sub_358670 @ 0x358670

The 15-bit detection bitmask (bits 0–14 at `a1+80`) is converted to human-readable names by `sub_358670`. Each of the 14 bit positions (0–13) maps to a named detection category, computed via a **computed goto** (`BR X9` jump table at `unk_9D4100`, base `loc_3587C8`).

All 14 names have been **fully decrypted** via the same Unicorn Engine approach as `sub_2123CC` (ciphertext at `0xB2E4A4`–`0xB2E598`):

| Bit | Flag name | Type |
|---|---|---|
| 0 | `DobbyHook` | Single framework |
| 1 | `Substrate` | Single framework |
| 2 | `Substitute` | Single framework |
| 3 | `Ellekit` | Single framework |
| 4 | `Fishhook` | Single framework |
| 5 | `Libhooker` | Single framework |
| 6 | `Frida-Gum` | Single framework |
| 7 | `DobbyHook or Substitute` | Compound (2) |
| 8 | `DobbyHook or Ellekit` | Compound (2) |
| 9 | `Ellekit or Substrate` | Compound (2) |
| 10 | `Libhooker or Substitute` | Compound (2) |
| 11 | `Frida-Gum or DobbyHook` | Compound (2) |
| 12 | `Frida-Gum, DobbyHook or Ellekit` | Compound (3) |
| 13 | `Frida-Gum, Ellekit or Substrate` | Compound (3) |

**Key insight**: All 14 flags are **hooking framework detections** — the bitmask tracks which iOS hooking engines (DobbyHook, Cydia Substrate, Substitute, Ellekit, Fishhook, Libhooker, Frida-Gum) have been detected, individually or in combination. Compound flags fire when multiple frameworks are detected simultaneously.

**Technical details**: Each flag name is inline-AES encrypted (76 KB function contains 14 independent AES decryption state machines, one per bit). The T-tables (`BD934C`/`BD974C`/`BD9B4C`/`BD9F4C`) are shared with `sub_2123CC`. Ciphertext pool: `0xB2E4A4` → `0xB2E598` (consecutive null-terminated strings).

## Event Metadata

### Base metadata (EventsMetadataCommonProvider):
- Device ID
- App bundle ID + version
- OS version
- Timestamp
- Appdome SDK version
- Build configuration hash

### Extended metadata (IosEventsMetadataProvider):
- Device model
- Carrier info (CTRadioAccessTechnology)
- Screen size
- Battery level
- Network type (WiFi/Cellular)
- Locale
- Timezone

### Score metadata (EventsScoreMetadataProvider):
- Risk score (0-100)
- Threat category
- Detection method
- Confidence level

## Offline Support

Appdome caches events when there is no network:
- SQLite database (from `sqlite3_*` imports)
- Sent upon connection restoration
- FIFO queue with TTL

## Data Format

From ObjC strings:
```
Content-Type: application/json (presumably)
Authorization: HMAC-signed token
X-Appdome-Signature: ECDSA P-256 signature
```

Data is encrypted via `_CCCrypt` (AES) before sending.
