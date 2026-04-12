# Encrypted Detection Strings

## Overview

Appdome encrypts all strings used for internal configuration and infrastructure.
Decryption is performed by `sub_2123CC` (11,348 bytes of machine code / ~81 KB of pseudocode).

| Parameter | Value |
|----------|----------|
| Decryption function | `sub_2123CC` @ 0x2123CC |
| Number of calls | 1042 |
| Unique encrypted addresses | 588 |
| String address range | 0xB20195 — 0xB3B8AE (`__objc_ctorinfo`) |
| Output buffer range | 0xBF8000 — 0xC08xxx (`__bss`) |
| Encryption | Custom AES-like scheme (T-tables @ BD934C/BD974C/BD9B4C/BD9F4C) |
| Key | Embedded in state-machine; different from import decryption key |
| **Decrypted** | **588 / 588 (100%)** — Unicorn Engine ARM64 emulation |

## Decryption Mechanism

### Call signature:
```c
void sub_2123CC(void *dst_buffer, const void *encrypted_src, int flags);
// dst_buffer: address in __bss for the decrypted string
// encrypted_src: address of encrypted data in __objc_ctorinfo
// flags: 0 for pure decryption
```

### ARM64 call pattern:
```asm
ADRL  X0, unk_C04088        ; destination buffer (__bss)
ADRL  X1, unk_B20562        ; encrypted source (__objc_ctorinfo)
MOV   W2, #0                ; flags = 0
BL    sub_2123CC             ; decrypt → dst
```

### Function architecture:
- Obfuscation: **state-machine dispatcher** (~15 states per call)
- Key: embedded constants W27=#0x88D8E074, W23=#0x7BDCFB80, W26=#0x7AAA0C2E
- T-tables: `X20=BD934C`, `X22=BD9B4C`, `X25=BD974C`, `X28=BD9F4C` (4×1024 bytes)
- External calls: **0** for flags=0 (pure decryption, no syscalls)
- Decryption on **every call** (no caching)
- Output buffers pre-filled with 0xFF

## Key Finding: Strings Are Config, Not JB Indicators

Decryption revealed that `sub_2123CC` encrypts **internal Appdome SDK configuration and infrastructure strings**, NOT classic jailbreak paths (Cydia, MobileSubstrate, etc.).

Jailbreak paths and inject library names are stored elsewhere in the binary or use a different detection mechanism (dladdr checks, __dyld_image_count, hash comparison).

---

## Decrypted Strings — Complete List (399 unique)

### 🌐 Network Endpoints

| String | Purpose |
|--------|---------|
| `api.mixpanel.com` | Mixpanel analytics |
| `decide.mixpanel.com` | Mixpanel A/B testing |
| `appdome.sp.backtrace.io` | Appdome crash reporting backend |
| `checkip.amazonaws.com` | External IP detection |
| `127.0.0.1` | Localhost IPv4 |
| `0.0.0.0` | Wildcard bind address |
| `::` / `::1` / `::ffff:127.0.0.1` | IPv6 addresses |
| `localhost` | Hostname |
| `15.7` | Minimum iOS version |

### 🔒 Anti-Debugging & Detection

| String | Purpose |
|--------|---------|
| `AntiDebuggingTest` | Anti-debug test name |
| `AntiMemdump` | Memory dump detection |
| `DetectHookFrameworksIOSTest` | Hook framework detection test |
| `NativeDebuggerIsConnected` | Flag: native debugger connected |
| `Symbol is hooked since svc #80 instruction isn't the second instruction` | Symbol hook detection via SVC |
| `AppChecksumError` | App checksum mismatch |
| `AppObjcClasses` | ObjC classlist verification |
| `AppStrTab` / `AppSymTab` / `AppIndirect` | Binary section verification |
| `AntampAppTextHash` | __text section hash (anti-tamper) |
| `AntampDylibLoadCommands` | Dylib load command control |
| `AntampFrameworksDylibCommands` | Framework load command control |
| `AntampRpathLoadCommands` | @rpath load command control |
| `AddedDylibs` / `DylibNames` | Added dylib detection |
| `RemoveDylibs` / `RemovedDylibsHashes` | Removed dylib list |
| `is_data_dump` / `is_full_dump` / `is_heap_dump` | Memory dump detection flags |

### 🔀 Scramble / Obfuscation Config

| String | Purpose |
|--------|---------|
| `scramble_lazy_imports` | Scramble lazy imports |
| `scramble_non_lazy_imports` | Scramble non-lazy imports |
| `scramble_text_section` / `scramble_text_section_3rd` | Scramble __text |
| `disable_main_scramble` | Flag: disable main scramble |
| `got_restore_data` / `got_restore_data_arm64` | GOT restoration data |
| `laziz_exports` / `laziz_exports_arm64` | LAZIZ obfuscator exports |
| `encrypt_app_const_data` / `encrypt_app_strings` | App data encryption |
| `obfuscate_3rd_blacklist` | Third-party blacklist obfuscation |

### 🏗️ Internal Threads & Mutexes

```
&do_security_checks_thread      &early_test_thread_start
&init_efs_rulebase              &queue_threads_scheduler_thread
&run_init_end                   &secstr_test_thread
&worker_thread                  AD_SHARED_PTHREAD_ITEMS
DomainCommunicationList::init_lock    VolatileLogger::_mutex
SettingsDict::mapLock           efs_crypt_file_in_place_lock
efs_rulebase_cacheLock          eventsScoreInstanceLock
ipHost_rwlock                   sessionMapperLock
threshold_mutex / threshold_cond      worker_thread_lock / worker_thread_cond
tracked_events_data_mutex       save_dictionary_to_file_lock
```

### 🪝 Swizzled ObjC Methods (53)

Appdome swizzles these methods for EFS (Encrypted File System) encryption/monitoring:

**NSData / NSString file I/O:**
```
dataWithContentsOfFile:          dataWithContentsOfFile:options:error:
dataWithContentsOfURL:           dataWithContentsOfURL:options:error:
initWithContentsOfFile:          initWithContentsOfFile:encoding:error:
initWithContentsOfFile:options:error:    initWithContentsOfURL:
initWithContentsOfURL:encoding:error:    writeToFile:atomically:
writeToFile:atomically:encoding:error:  writeToFile:options:error:
writeToURL:atomically:           writeToURL:atomically:encoding:error:
newWithContentsOf:immutable:     stringForKey:
```

**NSFileHandle:**
```
fileHandleForReadingAtPath:      fileHandleForReadingFromURL:error:
fileHandleForUpdatingAtPath:     fileHandleForWritingAtPath:
initWithFileDescriptor:          initWithPath: / initWithURL:
```

**NSNotificationCenter:**
```
addObserver:selector:name:object:        removeObserver:name:object:
addObserverForName:object:queue:usingBlock:
```

**UI / Share:**
```
UIActivityViewController / initWithActivityItems:applicationActivities:
UIDocumentInteractionController / interactionControllerWithURL:
hitTest:withEvent:    setDelegate:    beginAppearanceTransition:animated:
```

### 🔑 Configuration Keys

```
AnalyticsEndpointURL       EfsRulebaseJson / EfsUpgrade
EfsNsEncryptPlistFiles     EfsNsOmit{Array,Data,Dictionary,Image,Mail,...}
IosNetworkHooksRulebaseJson     IosImpHooksExcludedBinariesFile
GlobalMetadataRelativePath      HiddenMetadataPath
LibloaderBuildID                LibloaderStartEventSent
UnityEncIosEncodedKey           SecurityChecksMaxTestRecur
SecurityTestFirstRunDelay       SecurityTestIndices
SecurityTestRecurrence          SecurityTriggerModulus
MixPanelRemovedFields           MixpanelCheckNetworkAvailability
BindingUIApplicationMainLazyData    DisableMetadataMagicCorruption
DoNotCallUrlSessionOrigChallengeHandler    CallNSURLConnectionOrigChallengeHandler
WkWebViewInAppFilesInstallHooksImmediatelly
```

### 🔒 MD5 Hashes (21) — Unknown Content

These are likely hashes of binary sections, config files, or bundle identifiers:

```
048f9d9ad21bc137ee48300e90374d37    0ca039ccd041ccc282b01e8ea7cbf1ff
12f07a24fe3c75ab9e3501f1e04a9832    15f30429404e0a7a88fbd69a793da285
27d1c93b46fee7210b266e1e6478c059    2b2c98ca9fb278a5bf14b3fe9ac8cc95
460693409adf7e5c8001e6036e00c896    47ef7b2f27fe830cd51a535e7b8d7bf8
62fb2dfe750c5340380de075f2b00c67    68faa0bdfcdfe01d79b592199b200bf1
718c00ca96c8288179b41a83ab469d3f    8bbc13ee4eb62e9707537fd948d5ef20
92d47e8d32fe69916da218195d940349    92da239b900f6f8b17581e55adcf76f6
b96e7a45095f5ed683d3169f4c7196ee    bf8e70c2a69f0d78dbf8a8edc0772483
e5f54f7ec8b9e8fdd7b3be63ce56be93    e8197ef5981bda480b34c9e4f85e5bfe
ed8350552e0e780156c6cec5643d1af8    ed9d0e2eaae14a4bba0f853a071cd8d2
f675b33dc35619b55d09dfefd6e7bfd3
```

### 🔗 Hash-Pairs (13) — Configuration Identifiers

Format `category_hash_item_hash` — likely EFS or event config:

```
3850ed6979e9bc7f3998ec73ac706817_197debf77d5d0b29eae92283723fddec
3850ed6979e9bc7f3998ec73ac706817_9a79c7cbc5ba3c56afa2889adf238a4f
4356840ff2192e1a65e22e75fd2eda5d_1ce1e4e82dbeaaa9d8c32d7a53cba845
4356840ff2192e1a65e22e75fd2eda5d_ac528a9d81c982c77f6fcbbba8afce07
4356840ff2192e1a65e22e75fd2eda5d_c355869dededa5f1a1de96f9a9783677
4356840ff2192e1a65e22e75fd2eda5d_ce86dbf03b769755e3eaf708be5e91d8
4356840ff2192e1a65e22e75fd2eda5d_f3174e8065184cf58851de5d46282091
dbf40d1c4fbf5e2d7be3d41ce524cf16_22a107ad70d4eeb4f096e4e830db54cc
dbf40d1c4fbf5e2d7be3d41ce524cf16_82018789c0a3a2e4b36627f44c18d51e
dbf40d1c4fbf5e2d7be3d41ce524cf16_9d0e3e524dbf8399e14e9c1ecbb1cc5f
dbf40d1c4fbf5e2d7be3d41ce524cf16_af32354ba9ec7fe000757be3fbfa5dfa
dbf40d1c4fbf5e2d7be3d41ce524cf16_d99970598856f4e54dfba86a55988f57
ecc9dac88c78306c1a76e56058f5e219_9c1374e9609d1be49c396f49c5eb6324
```

### 🔑 Hardcoded Tokens & Keys

| String | Notes |
|--------|-------|
| `KnqeajD8$UM4$j!91tj*0iwar9E&VrwU#MmlTqfTzyFv7iXqaJ` | Hardcoded key/password (46 chars) |
| `RZwOx9tNGyCF285SQhWVbPFNt2jPdBUjq6duOBB9VPVMp64pDACSCosanjmxsMam` | Token (64 chars) |
| `wrvOOrlUrlkmm77Np9qlHVqpp3gddkmv1ekweQgrreMQ9i6wRiPC3yPm801Z` | Token (60 chars) |
| `iwerhg984hgsa0dg929b` | Short key (20 chars) |
| `fTjs9rArCiJEVX` / `j1O1pP4cpnaLPxs2xoSf` / `uTPEauDexK34zwVRiCRp` | Short tokens |
| `LAZIZ` | Internal codename for the import obfuscator |

### 📋 Format Strings & Regex

```
%02X / %02x / %1hhx / %2hhx    — hex byte formatting
$s1$%06x$%s$%s                  — shadow password hash (crypt(3) format)
%02x%02x:%02x%02x:...           — IPv6 address format (16 groups)
^(OPTIONS|GET|HEAD|POST|PUT|DELETE|TRACE|CONNECT|PATCH) [^ ]+ HTTP — HTTP regex
. Event Timestamp:               — event log prefix
%s/%s / %s%s                    — path/string join patterns
%s.%s.flock                     — lockfile pattern
```

### 🏷️ Misc Strings

```
ARM64 / ARMV7 / ARMV7 thumb2 / gdb ARMV7 thumb  — architecture strings
MD5 / SHA256 / UUID            — algorithm/identifier names
CA-certs / .pem                — certificate-related
C / O / I / CN / US            — X.509 fields
Appdome                        — SDK brand
LAZIZ                          — import obfuscator codename
SECURITY_CHECKS / EVENTS_METADATA_IMPL / EVENTS_SCORE  — module names
The app has detected a potential security threat on this device.  — UI message
Initiated exit                 — log message on shutdown
ERROR: empty mixpanel data     — analytics error
{"error":"Unknown EventID"}\n  — backend error response
```

## Tools

### Address dump (IDA):
```bash
# Run ida_dump_encrypted_strings.py → /tmp/appdome_strings_dump.json
```

### Decryption (Unicorn Engine):
```bash
pip install unicorn
python scripts/appdome_unicorn_decrypt.py /path/to/libloader \
    --json /tmp/appdome_strings_dump.json \
    --out data/decrypted_strings.json
```

## Conclusion: Detection Architecture

Decryption of `sub_2123CC` strings revealed: **jailbreak paths, inject library names, and environment variables** (Cydia, MobileSubstrate, FridaGadget, DYLD_INSERT_LIBRARIES) are **NOT stored in this pool**.

Instead, Appdome detects these threats via:
1. **Mass dladdr checks** (9,242 calls) — verifies the origin of every loaded symbol
2. **getenv** (155 calls) — checks DYLD_INSERT_LIBRARIES and similar variables
3. **dlopen/dlsym probing** — probes for known libraries at runtime
4. **__dyld_image_count + __dyld_get_image_header** — iterates all loaded dylibs
5. **Separate encrypted string pool** (if it exists in 0xBD0xxx range)
