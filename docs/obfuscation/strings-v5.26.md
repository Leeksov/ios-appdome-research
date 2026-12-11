# Encrypted strings — 5.26 (legacy)

> **Legacy (5.26).** 6.26 / 6.27 use AES-256-CTR keyed by init-function code: [crypto-keys-6.27](../features/crypto-keys-6.27.md). See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

## Overview

Appdome encrypts all strings used for internal configuration and infrastructure.
Decryption is performed by `sub_2123CC` (11,348 bytes of machine code / ~81 KB of pseudocode).

| Parameter | Value |
|---|---|
| Decryption function | `sub_2123CC` @ 0x2123CC |
| Number of calls | 1042 |
| Unique encrypted addresses | 588 |
| String address range | 0xB20195 — 0xB3B8AE (`__objc_ctorinfo`) |
| Output buffer range | 0xBF8000 — 0xC08xxx (`__bss`) |
| Encryption | Custom AES-like scheme (T-tables @ BD934C/BD974C/BD9B4C/BD9F4C) |
| Key | Embedded in state-machine; different from import decryption key |
| Decrypted | 588 / 588 (Unicorn ARM64 emulation) |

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

Decryption revealed that `sub_2123CC` encrypts **internal Appdome SDK configuration and infrastructure strings**, not classic jailbreak paths (Cydia, MobileSubstrate, etc.).

Jailbreak paths and inject library names are stored elsewhere in the binary or use a different detection mechanism (dladdr checks, __dyld_image_count, hash comparison).

---

## Decrypted strings (399 unique)

### Network Endpoints

| String | Purpose |
|---|---|
| `api.mixpanel.com` | Mixpanel analytics |
| `decide.mixpanel.com` | Mixpanel A/B testing |
| `appdome.sp.backtrace.io` | Appdome crash reporting backend |
| `checkip.amazonaws.com` | External IP detection |
| `127.0.0.1` | Localhost IPv4 |
| `0.0.0.0` | Wildcard bind address |
| `::` / `::1` / `::ffff:127.0.0.1` | IPv6 addresses |
| `localhost` | Hostname |
| `15.7` | Minimum iOS version |

### Anti-Debugging & Detection

| String | Purpose |
|---|---|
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

### Scramble / Obfuscation Config

| String | Purpose |
|---|---|
| `scramble_lazy_imports` | Scramble lazy imports |
| `scramble_non_lazy_imports` | Scramble non-lazy imports |
| `scramble_text_section` / `scramble_text_section_3rd` | Scramble __text |
| `disable_main_scramble` | Flag: disable main scramble |
| `got_restore_data` / `got_restore_data_arm64` | GOT restoration data |
| `laziz_exports` / `laziz_exports_arm64` | LAZIZ obfuscator exports |
| `encrypt_app_const_data` / `encrypt_app_strings` | App data encryption |
| `obfuscate_3rd_blacklist` | Third-party blacklist obfuscation |

### Internal Threads & Mutexes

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

### Swizzled ObjC Methods (53)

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

### Configuration Keys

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

### MD5 Hashes (21) — Unknown Content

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

### Hash-Pairs (13) — Configuration Identifiers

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

### Hardcoded Tokens & Keys

| String | Notes |
|---|---|
| `KnqeajD8$UM4$j!91tj*0iwar9E&VrwU#MmlTqfTzyFv7iXqaJ` | Hardcoded key/password (46 chars) |
| `RZwOx9tNGyCF285SQhWVbPFNt2jPdBUjq6duOBB9VPVMp64pDACSCosanjmxsMam` | Token (64 chars) |
| `wrvOOrlUrlkmm77Np9qlHVqpp3gddkmv1ekweQgrreMQ9i6wRiPC3yPm801Z` | Token (60 chars) |
| `iwerhg984hgsa0dg929b` | Short key (20 chars) |
| `fTjs9rArCiJEVX` / `j1O1pP4cpnaLPxs2xoSf` / `uTPEauDexK34zwVRiCRp` | Short tokens |
| `LAZIZ` | Internal codename for the import obfuscator |

### Format Strings & Regex

```
%02X / %02x / %1hhx / %2hhx    — hex byte formatting
$s1$%06x$%s$%s                  — shadow password hash (crypt(3) format)
%02x%02x:%02x%02x:...           — IPv6 address format (16 groups)
^(OPTIONS|GET|HEAD|POST|PUT|DELETE|TRACE|CONNECT|PATCH) [^ ]+ HTTP — HTTP regex
. Event Timestamp:               — event log prefix
%s/%s / %s%s                    — path/string join patterns
%s.%s.flock                     — lockfile pattern
```

### Misc Strings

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

---

## String Pool 2 — ObjC Hook Targets (sub_215020)

### Overview

| Parameter | Value |
|---|---|
| Decryption function | `sub_215020` @ 0x215020 |
| Number of calls | 3265 |
| Unique values | 812 |
| Source address range | 0xB20xxx — 0xB3Bxxx (`__objc_ctorinfo`) |
| Encryption | Same T-tables as pool 1 (BD934C/BD974C/BD9B4C/BD9F4C) |
| Key | via `sub_26AAB0(&ctx, BDB590, 1)` — differs from pool 1 |
| Decrypted | 3265 / 3265 (Unicorn ARM64 emulation) |

### Call pattern (ARM64):
```asm
ADRP  X1, #page
ADD   X1, X1, #imm12   ; encrypted source
BL    sub_215020        ; decrypt in-place
```

### Key emulation challenges
- `sub_21FFB8` @ 0x21FFB8 — Swift hash-set lookup cache; must be skipped (returns 0)
- `sub_2200CC` @ 0x2200CC — Swift hash-set insert; must be skipped
- `qword_C04380`, `0xB50538`, `0xB50558` — DYLD chained-fixup sentinels (`0xFF…FF` in static binary); must be zeroed before each call
- Mach-O stub sled `[0x8CF718, 0x8D2F50]` — `ADRP+LDR+BR X16` pattern; GOT unresolved in static binary; must intercept entire range

### Pool 2 Content

#### NSURLSession Delegates (13)
```
URLSession:dataTask:didBecomeDownloadTask:
URLSession:dataTask:didReceiveData:
URLSession:dataTask:didReceiveResponse:completionHandler:
URLSession:dataTask:willCacheResponse:completionHandler:
URLSession:didReceiveChallenge:completionHandler:
URLSession:downloadTask:didResumeAtOffset:expectedTotalBytes:
URLSession:downloadTask:didWriteData:totalBytesWritten:totalBytesExpectedToWrite:
URLSession:task:didCompleteWithError:
URLSession:task:didFinishCollectingMetrics:
URLSession:task:didReceiveChallenge:completionHandler:
URLSession:task:didSendBodyData:totalBytesSent:totalBytesExpectedToSend:
URLSession:task:needNewBodyStream:
URLSession:task:willPerformHTTPRedirection:newRequest:completionHandler:
```

#### NSURLProtocol Delegates (9)
```
URLProtocol:cachedResponseIsValid:
URLProtocol:didCancelAuthenticationChallenge:
URLProtocol:didFailWithError:
URLProtocol:didLoadData:
URLProtocol:didReceiveAuthenticationChallenge:
URLProtocol:didReceiveResponse:cacheStoragePolicy:
URLProtocol:wasRedirectedToRequest:redirectResponse:
URLProtocolDidFinishLoading:
```

#### WKWebView Delegates (8)
```
webView
webView:authenticationChallenge:shouldAllowDeprecatedTLS:
webView:decidePolicyForNavigationAction:decisionHandler:
webView:decidePolicyForNavigationAction:preferences:decisionHandler:
webView:decidePolicyForNavigationResponse:decisionHandler:
webView:didReceiveAuthenticationChallenge:completionHandler:
webView:didReceiveServerRedirectForProvisionalNavigation:
webView:shouldStartLoadWithRequest:navigationType:
```

#### NSFileManager / File I/O (25)
```
copyItemAtPath:toPath:error:           copyItemAtURL:toURL:error:
createDirectoryAtPath:withIntermediateDirectories:attributes:error:
createFileAtPath:contents:attributes:
dataWithContentsOfFile:               dataWithContentsOfURL:options:error:
fileHandleForReadingAtPath:           fileHandleForUpdatingAtPath:
fileHandleForWritingAtPath:
fileManager:shouldCopyItemAtPath:toPath:      fileManager:shouldCopyItemAtURL:toURL:
fileManager:shouldMoveItemAtPath:toPath:      fileManager:shouldMoveItemAtURL:toURL:
fileManager:shouldProceedAfterError:copyingItemAtPath:toPath:
fileManager:shouldProceedAfterError:copyingItemAtURL:toURL:
fileManager:shouldProceedAfterError:movingItemAtPath:toPath:
fileManager:shouldProceedAfterError:movingItemAtURL:toURL:
initWithContentsOfFile:encoding:error:        initWithContentsOfFile:usedEncoding:error:
initWithContentsOfURL:options:error:
moveItemAtPath:toPath:error:           moveItemAtURL:toURL:error:
removeItemAtPath:error:
writeToFile:atomically:encoding:error:        writeToFile:options:error:
```

#### Internal on* Callback Architecture (12)
These reveal Appdome's internal SSL/network hook event pipeline:
```
onPreRequestInit:       onRequestInit:         onRequestStart:
onRequestFailed:        onResponseInit:
onPreCredsForChallenge: onPostCredsForChallenge:
onHTTPRedirection:      onDismissHTTPRedirection:
onHandleURLScheme:      onDeprecatedTLS:
onWebViewInit:
```

#### Obfuscated Internal Selectors (~185)
Appdome's own ObjC methods use randomized selector names to prevent hooking.
Example pattern: `ABiDtaxogFevKfeujweVlUCuKAD`, `BvhZYjokymNAuNEut:NteV:dDoY:`, etc.
Full list: `../../data/5.26/decrypted_strings_pool2.json`

---

## Tools

Legacy scripts in `tools/legacy/`: `ida_dump_encrypted_strings.py` (IDA: dump call sites to a JSON
file), `appdome_unicorn_decrypt.py` (pool 1, takes the libloader and that JSON) and
`decrypt_pool2.py` (pool 2). Outputs: [`data/5.26/decrypted_strings.json`](../../data/5.26/decrypted_strings.json),
[`data/5.26/decrypted_strings_pool2.json`](../../data/5.26/decrypted_strings_pool2.json).

## Conclusion: where detection data lives

Decryption of `sub_2123CC` strings revealed: **jailbreak paths, inject library names, and environment variables** (Cydia, MobileSubstrate, FridaGadget, DYLD_INSERT_LIBRARIES) are not stored in this pool.

Instead, Appdome detects these threats via:
1. **Mass dladdr checks** (9,242 calls) — verifies the origin of every loaded symbol
2. **getenv** (155 calls) — checks DYLD_INSERT_LIBRARIES and similar variables
3. **dlopen/dlsym probing** — probes for known libraries at runtime
4. **__dyld_image_count + __dyld_get_image_header** — iterates all loaded dylibs
5. **String pool 2** (sub_215020) — 812 ObjC selectors used as hook targets for EFS and network monitoring
