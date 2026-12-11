# App-side modifications: injection, import redirection, integrity sources

What Appdome changes in the protected app outside `libloader`, based on three App Store IPAs:
8ballpool (`pool`, libloader 6.27.1), Oxide (`OXIDE` + `UnityFramework`, 6.27.12320) and Marriott
(`Marriott`, 6.26.10882). Static analysis of the FairPlay-decrypted bundles.

## Summary

1. **The IPAs are not re-signed.** The decrypted samples (AppAssassin-style decryption) still carry
   Apple's App Store signature; the only failing code-directory page hashes are exactly the decrypted
   range plus the `cryptid` header page (e.g. `pool`: 16 741 / 19 747 pages), for all seven Mach-Os.
   `CodeResources` is Apple's seal and matches; all fused config files match their sealed hashes.
2. **Injection** = one strong `LC_LOAD_DYLIB @executable_path/Frameworks/libloader.framework/libloader`
   (current version 0.1.1, timestamp 2), appended **last, after `LC_CODE_SIGNATURE`** (post-link
   insertion). No added segments, sections or ObjC renames in the main executable. `UnityFramework`,
   app extensions and the Watch app are untouched. All of this is covered by Apple's signature, so it
   happens before App Store submission.
3. **Imports are redirected into libloader**, so the app cannot run without it (8ballpool 1 import,
   Oxide 5, Marriott 4 307 of 7 814). The GOT is patched at init from fused binding files; the
   `a<hex>`/`b0` libloader exports are fallbacks.
4. Oxide and Marriott main executables carry anti-static decoys (libc-named local symbols, corrupted
   `LC_FUNCTION_STARTS`); 8ballpool does not.
5. No Appdome keys in `Info.plist` (no `mainAppBundleId`, no `fix_image_name`) → the type-1 config key
   is `SHA256(CFBundleIdentifier ‖ "whitelist")`.
6. The protected image name is fused into libloader (257-byte XOR string): `pool`, `OXIDE`, `Marriott`.
   In Oxide the code checks therefore cover only the 88 KB Unity stub, never `UnityFramework`.

## 1. Load commands

| App | ncmds | libloader LC | Position | Weak | Added | Free header space |
|---|---|---|---|---|---|---|
| `pool` | 127 | #126 @`0x37B0` | last, after CS (#125) | no | none | 2 040 B |
| `OXIDE` | 27 | #26 @`0x820` | last | no | none | 14 216 B |
| `Marriott` | 168 | #167 @`0x4370` | last | no | none | 15 416 B |
| `UnityFramework` | 125 | — | — | — | none | — |

The main executables have neither `__objc_methdefs` nor `__secstring`, so the two in-place decryptors
`0x3635F8` (`__objc_methdefs`, also skipped by `at` bit `0x40000`) and `0x368A94` (`__secstring`) are
no-ops; neither is a check. The real selector check is
`0x3654E0` over `__objc_selrefs` and **runs and passes** ([integrity §1](../detections/integrity-6.27.md#1-main-executable-checks-component-10-anti-tamper)).
`__llvm_prf_*` / `__LLVM_COV` in `pool` and its main
function reading its own header are Miniclip's code, not Appdome's.

Only one framework is added: `libloader.framework` (`com.appdome.libloader` 1.0.0), signed with the
app's own team. `LC_MAIN` is unchanged; no inline code patches.

## 2. Import redirection

Layout: see [structures.md#trampoline-table](../structures.md#trampoline-table), [structures.md#binding-record](../structures.md#binding-record).

```mermaid
flowchart TD
    subgraph FUSE["At fuse time (before App Store submission)"]
        F1["append LC_LOAD_DYLIB libloader after LC_CODE_SIGNATURE"]
        F2["redirect selected imports of the main executable<br/>to libloader exports a&lt;hex&gt; / b0"]
        F3["write binding records to fused files<br/>AppNonLazyBindingInfo / BindingUIApplicationMainLazyData"]
    end
    subgraph RUN["At launch"]
        R1["dyld loads main executable + libloader"] --> R2["libloader init phase 7:<br/>ad_rebind_lazy_bindings 0x3913C4"]
        R2 --> R3["decrypt binding file (type-8 key)"] --> R4["dlopen RTLD_NOLOAD + dlsym per record"]
        R4 --> R5["protected write of the real address into the main executable's GOT"]
        R5 --> R6["app calls go straight to the real symbol"]
        R2 -. "GOT slot not patched" .-> T1["call lands in libloader export (import-redirection trampoline)"]
        T1 --> T2["AES-256-CBC-decrypt 1 MiB name table on first use"] --> T3["dlsym, br x16"]
    end
    FUSE --> RUN
    X["libloader removed from the bundle"] -.-> FAIL["unresolved a&lt;hex&gt; / b0: app fails at launch"]
```

| App | Redirected | Export in libloader | Resolver | Name table | Mapping |
|---|---|---|---|---|---|
| `pool` | 1 (import #1212) | `b0` → `0x390678` (placeholder that returns) | none — GOT `0x10440FA30` overwritten in init phase 7 | — | `UIApplicationMain` |
| `OXIDE` | 5 of 8 | `a0`..`a4` → `0x5C82F4 + 0x58·i` (`mov x0,#i; bl 0xB5EBF8; br x16`) | `0xB5EBF8` | table `0xD064F0`, blob `0xD464F0` (1 MiB), key `0xE464F0`, IV `0xE46510` | `a0` `objc_release`, `a1` `objc_autoreleasePoolPop`, `a2` `…Push`, `a3` `objc_autoreleaseReturnValue`, `a4` `objc_retainAutoreleasedReturnValue` |
| `Marriott` | 4 307 / 7 814 | `a<hex>` (4 310 exports, max `0x10DF`) | `0x51809C` | table `0xC5FE60`, blob `0xB5FE40`, key `0xC5FE40`, IV `0xC9FE70` | 3 638 Swift, 547 C (incl. `_UIApplicationMain`, UIKit, `_MRTReport*`), 86 ObjC, 36 C++ |

**This is what the 65 535 "per-callsite AES thunks" are.** They are libloader **exports** used by
the main executable's redirected imports, not dead code. libloader itself never calls them, which is
why earlier notes counted ~20 (6.26) / 0 (6.27.12320) internal references and called them dead weight
([6.27 §4](../versions/6.27.md#4-import-redirection-trampolines-formerly-per-callsite-aes-thunks)).
Each trampoline AES-256-CBC-decrypts the 1 MiB name table on first use and resolves the symbol with
`dlsym`; 6.27.1 (8ballpool) has no trampoline block, only the single `b0` export.

**GOT patching (closed).** In the normal path the trampolines are not even reached: init phase 7 runs
the binding engine (8: header cache `0x390688` → `_NSGetMachExecuteHeader` `0x6A1368`;
`ad_rebind_lazy_bindings` `0x3913C4` → `0x6A1380`), which reads a fused binding file and writes the real
addresses into the main executable's GOT (`dlopen(RTLD_NOLOAD)` + `dlsym`, `__TEXT`/`__DATA` range check,
protected write `0x30198C`; gated by a bool config key). Records are
`{segment_name, segment_offset, lib_name, symbol_name}` (`ios_binding_new_format`) or
`{addr_high, addr_low, …}`.

| App | Config key → file | Records |
|---|---|---|
| 8ballpool | `BindingUIApplicationMainLazyData` → `2d291b79…` (type 8) | `{addr_low 0x440FA30, UIKit, UIApplicationMain}` = GOT `0x10440FA30` |
| Oxide | `AppNonLazyBindingInfo` → `f42953ff…` | 5: `0x8000`/`08`/`10`/`20`/`28` → libobjc Pop / Push / autoreleaseReturnValue / release / retainAutoreleasedReturnValue (= `a1`,`a2`,`a3`,`a0`,`a4`) |
| Marriott | `AppNonLazyBindingInfo` → `2d6c1dd0…` (828 KB) | 4 308 records (e.g. `0x4153E38` → `CFNetworkCopySystemProxySettings`, app-framework Swift symbols) |

Removing `libloader` from the bundle therefore kills the app at launch (unresolved `a<hex>`/`b0`).

**Decoys (Oxide, Marriott).** Local symbols named after libc functions (`OXIDE`: `_isupper`
@`0x10000401C`, `___freedtoa` @`0x100004110`; Marriott: 10 000) and a corrupted `LC_FUNCTION_STARTS`
(`OXIDE` 4 wrong starts; Marriott 10 356 zero deltas, only 12.6 % of entries after the terminator vs
79 % in `pool`). Config: Marriott `disable_main_scramble = true`, `disable_branch_into_libloader = true`;
Oxide / Marriott `scramble_non_lazy_imports_new_format = true`.

## 3. Integrity check sources

How each check behaves on (a) the original App Store install, (b) an AppAssassin-style decrypted IPA
re-installed with its original signature, (c) a typical sideload re-sign.

| Check | Reference | (b) decrypted build | (c) sideload re-sign |
|---|---|---|---|
| protected image (`0x2DB880`; oxide `0x37DC64`) | fused 257-byte name (8 `0x672B00`^`0x4A1DD0`; O `0xF14078`^`0xE83E4F`; M `0xD38540`^`0xA5D946`) | pass | breaks if the executable is renamed |
| `__TEXT` hash `0x372530` vs `AntampAppTextHash` | fused config: `base64(MD5(__text start .. end of __TEXT))` | **pass** (reproduced: fuse-time hash over plaintext, runtime hash over kernel-decrypted memory) | pass unless patched |
| rpath / dylib / framework load commands `0x37001C`, `0x36F498`, `0x36A51C` | fused config: `base64(MD5(path))` per load command | **pass** (reproduced) | **fails** if a tweak dylib is inserted |
| selector names `0x3654E0` | `selrefs_checksums` (SHA-256 of type-8-encrypted chunks) | **pass** (reproduced) | pass unless `__objc_selrefs` changed; type-8 key changes if any code is patched |
| app-id `0x477890` | `lYP4…` (flag ‖ UUID ‖ app-id) vs own `LC_CODE_SIGNATURE` entitlements (`0x310324`) | pass | **fails** with another team / bundle ID (`d245fc480314fc94_4618c9ce3b7675c`); TrollStore keeping entitlements passes; Marriott has no file |
| profile UUID `0x47EF30` | same file vs `embedded.mobileprovision` | pass (flag 1 = "no profile acceptable") | **fails** when a profile is added (`d245…_20223852b7c7dac`/`_3d08e504945fcad`) |
| post-fuse files (oxide `0x47CCFC`, Marriott; not 8ballpool) | `a28327275e93bc9e89a7` + `YI6P…` | `hash`/`code_hash`: all match (Oxide 541 + 17, Marriott 1 146 + 77). **Info.plist: trips** `198dd70126fef28a_56684db0962787a` ("key was removed": `UIRequiredDeviceCapabilities`) | same |
| config keys | type 1 = bundle ID, type 8 = code of main + libloader | ok | bundle-ID change or any code patch → config undecryptable → defaults or `ad_kill_app(1)` |

Bundle IDs used for type 1: `com.miniclip.8ballpoolmult`, `com.catsbit.oxidesurvivalisland`,
`com.marriott.iphoneprod`.

Post-fuse table details (Oxide / Marriott): 71 / 269 entries are empty (unchecked) — every framework
`Info.plist`, all `CodeResources`, the main and appex executables, `Assets.car` and the table itself;
the `Info.plist` check skips `UISupportedDevices`, `MinimumOSVersion`, `AppGroup` and ignores added keys
(`DTAppStoreToolsBuild`, `DecryptedBy`). The snapshot has 79 (Oxide) / 62 (Marriott) keys. The table also
lists an empty `embedded.mobileprovision`, i.e. the fused build had a profile that Apple stripped.

Artifacts of decryption that libloader **does not** check: `cryptid` 1 → 0, removed `SC_Info`,
`Info.plist` converted to XML with `DecryptedBy` added.

## 4. Implications for decrypted / re-packaged builds

* An AppAssassin-style decrypted IPA installed with its original signature passes everything except
  the post-fuse `Info.plist` check in Oxide / Marriott (removed `UIRequiredDeviceCapabilities`). Oxide
  only sends analytics for it; Marriott enforces (*RuntimeBundleValidationViolation* = enforce + quit +
  alert).
* Re-signing with another team fails the app-id check (analytics in both 6.27 apps; 8ballpool also
  enforces `23f1d705` *NotInstalledFromOfficialStore*).
* Changing the bundle ID breaks type-1 decryption; patching `__TEXT` of the main executable or of
  libloader breaks type-8 decryption and all string layers.
* `UnityFramework` is never hashed by Oxide's code checks; only its post-fuse `code_hash` entry (if
  listed) covers it.

## 5. Comparison

| | 8ballpool 6.27.1 | Oxide 6.27.12320 | Marriott 6.26.10882 |
|---|---|---|---|
| import redirection | 1, GOT patch | 5, trampolines + AES-CBC + GOT patch | 4 307, trampolines + AES-CBC + GOT patch |
| binding file records | 1 | 5 | 4 308 |
| decoy symbols / function starts | no | yes | yes |
| `lYP4` signature file (flag) | yes (1) | yes (1) | no |
| post-fuse integrity (checked / failing) | no | 558 / 0 + Info.plist trips | 1 223 / 0 + Info.plist trips |
| protected image | `pool` | `OXIDE` stub (UnityFramework unprotected) | `Marriott` |
| fused files | 22 | 42 | 51 |

## 6. Open questions

1. ~~Frameworks absent from the IPA copies~~: resolved — `0x36A51C` silently skips them ([integrity §1](../detections/integrity-6.27.md#1-main-executable-checks-component-10-anti-tamper)).
2. Who removed `UIRequiredDeviceCapabilities` (App Store processing or the decryptor).
3. Framework `Info.plist` changes vs the post-fuse table (all framework plists are unchecked).
