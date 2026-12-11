# Code, image and package integrity — 6.27 (with 6.26.10882)

Addresses: `8` = 6.27.1 (8ballpool), `O` = 6.27.12320 (oxide), `M` = 6.26.10882 (Marriott).
Rows I1–I13 in the [detection matrix](detection-matrix.md#4-code-image-and-package-integrity).
How these checks interact with an App-Store-decrypted (re-packaged) IPA is analysed in
[app-side](../architecture/app-side.md#3-integrity-check-sources).

Integrity checks fall into three groups:

1. **reported checks** against reference values in the fused config (§1, §2);
2. **signature / provisioning** checks against the original signing data (§2);
3. **silent code binding**: keys derived from libloader's own code, so a patch produces garbage
   instead of an event (§3).

> **Reference values reproduced.** None of the main-executable references is keyed: they are plain
> MD5 / SHA-256 values over plaintext, and all of them reproduce exactly and **pass** on the three
> decrypted (AppAssassin) builds. Command: `adtool integrity` (app bundle + decoded config directory;
> [tools/appdome/README.md](../../tools/appdome/README.md)).

## 1. Main-executable checks (component 10, anti-tamper)

Layout: see [structures.md#selrefs-chunk-hash](../structures.md#selrefs-chunk-hash), [structures.md#fusion-blocks](../structures.md#fusion-blocks).

| ID | Check | 8 | O | M | Algorithm | Event |
|---|---|---|---|---|---|---|
| I3 | `__TEXT` hash of the protected main executable | `0x3724F0`/`0x372530` → `0x373610` → MD5 `0x33F698` → base64 `0x304D2C` | `0x420984` | `0x326BFC` | `base64(MD5(main[__TEXT,__text start .. __TEXT.vmaddr+vmsize]))`, string compare | `dbf40d1c4fbf5e2d_af32354ba9ec7fe`, `_9d0e3e524dbf839`, `_82018789c0a3a2e` |
| I4a | `LC_RPATH` set | `0x37001C` | | | `base64(MD5(path))` per `LC_RPATH`, set compare | `68faa0bdfcdfe01d_8101e22725f68af` (added) / `_5fdc3e9c06e59d2` (removed) |
| I4b | dylib load commands of the main exe | `0x36F498` → `0x36C6EC` | `0x41ADD8`/`0x41E700` (task `0x42CC30`) | `0x31E028`/`0x3248D4`/`0x321B80` | `base64(MD5(name))` per `LC_LOAD_DYLIB` / `WEAK` / `REEXPORT` / `LAZY` / `UPWARD`, in load-command order | `68faa0bd…_8101…` / `_5fdc…` (M: family only) |
| I4c | dylib load commands of every embedded framework | `0x36A51C` → `0x36C6EC` | | | same, per framework (file `AntampFrameworksDylibCommands`) | `68faa0bd…_5a324d668df80a8` (injected into framework) / `_8625441b2a7e85b` (removed) |
| I1 | selector names | **`0x3654E0`** (caller `0x363580`; a separate function from `0x3635F8`) | `0x42AAA8` | `0x315790` | selector names from `__DATA,__objc_selrefs` in order, concatenated in chunks of 20; each chunk → `hex(SHA256(AES-256-CTR(type-8 key, counter 0 LE128, chunk)))`; `strncmp` with `selrefs_checksums` | chunk-count mismatch (`count != (n-1)/20+1`) → `0x3682AC` (call `0x3673E4`) → `dbf40d1c…_d99970598856f4e` (*AppChecksumError*); per-chunk hash mismatch → `0x368614` (call `0x367F18`) → `dbf40d1c…_9f9a8201518ea97` (*AppChecksumError*, reason *modifiedSelectorsNamesChunk*) |
| I1' | `__objc_methdefs` **decryptor** (not a check; the IDB name `ad_app_checksum_sections` is wrong) | `0x3635F8` → `0x363DD0` → `0x3654A4` | `0x425DD0` | `0x312D88` | `getsectdata(__DATA,__objc_methdefs)`, un-slides each qword, AES-256-CTR with the type-8 key (type 16 if `bs` bit 29); skipped when `at` bit `0x40000` is set (all three apps), and the section is absent from all three main executables → no-op | none of its own: it calls neither `0x3682AC` nor `0x368614` (both are called only from `0x3654E0`); the earlier `_d99970598856f4e` attribution was wrong |
| I2 | `__DATA,__secstring` **decryptor** | `0x368A94` (call `0x369ADC`) | `0x42B248` (call `0x42CB38`) | `0x312D40` (call `0x319734`) | in-place AES-256-CTR decryption of the main executable's `__secstring` (same key logic, key wiped); no reference, no event; skipped when `at` bit `0x4` is set (clear in all three → runs, but the section is absent → no-op). `0x42AE10` is the oxide selrefs chunk-mismatch reporter, not a `__secstring` check | none |

Reference values and results (all **PASS**):

| Check (config key) | 8ballpool 6.27.1 | Oxide 6.27.12320 | Marriott 6.26 |
|---|---|---|---|
| `AntampAppTextHash` (8: `VBvyupols…`, O: `PhMrLd…`) | `b4JIPuCjA71Pk3c8Hw0WUA==` | `4hMnK+V1EiBcd3jhVyGkmQ==` | `8j7lOEeR47x//zBcGGLmyA==` |
| `AntampRpathLoadCommands` (8: `iAyyvz…`, O: `KArjx…`) | 2/2 | 1/1 | 2/2 |
| `AntampDylibLoadCommands` (8: `dFVjHx…`, O: `TdIcDy…`) | 106/106 | 8/8 | 148/148 |
| `AntampFrameworksDylibCommands` | `libloader` 22/22 | `UnityFramework` 106/106, `libloader` 27/27 | `libloader` 41/41 |
| `selrefs_checksums` | 3 765/3 765 | 1/1 | 1 045/1 045 |

Frameworks check `0x36A51C` (off if `dThKK…` / `disable_all_frameworks_dylibs_inject_validation`): loads
`AntampFrameworksDylibCommands` `{"info":[{name, hashes}]}`, takes the dyld images under
`/private/var/containers/Bundle/Application/`, and for each reference entry the first image whose path
ends in `/<name>` and contains `.framework/` → `0x36C6EC(image, 0, 0, framework_mode = 1, entry)`. A
reference framework that is not loaded is **silently skipped**, and loaded frameworks absent from the
reference are never checked (8: 24, O: 16, M: 69 entries skipped on the IPAs; reproduced with
`adtool integrity`, PASS).
`0x36C6EC` set compare of `base64(MD5(name))` (mapping from the decrypted string order
`0x5EFCF2…0x5EFE11`; static inference, not emulated):

| Mode | live not in reference | reference not live |
|---|---|---|
| framework | `68faa0bdfcdfe01d_5a324d668df80a8` `{AddedDylibs, DylibNames, FrameworkName}` | `_8625441b2a7e85b` `{RemoveDylibs, RemovedDylibsHashes, FrameworkName}` |
| main exe | `_8101e22725f68af` `{AddedDylibs, DylibNames}` | `_5fdc3e9c06e59d2` `{RemoveDylibs, RemovedDylibs}` |

**Gating** (`at` block, `dword_681036` = `0x240000` in 8ballpool and oxide, `0x30240000` in Marriott):
bit `0x100000` set → skip the `__TEXT` check (clear → runs); bit `0x200000` → run the selrefs check
(set → runs; emulation-confirmed); bit `0x40000` → skip the `__objc_methdefs` decryptor; bit `0x4` → skip
the `__secstring` decryptor; bit `0x80000` → skip the `objc_getClass` GOT-slot remap (table `0x677000`;
`0x37737C` / oxide `0x4249D8` / Marriott `0x31113C`). Marriott's extra bits `0x10000000`/`0x20000000`
are never tested in 6.26. The
load-command checks run unconditionally from `0x375A08`; per-check off switches (`dngByC…` rpath,
`SWgqd…` dylibs, `dThKK…` frameworks) are false in 8ballpool; Marriott's equivalents are
`disable_{rpath,dylib,all_frameworks_dylibs}_inject_validation = false`. All seven `at` load sites were
traced in each build (8 `0x681036`, oxide `0xF2000E`, Marriott `0xD3A00E`).

**Why decrypted builds pass.** The hashed range covers the FairPlay-encrypted range plus the
unencrypted tail (`pool`: hashed `0x4000..0x416C000`, FairPlay `0x4000..0x4168000`). The fuse-time
references were computed over plaintext, and at runtime the hash runs over kernel-decrypted memory, so
an App Store install and a decrypted re-install give the same value. `cryptid` lies outside the hashed
range and outside the load-command sets.

The `__TEXT` hash covers only the protected image (the executable named by the fused 257-byte name,
e.g. `pool`, `OXIDE`, `Marriott`). In oxide that is the 88 KB Unity stub; `UnityFramework` is covered
only by its framework load-command set and by its post-fuse `code_hash` entry. The "`InitFunc_1` seed"
seen in `0x373610` is just the inline AES-CTR decryption of the names `__TEXT` / `__text`
(`0x5EFEF1`/`0x5EFEF8`/`0x5EFEFF`).

All `dbf40d1c` / `68faa0bd` events are *AppIntegrityError*: enforce + quit + alert in all three apps.

## 2. Package and signature checks

### 2.1 Post-fuse bundle integrity (I5; M, O)

Oxide task `0x483228`; Marriott test `AssetsVerify` (`0x37B414`/`0x37C2B8`, workers `0x3742B0`…`0x37E520`).
Reference: fused file `a28327275e93bc9e89a7` (table) and `YI6PrmvQYdfheVKfyt0r` (Info.plist snapshot,
type-1 key).

| Entry type | Oxide | Marriott | Check |
|---|---|---|---|
| `hash` (SHA-256 of whole file) | 541 | 1 146 | `0x47D744`: file modified → `198dd70126fef28a_63d2d6380070aed`, unreadable → `_7b63347a72366f2` |
| `code_hash` (SHA-256 of `__TEXT,__text`, arm64 slice of FAT) | 17 | 77 | `0x47F9C0` → `_b3aad2cf86061de`, `_b8e9bfc6f9cfbf4`, `_71dabfda88a1d09` |
| empty (unchecked) | 71 | 269 | every framework `Info.plist`, all `CodeResources`, main and appex executables, `Assets.car`, the table itself |
| `Info.plist` with `plist_fused_skip` = `UISupportedDevices`, `MinimumOSVersion`, `AppGroup` | 1 | 1 | oxide `0x47CBF0` → `0x47C6DC`, Marriott `0x37E054` → `0x37D410`/`0x37DB84`: `YI6P…` is the **full** fused Info.plist (no hash); skip keys removed; each remaining top-level key compared with `isEqual:` (deep) against `initWithContentsOfFile:` of the bundle's Info.plist; stop at first mismatch → `_56684db0962787a` (Marriott long form `ca6c1226b61ce52a_56684db0962787a…`) `{DeveventDetailedErrorMessage: "file Info.plist was changed after fuse. Key was changed" / "…Key was removed", data: key}`; added keys ignored. Absent in 8ballpool |
| table load | | | `0x47B1CC` → `_0a172fe808c9f30` |

Verified against the real IPAs: all `hash` and `code_hash` entries match the FairPlay-decrypted
files. The Info.plist check **does fire** on the decrypted Oxide and Marriott builds:
`UIRequiredDeviceCapabilities` (`["arm64"]`) is present in the snapshot but missing from the
distributed `Info.plist`. Whether Apple's processing or the decryptor removed it is open.
Reaction: *RuntimeBundleValidationViolation* — Marriott enforce + alert + close (code 8840), Oxide analytics only (code 7786).

### 2.2 Signing identity and provisioning (I6–I8; 6.27 only)

Reference file `lYP4xmYbqW3nBGyIZ1JN` (type-1 key) = `flag ‖ provisioning UUID (36) ‖ application-identifier`.
Present in 8ballpool and oxide (flag `1`), absent in Marriott: 8ballpool
`1 ‖ 7a1604ae-1a9b-4587-914c-bb5d0ea6d817 ‖ HLSX4DMBX6.com.miniclip.8ballpoolmult`, oxide
`1 ‖ 26eabec8-228f-4666-a88b-fe3a95f04a18 ‖ TZ7QQ7R7W7.com.catsbit.oxidesurvivalisland`.

| ID | Check | 8 | O | Events |
|---|---|---|---|---|
| I6 | own `LC_CODE_SIGNATURE` entitlements `application-identifier` (`0x310324`; wildcards handled) vs `original_signature_application-identifier` | `0x477890` | `0xB8D5E0` | `d245fc480314fc94_4618c9ce3b7675c` *SecureSignatureAppResigned*, `23f1d7050a5a9996_145455ae80b2a79` *NotInstalledFromOfficialStore* |
| I7 | `embedded.mobileprovision` UUID (`0x310200`/`0x30FEE0`) vs `original_provisioning_profile_uuid` | `0x47EF30` | `0xB94CBC` | `d245…_20223852b7c7dac`, `_3d08e504945fcad`, `23f1…_2fbcbca9bce4826` |
| I8 | `MinimumOSVersion` and `isOperatingSystemAtLeastVersion:`, probe class + selector ("tampered", "manipulated by OS/selector") | `0x47B5DC` + `0x47EAF8` | `0xB91340` | `d245fc480314fc94` (`secure_minimum_os_version_threshold`) |

Profile logic (`0x47EF30`): no profile + flag 1 → pass silently (App Store builds have no profile);
no profile + flag 0 → event with UUID `"nil"`; same UUID → pass; different UUID → event. So:

| Install path | I6 | I7 |
|---|---|---|
| App Store / decrypted IPA reinstalled with the original signature | pass | pass |
| re-signed with another team or bundle ID | **fail** (`_4618c9ce…`) | — |
| sideload that adds a provisioning profile | pass if app-id unchanged | **fail** (`_20223852…`/`_3d08e504…`) |
| TrollStore-style install keeping entitlements | pass | pass |

Reactions: `d245` analytics in both 6.27 apps; `23f1` enforce + quit + alert in 8ballpool, analytics in oxide.

### 2.3 Anti-memory-dump (I9; oxide only)

Task `0x459D68`: guard pages (`0x45B4F0`) and a scan (`0x45BA28`) of `vm_region_64` extended info
(`accessed_r_pages_count`, rw, total) → `4356840ff2192e1a_ce86dbf03b76975` (`is_data_dump`),
`_ac528a9d81c982c` (`is_writable_data_dump`), `_1ce1e4e82dbeaaa` (`is_lib_data_dump`). Analytics
(*MemdumpDetected*). Answers the earlier open question about `accessed_r_pages_count`.

### 2.4 Exit survival (I10; 6.27)

`ad_kill_app` and `ad_conditional_exit` set `byte_6B1BBA`; task `0x355CB8` → `0x359648`/`0x359818`
(O `0x40CF4C`, task `0x408BBC`) sets `byte_6B1BB9` on first run. If the process is still alive on the
next run, the exit was intercepted: report `1229571518efd390_e5a10aabefb5275` ("App still running
after exit", *AdEnforcementAnalytics*) and kill again. Emulated.

## 3. Silent code binding

Layout: see [structures.md#init-registry-entry](../structures.md#init-registry-entry), [structures.md#ad-fuse-const](../structures.md#ad-fuse-const).

| ID | Binding | Effect of a patch / breakpoint |
|---|---|---|
| I12 | First 32 bytes of the last `__mod_init_func` entry (`InitFunc_1`; 6.26: `InitFunc_2`) = AES-256-CTR key of every inline string / selector / CFString, and XOR key material of the `__DATA` pool | every string decrypts to garbage |
| I13 | `ad_image_fingerprint_hash` `0x309B90` (registry handler addresses, `__mod_init_func` pointers, `__ad_fuse_const` bytes; image-base relative) mixed into the code-bound decryptor mode | wrong fingerprint → wrong key |
| I11 | code-bound key `SHA1(__TEXT,__text)[0:20] ‖ LE64(fingerprint) ‖ SHA1[8:12]` decrypts the canary `iwerhg984hgsa0dg929b` and the symbol `syslog` used by `ad_kill_app` (`0x2D74B8`, `0x2D9038`, `0x356A54`, `0x357F58`) | the kill path resolves a garbage symbol → crash anyway |
| — | missing or unverifiable fused-config / trigger file (`0x2C78FC`, `0x48DBC8`, `0x48E8FC`, `0x48F8F8`, `0x4752F0`) | `ad_kill_app(1)` |

`0x309B90` is a **fingerprint hash**, not a section-bounds check (correction to the first 6.27 notes):

```
h  = XOR over the 24-byte self-relative registry (__objc_varlist, 143 entries; 12320: __objc_ctorrefs)
       of 2383589193 * (entry_va + rel64)
h ^= XOR over __mod_init_func of 464047181 * ptr
h ^= XOR over __ad_fuse_const LE64 chunks of 3266489917 * chunk
```

8ballpool `0x17000918945D4D`, oxide `0xE22146F3C7CE1D77`. Details: [crypto-keys](../features/crypto-keys-6.27.md).

## 4. Other hashes

* `0x35D508` (8) hashes the **main app executable** (path of the protected image `0x2DB880`), 32-byte
  streaming hash, probably SHA-256 (`0x340324`), hex-encoded (`0x30D604`). It feeds the `releaseID`
  identifier provider (`0x35AB84`), i.e. analytics, not a check.
* Fused-config files carry a 64-hex digest and a 256-byte RSA signature
  (`0x2CCC6C`, `EVP_DigestVerify` SHA-256, PEM at `0x6721FA`); signature verification was not
  reproduced ([fused-config](../features/fused-config.md)).
