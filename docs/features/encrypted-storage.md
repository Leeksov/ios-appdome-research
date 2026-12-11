# Data at rest: EFS files and encrypted NSUserDefaults — 6.26.10882 / 6.27.12320

Addresses: `O` = oxide 6.27.12320, `M` = Marriott 6.26.10882. Both share the EFS file format and key
derivation: the oxide encryptor was emulated and a Python decryptor reproduces its output byte for
byte, and Marriott's reader `0x2CA9F8` decrypts oxide-written files. Encrypted NSUserDefaults (EUD)
exist only in Marriott. 8ballpool 6.27.1 has neither (§5).

Commands: `adtool efs` (inspect, decrypt, scan a container) and `adtool eud` (decode the EUD store)
([tools/appdome/README.md](../../tools/appdome/README.md)). The IPA payloads contain no real EFS files (the 115 Appdome-magic files are all `0x10FF1CE1`
config containers), so all tests used files written by the emulated writer.

The 5.26 rulebase / Unity workflow is in [efs-key-derivation](efs-key-derivation.md); the Unity
metadata path of oxide in [unity-metadata-6.27](unity-metadata-6.27.md).

## 1. Hook layer

**Oxide** hooks Foundation only. The open / read / write implementations `0x3D4770` / `0x3D5978` /
`0x3D5B74` are reached only through the wrapper class `XjtZan…`; there are no direct libc hooks.
Installer `0x3FB99C` reads nine booleans with randomised names and swizzles through `0x32CC04`:

| Oxide key | Hooks | Likely 6.26 name | Oxide value |
|---|---|---|---|
| `EaYb…` | `NSData` + `NSMutableData` (`0x3EF9E4`, `0x3F2BA0`) | `EfsNsOmitData` | false |
| `tWJN…` | `NSString` `contentsOf…` / `writeToFile:` (`0x3E8ED4`) | `EfsNsOmitString` | false |
| `JgZz…` | `NSDictionary` (`0x3E07A4`) | `EfsNsOmitDictionary` | false |
| `kqRK…` | `NSArray` (`0x3EEF68`) | `EfsNsOmitArray` | false |
| `MXYW…` | streams | `EfsNsOmitStream` | false |
| `yNbr…` | `NSFileManager` (`0x3E1238`) | `EfsNsOmitManager` | false |
| `SOTz…` | URL protocol (`0x3E8DE0`) | `EfsNsProtocol` | false |
| `oGlo…` | re-installs the Data / String / Dictionary / Array hooks | `EfsNsEncryptPlistFiles` (*hyp.*) | true |
| `KChJ…` | `NSBundle URLForResource:withExtension:subdirectory:` | ? | absent |

The name mapping is by hooked class (medium confidence).

Wrapper `XjtZan…`: open `0x3D4770` → `0x3D2DD4`, read `0x3D5B74`, write `0x3D5978`, lseek `0x3D5D44`,
ftruncate `0x3D6614`, stat `0x3D5FB8`, fstat `0x3D6234`, close `0x3D47F0`.

**Marriott** hooks at libc level as well: class `mffwMHCc…` wraps `read`/`write`/`readv`/`writev`/
`pread`/`pwrite`/`dup`/`stat`/`lstat`/`fstat`/`ftruncate` (`0x2C2BF0`–`0x2C6780`), plus an SQLite layer
(`efs_sqlite_iv` `0x2F80F8`), CoreData, PDFKit, QuickLook, Mail and XML hooks, and the Swift
`String`/`Data` `write`/`contentsOf` rebinding (`0x475A30`, [network §3.5](../architecture/network-6.27.md#35-swift-hooks-marriott)).
Config: `EfsNs*` all false; `efs_url_enumerator_exclude_list` = `GoogleDataTransport`, `GDT`,
`Embrace`, `EMB` (same in oxide).

## 2. Which files are encrypted — the EFS rulebase

JSON rulebase `GiNAkVSs…` (oxide file `a39dac25…`) / `EfsRulebaseJson` (Marriott file `24a83eb9…`);
loader `O 0x559AEC`, matcher `O 0x559680`. The path is lower-cased and repeated slashes collapsed
(`0x32DB14`). Rules are ordered wildcard / regex patterns with `platform`, `min_os`, `max_os` and an
action: `none` = 1, `allow` = 2, `protect` = 3, `protect_inline` = 4. A file is encrypted if the
action is 3 or 4, or if its path is in the runtime list (`0x3D1F10`).

| App | Policy |
|---|---|
| Oxide | protects only 5 bundle plists: `*/googleservice-info.plist`, `*/applovin-settings.plist`, and 3 inside `UnityFramework` |
| Marriott | `protect .*` (non-absolute paths) with 127 `allow` exceptions: images, fonts, html / js / json, `*cache*`, `/tmp/`, `Library/Preferences/`, Firebase, Sentry, `__ADIGN__…` |

## 3. EFS file format

Layout: see [structures.md#efs-file-header](../structures.md#efs-file-header), [structures.md#efs-open-file-entry](../structures.md#efs-open-file-entry).

Parse `O 0x3D849C` / `0x3D86A0`, write `0x3D8954`, new header `0x3D6DD0`.

| Offset | Type | Content |
|---|---|---|
| +0 | u32 | magic `0xB16B00B5` |
| +4 | u32 | version: 1 = encrypted; anything else = pass-through |
| +8 | u32 | header length; the `stat` hooks report `st_size − hdrlen` |
| +12 | u32 | TLV count (≤ 6) |
| +16 | u64 | 0 |
| +24 | TLVs | `{u32 type, u32 len, value}` |

| TLV | Content |
|---|---|
| 2 | IV, 16 random bytes |
| 3 | key type, u32 (§4) |
| 4 | salt, 16 random bytes; omitted when `bs` bit `0x2000` (oxide) / `0x4000` (Marriott) is set |
| 5 | u32 flag; never written (`0x3B63C4` returns 0) |

```mermaid
classDiagram
    class EfsHeader {
        +0 u32 magic = 0xB16B00B5
        +4 u32 version, 1 = encrypted
        +8 u32 headerLength
        +12 u32 tlvCount, max 6
        +16 u64 reserved = 0
        +24 TLV tlvs[tlvCount]
    }
    class EfsTLV {
        u32 type
        u32 length
        value
    }
    class OpenFileEntry {
        2744 bytes, table qword_F4E5A0
        vtable 0xF14528 crypto or 0xF14558 pass-through
        other fields not mapped
    }
    EfsHeader *-- EfsTLV : 2 IV, 3 key type, 4 salt, 5 flag
    OpenFileEntry ..> EfsHeader : parsed on open
```

Read path through the hooked file APIs (oxide; order of the checks reconstructed from §2, §3 and §5, *hyp.*):

```mermaid
flowchart TD
    OPEN["hooked open / NSData / NSFileManager call"] --> NORM["lower-case path, collapse slashes 0x32DB14"]
    NORM --> RB{"EFS rulebase match 0x559680:<br/>protect or protect_inline, or runtime list?"}
    RB -- no --> HDR0{"file has magic 0xB16B00B5?"}
    HDR0 -- no --> PASS["pass-through (vtable 0xF14558)"]
    HDR0 -- yes --> DEC["decrypt to path.rand16hex, rename over original 0x3D2DD4"]
    RB -- yes --> HDR{"header present, version 1?"}
    HDR -- "no (plaintext file)" --> PASS
    HDR -- yes --> KEY["TLV 3 key type + TLV 4 salt -> key manager 0x3B71DC"]
    KEY --> CRYPT["crypto entry (vtable 0xF14528)"]
    CRYPT --> READ["read: AES-256-CTR 0x3C89F8,<br/>counter = LE128(IV) + (offset >> 4), 4 KiB blocks"]
    READ --> STAT["stat hooks report st_size - headerLength"]
```

Body: **AES-256-CTR** (`0x3C89F8`), counter = `LE128(IV) + (offset >> 4)`, offset 0 = first byte after
the header. I/O is done in 4 KiB blocks; there is no MAC, no padding and no per-chunk framing.
Open files are tracked in `qword_F4E5A0` (2 744-byte entries) with vtables `0xF14528` (crypto) and
`0xF14558` (pass-through).

## 4. Keys

Key manager `O 0x3B71DC` → material builder `0x3B95D4`; `M 0x28F188` → `0x293120`. The output is used
as a raw 32-byte AES key (not hashed). `pad0(s)` = `s` padded with ASCII `'0'` to 32 bytes, or
truncated to 32. `bundleId` = Info.plist `mainAppBundleId` if present, else `CFBundleIdentifier`.
`installUUID` = plaintext `NSUUID` string in `<sandbox>/Library/if9rflTffx`, written on first use.

| Type | Key | Used for |
|---|---|---|
| 0 | `"jpg;png;tif;gif;bmp;doc;xls;ppt;"` ⊕ `pad0(bundleId)` ⊕ `pad0(installUUID)` ⊕ salt | default for new files in both builds; per install |
| 5 | `K5` ⊕ `pad0(bundleId)` ⊕ salt, `K5` = `280a174b282503613a1f2b580d28174a563a11502e08077f4d1802492934466d` (32-byte libloader constant) | when `bs` bit `0x10` (oxide) / `0x20` (Marriott) is set; per app, not per install |
| 3 | external secret from `-[UIApplication initAppdomeSecret:]` (`O 0x34DA7C` → `0x363328`) or `external_encryption_key_offline_*` (`0x3610B8`) | not derivable offline; expiry → `8bbc13ee4eb62e97` `{action: "expired"}` |
| 1 | `SHA256(bundleId + "whitelist")` | config files ([fused-config](fused-config.md)) |

Without a salt (TLV 4 absent: EFS files written with `bs` bit `0x2000` (oxide) / `0x4000` (Marriott),
and every EUD blob) there is no salt term, and the third term is applied only up to the first zero byte
of `B = "jpg;png;tif;gif;bmp;doc;xls;ppt;" ⊕ pad0(bundleId)` (20 emulated cases):

| Type | No-salt key (bytes after the first zero byte of `B` are `B` only) |
|---|---|
| 0 | `B ⊕ pad0(installUUID)` |
| 5 | `B ⊕ "BzppXKdZNvMcjAqq4WakJgdD5tqrYD2V"` (32-byte constant) |

The static key types of oxide (emulated `0x3B71DC`, used raw):

| Type | Key |
|---|---|
| 2 | `a132aa27a1b3eb97e024b412b1eef1981215b0d09c018b45feac84b7f3fa4978` |
| 4, 6 | `630d5b7a736e4579604c4b42664548136c3f7238235671396e670d050b7f7234` |
| 7 | `724f793e78766e5077435663426d7f291b5b703118646f112a765718185c0128` |

The 8ballpool values are in [crypto-keys §3](crypto-keys-6.27.md#3-key-manager). No keychain item holds
EFS or EUD keys.

Configuration of the shipped apps: oxide `bs` = `0x8010000`, Marriott `bs` = `0x000E001010020000` →
new files use **type 0 with a salt**, and the external key is disabled. The key type of oxide's five
protected bundle plists is fixed at build time (probably type 5, since they ship inside the bundle).

## 5. Migration and robustness

* Existing plaintext files are opened in pass-through mode; there is no bulk converter (oxide).
* A file that is encrypted but no longer matches a `protect` rule is decrypted to
  `<path>.<rand16hex>` and renamed over the original (`0x3D2DD4`).
* Double-encryption repair: `0x3D508C` / `0x3D47F0`.
* Lock file `%s.%s.flock`, exclusive create, 6 retries (`0x3D443C`, `0x3D2A88`).
* Marriott sandbox upgrade walker `0x485920` → `0x486118` → `0x2C22B4` (`EfsUpgrade`,
  `EfsSbDecrypted`), gated by `bs` bit `0x800000` (not set).
* An RNG failure aborts. Threat descriptors with `invalidateSecret: true` wipe the external secret
  (`O 0xBB0338` / `0xBAF0A8`).

8ballpool 6.27.1 has only the shared container check (`0x34A25C` accepts `0xB16B00B5`) and the key
manager (`%s/if9rflTffx`); no EFS file layer, no `EfsNs*` hooks, no EUD.

## 6. Encrypted NSUserDefaults (EUD) — Marriott only

Layout: see [structures.md#eud-store-blob](../structures.md#eud-store-blob).

Oxide has no `EUD$` strings or EUD events; its `NSUserDefaults stringForKey:` hook (`0x56EA80`) belongs
to the Unity path.

Hooks (`0x488A80`): `init`, `initWithSuiteName:`, `objectForKey:`, `setObject:forKey:`,
`removeObjectForKey:`, `string/array/dictionary/data/stringArray/integer/float/double/boolForKey:`,
`setInteger/Float/Double/Bool/URL:forKey:`, `registerDefaults:`, `dictionaryRepresentation`,
`persistentDomainForName:`, `setPersistentDomain:forName:`, `removePersistentDomainForName:`, `synchronize`.

* Store: an in-memory dictionary persisted to `<Library>/EN2UH9DZF3.plist` (`0x48F668` / `0x487350` /
  `0x490688`) = `IV(16) ‖ AES-256-CTR(key, IV, binary plist)` (`0x29D924`). Key: type 0 without salt
  (type 5 if `bs` bit `0x20`). The store includes `app_fused_token` and `EUD_PROBLEMATIC_KEYS`.
  Keys from `Settings.bundle/Root.plist` are excluded (`0x491A70`).
* Legacy values `EUD$<key>` (type 5) / `EUD2$<key>` (type 0) = `IV ‖ CTR(NSKeyedArchiver data)` are
  migrated at start-up (`0x486534`).
* *Hyp.*: `eud_hooks_trusted_keys_list`, `eud_hooks_suites_trust_list` and `AD_SDK_KEYS` keep listed
  keys in plaintext (unset in Marriott).

## 7. Events

| ID | Name | Condition | Reaction |
|---|---|---|---|
| `718c00ca96c82881` | EncryptedFileAccessed `{action: "noSecret"}` | `O 0x3D21A8`, `M 0x2BD570`: a protected file is touched while the external key is enabled (`bs` bit `0x2`) but no secret has been supplied; once per process. The bit is clear in both builds → **cannot fire** | analytics |
| `8bbc13ee4eb62e97` | (external key expired) `{action: "expired"}` | type-3 secret past its expiry | not checked |
| `9a8494dba5ef93a8` | EncryptSharedPreferencesUpgrade | EUD migration of `EUD$`/`EUD2$` values (`0x490298`) | analytics |
| `35b9a1e3b23f1670` | EncryptSharedPreferencesSavingFailed | writing `EN2UH9DZF3.plist` failed (`0x490688`) | analytics |

Type-3 errors return `errno = 2` / `−1` (`0x364078`) to the caller.

## Confidence and open items

High: format, CTR mode, key types 0 and 5, the no-salt variant, EUD, events. Medium: the `EfsNs*`
name mapping in oxide.

Open: the name of `KChJ…`; the purpose of TLV 5; Marriott's SQLite VFS (`EFSSqliteIV` / `Seed`) and
URL-protocol mode; how a type-3 secret becomes the key; the key type of oxide's protected bundle plists.
