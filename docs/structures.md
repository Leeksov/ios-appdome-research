# Data structures — layouts and relationships (6.26.10882 / 6.27)

Every binary or data structure of libloader whose layout is at least partly known, collected from the
detail pages. Each section has a `classDiagram` (field type, name, offset) and an offset table with the
evidence addresses per build. Builds: **8** = 6.27.1.80302 (8ballpool), **O** = 6.27.12320.80479
(oxide), **M** = 6.26.10882.75861 (Marriott). Offsets are hexadecimal unless written in decimal in the
code (marked *dec.*). `unknown` = field exists but its meaning or type is not established; *hyp.* =
inference not confirmed by emulation or decompiled code.

## Contents

| Structure | Where it lives | Section |
|---|---|---|
| Fused config container `0x10FF1CE1` | `<App>.app/j1O1pP4cpnaLPxs2xoSf/*` | [fused-config-container](#fused-config-container) |
| Fused BSON record (scrambled tags) | container plaintext | [fused-bson-record](#fused-bson-record) |
| Security-check trigger table entry | fused BSON file | [trigger-table-entry](#trigger-table-entry) |
| Binding record | fused BSON file | [binding-record](#binding-record) |
| MBD header config entry | fused BSON file (MBD) | [mbd-header-config-entry](#mbd-header-config-entry) |
| Event descriptor | fused descriptor file → memory | [event-descriptor](#event-descriptor) |
| Threat event, event config, event queue | heap / `__DATA` | [threat-event](#threat-event) |
| Event-hub entry | `__DATA` fake sections | [event-hub-entry](#event-hub-entry) |
| EFS file header `0xB16B00B5` | encrypted app files | [efs-file-header](#efs-file-header) |
| EFS open-file entry | `qword_F4E5A0` (O) | [efs-open-file-entry](#efs-open-file-entry) |
| EUD store blob | `<Library>/EN2UH9DZF3.plist` (M) | [eud-store-blob](#eud-store-blob) |
| Unity key blob and hidden metadata container | config value / `Data/e51288db` (O) | [unity-hidden-metadata-container](#unity-hidden-metadata-container) |
| Init-phase registry entry | `__DATA,__objc_varlist` / `__objc_ctorrefs` | [init-registry-entry](#init-registry-entry) |
| `__adsectests` entry | `__TEXT,__adsectests` (O) | [adsectests-entry](#adsectests-entry) |
| `__ad_fuse_const` | `__TEXT,__ad_fuse_const` | [ad-fuse-const](#ad-fuse-const) |
| Fusion blocks `bs` / `at` / `dp` / `li` | `__DATA` | [fusion-blocks](#fusion-blocks) |
| XOR-32 import-name table | `__ASSETS` | [import-name-table](#import-name-table) |
| `__DATA` string-pool descriptor | `__DATA` (6.27) | [data-pool-descriptor](#data-pool-descriptor) |
| Import-redirection trampoline table | `__TEXT` + `__DATA` (M, O) | [trampoline-table](#trampoline-table) |
| RootHide JSON report | heap → analytics | [roothide-report](#roothide-report) |
| Selrefs chunk hash input | computed from the main executable | [selrefs-chunk-hash](#selrefs-chunk-hash) |

## Relationships

How the structures reference each other. Solid arrows: a field points to or names the target. Dotted
arrows: the target's key or content is derived from the source.

```mermaid
classDiagram
    direction TB
    class FusionBlocks {
        bs at dp li words in __DATA
    }
    class InitRegistryEntry {
        24 B self-relative
    }
    class AdsectestsEntry {
        24 B self-relative
    }
    class AdFuseConst {
        __TEXT bytes
    }
    class KeyManager {
        ad_get_key_by_type
    }
    class FusedContainer {
        0x10FF1CE1, 0x3C header
    }
    class FusedBson {
        scrambled-tag BSON
    }
    class TriggerTableEntry
    class BindingRecord
    class MbdHeaderEntry
    class EventDescriptor
    class ThreatEvent
    class EventConfig
    class EventHubEntry
    class EfsFileHeader {
        0xB16B00B5
    }
    class EfsOpenFileEntry
    class EudStoreBlob
    class UnityContainer
    class ImportNameTable
    class DataPoolDescriptor
    class TrampolineTable
    class RootHideReport
    class SelrefsChunkHash

    InitRegistryEntry ..> KeyManager : fingerprint input
    AdFuseConst ..> KeyManager : fingerprint input
    FusionBlocks --> KeyManager : bs bits pick EFS key type
    FusedContainer --> KeyManager : TLV 3 key type
    FusedContainer --> FusedBson : decrypts to
    FusedBson --> TriggerTableEntry : trigger-table file
    FusedBson --> BindingRecord : AppNonLazyBindingInfo
    FusedBson --> MbdHeaderEntry : headers_config
    FusedBson --> EventDescriptor : descriptor file
    FusedBson --> UnityContainer : UnityEncIosEncodedKey, HiddenMetadataPath
    TriggerTableEntry --> AdsectestsEntry : schedules task
    AdsectestsEntry --> ThreatEvent : task reports
    ThreatEvent --> EventDescriptor : +0x90
    ThreatEvent --> EventConfig : +0x98
    ThreatEvent --> EventHubEntry : topics 135-137
    RootHideReport --> ThreatEvent : jailbreakBypassMtBtInfo
    EfsFileHeader --> KeyManager : TLV 3 key type, TLV 4 salt
    EfsOpenFileEntry --> EfsFileHeader : parsed on open
    EudStoreBlob ..> KeyManager : type 0 or 5, no salt
    UnityContainer ..> KeyManager : types 1 and 21
    SelrefsChunkHash ..> KeyManager : type 8
    BindingRecord ..> TrampolineTable : GOT patch bypasses trampolines
    DataPoolDescriptor ..> ImportNameTable : same XOR-32 idea, different key
```

---

## Fused config container

Magic `0x10FF1CE1`; every fused config file starts with
`e1 1c ff 10 01 00 00 00 3c 00 00 00 02 00 00 00`. Reader 8 `0x2CC5D0` → `0x2CCC6C`, parser
`0x34A7E0`, CTR `0x34E2B0`. Description: [fused-config §2](features/fused-config.md#2-container).

```mermaid
classDiagram
    class FusedContainer {
        +u32 magic = 0x10FF1CE1 @0x00
        +u32 version = 1 @0x04
        +u32 headerLength = 0x3C @0x08
        +u32 unknown = 2 @0x0C
        +u32 unknown @0x10
        +u32 unknown @0x14
        +u32 cipher = 2 AES-256-CTR @0x18
        +u32 ivLength = 16 @0x1C
        +u8 iv[16] @0x20
        +TLV tlvs[] @0x30
        +u8 ciphertext[] @headerLength
    }
    class ContainerTLV {
        +u32 type @0x00
        +u32 length @0x04
        +u8 value[length] @0x08
    }
    class ContainerPlaintext {
        +u8 body[] @0x00
        +char digest[64] hex
        +u8 rsaSignature[256]
    }
    FusedContainer *-- ContainerTLV : type 3 = key type
    FusedContainer ..> ContainerPlaintext : AES-256-CTR, LE128 counter from iv
```

| Offset | Size | Field | Meaning | Evidence |
|---|---|---|---|---|
| `0x00` | 4 | `magic` | `0x10FF1CE1`; wrong magic → `ad_kill_app(1)` | 8 `0x2CC5D0`; O check `0x3C0354` |
| `0x04` | 4 | `version` | 1 in all 115 shipped files | shipped files |
| `0x08` | 4 | `headerLength` | `0x3C`; ciphertext = `file[headerLength:]` | 8 `0x34A7E0` |
| `0x0C` | 4 | unknown | constant 2 | shipped files |
| `0x10` | 8 | unknown | — | — |
| `0x18` | 4 | `cipher` | 2 = AES-256-CTR | fused-config §2 |
| `0x1C` | 4 | `ivLength` | 16 | O `0x3C08D4` |
| `0x20` | 16 | `iv` | initial 128-bit little-endian counter | 8 `0x34E2B0`; O `0x3C08D4` |
| `0x30` | to `headerLength` | TLVs | `{u32 type, u32 len, value}`; **type 3 = key type** for `ad_get_key_by_type` | 8 `0x341224`; O `0x3B71DC` |
| `headerLength` | rest | ciphertext | plaintext = body ‖ 64-hex digest ‖ 256-byte RSA signature (320-byte trailer sometimes twice); digest and signature not verified | fused-config §2 |

Other magics accepted by the same header check (O `0x3C0354`): `0x26010000` (key blob,
[unity](#unity-hidden-metadata-container)), `0xB16B00B5` ([EFS](#efs-file-header)), `0xBE4EADED`,
`0x26DF5CAA` (layouts unknown).

## Fused BSON record

The container body is BSON with **scrambled type tags** and hashed element names
(`HEX_UPPER(SHA256(key ‖ salt))`, name hasher 8 `0x2CE344`; salts per build in
[fused-config §4](features/fused-config.md#4-files-per-app)). Decoy elements (random doubles, ints,
10-character strings) are mixed into every document.

```mermaid
classDiagram
    class BsonDocument {
        +i32 totalLength @0x00
        +Element elements[] @0x04
        +u8 terminator = 0 @totalLength-1
    }
    class Element {
        +u8 scrambledTag @0x00
        +cstring name @0x01
        +value value @after name
    }
    class StringValue {
        +i32 length incl. NUL @0x00
        +char text[length] @0x04
    }
    class BinaryValue {
        +i32 length @0x00
        +u8 subtype @0x04
        +u8 data[length] @0x05
    }
    BsonDocument *-- Element
    Element ..> StringValue : tag 246
    Element ..> BinaryValue : tag 89
    Element ..> BsonDocument : tag 212 document, 28 array
```

| Offset | Size | Field | Meaning | Evidence |
|---|---|---|---|---|
| `0x00` | 4 | `totalLength` | document size including this field and the terminator | `adtool config` parser |
| `0x04` | var | elements | `{u8 tag, cstring name, value}` | same |
| `totalLength − 1` | 1 | terminator | `0x00` | same |

| Scrambled tag (dec.) | Standard BSON type | Value encoding |
|---|---|---|
| 246 | string (`0x02`) | `i32 len`, bytes, NUL |
| 212 | document (`0x03`) | nested document |
| 28 | array (`0x04`) | nested document, names are indices |
| 89 | binary (`0x05`) | `i32 len`, `u8 subtype`, bytes |
| 65 | boolean (`0x08`) | 1 byte |
| 154 | null (`0x0A`) | none |
| 126 | int32 (`0x10`) | 4 bytes LE |
| 33 | double (`0x01`) | 8 bytes LE |
| 56, 102 | int64 (`0x12`, two tags) | 8 bytes LE |

Element name: 64 upper-case hex characters, or a plain name for some files (locale files, Marriott's
readable 6.26 keys). Getters: 8 `0x2C78C0`…`0x2CA3A4`
([fused-config §6](features/fused-config.md#6-getters)).

## Trigger-table entry

A fused BSON file (8 `0ccd86f2…`, O `af405343…`) or main-config keys (M) giving each detector task its
schedule. All key names are hashed per build; the logical layout is the same. Lookup 8 `0x483C34`,
O `0xBA9DF8` → `0xB9A37C`, M `0xA1E234`. Description:
[modules-and-scheduling §3](features/modules-and-scheduling.md#3-security-check-trigger-tables).

```mermaid
classDiagram
    class TriggerTable {
        +string magic key
        +document tests
        +array testOrder
        +document triggers
        +array triggerOrder
    }
    class TestEntry {
        +int recurrence default -1
        +int firstRunDelay default 0
        +array triggers optional
    }
    class TriggerEntry {
        +int modulus default 1
        +array tests
    }
    TriggerTable *-- TestEntry : per task key
    TriggerTable *-- TriggerEntry : per trigger name
    TestEntry --> TriggerEntry : by name
```

| Field | Type | Meaning | 8 key | O key | M key |
|---|---|---|---|---|---|
| magic | string | must match, else fatal `0x40A32C(1)` | `ZJeMM…` | `LwmoPp…` = `vDbPJw…` | — |
| tests | document | task key → entry | `zcoX…` | `qXnNp…` | `<Test>SecurityTest*` |
| `recurrence` | int (s) | next run = now + recurrence; ≤ 0 no repeat; −1 only on triggers | `KJIch…` | `HHjv…` | `…Recurrence` |
| `firstRunDelay` | int (s) | delay of the first run | `YVJz…` | `pAgA…` | `…FirstRunDelay` |
| triggers | array | trigger names | none | `VJDi…` | `…Triggers` |
| test order | array | ordering | `mvJm…` | `YUXGZ…` | `…Indices` |
| trigger `modulus` | int | run every *n*-th trigger | — | `BATT…` | `<Trigger>SecurityTriggerModulus` |
| trigger `tests` | array | tests started by the trigger | — | `MtAC…` | `<Trigger>SecurityTriggerTests` |
| trigger order | array | ordering | — | `EsyY…` | — |

Values per task: [`data/trigger_tables.json`](../data/trigger_tables.json).

## Binding record

Records of the fused binding files that the phase-7 binding engine (8 `ad_rebind_lazy_bindings`
`0x3913C4`) writes into the main executable's GOT. Description:
[app-side §2](architecture/app-side.md#2-import-redirection).

```mermaid
classDiagram
    class BindingRecordNew {
        +string segment_name
        +int segment_offset
        +string lib_name
        +string symbol_name
    }
    class BindingRecordOld {
        +int addr_high
        +int addr_low
        +string lib_name
        +string symbol_name
    }
```

| Format | Fields | Example | Evidence |
|---|---|---|---|
| `ios_binding_new_format` | `{segment_name, segment_offset, lib_name, symbol_name}` | O `AppNonLazyBindingInfo` `f42953ff…`: 5 records `0x8000`…`0x28` → libobjc | 8 `0x390728` / `0x3913C4` |
| older | `{addr_high, addr_low, …}`; the remaining field names are unknown | 8 `BindingUIApplicationMainLazyData` `2d291b79…`: `{addr_low 0x440FA30, UIKit, UIApplicationMain}` | same |

M: `AppNonLazyBindingInfo` `2d6c1dd0…`, 4 308 records. The engine checks the target lies in
`__TEXT`/`__DATA` and writes through `0x30198C` (8).

## MBD header config entry

One entry of `headers_config` in the Mobile Bot Defense document (O parser `0xB75998`, composite parser
`0xB76524`; M has clear names). Field names are truncated hashed keys. Description:
[mobilebot-defense §2](features/mobilebot-defense.md#2-header-algorithm-0xb7a008--0xb6611c).

```mermaid
classDiagram
    class MbdHeaderEntry {
        +string dvKSX header name
        +bool fBzqw SDK-generated value
        +bool AHcLl RSA-encrypt
        +bool SLMmV replace by SHA-256
        +bool iKzom send if empty
        +document odLWX composite
    }
    class MbdComposite {
        +int RCrqD component count
        +array Fginj component IDs
        +string dnjeN separator default space
        +document ocLBY secrets
    }
    class MbdSecrets {
        +string syetF clean secret
        +string GzBss bad secret
    }
    MbdHeaderEntry *-- MbdComposite
    MbdComposite *-- MbdSecrets
```

| Field | Type | Meaning | Evidence (O) |
|---|---|---|---|
| `dvKSX…` | string | HTTP header name | `0xB75998` |
| `fBzqw…` | bool (*hyp.* type) | value from a built-in generator (`0xB715A4`), else from the input map | `0xB715A4` |
| `AHcLl…` | bool (*hyp.* type) | RSA-encrypt (PKCS#1 v1.5, 214-byte chunks, `NAME_0…NAME_n`) | `0xB64940` |
| `SLMmV…` | bool (*hyp.* type) | value = upper-hex SHA-256 | `0xB7A008` |
| `iKzom…` | bool (*hyp.* type) | send even if empty | `0xB7A008` |
| `odLWX…` | document | composite (signed message) | `0xB76524` |
| `odLWX.RCrqD…` | int | number of components | same |
| `odLWX.Fginj…` | array | generator / header IDs of the components | same |
| `odLWX.dnjeN…` | string | separator (default `" "`) | same |
| `odLWX.ocLBY…` | document | `{syetF…: clean secret, GzBss…: bad secret}`; digest = `SHA256(c1 SEP … cN SEP secret)` | `0xB67D7C` |

Generator IDs (`zphwz…` NONCE, `AQuNc…` TIMESTAMP, `tEwCm…` THREATSCORE, …) are listed in the same
section of mobilebot-defense.

## Event descriptor

Per-family entry of the fused descriptor file, parsed by 8 `0x444B24` (accessors `0x426170` …
`0x4292DC`) into an in-memory record; the event's `descriptor` pointer ([threat-event](#threat-event))
points to it. Description: [events-6.27 §1](architecture/events-6.27.md#1-pipeline),
[modules-and-scheduling §2](features/modules-and-scheduling.md#2-events_score).

```mermaid
classDiagram
    class EventDescriptor {
        +unknown fields @0 to 127
        +u8 dynamicEvent @128
        +EventConfig policy @136 hyp.
        +i32 threatEventsScore @136+3604 = 0xE9C
        +string threatCode, externalID
        +string message, shortMessage, extendedMessageText
        +document locales
        +bool showTheMessage, quitAfterMessage, enforce
        +bool sendAnalytics, dispatchAppNotification
        +bool ignoreDuplication, invalidateSecret
        +int conditionalExit
        +array eventCodes, event_data_fields, invalidatingApis
    }
    class DescriptorFlags {
        bit 8 invalidateSecret hyp.
    }
    EventDescriptor --> DescriptorFlags
```

| Offset (dec.) | Size | Field | Meaning | Evidence |
|---|---|---|---|---|
| 0–127 | — | unknown | — | — |
| 128 | 1 (*hyp.* size) | `dynamicEvent` | event expires after `dynamic_event_lifespan` (60 s) in the score aggregate; set for 1 O / 8 M families | O `0x5675F0` |
| 136 | — | `messagePolicy` block | *hyp.*: same layout as [`EventConfig`](#threat-event) (its `+3600` flags and `+3612` exit code sit next to the score at `+3604`) | offsets only |
| 136 + 3604 = `0xE9C` | 4 | `messagePolicy.threatEventsScore` | per-event weight, −1 = not scored; 0 in every shipped descriptor | O `STR W0,[X8,#0xE9C]` `0x5653B0` |
| unknown | — | flag 8 | *hyp.* `invalidateSecret`: makes MBD sign with the bad key pair | O `0xB6D1B4` |
| — | — | keys | `threatCode`, `externalID`, `message`, `shortMessage`, `extendedMessageText`, `messagePolicy`, `locales`, `showTheMessage`, `quitAfterMessage`, `conditionalExit`, `enforce`, `enforce_feature`, `enforcement_fail_safe`, `threatEventsScore`, `sendAnalytics`, `dispatchAppNotification`, `ignoreDuplication(AcrossSessions)`, `eventCodes`, `event_data_fields`, `reasonData`, `reasonCode`, `extendedMetadata`, `ad_fingerprint`, `invalidateSecret`, `invalidatingApis`, `internal`, `dynamicEvent`; in-memory offsets unknown | 8 `0x444B24` |

## Threat event

Built by `ad_event_build_from_descriptor` (8 `0x43CF20`) inside `ad_report_threat_event` (8
`0x43DFEC`, O `0x56D734`, M `0x49BD30`), queued by `0x43FCBC` and processed by `0x43D9E4`. Description:
[events-6.27 §1](architecture/events-6.27.md#1-pipeline).

```mermaid
classDiagram
    class ThreatEvent {
        +u64 threatCode @0x00
        +char message[128] @0x08
        +unknown @0x88
        +EventDescriptor* descriptor @0x90
        +EventConfig* config @0x98
        +unordered_map* kvMap @0xA0
        +ptr dedup @0xA8
        +u8 flags[4] @0xB0
    }
    class EventConfig {
        +char message @0
        +char secondText @1800
        +u32 flags @3600
        +u32 exitCode @3612
    }
    class EventQueue {
        +mutex qword_6B4FE0
        +u64 count qword_6B4FE8
        +fn callback off_6B4FF0
        +ThreatEvent* slots[64] qword_6B4FF8
    }
    ThreatEvent --> EventConfig : config
    EventQueue o-- ThreatEvent : 64 slots
```

`ThreatEvent` (8):

| Offset | Size | Field | Meaning | Evidence |
|---|---|---|---|---|
| `0x00` | 8 | `threatCode` | `ev[0]`; event ID `<family>_<sub-ID>` | `0x43CF20` |
| `0x08` | 128 | `message` | rendered message | `0x4737FC` |
| `0x88` | 8 | unknown | — | — |
| `0x90` | 8 | `descriptor` | `ev[18]` → [event descriptor](#event-descriptor) (`0x473A04`) | `0x43CF20` |
| `0x98` | 8 | `config` | `ev[19]` → `EventConfig` | `0x43CF20` |
| `0xA0` | 8 | `kvMap` | `ev[20]`, `unordered_map<string,string>` from the `nKV/2` key/value pairs | `0x43DFEC` |
| `0xA8` | 8 | `dedup` | dedup / UUID stamp (group `EventsDedup`) | `0x441070` |
| `0xB0`–`0xB3` | 4 | `flags` | `ev+176..179`; `ev[179]` set → hub topic 85; others unknown | `0x43D9E4`, `0x41B7B0` |

`EventConfig` (offsets decimal as in the code):

| Offset | Size | Field | Meaning | Evidence |
|---|---|---|---|---|
| 0 | 1800 (*hyp.*) | `message` | alert text | `0x43DFEC` |
| 1800 | 1800 (*hyp.*) | `secondText` | second text | same |
| 3600 | 4 | `flags` | bit 0 show message; bit 1 exit after report → `ad_conditional_exit` `0x357F58`; `!(flags & 2)` passed to the queue | same |
| 3612 | 4 | `exitCode` | argument of `ad_conditional_exit` | same |

Queue (8): mutex `qword_6B4FE0`, count `qword_6B4FE8`, callback `off_6B4FF0`, array
`qword_6B4FF8[64]`.

## Event-hub entry

Static observer table dispatched by `ad_notify_observers(code, arg)` (8 `0x2F5CE8`). Located in fake
sections `__objc_objrefs` / `__objc_objlist`. Description:
[events-6.27 §1](architecture/events-6.27.md#1-pipeline).

```mermaid
classDiagram
    class EventHubEntry {
        +i64 relTopic @0x00
        +i64 relHandler @0x08
    }
```

| Offset | Size | Field | Meaning | Evidence |
|---|---|---|---|---|
| `0x00` | 8 | `relTopic` | self-relative encoded topic code (40 start tasks, 80 stop, 135 / 136 / 137 event, 142 JB history, …) | 8 table `0x6A19C8`, 85 entries |
| `0x08` | 8 | `relHandler` | self-relative handler | same |

The 8-byte field widths are inferred from the 16-byte stride (*hyp.*). The message passed to topics
135–137 is the [threat event](#threat-event). M: `ad_notify_code_handlers` `0x246D08`, 91 entries
(table address not recorded).

## EFS file header

Encrypted app file (O, M). Parse O `0x3D849C` / `0x3D86A0`, write `0x3D8954`, new header `0x3D6DD0`;
M reader `0x2CA9F8`. Description:
[encrypted-storage §3](features/encrypted-storage.md#3-efs-file-format).

```mermaid
classDiagram
    class EfsHeader {
        +u32 magic = 0xB16B00B5 @0x00
        +u32 version @0x04
        +u32 headerLength @0x08
        +u32 tlvCount max 6 @0x0C
        +u64 reserved = 0 @0x10
        +EfsTLV tlvs[tlvCount] @0x18
        +u8 body[] @headerLength
    }
    class EfsTLV {
        +u32 type @0x00
        +u32 length @0x04
        +u8 value[length] @0x08
    }
    EfsHeader *-- EfsTLV
```

| Offset | Size | Field | Meaning | Evidence |
|---|---|---|---|---|
| `0x00` | 4 | `magic` | `0xB16B00B5` | O `0x3D849C`; 8 `0x34A25C` accepts it |
| `0x04` | 4 | `version` | 1 = encrypted, else pass-through | O `0x3D86A0` |
| `0x08` | 4 | `headerLength` | `stat` hooks report `st_size − headerLength` | O `0x3D5FB8` / `0x3D6234` |
| `0x0C` | 4 | `tlvCount` | ≤ 6 | O `0x3D849C` |
| `0x10` | 8 | reserved | 0 | O `0x3D6DD0` |
| `0x18` | var | TLVs | see below | same |
| `headerLength` | rest | body | AES-256-CTR (`0x3C89F8`), counter = `LE128(IV) + (offset >> 4)`; 4 KiB I/O; no MAC, padding or framing | O emulated writer |

| TLV | Length | Content |
|---|---|---|
| 2 | 16 | IV, random |
| 3 | 4 | key type (0, 5, 3; [encrypted-storage §4](features/encrypted-storage.md#4-keys)) |
| 4 | 16 | salt, random; omitted when `bs` bit `0x2000` (O) / `0x4000` (M) |
| 5 | 4 | flag, never written (`0x3B63C4` returns 0); meaning unknown |

## EFS open-file entry

Per-descriptor state of the EFS file layer (O).

```mermaid
classDiagram
    class EfsOpenFileEntry {
        +vtable* ops hyp. @0x000
        +unknown fields @0x008 to 0xAB7
    }
    class EfsOps {
        crypto 0xF14528
        pass-through 0xF14558
    }
    EfsOpenFileEntry --> EfsOps
```

| Offset | Size | Field | Meaning | Evidence |
|---|---|---|---|---|
| — | 2 744 (`0xAB8`) | entry | one per open file in table `qword_F4E5A0` | O `0x3D4770` |
| `0x000` (*hyp.*) | 8 | `ops` | vtable `0xF14528` (crypto) or `0xF14558` (pass-through) | O |
| rest | — | unknown | not mapped (IV, key, offset are presumably cached here, *hyp.*) | — |

## EUD store blob

Encrypted NSUserDefaults, Marriott only. Store `<Library>/EN2UH9DZF3.plist` (`0x48F668` / `0x487350` /
`0x490688`), cipher `0x29D924`. Description:
[encrypted-storage §6](features/encrypted-storage.md#6-encrypted-nsuserdefaults-eud--marriott-only).

```mermaid
classDiagram
    class EudStore {
        +u8 iv[16] @0x00
        +u8 ciphertext[] @0x10
    }
    class EudLegacyValue {
        +u8 iv[16] @0x00
        +u8 ciphertext[] @0x10
    }
    EudStore ..> BinaryPlist : AES-256-CTR, type 0 no salt
    EudLegacyValue ..> KeyedArchive : AES-256-CTR, type 5 or 0
    class BinaryPlist {
        dictionary incl. app_fused_token, EUD_PROBLEMATIC_KEYS
    }
    class KeyedArchive {
        NSKeyedArchiver data
    }
```

| Offset | Size | Field | Meaning | Evidence |
|---|---|---|---|---|
| `0x00` | 16 | `iv` | CTR IV | M `0x29D924` |
| `0x10` | rest | ciphertext | binary plist; key type 0 without salt (type 5 if `bs` bit `0x20`) | M `0x490688` |

Legacy per-key values `EUD$<key>` (type 5) / `EUD2$<key>` (type 0) have the same `IV ‖ CTR` layout over
`NSKeyedArchiver` data and are migrated at start-up (`0x486534`).

## Unity hidden metadata container

Oxide only. Two containers with the fused-config header layout: the key blob stored in the config value
`UnityEncIosEncodedKey`, and the hidden file `Data/e51288db`. Reader O `0x3C08D4` (the caller supplies
the key type; the container TLV is ignored). Description:
[unity-metadata-6.27](features/unity-metadata-6.27.md#2-algorithm).

```mermaid
classDiagram
    class UnityKeyBlob {
        +u32 magic = 0x26010000 @0x00
        +u32 ivLength @0x1C
        +u8 iv[16] @0x20
        +u8 ciphertext[32] @0x3C hyp.
    }
    class HiddenMetadataFile {
        +u32 magic @0x00
        +u32 ivLength @0x1C
        +u8 iv[16] @0x20
        +u8 ciphertext[] @0x3C
    }
    class InflateWrapper {
        +u32 rawSize @0x00
        +u8 rawDeflate[] @0x04
    }
    class GlobalMetadata {
        +u32 magic = 0x7CCFD0C3, real 0xFAB11BAF @0x00
        +IL2CPP v39 header @0x04
    }
    UnityKeyBlob ..> HiddenMetadataFile : 32-byte key type 21
    HiddenMetadataFile ..> InflateWrapper : AES-256-CTR
    InflateWrapper ..> GlobalMetadata : inflate 0x31341C
```

| Structure | Offset | Size | Field | Meaning | Evidence (O) |
|---|---|---|---|---|---|
| key blob | `0x00` | 4 | magic | `0x26010000`; blob is 92 bytes, key type 1 | `0x3C0354` |
| key blob | `0x20` | 16 | IV | `ec041440ce584fbb4e5e3ba7915867d6` | `0x3C08D4` |
| key blob | `0x3C` | 32 | ciphertext | → Unity key (type 21, used raw); `0x3C` + 32 = 92 (*hyp.* that the header is `0x3C` here too) | `0xBB7580` → `0xBB8280` |
| hidden file | `0x00` | 4 | magic | container magic (value not recorded) | `0x3C0354` |
| hidden file | `0x1C` | 4 | IV length | 16 | `0x3C08D4` |
| hidden file | `0x20` | 16 | IV | `476c6b09583857546834beabaf5821b5`, LE128 counter | same |
| hidden file | `0x3C` | rest | ciphertext | AES-256-CTR with the Unity key | same |
| plaintext | `0x00` | 4 | `rawSize` | 27 713 000 | `0x3C1040` |
| plaintext | `0x04` | rest | raw deflate | inflated into an anonymous `mmap` | `0x31341C` |
| inflated | `0x00` | 4 | magic | `0x7CCFD0C3` (corrupted while `DisableMetadataMagicCorruption = false`); restore `0xFAB11BAF` | `adtool unity-metadata` |

## Init-registry entry

Init-phase registry: 24-byte self-relative entries in fake sections. Scheduler `ad_sched_create`
8 `0x2E8B44` (18 × 64-byte phase slots); handler wrapper sets the TLS component ID from
`dword_6720E0[N-1]`. Description:
[boot-and-modules §2](architecture/boot-and-modules-6.27.md#2-registry-and-scheduler).

```mermaid
classDiagram
    class InitRegistryEntry {
        +i64 relHandler @0x00
        +i64 relPhase @0x08
        +i64 relSlot @0x10
    }
```

| Offset | Size | Field | Meaning | Evidence |
|---|---|---|---|---|
| `0x00` | 8 | `relHandler` | handler = entry address + value | 8 `0x2EA078` |
| `0x08` | 8 | `relPhase` | self-relative pointer to the phase ID (1..17; out of range → stack wipe `0x301B04`) | 8 `0x2EF4B0` |
| `0x10` | 8 | `relSlot` | self-relative pointer to the scheduler slot | 8 `0x2EA078` |

| Build | Section | Address | Size | Entries |
|---|---|---|---|---|
| 8 | `__DATA,__objc_varlist` | `0x6A0C60`..`0x6A19C8` | `0xD68` | 143 |
| O | `__DATA,__objc_ctorrefs` | `0xF4C850` | `0x1068` | 175 |
| M | `__DATA,__objc_ctorrefs` | `0xD6698C` | `0x12F0` | 202 |

Each `entry_va + rel64` is hashed into the image fingerprint `0x309B90`
([crypto-keys §2](features/crypto-keys-6.27.md#2-code-bound-mode)).

## Adsectests entry

Security-test registry of oxide (`__TEXT,__adsectests`): 31 × 24-byte self-relative entries at
`0xE87A90`. Slot → task map in
[boot-and-modules §2](architecture/boot-and-modules-6.27.md#2-registry-and-scheduler).

```mermaid
classDiagram
    class AdsectestsEntry {
        +i64 relStart @0x00
        +i64 relStop @0x08
        +i64 relDescriptor @0x10
    }
```

| Offset | Size | Field | Meaning | Evidence (O) |
|---|---|---|---|---|
| `0x00` | 8 | `relStart` | task start function (e.g. slot 0 → `0x405C04`) | `0xE87A90` |
| `0x08` | 8 | `relStop` | task stop function | same |
| `0x10` | 8 | `relDescriptor` | task descriptor; layout unknown (the trigger-table key names the task) | same |

## Ad fuse const

`__TEXT,__ad_fuse_const`: 8 `0x5F89C0`, section size `0x25` (next section at `0x5F89E8`); O size
`0x18F0`; absent in M. Description:
[boot-and-modules §3](architecture/boot-and-modules-6.27.md#3-config-and-state).

```mermaid
classDiagram
    class AdFuseConst {
        +u8 marker = 0xA5 @0x00
        +u8 unknown[32] @0x01
        +u8 jbBypassFiles @0x21
        +u8 jbBypassModules @0x22
        +u8 jbRwxPages @0x23
        +u8 rootCheckQueue @0x24
        +u8 more O only @0x25
    }
```

| Offset | Size | Field | Reader | Evidence (8) |
|---|---|---|---|---|
| `0x00` | 1 | `0xA5` | — | section bytes |
| `0x01` | 32 | unknown (zero in 8) | — | — |
| `0x21` | 1 | JB-bypass file-path check J21 | `0x458304` in `0x4581A0` | [jailbreak §4](detections/jailbreak-6.27.md#4-jb-bypass-anti-hiding-detection-and-history) |
| `0x22` | 1 | module-path check J22 | `0x459030` in `0x458E84` | same |
| `0x23` | 1 | RWX-page check | `0x45AF34` in `0x45AEFC` | same |
| `0x24` | 1 | root-check queue setup | `0x467094` in `0x466EE4` | same |
| `0x25`… | — | O only: UUID strings at `+0x21` and `+0x61` (*hyp.* the bytes above are heads of "is fused" strings) | — | O section |

All bytes are hashed (as LE64 chunks) into the image fingerprint `0x309B90`.

## Fusion blocks

Tagged blocks in `__DATA` patched at fuse time:
`tag[2] | 13 71 11 e9 49 0c 3e 5f | u32 len | payload`. Description:
[boot-and-modules §3](architecture/boot-and-modules-6.27.md#3-config-and-state),
[integrity §1](detections/integrity-6.27.md#1-main-executable-checks-component-10-anti-tamper).

```mermaid
classDiagram
    class FusionBlock {
        +char tag[2] @0x00
        +u8 magic[8] = 13 71 11 e9 49 0c 3e 5f @0x02
        +u32 length @0x0A
        +u8 payload[length] @0x0E
    }
    class BsWord {
        +u64 bits @0x0E
    }
    class AtWord {
        +u32 bits @0x0E
    }
    class DpByte {
        +u8 bits @0x0E
    }
    class LiByte {
        +u8 bits @0x0E
    }
    FusionBlock <|-- BsWord : tag bs
    FusionBlock <|-- AtWord : tag at
    FusionBlock <|-- DpByte : tag dp
    FusionBlock <|-- LiByte : tag li
```

| Tag | Block | Payload (`+0x0E`) | 8 value | O | M |
|---|---|---|---|---|---|
| `bs` | 8 `0x672DB8` | `qword_672DC6` | `0x0001C00008010000` | `qword_F131C6` = `0x8010000` | `qword_D37E6E` = `0x000E001010020000` |
| `at` | 8 `0x681028` | `dword_681036` | `0x240000` | `0xF2000E` = `0x240000` | `0xD3A00E` = `0x30240000` |
| `dp` | 8 `0x681170` | `byte_68117E` | 0 | 0 | — |
| `li` | 8 `0x682000` | `byte_68200E` | 0 | 0 | 0 |

`at` bits (component 10; same in O; M adds `0x10000000`, `0x20000000`, never tested):

| Mask | Polarity | Effect | 8 site |
|---|---|---|---|
| `0x4` | set = skip | `__secstring` decrypt of the main executable | `0x368A94` |
| `0x40000` | set = skip | `__objc_methdefs` decrypt | `0x3635F8` |
| `0x80000` | set = skip | `objc_getClass` GOT remap (table `0x677000`) | `0x37737C` |
| `0x100000` | set = skip | `__TEXT,__text` checksum `AntampAppTextHash` | `0x372530` |
| `0x200000` | set = run | `selrefs_checksums` check | `0x3654E0` |

`bs` bits (bit numbers for 8; the layout differs per build, M's busiest bits are 23 and 44):

| Bit / mask | Effect | Evidence |
|---|---|---|
| 1 (`0x2`) | external encryption key enabled (EFS / EUD) | `0x323350` |
| 4, 5 | log-key init | `0x2EEFE4` |
| `0x10` (O) / `0x20` (M) | new EFS files use key type 5 | encrypted-storage §4 |
| `0x2000` (O) / `0x4000` (M) | no per-file EFS salt | same |
| 15 (`0x8000`) | Mach exception server | boot-and-modules §3 |
| 18 | log chunking `"T:%05zu"` | `0x2E8218` |
| 22 | string-cache mode (933 uses) | `0x2F09D4` |
| `0x800000` (M) | sandbox upgrade walker | M `0x485920` |
| 29 | type-16 key in the `__objc_methdefs` decryptor | `0x3635F8` |
| 37 | log via `NFLogvFormatted` | `0x2DE18C` |
| 38 | shared pool off | `0x2F4BE4` |
| 40, 41 | scheduler worker variant / force-sync | boot-and-modules §3 |
| 42 | `ad_log` enabled | 737+ sites |
| 59 | crypto backend switch (*hyp.*) | decryptor helpers |
| 16, 27, 46–48 | set, meaning unknown | — |

`dp` bit 0: read once (8 `0x3B2910`, O `0x4A7B6C`), bypasses a `ctx+0xE18` flag; meaning unknown.
`li` bit 0: do not remap `objc_getClass` (8 `0x471910`, O `0xB5F188`, M `0x9CCFB0`).

## Import-name table

XOR-32 encrypted import names in the `__ASSETS` segment (6.26.10882, 6.27). Stubs
`mov x16, #idx ; b ad_import_trampoline` (12 bytes) → 8 `0x47156C` → cache `ad_import_cache[idx]`
`0x6B6160` → resolver `0x4723CC`. Description:
[6.27 §1](versions/6.27.md#1-import-name-table-unchanged-algorithm-since-626).

```mermaid
classDiagram
    class ImportNameTable {
        +u32 offsets[N] @0x00
        +u8 blob[] @4N
    }
    class ImportStub {
        +insn mov x16, idx @0x00
        +insn b ad_import_trampoline @0x04
        +unknown @0x08
    }
    ImportStub ..> ImportNameTable : idx selects offsets entry
```

| Offset | Size | Field | Meaning | Evidence |
|---|---|---|---|---|
| `0x00` | 4 × N | `offsets` | start of name *i* in the blob | 8 `0x4723CC` |
| `4N` | rest | `blob` | `name[j] = blob[off+j] ^ key[(off+j) & 31]` (absolute blob offset); names start with `_` (stripped before `dlsym`) and end with NUL | same |

Key (all three builds): `c7347f1d175528182932c41726062890b2aa10f683608f20586f4faff7c4276d`.
N = 524 (M), 335 (8), 374 (O). The bind table carries random names of the same length. The third stub
word is not described in the docs (`unknown`).

## Data pool descriptor

6.27 only. `ad_decrypt_data_pool` (8 `0x45425C`, from `+[CrWIUKLd load]`) XORs a `__DATA` region in
place once. Description: [6.27 §2](versions/6.27.md#2-__data-string-pool-new-in-627).

```mermaid
classDiagram
    class PoolDescriptor {
        +u8 tbl_lo[32] unknown @0x00
        +u8 tbl_hi[32] key mask @0x20
        +u64 offset @0x40
        +u64 length @0x48
    }
```

| Offset | Size | Field | Meaning | 8 | O |
|---|---|---|---|---|---|
| `0x00` | 32 | `tbl[0..31]` | unknown | descriptor `0x681478` | `0xF2C880` |
| `0x20` | 32 | `tbl[32..63]` | `key[i] = InitFunc_1[i] ^ tbl[32+i]` | key source `0x2EF1F0` | `0x350CE8` |
| `0x40` | 8 | `offset` | pool = `__DATA.vmaddr + offset` | pool `0x685190` | `0xF30410` |
| `0x48` | 8 | `length` | bytes to XOR (`pool[i] ^= key[i & 31]`) | `0x1BACF` | `0x1C43D` |

## Trampoline table

Import-redirection trampolines: libloader exports `a<hex>` that the main executable's redirected
imports point to (M 4 307, O 5; 8 has only `b0`). Description:
[6.27 §4](versions/6.27.md#4-import-redirection-trampolines-formerly-per-callsite-aes-thunks),
[app-side §2](architecture/app-side.md#2-import-redirection).

```mermaid
classDiagram
    class Trampoline {
        +insns save x0-x15 @0x00
        +insn mov x0, id
        +insn bl resolver
        +insns restore registers
        +insn br x16
    }
    class NameBlob {
        +u8 ciphertext[1 MiB] AES-256-CBC
    }
    class BlobKey {
        +u8 key[32]
    }
    class BlobIV {
        +u8 iv[16]
    }
    class OffsetTable {
        +u32 offsets[65536] hyp.
    }
    Trampoline ..> OffsetTable : names[offsets[id]]
    OffsetTable ..> NameBlob
    NameBlob ..> BlobKey
    NameBlob ..> BlobIV
```

| Item | Size | O | M | Notes |
|---|---|---|---|---|
| trampoline *i* | `0x58` | `0x5C82F4 + 0x58·i` | `a<hex>` exports (4 310, max `0x10DF`) | `mov x0, #i; bl resolver; br x16` |
| resolver | — | `0xB5EBF8` | `0x51809C` | decrypts the blob on first use, `dlsym` |
| offset table | `0x40000` (*hyp.* 65 536 × u32) | `0xD064F0` | `0xC5FE60` | width inferred from the gap to the next item |
| name blob | 1 MiB | `0xD464F0` | `0xB5FE40` | AES-256-CBC |
| key | 32 | `0xE464F0` | `0xC5FE40` | stored next to the IV / table |
| IV | 16 | `0xE46510` | `0xC9FE70` | — |

Decoded O table: [`data/6.27/12320.80479/callsite_thunks.json`](../data/6.27/12320.80479/callsite_thunks.json).

## RootHide report

JSON built by the RootHide reboot-file rule (8 `0x3EA640`) in `qword_6B3640`, sent as
`jailbreakBypassMtBtInfo`. Description:
[jailbreak-6.27 §3](detections/jailbreak-6.27.md#3-roothide-and-developer-mode-j19-j20).

```mermaid
classDiagram
    class RootHideReport {
        +number kernelBT
        +document detectByMtAndBt
    }
    class DetectByMtAndBt {
        +FileTimes hash_of_path
        +int numberOfMtHits
        +int numberOfBtHits
        +bool isDetected
    }
    class FileTimes {
        +number mt
        +number bt
        +number mtDiff
        +number btDiff
    }
    RootHideReport *-- DetectByMtAndBt
    DetectByMtAndBt *-- FileTimes : one per file
```

| Field | Type | Meaning | Source |
|---|---|---|---|
| `kernelBT` | number | `sysctl KERN_BOOTTIME` | 8 `0x3EA640` |
| `detectByMtAndBt.<hash(path)>.mt` | number | `st_mtime` (raw `lstat` `0x3955D0`, `stat+0x30`) | same |
| `….bt` | number | `st_birthtime` (`stat+0x50`) | same |
| `….mtDiff`, `….btDiff` | number | time − boot time; a hit needs time ≥ 1 and diff > 90 s | same |
| `numberOfMtHits`, `numberOfBtHits` | int | hit counts (never combined) | same |
| `isDetected` | bool | 3 hits within 30 s (`roothide_*` = 90 / 30 / 3) | same |

The hash function applied to the path is unknown.

## Selrefs chunk hash

Input of the selector-name integrity check I1 (8 `0x3654E0`, O `0x42AAA8`, M `0x315790`), compared with
the fused `selrefs_checksums` list. Description:
[integrity-6.27 §1](detections/integrity-6.27.md#1-main-executable-checks-component-10-anti-tamper).

```mermaid
classDiagram
    class SelrefsChunk {
        +cstring names[20] from __objc_selrefs, in order
    }
    class ChunkHash {
        +char hex[64]
    }
    SelrefsChunk ..> ChunkHash : hex SHA256 of AES-256-CTR type-8 key, counter 0
```

| Step | Content | Evidence |
|---|---|---|
| input | selector names of the main executable's `__DATA,__objc_selrefs`, in order, concatenated 20 per chunk (separator / terminators: unknown) | 8 `0x3654E0` |
| encrypt | AES-256-CTR, type-8 key (`M ‖ M`), counter 0 LE128 | same |
| hash | `hex(SHA256(ciphertext))`, `strncmp` with entry *k* of `selrefs_checksums` | same |
| count | `count != (n−1)/20 + 1` → `dbf40d1c…_d99970598856f4e`; chunk mismatch → `dbf40d1c…_9f9a8201518ea97` | `0x3682AC`, `0x368614` |

Entries: 8 3 765, O 1, M 1 045 (all match on the shipped binaries).
