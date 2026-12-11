# Data

Decoded outputs from the samples in [samples.md](../samples.md). Directory layout:
`data/<major.minor>/<build>/` for per-build files, top-level files for cross-build tables.
Addresses are unslid VAs of that build's libloader, as hex strings (`"0x5eb96b"`; lower case in
machine-readable files). Per-app values (MBD secrets, RSA keys, application UUID, provisioning / team
IDs, 64-hex config values of unknown purpose) are published as found in the shipped binaries and
configs; only very large per-app lists are replaced by a size marker. Encryption keys
are kept (oxide `UnityEncIosEncodedKey`); the derived keys are listed in
[crypto-keys §3](../docs/features/crypto-keys-6.27.md#3-key-manager).

Most files are produced by `python3 -m adtool <command>` ([tools/appdome/README.md](../tools/appdome/README.md));
the 5.26 files come from the scripts in `tools/legacy/`.

## Cross-build files

| File | Format | Content | Used in |
|---|---|---|---|
| [`samples_facts.json`](samples_facts.json) | JSON object keyed by sample (`marriot`, `8ballpool`, `oxide`) | `version`, `sha256`, `size`, `nsections`, `custom_sections`, `inits` (`__mod_init_func` entries), `nlibs`, `swift` (bool), `libs` (linked libraries) | [samples](../samples.md) |
| [`detection_matrix.tsv`](detection_matrix.tsv) | TSV, header row | `detection`, one column per build (`present <addresses>`, `ABSENT` or a short note), `event family` | [detection matrix](../docs/detections/detection-matrix.md) |
| [`events_all.txt`](events_all.txt) | text, one section per app (`===== <app>`) | per family: `<family> <externalID> E<0/1>Q<0/1>S<0/1>A<0/1>` (enforce, quit, show, analytics), then indented `<event ID> [<code>, '<message>']` lines. Families whose name was not recovered appear as `#<hashed name>` | [events-6.27 §2](../docs/architecture/events-6.27.md#2-event-ids) |
| [`trigger_tables.json`](trigger_tables.json) | JSON object keyed by app | `tests[]` (`idx`, `key` (hashed config key), `func`, `task`, `recurrence_s`, `first_delay_s`, `triggers`; Marriott: `test`, `SecurityTestRecurrence`, `SecurityTestFirstRunDelay`), `triggers` (`{name: {modulus, tests}}`), `magic` | [modules-and-scheduling §3](../docs/features/modules-and-scheduling.md#3-security-check-trigger-tables) |

## Per-build files (6.26.10882, 6.27.1, 6.27.12320)

| File | Format | Content | Used in |
|---|---|---|---|
| `imports.txt` | `<index> <symbol>` per line | decrypted import-name table (`adtool imports`) | [6.27 §1](../docs/versions/6.27.md#1-import-name-table-unchanged-algorithm-since-626) |
| `strings.json` | `{decryptor, count, items: {address: plaintext}}` | inline strings, one entry per decryptor call site (`adtool strings`) | [crypto-keys §1](../docs/features/crypto-keys-6.27.md#1-string-selector-and-cfstring-encryption-aes-256-ctr) |
| `selectors.json` | same as `strings.json` | ObjC selector names (`adtool selectors`) | same |
| `data_pool_strings.txt` (6.27 only) | `<address>\t<string>` | printable strings of the decrypted `__DATA` pool (`adtool pool`) | [6.27 §2](../docs/versions/6.27.md#2-__data-string-pool-new-in-627) |
| `event_map.tsv` | TSV, header row; columns differ per build (below) | event ID → emitting function(s) and context | [events-6.27 §2](../docs/architecture/events-6.27.md#2-event-ids), [detection matrix](../docs/detections/detection-matrix.md) |
| `events_summary.json` | list of objects | one per event descriptor: `family`, `externalID`, `enforce`, `quit`, `show`, `analytics`, `notify`, `score`, `message`, `other`, `mp_extra`, `events` (`{event ID: [code, message]}`) | [detection matrix §8](../docs/detections/detection-matrix.md#8-reaction-profiles-per-app) |
| `detection_summary.json` | JSON object | `app`, `AppObjcClasses_count`, `selrefs_checksums_count`, `config_named_keys` (decoded config values, hashed key names annotated with the known name in brackets), `note` | [fused-config §5](../docs/features/fused-config.md#5-notable-key-values), [jailbreak §5](../docs/detections/jailbreak-6.27.md#5-decoded-configuration-values) |

`event_map.tsv` columns:

| Build | Columns |
|---|---|
| 6.26.10882 | `id`, `emitters`, `test/entry`, `config_externalID`, `config_code`, `config_message`, `flags` (`e` enforce, `q` quit, `s` show, `a` analytics, `n` notify), `in_6.27.1`, `in_6.27.12320` (`Y` / `-`) |
| 6.27.1 | `id`, `functions`, `reported_via_43DFEC` (reported through `ad_report_threat_event`), `co-occurring strings` |
| 6.27.12320 | `id`, `category`, `emitter`, `meaning`, `string_va` |

Build-specific extras:

| File | Content | Used in |
|---|---|---|
| [`6.27/1.80302/config_keys.json`](6.27/1.80302/config_keys.json) | 161 config keys of 8ballpool: `binary`, `salt`, `hash_rule`, `files`, `keys[]` (`key`, `hashed_name`, `getter`, `type`, `container`, `function`, `call_site`, `default`, `meaning`, `confidence`), `dynamic[]` (keys whose name is computed at run time) | [fused-config §6](../docs/features/fused-config.md#6-getters) |
| [`6.27/12320.80479/callsite_thunks.json`](6.27/12320.80479/callsite_thunks.json) | import-redirection trampoline table of oxide: `resolver`, `blob`, `key`, `iv`, `table` addresses / values, `thunk_count`, `names` (symbol → number of trampolines resolving to it) | [app-side §2](../docs/architecture/app-side.md#2-import-redirection) |
| [`6.26/imports-11471.txt`](6.26/imports-11471.txt) | `<index>\t<symbol>`: import table of the legacy 6.26.11471 build (488 names) | [5.26-to-6.26 §2](../docs/versions/5.26-to-6.26.md#2-import-encryption--aes-256-cbc-to-xor-downgrade) |
| [`6.26/captured_keys.json`](6.26/captured_keys.json) | empty object: no rulebase key was captured with the 6.26.11471 KDF approach | [crypto-keys §5](../docs/features/crypto-keys-6.27.md#5-fused-config-signature-vs-626-notes) |

## Legacy 5.26 files (5.26.9654.71427)

| File | Format | Content | Used in |
|---|---|---|---|
| [`5.26/Appdome_imports.txt`](5.26/Appdome_imports.txt) | pairs of lines: `index N start S end E`, then `<stub address> index: N, <symbol>` | decrypted AES-256-CBC import blob | [imports-v5.26](../docs/obfuscation/imports-v5.26.md) |
| [`5.26/decrypted_strings.json`](5.26/decrypted_strings.json) | `{summary, strings: [{src_addr, decrypted}], failed_addrs}` | string pool 1 (588 sources) | [strings-v5.26](../docs/obfuscation/strings-v5.26.md) |
| [`5.26/decrypted_strings_pool2.json`](5.26/decrypted_strings_pool2.json) | same | string pool 2 (3 265 sources, ObjC selectors) | same |
| [`5.26/flag_names.json`](5.26/flag_names.json) | `{flag_region: {address: string}}` | raw decryption of the detection-flag region at 16-byte steps | same |
| [`5.26/flag_names_full.json`](5.26/flag_names_full.json) | `{results: {address: string}}` | decryption at every byte offset of the region (suffixes of each name) | same |
| [`5.26/cff_functions.json`](5.26/cff_functions.json) | `{address: {name, max_preds, states, blocks, func_size, disp_blocks}}` | catalogue of flattened functions (state count, dispatcher blocks) | [5.26-to-6.26 §4](../docs/versions/5.26-to-6.26.md#4-cff-control-flow-flattening-obfuscation) |
