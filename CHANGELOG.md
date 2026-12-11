# Research changelog

Newest first. Script names in older entries refer to the tool layout of the time; the current tools
are the `adtool` commands described in [tools/appdome/README.md](tools/appdome/README.md).

## 2026-12 — CFF unflattener v3 (final)

* **CFF v3** ([cff §v3](docs/obfuscation/cff.md#v3--final)): dataflow fixes `JTMOV`, `OPTBR`, `DEADROOT`,
  `SSLOT`/`VMEM`, `BITSET`, `VSPLIT`, `VTRANS`; patcher fixes `MULTIC`, `CLOSED`, `MULTI_MAX` 16, `ROOM1`,
  `REDISP`, `SEEDV`; dispatcher detection `XVOTE` (switches `CFF3_NO<NAME>=1`).
* Patched and verified: 8ballpool **4 559 functions / 63 854 transitions** (v2: 3 483 / 54 246), oxide
  **5 017 / 82 806** (4 203 / 73 645), Marriott **2 165 / 38 416** (v2.1: 1 383 / 24 078). Real
  unresolved sites 180 / 258 / 1 566 (was 515 / 1 285 / 4 008). Difftest 100 % after excluding 7 / 6 / 2
  functions; string and selector decryptors byte-identical on all three patched binaries.

## Unified toolkit (`adtool`)

* All stand-alone scripts in `tools/appdome/` are replaced by one package, `python3 -m adtool <command>`
  (`info`, `imports`, `pool`, `strings`, `selectors`, `thunks`, `config`, `events`, `integrity`,
  `unity-metadata`, `efs`, `eud`, `mbd`, `deflat`); the CFF engine lives in `tools/appdome/adtool/cff/`.
  Script names mentioned in older entries below map to commands as listed in
  [tools/appdome/README.md](tools/appdome/README.md).
* Verified against the reference outputs of all three samples: imports, pool, string sweeps, call-site
  strings, CFStrings, trampolines, config files, event descriptors and integrity fields match 100 %.
* Call-site extraction now backtracks through the basic block (recovers 5 strings on 8ballpool, now
  1 088/1 088); the 6.26 trampoline resolver is decoded by trial decryption.
* Built-in constants are shipped (EFS/EUD `K5`, static key types 2/4/6/7, 6.26.11471 KDF seed); all
  previously redacted values are published.

## 2026-12 — Documentation restructure

* README rewritten as a landing page; index page per `docs/` folder; [glossary](docs/glossary.md);
  [versions index](docs/versions/README.md) with legacy labels and a single table of corrections to
  legacy notes; [data/README.md](data/README.md) with the schema of every data file.
* Mermaid diagrams for the boot sequence, component architecture, event pipeline, key manager, string /
  import / pool decryption, fused config and EFS parsing, MBD header construction, CFF unflattening,
  scheduling, RootHide decision logic, import redirection and the per-version obfuscation stack.
* Terminology unified (fused config, event family / sub-ID, hub topic, dispatcher, trampoline);
  addresses written `0x…` with upper-case hex digits; references to individual scripts replaced by
  `adtool` commands.
* Removed from the documentation: per-app config key prefixes, the 6.26.11471 KDF seed, the 8ballpool
  embedded UUIDs and Unity key prefix, references to private bypass tooling, ready-to-use hook snippets
  (the 5.26 gate functions are kept as a control-point table) and local file-system paths.
* Legacy pages (5.26, 6.26.11471, 6.26.1) carry a uniform legacy banner and neutral titles.

## 2026-12 — MBD, EFS / EUD, modules & scheduling, CFF v2.1

* **Mobile Bot Defense** ([mobilebot-defense](docs/features/mobilebot-defense.md)): oxide 6.27.12320 vs
  Marriott 6.26. Headers are **RSA-encrypted** (PKCS#1 v1.5, 214-byte chunks), not signed; a SHA-256
  "signed message" uses a clean or a bad secret, and a flagged device switches to `signing_key_bad`, so
  the header names never change. 14 built-in generators mapped to their 6.26 names (NONCE, TIMESTAMP,
  THREATSCORE, APPID, MBDSALT, …); heartbeat `e844b79d` delivered to the host app; WAF `d5834eba`, rate
  limit `47e4b4e9`; MBD task guard `792e…_d1ef82bca3adf1b`. `mbd_headers.py` / `mbd_verify.py`
  (`--selftest`). Per-app secrets, application UUID, RSA keys and the Marriott gateway host are published as found in the shipped binaries and configs.
* **Network-hook engine** documented ([network §5–6](docs/architecture/network-6.27.md#5-network-hook-engine-oxide-62712320-marriott-626)):
  oxide hooks 19 `NSURLSession` constructors, `NSURLConnection`, `WKWebView`, `UIWebView`,
  `SFSafariViewController`, `NSURLProtocol`, `SFAuthenticationSession`; rulebase and handler dispatcher;
  no pinning / proxy / SSL inspection in 6.27. 6.26 vs 6.27 comparison table. The Marriott gateway host
  is no longer named in the docs.
* **EFS and encrypted NSUserDefaults** ([encrypted-storage](docs/features/encrypted-storage.md)): file format
  (`0xB16B00B5`, TLVs, AES-256-CTR with LE128 counter, no MAC), rulebase (oxide protects 5 bundle
  plists; Marriott protects everything except 127 exceptions), key types 0 / 5 / 3 / 1, the no-salt
  variant, migration, EUD shadow store `EN2UH9DZF3.plist`; `718c00ca` cannot fire in the shipped configs.
  `efs_decrypt.py` (libloader constants for type 5 / static types are not shipped).
* **Modules and scheduling** ([modules-and-scheduling](docs/features/modules-and-scheduling.md)): LAZIZ
  (main-executable scrambling), EVENTS_SCORE (aggregate / state / `THREATSCORE`; all weights 0 →
  score always 0; reporting only), security-check trigger tables with recurrence / delay values for all
  three apps (`data/trigger_tables.json`), module inventory. `events_score.py`.
  [events-6.27](docs/architecture/events-6.27.md) updated with the EVENTS_SCORE outputs.
* **CFF v2.1** ([cff](docs/obfuscation/cff.md#v21--fixes-found-on-marriott-62610882)): four fixes
  (`CFF_NOHEADMOV`, `CFF_NOX30`, `CFF_NOISLAND`, `CFF_NOGUARD`). Marriott 6.26.10882: **1 383 functions /
  24 078 transitions**, all verified (v1 was 604 / 5 169; 1 exclusion, `0x39A6E8`, hardware timer);
  8ballpool 3 505 / 55 067. `cff.py` / `dflow.py` in `tools/appdome/` replaced by v2.1 (superseded by v3).
* `at`-bit map, decryptor corrections, Marriott root-check map, framework skip and Info.plist
  check verified in [integrity](docs/detections/integrity-6.27.md) / [jailbreak](docs/detections/jailbreak-6.27.md);
  `dp` / `li` details and EFS `bs` bits added to [boot & modules](docs/architecture/boot-and-modules-6.27.md#3-config-and-state).
* Detection matrix: N8 refined, N10 (MBD header injection / task guard) added, P1 / P2 conditions.

## 2026-12 — 6.27 detection map, fused config, app side

Static + emulation analysis of all three builds (6.26.10882 Marriott, 6.27.1 8ballpool,
6.27.12320 oxide) and of the three App Store IPAs.

* **Detection catalogue**: [detection matrix](docs/detections/detection-matrix.md) — every mechanism
  × 3 builds with addresses, event IDs, config inputs and per-app reactions from the decoded
  descriptors; detail pages for [jailbreak](docs/detections/jailbreak-6.27.md),
  [anti-debug](docs/detections/anti-debug-6.27.md), [anti-hook / Frida](docs/detections/anti-hook-frida-6.27.md),
  [integrity](docs/detections/integrity-6.27.md), [environment](docs/detections/environment-6.27.md).
  New in 6.27: HW debug-register watchdog, Dopamine `jbserver` XPC probe, RootHide reboot heuristic
  (rule 90 s / 30 s / 3 files, emulated), JB history, signature / provisioning checks, exit survival;
  oxide-only anti-dump, Corellium timer, PlayCover, time manipulation, fingerprint manipulation.
* **Fused configuration decoded** for all three apps ([fused-config](docs/features/fused-config.md)):
  `0x10FF1CE1` container, AES-256-CTR, scrambled BSON with `SHA256(name‖salt)` names; key type 1 =
  `SHA256(bundleId+"whitelist")`, type 8 = `MD5(R(main)‖R(libloader)‖½R(libloader))` doubled. Real JB
  path lists, bypass lists, RootHide thresholds, whitelists and reaction descriptors documented.
* **Architecture**: [boot & modules](docs/architecture/boot-and-modules-6.27.md) (init-phase registry,
  fusion blocks, `__adsectests` = oxide test registry), [events](docs/architecture/events-6.27.md)
  (pipeline, truncated IDs, `ad_kill_app` = `syslog("mka")` + `exit(-1)`, trusted-environment gate),
  [network](docs/architecture/network-6.27.md) (OpenSSL analytics transport; 6.26 proxy / SSL /
  pinning / MBD), [ObjC surface](docs/architecture/objc-surface-6.27.md), [app side](docs/architecture/app-side.md).
* **Crypto**: all string layers are AES-256-CTR keyed by the last init function's code; static
  decryptor `decrypt_627.py`; image fingerprint `0x309B90` ([crypto-keys](docs/features/crypto-keys-6.27.md)).
* **Integrity references reproduced** (`keyhash.py`): `AntampAppTextHash` = base64(MD5(`__TEXT` of
  the main exe)), load-command sets = base64(MD5(path)), `selrefs_checksums` = SHA-256 of
  type-8-encrypted selector chunks (real check `0x3654E0`). All pass on decrypted builds.
* **Unity**: oxide IL2CPP metadata decrypted (type-21 key, AES-CTR + raw deflate, `mmap` hook)
  ([unity-metadata-6.27](docs/features/unity-metadata-6.27.md)); old page renamed `unity-metadata-v5.26.md`.
* **CFF v2** (dataflow): 8ballpool 3 483 functions / 54 246 transitions, oxide 4 203 / 73 645, 100 %
  verified; unhandled sites −90 % ([cff](docs/obfuscation/cff.md)). Marriott still v1 (604 / 5 169) at the time; superseded by v2.1 (1 383 / 24 078).
* New [6.26.10882 full map](docs/versions/6.26.md) (24 cleartext test names).
* Data: `data/detection_matrix.tsv`, `data/events_all.txt`, per build `event_map.tsv`,
  `events_summary.json`, filtered `detection_summary.json`, 8ballpool `config_keys.json`.
* Tools added to `tools/appdome/`: `rulebase_decode.py`, `k8.py`, `config_names.json`,
  `decrypt_627.py`, `decrypt_oxide_metadata.py`, `keyhash.py`, `dflow.py`, `splitfuncs.py`, `mknull.py`;
  `cff.py`, `adlib.py`, `deflat_all.py`, `difftest.py`, `pipeline.py` updated to v2.
* **Corrections**: the 65 535 "dead" thunks are import-redirection exports for the main executable
  (GOT patched at init); `0x309B90` is a fingerprint hash, not a bounds check; key type 1 is not a
  plist secret; `62fb2dfe` = HookFrameworkError, `92da239b` = SslNonSslConnection, `718c00ca` =
  EncryptedFileAccessed, `35b9a1e3`/`9a8494db` = EUD events; `ac8a6119` = location permission;
  `ptrace`/`sysctl` present in all versions; the selrefs check is `0x3654E0`, not `0x3635F8`.
* **Verification pass** (final IDBs + all 115 shipped config files): the key manager SHA-256s only types 1/16
  (no common SHA-256 epilogue; types 2/4/6/7/8/21 are returned raw); the init registry lives in
  `__objc_varlist` (8ballpool) / `__objc_ctorrefs` (oxide, Marriott), not `__objc_typelist`;
  `__ad_fuse_const` is 0x25 bytes (0x28 was the gap to the next section) and its +0x21..+0x24 bytes
  are read by the JB-bypass file/module/RWX checks and the root-check setup, not by JB history; both
  `dbf40d1c…_d99970598856f4e` (chunk-count mismatch, `0x3682AC`) and `…_9f9a8201518ea97` (chunk-hash
  mismatch, `0x368614`) are raised from `0x3654E0`; `0x3635F8` (`__objc_methdefs`) and `0x368A94`
  (`__secstring`) are in-place decryptors, not checks, and no-ops in all three apps; `at` bit map traced
  in all builds; Marriott 6.26 root check = one event with `reasonData`; frameworks absent from the
  bundle are silently skipped; Info.plist check compares the full fused plist (`keyhash2.py` added).

## 2026-12 — 6.27 + repository restructure

* New samples: `6.26.10882.75861`, `6.27.1.80302`, `6.27.12320.80479` ([samples.md](samples.md)).
* [docs/versions/6.27.md](docs/versions/6.27.md): boot via ObjC `+load` → `pthread_once` → `__DATA`
  pool decryption; OpenSSL 3.5 statically linked; Swift runtime dropped; new XPC / mach
  imports; truncated event IDs; `__ad_fuse_const`, `__adsectests`.
* New obfuscation findings:
  * `__DATA` string pool, XOR-32 keyed with `InitFunc_1` code bytes (integrity bound);
  * per-callsite AES-256-CBC import thunks (5.26 mechanism) still present in 6.26 / 6.27.12320,
    but almost entirely unreferenced (4.7–5.8 MB of dead code);
  * bind-table symbol names replaced with random same-length strings;
  * log format strings zeroed in release builds.
* New tooling `tools/appdome/` (pipeline): automatic import-key recovery, pool finder,
  emulation-based string/selector decryption with libc/libc++ models, thunk-table decoder,
  **binary-level CFF unflattener with differential-emulation verification**, IDA apply script.
* CFF results: 6.27.1 — 3 208 functions / 43 432 transitions rewritten, all verified;
  6.27.12320 — 3 746 functions / 58 185 transitions; 6.26.10882 — 604 functions / 5 169 transitions (v1; now 1 383 / 24 078 with v2.1).
* Corrections: `ptrace`/`sysctl` are present in 6.26 / 6.27 import tables; the XOR key index
  is absolute in 6.26.10882 / 6.27.
* Restructure: `docs/{versions,obfuscation,architecture,detections,features}`,
  `tools/{appdome,legacy}`, `data/<major>/<build>/`; file names carry the version they
  describe; [samples.md](samples.md) registry; all internal links updated.

## Earlier (before restructure)

* 6.26 (11471.78009): JB detection map, KDF chain (seed→RSA→scramble→SHA→AES), MD5/SHA1 +
  AES-CTR string decryptor, rulebase decryptor, security function map, XOR-32 imports
  (488 names), 5.26→6.26 diff.
* 5.26 (9654.71427): full RE of import encryption (AES-256-CBC), 588 strings, anti-debug,
  dyld checks, Secure Enclave attestation, network, events / Threat Scope, killswitch,
  Unity / EFS metadata encryption, Hex-Rays CFF deflattener (89%).
