# Appdome iOS runtime (libloader) — reverse-engineering notes

Static reverse engineering of `libloader`, the arm64 dylib that Appdome injects into protected iOS
apps, across versions **5.26 → 6.26 → 6.27**. The repository documents how the runtime boots, how its
obfuscation layers work and how to remove them, every detection mechanism found in three 6.26 / 6.27
builds with addresses and event IDs, the encrypted per-app configuration that drives them, and the
feature modules built on top (encrypted storage, Mobile Bot Defense, event scoring). Claims are backed
by addresses, emulation or decryption of the shipped data; inferences are marked as hypotheses.

## Key findings

- **All string layers share one key.** Inline strings, selectors and CFStrings are AES-256-CTR keyed
  by the first 32 code bytes of the last `__mod_init_func` entry, so a breakpoint on that function
  corrupts every string ([crypto-keys §1](docs/features/crypto-keys-6.27.md#1-string-selector-and-cfstring-encryption-aes-256-ctr)).
- **Configuration is fused, encrypted and code-bound.** Detection lists, thresholds, reactions and
  integrity references live in `0x10FF1CE1` containers; key type 8 is an MD5 over the main
  executable's and libloader's code, so patching either makes the config undecryptable
  ([fused-config](docs/features/fused-config.md)).
- **Reactions are local and descriptor-driven** in 6.26.10882 / 6.27. The kill path is
  `syslog("mka")` + `exit(-1)` through a hardened wrapper, suppressed only on an Apple-internal
  "trusted environment" ([events-6.27 §3](docs/architecture/events-6.27.md#3-reactions)).
- **The app cannot run without libloader.** Its imports are redirected into libloader exports and its
  GOT is patched at init from fused binding files ([app-side §2](docs/architecture/app-side.md#2-import-redirection)).
- **Detection coverage depends on the app's profile, not the version.** 8ballpool 6.27.1 lacks the
  Frida, active anti-debug, post-fuse integrity and network modules that oxide 6.27.12320 and Marriott
  6.26.10882 have ([detection matrix §7](docs/detections/detection-matrix.md#7-presence-summary)).
- **Integrity references are plain hashes.** `AntampAppTextHash`, the load-command sets and
  `selrefs_checksums` are reproduced exactly; FairPlay-decrypted builds pass them
  ([integrity §1](docs/detections/integrity-6.27.md#1-main-executable-checks-component-10-anti-tamper)).
- **CFF can be removed at binary level with verification.** The unflattener rewrites 1 383 / 3 505 /
  4 203 functions (6.26.10882 / 6.27.1 / 6.27.12320), each checked against the original by
  differential emulation ([cff](docs/obfuscation/cff.md)).

## Versions at a glance

| | 5.26 | 6.26 | 6.27 |
|---|---|---|---|
| Builds analysed | 9654.71427 | 1.75068, 10882.75861, 11471.78009 | 1.80302, 12320.80479 |
| Sample apps (bundle ID, app version) | Oxide `com.catsbit.oxidesurvivalisland`, version unknown | 10882: Marriott Bonvoy `com.marriott.iphoneprod` 10.116.0 (2599) | 1.80302: 8 Ball Pool `com.miniclip.8ballpoolmult` 56.36.1 (5385) · 12320: Oxide `com.catsbit.oxidesurvivalisland` 1.22.1239 (1239) |
| Language | ObjC / C++ | + Swift (14 `libswift*` deps) | no Swift |
| Crypto library | CommonCrypto / Security | Security (`SecTrust`, `SecKey`) | OpenSSL 3.5, statically linked (ML-KEM groups) |
| Import names | AES-256-CBC blob | XOR-32 table in `__ASSETS` | same XOR-32 scheme, same key |
| Inline strings | custom AES (emulated) | AES-256-CTR, key = `InitFunc_2` code | AES-256-CTR, key = `InitFunc_1` code |
| Fused config | rulebase (RSA / KDF chain) | `0x10FF1CE1`, AES-256-CTR, scrambled BSON | same |
| `__DATA` pool | — | — | XOR-32, key bound to `InitFunc_1` code |
| CFF functions | ~1 000 | ~820 (1 384 after splitting merged ranges) | ~3 500 (6.27.1) / ~4 200 (6.27.12320) |
| Import-redirection trampolines | main import path | 65 535 (Marriott main executable uses 4 307) | 6.27.1: none · 6.27.12320: 65 535 (oxide uses 5) |
| Event IDs | `<32 hex>` | `<32 hex>_<32 hex>` | truncated `<16 hex>_<15 hex>` |
| Reactions | server-side (Threat Scope) | local descriptors; proxy / SSL / pinning modules | local descriptors; no network-protection modules |

Per-version documents and the corrections to older notes: [docs/versions](docs/versions/README.md).
Sample hashes: [samples.md](samples.md).

## Repository map

```
├── README.md            this page
├── samples.md           sample registry (LIBLOADER_VERSION, size, SHA-256, bundle ID, app version)
├── CHANGELOG.md         research history
├── docs/
│   ├── glossary.md      terminology used throughout
│   ├── versions/        per-version maps and deltas; corrections to legacy notes
│   ├── obfuscation/     layer matrix, imports, strings, CFF unflattening, results
│   ├── architecture/    boot and init phases, events, network, app-side changes, ObjC surface
│   ├── detections/      detection matrix; jailbreak, anti-debug, anti-hook / Frida, integrity, environment
│   └── features/        fused config, keys, EFS / EUD, Mobile Bot Defense, scheduling, Unity, KDF
├── tools/
│   ├── appdome/         adtool: deobfuscation and decoding CLI for 6.2x
│   └── legacy/          5.26 / 6.26 scripts
└── data/                decoded outputs per build (see data/README.md)
```

Each `docs/` folder has a `README.md` index. Data files and their schemas: [data/README.md](data/README.md).

## Reading order

1. [docs/versions/6.27.md](docs/versions/6.27.md) — what libloader 6.27 is, its boot sequence and obfuscation layers.
2. [docs/architecture/boot-and-modules-6.27.md](docs/architecture/boot-and-modules-6.27.md) — init phases, components, fusion blocks.
3. [docs/features/fused-config.md](docs/features/fused-config.md) and [crypto-keys-6.27.md](docs/features/crypto-keys-6.27.md) — configuration and keys.
4. [docs/architecture/events-6.27.md](docs/architecture/events-6.27.md) — from detection to reaction.
5. [docs/detections/detection-matrix.md](docs/detections/detection-matrix.md) — every check, then the detail pages it links.
6. [docs/obfuscation/cff.md](docs/obfuscation/cff.md) — how the CFF-free binaries were produced.

Unfamiliar terms: [docs/glossary.md](docs/glossary.md).

## Tools

The 6.2x tooling is a single command-line program, `python3 -m adtool <command>`, with commands
`info`, `imports`, `pool`, `strings`, `selectors`, `config`, `efs`, `eud`, `unity-metadata`,
`integrity`, `mbd`, `events` and `deflat`. Installation, inputs and outputs:
[tools/appdome/README.md](tools/appdome/README.md). Inputs must be FairPlay-decrypted, thin arm64
binaries. `tools/legacy/` keeps the 5.26 / 6.26 scripts.

## Scope and limitations

- **Samples.** Three 6.26 / 6.27 builds from three App Store apps, plus older 5.26 / 6.26 builds
  ([samples.md](samples.md)). Behaviour that depends on an app's protection profile is reported per
  app; other apps may enable features not seen here.
- **Method.** Static analysis (IDA / Hex-Rays on CFF-free builds), Unicorn emulation of individual
  functions, and decryption of the shipped configuration. Nothing has been confirmed on a device yet.
- **Legacy documents** (5.26, 6.26.11471, 6.26.1) predate the current tooling and contain claims that
  newer analysis corrects; each carries a version note and the corrections are collected in
  [docs/versions](docs/versions/README.md#corrections-to-legacy-notes).
- **Open questions** are listed at the end of each document.

## Legal and ethics

This is independent security research for interoperability, security assessment, defensive
engineering and education. No protected application binaries or decrypted app content are distributed. Values extracted from
the samples (MBD secrets and RSA public keys, application identifiers, provisioning and team IDs, app
backend hosts, deobfuscation constants and the config, static, EFS and Unity keys) are published as
found in the shipped binaries and configs so that the results can be reproduced. Use the material only on software you are
authorised to analyse.
