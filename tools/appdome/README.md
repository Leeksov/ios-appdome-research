# `tools/appdome` — adtool

`adtool` decrypts what Appdome's `libloader` protects. It covers builds 6.26.10882, 6.27.1 and
6.27.12320 (arm64): imports, strings, selectors, CFStrings, the `__DATA` string pool,
import-redirection thunks, the fused configuration, integrity references, event descriptors,
EFS / EUD data at rest, the hidden Unity metadata and Mobile Bot Defense headers. It also runs the
CFF removal pipeline. Everything is static: no device and no emulation are needed, except for
`deflat`, which uses Unicorn for its differential test.

Inputs must be **FairPlay-decrypted, thin arm64** binaries. Fat files are accepted and their arm64
slice is used. Build-level libloader constants (EFS keys) are built in; app data and app secrets are
not shipped.

## Install

```sh
cd tools/appdome
python3 -m pip install -r requirements.txt   # core needs only `cryptography`; lief/capstone/unicorn are for `deflat`
python3 -m adtool --help
```

Python 3.9 or newer. Run from `tools/appdome`, or set `PYTHONPATH=tools/appdome`.

## Commands

| Command | Input | Output | Notes |
|---|---|---|---|
| `info <libloader> [--deep]` | libloader | JSON: version / build, segments, sections, init funcs, key-material locations (string key, `__ASSETS`, name-salt candidates, fusion blocks `at`/`bs`/`dp`/`li`, `__ad_fuse_const`); `--deep` adds the string section and the pool descriptor | |
| `imports <libloader> [--json]` | libloader | `idx name` lines | XOR-32 key recovered from known plaintext |
| `pool <libloader> -o pool.bin` / `--strings` | libloader | decrypted pool (raw), or `{va: string}` | 6.27 only; exit status 1 if the build has none |
| `strings <libloader> [--mode …] [--va HEX…] [--outdir DIR]` | libloader | sweep `{va: str}`, call-site decryptors (calls + strings), CFStrings, code-bound canary | `--outdir` writes `sweep.json`, `cfstrings.json`, `code_bound.json`, `calls_<va>.json`, `strings_<va>.json` |
| `selectors <libloader>` | libloader | `{va: selector}` from the selector decryptors | |
| `thunks <libloader>` | libloader | `{thunk va: [id, name]}` + resolver, blob, key, IV, table | 6.26 and 6.27.12320; exit status 1 if the build has none (6.27.1) |
| `config <App.app>` (= `config decode`) | app (+ `--libloader`) | `-o DIR`: one `<file>.json` per config file + `index.json` | key types 1 and 8 derived, static types built in (`--consts` overrides); salt auto-detected |
| `config hash <name…> --salt S \| --libloader L` | | `{name: hashed element name}` | |
| `config file <file> --key HEX \| --bundle-id ID` | one container | decoded JSON | |
| `config keys <App.app>` | app | type-1 and type-8 keys | |
| `events <App.app>` (= `events map`) | app | event id → family, externalID, code, reason, reaction (`eqsan`), score; plus the descriptor summary | ids whose name is not in the dictionary stay `#<hash>` |
| `events score <App.app> --report ID… [--at S]` | app | EVENTS_SCORE parameters, aggregate, state JSON, `THREATSCORE` header value | model of oxide `0x570CA0` / Marriott `0x4BCC3C` |
| `integrity <App.app>` | app | text hash, rpath, dylibs, frameworks, selrefs, post-fuse Info.plist: PASS / FAIL / n/a, plus `at` gating | exit status 3 if a check fails |
| `unity-metadata <App.app> -o global-metadata.dat` | app | decrypted IL2CPP metadata, magic restored (`--keep-magic` keeps it) | key and path from the config, or `--key-b64` + `--hidden` |
| `efs info\|decrypt <file>`, `efs scan <dir>` | EFS file | header / plaintext / list of Appdome containers | type 0 needs `--bundle-id` + `--uuid`, type 5 `--bundle-id` |
| `eud <blob> --bundle-id ID [--uuid U] [--type 0\|5]` | `Library/EN2UH9DZF3.plist` or an `EUD$`/`EUD2$` value | plist as JSON (`--raw` for bytes) | |
| `mbd build [--app A \| --cfg F]`, `mbd verify headers.json --priv K`, `mbd selftest` | decoded `mobileBotConfig` (or a synthetic one) | headers + plaintext / verification report | 6.27.12320 field names |
| `deflat <libloader> <outdir> (--funcs F \| --idalib-python PY) [--no-cff]` | libloader | imports, pool, strings, `<name>.deflat` (CFF removed), `ida_cfg.json`, `ida_apply.py` | needs lief, capstone, unicorn |

Every command has `--help`. JSON goes to stdout unless `-o` is given, and progress goes to stderr.
JSON output is deterministic: key order follows the input, the text is UTF-8, and no timestamps are
added. Errors print `adtool: error: …` and exit with status 2.

Options shared by the app-level commands (`config`, `events`, `integrity`, `unity-metadata`,
`mbd --app`): `--libloader` (default `<App>.app/Frameworks/libloader.framework/libloader`),
`--decoded DIR` (reuse a `config -o DIR` output instead of decoding again), `--consts FILE`, `--salt`.

### Libloader constants (`--consts` / `EFS_CONSTS`)

The EFS / EUD constants are built in: `K0`, `K5` and the no-salt type-5 term `S5`, which are identical
in 6.26.10882 and 6.27.12320, and the static key types 2/4/6/7 of 6.27.12320. They were extracted by
emulating `ad_get_key_by_type` (oxide `0x3B71DC`). Static keys differ between builds, so for another
build pass a JSON file whose entries replace the built-in ones:

```json
{"K5": "<64 hex>", "S5": "<32 characters>", "static": {"2": "<64 hex>", "4": "<64 hex>", "6": "<64 hex>", "7": "<64 hex>"}}
```

A supplied `K5` is checked against the prefix and suffix shared by the known builds. Type 3 (external
app secret) cannot be derived offline; pass the key with `--key`.

## Examples

```sh
L=Payload/OXIDE.app/Frameworks/libloader.framework/libloader     # or a separate libloader file
python3 -m adtool info $L --deep
python3 -m adtool imports $L > imports.txt
python3 -m adtool strings $L --outdir out/strings
python3 -m adtool config Payload/OXIDE.app --libloader $L -o out/config
python3 -m adtool config hash rootcheck_ios_jailbreak_paths --libloader $L          # or --salt <salt>
python3 -m adtool integrity Payload/OXIDE.app --decoded out/config -o out/integrity.json
python3 -m adtool events Payload/OXIDE.app --decoded out/config --map-only -o out/events.json
python3 -m adtool events score Payload/OXIDE.app --decoded out/config --report 68e8d8774d68dcb4 --at 30
python3 -m adtool unity-metadata Payload/OXIDE.app --decoded out/config -o out/global-metadata.dat
python3 -m adtool efs decrypt Documents/file --bundle-id com.example.app --uuid Library/if9rflTffx -o file.plain
python3 -m adtool eud Library/EN2UH9DZF3.plist --bundle-id com.example.app --uuid <UUID>
python3 -m adtool mbd build --app Payload/OXIDE.app --decoded out/config --plain
python3 -m adtool deflat $L out/oxide --funcs funcs.json
```

## Which input feeds which command

```mermaid
flowchart LR
  LIB[libloader] --> info & imports & pool & strings & selectors & thunks & deflat
  APP[App.app: Info.plist, main executable, j1O1pP4cpnaLPxs2xoSf/] --> config
  LIB --> config
  config -->|decoded config| events & integrity & unity & mbd
  APP --> integrity
  APP -->|Data/hidden file| unity[unity-metadata]
  CONSTS[constants JSON, optional override] -.->|static key types| config
  CONSTS -.->|K5 / S5 / static| efs & eud
  SANDBOX[sandbox: EFS files, Library/if9rflTffx, EN2UH9DZF3.plist] --> efs & eud
  FUNCS[function list or IDA idalib] --> deflat
  deflat --> IDA[ida_cfg.json + ida_apply.py]
```

## Algorithms (summary)

* **Imports:** `name[j] = blob[off+j] ^ key[(off+j) & 31]` over `__ASSETS` (`u32 offsets[N]` + blob).
  The key is the same in all three builds.
* **Strings / selectors / CFStrings:** AES-256-CTR. The key is the first 32 code bytes of the last
  `__mod_init_func` entry, and the keystream depends only on the address,
  `AES_K(LE128(va >> 4))[va & 15]`. That is why the whole ciphertext section decrypts in one pass.
  Call sites are `adrp/add x1` (or `adr x1`) + `mov w2, #mode` + `bl decryptor`, searched back to the
  previous branch. Mode ≠ 0 uses the code-bound key
  `SHA1(__text)[0:20] ‖ LE64(fp) ‖ SHA1(__text)[8:12]` (canary strings in `__objc_varinfo`).
* **Pool (6.27):** `key[i] = InitFunc[i] ^ desc.tbl[32+i]`, XOR-32 over `__DATA + desc.offset`. The
  descriptor is located by brute force.
* **Thunks:** 1 MiB AES-256-CBC name blob and a u32 offset table. The resolver's constants are
  identified by trial decryption, which handles the flattened 6.26 resolver too.
* **Config:** `0x10FF1CE1` containers, AES-256-CTR with a little-endian counter. Type 1 =
  `SHA256(bundleId ‖ "whitelist")`, type 8 = `M ‖ M` with
  `M = MD5(R(main) ‖ R(libloader) ‖ R(libloader)[:½])`. The body is BSON with scrambled tags and names
  `SHA256(name ‖ salt)`. The salt is a plain 32-letter string in libloader, auto-detected. Names
  come from `adtool/data/config_names.json` (about 760 names) and `adtool/data/aliases.json`
  (6.26 names ↔ per-build random 6.27 names). More come from `--dict` and `--names-from-libloader`.
* **EFS / EUD / Unity / MBD / integrity:** see the module docstrings and
  [encrypted-storage](../../docs/features/encrypted-storage.md),
  [unity-metadata-6.27](../../docs/features/unity-metadata-6.27.md),
  [mobilebot-defense](../../docs/features/mobilebot-defense.md),
  [integrity-6.27](../../docs/detections/integrity-6.27.md),
  [fused-config](../../docs/features/fused-config.md), [crypto-keys](../../docs/features/crypto-keys-6.27.md).

## `deflat` and the CFF engine

`deflat` runs the static steps of this package (imports, pool, strings). It then runs the CFF engine
in [`adtool/cff/`](adtool/cff/) as subprocesses:

| File | Purpose |
|---|---|
| `cff.py`, `dflow.py` | unflattener v3 and its value-set dataflow ([cff](../../docs/obfuscation/cff.md)); `CFF_NOFLOW=1` = v1 behaviour |
| `splitfuncs.py` | splits IDA ranges that contain several functions (`AD_SPLIT=0` disables) |
| `deflat_all.py` | unflattens every function and writes the patched Mach-O + `__CFF` trampoline segment |
| `difftest.py`, `mknull.py`, `dtrace.py` | differential emulation against a baseline (original + empty `__CFF`) and tracing |
| `adlib.py` | LIEF / capstone / Unicorn helpers, no-return import detection (`AD_IMPORTS`) |
| `ida_apply.py`, `hl_funcs.py`, `hl_build.py` | apply results to IDA (GUI or idalib), build the function list, headless build + decompile |

The loop repeats up to `--max-rounds` times. Functions that fail the differential test are excluded
and stay flattened. To apply the results, open `<name>.deflat` in IDA, wait for auto-analysis, then
run `CONFIG="/abs/out/<name>/ida_cfg.json"; exec(open("/abs/out/<name>/ida_apply.py").read())`.

Engine environment variables: `AD_IMPORTS`, `AD_SPLIT`, `AD_NULL_CAVE`, `CFF_NOFLOW`, `CFF_SEED`.
Each fix can be disabled with `=1`. v2.1: `CFF_NOHEADMOV`, `CFF_NOX30`, `CFF_NOISLAND`, `CFF_NOGUARD`.
v3 (dataflow): `CFF3_NOJTMOV`, `CFF3_NOOPTBR`, `CFF3_NODEADROOT`, `CFF3_NOSSLOT`, `CFF3_NOVMEM`,
`CFF3_NOBITSET`, `CFF3_NOVSPLIT`, `CFF3_NOVTRANS`; v3 (patcher): `CFF3_NOMULTIC`, `CFF3_NOCLOSED`,
`CFF3_NOROOM1`, `CFF3_NOREDISP`, `CFF3_NOSEEDV`, `CFF3_NOXVOTE`. `dtrace.py` takes `CAVE=<va>` (the `__CFF`
segment base: 8ballpool `0x6D0000`, oxide `0xF84000`, Marriott `0xDA8000`).
difftest: `AD_NSEEDS`, `AD_SEED0`, `AD_POOL_VA`, `AD_POOL_BIN`, `AD_DIFFTEST_OUT`.

## Tests

```sh
python3 -m pytest tests                                  # unit tests, synthetic fixtures only
AD_SAMPLES=samples.json python3 -m pytest --samples tests       # + real samples
```

The unit tests build small Mach-O images, containers, BSON documents and EFS files in memory. They
check AES against the FIPS-197 vector and recompute integrity references independently of the code
under test. The `--samples` run reads a manifest: one entry per sample with `libloader`, `app`
and optional reference outputs (`imports`, `pool`, `sweep`, `callsites`, `cfstrings`, `thunks`,
`config`, `events`, `integrity`, `integrity2`, `unity_key`, `unity_sha256`, `efs`, `eud`). The
format is documented in [`tests/test_samples.py`](tests/test_samples.py). At the end the run prints
a match-rate table.

## Limitations

* Only arm64 6.26.10882 / 6.27.1 / 6.27.12320 were verified. Other 6.2x builds should work wherever
  the layouts match. 5.26 is not supported; see `../legacy/`.
* Event ids and config names that are not in the dictionary stay `#<hash>`. They are not stored in
  plain text in libloader, so no static source resolves them.
* EFS type 3 (external secret) cannot be decrypted offline. The built-in static types 2/4/6/7 are
  the 6.27.12320 values; other builds need `--consts`.
* `mbd` knows the 6.27.12320 field names. Marriott's 6.26 `mobileBotConfig` uses another schema and
  produces no headers.
* `integrity` models the device paths of bundle images. Frameworks that a reference lists but the
  bundle lacks are reported as skipped, as the client skips them. `__DATA,__secstring` /
  `__objc_methdefs` of the main executable are only reported as present or absent; none of the
  samples has them.
* The code-bound canary (`strings --mode code-bound`) is decoded for 6.27 only. 6.26 has
  `__objc_varinfo` but no `__ad_fuse_const`, and its fingerprint is not modelled.
* The RSA signature and the 64-hex digest at the end of every config file are not verified.

## Migration from the old scripts

| Old script | Now |
|---|---|
| `imports_auto.py` | `imports` |
| `datapool_auto.py` | `pool` |
| `decrypt_627.py`, `find_strdec.py`, `strcalls_auto.py`, `emu_strings.py` | `strings`, `selectors`, `pool` (static; matches the emulation output 100 %) |
| `thunks_auto.py` | `thunks` |
| `rulebase_decode.py`, `k8.py`, `config_names.json` | `config` (`adtool/data/config_names.json`) |
| `keyhash.py`, `keyhash2.py` | `integrity` |
| `events_score.py` | `events score` (`events` / `events map` for the id map) |
| `decrypt_oxide_metadata.py` | `unity-metadata` |
| `efs_decrypt.py` | `efs`, `eud` |
| `mbd_headers.py`, `mbd_verify.py` | `mbd build`, `mbd verify`, `mbd selftest` |
| `pipeline.py` | `deflat` |
| `cff.py`, `dflow.py`, `splitfuncs.py`, `deflat_all.py`, `difftest.py`, `mknull.py`, `dtrace.py`, `adlib.py`, `ida_apply.py`, `hl_funcs.py`, `hl_build.py` | moved unchanged to `adtool/cff/` |

## Related

* [`../legacy/`](../legacy/): 5.26 and 6.26.11471 tools (IDA scripts, Unicorn string and pool
  decryptors, the Hex-Rays `cff_deflat.py`, which must not be used on 6.27, and the historical
  6.26.11471 rulebase KDF, which now takes `--seed`).
