# Versions

One page per analysed build or delta. **Current** pages describe 6.26.10882 and 6.27, analysed with
the CFF-free builds and the decoded fused config. **Legacy** pages describe older builds with older
methods; they are kept for history and are superseded where they conflict with a current page.

| Build(s) | Status | Document | Content |
|---|---|---|---|
| 6.27.1.80302, 6.27.12320.80479 | current | [6.27](6.27.md) | changes vs 6.26, boot sequence, obfuscation layers and how to remove them |
| 6.26.10882.75861 (Marriott) | current | [6.26](6.26.md) | full map of the 6.26 reference build: cleartext test names, detections, events |
| 6.26.11471.78009 | legacy | [5.26-to-6.26](5.26-to-6.26.md) | first 5.26 → 6.26 diff (imports, anti-debug, CFF, Secure Enclave, biometrics) |
| 6.26.11471.78009 | legacy | [6.26-security-functions](6.26-security-functions.md) | SecKey, LAContext, anti-debug and event function map |
| 6.26.1.75068 | legacy | [6.26.1-delta](6.26.1-delta.md) | 5.26 vs 6.26.1: shared import resolver cache, self-keyed `InitFunc_1` |
| 5.26.9654.71427 (two Oxide builds) | legacy | [5.26-oxide-builds-delta](5.26-oxide-builds-delta.md) | same code, per-app re-keying and section-name shuffling |
| 5.26.9654.71427 | legacy | [architecture/overview-v5.26](../architecture/overview-v5.26.md) | 5.26 overview; other 5.26 pages are linked from the folder indexes |

Detection pages per version are indexed in [detections](../detections/README.md); the layer-by-layer
obfuscation history is in [obfuscation](../obfuscation/README.md).

```mermaid
timeline
    title Analysed libloader builds (4th field = global build counter)
    5.26 : 9654.71427 (Oxide, two builds)
    6.26 : 1.75068 : 10882.75861 (Marriott) : 11471.78009
    6.27 : 1.80302 (8ballpool) : 12320.80479 (oxide)
```

## Corrections to legacy notes

Findings in legacy pages that later analysis of 6.26.10882 / 6.27 overturned. The legacy pages carry
a version note pointing here or to the correcting page.

| Legacy claim | Correction | Evidence |
|---|---|---|
| `ptrace` / `sysctl` checks were removed in 6.26 ([5.26-to-6.26 §3](5.26-to-6.26.md#3-anti-debug--architectural-overhaul)) | Both are in the decrypted import tables of 6.26.10882 and both 6.27 builds; `ptrace(PT_DENY_ATTACH)` is called once, config-gated | [anti-debug-6.27 §1](../detections/anti-debug-6.27.md#1-debugger-presence) |
| Import XOR key indexed by `j % 32` (6.26.11471) | In 6.26.10882 and 6.27 the index is the absolute blob offset, `key[(off+j) & 31]`; with `j % 32` only 16/524 (6.26.10882) and 13/335 (6.27.1) names decrypt. 6.26.11471 was not re-checked, so the scheme may have changed between builds | [6.27 §1](6.27.md#1-import-name-table-unchanged-algorithm-since-626) |
| The 65 535 per-callsite AES thunks are dead code | They are libloader exports used by the main executable's redirected imports; the GOT is patched at init from fused binding files | [app-side §2](../architecture/app-side.md#2-import-redirection) |
| Rulebase key = seed → RSA → scramble → SHA → AES chain ([kdf-chain-v6.26](../features/kdf-chain-v6.26.md)) | Shipped files decrypt with key type 1 = `SHA256(bundleId ‖ "whitelist")` or type 8 = `MD5(R(main) ‖ R(libloader) ‖ ½R(libloader))` doubled | [fused-config §3](../features/fused-config.md#3-keys) |
| Key type 1 is a 16-byte obfuscated Info.plist secret | It is derived from the bundle ID only | [crypto-keys §3](../features/crypto-keys-6.27.md#3-key-manager) |
| `0x309B90` checks that `__ad_fuse_const` lies inside its section | It hashes the block, the init-phase registry and `__mod_init_func` into the image fingerprint | [crypto-keys §2](../features/crypto-keys-6.27.md#2-code-bound-mode) |
| The selector check is `0x3635F8` | `0x3635F8` decrypts `__objc_methdefs`; the check is `0x3654E0` | [integrity §1](../detections/integrity-6.27.md#1-main-executable-checks-component-10-anti-tamper) |
| 5.26 "module IDs" and a single killswitch gate | Module IDs are init phases; there is no single gate in 6.27, the closest is the trusted-environment flag | [boot-and-modules §6](../architecture/boot-and-modules-6.27.md#6-corrections-to-the-526-model) |
| `sub_3AD5B4(ctx, severity, …)` | The second argument is the key/value count | [events-6.27 §6](../architecture/events-6.27.md#6-corrections-to-older-docs) |
| Families `62fb2dfe`, `92da239b`, `718c00ca`, `35b9a1e3` / `9a8494db`, `ac8a6119` (various readings) | *HookFrameworkError* (scanner failures), *SslNonSslConnection*, *EncryptedFileAccessed*, EUD save failure / upgrade, *NoLocationPermission* | [events-6.27 §2](../architecture/events-6.27.md#2-event-ids) |
| Rulebase scramble seed `0x7FB8326C` | `0x7FB31A6C` (= 2142444140); typo in the older note | [crypto-keys §5](../features/crypto-keys-6.27.md#5-fused-config-signature-vs-626-notes) |
