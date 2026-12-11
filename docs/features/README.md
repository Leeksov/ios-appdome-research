# Features

Configuration, keys and the feature modules built on the core runtime.

| Document | Builds | Content |
|---|---|---|
| [fused-config](fused-config.md) | 6.26.10882, 6.27 | fused config container, key types 1 and 8, BSON format, per-app files and values |
| [crypto-keys-6.27](crypto-keys-6.27.md) | 6.27 | string cipher, code-bound mode, image fingerprint, key manager, OpenSSL wrappers |
| [encrypted-storage](encrypted-storage.md) | 6.26.10882, 6.27.12320 | EFS file format and keys, EFS rulebase, encrypted NSUserDefaults (EUD) |
| [mobilebot-defense](mobilebot-defense.md) | 6.26.10882, 6.27.12320 | MBD header construction, RSA encryption, clean vs compromised keys |
| [modules-and-scheduling](modules-and-scheduling.md) | all three | LAZIZ, EVENTS_SCORE, trigger tables, module inventory |
| [unity-metadata-6.27](unity-metadata-6.27.md) | 6.27.12320 | IL2CPP metadata encryption (oxide) |
| [unity-metadata-v5.26](unity-metadata-v5.26.md) | legacy 5.26 | IL2CPP metadata encryption (Oxide 1.13) |
| [efs-key-derivation](efs-key-derivation.md) | legacy 5.26 | rulebase / Unity key workflow as first attempted |
| [kdf-chain-v6.26](kdf-chain-v6.26.md) | legacy 6.26.11471 | rulebase KDF chain; superseded by fused-config §3 |
| [secure-enclave](secure-enclave.md) | legacy 5.26 / 6.26 | Secure Enclave P-256 event signing (absent in 6.27) |

Corrections to the legacy pages: [versions](../versions/README.md#corrections-to-legacy-notes).
