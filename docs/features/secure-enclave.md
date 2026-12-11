# Secure Enclave attestation — 5.26 / 6.26 (legacy)

> **Legacy (5.26 / 6.26).** The Secure Enclave key is gone in 6.27 ([crypto-keys-6.27 §4](crypto-keys-6.27.md#4-openssl-apis-used-by-appdome-code)); 6.26.10882 still has it (detection matrix row P3). See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

## Overview

Appdome **does not use** Apple DeviceCheck / App Attest. Instead, a proprietary attestation system is implemented via the Secure Enclave Processor (SEP).

| Parameter | Value |
|---|---|
| Module | `APPDOME_ENCLAVE_available` @ 0xC2C020 |
| Main function | `ios_sign_using_enclave` @ 0xC2C3B0 |
| Implementation | `appdome_secure_enclave_signing` @ 0x2A55E8 (38KB) |
| RNG | `_RAND_bytes_enclave` @ 0xC2C068 |
| Algorithm | ECDSA P-256 (secp256r1) + SHA-256 |

## Security Framework APIs Used

### Keychain operations (from decrypted imports):

| # | Symbol | Purpose |
|---|---|---|
| 77 | `_SecItemAdd` | Save key to Keychain |
| 108 | `_SecItemDelete` | Delete key |
| 109 | `_SecItemUpdate` | Update key attributes |
| 229 | `_SecItemCopyMatching` | Find key by attributes |

### Keychain constants (not encrypted, from Mach-O imports):

| Constant | Value |
|---|---|
| `kSecAttrKeyTypeECSECPrimeRandom` | Key type: P-256 |
| `kSecKeyAlgorithmECDSASignatureMessageX962SHA256` | Signing algorithm |
| `kSecAttrTokenIDSecureEnclave` | Storage in SEP |
| `kSecAttrKeySizeInBits` | 256 bits |
| `kSecAttrIsPermanent` | Permanent key |
| `kSecAttrAccessControl` | Access control |
| `kSecAttrAccessibleAlways` | Always accessible |
| `kSecAttrApplicationTag` | Application tag |
| `kSecPrivateKeyAttrs` | Private key attributes |
| `kSecRandomDefault` | System RNG |
| `kSecReturnRef` | Return SecKeyRef |
| `kSecReturnData` | Return data |
| `kSecReturnAttributes` | Return attributes |
| `kSecAttrKeyClass` | Key class |
| `kSecAttrKeyClassPublic` | Public key |
| `kSecClassKey` | Class: key |
| `kSecClassGenericPassword` | Class: password |
| `kSecAttrService` | Service |
| `kSecAttrAccount` | Account |
| `kSecAttrAccessGroup` | Access group |
| `kSecValueData` | Data |

## How It Works

### Key generation (first run):

```
1. Create key attributes:
   kSecAttrKeyType = kSecAttrKeyTypeECSECPrimeRandom  (P-256)
   kSecAttrKeySizeInBits = 256
   kSecAttrTokenID = kSecAttrTokenIDSecureEnclave      (in SEP)
   kSecAttrIsPermanent = true
   kSecAttrApplicationTag = <appdome_tag>

2. SecKeyCreateRandomKey(attributes, &error)
   → Key is created INSIDE the Secure Enclave
   → Private key NEVER leaves the SEP
   → Returns SecKeyRef (handle, not data)

3. SecKeyCopyPublicKey(privateKeyRef)
   → Extract public key (can be exported)

4. Send public key to Appdome server
   → Server saves it for verification
```

### Event signing:

```
1. Construct event data (JSON):
   {
     "event_type": "debugger_detected",
     "timestamp": 1712930400,
     "device_id": "...",
     "app_version": "...",
     "risk_score": 95
   }

2. SHA-256(event_data) → digest

3. SecKeyCreateSignature(
     privateKeyRef,
     kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
     digest,
     &error
   )
   → SEP performs signing INSIDE the chip
   → Returns DER-encoded ECDSA signature

4. Send event + signature to server

5. Server: SecKeyVerifySignature(publicKey, signature, digest)
   → If signature is valid → event is from a real device
   → If not → forgery / emulator
```

### Key destruction (on tamper):

```
SecItemDelete(query)
→ Deletes key from SEP
→ All subsequent signatures are impossible
→ Server marks device as compromised
```

## Advantages over Apple DeviceCheck

| Apple DeviceCheck | Appdome Secure Enclave |
|---|---|
| 2 state bits per device | Full ECDSA signature |
| Requires Apple server | Proprietary backend |
| One check at a time | Every event is signed |
| Can be reset via Apple ID | Key is bound to SEP |
| No proof-of-work | Every event is cryptographically verified |
| Only available online | Key is created offline |

## Protection Against Attacks

### Device cloning:
- Key in SEP is **impossible to export** (hardware enforced)
- Device backup does not include SEP keys
- New device = new key = different fingerprint

### Emulator / Simulator:
- Simulator does not have a Secure Enclave
- `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave` → error
- Appdome detects the absence of SEP

### Man-in-the-middle:
- Substituting event data → signature will not match
- Replay attack → timestamp is validated by the server
- Substituting public key → server binds the key to device ID
