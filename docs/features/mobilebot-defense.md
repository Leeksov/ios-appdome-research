# Mobile Bot Defense (MBD) — 6.27.12320 (oxide) vs 6.26.10882 (Marriott)

Addresses are oxide 6.27.12320 unless marked `M` (Marriott 6.26.10882). 8ballpool 6.27.1 has neither
MBD nor the network-hook engine. The hook engine that MBD rides on, and the 6.26 proxy / SSL /
pinning modules, are in [network-6.27](../architecture/network-6.27.md).

Method: idalib decompilation of the CFF-free builds, strings from the whole-section sweep and the
`__DATA` pool, Unicorn emulation of the value generator (14 IDs) and of the composite digest
(byte-exact against a Python SHA-256). Re-implementation: `adtool mbd` builds headers and verifies them
the way a backend has to; its self-test uses throw-away keys and secrets
([tools/appdome/README.md](../../tools/appdome/README.md)).

> **Values.** The per-app digest secrets, the fused Appdome application UUID, the RSA public keys and
> the Marriott gateway host are published below exactly as found in the shipped binaries and their
> fused configs (oxide `6cc46946…` = `anXatYzCxRqzDFseiHcSfRBZxjoXJiTN`, Marriott `04b22cb8…` =
> `mobileBotConfig`).

## Summary

* MBD adds headers to the app's own HTTP requests to one configured backend host. The headers
  carry a nonce, a timestamp, a device identifier and a list of flagged threat events. Most of them are
  **RSA-encrypted** (PKCS#1 v1.5 with a public key from the config), not signed. One header is a
  SHA-256 "signed message" over other header values plus a secret from the config.
* A clean and a compromised device send the **same header names**. A compromised device uses the
  second key pair (`signing_key_bad`) and the second secret. The server tells them apart by which
  private key decrypts the headers and which secret reproduces the digest.
* 6.27.12320 obfuscates all header type names (random 32-letter IDs) and config field names, makes
  the signed message configurable, drops `PACKET-FILTERING` and `GeoSource`, and keeps only the
  "invalidating APIs" consumer of the 6.26 certificate checks. The 6.26 module has clear type names.
* The `THREATSCORE` header comes from the EVENTS_SCORE engine and is always `0` in the shipped apps
  ([modules §2](modules-and-scheduling.md#2-events_score)).

## 1. Control flow (oxide)

| Address | Role |
|---|---|
| `0xB8975C` (task 26) | mutex + 4-byte state in the secure store; first run sets byte 1 (`0xB89D7C`), then `0xB8B76C`; state mismatch → `792e6e77d89a8f2b_d1ef82bca3adf1b` (per-test task-guard failure → fatal) |
| `0xB8B76C` → `0xB8B864` | **heartbeat**: trylock, build headers for the pseudo-host `iJcfVqEtIGskvteLXTzWxzoJmVZHXgly` (`0xB7A008`), report `e844b79d1f6483df` *MobileBotDefenseCheck* (`0x56C5C4`) with metadata `{header: value}`. Descriptor: `dispatchAppNotification = true`, `sendAnalytics = false` → the host app receives the headers and forwards them to its backend |
| `0xB8AF18` / `0xB8B2B4` / `0xB8C514` | `UpdateMBDMap`: `NSNotification` from the host app; `userInfo` stored into a per-host map (`0xB8C1A4`, `0xB7FE48`); the heartbeat is re-sent (`constant_signal(0)`) |
| `0xB80E78` → `0xB81224` | config parser (§3) |
| `0xB893EC` / `0xB7E37C` | registers two handlers (`AiuHin…`, priority 519; `UaXC…`, priority 7) in `AdIosNetworkHooksHandlers` through `0x394B74` |
| `0xB87CE8` | `onRequestInit`: if the request goes to an MBD host (`0xB7968C` → `0xB7EFF8`, which also rate-limits) and is not marked "skip" (`NSURLProtocol` property `F4E62C`): `allHTTPHeaderFields` → build headers (`0xB7A008`) → `setValue:forHTTPHeaderField:` on a mutable copy. `WKWebView` requests are skipped unless `mobilebotdefenseheadershighlevel_enable_wkwebview_headers` |
| `0xB88888` | `onResponseInit` (*hyp.* name): `statusCode == waf_reject_http_status_code` → `d5834ebadb8ce172` *MobileBotDefenseWAFRejectedMBDRequest* `{host, status}`, once per task |
| `0xB80A78` | `47e4b4e940965b33` *MobileBotDefenseRateLimitReached* `{host}`, once per host |
| `0xB7C0BC` / `0xB6ACE8` | test request, only with `mobilebotdefense_enable_urlsession_test_request`: `HEAD` with `Cookie: QWERQ=KYFJFYTFT`, at most every `prerequest_head_check_time_interval_secs` (10), behind a semaphore |
| `0xB7CB88` / `0xB7CFCC` / `0xB7DB1C` | challenge / corrupted-request recovery: the pre-credentials hook stores "use bad key"; the post-credentials hook re-signs, cancels and re-issues the task (`0xB7DD88`) unless `mobilebotdefense_disable_corrupted_request_recovery` |
| `0xB6D1B4` / `0xB6D31C` / `0xB8012C` | `invalidatingApis`: an event whose descriptor has flag 8 (*hyp.* `invalidateSecret`) and an `invalidatingApis` list makes those APIs sign with the bad keys. The 6.26 producer of such events (`M 0x9F49C4`, certificate CN / SHA-1 failure) is gone in 6.27 |

The four MBD switches (`mobilebotdefense_enable_urlsession_test_request`,
`mobilebotdefense_disable_corrupted_request_recovery`, `mobilebotdefense_test_request_timeout_milliseconds`,
`mobilebotdefenseheadershighlevel_enable_wkwebview_headers`) are not among oxide's decoded keys, so the
code defaults apply: test request off, WKWebView headers off, recovery on.
`mobilebot_defnese_send_heartbeat_after_update` (sic) is `true` in oxide.

## 2. Header algorithm (`0xB7A008` → `0xB6611C`)

Layout: see [structures.md#mbd-header-config-entry](../structures.md#mbd-header-config-entry).

Each `headers_config` entry (parser `0xB75998`, composite parser `0xB76524`) has:

| Field (obfuscated) | Meaning |
|---|---|
| `dvKSX…` | header name |
| `fBzqw…` | value generated by the SDK (otherwise taken from the input map: request headers / `UpdateMBDMap`) |
| `AHcLl…` | RSA-encrypt the value |
| `SLMmV…` | replace the value by its SHA-256 (upper hex) |
| `iKzom…` | send even if empty |
| `odLWX…` | composite: `RCrqD…` component count, `Fginj…` component IDs, `dnjeN…` separator (default `" "`), `ocLBY…` = `{syetF…: clean secret, GzBss…: bad secret}` |

Built-in value generators (`0xB715A4`, emulated; 6.26 names from `M 0x9ED698`):

| ID prefix | 6.26 name | Value |
|---|---|---|
| `zphwz…` | NONCE | 16 random bytes, upper hex |
| `AQuNc…` | TIMESTAMP | `"%ld"` of `gettimeofday` seconds |
| `qnyYa…` | METADATA (*hyp.*) | `base64("{k:v,…}")` |
| `tEwCm…` | THREATSCORE | `base64(decimal score)` from `0x570CA0` |
| `aKIWY…` | APPID | fused application UUID (`0xF13357` XOR `0x42`) = `6c6d15f9-9ef1-44dc-ab2d-a7770725d721` |
| `sduNQ…` | MBDSALT | 32 random bytes, upper hex |
| `lEItr…` | DEVICE-SIGNALS (*hyp.* position) | comma list of flagged threat events + `",<components>"` (`0xB6F6F0`/`0xB704A4`); empty on a clean device |
| `WNsBE…` | IDANCHOR (*hyp.*) | device ID (`0x53B164`) |
| `ebUHs…` | APP-ID-NEW | `application-identifier` entitlement (`0x393984`) |
| `znTln…` | OS-DEVICE-PROPERTIES | `"iOS/<operatingSystemVersionString> Apple/<hw.machine>"` |
| `xUHDm…` | OS-PROVIDED-LOCATION | `"%f,%f"` or `"No location permission"` |
| `fuhsK…` | APP-VERIFIED | literal `"To-Be-Implemented-APP-VERIFIED"` |
| `BtStD…` | EXTERNALIDS (*hyp.* position) | `"{k:v,…}"` per host |
| `QzouD…` | SIGNEDMESSAGE | composite only, no generator |

`PACKET-FILTERING` and `GeoSource` (6.26) are removed.

```mermaid
flowchart TD
    REQ["onRequestInit 0xB87CE8: request to an MBD host?"] -- no --> SKIP["send unchanged"]
    REQ -- yes --> IN["input map: request headers + UpdateMBDMap values"]
    IN --> CFG["headers_config entries (parser 0xB75998)"]
    CFG --> GEN["built-in generators 0xB715A4:<br/>NONCE, TIMESTAMP, THREATSCORE, APPID, ..."]
    GEN --> COMP{"composite entry?"}
    COMP -- yes --> DIG["SHA256(c1 SEP c2 ... cN SEP secret), upper hex 0xB67D7C"]
    COMP -- no --> VAL["plain value"]
    DIG --> SHA{"SHA-256 flag?"}
    VAL --> SHA
    SHA -- yes --> H2["value = SHA256(value), upper hex"]
    SHA -- no --> ENC
    H2 --> ENC{"RSA flag?"}
    ENC -- yes --> RSA["PKCS#1 v1.5, 214-byte chunks 0xB64940<br/>NAME_0 ... NAME_n, upper hex"]
    ENC -- no --> OUT
    RSA --> OUT["setValue:forHTTPHeaderField: on a mutable copy"]
    KS["key choice 0xB74AB4"] -.-> DIG
    KS -.-> RSA
```

Key choice (`0xB74AB4`): the same header names are sent in both cases; only the key pair and secret
differ.

```mermaid
flowchart LR
    F{"device flagged (store flag 0xB87794)<br/>or API in an invalidatingApis list?"}
    F -- no --> CLEAN["signing_key + clean secret"]
    F -- yes --> BAD["signing_key_bad + bad secret"]
    EV["event with invalidateSecret (descriptor flag 8, hyp.)"] --> F
```

**Build.** Entries are resolved in dependency order from plaintext values. Composite digest
(`0xB67D7C`, verified by emulation) = upper-hex `SHA256(c1 SEP c2 … cN SEP secret)`; components come
from the computed values first, then the input map; a missing component drops the header. The secret
is used as its raw 48 ASCII characters.

**Encryption** (`0xB64940`): `signing_key` is a base64 PKCS#1 DER RSA-2048 public key
(`d2i_PublicKey` + `EVP_PKEY_encrypt`, PKCS#1 v1.5). Plaintext is split into chunks of
`RSA_size − 42` = 214 bytes; output is upper hex; more than one chunk → headers `NAME_0 … NAME_n`.
Non-printable plain values (`0xB74328`) are base64-encoded, or replaced by `?` when `ZYKVZ…` (6.26
`MobileBotDefenseReplaceInvalidHeaderCharsWithWildcard`) is set.

**Key choice** (`0xB74AB4`): if the device is flagged (`0xB87794`, a store flag set by an
`invalidateSecret` event) or the API is in an invalidated list → `signing_key_bad` + bad secret;
otherwise `signing_key` + clean secret.

**Oxide configuration** (header names and values as configured):

| Header | Content |
|---|---|
| `APPID` | APPID, plain |
| `RASUTLLALW` | RSA(TIMESTAMP) |
| `MUUJKJIFHT` | RSA(NONCE) |
| `WMPMTCZNBG` | RSA(IDANCHOR) |
| `DBEKGUZKVC` | RSA(`[threats,]` NONCE) |
| `OYIQPQSPJY` | RSA(SHA256(`TS_NONCE_IDANCHOR_<BUKCOAYWIV>_<JCIOJMWNIR>_secret`)), separator `_` |

`BUKCOAYWIV` / `JCIOJMWNIR` come from request headers or `UpdateMBDMap`; without them `OYIQPQSPJY` is
omitted. Secrets (`ocLBY…`): clean `syetF…` = `tNfPtbFhsPC7Z64tpmFE8sDr66aNIRwkqjEoXFOQpFEbJJqV`, bad
`GzBss…` = `7mcoeagh09YIilbjeX5FKKWroI7r29XzewupV31L7LNtcTXA` (48 chars each). Keys: two RSA-2048,
e = 65537 (base64 PKCS#1 `RSAPublicKey` DER):

```
signing_key     MIIBCgKCAQEA4ABpBu6CuiiOZ9FJ6Y/uuSxE1ufKCP4F433a6v3cEGhK/qG2/gRhc/ZuGLkqMA0DMv9KOEJGZDvesA11DUS+UKEkgDNPLF31nzLl3RhJV0E30Tt1WOpf5xVTnK7lHEM9U3vs0ltR/IQA2C33FDLfFk85qPBqts+YQA+oLAFtRB4WcljMlJJjqLAA3QcyTxvy3VM6Ph6BsDXuk/boh3MZai59LgP5MDopoZW9BCKPw0GbY65yV8MbK4oudNGSKlSxYgYDybD6Z+MeB0WQr9ooxn8Sm2u/54e3CRW2bgdJ/tjQnaMahgTMl/LB2f888UthpzRuLvTIYOxmeh/ZJp/B/QIDAQAB
signing_key_bad MIIBCgKCAQEAt29fpdgdb5ptRiEwg6D/Onlv9OPkJJ2+FcPMrcndxC9MmrTauiSdvDmzXC2TxWGyWbf/N+baWcwqvnGOGd05AKO4DP6AotUIjIIK5PTYIUJfOd9Elc2SkmsK05yeSL2C2zdqzIYZJGvEEtqO1W0k69lbSKjtJHAGC5LPLHSfe4hAEkGono2wSchGNNtVK5eXI+q3y4ABmcXjVVCc7sOu23u5PYQs4lR7VJ9zdsA5VCwwoVR2MbdCJV2KfZWHpgLHukkGTzxFVa/w6eCFEnxP/cSY6MSwqlZqkAUzyFdE4WLMyMJurykwLeXh6HxN5879Qkh/bMJjuA/C55LvaCGEkwIDAQAB
```

`is_certificate_pinning = false`, TLS enforcement off, cipher list empty.

### What a backend must check

`adtool mbd` implements it: decrypt each encrypted header with
the private key for `signing_key`, falling back to the one for `signing_key_bad` (= device or API
flagged); concatenate `NAME_0…n`; NONCE is 32 upper-hex characters and DEVICE-SIGNALS ends with it;
TIMESTAMP within the allowed skew (replay check on nonce + timestamp); recompute SIGNEDMESSAGE with
both secrets. Real ciphertexts cannot be verified without the server's private keys.

## 3. Configuration

Parser `0xB80E78` → `0xB81224`, file `anXatYzCxRqzDFseiHcSfRBZxjoXJiTN` (= 6.26 `mobileBotConfig`), one
object per host: `host`, `specific_urls_headers`, `specific_urls_rate_limit`, `rate_limit_threshold`,
`rate_limit_threshold_miliseconds`, `waf_reject_http_status_code`, `cookies_recurrence_timeout`,
`prerequest_head_check_time_interval_secs`, `disable_complete_prerequest_head_for_ciphers`,
`signing_key`, `signing_key_bad`, `headers_config`, `apis` (`0xB83D6C`), `domain_ciphers_list`,
`should_enforce_tls_version`, `should_enforce_tls1_3_version`, `is_certificate_pinning`.

| | Marriott 6.26 | Oxide 6.27.12320 |
|---|---|---|
| host | `gatewaydsapprd.marriott.com` | pseudo-host `iJcfVqEtIGskvteLXTzWxzoJmVZHXgly` (heartbeat only; real hosts via `UpdateMBDMap`) |
| `signing_key` | empty | RSA-2048 (modulus `0xe000…`, §2), plus `signing_key_bad` (`0xb76f…`) |
| `headers_config` | null (built-in list) | 6 entries (§2) |
| pinning / TLS | `is_certificate_pinning: true`, TLS enforced (not 1.3), ciphers `[4866, 4867, 4865, 49200, 49199, 52392]` | off, off, empty |
| rate limit | 1 000 ms | 1 000 ms |
| HEAD check interval | 10 s | 10 s |

## 4. 6.26 vs 6.27 comparison

| Feature | Marriott 6.26 | 8ballpool 6.27.1 | Oxide 6.27.12320 |
|---|---|---|---|
| Header generator | `0x9ED698`, clear type names (incl. `PACKET-FILTERING`, `GeoSource` `0x9EC7D0`) | — | `0xB715A4`, randomised IDs |
| SIGNEDMESSAGE | hard-wired `0x9E96EC` (TIMESTAMP + MBDSALT) | — | configurable composite with clean / bad secrets |
| Config | `mobileBotConfig` (clear keys, empty `signing_key`, `headers_config` null, pinning on) | — | obfuscated keys, RSA keys, pseudo-host heartbeat |
| Heartbeat | `0xA021F4` (+ `send_heartbeat_after_update` `0xA032C8`) | — | `0xB8B864`, always re-sent after `UpdateMBDMap` |
| `UpdateMBDMap` / init events | `6f0275feeac01ce2` (`0xA0184C`), `9bab49484e5c4e7f` *MobileBotDefenseInitialized* (`0x9F0470`) | — | notification only, no events |
| WAF reject / rate limit | `0x9FEA90` / `0x9DFE30` | — | `0xB88888` / `0xB80A78` |
| MBD cipher / pin-to-host / deprecated TLS | `0x9E7100`, `0xA377E0`, `0xA393A4` (`6f10050e…`); `0x9F49C4` cert failure → `invalidatingApis` | — | only the `invalidatingApis` consumer |
| Proxy / SSL inspection / certificate validator | yes ([network §3](../architecture/network-6.27.md#3-62610882-marriott-network-protection-modules)) | — | — |
| Network hooks | yes (ObjC + Swift `URLSession`) | — | yes (ObjC) |

## 5. Events

| ID | Name | Where | Reaction (descriptor) |
|---|---|---|---|
| `e844b79d1f6483df` | MobileBotDefenseCheck (heartbeat, carries the headers) | O `0xB8B864`, M `0xA021F4` | O: notify host app, no analytics |
| `d5834ebadb8ce172` | MobileBotDefenseWAFRejectedMBDRequest `{host, status}` | O `0xB88888`, M `0x9FEA90` | analytics + notify |
| `47e4b4e940965b33` | MobileBotDefenseRateLimitReached `{host}` | O `0xB80A78`, M `0x9DFE30` | O: analytics |
| `9bab49484e5c4e7f` | MobileBotDefenseInitialized | M `0x9F0470` | M: notify |
| `6f0275feeac01ce2` | UpdateMBDMap | M `0xA0184C` | M: analytics |
| `6f10050eb763f9d0_*` | MBD pin-to-host / cipher / deprecated TLS | M | see [detection matrix N7](../detections/detection-matrix.md#6-network-and-data-protection-mostly-626-only) |
| `792e6e77d89a8f2b_d1ef82bca3adf1b` | task-guard failure of the MBD task | O `0xB8975C` | fatal internal error |

## Confidence and open items

High: control flow, flags, digest, RSA chunking, key selection, the generators NONCE / TIMESTAMP /
THREATSCORE / APPID / MBDSALT / OS-PROVIDED-LOCATION / OS-DEVICE-PROPERTIES / APP-VERIFIED, events.
Medium: the METADATA / EXTERNALIDS / DEVICE-SIGNALS mapping, IDANCHOR, descriptor flag 8, recovery semantics.

Open: the input behind METADATA (`0x4A6DAC(3)`); where `BUKCOAYWIV` / `JCIOJMWNIR` come from in
production; whether the four absent MBD switches are stored under another salt; the handler priority
bitmasks 519 / 7.
