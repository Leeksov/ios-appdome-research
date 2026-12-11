# Network: analytics transport, pinning and the 6.26 network-protection modules

Addresses: `8` = 6.27.1 (8ballpool), `O` = 6.27.12320 (oxide), `M` = 6.26.10882 (Marriott).
Rows N1–N10 / P1–P3 in the [detection matrix](../detections/detection-matrix.md#6-network-and-data-protection-mostly-626-only).
The 5.26 description is in [network](../detections/network.md) and [anti-frida-ssl](../detections/anti-frida-ssl.md).

## Summary

* 6.27 uses **statically linked OpenSSL 3.5** for its own traffic (analytics) over raw sockets created
  through the hardened libc wrappers. The trust store is the **embedded `CA-certs`** bundle only, so a
  device-installed MITM CA does not work for libloader's own connections.
* App-traffic protection (proxy detection, SSL inspection, certificate validator / pinning, Mobile
  Bot Defense, encrypted NSUserDefaults) exists in **6.26.10882 (Marriott)**; 8ballpool 6.27.1 has none
  of it, oxide 6.27.12320 has the network-hook / MBD engine but no proxy / SSL-inspection events.

## 1. Transport (6.27.1)

| Address | Name | Role |
|---|---|---|
| `0x3287F8` | `ad_https_post_openssl` | `getaddrinfo` → `socket(fam, 1, 6)` → non-blocking `connect` (`EINPROGRESS`) → `poll` → `SO_ERROR` → 30 s timeouts → TLS → `SSL_write` → parse |
| `0x2E60B8` | `ad_resolve_libc_checked` | resolves the libc symbol and checks `svc #0x80` |
| `0x39359C`…`0x39DB2C` | hardened wrappers | `socket` `0x39791C`, `__connect` `0x3983D0`, `setsockopt`, `getsockopt`, `__fcntl`, `poll`, … |
| `0x32E9BC` | `ad_url_parse` | |
| `0x32B04C` | `ad_http_build_post` | `POST %s HTTP/1.1`, `Host`, `Connection: close`, form-urlencoded |
| `0x32F3C8` / `0x32F944` | response parsers | status, `retry-after`, `content-length` ≤ 1 MB |

OpenSSL call sequence in `0x3287F8` (functions identified by their arguments; *names inferred*):
`OPENSSL_init_ssl` `0x33C444`; `TLS_client_method` → `SSL_CTX_new` `0x250D4`/`0x445B4`;
`SSL_CTX_ctrl(SET_MIN_PROTO_VERSION, TLS1_2)` `0x432A0`; `SSL_CTX_set_verify(NONE)` `0x446FC` (manual
verification follows); `SSL_new` / `SSL_set_fd` / SNI / `SSL_connect` `0x3FA30`/`0x4178C`/`0x40D48`/`0x41C1C`;
embedded CAs copied into a fresh `X509_STORE` (`0x222728`/`0x222718`/`0x1E5524`);
`X509_STORE_CTX_new/init` + `X509_verify_cert == 1` (`0x215DE4`/`0x215FCC`/`0x214CBC`);
`X509_check_host(…, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS) == 1` (`0x20D06C`); `SSL_write` / shutdown / free.

Trust anchors: `ad_load_ca_certs` `0x3AD028` reads config `CA-certs` (a fused ZIP containing
`CA-certs-iOS.pem`) → base64 → archive → PEM (`0x33C498`) → `qword_6B2F40`. System roots are never
used. `StrictCertCheck` is an OpenSSL `SSL_CONF` name, not an Appdome switch. TLS groups include
`X25519MLKEM768` (post-quantum hybrid).

Oxide uses the same transport and additionally has `is_certificate_pinning`, `api_url`, score keys and
host notifications.

## 2. Analytics client

| Address | Name | Role |
|---|---|---|
| `0x32E1F8` | `ad_analytics_init_config` | URL from config key `AnalyticsEndpointURL` (8: hashed name `ElyICvuoBZgsQBZefzSfxTKMWeXTJyyW`), default `https://analytics.appdome.com`; `$GeoLocation` → `ip=1/0` |
| `0x32D780` | `ad_analytics_build_track_url` | base + `/track/` + `?ip=` |
| `0x327D08` | reachability | `SCNetworkReachability`, queue `com.ad.analytics` |
| `0x327F2C` | background flush | background task + 2 s flush |
| `0x32FFF4` | sender thread | batches ≤ 640 000 B / 1 000 events → `ad_events_inflight` → body → POST → clear, or back off (`retry-after`) |
| `0x331E64` | body | `{"event","properties"}` + token + `distinct_id` (group `Identity`) → base64 (`0x304D2C`) → `data=` |
| `0x3329C4`, `0x3333BC`, `0x333888`, `0x333C28` | queue persistence | group `ADAnalytics` |

Properties: super properties (`$app_version`, `$app_release`, `$app_build_number`,
`$app_version_string`, `$ios_ifa`); device (`0x3FE0D0`/`0x40510C`: `$manufacturer`, `$brand`, `$model`,
`$os`, `$os_version`, `$carrier`, `$wifi`, `$has_nfc`, `$has_telephone`, `$bluetooth_*`, `$screen_*`,
`$latitude`/`$longitude`, `deviceID`, `deviceModel`, `osVersion`, `kernelInfo`, `timeZone`, `wifiSsid`,
`locationState`, `deviceFaceDown`); location and Wi-Fi are dropped when
`EventsDisableEventsLocationAndWifiMetadata` is true (it is, in all three apps); identifiers
(`installationID`, `releaseID` = hash of the main executable, `instanceID`, `ImmutableDeviceID`,
`DeviceID`, `previousDeviceID`, `LibloaderInstallationID`, `AdIdentifiersBuildID`); spoof checks
`true*` / `trust*`.

## 3. 6.26.10882 (Marriott) network-protection modules

All absent from both 6.27 samples. Config values are from Marriott's decoded fused files.

### 3.1 Proxy detection (`PROXY_DETECT`, class `UsUyhDcbILVeYPnYpVTPtN`)

* `0xA18A14`: `CFNetworkCopySystemProxySettings` (HTTP / HTTPS proxy), cached in `qword_DA23A8`/`DA23B0`;
  refreshed on `com.apple.system.config.network_change` (`0xA17628`).
* `0xA13F1C`: per-domain `ProxyConfig`; `0xA167F4` host check → `0xA14EB4` → `f73a398bc6d85af2_3c32…`
  (proxy configured) / `_ca28…` (malicious proxy) `{host, compromise_destination_host}`; hook
  `0xA180A4` (`onPostCredsForChallenge`) → `f73a398b`.
* `0x270CCC`: HTTP `CONNECT` parse failure → `ed8350552e0e7801`.
* Config: `PROXY_DETECT` = `{proxy_block_malicious_proxies: true, proxy_treat_unconfigured_as_no_proxy: true}`;
  `ProxyConfig` = `[{domain: gatewaydsapprd.marriott.com, is_certificate_pinning: true, proxy_block_malicious_proxies: true}]`.

### 3.2 SSL inspection (`SSL_INSPECT`, class `CmGgJPjAdAHwPCRQoSJgG`)

Config reader `0xA0A7A8` (`enforce_tls_1_2(_ATS)`, `ssl_inspect_*`, `cipher_spec_whitelist`,
`SslInspectAllowHttpConfig`).

| Address | Check | Event |
|---|---|---|
| `0xA0FFD0` / `0xA0CBD0` | plain `http://` request (localhost excluded) | `92da239b900f6f8b` *SslNonSslConnection* (enforced) |
| `0xA0C634` | negotiated TLS ≠ 1.2 | `bfb78557349e24a7` |
| `0xA0E850` | cipher not in `/cipher_list.txt` (`0xA0DAD4`) | `2d904310603eedaf` |

Config: `SSL_INSPECT` = `{ssl_inspect_disable_netinfra_node: true, ssl_inspect_use_termination: true}`;
`SslInspectAllowHttpConfig` = `[{domain: gatewaydsapprd.marriott.com, anti_bot_allow_native_http: false}]`.

### 3.3 Certificate validator / pinning (`CERTIFICATE_VALIDATOR`)

Hook `0xA12CC8` → `0xA0D54C` (`SecTrust` → DER) → `0x3AA5B8`: empty chain, leaf pin `0x3AB29C`,
public-key pin `0x3AB6EC`, OpenSSL chain / basic constraints `0x3AC4E0` (`572770db` ×5, `a8648a5d` ×4),
digest / key minimums `0x3AF970` (`be4f45fa` SHA-2), `0x3B0DCC` (`1412db23` RSA ×5), `0x3B1EBC`
(`aa53df3c` EC ×3); `SecTrustEvaluate` anchors `0x1E43F8`/`0x3A5940`; reason table `0x3A771C`
(reasons 0–13) → `6f10050e` (MBD pin-to-host, 17 sub-IDs), `a1d973a7` (pinning, 14), `423e6624`
(certificate validation, 14).

Config `CertificateValidatorConfig` = `[{domain: gatewaydsapprd.marriott.com, mbd_host: true,
pin_type: "ca_custom_only", validate_cert_date: true, cert: "25cd290f-fb10-4d5c-87a1-86ca23599290" (fused file)}]` plus
`CertificateValidatorSslTermCert` (SSL termination certificate).

### 3.4 Mobile Bot Defense (class `ZbquxcRbkUyFTHmvRRceUIEOIxkdjO`, test `MobileBotDefenseTest`)

| Address | Hook / step | Event |
|---|---|---|
| `0xA377E0` | `onResponseInit`: cipher (`0x9E7100` → `6f10_a3cf…`) + chain | `572770db` |
| `0xA393A4` | `onDeprecatedTLS` | `6f10_a171…`, `_bc84…` |
| `0x9F0470` | headers / signals (`PACKET-FILTERING`, `GeoSource`) | `9bab49484e5c4e7f` *MobileBotDefenseInitialized* |
| `0xA0184C` | map update | `6f0275feeac01ce2` *UpdateMBDMap* |
| `0x9FEA90` | `onRequestFailed` with `waf_reject_http_status_code` | `d5834ebadb8ce172` |
| `0xA021F4` | constant "no security event" signal | `e844b79d1f6483df` |
| `0x9DFE30` | rate limit | `47e4b4e940965b33` |

`mobileBotConfig` (Marriott): host `gatewaydsapprd.marriott.com`, `is_certificate_pinning: true`,
`rate_limit_threshold_miliseconds: 1000`, `prerequest_head_check_time_interval_secs: 10`,
`domain_ciphers_list: [4866, 4867, 4865, 49200, 49199, 52392]`, `should_enforce_tls_version: true`,
`should_enforce_tls1_3_version: false`, empty `signing_key`.

Oxide keeps the network-hook engine (§5) for MBD header injection, rate limit and WAF: `47e4b4e9`
(`0xB80A78` ← `0xB7EFF8`), `d5834eba` (`0xB88888`), `e844b79d` heartbeat (`0xB8B864`, task 26
`0xB8975C`). It has no certificate-validator events. The full MBD description (header algorithm, RSA
encryption, clean / bad keys, 6.26 vs 6.27) is in [mobilebot-defense](../features/mobilebot-defense.md).

### 3.5 Swift hooks (Marriott)

`0x4FDB1C` (hub topic 66) rebinds `NSURLSession.data/bytes(for:/from:delegate:)` through the Swift rebinder
`0x503930`; `0x475A30` rebinds `String`/`Data` `write`/`contentsOf` for EFS; delegate wrapper
`-[hiLtzmNXyWwZdxXaiXnrBvhZhGob initWithDelegate:]`. This is the only Swift in 6.26.10882 (39 `$s`
imports: Foundation bridging + async `NSURLSession` APIs).

## 4. Data protection

Full description of EFS and EUD (file format, EFS rulebase, key types, migration): [encrypted-storage](../features/encrypted-storage.md).

| Feature | Build | Addresses | Event |
|---|---|---|---|
| Encrypted NSUserDefaults (EUD): `EUD$`/`EUD2$` prefixes (`0x486534`); `eud_hooks_trusted_keys_list`, `eud_hooks_suites_trust_list`, `AD_SDK_KEYS` (`0x48F668`) | M | `0x490688` save failure (`EUD_PROBLEMATIC_KEYS`); `0x490298` upgrade (phase 15); `0x491A70` excludes `Settings.bundle/Root.plist` keys | `35b9a1e3b23f1670`, `9a8494dba5ef93a8` |
| EFS (encrypted file system) | M, O | M `0x2BD570`; O `0x3D21A8` from EFS file-op hooks `0x3D2DD4`, `0x3D6144`, `0x3D6234`; system-path predicate `/dev/ /proc/ /System/ /Library/` (M `0x19DD38`) | `718c00ca96c82881` *EncryptedFileAccessed* `{action: "noSecret"}`, once per process (latch `byte_F60968`); only when the external key is enabled (`bs` bit `0x2`) but missing — the bit is clear in both builds, so it cannot fire |
| Secure Enclave P-256 key (`kSecAttrTokenIDSecureEnclave`, access flag `0x40000000`, AccessibleAlways); public key in NSUserDefaults; probe tag `<x>-enclave-private-ad-for-check` | M | `0x18D7AC`, `0x18D318` | none — hardware-bound device key (*hyp.*) |
| Unity IL2CPP metadata (EFS) | O | `mmap` hook `0xBB66B4` | — ([unity-metadata-6.27](../features/unity-metadata-6.27.md)) |

Config (Marriott): `EfsNs*` switches all false, `efs_url_enumerator_exclude_list` = `GoogleDataTransport`,
`GDT`, `Embrace`, `EMB` (also in oxide), `EfsRulebaseJson` file.

The Secure Enclave, `SecTrust*`, `SecKey*`, `CFNetworkCopySystemProxySettings` and
`CFNotificationCenter` imports are gone in 6.27.1 ([crypto-keys](../features/crypto-keys-6.27.md)).

## 5. Network-hook engine (oxide 6.27.12320; Marriott 6.26)

Oxide region `0x575000`–`0x5A6000`. Every hook is installed through `ad_objc_hook_method` `0x32CC04`,
which posts topic 61 so that the anti-swizzling check ignores libloader's own swizzles.

| Installer | Hooked API | `Omit*` switch (all false in oxide) |
|---|---|---|
| `0x585488` | 19 `NSURLSession` task constructors (`0x57BA94`, `0x57C1DC` … `0x57E924`) | `OmitNSURLSession` |
| `0x585ECC` | `+sharedSession`, `sessionWithConfiguration:delegate:delegateQueue:` → delegate proxy `0x594858` | `OmitNSURLSession` |
| `0x586468` | `NSURLConnection` `sendSynchronousRequest…` / `sendAsynchronousRequest…` / `initWithRequest:delegate:(startImmediately:)` → proxy `0x59DFA4` | `OmitNSURLConnection` |
| `0x588770` | `+[NSURLRequest allowsAnyHTTPSCertificateForHost:]` | `OmitNSURLConnection` |
| `0x587158` / `0x587594` | `WKWebView` init / `loadRequest:` / `setNavigationDelegate:`; `handlesURLScheme:` | `OmitWKWebView` |
| `0x587900`, `0x587C80`, `0x588058`, `0x588430` | `UIWebView`; `SFSafariViewController`; `NSURLProtocol` `registerClass:`/`unregisterClass:`; `SFAuthenticationSession` | respective `Omit*` |

* Own `NSURLProtocol` subclass (`0x5768C4`) for `http` / `https`, except `localhost` / `127.0.0.1`;
  request property key `TheADURLSessionProtocol_ADNetProto_URLProtocolHandledKey` marks handled requests.
* Network-hook rulebase `IosNetworkHooksRulebaseJson` (`0x59D2E4`): `ignore_delegate` for `InsiderInapp`,
  `UIWebViewWrapper`; `chain_delegate` for `fir_*`, `WKWebViewDelegateProxy`, `*`.
* Dispatcher `hKiVu…` (`0x58D9C8` … `0x5920F4`) calls registered handlers in priority order:
  `onRequestInit`, `onRequestStart`, `onRequestFailed`, `onResponseInit`, `shouldHoldRequest`,
  `shouldBlockCompleteEvent`, `canHandleProtectionSpace`, `onPreCredsForChallenge`,
  `onCredsForChallenge`, `onPostCredsForChallenge`, `onDeprecatedTLS`, `onHTTPRedirection`,
  `onWebViewInit`, `onHandleURLScheme`, `shouldStartLoadWithRequest`; challenge results `0x592818`.
  Handlers are registered under `AdIosNetworkHooksHandlers` (`0x394B74`); in oxide the only clients
  are the two MBD handlers (priorities 519 and 7).

Oxide has **no pinning, MITM, proxy or certificate validation**: no `SecTrust*` /
`CFNetworkCopySystemProxySettings` imports, and the event families `92da239b`, `f73a398b`,
`6f10050e` / `a1d973a7` / `423e6624` / `572770db`, `bfb78557` / `2d904310` are absent.
*SslInvalidCertificateChain* / *PinToHost* descriptors survive only as hashed keys. libloader's own
analytics still go through the embedded OpenSSL with the fused CA bundle (§1).

## 6. 6.26 vs 6.27

| Feature | Marriott 6.26.10882 | 8ballpool 6.27.1 | Oxide 6.27.12320 |
|---|---|---|---|
| Own transport (analytics) | NSURLSession | OpenSSL 3.5 + embedded CAs | same as 6.27.1 |
| Network-hook engine | yes (ObjC + Swift `URLSession` rebinder `0x503930`) | — | yes (ObjC only, §5) |
| Proxy detection (`PROXY_DETECT`) | §3.1 | — | — |
| SSL inspection (`SSL_INSPECT`) | §3.2 | — | — |
| Certificate validator / pinning | §3.3 | — | hashed keys only |
| Mobile Bot Defense | clear header names, hard-wired signed message, pinning on | — | randomised IDs, RSA-encrypted headers, clean / bad keys ([mobilebot-defense](../features/mobilebot-defense.md)) |
| MBD events | `9bab4948`, `6f0275fe`, `d5834eba`, `47e4b4e9`, `e844b79d`, `6f10050e…` | — | `d5834eba`, `47e4b4e9`, `e844b79d` |
| EFS | yes (libc-level + SQLite) | — | yes (Foundation-level) ([encrypted-storage](../features/encrypted-storage.md)) |
| Encrypted NSUserDefaults | yes | — | — |
