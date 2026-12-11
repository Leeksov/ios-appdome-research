# Environment, device identity and spoofing — 6.27 (with 6.26.10882)

Addresses: `8` = 6.27.1 (8ballpool), `O` = 6.27.12320 (oxide), `M` = 6.26.10882 (Marriott).
Rows E1–E12 in the [detection matrix](detection-matrix.md#5-environment-device-and-identity).

## 1. Trusted (Apple-internal) environment — the kill gate (E1)

8 `0x3E4084`, M `0x3FB4C8`; **absent in oxide** (strings and ID removed). All conditions are required:

| Check | 8 | Value |
|---|---|---|
| internal kernel | `0x3E4248` | `kern.version` contains `DEVELOPMENT` / `xnu_development` |
| environment | `0x3E6488` | `CFNETWORK_DIAGNOSTICS`, `CFNETWORK_HAR_LOGGING`, `MallocEnableMSLAtLimitWarning` |
| loaded images | `0x3E7B68` | `EnhancedLogging.framework`, `_AppleInternal` |

On success it reports `03bff1ace72ccc18_6da4a970ba29db3` (*RunningUnderInstrumentationInternal*,
analytics) and `0x3E8C7C` sets `qword_6B3618`, read by `ad_is_trusted_environment` (`0x3E8C20`). From
then on `ad_kill_app` returns immediately and the event processor clears the show/exit bits and adds
`enforcement_type="trusted"`. Intent: whitelist Apple-internal / App Review devices *(hypothesis)*.
This is the 6.27 replacement for the 5.26 "killswitch" gate ([runtime-killswitch](../architecture/runtime-killswitch.md)).
It cannot be satisfied on a retail kernel.

## 2. Device identity and fingerprint

| ID | Check | 8 | O | M | Event |
|---|---|---|---|---|---|
| E2 | `deviceAttributes` integrity (stored attributes vs current) | `0x42E220` | `0x53F214` | — | `083810089218709b`, `_6a8aa5b7d51dd68` *Device Attributes* (analytics) |
| E3 | device fingerprint record | `0x419320`, `0x42CFFC`, `0x432928` | `0x53C3A0`/`0x540424` | `0x43C45C` (hub topic 87/88) | `43aae83c8ed4e646` *ImmutableDeviceID* (oxide: notify) |
| E4 | ImmutableDeviceID changed / heartbeat | — | `0x53E63C` | — | `893af61b482f0fdb` *DeviceFingerprintChanged*, `c24224b5575a50ca` *DeviceFingerprintHeartbeat* |
| E5 | fingerprint-API manipulation: IMP owner (`0x54B230`) and swizzle (`0x54C7FC`) of `UIAccessibility*` and `SecItem*` (task `0x54942C`) | — | yes | — | `f4054dc65ca9c50b_e2d2baf8def9b69`, `_6616b6d52b3d51b`, `_26ea3a4d2d56c4d`, `_54a62d3939402bc` *DeviceAttributesIntegrityError* (enforced) |

E5 has a twin family `34d84cc6a341917c_*` (*…Analytics*), but the selector `0x40EBE0` is a compile-time
`return 1`, so only `f4054dc6` is ever sent in 12320. Switches: `DisableAccessibilitySignals`,
`DisableAuthenticationSignals` (both false). Oxide config lists the fingerprint consequence:

* `fingerprint_events_APP_COMPROMISED`: `bd63e6d7`, `14730750`, `60444f01`, `eb5f540f`, `5d0c5b35`,
  `bbd82adb`, `198dd701`, `2b2c98ca`, `a36234bb`, `23f1d705`, `88f148ac`, `d245fc48`, `ecc9dac8`;
* `fingerprint_events_DEVICE_COMPROMISED`: `b58b5a38`, `8fcedd9e`, `117ceecb`, `9d89423e`, `68e8d877`.

Both lists are empty in 8ballpool and Marriott.

## 3. Virtualisation and desktop (oxide only)

| ID | Check | Address | Event |
|---|---|---|---|
| E6 | `com.apple.corelliumd.plist` exists | task `0x4B6888` | `8fcedd9e3039fc03` *CorelliumFileFound* |
| E6 | **timer consistency**: `0x488C78` measures the cost of `gettimeofday` in ticks (minimum of 49 runs), then times a `nanosleep` with both `CNTVCT` and `gettimeofday` → measured tick rate; cached with `CNTFRQ_EL0` (`qword_F4E600`, `qword_F64330`). `0x4B4FC8` flags if `|measured − CNTFRQ| × 10⁶ / CNTFRQ > 100000` (> 10 %) → `0x4B66D0` | | `117ceecb3c383151` *CorelliumVirtualHardwareInconsistency* |
| E7 | Mac / PlayCover: `NSProcessInfo` `isiOSAppOnMac`, `isMacCatalystApp`, `isLowPowerModeEnabled`, `thermalState` IMP owned by `PlayTool` (`0x4322C8`); bundle path under `/Users` or containing `PlayCover` (`0x43340C`); executable path (`0x434FF0`); context battery / `runningOnMac` (`0x42E38C`) | | `b58b5a38c8aebba6_d7d8414d76615d7`, `_09de0740271fffe`, `_05e4607fc567899`, `_d503dbdd57fe3cf`, `_51ee7dfde6aae09` *AppPlayerDetected* |
| E8 | time manipulation: wall clock vs uptime (`0x4EF9C8`), time going backwards, with location / timezone (`0x4F04C0`) | | `a36234bb73fe76fb_47771af789e95e6`, `_3c457a70a42e244`, `_3514e025ea4e489` *SpeedHackDetected* |

All analytics-only in oxide. Confidence: Corellium timer high (assembly read), others decompiled.

## 4. Spoofing detection ("true" values, metadata only)

8ballpool `0x437824` compares `kern.osproductversion`, `hw.machine`, `"Apple"` with what `UIDevice`
reports, and `0x3F546C` / `0x3F5E20` / `0x3F4074` compare the geocoded country / locality with locale
and timezone. The results are attached to events as `trueOsVersion`, `trueDeviceModel`,
`trueDeviceManufacturer`, `trueSdkVersion`, `trueCountry`, `trueDeviceLanguage`, `trueDeviceCountry`,
`trueTimezone`, `trueLatitude`/`trueLongitude` and `trust*` flags. No event of its own. Oxide `0x5576A0`,
Marriott `0x466F20`, `0x4033B4`. Biometric / lock status: 8 `0x3FAC50`.

## 5. Lifecycle and misc events

| ID | What | 8 | O | M | Event | Reaction |
|---|---|---|---|---|---|---|
| E9 | location authorization status | `0x35F6C8` | `0x415104` | `0x30E588` | `ac8a61195cf072c9` *NoLocationPermission* | notify only (all) |
| E11 | external / offline encryption key expired (`initAppdomeSecret:` path) | `0x323374` | `0x3610B8` | `0x1CFA7C` | `8bbc13ee4eb62e97` | no descriptor |
| E12 | first launch / upgrade (`LibloaderBuildID`, `installation_id`, `upgradedFrom`) | `0x470830` | `0x5C7590` | `0x198F70`/`0x28459C` | `47ef7b2f27fe830c` *First use*, `460693409adf7e5c` *Upgrade Build* | analytics |

`ac8a6119` was first read as a "locale/message JSON" event; oxide confirms it is the location
authorization check (the locale strings belong to the message formatter).

## 6. Not present

No VPN, proxy, screen-capture, simulator or `fork` checks in either 6.27 build. Proxy and SSL
inspection exist only in 6.26 ([network](../architecture/network-6.27.md)).
