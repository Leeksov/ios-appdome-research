# ObjC surface, Appdome hooks and name recovery — 6.27.1

Sample 6.27.1.80302 (8ballpool). The 5.26 class map is in [objc-classes-v5.26](objc-classes-v5.26.md).

## Summary

* 15 classes, 1 category (`UIApplication(AppdomeInitSecret)`), 4 protocols. Only 4 selectors are
  static; the rest are built at runtime by `ad_sel_decrypt` `0x3033B0` (950 call sites, 276 unique
  selectors, 98 implemented by Appdome classes).
* **Obfuscated names are length-preserving** (classes, selectors, imports). Property attribute strings
  leak the original ivar names (`V_origDelegate`, `V_excludedMethods`, `VmethodName`, `VorigIMP`,
  `V_runOnEnterForeground`, …).
* All 131 `__cfstring` literals are encrypted and have `isa = CrWIUKLd`
  ([boot-and-modules §5](boot-and-modules-6.27.md#5-encrypted-cfstrings)).
* **One swizzling primitive**: `ad_swizzle_and_record` `0x30911C` → `ad_swizzle_method` `0x309370`
  (the only caller of `method_setImplementation`; falls back to `class_addMethod`). Each swizzle is
  recorded as an `ADSwizzleRecord` and sent to hub topic 61 (handler `0x38A758`), which whitelists it
  for the swizzle detector. No `method_exchangeImplementations`, `class_replaceMethod` or
  `imp_implementationWithBlock`.
* Patched stub `0x49A510` (`_objc_getClass`) → `B 0x377100`: a shim that consults a name map
  (table `0x679000`, hash `0x3401E0`) before calling the real `objc_getClass` (`0x6CB548`).
* No network-hook engine in 6.27.1 (oxide 6.27.12320 and Marriott 6.26 have it; same leaked ivars, so
  the class mapping carries over).
* No RTTI; 13 small C++ value classes form a BSON-like serializer with scrambled type tags (the fused
  config format); `shared_ptr` control blocks; libc++ `stringbuf`/`ostringstream`.
* Hidden tables behind fake section names: `__objc_objrefs` / `__objc_objlist` = event hub (85 entries,
  dispatcher `0x2F5CE8`); `__DATA,__objc_varlist` `0x6A0C60` = init-phase registry (143 entries; oxide/Marriott: `__objc_ctorrefs`).

## 1. Classes

| `class_t` | Obfuscated name | Suggested name | Evidence |
|---|---|---|---|
| `0x66A0E8` | `vidHCDNAOLZMNlFecCkNZxwIRxm` | ADIOSGenericForwardDelegate | CFStrings `ADIOSGenericForwardDelegateTag/Retain/Log/Exclude` (`0x2CF7A8`); props `origDelegate`, `excludedMethods` |
| `0x66A160` | `CrWIUKLd` | encrypted constant-string class | `NSString` subclass, `isa` of every `__cfstring`; only class in `__objc_nlclslist` |
| `0x66A188` | `ESSFrtDLVfonVak` | ADSwizzleRecord | props `className`, `methodName`, `origIMP`; created in `0x30911C` |
| `0x66A1D8` | `mZNuCwYDHMJrQRgAxFqf` | AppLifecycleObserver | `DidBecomeActive` / `DidEnterBackground` → hub events 75 / 76 |
| `0x66A250` | `fLgQTU` | ADNull | `+null`; `resolveInstanceMethod:` → nil-returning IMP (5.26 `HXmzul`) |
| `0x66A2A0` / `0x66A2F0` | `YNgmx…` / `jvSxF…` | HandlerDescriptor / ServiceDescriptor | |
| `0x66A318` | `oJCrgEdTxyBzW` | KeychainStore | `SecItemAdd`/`CopyMatching`, `kSecClassKey` |
| `0x66A368` | `MKeIHWFVvWDrUMajxv` | ADLocationProvider | oldest / newest location |
| `0x66A408` | `xsdKap…` | ADLocationManagerDelegateProxy | `<CLLocationManagerDelegate>` |
| `0x66A480` | `EUwiLvTQQGtFJJF` | device_location | `NSClassFromString(@"device_location")` `0x2EB794`; location + Wi-Fi SSID |
| `0x66A4F8` | `JNRzpey…` | ADSecurityTriggersHandler | `<iOSNetworkHooksHandlerProtocol>`, `"SECURITY_CHECKS_TRIGGERS"`, `"AdIosNetworkHooksHandlers"` |

Oxide's config names the swizzle record class `ADOrigIMPUpdate` (`initWithClassName:methodName:imp:`)
in its `AntiSwizzlingAppSelrefs` map, which confirms the role of `ESSFrtDLVfonVak`.

## 2. Hooks installed by Appdome (6.27.1)

| Target | Replacement | Original IMP | Installer | Purpose |
|---|---|---|---|---|
| `-[UIImage initWithContentsOfFile:]` | `0x2DD240` | `0x6A9040` | `0x2DCE48` | strip `~ipad`/`~iphone`/`@2x`/`@3x` (`Info.plist` `fix_image_name`) |
| `+[UIImage imageWithContentsOfFile:]` | `0x2DD2AC` | `0x6A9048` | `0x2DCE48` | same |
| `-[CLLocationManager init]` | `0x404F74` | `0x6B4120` | `0x404AA0` | register the manager with `device_location` |
| `-[CLLocationManager setDelegate:]` | `0x404E8C` | `0x6B4118` | `0x404AA0` | wrap the delegate in the proxy |
| `-[UIView hitTest:withEvent:]` | `0x4912C0` | `0x6CB118` | `0x490FD8` | first touch → start the `SECURITY_CHECKS_TRIGGERS` handler |
| `-[UIViewController beginAppearanceTransition:animated:]` | `0x49452C` | `0x6CB148` | `0x494244` | original + trigger code `0x494564` |

The UI hooks (component 51) defer enforcement until the user interacts with the app, so the alert
appears over a real UI. Oxide additionally hooks the URL-loading stack (network-hook engine) and
`mmap` in `UnityFramework` ([unity-metadata-6.27](../features/unity-metadata-6.27.md)); Marriott also
hooks `NSURLSession` via Swift rebinding and NSUserDefaults (EUD)
([network](network-6.27.md#35-swift-hooks-marriott)).

## 3. Bind table and import names

Lazy pointer *i* ↔ stub *i* ↔ `mov x16, #idx` ↔ `imports.txt` line *idx*; 334 of 344 bind names have
the same length as the real import. The bind-table names are random alphanumerics
([6.27 §1](../versions/6.27.md#1-import-name-table-unchanged-algorithm-since-626)).

## 4. vs 5.26

The 5.26 "main controller" `NzgnOEHM` corresponds to 6.27's encrypted-CFString class; `HXmzul` was a
null object, not a checker. The Mixpanel and UI classes are gone (analytics is now plain C++ over
OpenSSL). The String-Pool-2 network / file hook targets of 5.26 are absent in 6.27.1 but present in
oxide and Marriott.

## 5. Open questions

1. Table `0x679000` of the `objc_getClass` shim: original → renamed class map?
2. Does `NSClassFromString(@"device_location")` resolve given the renaming?
3. `WNPBpWmaxuBhImGMG:`, `KqWXnYYQtGsYITnzL`, `EMSdimXkTsZt` and the `TAoZ…` singleton.
4. Post-original code in the `UIViewController` hook (`0x494564`); AES-protected once-blocks `0x48855C`.
