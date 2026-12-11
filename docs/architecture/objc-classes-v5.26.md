# ObjC classes — 5.26 (legacy)

> **Legacy (5.26).** 6.27: [objc-surface-6.27](objc-surface-6.27.md).
> See also the [corrections to legacy notes](../versions/README.md#corrections-to-legacy-notes).

## Class Map

All Appdome ObjC classes have obfuscated names. Below is a mapping based on method analysis.

### Main classes:

| Obfuscated name | Purpose | Key methods |
|---|---|---|
| `NzgnOEHM` | **Appdome main controller** | `+load` (early init), `dealloc` (sysctl check) |
| `PjYhdaUenSU` | **DYLD image scanner** | `XLwnfKToiZ` (dyld_image_count), `ZFIsWwbyomlafeNjURnp:PXhl:` |
| `jvDFQZedTu` | **Dylib header validator** | `+WEdDNcXxPXAFDVCuVEUJkKRexmMXLjEd:` (dyld_get_image_header) |
| `HXmzul` | **ObjC runtime checker** | `+null` (sysctl), `+resolveInstanceMethod:` |
| `qLJQaIQvsEamla` | **Dynamic library prober** | `+typeName` (dlopen), `GrqkUss`, `stop` |
| `tBTgiUhGHFJwdHGnvVpZw` | **Debug info provider** | `debugDescription` |
| `TfLzTUXgfXfrhNpKHC` | **Debug info provider #2** | `debugDescription` |
| `HPhivgeKrFdYHfvGObDKykoiLSMoRZq` | **Debug info provider #3** | `debugDescription` |

### UI classes (Appdome UI):

| Obfuscated name | Purpose |
|---|---|
| `cYmBWSgXWJxYRCHINjHlzUVzCfUOmx` | ViewController (viewDidLoad, viewWillLayout) |
| `DOCZQhrJogOEKjSlnvKzcqezNhmbTnZrTKmZuQmozQbG` | ViewController #2 |
| `huebnXtyQVGszmbJGzZTvFnRyKWqPpwHhr` | ViewController #3 (viewWillAppear/Disappear) |
| `sOVPPbftpRxLnqrexjptUpJGuTjZLHk` | Custom view (setPosition, drawRect) |
| `QCLpUiPqDMRFVdoYsnImr` | Gesture handler |
| `fYoHIauQKuKjSYJdXVYstAFS` | Dictionary-based config |
| `mkpgJYefzgeNSwfoZHmIlikdap` | Closeable resource |

### Mixpanel-related (analytics SDK):

| Class | Purpose |
|---|---|
| `MPABTestDesignerConnection` | A/B test designer |
| `MPABTestDesignerMessage` | Designer messages |
| `MPDesignerSessionCollection` | Session collection |

### Network classes:

| Obfuscated name | Purpose |
|---|---|
| `iOSNetworkHooksHandlerProtocol` | Protocol for network hooks |

## Categories (Extensions):

| Extension | On class | Purpose |
|---|---|---|
| `mp_viewId` | `UIView` | ID for Mixpanel |
| `mp_targetActions` | `UIView` | Target actions tracking |
| `mp_varSetD` | `UIView` | Variable set |
| `mp_swizzleMethod:withMethod:error:` | `NSObject` | Method swizzling utility |
| `mp_setArgumentsFromArray:` | `NSInvocation` | Arguments helper |

## Self-import functions (C++)

| Demangled name | Purpose |
|---|---|
| `EventDispatcher::getInstance()` | Singleton event dispatcher |
| `MapLockingIterator<...>::begin()` | Thread-safe iteration |
| `MapLockingIterator<...>::end()` | Thread-safe iteration |
| `MapLockingIterator<...>::operator++()` | Iterator advance |
| `MapLockingIterator<...>::operator*()` | Iterator dereference |
| `MapLockingIterator<...>::operator!=()` | Iterator comparison |
| `IosEventsMetadataProvider::addNewEventExtendedMetaData()` | iOS event metadata |
| `EventsScoreMetadataProvider::addNewEventExtendedMetaData()` | Score metadata |
| `EventsMetadataCommonProvider::addNewEventBaseMetaData()` | Base metadata |
| `EventsMetadataCommonProvider::addNewEventExtendedMetaData()` | Extended metadata |
| `EventsMetadataCommonProvider::addNewEventInternalMetaData()` | Internal metadata |
| `handle_dynamic_enforcement(shared_ptr<unordered_map<string,string>>, EventDescriptor*, string)` | Dynamic enforcement |
| `exception_port_has_receive_right(mach_port_t)` | Debug detection |

## __mod_init_func Constructors

| Address | Name | What it does |
|---|---|---|
| 0x46ADC | `appdome_InitFunc_hw_crypto_check` | Checks AESE, SHA1H, SHA256SU0, PMULL |
| 0x292328 | `InitFunc_1` | Registers sub_29233C as a callback |
