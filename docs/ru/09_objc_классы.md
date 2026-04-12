# ObjC классы Appdome (обфусцирован��ые)

## Карта классов

Все ObjC классы Appdome ��меют обфусцированные имена. Ниже — маппинг на основе анализа методов.

### Основные классы:

| Обфусцированное имя | Назначение | Ключевые методы |
|---------------------|-----------|-----------------|
| `NzgnOEHM` | **Главный контроллер Appdome** | `+load` (ранняя инициализация), `dealloc` (sysctl check) |
| `PjYhdaUenSU` | **DYLD image scanner** | `XLwnfKToiZ` (dyld_image_count), `ZFIsWwbyomlafeNjURnp:PXhl:` |
| `jvDFQZedTu` | **Dylib header validator** | `+WEdDNcXxPXAFDVCuVEUJkKRexmMXLjEd:` (dyld_get_image_header) |
| `HXmzul` | **ObjC runtime checker** | `+null` (sysctl), `+resolveInstanceMethod:` |
| `qLJQaIQvsEamla` | **Dynamic library prober** | `+typeName` (dlopen), `GrqkUss`, `stop` |
| `tBTgiUhGHFJwdHGnvVpZw` | **Debug info provider** | `debugDescription` |
| `TfLzTUXgfXfrhNpKHC` | **Debug info provider #2** | `debugDescription` |
| `HPhivgeKrFdYHfvGObDKykoiLSMoRZq` | **Debug info provider #3** | `debugDescription` |

### UI классы (Appdome UI):

| Обфусцированное имя | Назначение |
|---------------------|-----------|
| `cYmBWSgXWJxYRCHINjHlzUVzCfUOmx` | ViewController (viewDidLoad, viewWillLayout) |
| `DOCZQhrJogOEKjSlnvKzcqezNhmbTnZrTKmZuQmozQbG` | ViewController #2 |
| `huebnXtyQVGszmbJGzZTvFnRyKWqPpwHhr` | ViewController #3 (viewWillAppear/Disappear) |
| `sOVPPbftpRxLnqrexjptUpJGuTjZLHk` | Custom view (setPosition, drawRect) |
| `QCLpUiPqDMRFVdoYsnImr` | Gesture handler |
| `fYoHIauQKuKjSYJdXVYstAFS` | Dictionary-based config |
| `mkpgJYefzgeNSwfoZHmIlikdap` | Closeable resource |

### Mixpanel-related (analytics SDK):

| Класс | Назначение |
|-------|-----------|
| `MPABTestDesignerConnection` | A/B test designer |
| `MPABTestDesignerMessage` | Designer messages |
| `MPDesignerSessionCollection` | Session collection |

### Сетевые классы:

| Обфусцированное имя | Назначение |
|---------------------|-----------|
| `iOSNetworkHooksHandlerProtocol` | Протокол для network hooks |

## Категории (Extensions):

| Extension | На класс | Назначение |
|-----------|---------|-----------|
| `mp_viewId` | `UIView` | ID для Mixpanel |
| `mp_targetActions` | `UIView` | Target actions tracking |
| `mp_varSetD` | `UIView` | Variable set |
| `mp_swizzleMethod:withMethod:error:` | `NSObject` | Method swizzling utility |
| `mp_setArgumentsFromArray:` | `NSInvocation` | Arguments helper |

## Self-import функции (C++)

| Demangled имя | Назначение |
|---------------|-----------|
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

## Конструктор __mod_init_func

| Адрес | Имя | Что делает |
|-------|-----|-----------|
| 0x46ADC | `appdome_InitFunc_hw_crypto_check` | Проверяет AESE, SHA1H, SHA256SU0, PMULL |
| 0x292328 | `InitFunc_1` | Регистрирует sub_29233C как callback |
