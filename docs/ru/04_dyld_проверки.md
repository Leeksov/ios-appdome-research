# DYLD проверки и детекция библиотек

## Обнаруженные DYLD API

| # в блобе | Символ | GOT | Stub | Вызовов |
|-----------|--------|-----|------|---------|
| 188 | `__dyld_image_count` | 0xC2CEE8 | 0x8CFD84 | 2 |
| 290 | `__dyld_get_image_header` | 0xC2D398 | 0x8D0300 | 1 |
| 416 | `__dyld_register_func_for_add_image` | 0xC2D7A0 | 0x8D0AEC | 1 |

## 1. Подсчёт и проверка загруженных dylib

### Функции:
- `-[PjYhdaUenSU XLwnfKToiZ]` @ 0x1B4864
- `-[PjYhdaUenSU ZFIsWwbyomlafeNjURnp:PXhl:]` @ 0x1B7924

### Алгоритм:
```
1. count = __dyld_image_count()
   → Возвращает количество загруженных Mach-O образов

2. for i in 0..count:
   header = __dyld_get_image_header(i)
   → Возвращает struct mach_header* для образа #i

3. dladdr(header, &info)
   → Заполняет Dl_info:
     - dli_fname: полный путь к dylib
     - dli_fbase: базовый адрес
     - dli_sname: ближайший символ
     - dli_saddr: адрес символа

4. Сравнение dli_fname с белым списком
   → Список зашифрован через sub_2123CC
   → При обнаружении неизвестного dylib → assertion failure

5. __assert_rtn(function, file, line, message)
   → Крашит приложение с диагностикой
```

### Что детектируется:
- `FridaGadget.dylib` — Frida inject
- `MobileSubstrate.dylib` — Cydia Substrate
- `SubstrateLoader.dylib` — Substrate loader  
- `substitute-loader.dylib` — Substitute (Chimera/Odyssey)
- `libcycript.dylib` — Cycript runtime
- `SSLKillSwitch.dylib` — SSL pinning bypass
- `MobileGestalt.dylib` — если инжектирован нестандартно
- Любые DYLD_INSERT_LIBRARIES dylib

### Формат данных:
Зашифрованные строки хранятся по адресам `0xB20xxx`, `0xB22xxx`, `0xB23xxx`.
Дешифровка через `sub_2123CC` при каждой проверке.

## 2. Realtime мониторинг через callback

### Функция: `sub_33D8E8` @ 0x33D8E8

### Как работает:
```
1. __dyld_register_func_for_add_image(callback)
   → Регистрирует callback, вызываемый dyld при загрузке
     КАЖДОГО нового Mach-O образа

2. При срабатывании callback:
   ├── Настраивает Mach port (msgh_bits = 5395)
   ├── Проверяет _voucher_mach_msg_set
   ├── Отправляет Mach message для валидации
   ├── Проверяет msg.msgh_id:
   │   ├── 71 → стандартный Mach-O (код ошибки -308)  
   │   └── 4916 → ObjC runtime сообщение
   ├── Валидирует msg.msgh_size
   │   ├── Должен быть 4*count + 68
   │   └── Или 36 для простых сообщений
   ├── Проверяет MACH_MSGH_BITS_COMPLEX (0x80000000)
   └── Возвращает код: 0=OK, -300=fail, -301=critical, -308=unknown

3. Если код != 0:
   → Event reporting
   → Possible app termination
```

### Протокол Mach message валидации (из декомпиляции sub_33D8E8):

Callback отправляет Mach message и валидирует структуру ответа:
```
msg.msgh_bits = 5395 (0x1513)
msg.msgh_voucher_port = 0x12D000000000 (версионная константа)

Проверки:
  msg.msgh_id == 71     → код -308 (неожиданный стандартный message)
  msg.msgh_id == 4916   → ObjC runtime путь
  msg.msgh_size == 4*count + 68 → валидация длины тела
  msg.msgh_bits & 0x80000000  → проверка MACH_MSGH_BITS_COMPLEX
  (HIDWORD & 0xFF0000) == 0x110000 → header magic

Коды ошибок:
  0 = OK
  -300 = обнаружение (известная bad library)
  -301 = критическое обнаружение
  -308 = неизвестный msgh_id
```

Callback строит **Swift `Set<AnyHashable>`** идентификаторов загруженных библиотек:
- Создаёт через `Set(minimumCapacity: 4*count)`
- Сравнивает через `AnyHashable.==`
- Неизвестная библиотека → код `-300` → `_send_gating_event`

### Почему это работает даже при позднем инжекте:
- Callback регистрируется ОДИН раз при старте
- dyld вызывает его для КАЖДОЙ новой загрузки, включая:
  - `dlopen()` из кода приложения
  - `dlopen()` из инжектированного кода
  - Автоматическая загрузка зависимостей
- Даже если инжект происходит через `DYLD_INSERT_LIBRARIES` — callback видит момент загрузки

## 3. dladdr — массовый мониторинг (9242 вызова)

**Символ**: `_dladdr` (декрипт. #48)  
**Stub**: 0x8D0C78  
**Вызовов**: 9242 — САМЫЙ ВЫЗЫВАЕМЫЙ API

### Как используется:

Appdome вставил вызов `_dladdr` практически в **каждый ObjC метод**:

```objc
// Оригинальный метод:
- (void)viewDidLoad {
    [super viewDidLoad];
    // ... код ...
}

// После Appdome:
- (void)viewDidLoad {
    Dl_info info;
    dladdr(__builtin_return_address(0), &info);
    // info.dli_fname теперь содержит путь к вызывающему модулю
    // Если не из основного бинарника → hook detected
    
    [super viewDidLoad];
    // ... код ...
}
```

### Примеры вызовов:

| Метод | Адрес |
|-------|-------|
| `-[...viewDidLoad]` | 0x17DD30 |
| `-[...viewWillLayoutSubviews]` | 0x17DDD8 |
| `-[...setPosition:]` | 0x17E174 |
| `-[...drawRect:]` | 0x17E19C |
| `-[...viewWillAppear:]` | 0x17FBF8 |
| `-[...viewWillDisappear:]` | 0x17FCC0 |
| `sub_1BAE90` (CCHmac caller) | 0x1BAE90 |
| ... | 9236 других |

### Что детектирует:
- **Method swizzling** — подмена реализации ObjC метода (Substrate/fishhook)
- **Inline hooks** — перезапись начала функции JMP'ом
- **PLT/GOT hooks** — подмена через fishhook/substitute
- **Frida script injection** — код из Frida agent'а

## 4. _getenv — проверка environment variables (155 вызовов)

**Символ**: `_getenv` (декрипт. #36)  
**Stub**: 0x8D0BE8  
**Вызовов**: 155

### Проверяемые переменные:
- `DYLD_INSERT_LIBRARIES` — инжект dylib через env var
- `DYLD_LIBRARY_PATH` — подмена пути к библиотекам
- `DYLD_FRAMEWORK_PATH` — подмена frameworks
- `_MSSafeMode` — Substrate safe mode indicator
- `SIMULATOR_DEVICE_NAME` — iOS Simulator
- `SIMULATOR_UDID` — Simulator device ID
- Другие (зашифрованы)

### Паттерн использования:
```
Каждый значимый ObjC метод:
├── dladdr(caller) → проверка модуля
├── getenv("DYLD_INSERT_LIBRARIES") → проверка инжекта
└── продолжение метода
```

## 5. _dlopen + _dlsym (5 + 1 вызовов)

### _dlopen:
| Функция | Адрес | Что делает |
|---------|-------|------------|
| `+[qLJQaIQvsEamla typeName]` | 0x1A841C | Пробует загрузить библиотеку для проверки |
| `-[qLJQaIQvsEamla GrqkUss]` | 0x1A84CC | Проверка загрузки |
| `-[qLJQaIQvsEamla stop]` | 0x1A857C | Выгрузка/проверка |
| `sub_2359B8` | 0x2359B8 | AES+sysctl combo |
| `sub_2367B8` | 0x2367B8 | Цепочка |

Используется для попытки `dlopen()` известных inject-библиотек. Если библиотека загружается — значит она уже в памяти или доступна → jailbreak/inject.

### _dlsym:
**Функция**: `sub_1BB180` @ 0x1BB180

Integrity guard для внутренних callback-структур. Проверяет `*(a2+40)` — если этот указатель не NULL и его первое поле (`**(a2+40)`) ненулевое, вызывает `exit()`. Используется для обнаружения перезаписанных внутренних function pointer'ов (например, через Substrate method patch или fishhook GOT hook).

## 6. _pthread_atfork — детекция fork() (символ #120)

**Символ**: `_pthread_atfork` (зашифрованный импорт #120)

iOS в нормальных условиях **не поддерживает** `fork()` для sandboxed приложений. Jailbreak среды (Unc0ver, Checkra1n и др.) снимают это ограничение.

**Как используется**:
- Appdome регистрирует обработчик через `pthread_atfork(prepare, parent, child)`
- Если `fork()` вызывается — обработчик срабатывает
- В sandboxed iOS приложении `fork()` → детекция jailbreak

**Почему эффективно**:
- На чистом iOS fork() в обычном приложении невозможен
- Наличие работающего fork → признак jailbreak
- Нельзя обойти без патча самого jailbreak

## Резюме

```
DYLD Protection Flow:
                                                    
  [Startup]                                         
  ├── __dyld_register_func_for_add_image(callback)  ← Realtime monitor
  │                                                  
  [Every ObjC method]                               
  ├── dladdr(caller) → check origin                 ← 9242 calls
  ├── getenv("DYLD_INSERT_LIBRARIES") → check env   ← 155 calls
  │                                                  
  [Periodic]                                        
  ├── __dyld_image_count() → count dylibs           
  ├── __dyld_get_image_header(i) → get each header  
  ├── dladdr(header) → get dli_fname                
  ├── Compare with encrypted whitelist              
  │                                                  
  [On new dylib load]                               
  ├── callback fires                                
  ├── Mach message validation                       
  ├── msgh_id / msgh_size checks                    
  │                                                  
  [On detection]                                    
  └── _send_gating_event → Appdome backend          
```
