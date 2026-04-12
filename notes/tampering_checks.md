# Appdome Tampering Checks — Полный подробный анализ

## Общие сведения
- **Платформа**: iOS ARM64
- **Защита**: Appdome SDK (полный пакет)
- **Шифрование импортов**: AES-256-CBC, 573 импорта → 754 символа в блобе
- **Обфускация**: Control flow flattening (state-machine) во всех защитных функциях

---

## 1. DYLD ПРОВЕРКИ

### Присутствуют: ДА

В расшифрованном блобе найдены 3 DYLD API:

| # | Символ | Описание |
|---|--------|----------|
| 188 | `__dyld_image_count` | Подсчёт загруженных dylib |
| 290 | `__dyld_get_image_header` | Получение Mach-O header загруженной dylib |
| 416 | `__dyld_register_func_for_add_image` | Регистрация callback на загрузку новых dylib |

### Как работает `__dyld_image_count` + `__dyld_get_image_header`:

**Функция**: `-[PjYhdaUenSU XLwnfKToiZ]` @ 0x1B4864
**Также**: `-[PjYhdaUenSU ZFIsWwbyomlafeNjURnp:PXhl:]` @ 0x1B7924

Алгоритм:
1. Вызывает `__dyld_image_count()` для получения количества загруженных образов
2. Для каждого образа вызывает `__dyld_get_image_header(i)` 
3. Проверяет заголовки через `_dladdr()` — получает информацию о библиотеке
4. Сравнивает с ожидаемым списком dylib
5. Если обнаружена неизвестная dylib (Frida, Substrate, инжект) → assertion failure

**Что детектится**:
- `DYLD_INSERT_LIBRARIES` injection
- Frida gadget (`FridaGadget.dylib`)
- Cydia Substrate (`MobileSubstrate.dylib`)
- Любые неожиданные dylib в адресном пространстве

### Как работает `__dyld_register_func_for_add_image`:

**Функция**: `sub_33D8E8` @ 0x33D8E8

Алгоритм:
1. Регистрирует callback через `__dyld_register_func_for_add_image()` 
2. Callback вызывается dyld при КАЖДОЙ загрузке нового образа
3. Внутри callback: настраивает Mach-порт с `msgh_bits = 5395` (MACH_MSGH_BITS)
4. Проверяет `_voucher_mach_msg_set` для безопасной Mach-передачи
5. Валидирует `msg.msgh_id` (71 = стандартный, 4916 = ObjC)
6. Проверяет размер сообщения и alignment
7. При несоответствии → возвращает код ошибки -300/-301/-308

**Уникальная техника**: Appdome мониторит загрузку dylib в РЕАЛЬНОМ ВРЕМЕНИ через Mach messaging. Даже если dylib загружена через `dlopen()` после запуска — callback сработает.

---

## 2. DEVICECHECK / APP ATTEST

### Присутствуют: НЕТ

В бинарнике **отсутствуют**:
- `DCDevice` / `DCDeviceGenerateToken`
- `DCAppAttestService` 
- `generateKey` / `attestKey` / `generateAssertion`
- Любые символы из `DeviceCheck.framework`

Вместо Apple DeviceCheck, Appdome использует **собственную** систему аттестации через Secure Enclave (см. раздел 7).

---

## 3. ANTI-DEBUG СИСТЕМА

### 3.1 sysctl P_TRACED проверка

**Импорт**: `_sysctl` (декрипт. символ #38)  
**Stub**: 0x8D0C00, **10 вызовов**

**Ключевые вызывающие функции**:

| Функция | Адрес | Контекст |
|---------|-------|----------|
| `-[NzgnOEHM dealloc]` | 0x22D874 | ObjC dealloc — проверка при освобождении |
| `sub_2359B8` | 0x2359B8 | **AES + sysctl комбо** — AES-256 key expansion с встроенным sysctl |
| `sub_2367B8` | 0x2367B8 | Продолжение цепочки |
| `+[HXmzul null]` | 0x27FB04 | Статический метод инициализации |

**Как работает `sub_2359B8`** (декомпилирован полностью):

```
1. Вызывает unw_step() — обход стека (anti-tamper)
2. Вызывает sysctl() с данными из qword_C045F0
   → Это kern.proc.pid для проверки P_TRACED флага
3. Если sysctl вернул данные → проверяет через dladdr()
4. Если процесс под отладкой:
   → Результат XOR'ится с AES ключом
   → AES key expansion даёт НЕВЕРНЫЙ ключ
   → ВСЁ дальнейшее шифрование ломается
5. Если чисто → AES key expansion проходит нормально
```

**Ловушка**: Вместо явного `if (debugged) exit()`, Appdome **портит AES ключи**. Приложение продолжает работать, но все крипто-операции дают мусор. Это невозможно отследить breakpoint'ом на `exit()`.

### 3.2 `_kill_debugger` (самоимпорт)

**GOT**: 0xC2C3C0  
**Stub**: `stub_kill_debugger` @ 0x8D0984  
**12 точек вызова** — все распределены по бинарнику как trampolines

**Ключевая ловушка**: Вызывается из `appdome_aes_ctr_with_kill_debugger_trap` @ 0x31C818

```
AES-CTR шифрование:
├── Инициализация round keys
├── ▸ CALL _kill_debugger ◂  ← ЛОВУШКА ЗДЕСЬ
├── XOR plaintext с keystream  
├── AES S-box (T-tables BD934C/BD974C/BD9B4C/BD9F4C)
├── MixColumns / ShiftRows
├── Counter++
└── Повтор для всех блоков
```

**Почему это работает**: 
- NOP'нуть `_kill_debugger` = сломать AES (код перестаёт правильно работать)
- Breakpoint на `_kill_debugger` вызывается сотни раз (AES используется для легитимных операций)
- При отладке `_kill_debugger` детектит debugger и завершает процесс ДО того как AES вернёт результат

### 3.3 `exception_port_has_receive_right` (самоимпорт)

**GOT**: 0xC2C078  
**Вызывается из**: `appdome_exception_port_checker_main` @ 0x32A148 (15272 байт)

**Как работает**:
1. Перечисляет все Mach exception порты процесса
2. Для каждого порта проверяет наличие `receive right`
3. Debugger (lldb/debugserver) устанавливает exception handler — это создаёт receive right
4. Если receive right найден → debugger attached → `_send_gating_event`
5. Отправляет результат через `dispatch_async(dispatch_main_q, block)` — асинхронно на main queue

### 3.4 Отсутствие ptrace

В бинарнике **НЕТ**:
- `ptrace` syscall (ни как импорт, ни как inline SVC #0x80)
- `PT_DENY_ATTACH` 
- Прямых syscall инструкций (`D4 00 08 01` — не найдено)

Appdome **не использует ptrace**. Вместо этого:
- sysctl P_TRACED для детекции
- Exception ports для детекции lldb
- `_kill_debugger` для реагирования

---

## 4. ANTI-HOOK / THREAD INTEGRITY

### 4.1 `_check_secure_threads` (самоимпорт)

**GOT**: 0xC2C368  
**Stub**: 0x8D0384  
**11 точек вызова**

**Ловушка**: Встроен в `appdome_aes_ecb_with_check_secure_threads_trap` @ 0x8BB3A4

```
AES-ECB шифрование (AES-256 key expansion):
├── Чтение InitFunc_1 для key material
├── bswap32() для endian conversion
├── AES-256 key schedule (14 rounds, Nk=8)
│   ├── RotWord + SubBytes + Rcon XOR
│   └── 60 round keys generation
├── AES block cipher:
│   ├── AddRoundKey
│   ├── SubBytes (T-tables)
│   ├── ShiftRows + MixColumns
│   └── 14 rounds
├── ▸ CALL sub_8B57B0 → _check_secure_threads ◂
└── Финализация
```

**Проверяет**:
- Все Appdome monitoring threads активны
- Threads не suspended (через SIGSTOP)
- Thread priority не изменён
- Thread stack не модифицирован

### 4.2 `_create_secure_thread_impl` (самоимпорт)

**GOT**: 0xC2C370  
**Вызывается из**: 0x23EACC (thunk → stub_create_secure_thread_impl)

Создаёт фоновые потоки мониторинга. Каждый поток:
1. Периодически проверяет целостность кода
2. Валидирует таблицы ObjC runtime (method swizzling detection)  
3. Проверяет GOT/PLT integrity (fishhook/substitute detection)
4. Сканирует memory pages на изменения (frida script injection)

---

## 5. ANTI-FRIDA

### Модуль: `APPDOME_ANTI_FRIDA_CUSTOM_available` @ 0xC2C008

Прямые строки Frida **не найдены** (зашифрованы). Детекция работает через:

1. **DYLD мониторинг** (раздел 1) — детектит `FridaGadget.dylib`
2. **dladdr() сканирование** — 9242 вызова `_dladdr`! 
   - Каждый ObjC метод проверяет через `_dladdr` какой модуль содержит вызываемый код
   - Если `Dl_info.dli_fname` указывает на Frida → детекция
3. **Port scanning** — Frida использует порт 27042
4. **Thread enumeration** — Frida создаёт дополнительные threads

### `_dladdr` — основной механизм (9242 вызова!)

**Stub**: 0x8D0C78  
**Это самый вызываемый API в бинарнике.**

Appdome вставил `_dladdr()` вызовы в **КАЖДЫЙ** ObjC метод:
- `viewDidLoad`, `viewWillAppear`, `drawRect`, `setPosition` — всё проверяется
- Перед выполнением кода метода → `dladdr(caller_address, &info)`
- Если `dli_fname` не из основного бинарника → hooking detected

---

## 6. DYNAMIC LIBRARY ПРОВЕРКИ

### 6.1 `_dlopen` (5 вызовов)

| Функция | Адрес | Что делает |
|---------|-------|------------|
| `+[qLJQaIQvsEamla typeName]` | 0x1A841C | Проверяет доступность библиотеки |
| `-[qLJQaIQvsEamla GrqkUss]` | 0x1A84CC | Загрузка и проверка |
| `-[qLJQaIQvsEamla stop]` | 0x1A857C | Выгрузка/проверка |
| `sub_2359B8` | 0x2359B8 | Внутри AES+sysctl комбо |
| `sub_2367B8` | 0x2367B8 | Цепочка |

### 6.2 `_dlsym` (1 вызов)

**Функция**: `sub_1BB180` @ 0x1BB180

Используется для проверки наличия определённых символов в runtime — если символы Frida/Substrate найдены → детекция.

### 6.3 `_getenv` (155 вызовов!)

**Stub**: 0x8D0BE8

**Это второй по частоте вызов.** Appdome оборачивает вызовы через `_getenv` для обфускации. Также проверяет:
- `DYLD_INSERT_LIBRARIES` — классический inject
- `_MSSafeMode` — Substrate safe mode
- `DYLD_LIBRARY_PATH` — подмена dylib
- Другие environment variables указывающие на jailbreak/inject

---

## 7. SECURE ENCLAVE (вместо DeviceCheck)

### `ios_sign_using_enclave` (самоимпорт)

**GOT**: 0xC2C3B0  
**Вызывается из**: `appdome_secure_enclave_signing` @ 0x2A55E8 (38KB)

**Используемые Keychain/Security API**:

| # | Символ | Назначение |
|---|--------|-----------|
| 77 | `_SecItemAdd` | Добавить ключ в Keychain |
| 108 | `_SecItemDelete` | Удалить ключ |
| 109 | `_SecItemUpdate` | Обновить ключ |
| 229 | `_SecItemCopyMatching` | Найти ключ |

**Конфигурация** (из импортов Mach-O):
- `kSecAttrKeyTypeECSECPrimeRandom` — P-256 кривая
- `kSecKeyAlgorithmECDSASignatureMessageX962SHA256` — ECDSA SHA256
- `kSecAttrTokenIDSecureEnclave` — ключ в SEP, не экспортируемый
- `kSecAttrAccessControl` + `kSecAttrAccessibleAlways`

**Как работает**:
1. При первом запуске генерирует P-256 ключ **в Secure Enclave**
2. Приватный ключ НИКОГДА не покидает SEP
3. Публичный ключ отправляется на сервер Appdome
4. При каждом security event → SEP подписывает report через ECDSA
5. Сервер верифицирует подпись → подтверждает что событие с реального устройства
6. Клонирование/подделка невозможна — ключ hardware-bound

**Это заменяет Apple DeviceCheck** — Appdome реализует свою аттестацию через SEP напрямую.

---

## 8. CRYPTO INTEGRITY ПРОВЕРКИ

### 8.1 Используемые криптографические API

| # | Символ | Использование | Вызовов |
|---|--------|-------------|---------|
| 29 | `_CC_MD5` | Legacy хеши для совместимости | — |
| 41 | `_CCHmac` | HMAC-SHA256 для integrity tokens | 3 |
| 49 | `_CCCrypt` | AES encryption/decryption | 117 |
| 57 | `_CC_SHA1` | SHA1 хеш | — |
| 68 | `_CC_SHA256` | SHA256 для code integrity | — |
| 73 | `_CC_SHA384` | SHA384 для подписей | — |

### 8.2 `_CCCrypt` — 117 вызовов

Используется ПОВСЮДУ:
- Шифрование строк (jailbreak paths)
- Шифрование network traffic  
- Шифрование stored data (EFS)
- Crypto-trap функции (разделы 3.2, 4.1)

### 8.3 `_CCHmac` (3 вызова)

| Функция | Адрес |
|---------|-------|
| `sub_1BAE90` | 0x1BAE90 |
| `sub_27FD1C` | 0x27FD1C |
| `sub_280270` | 0x280270 |

Генерирует HMAC токены для:
- Валидации целостности кода секций
- Подписи security event reports
- Проверки не-модифицированности binary

---

## 9. ENVIRONMENT / JAILBREAK DETECTION

### 9.1 `_getenv` — 155 вызовов

Проверяет переменные окружения в КАЖДОМ значимом методе. Основные проверки:
- `DYLD_INSERT_LIBRARIES` — inject detection
- `DYLD_LIBRARY_PATH` — library подмена
- `_MSSafeMode` — Substrate
- `SIMULATOR_DEVICE_NAME` — симулятор

### 9.2 Encrypted string checks (ИСПРАВЛЕНО — Unicorn Engine результаты)

**Функция**: `sub_2123CC` (1042 вызова, 588 уникальных адресов источника)

**⚠️ Ранее предполагалось**, что в этом пуле хранятся jailbreak пути (Cydia, bash, MobileSubstrate). Это **НЕ ТАК**. После полной расшифровки 588/588 строк через Unicorn Engine ARM64 эмуляцию:

**Фактический результат**: Все строки — это **внутренняя конфигурация и инфраструктура SDK Appdome**:
- Сетевые эндпоинты (api.mixpanel.com, appdome.sp.backtrace.io и др.)
- Имена потоков и мьютексов (`&do_security_checks_thread`, `threshold_mutex` и др.)
- 53 swizzled ObjC метода (NSData/NSString I/O, NSFileHandle)
- Ключи конфигурации (EfsRulebaseJson, UnityEncIosEncodedKey и др.)
- Имена тестов детекции (AntiDebuggingTest, DetectHookFrameworksIOSTest)
- Захардкоженные токены и ключи
- 21 MD5 хеш (контрольные суммы секций/конфигов)
- 13 пар хешей (идентификаторы EFS/event конфига)

**Jailbreak пути** (`/Applications/Cydia.app`, MobileSubstrate, bash и т.д.) **НЕ ХРАНЯТСЯ** в этом пуле. Они детектируются через:
1. Mass dladdr checks (9242 вызова) — проверка origin каждого символа
2. getenv (155 вызовов) — DYLD_INSERT_LIBRARIES и аналоги
3. dlopen/dlsym probing — прямая проверка известных библиотек
4. __dyld_image_count — итерация всех загруженных dylib

Полные результаты: `data/decrypted_strings.json` (588 записей)

### 9.3 `_pthread_atfork` (символ #120)

Проверка `fork()` — jailbreak среды часто поддерживают fork (нормальный iOS — нет).

---

## 10. MACH VM / MEMORY PROTECTION

### Присутствует: ОГРАНИЧЕНО

- **`mach_vm_region`** — строка найдена @ 0xBEE137, но **без xrefs** (вероятно мёртвый код или резерв)
- **НЕТ**: `vm_protect`, `vm_read`, `vm_write`, `task_for_pid`, `task_threads`, `task_info`
- **НЕТ**: прямых syscall (`SVC #0x80`) для mach_vm операций

Appdome **не использует** прямые VM операции для anti-tamper. Вместо этого:
- `_dladdr` для проверки code origin (9242 вызова)
- AES T-table integrity (corrupted tables = corrupted output)
- Secure threads для мониторинга

---

## 11. NETWORK PROTECTION

### 11.1 Hook Detection Flags

Из ObjC property strings:
```
wereUrlSessionTaskHooksInstalled
wereUrlSessionDelegateHooksInstalled  
wereURLConnectionHooksHandled
wereUploadHooksInstalled
wereUIWebViewHooksHandled
wereWKWebViewHooksInstalled
wereWKWebViewConfigurationHooksInstalled
wereNSURLProtocolHooksHandled
wereSFAuthenticationSessionHooksHandled
wereSFSafariViewControllerHooksHandled
wereURLRequestsCertsHooksInstalled
```

### 11.2 SSL Pinning

- `_kCFStreamPropertySSLPeerTrust` — Trust evaluation
- `_kCFStreamPropertySSLSettings` — SSL settings
- `_kCFStreamSSLValidatesCertificateChain` — Chain validation
- `_NSURLAuthenticationMethodServerTrust` — Server trust

### 11.3 Custom Networking (самоимпорты)

| Функция | Назначение |
|---------|-----------|
| `_custom_stm_connect_method` | Кастомный метод подключения |
| `_custom_stm_gateway_read` | Чтение через gateway |
| `_custom_stm_gateway_write` | Запись через gateway |
| `_should_block_undefined_hosts` | Блокировка неизвестных хостов |

---

## 12. EVENT REPORTING СИСТЕМА

### `_send_gating_event` — 30+ точек вызова

Каждая детекция отправляет event:
```
Detection
  → sub_3AD5B4(context_data, severity_level=6)
  → stub_send_gating_event(event_struct)
  → EventDispatcher.getInstance().dispatch(event)
  → IosEventsMetadataProvider.addExtendedMetaData()
  → EventsScoreMetadataProvider.addExtendedMetaData()  
  → EventsMetadataCommonProvider.addBaseMetaData()
  → HTTPS POST → Appdome Threat Scope backend
```

Severity 6 = highest. Метаданные включают:
- Device info
- App version
- Timestamp
- Risk score
- Detection type
- Secure Enclave ECDSA подпись

### `handle_dynamic_enforcement` — Server response

Сервер может ответить:
- **Block** — завершить приложение
- **Warn** — показать alert
- **Monitor** — логировать без действия
- **Custom** — выполнить custom handler

---

## 13. ОТСУТСТВУЮЩИЕ ПРОВЕРКИ

Следующие техники **НЕ ИСПОЛЬЗУЮТСЯ** в данном бинарнике:

| Техника | Статус | Примечание |
|---------|--------|-----------|
| `ptrace(PT_DENY_ATTACH)` | ❌ | Заменено на sysctl + kill_debugger |
| `csops` (code signing ops) | ❌ | — |
| Apple DeviceCheck | ❌ | Заменено на Secure Enclave ECDSA |
| Apple App Attest | ❌ | Заменено на Secure Enclave ECDSA |
| Inline `SVC #0x80` syscalls | ❌ | Все вызовы через libc wrappers |
| `getppid()` (launchd check) | ❌ | — |
| `isatty()` (terminal check) | ❌ | — |
| `IOKit` service checks | ❌ | — |
| `SecCodeCopy` / `SecStaticCode` | ❌ | — |
| Direct `vm_protect` / `vm_read` | ❌ | — |
| `task_for_pid` self-check | ❌ | — |
| `posix_spawn` monitor | ❌ | — |

---

## 14. ПОЛНАЯ КАРТА ВЫЗОВОВ

```
┌─────────────────────────── INIT TIME ────────────────────────────┐
│                                                                   │
│  +[NzgnOEHM load]                                                │
│  ├── appdome_InitFunc_hw_crypto_check (AESE/SHA1/SHA256/PMULL)   │
│  ├── InitFunc_1 → register callbacks                             │
│  ├── UIApplication_initAppdomeSecret                             │
│  └── Import resolver (AES-256-CBC → dlsym × 573)                │
│                                                                   │
│  __dyld_register_func_for_add_image → Mach port monitor          │
│  _create_secure_thread_impl → Background monitoring threads       │
│                                                                   │
├─────────────────────────── RUNTIME ──────────────────────────────┤
│                                                                   │
│  EVERY ObjC method call:                                         │
│  ├── _dladdr(caller) → verify code origin                        │
│  └── _getenv() → check injection vars                            │
│                                                                   │
│  EVERY crypto operation:                                         │
│  ├── AES-CTR → _kill_debugger trap                               │
│  ├── AES-ECB → _check_secure_threads trap                        │
│  └── AES key expansion → sysctl P_TRACED poison                  │
│                                                                   │
│  PERIODIC checks:                                                │
│  ├── __dyld_image_count → count loaded dylibs                    │
│  ├── __dyld_get_image_header → validate each dylib               │
│  ├── exception_port_has_receive_right → detect debugger           │
│  ├── Config integrity → CFPreferences validation                  │
│  └── Detection flags → encrypted string comparisons               │
│                                                                   │
│  ON DETECTION:                                                    │
│  ├── _send_gating_event(context, severity=6)                     │
│  ├── ios_sign_using_enclave → ECDSA sign report                  │
│  ├── HTTPS POST → Appdome Threat Scope                           │
│  └── handle_dynamic_enforcement → server decision                 │
│                                                                   │
└──────────────────────────────────────────────────────────────────┘
```
