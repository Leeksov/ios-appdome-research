# Secure Enclave и аппаратная аттестация

## Обзор

Appdome **не использует** Apple DeviceCheck / App Attest. Вместо этого реализована собственная система аттестации через Secure Enclave Processor (SEP).

| Параметр | Значение |
|----------|----------|
| Модуль | `APPDOME_ENCLAVE_available` @ 0xC2C020 |
| Основная функция | `ios_sign_using_enclave` @ 0xC2C3B0 |
| Реализация | `appdome_secure_enclave_signing` @ 0x2A55E8 (38KB) |
| RNG | `_RAND_bytes_enclave` @ 0xC2C068 |
| Алгоритм | ECDSA P-256 (secp256r1) + SHA-256 |

## Используемые Security Framework API

### Keychain операции (из расшифрованных импортов):

| # | Символ | Назначение |
|---|--------|-----------|
| 77 | `_SecItemAdd` | Сохранить ключ в Keychain |
| 108 | `_SecItemDelete` | Удалить ключ |
| 109 | `_SecItemUpdate` | Обновить атрибуты ключа |
| 229 | `_SecItemCopyMatching` | Найти ключ по атрибутам |

### Keychain константы (не зашифрованы, из Mach-O imports):

| Константа | Значение |
|-----------|----------|
| `kSecAttrKeyTypeECSECPrimeRandom` | Тип ключа: P-256 |
| `kSecKeyAlgorithmECDSASignatureMessageX962SHA256` | Алгоритм подписи |
| `kSecAttrTokenIDSecureEnclave` | Хранение в SEP |
| `kSecAttrKeySizeInBits` | 256 бит |
| `kSecAttrIsPermanent` | Перманентный ключ |
| `kSecAttrAccessControl` | Контроль доступа |
| `kSecAttrAccessibleAlways` | Доступен всегда |
| `kSecAttrApplicationTag` | Тег приложения |
| `kSecPrivateKeyAttrs` | Атрибуты приватного ключа |
| `kSecRandomDefault` | Системный RNG |
| `kSecReturnRef` | Вернуть SecKeyRef |
| `kSecReturnData` | Вернуть данные |
| `kSecReturnAttributes` | Вернуть атрибуты |
| `kSecAttrKeyClass` | Класс ключа |
| `kSecAttrKeyClassPublic` | Публичный ключ |
| `kSecClassKey` | Класс: ключ |
| `kSecClassGenericPassword` | Класс: пароль |
| `kSecAttrService` | Сервис |
| `kSecAttrAccount` | Аккаунт |
| `kSecAttrAccessGroup` | Группа доступа |
| `kSecValueData` | Данные |

## Алгоритм работы

### Генерация ключа (первый запуск):

```
1. Создать атрибуты ключа:
   kSecAttrKeyType = kSecAttrKeyTypeECSECPrimeRandom  (P-256)
   kSecAttrKeySizeInBits = 256
   kSecAttrTokenID = kSecAttrTokenIDSecureEnclave      (в SEP)
   kSecAttrIsPermanent = true
   kSecAttrApplicationTag = <appdome_tag>

2. SecKeyCreateRandomKey(attributes, &error)
   → Ключ создаётся ВНУТРИ Secure Enclave
   → Приватный ключ НИКОГДА не покидает SEP
   → Возвращается SecKeyRef (handle, не данные)

3. SecKeyCopyPublicKey(privateKeyRef)
   → Извлечь публичный ключ (можно экспортировать)

4. Отправить публичный ключ на сервер Appdome
   → Сервер сохраняет для верификации
```

### Подпись события:

```
1. Сформировать данные события (JSON):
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
   → SEP выполняет подпись ВНУТРИ чипа
   → Возвращает DER-encoded ECDSA подпись

4. Отправить event + подпись на сервер

5. Сервер: SecKeyVerifySignature(publicKey, signature, digest)
   → Если подпись валидна → событие с реального устройства
   → Если нет → подделка / эмулятор
```

### Уничтожение ключа (при tamper):

```
SecItemDelete(query)
→ Удаляет ключ из SEP
→ Все последующие подписи невозможны
→ Сервер помечает устройство как compromised
```

## Преимущества перед Apple DeviceCheck

| Apple DeviceCheck | Appdome Secure Enclave |
|-------------------|----------------------|
| 2 бита состояния на устройство | Полноценная ECDSA подпись |
| Требует Apple сервер | Собственный backend |
| Одна проверка за раз | Подпись каждого события |
| Можно сбросить через Apple ID | Ключ привязан к SEP |
| Нет proof-of-work | Каждое событие cryptographically verified |
| Доступен только online | Ключ создаётся offline |

## Защита от атак

### Клонирование устройства:
- Ключ в SEP **невозможно экспортировать** (hardware enforced)
- Бэкап устройства НЕ включает SEP ключи
- Новое устройство = новый ключ = другой fingerprint

### Эмулятор / Simulator:
- Simulator НЕ имеет Secure Enclave
- `SecKeyCreateRandomKey` с `kSecAttrTokenIDSecureEnclave` → ошибка
- Appdome детектирует отсутствие SEP

### Man-in-the-middle:
- Подмена event данных → подпись не совпадёт
- Replay attack → timestamp проверяется сервером
- Подмена публичного ключа → сервер привязывает ключ к device ID
