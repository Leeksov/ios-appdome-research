# Unity IL2CPP metadata encryption (Oxide 1.13.1019)

## Итог

Новая версия **Oxide: Survival Island 1.13.1019** (`com.catsbit.oxidesurvivalisland`,
Unity 6000.3.18f1) обёрнута **Appdome SDK v5.26.9654.71427** — той же сборкой, что
уже проанализирована. Метадата (`global-metadata.dat`, 11.8 МБ) больше **не** шифруется
старым кастомным шифром игры (wrapper + 7 секций, тело плейнтекст). Теперь весь файл
зашифрован фичей Appdome **Unity IL2CPP encryption** (часть EFS — Encrypted File System).

- Файл целиком высокоэнтропийный (7.8 равномерно, 0 незашифрованных окон из 2890).
- Не повторяющийся XOR (частотный анализ по периодам 8..1024 не снижает энтропию) →
  блочный/потоковый шифр, согласуется с AES-256-CBC движком Appdome.
- Магия испорчена (конфиг `DisableMetadataMagicCorruption` = off) — стандартной
  `0xFAB11BAF` / старой `0x274159DA` в файле нет ни при каком простом преобразовании.

## Конфиг-ключи (расшифрованные строки libloader)

| Строка | src_addr | Назначение |
|--------|----------|-----------|
| `UnityEncIosEncodedKey` | 0xB3B02A | Ключ Unity-шифрования (base64-подобно закодирован в rulebase) |
| `GlobalMetadataRelativePath` | 0xB3B00F | Относительный путь к метадате |
| `HiddenMetadataPath` | 0xB3AFDD | Скрытый путь (реальный зашифрованный файл) |
| `DisableMetadataMagicCorruption` | 0xB3AFF0 | Тумблер порчи магии |
| `efs_crypt_file_in_place_lock` | 0xB26434 | EFS шифрует файлы in-place |

## Функции (libloader, nfc2 / oxide_1.13.1019_libloader)

| Функция | Роль |
|---------|------|
| `sub_8BDC78` (0x2c0) | Резолвит ключ (`UnityEncIosEncodedKey`) → `qword_C1DE90` и путь (`GlobalMetadataRelativePath`) → `qword_C1DE80`. CFF-обфускация. |
| `sub_8BDAB0` (0x1c8) | Декодит ключ: `sub_8BCB40(key, buf, &len)` (чтение из конфига) → `sub_2B3E90(buf, len, 1, ...)` (декод/деривация). |
| `sub_8BD35C` (0x754) | Резолвит `HiddenMetadataPath` + `DisableMetadataMagicCorruption`, открывает и читает файл (`sub_1CC668(fd, buf, 1024)`). Path-логика под CFF. |
| `appdome_aes_cbc_decrypt_impl` @ 0x2B5BFC | Движок AES-256-CBC (общий для импортов и, вероятно, метадаты). `sub_F2558/sub_F2A9C` — блочные операции, `sub_E8814` — key expansion. |

## Что нужно для статической расшифровки

1. **Ключ**: `UnityEncIosEncodedKey` лежит в зашифрованном Appdome rulebase; резолвится
   в рантайме цепочкой `sub_8BDC78 → sub_8BCB40 → sub_2B3E90`. Извлечь статически =
   эмулировать эту цепочку (Unicorn) поверх загруженного/расшифрованного конфига, либо
   найти и расшифровать rulebase-блоб.
2. **IV / режим**: подтвердить AES-256-CBC (как у импортов) и IV (фиксированный или
   производный).
3. Реализовать/эмулировать расшифровку всего файла.

## РЕАЛЬНАЯ метадата найдена: `Data/f998689c79049b` (24.16 МБ)

Appdome прячет настоящую метадату по `HiddenMetadataPath`. Файл на стандартном пути
(`Data/Managed/Metadata/global-metadata.dat`, 11.8 МБ) — **декой**. Реальная —
`Data/f998689c79049b` (24.16 МБ ≈ старая 23.8 МБ; AES не меняет размер).

Формат — **Appdome EFS-контейнер** (тот же у всех файлов в `j1O1pP4cpnaLPxs2xoSf/` =
ассеты, только магия другая):

```
offset  size  поле
0x00    4     magic (f998689c: 00 00 01 26 ; ассеты: e1 1c ff 10)
0x04    4     version = 1
0x08    4     header_len = 0x3c (60)
0x0c    4     = 2
0x10    8     = 0
0x18    4     TLV type = 2
0x1c    4     TLV len  = 0x10 (16)
0x20    16    IV = db ce ab 5c 0f 08 c6 64 4e 85 3d 8c 58 2f a0 ca
0x30    4     TLV type = 3
0x34    4     TLV len  = 4
0x38    4     value = 0x15 (21)
0x3c    ...   ШИФРТЕКСТ (24160180 байт; %16==4 → не чистый CBC, вероятно CTR/поток или footer)
```

IV извлекается из заголовка. **Ключ EFS в файле НЕТ** — он в зашифрованном конфиге
Appdome (rulebase), привязан к приложению (не к устройству — иначе IPA не запускалась
бы на разных девайсах) ⇒ статически достижим.

## Шифр — СТАНДАРТНЫЙ AES-256 (обфусцированные константы)

`sub_2A1704` @ 0x2A1704 — **стандартный AES-256** (14 раундов: `v38[60]=14`, Nk=8,
ключ грузится 8 словами с bswap). T-таблицы @BD934C/BD974C/BD9B4C/BD9F4C и Rcon @BDB44C
хранятся **обфусцированными**: `stored = reverse(standard_Te0_word) XOR 0x55` (Rcon:
`55 55 55 XX`, XX^0x55 = 01,02,04,08,10,20,40,80,1b,36 = стандартный AES Rcon). Маска
`0x5555555555555555` в коде подтверждает. **Проверено на всех записях BD934C.**

⇒ ВЕСЬ Appdome использует **стандартную крипту** (AES-256 + RSA), обфускация только в
CFF-коде + XOR-0x55 на константных таблицах. В C# → штатный `Aes` (AES-256), кастомный
шифр НЕ нужен. RSA-деривация тоже стандартная (нужно снять только data-flow, не примитивы).

## Полная цепочка деривации ключа (реверснута)

```
1. Rulebase файл: j1O1pP4cpnaLPxs2xoSf/uTPEauDexK34zwVRiCRp
   ├── Формат: EFS container (magic e1 1c ff 10, header 60 bytes)
   ├── IV: 23 32 ad d9 db 9b 46 e7 f0 97 68 b4 35 f4 ad b5
   ├── Размер: 361,503 байт (зашифрованный key-value конфиг)
   └── Зашифрован кастомным AES с T-таблицами

2. sub_281DA8 (rulebase_init):
   ├── sub_2123CC(byte_C05660, "uTPEauDexK34zwVRiCRp") → расшифровать имя файла
   ├── sub_28285C(byte_C05660, &size) → прочитать blob из файла
   ├── sub_8ABA10() + sub_8AD198() → derive decryption key
   ├── sub_288410(dict, blob+1, size-5, derived_key, ctx) → парсить TLV blob
   │   └── Формат: length-prefixed key-value пары, значения расшифрованы on-the-fly
   └── qword_C05658 = parsed dictionary (rb-tree)

3. sub_283C38("UnityEncIosEncodedKey") → lookup по ключу в dictionary
   └── sub_2859B8(qword_C05658, key) → rb-tree search → base64-encoded value

4. sub_8BCB40 (config_reader):
   ├── [[NSData alloc] initWithBase64EncodedString:value options:0]
   └── base64 decode → raw key bytes (16 or 32 bytes)

5. sub_8BDAB0 (key_decoder):
   └── sub_2B3E90(raw_bytes, len, 1, ...) → final AES key for metadata decryption
```

## Rulebase файл найден

`j1O1pP4cpnaLPxs2xoSf/uTPEauDexK34zwVRiCRp` (361 KB) — Appdome EFS container
с зашифрованным key-value конфигом всех защит (ключи, пути, фичи).

Chicken-and-egg: rulebase зашифрован кастомным AES, ключ для rulebase
выводится из seed в бинаре (`sub_8ABA10` + `sub_8AD198` + arithmetic loop
в строках 179-199 sub_281DA8). Seed статический = ключ статически достижим.

## ПОДТВЕРЖДЕНО: движок = стандартный AES-256-CBC

Import-блоб (`0x9D4A80`, 1МБ) расшифрован **штатным pycryptodome AES-256-CBC**:
- Ключ (хардкод, статичен): `0d98d16e c30a4155 268263cd ddc7ce06 8c1f726b b061ad9b 89bc41db bfa31848` @ `0xAD4A80`
- IV: `73a9f7d7 d43f53c1 930cfe12 ba5766e0` @ `0xB14AA0`
- Результат: `_cos _log _sin _pow _tan _log2 _exit _read _bind _time ...` (имена импортов) — printable 1.0

⇒ Движок **точно нетто-стандартный AES-256-CBC** (неуверенность снята). Ранние неудачи
расшифровки rulebase/метадаты = НЕВЕРНЫЙ КЛЮЧ, не шифр. Import-ключ хардкод; EFS-файлы
используют ДРУГОЙ (выведенный) ключ (import-ключ к ним не подошёл).

## Архитектура ключей (уточнённая)
- **Imports**: хардкод-ключ @0xAD4A80 → AES-256-CBC. ✅ расшифровано.
- **EFS-файлы** (rulebase, metadata f998689c, ассеты j1O1pP4/*): выведенный EFS master-ключ
  (неизвестен). Читаются через `sub_28285C → sub_283668` (свизленный EFS-ридер).
- **rulebase TLV значения**: ещё ключ из `sub_8ABA10` (передаётся в `sub_288974`).
- **metadata Unity-слой**: `sub_2A1704` сам достаёт `UnityEncIosEncodedKey` через `sub_8BDAB0`
  (line 472) → значение из rulebase-словаря → base64 → ключ.

Каждый слой требует предыдущего. Корень = EFS master-ключ / rulebase.

## Статус деривации (не докрачено)
`sub_8ABA10`: ключ = struct из двух 24-байтных буферов, указатели зашифрованы `~ROR8(ptr, qword_BF0000)`.
`sub_2240DC` = ЛОГИРОВАНИЕ (не декрипт), `unk_B43xxx` = лог-строки. Salt @0xBC8D16
(`0b4e2743...`), рядом высокоэнтропийный блоб @0xBC8C16 (256б) — RSA-pubdecrypt НЕ даёт PKCS1.
Перебор (95 строк-кандидатов ×hex/ascii, RSA pow(salt,e,N), sha256/md5, N-байты) в CBC+CTR
против rulebase И метадаты — 0 попаданий. Корневая деривация нетривиальна/многослойна.

## Оставшиеся шаги

1. Эмулировать (Unicorn) key derivation: `sub_8ABA10 → sub_8AD198 → arithmetic loop`
   → получить ключ для расшифровки rulebase
2. Расшифровать rulebase → распарсить TLV → извлечь `UnityEncIosEncodedKey` value
3. Base64 decode → `sub_2B3E90` → финальный AES ключ
4. Расшифровать `Data/f998689c79049b` (24 MB) с этим ключом + IV из заголовка

Скелет Unicorn-харнесса: `scripts/efs_key_extract.py`

## Альтернатива (быстрее)

JB-устройство + AppdomeHide твик → снять `global-metadata.dat` из памяти IL2CPP.

## Файлы
- `oxide_v1019/` (в Il2CppDumper) — UnityFramework (222 МБ), encrypted metadata
- Rulebase: `j1O1pP4cpnaLPxs2xoSf/uTPEauDexK34zwVRiCRp` (361 KB EFS container)
- libloader: `oxide_1.13.1019_libloader/libloader`
