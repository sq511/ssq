# ssq — архитектура

ssq — прозрачное шифрование файлов в git-репозитории. Файлы, помеченные
атрибутом `filter=ssq` в `.gitattributes`, хранятся в git в зашифрованном
виде, а в рабочем дереве — в открытом. Шифрование детерминированное:
один и тот же открытый текст с одним ключом всегда даёт один и тот же
блоб, поэтому git не видит «шума» при пересборке файлов.

Программа — переработка git-crypt на Rust с собственным форматом файлов
(**v2**, несовместимым с git-crypt) и хранилищем ключей Sequoia вместо
бинарника `gpg`.

---

## 1. Общая схема

```
┌───────────────────────────────────────────────────────────────┐
│ main.rs                                                        │
│   точка входа, ARGV0, usage/help, диспетчеризация команд,      │
│   маппинг AppError → сообщение и код возврата                  │
└──────────────────────────┬────────────────────────────────────┘
                           │ commands::<имя> (re-exports)
┌──────────────────────────▼────────────────────────────────────┐
│ commands.rs — диспетчер: AppError, load_key, help_for_command, │
│ re-exports команд из подмодулей                                │
└───┬───────────────┬───────────────┬───────────────┬───────────┘
    │               │               │               │
┌───▼──────────┐ ┌──▼──────────┐ ┌──▼───────────┐ ┌─▼────────────┐
│ commands/    │ │ commands/   │ │ commands/    │ │ commands/    │
│ plumbing.rs  │ │ status.rs   │ │ collab...rs  │ │ repo.rs,     │
│ clean,       │ │ status,     │ │ add/rm/ls-   │ │ keys.rs      │
│ smudge, diff │ │ парсеры     │ │ gpg-user     │ │ init,        │
│              │ │ ls-files    │ │              │ │ unlock, lock,│
│              │ │             │ │              │ │ refresh,     │
│              │ │             │ │              │ │ export/      │
│              │ │             │ │              │ │ keygen,      │
│              │ │             │ │              │ │ encrypt/     │
│              │ │             │ │              │ │ decrypt_key  │
└──────────────┘ └─────────────┘ └──────────────┘ └──────────────┘
   команды используют сервисные модули:
┌──────────────┐ ┌─────────────┐ ┌──────────────┐ ┌──────────────┐
│ git.rs       │ │ process.rs  │ │ crypto.rs    │ │ key.rs       │
│ конфиг,      │ │ запуск      │ │ AES-256-     │ │ формат       │
│ пути,        │ │ процессов,  │ │ GCM-SIV +    │ │ ключевого    │
│ пакетные     │ │ ФС-хелперы  │ │ BLAKE3       │ │ файла        │
│ операции     │ │             │ │              │ │              │
└───┬──────────┘ └──────┬──────┘ └─────────────┘ └──────────────┘
    │                   │
┌───▼──────────┐        │
│ store.rs     │        │
│ Sequoia:     │        │
│ keystore +   │        │
│ cert store   │        │
└───┬──────────┘        │
    │                   │
    │ git (внешний      │
    │ процесс)          │
                        │
                   SEQUOIA_HOME
```

Внешние зависимости — только бинарь `git` и Sequoia-хранилища
(процесс/файлы, общие с утилитой `sq`). Никаких бинарей `gpg`.

---

## 2. Модули

### 2.1. main.rs — точка входа

- `ARGV0: OnceLock<String>` — имя/путь исполняемого файла, запоминается
  при старте (нужен `process::our_exe_path` для конфигурации фильтров).
- Разбор глобальных опций (`--help`, `--version`, `--`), затем
  диспетчеризация по имени команды.
- Единая обработка ошибок: `AppError` → сообщение в stderr и код
  возврата (см. раздел 8).
- Команды: `help`, `version`, `init`, `unlock`, `lock`, `add-gpg-user`,
  `rm-gpg-user`, `ls-gpg-users`, `export-key`, `keygen`, `refresh`,
  `status`, а также plumbing-команды `clean`, `smudge`, `diff`
  (вызываются git-фильтрами, не пользователем).

### 2.2. commands.rs — диспетчер команд

Диспетчер: тип ошибок `AppError`, общий `load_key`, `help_for_command` и
re-exports команд из подмодулей (main.rs вызывает их как
`commands::<имя>`). Сами команды разнесены по подмодулям
`src/commands/`:

| Подмодуль | Команды |
|---|---|
| `plumbing.rs` | `clean`, `smudge`, `diff` (+ `parse_plumbing_options`, `decrypt_file_to_stdout`) |
| `status.rs` | `status` (+ парсер `git ls-files -cotsz`) |
| `collaborators.rs` | `add-gpg-user`, `rm-gpg-user`, `ls-gpg-users` |
| `repo.rs` | `init`, `unlock`, `lock`, `refresh` (+ `is_old_git_crypt_repo`) |
| `keys.rs` | `export-key`, `keygen` (+ `encrypt_repo_key`, `decrypt_repo_key` — OpenPGP-обёртка ключа) |

Каждая команда — функция `fn cmd(&[String]) -> Result<i32, AppError>`.
Типичный порядок действий: разбор опций → проверка состояния репозитория
→ работа с ключом → вызовы сервисных модулей → вывод.

| Команда | Что делает |
|---|---|
| `init` | Генерирует ключ, сохраняет во внутреннее хранилище `.git/ssq/key`, настраивает git-фильтры |
| `unlock` | Проверяет чистоту дерева, получает ключ (из `.ssq/keys/**/*.gpg` через keystore или из файла-аргумента), устанавливает его и фильтры, расшифровывает рабочее дерево |
| `lock` | Обратное: убирает ключ и фильтры, возвращает в дерево зашифрованные версии |
| `add-gpg-user` | Шифрует ключевой файл на публичный ключ коллаборатора в `.ssq/keys/1/<FPR>.gpg`, добавляет/коммитит |
| `rm-gpg-user` | Удаляет `.gpg`-файлы коллаборатора из всех версий ключа, коммитит |
| `ls-gpg-users` | Выводит коллабораторов по версиям ключа (UID резолвится из cert store) |
| `export-key` / `keygen` | Выгрузить/сгенерировать симметричный ключ (файл или stdout) |
| `refresh` | Перешифровывает все файлы с атрибутом (`touch` + `git add`) |
| `status` | Сравнивает атрибуты и блобы, предупреждает о незашифрованных файлах, `-f` чинит |
| `clean`/`smudge`/`diff` | Фильтры git: шифрование/расшифровка stdin↔stdout |

Ключевые помощники (распределены по подмодулям):

- `load_key(key_file, key_path)` — в `commands.rs`; загрузка ключевого
  файла либо из аргумента (`--key-file` / позиционный для `unlock`),
  либо из внутреннего `.git/ssq/key` (репозиторий должен быть
  разблокирован).
- `parse_plumbing_options` — в `plumbing.rs`; у plumbing-команд
  единственная опция `--key-file` (для тестов и скриптов).
- `encrypt_repo_key` / `decrypt_repo_key` — в `keys.rs`;
  запись/чтение OpenPGP-обёрток ключа: пути `.ssq/keys/1/<FPR>.gpg`,
  расшифровка через keystore с перебором секретных ключей.
- `is_old_git_crypt_repo` — в `repo.rs`; обнаружение репозитория
  оригинального git-crypt (по наличию `.git-crypt/`) для явной ошибки
  несовместимости.
- `parse_ls_files_cotsz` — в `status.rs`; разбор вывода
  `git ls-files -cotsz` (позиционный разбор с NUL-разделителями, имена
  файлов могут содержать пробелы).

### 2.3. git.rs — конфигурация, пути, пакетные операции

- Конфигурация: `git config` (установка/чтение/удаление секций),
  `configure_git_filters`/`deconfigure_git_filters` — секции
  `filter.ssq.{clean,smudge,required}` и `diff.ssq.textconv`; путь к
  бинарю экранируется (`escape_shell_arg`) и подставляется в команды
  фильтров. Путь определяется через `our_exe_path()` (argv0 →
  canonicalize), поэтому фильтры автоматически указывают на текущий
  бинарь.
- Пути:
  - `get_internal_state_path()` → `<git-dir>/ssq`;
  - `get_internal_key_path()` → `<git-dir>/ssq/key` — файл с
    симметричным ключом (не коммитится);
  - `get_repo_state_path()` → `<toplevel>/.ssq` (или значение
    `ssq.repoStateDir`, коммитится);
  - `get_repo_keys_path()` → `<repo-state>/keys`.
- `git_add` / `git_checkout` — пакетные операции (по 100 путей за
  вызов).
- Подмодуль `git/attributes.rs` (переэкспортируется отсюда):
  `get_file_attributes`, `check_if_blob_is_encrypted`,
  `check_if_file_is_encrypted`, `get_encrypted_files`, `is_git_file_mode`.

### 2.4. process.rs — запуск процессов и ФС-хелперы

- `exec_command`, `exec_command_capture`, `exec_command_with_input_capture`
  — запуск процессов (обычно git); stdout перехватывается, stderr
  наследуется.
- `successful_exit`, `escape_shell_arg` — проверка кода возврата и
  экранирование аргументов shell-команд.
- `our_exe_path()` — путь к текущему бинарю (argv0 → canonicalize).
- `mkdir_parent`, `touch_file` (принудительный перезапуск фильтров),
  `remove_file`, `get_directory_contents` — мелкие ФС-операции.

### 2.5. crypto.rs — криптография (формат v2)

- `MAGIC = "\0SSQ\0"` (5 байт), `KEYFILE_MAGIC = "\0SSQKEY\0"`,
  `KEY_VERSION = 1`, `NONCE_LEN = 12`, `HEADER_LEN = 21`
  (magic + be32-версия + nonce), `MAX_CRYPT_BYTES = 2^36`.
- `FileKeys` — производные ключи из master-ключа:
  - `siv_key` = `blake3::derive_key("ssq v1: AES-256-GCM-SIV file
    encryption key", master)`;
  - `nonce_key` = `blake3::derive_key("ssq v1: file nonce derivation key
    (BLAKE3)", master)`.
- `encrypt(plaintext)` → `nonce || ciphertext || tag`: nonce =
  `keyed_hash(nonce_key, plaintext)[0..12]`, далее AES-256-GCM-SIV
  (`aes-gcm-siv` 0.12, RFC 8452). Детерминизм обеспечен тем, что nonce
  выводится из самого открытого текста.
- `decrypt(nonce, ciphertext)` — проверка тега; ошибка означает
  «файл изменён».
- `load_be32`/`store_be32` — байтовый порядок заголовков.

### 2.6. key.rs — ключевой файл

Формат (44 байта):

```
┌────────────┬──────────┬──────────────────────┐
│ \0SSQKEY\0 │ be32  v1 │ master key, 32 байта │
│ 8 байт     │ 4 байта  │                      │
└────────────┴──────────┴──────────────────────┘
```

- `KeyFile { master_key: [u8; 32] }` — ровно один ключ (концепция
  multiple keys удалена).
- `load` проверяет магию и версию; старый формат `\0GITCRYPTKEY`
  распознаётся и отклоняется как `Incompatible`; прочие битые файлы —
  `Malformed`.
- `store`/`store_to_file` — запись с правами 0600 и `sync_all`.

### 2.7. store.rs — Sequoia

Заменяет `gpg.cpp` оригинального git-crypt. Два хранилища, как у `sq`
(уважает `SEQUOIA_HOME`; по умолчанию `~/.local/share/sequoia`):

| Хранилище | Путь | Содержимое |
|---|---|---|
| keystore | `$SEQUOIA_HOME/data/keystore` | секретные ключи |
| cert store | `$SEQUOIA_HOME/data/pgp.cert.d` | публичные сертификаты |

- `Store::open` — подключение keystore (контекст с домашним каталогом
  keystore и `IPCPolicy::Robust`: сервер keystore запускается в процессе
  ssq, если бинарь `sequoia-keystore` не найден рядом с ssq) и открытие
  cert store.
- `list_secret_keys` — все отпечатки секретных ключей (перебор
  backends → devices → keys).
- `lookup_key(query)` — поиск коллаборатора: отпечаток (40 hex) →
  key id (16 hex) → email → `grep_userid` (как gpg).
- `get_uid` — первый UserID сертификата для вывода (`???` если нет).
- `encrypt_to_file` — шифрование ключевого файла на публичный ключ
  (`Encryptor::for_recipients` + `LiteralWriter`), права 0600.
- `decrypt` — двухпроходный разбор OpenPGP-сообщения: сбор PKESK →
  `keystore.decrypt` (сессионный ключ) → расшифровка SEIPD → литерал.

### 2.8. parse_options.rs — опции

Минималистичный парсер (порт C++-версии): таблица `OptionDef{name,
canonical, takes_value}`, длинные опции с `=value`, короткие с
бандлингом (`-eu`), `--` как разделитель. Результат — `ParsedOptions`
(флаги + значения по canonical-имени).

---

## 3. Форматы

### 3.1. Зашифрованный файл (блоб в git)

```
┌──────────┬───────────────┬───────────────────────────┬──────────────┐
│ \0SSQ\0  │ be32 версия   │ nonce, 12 байт            │ ct || tag    │
│ 5 байт   │ ключа (= 1)   │ (BLAKE3 от plaintext)     │ (GCM-SIV,    │
│          │ 4 байта       │                           │ tag 16 б.)   │
└──────────┴───────────────┴───────────────────────────┴──────────────┘
```

Версия ключа в заголовке — ключевое отличие от git-crypt (там smudge
всегда использовал версию 0, что ломало ротацию ключей). Расшифровка
проверяет: магию (иначе файл не зашифрован — пропуск с предупреждением),
версию (должна быть 1), тег GCM-SIV (иначе «encrypted file has been
tampered with!»).

### 3.2. Ключевой файл

`\0SSQKEY\0` | be32 версия (=1) | 32-байтный master-ключ (см. 2.5).

### 3.3. Репозиторий

```
.gitattributes            filter=ssq / diff=ssq для нужных файлов
.ssq/                      (коммитится)
  .gitattributes          служебный: * !filter !diff; *.gpg binary
  keys/1/<FPR>.gpg        ключевой файл, зашифрованный на коллаборатора
.git/ssq/key               (не коммитится) симметричный ключ в открытом виде
git config                filter.ssq.{clean,smudge,required},
                          diff.ssq.textconv, ssq.repoStateDir (опционально)
```

---

## 4. Потоки данных ключевых операций

### 4.1. init

```
ssq init
  ├─ уже есть .git/ssq/key? → ошибка «уже инициализирован»
  ├─ KeyFile::generate() (random_bytes)
  ├─ store_to_file(.git/ssq/key)          (0600)
  └─ configure_git_filters()             (filter.ssq.*, diff.ssq.*)
```

### 4.2. clean (при git add)

```
git add secret.txt
  └─ git запускает: ssq clean
       ├─ load_key (внутренний ключ или --key-file)
       ├─ читает ВЕСЬ stdin в память (лимит MAX_CRYPT_BYTES)
       ├─ FileKeys::encrypt → nonce||ct||tag
       └─ stdout: \0SSQ\0 | be32 1 | nonce | ct || tag
```

Детерминизм: тот же файл и ключ → тот же блоб → git не считает файл
изменённым при повторном add.

### 4.3. smudge (при checkout)

```
git checkout
  └─ git запускает: ssq smudge
       ├─ load_key
       ├─ читает заголовок (21 байт)
       ├─ магия не совпала? → пропуск «как есть» + предупреждение
       ├─ версия ≠ 1? → ошибка «key version N not available»
       ├─ decrypt (весь ct в память, проверка тега)
       └─ stdout: открытый текст
```

### 4.4. unlock

```
ssq unlock
  ├─ git status -uno --porcelain пуст? иначе ошибка
  ├─ без аргументов:
  │    ├─ .git-crypt/ существует? → ошибка несовместимости git-crypt
  │    ├─ Store::open, list_secret_keys
  │    ├─ для каждого секретного ключа: decrypt(.ssq/keys/1/<FPR>.gpg)
  │    │    → KeyFile::load (проверка магии/версии)
  │    └─ ни один не подошёл? → «no GPG secret key available»
  ├─ с аргументами: load каждого файла ключа
  ├─ store_to_file(.git/ssq/key)
  ├─ configure_git_filters
  ├─ get_encrypted_files → touch → git checkout (батчами по 100)
  └─ рабочее дерево расшифровано
```

### 4.5. add-gpg-user

```
ssq add-gpg-user ID...
  ├─ для каждого ID: lookup_key в cert store (ровно один результат)
  ├─ load_key (внутренний ключ) → store_to_string (44 байта)
  ├─ encrypt_repo_key: .ssq/keys/1/<FPR>.gpg (пропуск, если уже есть)
  ├─ .ssq/.gitattributes создаётся при первом добавлении
  ├─ git add -- файлы
  └─ git commit -m "Add N ssq collaborator(s)" (если не -n)
```

---

## 5. Криптографическая модель

- **Детерминированность обязательна**: одинаковый (ключ, открытый
  текст) → одинаковый блоб. Это исключает стандартные AEAD со
  случайным nonce (AES-GCM, ChaCha20-Poly1305) — именно поэтому выбран
  **AES-256-GCM-SIV** (RFC 8452): misuse-resistant детерминированный
  AEAD, одна примитива вместо CTR+HMAC.
- **Nonce выводится из открытого текста** через keyed BLAKE3
  (`nonce_key`), а не из пути файла — переименование не меняет блоб.
- **Вывод ключей**: master-ключ (32 байта, в ключевом файле) → два
  производных ключа через `blake3::derive_key` с разными контекстами
  (доменная сепарация). Master-ключ напрямую не используется в AEAD.
- **Целостность**: тег GCM-SIV (16 байт) проверяется при расшифровке;
  отдельный MAC не нужен. BLAKE3 используется для вывода ключей и nonce.
- **Цена**: GCM-SIV требует весь файл в памяти (двухпроходный S2V);
  стриминг (как в CTR-версии) невозможен без ручной реализации S2V.
  Защита от переполнения — `MAX_CRYPT_BYTES`.
- **Постквантовый апгрейд** живёт на уровне OpenPGP-обёртки ключа
  (sequoia-openpgp 2.4.2 поддерживает ML-KEM); симметричный слой
  (AES-256, BLAKE3) квантово-устойчив.

---

## 6. Модель ошибок

| AppError | Сообщение в stderr | Код |
|---|---|---|
| `OptionError` | `ssq: Error: <опция>: <текст>` + help команды | 2 |
| `Error` | `ssq: Error: <текст>` | 1 |
| `GpgError` | `ssq: GPG error: <текст>` | 1 |
| `KeyFileIncompatible` | «incompatible key file. Please upgrade ssq» | 1 |
| `KeyFileMalformed` | «malformed key file. It may be corrupted» | 1 |
| `Ok(code)` | — | 0 / 1 / 2 (как решила команда) |

Коды 2 — ошибки использования (usage), 1 — операционные ошибки.
Пламп-команды сообщают об ошибках (например, «file too long»,
«tampered with») через stderr и код 1, чтобы git корректно прервал
операцию.

---

## 7. Принятые решения и ограничения

- **Полный разрыв с git-crypt** (решение 2026-11-18): свои магия,
  форматы, имена (`filter=ssq`, `.ssq/`, `ssq.repoStateDir`). Старые
  репозитории не открываются — `ssq unlock` даёт явную ошибку.
- **Один master-ключ** на репозиторий; версия ключа в заголовке файла
  оставлена как точка роста (будущая ротация ключей не потребует
  изменения формата файла).
- **Linux-only**; при сборке требуется `capnp` (Cap'n Proto) для
  sequoia-keystore; для sequoia-openpgp нужны фичи
  `allow-experimental-crypto` + `allow-variable-time-crypto` с бэкендом
  `crypto-rust`.
- **Буферизация файлов** в памяти (см. раздел 5) — осознанный trade-off
  за детерминированный AEAD.
- Статус `-z` (машинный вывод) заявлен в help, но не реализован.

## 8. Тестирование

- `cargo build` — сборка (чистая, без предупреждений).
- E2E-сценарий на свежих репозиториях (`/tmp/ssq-v2-*`):
  init → add файла с `filter=ssq` → проверка заголовка блоба → roundtrip
  smudge → детерминизм (два clean дают одинаковый блоб) → add-gpg-user
  (2 коллаборатора) → ls-gpg-users → export-key → clone → unlock (по
  OpenPGP и по файлу ключа) → tamper-тест (изменённый блоб отклоняется)
  → rm-gpg-user → refresh → lock/unlock → проверка ошибки для старого
  git-crypt-репозитория.
- Sequoia-хранилища для тестов: `SEQUOIA_HOME=/tmp/sqtest-home`
  (секретный ключ `D5BEDA159C384C7F785DDDBB87C9B10EF806676D`
  «Test User <test@example.com>» и сертификаты коллабораторов).