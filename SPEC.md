# Insigno — Технічне завдання

**Insigno** — LDAP-проксі з віртуальним каталогом, захистом від перебору облікових даних та телеметрією для IDS/IPS.
Стоїть між застосунками (LDAP-клієнтами) та Active Directory / будь-яким LDAPv3-сервером.
Застосунок бачить лише той каталог, який описано у профілі, і ніколи не має прямого доступу до AD.
У режимі `standalone` Insigno сам є каталогом: зберігає користувачів, групи й підрозділи і віддає їх застосункам за тими самими правилами профілів (§25).

Ліцензія: **MIT**. Мова: **Go**. Конфіг: **TOML**. Контейнер: **Docker Hardened Images (DHI)**.

Зміни ТЗ за датами: 2026-12-06 — додано `profile.<name>.sources` — фільтр окремого піддерева (§3.3, §4.2, §4.4, §5.1); 2026-12-06 — `DOMAIN\user` і sAMAccountName без домену прив'язуються за DN акаунта, знайденого за sAMAccountName; `user_bind.default_domain` не діє (§4.3); 2026-12-07 — режими `proxy` і `vault`, власні паролі, копія каталогу на диску, блокування Insigno, код 2FA, консоль адміністратора і сторінка користувача (§15–§24); оновлено §0–§2; 2026-12-10 — режим `standalone` (власний каталог), перенесення з іншого каталогу, персональні дані, основи для майбутніх модулів (§25–§29); оновлено §0–§2, §15, §21, §22; 2026-12-11 — аудит `vault` після Stage 25, §24.4; 2026-12-12 — рішення за аудитом, встановлення з архіву вихідного коду, нижній рядок вебу: §3, §5.1, §16.1, §17, §18, §21, §22, §24.6; сервер `aldap-keyholder` §16.4; копія даних за запитом, два строки запиту, заперечення, інциденти з даними §27; гілки §24.7; 2026-12-13 — узгодженість клієнтів §29.9, обмін ключами TLS §9, код `532` §3, програма зміни пароля в AD §30; 2026-12-14 — вимкнені акаунти каталогу `generic` §3, §17.2, номер групи для Linux §25.6, `virtual_base` у `standalone` §25.7; копії за розкладом §16.1, tmpfs під Podman §24.2, окремі паролі для застосунків §31, нумерація етапів 32–37; персональні дані за мінімумом закону: повідомлення як обов'язковий крок, копія одним файлом HTML, строки запитів за законом, журнал дій з персональними даними, зміни ваших даних, остаточне видалення §27, §20.4, §21, §22, §29; 2026-12-15 — правки етапу 31 §32, порядок етапів 34–47, узгодженість консолі й CLI §29.9; відмова каталогу службовому обліковому запису §17.2, §29.4, §32.4, тека сокета §24.2, `dateOfBirth` під час оновлення §25.3; 2026-12-18 — доповнення етапу 32: список зламаних паролів за посиланням, строк дії паролів, посилання на зміну пароля з іменем, сторонні проксі, що розшифровують трафік, §31.8–§31.11, §18.4, §22.1, §29.4, §30.3; 2026-12-19 — прибирання TUI, консоль адміністратора вміє все з дозволом сервера, чернетки, захист сесії консолі, блокування за неактивність, порядок етапів 33–48: §33, §34, §1, §2, §8, §24.7, §29.9, §32.11; 2026-12-19 — 2FA для паролів каталогу, підтвердження входу, RADIUS: §35, §36, §37, §1, §19.3, §26.5, §28.2, §29.8; 2026-12-20 — блокування в межах застосунку, режими підтвердження, сторінки налаштувань консолі, відомості про пристрої RADIUS: §38, §36, §33.10, §37, §9; 2026-12-21 — довірені браузери, захист сесії сторінки користувача, довірена система, історія входів, порядок етапів 39–49: §39, §36.6, §36.7, §38.5, §24.7; 2026-12-21 (після Stage 35) — сторінка користувача `vault` паролем каталогу, історія входів у копії даних, перевірка стану вебконтейнера за зворотним проксі, версія 1.0.0, ТЗ без власних номерів версій: §35.7, §27.3, §38.5, §24.1, §24.4, §24.7, §29.7; 2026-12-21 — рішення етапу 36: копія каталогу для 2FA паролів каталогу, один екран входу, розділ персональних даних у `proxy` (§27.1, §35); 2026-12-22 — етап 37: тимчасовий ключ сесії для дій другого фактора в режимах `off` і `learn`, виклик для підпису разом зі сторінкою (§20.3, §36.6, §39.2); 2026-12-22 (після етапу 37) — вигляд і тексти сторінки користувача, підказки на вході, назви паролів (§40, §20.4, §20.5, §21.2, §22.2, §30.3, §32.6, §32.7), другий стиль сторінки — `glass` (§40.2, §40.3), налаштування сторінки користувача в `proxy` (§40.6); аудит безпеки в сесії й закритий звіт (§24.8); `aldap-passwd`: підтвердження зміни (§30.3); 2026-12-23 — назва Insigno, знак, напис та іконки вкладки (§41.1–§41.4, §20.4, §40.2), «пароль Insigno» замість пароля без назви (§40.4, §30.3), встановлення сторінки користувача як застосунку (§41.5, §20.3); мета, межі й зупинка аудиту, сесія консолі для сканування (§24.8); 2026-12-24 — порядок аудиту за оновленими спільними правилами: п'ять рівнів, блокери, повторний аудит, місце звітів (§24.8); 2026-12-24 — рішення за аудитом перед 1.0 (§42): що бачать ролі консолі (§21.1), тривоги, журнал значень, ланцюжок і печатка журналу дій з персональними даними (§27.6), повернення доступу (§34.4), межа адреси для сторінок і технічні логіни (§38.2), строк збору паролів (§26.3, §33.5), з'єднання без шифрування, експериментальна підтримка Windows (§10.5); 2026-12-25 — рішення за повторним аудитом (§43): види символів у паролі (§18.4), допуск коду 2FA (§19.1), набори шифрів, вихід вебконтейнерів, печатка кожного журналу (§42.4), технічні логіни (§42.7), прийняті відступи від стандарту; блокування за країною (§44) — новий етап 39, номери дальших етапів зсунуто на один; 2026-12-26 — рішення після повторного аудиту (§45: етапи 38f і 38g, що відкладено, документи й CI); SSO (§46) — етап 39, одразу після версії 1.0; номери етапів 39–48 змінено (блокування за країною — 41, довірені браузери — 42, RADIUS — 43); 2026-12-27 — персональні дані, події й одержувачі даних перед версією 1.0 (§47: етапи 38h і 38i); етап 41 став блокуванням за адресою: переліки адрес і власні джерела (§44.9, §44.10); етап 47b.

---

## 0. Терміни

| Термін | Значення |
|---|---|
| **Upstream** | Реальний каталог: AD DC або інший LDAP-сервер. Може складатись із кількох серверів (failover). |
| **Profile** | Опис одного застосунку-клієнта: порт, TLS, upstream, правила віртуальної бази, ліміти. |
| **Virtual base** | Дерево DN, яке бачить клієнт (напр. `ou=app,dc=aldap`). В AD його не існує. |
| **Virtual group** | Група, яку Insigno збирає сам за фільтром/з груп AD і віддає клієнту як звичайний `groupOfNames`/`group`. |
| **Client bind** | Локальний логін/пароль застосунку для сервісного bind'у до Insigno. До AD не має стосунку. |
| **User bind** | Bind кінцевого користувача (UPN/sAMAccountName/DN + пароль), який Insigno прокидає в upstream. |
| **Event** | Структурована JSON-подія аудиту (схема `aldap.event.v1`). |
| **Lock** | Тимчасове блокування акаунта або IP усередині Insigno (не в AD). |
| **Mode** | Режим роботи ядра: `proxy` або `vault` (§15). |
| **Local password** | Пароль Insigno (§40.4): окремий пароль акаунта, який зберігає Insigno (режим `vault`); до каталогу стосунку не має. |
| **Directory copy** | Копія вибірки профілю з каталогу; у `vault` зберігається на диску (§17). |
| **Block here** | Блокування Insigno: рішення адміністратора, сильніше за стан у каталозі (§17.4). |
| **Password link** | Одноразове посилання для встановлення пароля, яке створює адміністратор (§18.5). |
| **2FA code** | Код із застосунку-автентифікатора (TOTP, §19). |
| **Admin panel**, **User page** | Вебконтейнер `aldap-web` у ролі `admin` і `portal` (§20–§22). |
| **Keyholder** | Окремий сервіс, що зберігає другу половину ключа сховища (§16.3); власна реалізація — `aldap-keyholder` (§16.4). |
| **Standalone** | Режим, у якому Insigno сам є каталогом і upstream немає (§25). |
| **Own directory** | Підрозділи (OU), користувачі, групи і власні поля, що зберігаються у сховищі в режимі `standalone`. |
| **Custom field** | Поле користувача чи групи, яке описує адміністратор (§25.5). |
| **Password capture** | Збереження власного хеша пароля під час входу на час перенесення з іншого каталогу (§26.3). |
| **Trusted browser** | Довірений браузер: браузер людини, доданий для входу на сторінку користувача чи в консоль; вхід з інших браузерів не приймається (§39). |
| **Data notice** | Повідомлення про обробку персональних даних, з яким людина ознайомлюється на сторінці користувача (§27.2). |
| **Grace period** | Строк після втрати доступу, протягом якого нічого не видаляється і все можна повернути (§27.5). |

---

## 1. Цілі та не-цілі

### 1.1 Цілі
1. Дати застосунку (у прикладах — профіль `app`) вибірку користувачів з кількох OU/CN, відфільтровану канонічними LDAP-фільтрами, без зміни структури AD.
2. Працювати в усіх комбінаціях транспорту:
   - клієнт → Insigno: `ldap://` (389), `ldap://`+StartTLS, `ldaps://` (636);
   - Insigno → upstream: `ldap://`, `ldap://`+StartTLS, `ldaps://`.
   Insigno може термінувати TLS своїм сертифікатом, коли upstream LDAPS не має.
3. Віртуальна база: злиття кількох bases, мапінг атрибутів і objectClass, обчислювані атрибути, віртуальні групи, вкладені групи, маскування.
4. Захист AD від перебору облікових даних: блокування у Insigno спрацьовує раніше, ніж lockout в AD.
5. Телеметрія для зовнішніх IDS/IPS/ITSM: події, вебхуки, pull-API, активні дії (блок через API).
6. Повна конфігурація без інтерфейсу (compose/systemd), секрети через файли/змінні.
7. Клієнт командного рядка `aldapctl` (текстовий інтерфейс прибрано, §33.1).
8. Failover між кількома DC, кеш/репліка, hot-reload.
9. Паролі Insigno (режим `vault`): застосунки працюють, коли каталог недоступний; решта даних — з каталогу.
10. Власне блокування акаунта, сильніше за стан у каталозі.
11. Консоль адміністратора (обидва режими) і сторінка користувача для встановлення та зміни пароля (режим `vault`).
12. Одна кодова база і два образи; режим `proxy` лишається дефолтним і незмінним.
13. Режим `standalone`: Insigno як самостійний каталог із підрозділами, групами, власними полями, полями для серверів Linux і ключами SSH; перенесення з будь-якого LDAP чи AD.
14. Інструменти для вимог до персональних даних у `vault` і `standalone`: повідомлення про обробку даних, запити й копія даних, зміни ваших даних, строки зберігання, журнал дій з персональними даними, реєстр обробки.
15. Основи для майбутніх модулів входу (OpenID Connect) без їх реалізації (§28); RADIUS — §37.

### 1.2 Не-цілі (свідомо НЕ реалізується)
- Будь-який запис в upstream (add/modify/delete/modDN/password change). Усі такі запити відхиляються з `unwillingToPerform`.
- Зміна паролів у каталозі (upstream) будь-яким способом; синхронізація чи перенесення паролів каталогу в Insigno, крім збереження пароля під час перенесення в `standalone` (§26.3). Паролі Insigno — §18.
- Kerberos/GSSAPI bind до upstream. Лише simple bind (plain/StartTLS/LDAPS).
- Вебінтерфейс поза консоллю адміністратора і сторінкою користувача (§20–§22, §25, §27). Зовнішня БД. Кластер зі спільним станом.
- Kerberos у будь-якій ролі. Постачальник входу (OpenID Connect, SAML), SCIM, вхід без пароля — до окремого рішення власника (§28). RADIUS — за рішенням власника, §37.
- Запис через LDAP, крім зміни власного пароля в `standalone` за налаштуванням (§26.4).
- Надсилання листів чи повідомлень користувачам (сповіщення §3.4 — лише для адміністраторів).
- Підтримка YAML у конфігурації.

---

## 2. Архітектура

```
                         ┌──────────────────────────────────────────────────┐
  app     ──ldaps:636──▶ │ listener(profile.app)    ─┐                      │
  Zabbix  ──ldap:3389──▶ │ listener(profile.zabbix) ─┤                      │
  honeypot ─ldap:1389──▶ │ listener(profile.honey)  ─┤                      │
                         │                           ▼                      │
                         │   ┌──────────┐  ┌──────────────┐  ┌──────────┐  │
                         │   │ ratelimit│─▶│ virtual dir  │─▶│ upstream │──┼──▶ DC1 (ldap/ldaps)
                         │   │ + IDS    │  │ (rewrite,    │  │ pool +   │──┼──▶ DC2
                         │   └────┬─────┘  │  merge, map, │  │ failover │  │
                         │        │        │  groups,cache)│  └──────────┘  │
                         │        ▼        └──────────────┘                 │
                         │   ┌──────────┐      ┌────────┐   ┌───────────┐  │
                         │   │ events   │─────▶│ notify │   │ api (http)│◀─┼── aldapctl (CLI)
                         │   │ bus      │─────▶│ sinks  │   │ /metrics  │◀─┼── IPS / ITSM
                         │   └──────────┘      └────────┘   └───────────┘  │
                         └──────────────────────────────────────────────────┘
```

### 2.1 Компоненти (пакети Go)

| Пакет | Відповідальність |
|---|---|
| `cmd/aldap` | Демон: парсинг конфігу, запуск listener'ів, API, notify, graceful shutdown, служба (systemd/Windows). Підкоманди: `run`, `check`, `version`, `gen-ca`, `gen-cert`, `service install/uninstall`. |
| `cmd/aldapctl` | CLI. Працює лише через API Insigno (unix socket / TCP). |
| `internal/config` | Модель TOML, завантаження, злиття env/secret-files, валідація, hot-reload, `include`. |
| `internal/secret` | Резолвер значень `*_file`, `*_env`, inline. |
| `internal/listener` | Приймає з'єднання (власний LDAP-фронтенд на `go-asn1-ber` з кодеками фільтрів/контролів `go-ldap`; gldap не використовується), TLS/StartTLS, ліміти з'єднань, маршрутизація до профілю. |
| `internal/profile` | Правила профілю: допустимі bases, обов'язковий фільтр, allowlist атрибутів, мапінги. |
| `internal/vdir` | Віртуальний каталог: переписування DN/фільтрів, злиття результатів, віртуальні групи, nested groups, computed/masked attrs, honeytokens. |
| `internal/ldapfilter` | Парсер/серіалізатор фільтрів RFC 4515 з AST, переписування атрибутів, AND-ін'єкція, перевірка допустимості. |
| `internal/upstream` | Пул з'єднань до upstream, health-check, failover, paged results, referral handling. |
| `internal/cache` | Режими `none`/`ttl`/`replica`, stale-while-down. |
| `internal/ratelimit` | Token bucket по IP/акаунту, негативний кеш, затримки, tarpit, lockdown, honeypot. |
| `internal/ids` | Детектори: spray, stuffing, slow brute, enumeration, recon-сигнатури, baseline/anomaly, fingerprint. |
| `internal/events` | Шина подій, схема `aldap.event.v1`, кільцевий буфер, sinks: stdout/jsonl/syslog/webhook-push. |
| `internal/notify` | Людські сповіщення: шаблони вебхука telegram, virola, ntfy; email, custom webhook; cooldown/дайджест. |
| `internal/api` | HTTP/JSON API + SSE + `/metrics`; токени з правами; OpenAPI. |
| `internal/tlsutil` | Вбудований CA, випуск/перевипуск серверного сертифіката, імпорт зовнішнього, перевірка строку. |
| `internal/record` | Запис/відтворення запитів (record/replay), shadow-режим правил. |
| `internal/metrics` | Prometheus-лічильники/гістограми. |
| `internal/testdir` | In-memory LDAP для тестів (на базі `gldap`; єдине місце, де gldap використовується) з AD-подібною схемою. |

Пакети сховища, паролів Insigno, 2FA, API для вебу й вебконтейнера — §15.3.

### 2.2 Залежності та ліцензії

| Модуль | Призначення | Ліцензія |
|---|---|---|
| `github.com/jimlambrt/gldap` | LDAP-сервер **лише** для `internal/testdir` (тестовий каталог); не для `internal/listener` | MIT |
| `github.com/go-ldap/ldap/v3` | LDAP-клієнт до upstream; кодеки фільтрів (`DecompileFilter`) і контролів для `internal/listener` | MIT (транзитивно BSD-3: x/crypto, sspi) |
| `github.com/go-asn1-ber/asn1-ber` | BER; основа власного LDAP-фронтенда `internal/listener` | MIT |
| `github.com/BurntSushi/toml` | TOML | MIT |
| `golang.org/x/term` | Введення секрету без відлуння в `aldapctl` (§33.1) | BSD-3-Clause |
| `github.com/kardianos/service` | Служба Windows/systemd/launchd | zlib |
| `github.com/prometheus/client_golang` | /metrics | Apache-2.0 |
| `github.com/Microsoft/go-winio` | IPC через named pipe на Windows (ACL) | MIT |
| `golang.org/x/sys` | Windows: права теки сховища і службовий запис процесу (§42.10); Linux: обмеження вихідних з'єднань вебконтейнера (§43.5) | BSD-3-Clause |
| `github.com/zitadel/oidc/v3` | OpenID Connect, бік постачальника входу (§46.7, з етапу 39) | Apache-2.0 |
| `github.com/zitadel/saml` | SAML 2.0, бік постачальника входу (§46.8, з етапу 39); не старіша за v0.4.2 | Apache-2.0 |
| `github.com/oschwald/maxminddb-golang/v2` | Читання бази країн у форматі MMDB (§44.2, з етапу 41) | ISC |
| `go.etcd.io/bbolt` | Вбудоване сховище ключ-значення (`internal/store`) | MIT |
| `golang.org/x/crypto` (`argon2`) | Хешування паролів Insigno | BSD-3 |
| `rsc.io/qr` | QR для підключення 2FA (вибір — `docs/DECISIONS.md`) | BSD-3 |
| `golang.org/x/crypto` (`bcrypt`, `md4`) | Імпортовані хеші (§26.3), NT-хеш (§26.5) | BSD-3 |
| `golang.org/x/crypto` (`ssh`) | Перевірка ключів SSH (§25.6); модуль той самий | BSD-3 |
| Реалізація SHA-crypt (`$5$`, `$6$`) | Імпортовані хеші; бібліотека з перевіреною ліцензією або власний код — вибір на етапі реалізації | — |
| Власний список слів (дані, не код) | Список слів генератора паролів: 7 776 англійських слів, складений у проєкті | ліцензія проєкту |
| стандартна бібліотека | HTTP, SMTP, TLS, шаблони, crypto | BSD-3 |

**Правило:** нову залежність можна додати лише з ліцензією MIT/BSD/ISC/Apache-2.0/zlib (без copyleft GPL/AGPL/LGPL/MPL; інша — лише за рішенням власника). `make licenses` генерує `THIRD_PARTY_LICENSES.md`, CI перевіряє allowlist. Дані (списки слів) допускаються також під CC BY із зазначенням авторства в `THIRD_PARTY_LICENSES.md` і на сторінці ліцензій.

---

## 3. Конфігурація

### 3.1 Джерела і пріоритет (вищий перекриває нижчий)
1. Змінні середовища `ALDAP_*`.
2. Файли секретів (`*_file`).
3. `aldap.toml` (+ `include`).
4. Вбудовані дефолти.

### 3.2 Секрети
Будь-який чутливий ключ `X` приймає три форми (взаємовиключні, валідатор забороняє більше однієї):
- `X = "value"` — inline (дозволено, але `aldap check` попереджає);
- `X_file = "/run/secrets/name"` — прочитати файл, обрізати кінцевий `\n`;
- `X_env = "VAR_NAME"` — прочитати змінну середовища.

Чутливі ключі: `bind_password`, `client_bind.password`, `api.tokens[].token`, `notify.*.token`, `notify.*.bot_token`, `notify.email.password`, `events.webhook.hmac_secret`, `tls.key` (шлях — не секрет, вміст — так).

Значення секретів ніколи не потрапляють у логи, події, API-відповіді (`GET /v1/config` повертає `"***"`), `aldapctl bundle`.

### 3.3 Змінні середовища
Схема: `ALDAP_<SECTION>_<KEY>`; вкладені секції через `_`; індексовані — через ім'я: `ALDAP_UPSTREAM_<NAME>_<KEY>`, `ALDAP_PROFILE_<NAME>_<KEY>`. Імена upstream/profile у env — верхній регістр, дефіс → `_`. Списки — через кому. Приклади:
```
ALDAP_UPSTREAM_AD_MAIN_SERVERS=ldaps://dc1.corp.local:636,ldaps://dc2.corp.local:636
ALDAP_UPSTREAM_AD_MAIN_BIND_PASSWORD_FILE=/run/secrets/ad_pass
ALDAP_PROFILE_APP_LISTEN=:636
ALDAP_API_ENABLED=true
```
Мінімальна конфігурація повністю через env (без toml) має бути можливою для одного upstream і одного профілю.

### 3.4 Повний приклад `aldap.toml`
Файл `aldap.toml.example` у репозиторії є нормативним прикладом; кожен ключ там має коментар. Нижче — семантика секцій.

#### `[server]`
| Ключ | Тип | Дефолт | Опис |
|---|---|---|---|
| `log_level` | string | `info` | `debug/info/warn/error` |
| `log_format` | string | `text` | `text/json` |
| `ipc_socket` | string | `/run/aldap/aldap.sock` (Linux), `\\.\pipe\aldap` (Windows) | локальний канал для `aldapctl` без токена; права 0600 |
| `shutdown_timeout` | duration | `30s` | graceful drain |
| `max_connections` | int | `1024` | глобальний ліміт одночасних клієнтських з'єднань |
| `include` | []string | `[]` | glob-шаблони додаткових TOML (профілі/upstream'и окремими файлами) у теці цього файлу або нижче: інша тека — помилка. Кожен — звичайний файл до 4 МіБ; повідомлення про помилку не цитує його вмісту. Дублювання імен — помилка. |

#### `[tls]` (глобальні дефолти для listener'ів, профіль перевизначає)
| Ключ | Опис |
|---|---|
| `mode` | `builtin-ca` (дефолт) або `external` |
| `ca_dir` | каталог вбудованого CA (`ca.crt`, `ca.key` 0600). Створюється `aldap gen-ca` або автоматично при першому старті, якщо `auto_init = true` |
| `cert`, `key` | шляхи для `external` |
| `auto_renew_before` | duration, дефолт `720h` (30 днів): перевипуск вбудованим CA |
| `expiry_alert_before` | duration, дефолт `336h` (14 днів): подія `cert_expiring` |
| `san` | []string додаткові SAN (DNS/IP) для серверного сертифіката |
| `min_version` | `1.2` (дефолт) / `1.3` |
| `client_auth` | `none` (дефолт) / `request` / `require` (mTLS від застосунків) + `client_ca` |

#### `[upstream.<name>]`
| Ключ | Опис |
|---|---|
| `servers` | []string URL у порядку пріоритету: `ldap://host:389`, `ldaps://host:636`. Схема визначає транспорт. |
| `starttls` | bool, для `ldap://` — підняти StartTLS; `starttls_required = true` → без StartTLS не працювати |
| `tls_ca_file` | CA для перевірки сертифіката upstream |
| `tls_insecure_skip_verify` | bool, дефолт `false`. При `true` — WARN у лог при кожному старті і подія `insecure_config` |
| `tls_server_name` | SNI/перевірка імені, якщо відрізняється від host |
| `bind_dn`, `bind_password[_file|_env]` | сервісний акаунт для пошуку. Тільки читання. |
| `base_dn` | корінь каталогу (для RootDSE/валідації bases у профілях) |
| `kind` | `ad` (дефолт) / `generic`. Для `ad` вмикаються AD-специфіки: `objectCategory`, `userAccountControl`, bit-матчі `:1.2.840.113556.1.4.803:`, `memberOf`, `LDAP_MATCHING_RULE_IN_CHAIN` для nested groups, paged control обов'язковий, referrals ігноруються. |
| `id_attribute` | лише для `kind = "generic"` (для `ad` — помилка валідації): атрибут зі сталим унікальним значенням акаунта (`entryUUID`, `nsUniqueId`, `ipaUniqueID`). Ним ключуються записи акаунта у сховищі (§16.1). Порожнє (дефолт) — ключ за DN; за наявності `[store]` `aldap check` і «Огляд» консолі попереджають. Діє в `vault` і в `proxy` із `[store]`; без `[store]` ключувати нічого, і `aldap check` каже, що атрибут не діє. Значення не повторюється ні в одному з каталогів `generic` (§16.1). Два каталоги `generic` без `id_attribute`, у яких `base_dn` чи основа профілю одного збігається з такою іншого або лежить у ній, — помилка в `vault` і попередження в `proxy` із `[store]`; каталоги зі спільним сервером у `servers` — той самий каталог, і їх це не стосується |
| `disabled_filter` | лише для `kind = "generic"` (для `ad` — помилка валідації): фільтр RFC 4515, що позначає вимкнений акаунт, напр. `(nsAccountLock=TRUE)` або `(pwdAccountLockedTime=*)`. Акаунт, що під нього підпадає, вимкнений (§17.2, `reason=disabled`): у `vault` — за копією каталогу після найближчої синхронізації, у `proxy` — під час bind. Порожнє (дефолт) — стан не перевіряється; за наявності `[store]` `aldap check` і «Огляд» консолі попереджають |
| `health_interval` | duration, дефолт `10s` |
| `health_check` | `rootdse` (дефолт) / `bind` / `search`. `bind` = bind сервісним акаунтом; `search` = bind + пошук `(objectClass=*)` base scope по `base_dn`. |
| `failover.fail_threshold` | int, дефолт `3` послідовних невдач → сервер `down` |
| `failover.recover_threshold` | int, дефолт `2` послідовних успіхів → `up` |
| `failover.prefer_primary` | bool, дефолт `true` — повертатись на перший живий у списку |
| `pool.size` | int, дефолт `4` з'єднань на сервер |
| `pool.max_idle` | duration, дефолт `5m` |
| `timeouts.connect/bind/search` | duration, дефолти `5s/5s/30s` |
| `page_size` | int, дефолт `500` |
| `audit_service_account` | bool, дефолт `true`: при старті перевірити, чи не входить сервісний акаунт, прямо, через інші групи чи як в основну групу (`primaryGroupID`), до `Domain Admins`/`Enterprise Admins`/`Administrators`/`Account Operators` → WARN + подія `insecure_config`. Групи визначаються за сталими SID (RID 512 і 519 домену, `S-1-5-32-544`, `S-1-5-32-548`), а не за назвами. Для `kind = "generic"` адміністративні групи невідомі: журнал і `aldap check --online` кажуть «не перевірено». Те саме з WARN — коли сервісний акаунт не може прочитати власні SID чи основну групу або каталог не відповів за 30 спроб |

#### `[ratelimit]` (глобально; `[profile.<name>.ratelimit]` перевизначає будь-який ключ)
| Ключ | Дефолт | Опис |
|---|---|---|
| `enabled` | `true` | |
| `ip.max_failures` | `100` | різних облікових записів із хибним паролем з IP за `ip.window` в одному застосунку; блокує адресу лише в цьому застосунку (§38.2) |
| `ip.web_max_failures` | `20` | те саме для сторінки користувача й консолі (§42.6); лише глобально |
| `ip.window` | `5m` | |
| `ip.lock_duration` | `15m` | |
| `ip.bind_rps` | `10` | token bucket, burst = `ip.bind_burst` (`20`) |
| `ip.search_rps` | `50` | burst `100` |
| `account.max_failures` | `3` | хибних паролів облікового запису в одному застосунку; блокує вхід лише в цей застосунок (§38.1) |
| `account_total.max_failures`, `.window`, `.lock_duration` | `10`, `10m`, `15m` | хибних паролів облікового запису в усіх застосунках разом; блокує всюди (§38.1); лише глобально |
| `account_directory.max_failures`, `.window`, `.lock_duration` | `4`, `35m`, `35m` | хибних паролів каталогу в усіх застосунках разом; **має бути менше за lockout threshold в AD**, а строки — довші за скидання його лічильника; `aldap check` попереджає, якщо ≥ 5 або строк коротший за `30m` (§38.1); лише глобально |
| `account.window` | `10m` | |
| `account.lock_duration` | `15m` | |
| `negative_cache_ttl` | `60s` | пара (акаунт, SHA-256(salt‖пароль)) після невдачі не ходить в upstream |
| `delay.base` | `250ms` | затримка після 1-ї невдачі; зростає ×2 до `delay.max` (`4s`) |
| `constant_time_bind_fail` | `true` | вирівняти час відповіді на будь-який невдалий bind до `p95` успішних (анти-enumeration) |
| `lock_response` | `invalidCredentials` | або `busy` |
| `allow_cidrs` | `[]` | IP без лімітів (сервісні джерела) |
| `allow_accounts` | `[]` | акаунти без блокування (сервісні) |
| `tarpit.enabled` | `false` | для IP у стані `attack`: тримати з'єднання, відповідати з затримкою `tarpit.delay` (`30s`), ліміт `tarpit.max_conns` (`64`) |
| `lockdown.auto` | `false` | авто-lockdown при події `attack_start` рівня `high` |
| `lockdown.allow_cidrs`, `lockdown.allow_accounts` | | хто працює під час lockdown; решта — відмова без upstream |

Стан: лише в пам'яті. При рестарті скидається. `aldapctl locks` показує, `aldapctl unlock` знімає.

#### `[ids]` — детектори (усі `enabled` за замовчуванням, крім `fingerprint`)
| Детектор | Параметри | Подія |
|---|---|---|
| `spray` | `window=10m`, `min_accounts=5`, `same_password_hash=true` | `attack_start{kind=spray}` |
| `stuffing` | `window=5m`, `min_pairs=20` з одного IP | `attack_start{kind=stuffing}` |
| `slow_brute` | `window=6h`, `min_failures=30`, `max_rate_per_min=2` | `attack_start{kind=slow_brute}` |
| `enumeration` | послідовні bind'и по ≥`min_accounts=10` різних акаунтах без успіху | `attack_start{kind=enumeration}` |
| `recon` | сигнатури у пошуках: `(objectClass=*)` subtree від кореня; запит `nTSecurityDescriptor`, `sIDHistory`, `trustPartner`, `msDS-*`, `adminCount`, масовий `servicePrincipalName`; base поза профілем | `recon{signature}` |
| `anomaly` | базова лінія на профіль: множина IP, фільтрів (нормалізований AST), bases, атрибутів, RPS p95. Навчання `learn_for=24h` після старту або `aldapctl baseline learn`; після — відхилення → `anomaly{reason}` | `anomaly` |
| `honeytoken` | список акаунтів у профілі `honeytokens=[...]`; bind/search по них | `honeytoken` + негайний `lock_ip` |
| `fingerprint` | TLS ClientHello (JA3-подібний хеш) + LDAP (версія, порядок controls, розмір BER першого пакета). Зміна відбитка на профілі → `anomaly{reason=fingerprint}` | `anomaly` |

Скільки детектори тримають у пам'яті, не залежить від тексту запитів: базова лінія зберігає хеші значень, а не значення, і не більше 100 000 на множину; на адресу — не більше 10 000 спроб і 10 000 імен, разом з іменами без успіху — за найдовше з вікон. Адреса без спроб у цьому вікні забувається. Хеш пароля живе, доки його порівнюють `spray` і `stuffing`; хеш правильного пароля не зберігається, якщо цим паролем не пробували інший акаунт.

`attack_summary` кожні `summary_interval=5m` під час атаки; `attack_end` після `quiet_period=15m` без спрацювань. Рівні: `low/medium/high` за кількістю/швидкістю.

#### `[profile.<name>]`
| Ключ | Опис |
|---|---|
| `listen` | `":636"` або `"10.0.0.5:636"`; кілька — список |
| `transport` | `ldaps` (дефолт для 636) / `ldap` / `starttls` / `ldap+starttls` (plain дозволений, StartTLS опційний). `starttls_required=true` → bind без TLS відхиляється `confidentialityRequired` |
| `tls.*` | перевизначення `[tls]` |
| `upstream` | ім'я upstream |
| `mode` | `proxy` (дефолт) / `honeypot` (будь-який запит → `honeytoken` + lock) / `mock` (відповіді з `mock.file` TOML/CSV без upstream) |
| `virtual_base` | DN, який бачить клієнт, напр. `ou=app,dc=aldap`. Усі DN у відповідях переписуються під нього; вхідні bases поза ним → `noSuchObject` |
| `bases` | []string реальні DN upstream для пошуку користувачів (субдерева, scope `sub`) |
| `sources` | масив таблиць `{ base, filter }` — піддерево upstream із власним фільтром: користувачі `base` мають пройти `filter` профілю **і** `filter` джерела (AND), а також NOT `exclude_filter`. `filter` опційний: без нього джерело еквівалентне елементу `bases`. Можна поєднувати з `bases`. Одне піддерево двічі — помилка; вкладені піддерева — помилка, якщо хоч одне з них має фільтр; `base` — під `upstream.base_dn`, якщо той заданий. З environment не задається |
| `filter` | обов'язковий фільтр, AND-ується до будь-якого клієнтського; дефолт для `kind=ad`: `(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))` |
| `exclude_filter` | опційний, NOT-ується |
| `attrs.allow` | allowlist атрибутів, які віддаються. `*` заборонено. Операційні атрибути — тільки якщо перелічені |
| `attrs.map` | таблиця `client_name = "upstream_name"`: `uid = "sAMAccountName"`, `mail = "mail"` |
| `attrs.computed` | таблиця `name = "go-template"`: `mail = "{{ or .mail (printf \"%s@corp.local\" .sAMAccountName) }}"`, `displayName = "{{ .sn }} {{ .givenName }}"`. Доступні функції: `or`, `printf`, `lower`, `upper`, `trim`, `default`, `first`, `join`, `regexReplace` |
| `attrs.mask` | таблиця `name = "pattern"`: `telephoneNumber = "***{last4}"`, `mail = "{first1}***@{domain}"` |
| `objectclass.map` | `user = "inetOrgPerson"` тощо |
| `rdn_attr` | атрибут для RDN у віртуальних DN, дефолт `cn`; користувач → `cn=<rdn_attr>,ou=users,<virtual_base>` |
| `client_bind.dn`, `client_bind.password[_file|_env]` | локальний сервісний логін застосунку. Якщо не задано — сервісний bind застосунку неможливий, лише user bind |
| `user_bind.allow` | `true` (дефолт): прокидати bind користувачів в upstream. Форми: UPN, `DOMAIN\user`, sAMAccountName, DN у віртуальній базі; усі, крім UPN, прив'язуються за реальним DN акаунта (§4.3). `user_bind.default_domain` приймається для сумісності й не діє (`aldap check` попереджає) |
| `user_bind.require_membership` | опційно: лише користувачі вибірки профілю (піддерево `bases`/`sources` і ефективний фільтр свого джерела). Без нього bind за UPN/`DOMAIN\user`/sAMAccountName доходить до upstream і для акаунта поза вибіркою — `aldap check` попереджає, якщо задано `exclude_filter`, нестандартний `filter` або фільтр джерела |
| `anonymous_bind` | `false` (дефолт) |
| `groups.<gname>` | віртуальні групи, див. 4.4 |
| `nested_groups` | bool: транзитивний `memberOf` (для `ad` — через `LDAP_MATCHING_RULE_IN_CHAIN`; для `generic` — рекурсія з лімітом глибини `nested_depth=10`) |
| `honeytokens` | []string акаунтів-пасток (віддаються в пошуку як звичайні користувачі з правдоподібними атрибутами з `honeytoken_template`) |
| `cache.mode` | `none` / `ttl` / `replica` (див. 5) |
| `limits.max_result_size` | дефолт `5000` |
| `limits.max_filter_depth` | `20`; `limits.max_filter_len` `4096`; `limits.max_request_bytes` `1MiB` |
| `limits.max_conns_per_ip` | `32` |
| `limits.idle_timeout` | `10m` |
| `ratelimit.*` | перевизначення |
| `shadow.filter`, `shadow.bases` | тіньові правила: виконуються паралельно, у лог/подію `shadow_diff` іде різниця, клієнт бачить основні. `shadow.bases` замінює `bases`; `sources` із фільтрами лишаються (перекриття з фільтрованим джерелом — помилка) |
| `record.enabled`, `record.file` | запис запитів (без паролів) у JSONL для replay |

#### `[events]`
| Ключ | Опис |
|---|---|
| `schema` | фіксовано `aldap.event.v1` (інформаційно) |
| `buffer_size` | кільцевий буфер у пам'яті, дефолт `100000` подій; займає не більше 2 КіБ на подію цього числа: довші події витісняють по кілька старих. Одна подія — щонайбільше 64 КіБ, скорочена має `truncated: true` |
| `hash_accounts` | bool: замінити `account` на `sha256(salt‖account)`; `salt_file`. Те саме з іменами людей у полях `data`: ім'я — хеш, `upstream_dn` вилучається, значення DN і фільтрів — `?`; спосіб приховування визначає поле, а не вміст значення. Лишаються імена адміністраторів і токенів, що виконали дію (`by`), застосунків і підрозділів |
| `include` / `exclude` | списки типів подій (глобальний фільтр) |
| `[events.stdout]` | `enabled`, `format=json`; зі `[store]` за замовчуванням вимкнено, а ввімкнений має місце одержувача (§47.5, §47.6) |
| `[events.file]` | `path`, `max_size_mb=100`, `max_files=10`, `compress=true`; файл на добу і строк — §47.6 |
| `[events.syslog]` | `network=udp/tcp/unix/tls`, `address`, `facility`, `tls_ca_file`, RFC5424; нешифроване з'єднання з іншим вузлом — лише з `allow_plaintext` (§42.9); `data_location` (§47.5) |
| `[[events.webhook]]` | `url`, `events=[...]`, `batch_size=100`, `batch_interval=2s`, `timeout=5s`, `retry.max=5`, `retry.backoff=1s..60s`, `hmac_secret[_file]` → заголовок `X-ALDAP-Signature: sha256=<hex>`, `headers={}`, `tls_ca_file`, `queue_size=10000`, `on_overflow=drop_oldest/block`; `data_location` (§47.5) |

#### `[notify]` та `[[notify.channel]]`
| Ключ | Опис |
|---|---|
| `cooldown` | дефолт `10m` на (канал, тип події, ключ). Ключ визначено для кожного типу події; подання запиту, порушення, зміна налаштувань і нагадування, яке надсилається один раз, — кожне окремий випадок, і пауза їх не затримує (`docs/notify.md`) |
| `digest_interval` | `15m`: під час атаки — зведення замість окремих повідомлень |
| `channel.name`, `channel.type` | `telegram` / `virola` / `ntfy` / `email` / `webhook` |
| `channel.events` | список подій; дефолт `["attack_start","attack_summary","attack_end","lock_account","upstream_down","upstream_up","cert_expiring","honeytoken","lockdown"]` |
| `channel.min_level` | `low/medium/high` |
| `channel.template_dir` | перевизначення вбудованих шаблонів |
| **telegram** | `bot_token[_file]`, `chat_id`, `parse_mode=MarkdownV2`, `api_base` (дефолт `https://api.telegram.org`) |
| **virola** | `base_url` (`https://host:port`), `token[_file]` (Web API Access Token; заголовок `Authorization: Bearer <token>`), `room_id` або `user_id`; запит `POST /api/v1/rooms/{room_id}/messages` або `POST /api/v1/users/{user_id}/messages` з тілом `{"content": "..."}`; `path_template` — опційне перевизначення шляху з `{room_id}`/`{user_id}`; `tls_ca_file`, `tls_insecure_skip_verify` |
| **ntfy** | `server` (`https://host[:port][/path]`), `topic`, `token[_file]` (необов'язковий; заголовок `Authorization: Bearer <token>`), `priority` (1–5, без значення — пріоритет сервера); запит `POST {server}/` з тілом `{"topic", "title", "message", "priority"}` (публікація JSON за документацією ntfy) |
| **email** | `smtp_host`, `smtp_port`, `tls=starttls/tls/none`, `username`, `password[_file]`, `from`, `to=[...]`, `subject_template` |
| **webhook** | `url`, `method=POST`, `headers`, `body_template` (Go text/template → будь-який JSON), `hmac_secret[_file]`, `timeout`, `retry.*` |

**Сповіщення не містять персональних даних.** Повідомлення йде через сторонній сервіс (месенджер, сервер push-сповіщень, поштовий сервіс), тож у ньому немає імені акаунта чи його хешу, адреси й порту клієнта, ідентифікатора з'єднання, DN, імені людини (зокрема адміністратора) і тексту, який ввела людина; замість переліку адрес атаки — їх кількість. Сповіщення каже, що сталося, де й скільки: тип і рівень події, час, профіль, каталог і його сервер, коди причин, числа. Подробиці — у консолі й журналі подій.
Шаблони (вбудовані, `template_dir`, `subject_template`, `body_template`) і тіло вебхука за замовчуванням отримують подію (розділ 6) без цих полів, з полями `data`, дозволеними для її типу (`docs/notify.md`), + `Hostname`, `Version`. Експорт подій `[events]` — журнал для систем організації, а не сповіщення; цього правила він не змінює. Події, суть яких — пароль однієї людини (`password_breached`, `password_must_change`), у `events` каналу — помилка `aldap check`: канали отримують їх зведення без імен (`breached_passwords_found`, §31.9).

#### `[api]`
| Ключ | Опис |
|---|---|
| `enabled` | дефолт `false` (IPC-сокет для `aldapctl` працює завжди) |
| `listen` | `127.0.0.1:8636` |
| `tls.cert/key` або `tls.builtin=true` | **обов'язково**, якщо `listen` не loopback; інакше старт відхиляється |
| `client_auth` | mTLS: `none/require` + `client_ca` |
| `[[api.token]]` | `name`, `token[_file]` (мін. 32 байти), `scopes=["events:read","locks:read","locks:write","status:read","admin"]`, `allow_cidrs` |
| `rate_limit_rps` | `50` |
| `metrics.enabled` | `true`; `metrics.listen` окремо (дефолт той самий); `/metrics` вимагає scope `status:read` або `metrics.public=true` |
| `cors` | вимкнено |

### 3.5 Валідація (`aldap check`)
Повертає ненульовий код і список помилок/попереджень. Перевіряє:
- синтаксис TOML, невідомі ключі (помилка), типи;
- унікальність імен, портів, `virtual_base`;
- парсинг усіх фільтрів (RFC 4515) і DN;
- секрети: не більше одного джерела, файли існують і читаються, права файлів ≤ 0640 (warn);
- TLS: сертифікати читаються, строк дії, SAN містить listen-хости (warn);
- `account_directory.max_failures` ≥ 5, `account_directory.window` чи `.lock_duration` < `30m`, `ip.web_max_failures` > `ip.max_failures` → warn; пароль `client_bind`, коротший за 20 символів → warn; `tls_insecure_skip_verify=true` → warn; `transport=ldap` без StartTLS → warn; inline-пароль → warn;
- `--online`: з'єднання з кожним upstream, bind, RootDSE, тестовий пошук по кожному `bases` і `sources[].base` (читання самого об'єкта бази, без атрибутів), аудит прав сервісного акаунта; у `standalone` — назви власного каталогу (§25.2), про які відповідає запущений сервер;
- `--profile <name> --as-client`: емуляція клієнтського запиту і вивід, що клієнт побачить.

### 3.6 Hot reload
`SIGHUP`, `POST /v1/reload`, `aldapctl reload`. Нова конфігурація валідується; при помилці стара лишається, подія `config_reload{ok=false}`. Зміна `listen` — відкриває/закриває listener'и без розриву решти; адресу, якої в новій конфігурації немає, закрито ще до відповіді на перечитування чи на видалення застосунку: нових з'єднань і запитів на ній уже немає, а розпочаті запити завершуються у фоні в межах `shutdown_timeout`; зміна правил профілю — атомарна (нові з'єднання/запити бачать нові правила; поточні запити завершуються за старими). Стан rate limit не скидається. З'єднання технічного логіна закриваються, коли його пароль змінено у файлі чи в консолі: поточний запит завершується, далі застосунок входить заново; з'єднання людей не зачіпаються. Токени API й вебконтейнерів ядро читає та перевіряє до того, як прийняти конфігурацію: токен, який не можна використати, — відмова з назвою ключа, і чинною лишається попередня конфігурація повністю. Відкритий потік подій закривається, щойно його токен прибрано, звужено чи закрито для його адреси. Приймачі подій і сповіщень перемикаються лише після прийняття; перечитування не чекає приймача, який не відповідає. Розпочате перечитування завершується й тоді, коли той, хто його попросив, відʼєднався.

---

## 4. Віртуальний каталог

### 4.1 Модель
Клієнт бачить дерево:
```
<virtual_base>                      objectClass: organizationalUnit (або domain)
├── ou=users,<virtual_base>         користувачі
│   └── cn=<rdn>,ou=users,...       кожен — з атрибутами за allow/map/computed/mask
└── ou=groups,<virtual_base>        віртуальні групи
    └── cn=<gname>,ou=groups,...    member: DN користувачів у віртуальній базі
```
RootDSE віддає Insigno: `namingContexts` = усі `virtual_base` активних профілів на цьому listener'і (зазвичай один), `supportedLDAPVersion=3`, `supportedControl` = paged results (1.2.840.113556.1.4.319) + те, що Insigno реально підтримує, `supportedSASLMechanisms` порожньо, `vendorName=ALDAP`.
Службове поле запиту (control), позначене критичним, якого Insigno не підтримує для цієї операції, — відмова `unavailableCriticalExtension` без виконання операції, крім unbind і abandon (RFC 4511 §4.1.11); підтримується лише paged results у пошуку. Некритичне поле ігнорується.
Subschema не емулюється повністю: `cn=Subschema` повертає мінімальний набір (objectClasses/attributeTypes, що використовуються у профілі), оскільки деякі клієнти його читають.

### 4.2 Обробка Search
1. **Валідація**: розмір запиту, глибина/довжина фільтра, base у межах `virtual_base`, scope.
2. **Класифікація base**: RootDSE → локальна відповідь; `<virtual_base>` / `ou=users` / `ou=groups` → відповідні гілки; `cn=...,ou=groups` → одна група; `cn=...,ou=users` → один користувач (RDN → пошук в upstream за `rdn_attr`). DN називає рівно один запис (RFC 4511 §4.5.1.2): `cn=...+objectGUID=<hex>` — лише людину з цим ідентифікатором; `cn=...`, яке мають кілька людей, і невідомий ідентифікатор — `noSuchObject`, bind — `invalidCredentials`. Інший RDN — поза деревом.
3. **Переписування фільтра**: парсинг у AST → мапінг імен атрибутів (client→upstream за `attrs.map`, зворотний для computed/virtual-атрибутів: фільтр по computed-атрибуту обчислюється пост-фактум на стороні Insigno, по `memberOf` віртуальної групи — через membership-набір групи); атрибут поза `attrs.allow`+`attrs.map`+computed → для `recon` подія і фільтр-терм замінюється на `FALSE` (а не помилка — щоб не підказувати схему); AND з `filter`, AND з фільтром джерела (`sources[].filter`), AND NOT з `exclude_filter` — **ефективний фільтр** джерела, що будується в одному місці (`profile.Rules.Restrict`) на AST, ніколи конкатенацією рядків.
4. **Виконання**: для кожного піддерева (`bases`, потім `sources`) — paged search з ефективним фільтром цього піддерева в upstream із запитом тільки тих upstream-атрибутів, що потрібні для allow/map/computed/mask + `distinguishedName`,`objectGUID`,`memberOf` (якщо потрібно). Паралельно по bases, ліміт `limits.upstream_parallel=4`. Якщо профіль має фільтроване джерело, Insigno читає з upstream базу кожного такого джерела (base scope, без атрибутів, кеш 5 хв). Запис, що лежить під фільтрованим джерелом за налаштованим написанням бази або за написанням, яке повернув каталог, повертається лише із запиту цього джерела. Якщо каталог не знаходить базу (noSuchObject, зокрема прихованої ACL), не повертає її запису або повертає DN, який Insigno не розбирає, пошук відхиляється. Інша помилка читання зберігає попереднє читання; без нього пошук відхиляється.
5. **Злиття**: дедуплікація по `objectGUID` (AD) або по upstream DN (`generic`); порядок — стабільний (за DN).
6. **Трансформація**: map → computed → mask → objectclass.map → переписування DN у віртуальний (user DN = `cn=<rdn_attr value>,ou=users,<virtual_base>`; колізії RDN → суфікс `+objectGUID` і WARN). `memberOf` = віртуальні групи, де користувач є членом.
7. **Пост-фільтрація** по термах, які не можна було виконати в upstream (computed, virtual memberOf).
8. **Ліміти**: `sizeLimit` клієнта і `limits.max_result_size` → `sizeLimitExceeded`. Paged results до клієнта підтримуються (cookie — opaque, прив'язаний до з'єднання; зберігаємо вже злитий результат у пам'яті з'єднання до завершення/таймауту).
9. **Події**: `search` (profile, conn_id, base, scope, filter_norm, attrs_requested, attrs_denied, results, upstream_queries, duration_ms, cache_hit).

### 4.3 Обробка Bind
- **Anonymous** → `invalidCredentials`, подія `bind_fail{reason=anonymous}` (якщо `anonymous_bind=false`).
- **Client bind** (DN == `client_bind.dn`): перевірка пароля constant-time (bcrypt/argon2id хеш у пам'яті з конфіг-значення). Успіх → сесія з правами «пошук по профілю».
- **User bind**: нормалізація ідентифікатора:
  - UPN `user@realm` → в upstream як є;
  - `DOMAIN\user` і `sAMAccountName` без домену → пошук сервісним акаунтом `(sAMAccountName=user)` (`uid` для `kind=generic`) без фільтрів профілю під `base_dn` upstream і під кожним піддеревом профілю поза ним; рівно один акаунт → bind його DN; жодного або кілька → `invalidCredentials`, `bind_fail{reason=unknown_account}` без bind в upstream. `DOMAIN` не використовується. Ім'я не переписується в `user@<домен>`: AD прив'язує такий UPN до власника явного `userPrincipalName`, а не до акаунта з цим sAMAccountName (MS-ADTS 5.1.1.1.1), тож сесія, події й `require_membership` стосувалися б іншого акаунта;
  - віртуальний DN `cn=...,ou=users,<virtual_base>` → пошук сервісним акаунтом користувача за `rdn_attr`, узяти реальний DN → bind цим DN.
  - Перед походом в upstream: rate limit (IP/акаунт), negative cache, lockdown, honeytoken.
  - Bind в upstream — окремим з'єднанням з пулу «bind-only» (не змішувати із сервісним), після відповіді з'єднання повертається в пул (re-bind сервісним) або закривається.
  - Опційно `user_bind.require_membership`: після успіху — перевірка, що акаунт, DN якого використано для bind (для UPN — власник цього `userPrincipalName`), входить у вибірку профілю; не пройшов → `invalidCredentials`, подія `bind_fail{reason=not_member}`.
- Коди помилок upstream (`invalidCredentials`, `AcceptSecurityContext error, data 52e/533/775/701/773`) мапляться: 52e → невірний пароль; 533 (disabled), 775 (locked), 701 (expired — строк дії акаунта), 532 (password expired — строк дії пароля), 773 (must change) → клієнту `invalidCredentials`, в подію — справжня причина `reason=disabled|locked_in_ad|expired|password_expired|must_change`. **Важливо:** `locked_in_ad` → подія рівня `medium` (перебір дійшов до AD).
- Відмова каталогу, що стосується з'єднання чи сервера, а не акаунта, — `protocolError` (2), `authMethodNotSupported` (7), `strongerAuthRequired` (8, підпис LDAP в AD), `confidentialityRequired` (13), — обробляється як недоступний сервер: клієнту `unavailable` («directory unavailable»), подія `bind_fail{reason=upstream_error}`, rate limit її не рахує ні за адресою, ні за акаунтом, negative cache не запам'ятовує; у журнал — WARN з кодом результату LDAP, без пароля. Сервер не позначається `down`, bind не повторюється на іншому сервері. Будь-яка інша відповідь, що не є `invalidCredentials` і не помилкою з'єднання, — клієнту `invalidCredentials` з тією самою подією, журналом і обробкою лімітами: каталоги відповідають іншими кодами й про стан чи існування акаунта до перевірки пароля (389 Directory Server: `unwillingToPerform` — вимкнений акаунт, `constraintViolation` — заблокований політикою паролів, `noSuchObject` — невідомий користувач PAM pass-through), тож інша відповідь розкрила б, які акаунти існують.
- `constant_time_bind_fail`: невдалі відповіді віддаються не раніше, ніж через ковзний p95 тривалості успішних bind'ів.

### 4.4 Віртуальні групи
```toml
[profile.app.groups.app-users]
description = "All app users"
objectclass = "groupOfNames"        # або "group" (AD-подібно), "posixGroup"
gid_number  = 10001                  # для posixGroup
[profile.app.groups.app-users.members]
bases      = ["OU=Office,DC=corp,DC=local", "CN=Users,DC=corp,DC=local"]   # дефолт: profile.bases
filter     = "(&(objectCategory=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"  # дефолт: profile.filter
ad_groups  = ["CN=Staff,OU=Groups,DC=corp,DC=local"]   # члени реальних груп (з nested за profile.nested_groups)
include    = ["admin@corp.local"]    # явно додати
exclude    = ["svc-backup@corp.local"]
```
Членство = (користувачі за `bases`+`filter`) ∪ (члени `ad_groups`) ∪ `include` − `exclude`, і обов'язково ∩ (користувачі, що проходять `profile.filter`).
З `sources`: члени `ad_groups` і `include` — лише з вибірки профілю (піддерево `bases`/`sources` + ефективний фільтр свого джерела). `members.bases` поза фільтрованими джерелами вибирає як і раніше (`profile.filter`, де б не лежала база); користувач під фільтрованим джерелом потрапляє в групу лише через фільтр цього джерела (база всередині джерела шукається з його фільтром; база, що містить джерело, відкидає записи під ним за DN і шукає джерело з його фільтром).
Membership обчислюється ліниво і кешується за `cache` профілю (для `none` — TTL `groups.ttl=60s` мінімум, щоб `member`/`memberOf` були узгоджені в межах одного запиту). `member` — віртуальні DN; `memberOf` у користувачів — віртуальні DN груп. Пошук `(member=<dn>)` і `(memberOf=<dn>)` підтримується.

### 4.5 Honeytokens
`honeytokens = ["h.petrenko@corp.local", "backup-admin@corp.local"]`. Генеруються як користувачі з атрибутами з `honeytoken_template` (cn/sn/givenName/mail/title — правдоподібні), потрапляють у пошук і у віртуальні групи (якщо `honeytoken_in_groups=true`). Будь-який bind по них або search з фільтром, що однозначно таргетує їх (`(sAMAccountName=...)`, `(mail=...)`, `(cn=...)`) → подія `honeytoken{level=high}` + `lock_ip` на `honeytoken_lock=24h`. Якщо `mode=honeypot` — увесь профіль є пасткою.

### 4.6 Маскування
Патерни: `{first<N>}`, `{last<N>}`, `{domain}`, `***`. Маскування відбувається після computed, фільтрація по маскованому атрибуту в upstream виконується по оригіналу (це свідомо: маскування — для відображення).

---

## 5. Кеш, репліка, failover

### 5.1 `cache.mode`
| Режим | Поведінка |
|---|---|
| `none` | кожен запит → upstream (крім group-membership TTL) |
| `ttl` | ключ = (profile, normalized filter, bases, attrs, scope, base), де filter — ефективний фільтр піддерева; зміна `sources` при reload скидає кеш профілю; `cache.ttl=60s`; `cache.max_entries=10000`; `cache.stale_while_down=true` — якщо всі сервери upstream `down`, віддавати протухлі записи до `cache.stale_max=1h` з подією `stale_served` |
| `replica` | фоновий повний sync профілю (усі `bases` і `sources` × ефективний фільтр свого піддерева, усі потрібні атрибути) кожні `cache.sync_interval=5m` у пам'ять; відповіді — тільки з пам'яті; `cache.sync_jitter=20%`; при невдачі sync — остання копія лишається, подія `replica_sync_failed`; синхронізація, обрізана лімітом розміру відповіді каталогу (`sizeLimitExceeded`), — невдача в будь-якому режимі (`replica_sync_failed{upstream_error}`): копію замінює лише повна синхронізація; `aldapctl sync <profile>` — примусово. User bind завжди йде в upstream (паролі не кешуються). |

### 5.2 Failover
Кожен сервер upstream має стан `up/down/unknown`, лічильники послідовних успіхів/невдач, останню помилку, p50/p95 латентність. Health-check — за `health_check`. Запит іде на перший `up` у порядку списку (`prefer_primary`) або round-robin (`strategy=roundrobin`). Невдача операції на сервері = невдача health (fail-fast), повторити на наступному `up` (лише для ідемпотентних: search, bind сервісним). User bind іде на наступний сервер лише тоді, коли пароль ще не надіслано: один вхід — щонайбільше один сервер з паролем. Втрачену відповідь (обрив, тайм-аут) рахує лічильник каталогу (§38.1). Події `upstream_down/up` з `server`, `reason`.

### 5.3 Graceful
SIGTERM/`aldapctl stop`: закрити listener'и, дочекатись активних запитів до `shutdown_timeout`, завершити з'єднання `unavailable` notice (RFC 4511 §4.4.1); записати події у stdout і файл, поставити останню печатку журналів, закрити сховище; останніми доставити черги syslog, вебхуків і сповіщень — разом не довше 10 секунд; зупинитись. Недоставлене рахується в журналі. Приймач, який не відповідає, зупинки не затримує, зокрема з `on_overflow = block`.

---

## 6. Події (`aldap.event.v1`)

Кожна подія — один JSON-об'єкт (JSONL). Усі поля `snake_case`. Обов'язкові: `schema`, `ts`, `id`, `event`, `level`, `host`.

```json
{
  "schema": "aldap.event.v1",
  "ts": "2026-10-18T10:21:33.412Z",
  "id": "01J9ZK3...ULID",
  "seq": 48213,
  "event": "bind_fail",
  "level": "low",
  "host": "aldap-01",
  "profile": "app",
  "conn_id": "c-7f3a",
  "client_ip": "10.0.5.12",
  "client_port": 51234,
  "tls": true,
  "account": "j.doe@corp.local",
  "account_hash": null,
  "reason": "invalid_password",
  "failures": 2,
  "upstream": "ad-main",
  "upstream_server": "ldaps://dc1.corp.local:636",
  "duration_ms": 42,
  "data": {}
}
```
`data` — специфічні поля події. Типи подій і їх `data`:

| event | level | data |
|---|---|---|
| `bind_ok` | low | `{bind_kind: client|user, upstream_dn}` |
| `bind_fail` | low/medium | `{reason: invalid_password|unknown_account|disabled|locked_in_ad|expired|password_expired|must_change|anonymous|not_member|upstream_error, failures}` |
| `bind_blocked` | medium | `{reason: ip_locked|account_locked|negative_cache|lockdown|rate_limited}` |
| `lock` | medium | `{target: ip|account, key, until, failures, source: ratelimit|ids|api|honeytoken}` |
| `unlock` | low | `{target, key, source: expiry|api}` |
| `attack_start` / `attack_summary` / `attack_end` | medium/high | `{kind, attack_id, ips[], accounts_count, failures, rate_per_min, first_seen, last_seen}` |
| `recon` | medium | `{signature, filter_norm, base, attrs}` |
| `anomaly` | medium | `{reason: new_ip|new_filter|new_base|new_attrs|rps_spike|fingerprint, observed, baseline}` |
| `honeytoken` | high | `{account, op: bind|search}` |
| `search` | low | `{base, scope, filter_norm, attrs_requested[], attrs_denied[], results, upstream_queries, cache_hit, denied_terms[]}` |
| `op_denied` | medium | `{op: add|modify|delete|modrdn|compare|extended, oid}` |
| `session_summary` | low | `{binds_ok, binds_fail, searches, results_total, denied, duration_ms, bytes_in, bytes_out, fingerprint, key_exchange}` (`key_exchange` — лише для з'єднання з TLS, §9) |
| `rate_limited` | low | `{target, key, rps}` |
| `tarpit` | low | `{ip, conns}` |
| `lockdown` | high | `{state: on|off, source}` |
| `upstream_down` / `upstream_up` | high/medium | `{server, reason, consecutive}`; `upstream_down` також `{state: down|refused, class, reason_code, ad_data}` (§32.4) |
| `upstream_service_bind_suspended` | high | `{server, reason_code, ad_data}` — bind службового облікового запису зупинено після відмови облікових даних (§32.4) |
| `stale_served` / `replica_sync_failed` / `replica_synced` | medium/low | `{age_s, entries}` |
| `cert_expiring` / `cert_renewed` | medium/low | `{subject, not_after, days_left}` |
| `config_reload` | low/medium/high | `{ok, errors[]}`; medium — значення консолі чекають, доки відкриється сховище (§33.6) |
| `insecure_config` | medium | `{what}`; `{what=plaintext_sink, key}` — з'єднання без шифрування, дозволене в конфігурації (§42.9) |
| `shadow_diff` | low | `{added[], removed[]}` (кількості + до 20 прикладів) |
| `startup` / `shutdown` | low | `{version, profiles[]}` |

Правила:
- Паролі, токени, cookie — ніколи. Фільтр логується нормалізованим (без значень? — ні: значення лишаються, бо потрібні IDS; але значення атрибутів `unicodePwd`/`userPassword` у фільтрі редагуються у `***`).
- `seq` монотонний у межах процесу; `GET /v1/events?after=<seq>`; `since` і `until` — лише час (§38.5).
- Схема описана у `docs/events.schema.json` (JSON Schema draft 2020-12); тест перевіряє всі події проти схеми.

---

## 7. API

OpenAPI 3.1 у `docs/openapi.yaml` (нормативний; код і тести звіряються з ним).

| Метод | Шлях | Scope | Опис |
|---|---|---|---|
| GET | `/v1/status` | status:read | версія, аптайм, профілі, upstream'и зі станами, лічильники |
| GET | `/v1/upstreams` | status:read | детально по серверах |
| GET | `/v1/profiles` | status:read | профілі без секретів |
| GET | `/v1/locks` | locks:read | активні блоки |
| POST | `/v1/locks` | locks:write | `{target: ip|account, key, duration, reason}` |
| DELETE | `/v1/locks/{target}/{key}` | locks:write | розблокувати |
| GET | `/v1/indicators` | locks:read | підозрілі IP/акаунти зі score, причинами, `first_seen/last_seen`; `?format=json|stix-lite|plain` |
| GET | `/v1/events` | events:read | `?after=<seq>&limit=1000&types=a,b` з буфера; відбір входів `account`, `address`, `app`, `result`, `since`, `until` — з історії входів (§38.5) |
| GET | `/v1/events/stream` | events:read | SSE, `Last-Event-ID` = seq |
| POST | `/v1/lockdown` | locks:write | `{state: on|off}` |
| GET | `/v1/config` | admin | конфіг з `***` замість секретів |
| PUT | `/v1/config` | admin | повний TOML у тілі; валідація; атомарний запис (`.tmp`+rename) + reload; бекап попереднього `aldap.toml.bak.<ts>` |
| POST | `/v1/reload` | admin | |
| POST | `/v1/profiles/{name}/sync` | admin | примусовий replica sync |
| POST | `/v1/profiles/{name}/test` | admin | `{base, scope, filter, attrs}` → що побачить клієнт + діагностика (`denied_terms`, `upstream_queries`) |
| POST | `/v1/baseline/{profile}/learn` | admin | `{duration}` |
| GET | `/metrics` | status:read / public | Prometheus |
| GET | `/healthz` | public | 200, якщо процес живий; `/readyz` — 200, якщо ≥1 upstream `up` для кожного профілю `proxy`; у `standalone` — якщо сховище відімкнено |

Автентифікація: `Authorization: Bearer <token>`; IPC-сокет — без токена, scope `admin`. Усі відповіді `application/json`; помилки `{error, code}`. Audit: кожен виклик зі scope `locks:write`/`admin` → подія `api_call{method,path,token_name,client_ip}`; відмова за токеном, правом чи адресою на будь-якому шляху → `api_denied` (§43.9).

---

## 8. `aldapctl` (CLI)

Підключення: `--socket` (дефолт IPC) або `--url https://host:8636 --token-file`.

**CLI:** `status`, `upstreams`, `profiles`, `locks [--json]`, `unlock <ip|account>`, `lock <ip|account> --for 1h`, `lockdown on|off`, `events [--follow] [--types]`, `indicators`, `reload`, `config get|set <file>`, `test <profile> --base --filter --attrs`, `sync <profile>`, `baseline learn <profile> --for 24h`, `record start|stop <profile>`, `replay <file> --profile`, `bundle --out aldap-bundle.tgz` (конфіг без секретів, останні 10k подій, версії, health, `go version`, метрики), `version`.

`aldapctl` без команди показує довідку. Текстовий інтерфейс (TUI) прибрано в етапі 33 (§33.1).

---

## 9. Безпека

- Процес: non-root (UID 65532 у DHI static), read-only FS, `cap_net_bind_service` або порти > 1024 з мапінгом у compose; seccomp-профіль `deploy/seccomp.json`.
- Обмін ключами TLS — типовий список Go: спершу постквантові гібриди (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), далі класичні. `CurvePreferences` не задається ніде — у ядрі, вебі, `aldapctl`, `aldap-keyholder`, `aldap-passwd` і клієнтах upstream (тест). Обмін ключами кожного з'єднання видно в метриках `tls_key_exchange_total` (клієнти) і `upstream_tls_key_exchange_total` (upstream) та в полі `key_exchange` події `session_summary`.
- TLS: мін. 1.2, набори шифрів — за §43.3, без RC4 і 3DES; серверний сертифікат ECDSA P-256 (дефолт) або RSA-2048 (`tls.key_type`), строк 825 днів (вбудований CA — 10 років); приватні ключі 0600.
- Паролі client_bind зберігаються у пам'яті як argon2id-хеш (параметри: t=3, m=64MiB, p=4), порівняння constant-time; у конфігурації — plaintext (бо застосунок все одно шле plaintext), але підтримується `client_bind.password_hash = "$argon2id$..."` як альтернатива.
- Пам'ять: паролі user bind — `[]byte`, обнуляються після використання; не потрапляють у рядки логів/подій/panic traces (recover-обгортка редагує).
- BER: ліміт розміру пакета `limits.max_request_bytes`; відмова на вкладеність > 64 і на понад 10 000 елементів — разом з елементами значень, які ядро розбирає окремо (посторінковий пошук), до розбору; у пошуку — на назву атрибута понад 256 байтів і на понад 2000 назв (`protocolError`); fuzz-тести на парсер фільтрів і DN.
- Захист від DoS: ліміти з'єднань на IP/глобально, idle timeout, read deadline на перший пакет `5s`, ліміт одночасних пошуків на з'єднання `4`.
- Негативні відповіді не розкривають існування акаунта/атрибута/бази (один код `invalidCredentials`/`noSuchObject`, вирівняний час).
- Конфіг: невідомі ключі — помилка (захист від друкарських помилок у security-ключах).
- `tls_insecure_skip_verify`, `transport=ldap` без TLS, inline-паролі — WARN при старті + подія `insecure_config`.
- Залежності: `govulncheck` у CI; `go.sum` закріплений; `-trimpath -buildvcs=false`, `CGO_ENABLED=0`.
- SBOM (CycloneDX) образу і бінарників: `build.sh` і ручний запуск `release.yml` (релізи не публікуються, §24.6).

---

## 10. Збірка та розгортання

### 10.1 Бінарники
`make build` → `dist/aldap_<os>_<arch>`, `dist/aldapctl_<os>_<arch>` для `linux/amd64`, `linux/arm64`, `windows/amd64`. `-ldflags "-s -w -X main.version=... -X main.commit=... -X main.date=..."`.

### 10.2 Docker (DHI)
`Dockerfile` — multi-stage:
- build: `dhi.io/golang:<GO_MINOR>-debian13-dev` (тег параметризований `ARG DHI_GOLANG_TAG`), `CGO_ENABLED=0`;
- runtime: `dhi.io/static:<DHI_STATIC_TAG>` (ARG), non-root, `COPY --chown=65532:65532`, `HEALTHCHECK` через `aldap check --quick` (не потребує shell), `VOLUME /etc/aldap /var/lib/aldap`, `EXPOSE` не фіксуємо (порти з профілів).
`build.sh --dhi` вимагає попереднього `docker login dhi.io`; `--plain` — `golang:1.x-alpine` (тег і digest — у рядку `FROM`) + `scratch` для локальних тестів; `--windows`, `--linux` — бінарники; `--all`.
Теги DHI на момент написання підлягають перевірці в каталозі `https://hub.docker.com/hardened-images/catalog/` — скрипт приймає їх як змінні `DHI_GOLANG_TAG`, `DHI_STATIC_TAG` і виводить підказку, якщо pull не вдався.

### 10.3 compose
`docker-compose.yml`: сервіс `aldap`, `read_only: true`, `tmpfs: /tmp`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `secrets:` для паролів, volume для `aldap.toml` і CA, `healthcheck`. Приклад з двома профілями. Опційно сервіс `samba-dc` для локального тестування (profile `test`).

### 10.4 systemd
`deploy/aldap.service`: `DynamicUser=yes`, `LoadCredential=ad_pass:/etc/aldap/secrets/ad_pass` (→ `bind_password_file=${CREDENTIALS_DIRECTORY}/ad_pass`), `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `SystemCallFilter=@system-service`, `RuntimeDirectory=aldap` (для сокета), `StateDirectory=aldap aldap-seals` (друга — для печаток журналу дій, §42.4), `Restart=on-failure`, `ExecReload=/bin/kill -HUP $MAINPID`.

### 10.5 Windows
`aldap.exe service install --config C:\ProgramData\ALDAP\aldap.toml` через `kardianos/service`; лог у Event Log + файл; IPC — named pipe з ACL «Administrators + SYSTEM + обліковий запис служби». Служба працює під власним віртуальним записом `NT SERVICE\<ім'я служби>`, а не під LocalSystem (§42.10). ⚠️ Підтримка Windows — **експериментальна**: у CI ядро лише збирається (Windows-раннера в базовій конфігурації немає), на Windows воно не перевірялося. Попередження й тексти — §42.10; ручний чекліст у `docs/windows.md`.

---

## 11. Спостережуваність

Prometheus-метрики (префікс `aldap_`): `connections_active{profile}`, `binds_total{profile,result}`, `bind_duration_seconds{profile}`, `searches_total{profile,cache}`, `search_results{profile}` (histogram), `upstream_queries_total{upstream,server,op,result}`, `upstream_latency_seconds{upstream,server,op}`, `upstream_up{upstream,server}`, `locks_active{target}`, `attack_active{kind}`, `events_total{event}`, `events_dropped_total{sink}`, `notify_total{channel,result}`, `cache_entries{profile}`, `replica_age_seconds{profile}`, `profile_cost{profile}` (histogram upstream_queries на один клієнтський запит), `cert_expiry_seconds{listener}`, `tls_key_exchange_total{profile,group}` і `upstream_tls_key_exchange_total{upstream,server,group}` (обмін ключами TLS, §9; `group=none` — TLS 1.2 без (EC)DHE), `build_info`.

Текстовий лог демона (stdout/journald) — про роботу процесу, не аудит; `log_format=json` для збирачів.

---

## 12. Сумісність з клієнтами

Контролери домену — від Windows Server 2012 R2 (§43.4). Обов'язково перевірити (інтеграційні тести з реальними клієнтськими бібліотеками/утилітами):
- `ldapsearch` (OpenLDAP) з `-x`, `-ZZ`, `ldaps://`, `-E pr=100/noprompt`;
- Python `ldap3` (simple bind, paged search, `memberOf`);
- Go `go-ldap` (як клієнт);
- Застосунок у спільному стеку (профіль `app`) — ручний чекліст `docs/app-stack.md`: Base DN = `ou=users,<virtual_base>` або `<virtual_base>`, атрибут автентифікації `userPrincipalName`, сервісний акаунт = `client_bind.dn`, порт 636 + свій CA.
Поведінка з `objectClass=*` по `virtual_base` scope `sub`: повернути `ou=users`, `ou=groups`, усіх користувачів, усі групи (у межах лімітів).

---

## 13. Критерії приймання (DoD проєкту)

1. `make ci` (lint, vet, vuln, licenses, unit, integration-inmem) — зелений.
2. `make integration-samba` проти Samba AD DC у Docker — зелений: злиття двох bases, виключення computer-об'єктів, user bind UPN/sAMAccountName, віртуальна група з `member`/`memberOf`, nested groups, paged results, failover між двома DC (зупинка одного контейнера), lock після 3 невдач, негативний кеш, honeytoken, recon-сигнатура, webhook з HMAC, SSE.
3. `aldap check --online` на тестовому стенді — без помилок.
4. `docker build` з DHI-образами проходить (у CI — з секретом логіну або `--plain` fallback з явним повідомленням).
5. `aldapctl` показує статус, блокування й події; `unlock` працює.
6. Покриття unit-тестами ≥ 80% для `ldapfilter`, `vdir`, `ratelimit`, `ids`, `config`, `events`.
7. `docs/`: README (швидкий старт compose за 5 хвилин), `config.md` (усі ключі), `events.md`, `api.md` (з OpenAPI), `app-stack.md`, `windows.md`, `security.md`, `THIRD_PARTY_LICENSES.md`.
8. Жоден тест/лог/подія не містить паролів (grep-тест по артефактах CI).

---

## 14. Відкриті питання (позначені для верифікації під час реалізації)

- ⁉️ Чи має застосунок власне налаштування CA — перевіряється для кожного застосунку; інакше CA Insigno додається в довірені ОС його хоста чи контейнера.
- ⁉️ Точні теги DHI (`golang`, `static`) на момент збірки.
- ⁉️ Формат cookie paged results, який застосунок очікує між викликами (стандартний opaque — припущення).
- ⁉️ Поведінка `kardianos/service` на Windows Server 2012 R2 — не перевірено.

---

## 15. Режими роботи і модулі

### 15.1 Режими
| `server.mode` | Поведінка |
|---|---|
| `proxy` (дефолт) | Як у §1–§14: паролі користувачів перевіряє лише upstream. Без секції `[store]` сховище не створюється і не відкривається, нових listener'ів немає. |
| `vault` | Додатково: паролі Insigno для профілів з `auth = "local"` (§18), копія каталогу на диску (§17), сторінка користувача (§22). Вимагає `[store]`. |
| `standalone` | Insigno сам є каталогом (§25): upstream немає, паролі лише власні, усе з `vault` діє так само. Вимагає `[store]` і `[directory.local]`. |

- Змінна середовища `ALDAP_SERVER_MODE`. Невідоме значення — помилка.
- `vault` і `standalone` вмикаються лише явно. Наявність інших контейнерів, файлів сховища чи секції `[web]` режиму не змінює.
- `profile.<name>.auth = "upstream"` (дефолт) або `"local"`. `local` дозволено лише з `mode = "vault"` і `cache.mode = "replica"`; інакше помилка валідації.
- Сумісність: конфігурація без `[store]` працює без змін і дає ту саму поведінку, що й до появи сховища. `TestUpstreamRequestsGolden` лишається без змін; `TestProxyModeNoStore` доводить, що без `[store]` файли сховища не створюються і не відкриваються.

### 15.2 Що доступно в якому складі
| Можливість | `proxy` без `[store]` | `proxy` зі `[store]` | `vault` |
|---|---|---|---|
| Проксі, віртуальний каталог, ліміти, IDS, події | так | так | так |
| Консоль адміністратора: аварійний адміністратор | так (за наявності `[web]`) | так | так |
| Консоль: адміністратори з каталогу, блокування Insigno | ні | так | так |
| Паролі Insigno, посилання для встановлення пароля, сторінка користувача, код 2FA для застосунків | ні | ні | так |

`standalone` має все з колонки `vault` (крім копії каталогу й перехідного періоду) і власний каталог (§25). Персональні дані за режимами — §27.1.

### 15.3 Модулі
Нові частини — окремі пакети з власними даними. Ядро проксі отримує їх через інтерфейси, визначені на стороні споживача. Кожну частину вимикає конфігурація; вимкнена не відкриває портів, не реєструє маршрутів і фонових задач.

| Пакет | Відповідальність | Дані |
|---|---|---|
| `internal/store` | Файли сховища, шифрування записів, ключ із двох половин, резервна копія | `store.dir` |
| `internal/keyholder` | Клієнт Keyholder (§16.3) | — |
| `internal/khproto` | Протокол Keyholder, спільний для клієнта й сервера: підпис, AAD, виведення ключа відповіді | — |
| `cmd/aldap-keyholder`, `internal/khserver` | Сервер Keyholder (§16.4); окремий образ, з ядром не пов'язаний | сертифікат і кеш nonce на томі |
| `internal/dirstate` | Копія каталогу на диску, стан доступу, запобіжник синхронізації, блокування Insigno | `replica.db`; `blocks` |
| `internal/vault` | Паролі Insigno: хеші, політика, історія, посилання, перехідний період | `passwords`, `links`, `settings` |
| `internal/totp` | RFC 6238, підключення, захист від повтору | `totp` |
| `internal/webapi` | API ядра для вебконтейнерів, сесії, ролі, лічильники входів | `admins`, `web_counters`; сесії в пам'яті |
| `cmd/aldap-web`, `internal/web/{admin,portal,ui}` | Вебконтейнер: маршрути, шаблони, переклади, стилі. Доступу до сховища не має | — |

### 15.4 Конфігурація (доповнення до §3.4)
| Секція і ключі | Опис |
|---|---|
| `server.mode` | `proxy` (дефолт) або `vault` |
| `[store]`: `dir` | каталог сховища; обов'язковий у `vault` |
| `[store.key]`: `half1_file`, `half2_file` | половини ключа (§16.2) |
| `[store.key.keyholder]`: `url`, `id`, `key[_file]`, `fingerprint`, `timeout = "5s"` | друга половина в Keyholder (§16.3) |
| `[directory]`: `guard_percent = 20`, `guard_min_users = 20`, `respect_lockout = false` | §17 |
| `[vault.hash]`: `memory = "64MiB"`, `time = 3`, `threads = 1`, `max_parallel = 4` | §18.3 |
| `[vault.policy]` | §18.4 |
| `[vault.link]`: `ttl = "30m"`, `max_attempts = 5` | §18.5 |
| `[vault.generator]`: `kind = "words"`, `words = 4`, `length = 20` | §18.6 |
| `profile.<name>`: `auth`, `second_factor`, `totp_reuse_window`, `transition_until` | §15.1, §18.2, §19.3 |
| `[web]`: `listen`, `tls.*` | API ядра для вебу (§20.2) |
| `[[web.client]]`: `name`, `role`, `token[_file]`, `allow_cidrs` | §20.2 |
| `[web.admin]`: `emergency_user`, `emergency_password_hash[_file]`, `emergency_totp_secret[_file]`, `admin_group`, `operator_group`, `viewer_group`, `session_idle = "15m"`, `session_max = "8h"`, `step_up_after = "10m"` | §19.2, §21 |
| `[web.portal]`: `session_idle = "10m"`, `session_max = "1h"`, `org_name`, `support_contacts`, `terms_url` (лише `https://`; також у «Налаштуваннях» консолі) | §22 |

Чутливі ключі (§3.2) доповнюються: `store.key.keyholder.key`, `web.client[].token`, `web.admin.emergency_password_hash`, `web.admin.emergency_totp_secret`. Вміст файлів половин ключа — секрет.

`aldap-web` має власну конфігурацію (TOML і змінні `ALDAP_WEB_*`): `core_url`, `core_ca_file`, `token[_file]`, `listen`, `tls.cert`, `tls.key`, `trusted_proxies`, `allowed_hosts`, `base_url`, `hsts_include_subdomains` (§42.15). Невідомі ключі — помилка.

---

## 16. Сховище і ключ

### 16.1 Файли
- `store.dir` — каталог на локальному диску (не мережевому), права 0700, файли 0600; монтується лише в контейнер ядра. Файли: `vault.db` (паролі, 2FA, посилання, блокування, налаштування консолі, адміністратори, лічильники), `replica.db` (копія каталогу) і `directory.db` (власний каталог у `standalone`: підрозділи, користувачі, групи, власні поля). `directory.db` має той самий формат bbolt, те саме шифрування кожного значення AES-256-GCM ключем даних з AAD «розділ ‖ ключ запису» і ті самі права файлу 0600; створюється лише в `standalone` (§25.1).
- Формат — вбудоване сховище ключ-значення `go.etcd.io/bbolt`, один процес-власник. Другий запуск на тих самих файлах — помилка старту.
- Кожне значення шифрується AES-256-GCM ключем даних (DEK) з унікальним nonce; AAD = назва розділу ‖ ключ запису, тож запис, перенесений в інше місце, не проходить перевірку. Ключ запису акаунта — `objectGUID`; для `kind = "generic"` — SHA-256 значення `id_attribute` (§3), без нього — SHA-256 від upstream DN у канонічній формі: нижній регістр, а знаки, що з'єднують частини DN (`,`, `+`, `=`) і `\`, усередині значень екрановані, тож різні DN мають різні ключі. Акаунт `generic` без значення `id_attribute` або з кількома значеннями, коли атрибут задано, не має доступу в профілях `auth = "local"` і на сторінці користувача (як невідомий).
- Ключ запису має лише одна людина. Якщо людина одного каталогу `generic` має той самий ключ (значення `id_attribute` або DN), що й людина іншого, записів не має жодна з них: вхід за паролем Insigno, 2FA, сторінка користувача й роль у консолі для обох відмовлені, як для акаунта без значення `id_attribute`; блокування Insigno під цим ключем діє для обох. Ядро звіряє копії каталогів, перелік адміністраторів і акаунт, про який питає застосунок без копії, — перш ніж видати нову копію чи перелік. Та сама людина, а не дві: записи з однаковим сталим ідентифікатором (`entryUUID`, `nsUniqueId`, `ipaUniqueID`) або з однаковим DN у каталогах зі спільним сервером. Тривога називає каталоги й кількість ключів (§42.2), журнал — імена. Коли ключі стають різними, записи під колишнім спільним ключем не дістаються нікому. Якщо копію іншого каталогу ще не прочитано, перенесення записів, які можуть бути спільними, чекає на неї.
- Встановлення, зміна чи прибирання `id_attribute` переносить записи (пароль, історія, 2FA користувача й консолі, посилання, блокування Insigno) на нові ключі після першої повної синхронізації: акаунти, знайдені в копії, — в одній транзакції; записи, для яких акаунта не знайдено, лишаються під старим ключем і показуються в консолі; подія `store_keys_migrated{upstream, moved, left}`. До завершення перенесення bind `auth = "local"` акаунтів цього upstream відповідає `unavailable`; перезапуск посеред перенесення записів не втрачає. Разом переходять усі записи людини: і блокування за неактивність, дії й запити щодо персональних даних, копії даних, чернетки консолі, заплановане видалення з його переліком, браузери й системи (`TestAccountBuckets_Complete`).
- Схема ключів однакова в `vault` і в `proxy` із `[store]`: `id_attribute` діє в обох, і записи переносяться так само. У застосунку без копії каталогу DN заблокованих акаунтів ядро для перенесення читає з каталогу напряму; якщо каталог не відповідає, перенесення повторюється за хвилину.
- Записи акаунтів, чий DN у версіях до 0.109.0 мав інший ключ (знаки у значеннях DN не екранувалися), переносяться на теперішній один раз, після першої повної синхронізації всіх копій цього каталогу; подія `store_keys_migrated`, лише коли щось перенесено. Доки вони не на місці, вхід за паролем Insigno і сторінка користувача для цього каталогу відповідають `unavailable` усім однаково, а блокування Insigno й за неактивність діють за обома ключами. Записи, які за колишнім ключем підходять двом акаунтам, не дістаються нікому: тривога сім діб називає ці акаунти (§42.2), а блокування діє для обох.
- Блокування Insigno й блокування за неактивність діють у кожну мить перенесення: акаунт звіряється за новим і за попереднім ключем. Блокування Insigno й блокування за неактивність, чийого акаунта в копії не знайдено, діють далі за колишнім ключем: за DN і за значенням колишнього `id_attribute`; коли людина знову є в копії, блокування за неактивність переходить на новий ключ.
- Якщо в записі людини вже немає одного значення колишнього `id_attribute`, її колишній ключ ядро бере з останньої копії каталогу у сховищі (за DN), а для блокування — ще й за DN, з яким його встановлено. За таким ключем переходять лише блокування Insigno й блокування за неактивність: DN могли віддати іншій людині, тому пароль, 2FA й решта записів за ним не переходять. Поки сховище замкнене, а колишній ключ людини невідомий, їй відмовлено, якщо є хоч одне блокування з ключем такого виду. Блокування за неактивність, про які після перенесення не відомо, чиї вони, рахує тривога (§42.2): сім діб вона називає каталог і їхню кількість.
- Блокування Insigno й блокування за неактивність діють і тоді, коли каталог `generic` перейменував або переніс запис людини, а `id_attribute` не задано. Поруч із блокуванням ядро запам'ятовує хеш сталого ідентифікатора запису (`entryUUID`, `nsUniqueId` або `ipaUniqueID`, якщо каталог його віддає); нотатки читаються й із замкненого сховища. Після синхронізації блокування переходить на ключ теперішнього DN, показує його й знімається, як будь-яке інше; людині, яка отримала колишній DN, воно не заважає. Решта записів (пароль, 2FA) за перейменованим записом без `id_attribute` не переходить. Якщо каталог ідентифікатора не віддає, а запису з DN блокування в ньому немає, тривога називає заблокованих людей, доки блокування не знято або запис не з'явився (§42.2).
- Сховище зберігає відкритим записом, за яким атрибутом складено ключі каталогу і які атрибути були перед ним (лише назви атрибутів, без значень): блокування діють і тоді, коли `id_attribute` змінено, а сховище ще замкнене. Поки сховище замкнене, а про акаунт відомо лише DN (немає значення `id_attribute`), він вважається заблокованим, якщо є хоч одне блокування з ключем такого виду. Якщо такого відкритого запису ще немає (сховище версії, старішої за 0.99.0, до першого відкриття) і є хоч одне блокування з ключем такого виду, вхід акаунтів цього каталогу до відкриття сховища відповідає `unavailable` усім однаково.
- Схема має номер версії; міграції лише додають; відкриття новішої схеми старішим бінарником — помилка.
- `aldapctl store backup --out <file>` — узгоджена копія всіх файлів сховища (у `standalone` — разом із `directory.db`) без зупинки; копія зашифрована тим самим ключем. Кожне таке вивантаження — подія `store_backup_downloaded` (хто, з якої адреси, скільки, чи до кінця). Відновлення — заміна файлів при зупиненому ядрі; доступ, закритий після копії, лишається закритим (§42.12). `docs/vault.md` пояснює: копія без обох половин ключа марна; втрата будь-якої половини означає втрату сховища.
- Копії за розкладом (з етапу 31): `[store.backup]` `dir` — окрема змонтована тека (порожнє — вимкнено, дефолт), `every` (дефолт `"24h"`, не менше `"1h"`), `keep` (дефолт 14, 1–365). Формат — як у `aldapctl store backup`; ім'я `aldap-store-<час UTC>.tar`; запис у `.partial` з правами `0600`, перевірка цілісності, перейменування. Ротація видаляє лише власні файли за шаблоном імені понад `keep`; останню вдалу копію не видаляє, навіть якщо нова не вдалася. Копія, в імені якої час, що ще не настав (більш ніж на хвилину попереду годинника сервера), не враховується ні в розкладі, ні в ротації, ні в попередженні про застарілу копію і не видаляється; про неї кажуть журнал, `aldapctl store status` і тривога консолі. Перша копія — через 5 хвилин після старту, якщо остання вдала старша за `every`. Коренева файлова система контейнера лишається лише для читання; запис — тільки в теку копій. Події `store_backup_done{file, bytes}`, `store_backup_failed{reason}` (сповіщення адміністраторам, §23.4); час останньої вдалої копії — на «Огляді» консолі й в `aldapctl store status`; попередження, якщо вона старша за 2 × `every`; у `standalone` `aldap check` попереджає, коли копії вимкнені. Пункт про резервну копію сторінки «Відповідність» (§27.8) позначається автоматично, коли копії ввімкнені. Дані видалених людей лишаються в копіях до `keep` × `every`: цей строк — у повідомленні про обробку даних (§27.2) і реєстрі (§27.7).

### 16.2 Ключ
- KEK = HKDF-SHA256(ikm = half1 ‖ half2, salt = ідентифікатор сховища — 16 випадкових байтів у відкритому заголовку `vault.db`, info = `"aldap-kek-v1"`), 32 байти. KEK розгортає DEK (AES-256-GCM). Заголовок містить контрольне значення ключа, яке відрізняє «не той ключ» від «пошкоджений файл».
- Кожна половина — щонайменше 32 випадкові байти (base64). `half1` — завжди файл секрету ядра. `half2` — другий файл секрету або Keyholder; обидва чи жоден — помилка валідації.
- `aldapctl store init --dir <secrets>` створює сховище і файли половин; наявних файлів не перезаписує; виводить лише імена файлів.
- Половини і DEK живуть лише в пам'яті ядра. У логи, події, відповіді API і `bundle` не потрапляють (`TestNoSecretsInOutput` розширюється).
- `aldapctl store rekey` перегортає DEK новим KEK; дані не перешифровуються.

### 16.3 Друга половина в Keyholder
Keyholder — окремий сервіс на іншому хості, який віддає секрет за підписаним запитом. Клієнт:
- Запит: `POST <url>`, JSON `{"id","ts","nonce","sig"}`. `nonce` — 16 випадкових байтів (base64). `sig = base64(HMAC-SHA256(key, id "\n" ts "\n" nonce "\n" path))`, де `path` — шлях з `url`.
- Відповідь `200`: `{"ct","iv"}`. Ключ відповіді `k = HKDF-SHA256(ikm = key, salt = 16 байтів nonce, info = "kh-resp-v1", L = 32)`; секрет = AES-256-GCM-Open(`k`, `iv`, `ct`, aad = `id "\n" ts "\n" nonce`).
- TLS: сертифікат сервера звіряється за відбитком SHA-256 з `fingerprint` до надсилання запиту. Сховище довірених сертифікатів ОС не використовується. Розбіжність — відмова без запиту.
- Розбіжність годинників понад 60 с сервер відхиляє; `aldap check --online` попереджає.
- Запит виконується один раз під час старту і за командою `aldapctl store unlock`. Автоматичний повтор — лише коли відповіді не було (помилка транспорту), з наростаючою паузою. Будь-яка відповідь, крім успішної, — без повторів (сервіс обмежує кількість видач на добу); подія `store_locked{reason}`.
- Поки половину не отримано: профілі `auth = "local"` відповідають на bind `unavailable`, сторінка користувача показує «тимчасово недоступно»; профілі `auth = "upstream"` і консоль з аварійним адміністратором працюють.
- Отримана половина на диск не записується.

### 16.4 Власний сервер `aldap-keyholder`
- Окрема програма й окремий образ для іншого хоста. Протокол — §16.3 без змін: сервер взаємозамінний з іншими сумісними реалізаціями, чинний файл змінних підходить без змін.
- Конфігурація — змінні оточення `KH_*` і їхні варіанти `*_FILE` (файл має перевагу); виняток із правила TOML заради сумісності. До 9 слотів: `KH_ID_n` (4–64 літери, цифри, `-`, `_`; унікальний), `KH_KEY_n` (щонайменше 32 байти, hex або base64), `KH_SECRET_n`, `KH_IP_n` (адреси чи CIDR через кому; без нього — будь-яка адреса). Загальні: `KH_PORT` (8443), `KH_PATH` (`/k`), `KH_MAX_FETCH_PER_DAY` (5), `KH_NOTIFY_URL`, `KH_NOTIFY_FORMAT` (`auto`, `text`, `json`, `telegram`), `KH_LOG_LEVEL`, `KH_DATA_DIR` (`/data`). Слот із трьома порожніми змінними не використовується. Неправильний слот вимикається (у журналі — лише номер), неправильне загальне налаштування — відмова старту.
- Перевірки по черзі: метод `POST`, шлях і `Content-Type: application/json`; тіло — рівно чотири поля, до 1024 байтів; ID існує; адреса клієнта дозволена (адреса — TCP-співрозмовник, пересилальні заголовки ігноруються); `|now − ts| ≤ 60 s`; nonce не бачено 10 хвилин (кеш на томі до 10 000 записів; записується лише після чинного підпису й під тим самим замком, що й перевірка); підпис (порівняння сталого часу); слот не заблоковано й денний ліміт не вичерпано.
- Будь-яка відмова — однаковий `404` з порожнім тілом після однакової випадкової затримки 200–400 мс. У журнал — причина, номер слота й адреса; ключів і секретів — ніколи.
- Ліміт видач на добу (UTC) на слот; після вичерпання слот блокується до перезапуску, новий день скидає лічильник, але не блокування. Лічильники й блокування — у пам'яті.
- TLS: при першому старті — самопідписаний сертифікат ECDSA P-256 на 10 років на томі; відбиток SHA-256 у журналі при кожному старті. Без заголовка `Server`, банера й сторінки; заголовок `Date` у кожній відповіді. Одне з'єднання — один запит; одночасно до 32 з'єднань, з однієї адреси до 4, решта закриваються одразу; рукостискання до 10 с у власному потоці, з'єднання до 20 с від відкриття. Якщо кожен слот має `KH_IP_n`, з'єднання з інших адрес закриваються до рукостискання.
- Після кожної видачі — сповіщення на `KH_NOTIFY_URL`: номер слота, адреса, час, лічильник; при вичерпанні ліміту — окреме сповіщення один раз. У фоні, тайм-аут 10 с, видачу не затримує; значень не містить; адреса сповіщень у журнал не потрапляє.
- `aldap-keyholder generate <n>` друкує блок змінних сервера (з закоментованим `KH_IP_n`) і значення для клієнта з нагадуванням про відбиток і попередженням не пересилати значення месенджером чи поштою. Перевірка стану — TCP-з'єднання з портом зсередини контейнера; HTTP-кінцевої точки стану немає.
- Відкликання: очистити змінні слота і перезапустити; клієнт не отримає секрет після свого наступного старту.
- Тестові значення протоколу (порахувані чинною реалізацією і перевірені стандартною бібліотекою Go): `TESTING.md` 183.

---

## 17. Копія каталогу, стан доступу, блокування

### 17.1 Копія на диску
- У `vault` копія профілю (`cache.mode = "replica"`, §5.1) після кожної успішної синхронізації записується в `replica.db`. При старті без доступного upstream копія завантажується з диска. Вік копії видно в `/v1/status`, консолі й метриці `aldap_replica_age_seconds{profile}`.
- Крім атрибутів профілю, копія зберігає службові поля акаунта: `objectGUID`, DN, `sAMAccountName`, `userPrincipalName`, `userAccountControl`, `accountExpires` (для `generic` — відповідники з конфігурації upstream і `id_attribute`). Клієнтам вони віддаються лише за правилами профілю.
- Вимкнені акаунти й сліди діяльності — §32.3.
- Адміністративна вибірка — члени груп із `[web.admin]` з урахуванням вкладених — синхронізується так само і зберігається у сховищі (потрібен `[store]`).

### 17.2 Стан доступу
Акаунт має доступ у профілі, якщо він є у вибірці профілю, не вимкнений у каталозі, строк його дії не минув і немає блокування Insigno.

| Стан у каталозі | Наслідок |
|---|---|
| Вимкнено (`ACCOUNTDISABLE`; для `kind = "generic"` — `disabled_filter`, §3) | bind відхиляється (`reason=disabled`) після найближчої синхронізації |
| Строк дії минув (`accountExpires`) | те саме (`reason=expired`); між синхронізаціями перевіряється за годинником Insigno |
| Прибрано з вибірки профілю | як невідомий акаунт |
| Тимчасове блокування каталогу (lockout) | не враховується (`directory.respect_lockout = false`, дефолт): перебір паролів каталогу не блокує входи з паролями Insigno |
| Каталог недоступний (DNS, з'єднання, тайм-аут, TLS: відповіді немає) | діє останній відомий стан; нікого не блокує |
| Каталог відмовляє службовому обліковому запису Insigno (відповів на його bind не успіхом) | ніхто не входить; за копією — лише з явним дозволом `on_service_refusal = "use_copy"` (§32.4) |

### 17.3 Запобіжник синхронізації
- Якщо нова синхронізація прибирає або вимикає понад `directory.guard_percent` (дефолт 20) акаунтів чинної копії профілю, а чинна копія має щонайменше `directory.guard_min_users` (дефолт 20) акаунтів, новий знімок не застосовується, чинна копія лишається, подія `sync_held{profile, before, lost, percent}`.
- Адміністратор (роль `admin`) у консолі або через `aldapctl sync review <profile>` бачить перелік змін і затверджує чи відхиляє знімок. Доки рішення немає, наступні синхронізації порівнюються з чинною копією.
- Перша синхронізація, коли копії ще немає, запобіжником не обмежується.
- Кінцеві дати: якщо синхронізація встановлює або переносить на раніше кінцеву дату (`accountExpires`, для `generic` — відповідник) понад `directory.guard_percent` акаунтів чинної копії (за тієї самої умови `guard_min_users`), знімок застосовується, а подія `sync_expiry_warning{profile, before, changed, percent, earliest}` (high) іде в канали сповіщень. Дати, перенесені на пізніше, не рахуються. Знімок не утримується: масова зміна дат буває законною.

### 17.4 Блокування Insigno («Заблокувати тут»)
- Запис у сховищі: акаунт, причина (обов'язкова), хто, коли, необов'язковий строк. Діє на всі профілі й на сторінку користувача. Сильніше за каталог: знімає його лише адміністратор (ролі `operator`, `admin`) або настання строку.
- Наслідок: bind → `invalidCredentials`, подія `bind_fail{reason=blocked_local}`; акаунт зникає з результатів пошуку і з `member` віртуальних груп; вебсесії акаунта завершуються. Уже відкритий сеанс у застосунку Insigno завершити не може (`docs/limitations.md`).
- Працює в обох режимах за наявності `[store]`. Події `local_block_set`, `local_block_removed`.
- Перейменування чи перенесення запису людини в каталозі блокування не знімає (§16.1).
- Відмінність від Lock (§0): Lock — тимчасове, автоматичне або через API, у пам'яті; блокування Insigno — рішення адміністратора, у сховищі.

---

## 18. Паролі Insigno (`vault`)

### 18.1 Bind у профілі `auth = "local"`
1. Ідентифікатор нормалізується як у §4.3, але акаунт шукається в копії каталогу; upstream не запитується.
2. Перед перевіркою діють ліміти, negative cache, lockdown, honeytoken (§4.3) і стан доступу (§17.2).
3. Пароль звіряється з argon2id-хешем зі сховища за сталий час. Для невідомого акаунта обчислюється хеш-заглушка з тими самими параметрами. Заглушка має вартість найповільнішого збереженого хешу (пароля Insigno, пароля консолі, імпортованого `{ARGON2}`), коли та вища за чинну; збережені хеші перечитуються після старту, після кожного перезавантаження і, коли хеш записано, не частіше разу на хвилину. Хибний пароль до хешу, дешевшого за заглушку (після підвищення вартості — ще не перерахованого, після зниження — уже перерахованого), відповідається не раніше за заглушку: ядро чекає, не обчислюючи більше. Так само хибний пароль консолі (§32.1) і хибний пароль до імпортованого хешу (§26.3): після перевірки імпортованого хешу ядро чекає решту часу заглушки замість обчислення ще однієї.
4. Якщо `second_factor = "totp"` — §19.3.
5. Акаунт без пароля Insigno: у перехідний період — §18.2; інакше `invalidCredentials`, `bind_fail{reason=no_local_password}`.

- Відмови акаунту без пароля Insigno (поза перехідним періодом), без підключеного 2FA (`totp_not_enrolled`) і з блокуванням Insigno (`blocked_local`) рахуються й кешуються як відмова невідомому імені, під ключем зі станом акаунта (`<акаунт>:<причина>`): повтор тієї самої пари відповідається без хешу, а зміна стану (зняття блокування, скидання перехідного періоду, встановлення пароля, підключення 2FA) змінює ключ, тож чинна пара не відхиляється. Режим `proxy` не змінюється.
- Bind під іншим ім'ям (UPN, DN) акаунта, тимчасово заблокованого під іменем акаунта (§9), рахується за поданим іменем і адресою і відповідається після тієї самої затримки, що й невідоме ім'я того самого виду, без обчислення хешу.
- Одночасних обчислень хеша не більше `vault.hash.max_parallel`; решта чекає в черзі з обмеженням часу.
- Password Modify і будь-яка зміна пароля через LDAP відхиляються, як і раніше (`unwillingToPerform`, `op_denied`).
- Client bind (§4.3) не змінюється.

### 18.2 Перехідний період
- `profile.<name>.transition_until` (RFC 3339). Початкове значення — з конфігурації, далі його змінює адміністратор у консолі. Порожнє — перехідного періоду немає.
- До цієї дати акаунт **без** пароля Insigno у профілі `auth = "local"` перевіряється в upstream, як у `proxy` (`bind_ok`, `data.via = "directory"`). Акаунт **із** паролем Insigno — лише ним. Після дати — лише паролі Insigno.
- У перехідний період акаунт без пароля Insigno входить на сторінку користувача паролем каталогу (bind в upstream) і мусить одразу встановити власний (§22.2); подія `self_enrolled`. Разом із новим паролем людина ще раз вводить пароль каталогу (один bind): він підтверджує крок, і новий пароль не може з ним збігатися.
- Пароль каталогу не зберігається ніде — ні відкрито, ні хешем (`TestDirectoryPasswordNeverStored`).
- Консоль показує для кожного профілю дату і кількість акаунтів без пароля Insigno.
- Коли upstream недоступний, акаунти без пароля Insigno увійти не можуть; з паролем Insigno — можуть.
- За `[web.portal] password = "directory"` вхід на сторінку користувача — за §35.7: перехідний період діє лише для застосунків, а сторінка «Новий пароль» не обов'язкова.

### 18.3 Зберігання
- argon2id з параметрами `[vault.hash]`: дефолт `memory = "64MiB"`, `time = 3`, `threads = 1`. Валідатор не приймає менше за `19MiB`, `2`, `1`. Сіль — 16 випадкових байтів на запис. Формат PHC. Після успішного входу хеш зі старішими параметрами перераховується.
- Історія: останні `history` хешів (дефолт 5); новий пароль не може збігатися з жодним із них.
- API ядра не має виклику, що повертає хеш.

### 18.4 Політика паролів
Початкові значення — з `[vault.policy]`. Далі політика редагується в консолі (§21.3) і зберігається у сховищі; значення зі сховища має пріоритет, консоль показує відмінність від конфігурації і дає скинути до неї.

| Ключ | Дефолт | Примітка |
|---|---|---|
| `min_length` | 15 | допустимо 8–128; менше 15 — попередження в консолі та `aldap check` |
| `max_length` | 128 | |
| `require_upper`, `require_lower`, `require_digit`, `require_symbol` | `false` (§43.1) | символ — будь-який із 32 знаків пунктуації ASCII; сторінка показує повний перелік |
| `ascii_only` | `true` | дозволені друковані знаки ASCII (0x20–0x7E) |
| `deny_username` | `true` | пароль не містить імені користувача (без урахування регістру) |
| `deny_org_words` | `true` | пароль не містить слів організації, які ядро складає з налаштувань (§42.13) |
| `deny_words` | `[]` | власні слова адміністратора, яких пароль не містить; до 200 (§42.13) |
| `history` | 5 | |
| `breached_file`, `breached_urls` або `breached_check = "off"` | — | у `vault` обов'язкове `breached_file` чи `breached_urls` (можна обидва) або `off` (помилка валідації); `off` — попередження в консолі. Файл: один пароль або SHA-1 у рядку; посилання — §31.8 |

Строку дії пароля за замовчуванням немає; його можна ввімкнути окремо для кожного виду пароля (§31.9). Політику перевіряє ядро; перевірка в браузері — лише підказка.

### 18.5 Посилання для встановлення пароля
- Створює адміністратор (ролі `operator`, `admin`) для акаунта: новий користувач або забутий пароль. Чинний пароль діє, доки не встановлено новий. Для акаунта з будь-якою роллю в консолі (§21.1) посилання створює лише роль `admin`: оператор не бачить кнопки, API відповідає `403`.
- Код посилання — 60 випадкових бітів, запис `XXXX-XXXX-XXXX` (Crockford Base32; регістр і дефіси не враховуються). У сховищі — лише HMAC-SHA256 коду ключем сховища. Адміністратору посилання показується один раз.
- Вигляд: `<base_url>/set#<код>`. Частину після `#` браузер на сервер не надсилає; скрипт сторінки переносить її в поле форми і прибирає з адресного рядка (`history.replaceState`). Без скриптів код вводиться вручну.
- Строк `vault.link.ttl` (дефолт `30m`, межі `5m`–`72h`). Посилання одноразове. Нове посилання для акаунта скасовує попереднє. Після `vault.link.max_attempts` (дефолт 5) хибних кодів посилання скасовується.
- Ім'я користувача людина вводить сама. Відповідь на хибну пару «ім'я, код» однакова для всіх причин.
- Той самий механізм використовується для підключення 2FA адміністратора з каталогу (§19.2). Призначення записане в посиланні; посилання одного призначення для іншого не діє.
- Події `password_link_created`, `password_link_used`, `password_link_revoked`.

### 18.6 Зміна пароля і генератор
- Користувач змінює пароль на сторінці після входу: чинний пароль (і код 2FA, якщо підключено) та новий. Після встановлення чи зміни всі вебсесії акаунта завершуються; події `password_set`, `password_changed` не містять пароля і хеша.
- Генератор працює лише в браузері (`crypto.getRandomValues`, відбір без зміщення); значення потрапляє на сервер тільки з формою. Вид обирає користувач; типовий вид і розміри задає `[vault.generator]` або консоль:
  - `words` — `words` слів (дефолт 4, межі 3–8) із власного списку проєкту (7 776 англійських слів із 3–9 малих латинських літер), перша літера велика, між словами один випадковий роздільник із `- . _ + =`, наприкінці дві цифри;
  - `chars` — `length` знаків (дефолт 20, не менше `min_length`) з алфавіту без схожих на вигляд `l I O 0 1`, з кожним обов'язковим класом.
- Згенерований пароль завжди задовольняє чинну політику; тест перебирає комбінації налаштувань.

---

## 19. Код 2FA (TOTP)

### 19.1 Параметри
RFC 6238: SHA-1, 6 цифр, крок 30 с; приймається лише поточний крок, сусідні — за `totp.tolerance` (§43.2). Секрет — 160 бітів, у сховищі зашифрований. Використаний крок для того самого акаунта вдруге не приймається (виняток — §19.3). Хибні коди рахують ті самі лічильники, що й хибні паролі.

### 19.2 Адміністратори
- Один 2FA на людину й пароль консолі адміністратора — §32.1, §32.2.
- Код 2FA обов'язковий для кожного входу в консоль. Налаштування, яке це вимикає, не існує.
- Аварійний адміністратор: ім'я, argon2id-хеш пароля і секрет TOTP беруться з файлів секретів (`[web.admin]`). Працює завжди, зокрема без `[store]` і без upstream. `aldapctl admin init --dir <secrets>` створює файли (не перезаписує, виводить лише імена). `aldapctl admin totp-show` показує секрет для підключення застосунку — лише через IPC-сокет і з попередженням.
- Адміністратор із каталогу: роль визначає членство в групах `admin_group`, `operator_group`, `viewer_group` (з вкладеними; діє найвища роль). Пароль: у `proxy` — пароль каталогу (bind в upstream), у `vault` — пароль Insigno.
- Самого членства в групі для входу недостатньо: перший вхід можливий лише після підключення 2FA за посиланням від чинного адміністратора ролі `admin`.

### 19.3 Застосунки (`second_factor = "totp"`)
- Пароль у bind = пароль Insigno + 6 цифр коду, без роздільника або, з етапу 36, з роздільником `@` (§35.3). Для профілів `auth = "upstream"` — §35. Акаунт без підключеного 2FA в такому профілі — `invalidCredentials`, `bind_fail{reason=totp_not_enrolled}`.
- `totp_reuse_window` (дефолт `0s`): протягом вікна той самий рядок «пароль і код» з тієї самої адреси клієнта приймається повторно — для застосунків, що повторюють bind збереженими даними. У пам'яті зберігається лише HMAC рядка. `0s` — кожен bind потребує свіжого коду.
- Дефолт `second_factor = "none"`.

### 19.4 Користувачі
- Один 2FA на людину — §32.1.
- Необов'язковий. Підключення — на сторінці користувача після входу: секрет показано як QR і текстом, на телефоні — посиланням `otpauth://`; підтвердження чинним кодом і паролем.
- Якщо 2FA підключено, вхід на сторінку вимагає код.
- Скидає адміністратор (ролі `operator`, `admin`). Події `totp_enrolled`, `totp_reset`.

---

## 20. Вебконтейнери: спільні вимоги

### 20.1 Склад
- Бінарник і образ `aldap-web`; підкоманди `admin` і `portal`; без підкоманди — помилка. Один процес виконує одну роль.
- Вебконтейнер не має файлів сховища, ключів і секретів каталогу. Його єдиний секрет — токен доступу до API ядра для своєї ролі.
- Консоль адміністратора призначена для внутрішньої мережі; сторінка користувача може бути доступна з інтернету.

### 20.2 API ядра для вебу
- Окремий listener `[web] listen` у ядрі, лише TLS (вбудований CA або зовнішній сертифікат). `aldap-web` довіряє лише вказаному CA.
- `[[web.client]]`: `name`, `role = "admin" | "portal"`, `token[_file]` (щонайменше 32 байти), `allow_cidrs`. Токен ролі `portal` не має доступу до викликів консолі, і навпаки. Виклик без чинного токена, з іншої адреси чи з токеном іншої ролі — подія `api_denied` без шляху виклику (§43.9).
- Шляхи `/v1/web/admin/*` і `/v1/web/portal/*` описує `docs/openapi.yaml`. Адресу клієнта і назву браузера й системи (два коди, §42.14) вебконтейнер передає в заголовках запиту; ядро приймає їх лише від автентифікованого вебклієнта.
- Сесії створює і зберігає ядро (у пам'яті; перезапуск ядра їх завершує): ідентифікатор — 256 випадкових бітів; строк бездіяльності та повний строк — з `[web.admin]` і `[web.portal]`. CSRF-токен ядро видає разом із сесією і перевіряє на кожному виклику, що змінює стан.
- Лічильники невдалих входів вебу зберігаються у сховищі й окремі від лічильників LDAP: невдалі входи на сторінку не блокують вхід у застосунки. Обмеження діють за акаунтом і за адресою клієнта; відповідь не розкриває, яке саме спрацювало.
- На сторінці користувача невдалі спроби за акаунтом рахуються окремо для трьох місць: довірений браузер людини (§39.2), мережа, з якої вона вже повністю входила за останні 30 днів, і решта. Ліміт той самий для кожного, тож чужі спроби не закривають сторінку людині. Відомі мережі ядро тримає лише в пам'яті.
- Чутливі дії (§21.1) вимагають свіжого коду 2FA, якщо від останньої перевірки минуло більше `step_up_after` (дефолт `10m`).

### 20.3 HTTP
- Лише HTTPS: власний TLS або зворотний проксі. `trusted_proxies` — єдине джерело довіри до заголовків з адресою клієнта; PROXY protocol підтримується. Форма від довіреного проксі без заголовка `X-Forwarded-For` або з порожнім відхиляється. Коли в заголовку лише адреси з `trusted_proxies`, адреса клієнта — перша з них: форма приймається, але ця адреса є адресою проксі, а не людини (§43.7.1). Мережа, ширша за `/8` (IPv6 — `/7`), у `trusted_proxies` — помилка конфігурації. `allowed_hosts` обов'язковий; інший `Host` — відповідь 400.
- Заголовки: `Strict-Transport-Security` (з `includeSubDomains`, §42.15); `Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`; `Referrer-Policy: same-origin`; `X-Content-Type-Options: nosniff`; `Cross-Origin-Opener-Policy: same-origin`; `Cache-Control: no-store` для сторінок. Сторінка користувача з `[web.portal] install = true` додає до політики лише `manifest-src 'self'` (§41.5); без цього налаштування заголовок той самий.
- Cookie сесії: префікс `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`. Нічого чутливого в `localStorage` і `sessionStorage`. Ключ сесії консолі (§33.7) зберігається в IndexedDB як ключ, який неможливо експортувати: скрипт може ним підписати, але не прочитати. Так само зберігається ключ сторінки користувача (§36.6).
- Форми — `POST` з CSRF-токеном і перевіркою `Origin`. Вбудованих (inline) скриптів і стилів немає.
- Усі основні дії працюють без скриптів. Один файл скрипта лише покращує: читання коду з посилання, генератор, показ пароля, жива перевірка правил, копіювання. Виняток з етапу 34 — консоль адміністратора: вхід вимагає скрипт, бо сесію тримає ключ у браузері (§33.7). На сторінці користувача скрипта потребують лише дії, що діють як другий фактор (§36.6); вхід і решта сторінки працюють без скриптів.
- Шаблони `html/template`, ресурси вбудовані (`embed`); сторонніх ресурсів і CDN немає.
- Обмеження розміру тіла запиту, тайм-аути читання й запису, ліміт з'єднань.

### 20.4 Мови і тексти
- Каталоги перекладів `en` (основна) і `uk` — у файлах; жодного видимого рядка в коді чи шаблонах. Тест перевіряє однаковий набір ключів у всіх каталогах і відсутність невикористаних. Нова мова — новий файл каталогу.
- Вибір мови: cookie → `Accept-Language` (`uk` або `ru` → `uk`; інакше `en`). Перемикач завжди доступний у меню (§20.5).
- Тексти беруться з макетів `docs/ui/mockups/` обома мовами. Терміни: «посилання для встановлення пароля», «код 2FA», «застосунок-автентифікатор», «каталог», «блокування тут», «тимчасове блокування», «повідомлення про обробку даних», «запит щодо даних», «копія даних», «зміни ваших даних», «журнал дій з персональними даними», «строк на помилку», «знеособлення», «заплановане видалення», «інцидент з даними», «тривога», «журнал значень», «печатка журналу», «експериментальна підтримка», «слова організації», «сеанс» (так сесію названо для людей, §42.14) (§42), «країна», «виняток», «вхід з-за кордону» (§44), назви паролів — §40.4. Слово «код» без уточнення не вживається.
- Сторінка користувача називає лише себе — Insigno (§41.1). Інших систем і продуктів (каталог, LDAP тощо) і слова `ALDAP` на ній немає; назва організації й контакти підтримки беруться з налаштувань. Консоль адміністратора називає системи там, де це потрібно для дії.
- Повідомлення про помилку каже, що сталося і що робити; без кодів і внутрішніх назв.

### 20.5 Вигляд
- Еталон вигляду й текстів — `docs/ui/mockups/` і `docs/ui/README.md`. Розмітка макетів, їхні вбудовані стилі й відкритий стан меню еталоном не є: у продукті одна таблиця стилів із класами. Вигляд сторінки користувача — §40 і `docs/portal-look.md`.
- Теми: системна (дефолт), світла, темна. Вибір зберігається в cookie; сервер ставить атрибут теми на `<html>`. Кольори — змінні CSS і `prefers-color-scheme`.
- Мова й тема — в одному меню «три крапки» у правому верхньому куті кожної сторінки; меню — `<details>`, працює без скриптів.
- Адаптивність від 320 px: на вузькому екрані бічне меню консолі стає над вмістом, широкі таблиці прокручуються у власному блоці.
- Доступність: `label` для кожного поля, підказка над полем (у стилі `glass` сторінки користувача — під полем, §40.2), видимий фокус, контраст тексту не менше 4.5:1, цілі дотику не менше 44 px, стан показано не лише кольором, усе досяжне з клавіатури.

### 20.6 Браузери
- Підтримуються Chrome і Edge 109+, Firefox 115+, Safari 16+.
- Заборонено в стилях і скриптах: `light-dark()`, `:has()`, атрибут `popover`, `:user-invalid`, вкладеність CSS, `oklch()`, `color-mix()`, `@scope`, anchor positioning, View Transitions. `scripts/check-web-compat.sh` перевіряє це в CI.
- `backdrop-filter` — лише з такою самою формою `-webkit-` у тому ж правилі та без змінних CSS у значенні (§40.2); це перевіряє той самий скрипт.
- Дозволено, зокрема: змінні CSS, `prefers-color-scheme`, `color-scheme`, flex і grid з `gap`, контейнерні запити, `<details>`, `<dialog>`.
- Ручний чекліст для Chrome 109 і Firefox 115 — у `docs/web.md`.

---

## 21. Консоль адміністратора (`aldap-web admin`)

### 21.1 Ролі
| Дія | `viewer` | `operator` | `admin` |
|---|---|---|---|
| Перегляд (що саме бачить роль — §42.1) | люди й тривоги | люди, їхні слабкі місця й тривоги | усе |
| Зняти тимчасове блокування | — | так² | так |
| Заблокувати й розблокувати тут; створити й скасувати посилання для встановлення пароля й для підключення 2FA (§35.4); скинути 2FA користувача; відкликати паролі застосунків (§31.5); вимагати зміну пароля (§31.9) (чутливі) | — | так¹ | так |
| Затвердити чи відхилити знімок каталогу; змінити налаштування й дату перехідного періоду; створити посилання для 2FA адміністратора (чутливі) | — | — | так |

¹ Крім блокування й розблокування, посилання, скидання 2FA, вимоги змінити пароль і повернення доступу (§34.4) для акаунта з роллю в консолі — лише `admin` (§18.5, §31.9, §32.1, §43.11). Блокування, яке поставив `admin`, знімає лише `admin`.

² Крім блокування, яке вручну поставив `admin` (§43.11).

У `standalone` хто має роль у консолі, вирішує лише `admin`: склад груп `admin_group`, `operator_group` і `viewer_group`, вкладених у них груп, самі ці групи й записи людей із роллю змінює лише він (§25.8). Для API те саме означає токен із правом `admin`; токена `dir:write` замало. Нижчій ролі ядро відповідає `403 role_protected`. Роль дає лише група, DN якої збігається з DN у `[web.admin]` за правилами LDAP; якщо такої групи в каталозі немає, роль не має ніхто, про що кажуть тривога (§42.2) і `aldap check --online`.

Сторінки й дії персональних даних (§27) і розділ «Журнал дій з персональними даними» картки користувача бачить і використовує лише `admin`; для `viewer` і `operator` їх немає в меню, а виклики відповідають `403`. Історію змін запису власного каталогу (§25.8) бачать усі ролі (§42.11).

Аварійний адміністратор має роль `admin`. Кожна дія, що змінює стан, — подія `admin_action{action, target, by, role, client_ip}`. Відмова, бо роль не дозволяє дії, — подія `admin_denied{action, target, by, role}` і рядок у журналі, хоч де ядро її ухвалило: за таблицею викликів чи за станом акаунта вже під час виклику.

### 21.2 Вхід
- Режим до входу не показується (§32.6).
Одна форма: тип облікового запису (каталог або аварійний адміністратор), ім'я користувача, пароль, код 2FA. Усе надсилається разом; відповідь на будь-яку помилку однакова. Назва й підказка поля пароля кажуть, який пароль очікується:
- `vault` і `standalone`, обліковий запис каталогу — «Пароль консолі адміністратора» / "Admin console password", підказка «Пароль, який ви створили для консолі за посиланням від адміністратора. Інші ваші паролі тут не діють.» / "The password you created for the console with a link from an administrator. Your other passwords do not work here." (§32.2); пароль Insigno і пароль каталогу не приймаються;
- `proxy`, обліковий запис каталогу — «Пароль» / "Password", підказка з назвою пароля каталогу, як на сторінці користувача в `proxy` (§40.4): «Ваш робочий пароль.» / "Your work password.";
- аварійний адміністратор — пароль із конфігурації сервера.
Підказка під іменем користувача — «Ваше ім'я користувача в каталозі» / "Your directory user name", без прикладу імені (§40.5).

### 21.3 Сторінки
| Сторінка | Зміст |
|---|---|
| Огляд | Режим; сервери каталогу зі станом; вік і розмір копії каталогу; стан сховища і джерело другої половини ключа; кількість блокувань тут і тимчасових; застосунки (джерело паролів, код 2FA після пароля, перехідний період і кількість акаунтів без пароля); останні події; банер утриманого знімка (§17.3); попередження про слабші налаштування |
| Користувачі | Пошук за іменем; фільтри: усі, заблоковані тут, вимкнені в каталозі, без пароля, заблоковані тимчасово; сторінкування на сервері. Колонки: користувач, доступ, пароль, 2FA, останній вхід |
| Картка користувача | Доступ у каталозі й тут, форма блокування (причина обов'язкова, строк необов'язковий); тимчасові блокування зі зняттям; пароль і створення посилання (показ один раз, строк, копіювання); 2FA зі скиданням; історія дій; журнал дій з персональними даними (§27.6, лише `admin`) |
| Блокування | Тимчасові блокування акаунтів і адрес (§7), блокування тут |
| Події | Буфер подій із фільтрами (§7) |
| Застосунки | Профілі без секретів; лише перегляд, крім дати перехідного періоду |
| Адміністратори | Хто має ролі за групами каталогу, стан 2FA, створення посилання для підключення 2FA |
| Ліцензії | Ліцензія Insigno і сторонніх компонентів із текстами; без пункту меню, з нижнього рядка; макет `admin-licenses.html` |
| Налаштування | Політика паролів (§18.4), строк посилання, генератор, назва організації, контакти підтримки й адреса умов користування для сторінки користувача; персональні дані: назва володільця, контакт із питань персональних даних, строки §27.5, `change_notice_days` (§27.11). Кожне поле має пояснення; значення поза рекомендованими межами показано з попередженням |
| Запити щодо даних | Перелік запитів зі строками розгляду й виконання; картка запиту: тип, коментар, рішення, «Сформувати» копію, завантаження копії письмового запиту; «Зареєструвати письмовий запит» (§27.3, §27.4) |
| Заплановане видалення | Що, чиє і коли буде видалено чи знеособлено в найближчі 7 днів; «Відкласти»; підтвердження утриманого видалення (§27.5) |
| Інциденти з даними | Журнал інцидентів з відліком 72 годин (§27.10) |
| Повідомлення про обробку даних | Вступ, «Де зберігаються» і «Передача за межі країни» двома мовами, автоматичні розділи, позначка «застаріле», публікація, версії, вивантаження записів про ознайомлення (§27.2) |
| Відповідність | Перелік §27.8 і реєстр обробки (§27.7) |

Нижній рядок кожної сторінки після входу: «Insigno ALDAP», версія ядра й посилання «Ліцензії». Якщо версія `aldap-web` інша, поруч показано й її, а «Огляд» попереджає про розбіжність. На сторінці входу нижнього рядка з версією немає.

У `proxy` сторінки, колонки й дії, що стосуються паролів Insigno, не показуються. У `standalone` додаються ролі, дії й сторінки власного каталогу (§25.8), імпорту (§26) і персональних даних (§27); останні є й у `vault`.

---

## 22. Сторінка користувача (`aldap-web portal`)

У `vault` і `standalone`. Повідомлення про обробку даних, запити, копія даних і зміни ваших даних — §27.2–§27.4, §27.11.

### 22.1 Екрани
| Екран | Зміст |
|---|---|
| Вхід | Ім'я користувача (може бути підставлене з посилання, §31.10), пароль із кнопкою показу. Код 2FA запитується другим кроком після правильного пароля і лише якщо 2FA підключено |
| Встановлення пароля | Ім'я користувача і код із посилання (підставлений із посилання або введений вручну), далі — «Новий пароль» |
| Новий пароль | Правила з живою перевіркою і повним переліком символів; генератор двох видів; повтор пароля |
| Обліковий запис | Стан доступу; пароль і його зміна; 2FA і його підключення; блоки «Запити щодо даних» (§27.4), «Зміни ваших даних» (§27.11), «Де відкрито» (§42.14) і «Вхід з-за кордону» (§44.5, з етапу 41); вихід |
| Застосунки | З етапу 39, коли SSO увімкнено: плитки застосунків; перший екран після входу (§46.9) |
| Повідомлення про обробку даних | Чинна версія і «Прочитано»: у сценарії посилання — перед «Новий пароль», після входу — доки людина не прочитала, лише повідомлення і «Вийти» (§27.2); без входу `/notice` закрито (§47.4) |
| Запит щодо даних | Новий запит: тип і коментар; сторінка запиту: тип, дата подання, строк, стан, відповідь |
| Копія даних | Завантаження один раз: пароль і код 2FA, якщо підключено; строк доступності (§27.3) |
| Підключення 2FA, зміна пароля | Окремі кроки з підтвердженням чинним паролем |

Нижній рядок кожної сторінки: «Повідомлення про обробку даних» (§27.2, з етапу 30; лише після входу, §47.4), і «Правила користування» (адреса `web.portal.terms_url`; без неї посилання немає); «Ліцензії» — лише в консолі адміністратора (§32.7). Версії на сторінці немає. Шапка й підпис — §32.7.

### 22.2 Правила
- Повідомлення про невдалий вхід одне для всіх причин (хибні дані, блокування, вимкнений акаунт) і називає одну дію.
- У перехідний період підказка під паролем каже, який пароль ввести (§40.4). Вхід паролем каталогу для акаунта без пароля Insigno веде одразу на «Новий пароль»; до встановлення пароля сесія дозволяє лише цю дію, і новий пароль приймається лише з адреси, з якої людина увійшла (§36.6). За `[web.portal] password = "directory"` — §35.7: пароль Insigno сторінка лише пропонує.
- Після встановлення чи зміни пароля потрібен повторний вхід.
- Акаунт, що не має доступу (§17.2), не може ні увійти, ні встановити чи змінити пароль.
- Сторінка не показує, чи існує акаунт, ні у відповідях, ні за часом відповіді.

---

## 23. Події, API, `aldapctl`, сповіщення (доповнення до §6–§8)

### 23.1 Події
| event | level | data |
|---|---|---|
| `store_locked` / `store_unlocked` | high / low | `{reason}` |
| `sync_held` / `sync_approved` / `sync_rejected` | high / medium | `{profile, before, lost, percent, by}` |
| `local_block_set` / `local_block_removed` | medium | `{account, by, reason, until, source: panel\|api\|cli\|expiry}` |
| `password_set` / `password_changed` | low | `{account, via: link\|self_enroll\|change}` |
| `self_enrolled` | medium | `{account, profile}` |
| `password_link_created` / `password_link_used` / `password_link_revoked` | medium / low | `{account, purpose: password\|admin_2fa, by, expires, reason}` |
| `totp_enrolled` / `totp_reset` | low / medium | `{account, by}` |
| `web_login_ok` / `web_login_fail` | low / medium | `{app: admin\|portal, account, kind: directory\|emergency\|user, reason}` |
| `web_blocked` | medium | `{app, target: ip\|account, key}` |
| `admin_action` | medium | `{action, target, by, role}` |
| `admin_denied` | medium; high для `console_role` | `{action, target, by, role}` (§21.1) |
| `settings_changed` | medium | `{keys[], by}` |
| `sync_expiry_warning` | high | `{profile, before, changed, percent, earliest}` |
| `store_keys_migrated` | medium | `{upstream, moved, left}` |
| `store_backup_done` / `store_backup_failed` | low / high | `{file, bytes}` / `{reason: dir\|write\|rotate}` (§16.1) |
| `store_backup_downloaded` | medium | `{by, bytes, complete}`, `client_ip`: копію сховища забрано через API (§16.1) |
| `disk_low` / `disk_ok` | medium / low | `{volume: store\|backup\|seals\|events, free_percent}` (§42.2) |
| `privacy_seal_failed` | medium | `{reason: not_set\|unavailable}`: журнали не дістають печаток, раз на добу (§42.4, §43.6) |
| `privacy_log_mismatch` | high | `{log: actions\|directory\|seals, reason, number, seal}`, без імен людей (§42.4); поруч із `log_mismatch` для тих самих журналів |
| `log_mismatch` | high | `{log: actions\|directory\|signin_history\|values\|card_values\|events\|seals, reason, number, seal}`, без імен людей (§43.6) |
| `log_records_lost` | medium | `{log, count}`: записи журналу не записано; щонайбільше раз на годину для журналу (§43.6) |
| `log_unchecked` | medium | `{log}`, назви як у `log_mismatch`: перевірка не змогла прочитати журнал (§43.6) |
| `ended_access_repeated` | high | `{deleted, disabled, expired, blocked}`: після відновлення сховища зі старішої копії знову закрито доступ стільком людям (`expired` — повернено дату завершення доступу); без імен (§42.12) |
| `ended_access_failed` | high | `{reason: unavailable\|damaged\|missing}`, раз на добу, доки триває (§42.12) |

`bind_fail.reason` доповнюється значеннями `blocked_local`, `no_local_password`, `totp_not_enrolled`, `totp_invalid`, `store_locked`. `bind_ok.data` — полем `via: local|directory`. Паролі, коди 2FA, коди посилань, секрети TOTP у події не потрапляють.

### 23.2 API (`/v1`)
| Метод | Шлях | Scope | Опис |
|---|---|---|---|
| GET | `/v1/blocks` | locks:read | блокування Insigno |
| POST | `/v1/blocks` | locks:write | `{account, reason, until}` |
| DELETE | `/v1/blocks/{account}` | locks:write | зняти |
| GET | `/v1/users`, `/v1/users/{account}` | admin | акаунти зі станом доступу, без хешів і секретів |
| POST | `/v1/users/{account}/link` | admin | створити посилання для встановлення пароля |
| DELETE | `/v1/users/{account}/totp` | admin | скинути 2FA |
| GET | `/v1/sync/{profile}/held` | admin | утриманий знімок: перелік змін |
| POST | `/v1/sync/{profile}/held` | admin | `{decision: approve\|reject}` |
| GET | `/v1/store` | status:read | стан сховища (без ключів) |
| POST | `/v1/store/unlock` | admin | повторити отримання другої половини |

`/v1/status` доповнюється режимом, станом сховища і віком копій. API для вебконтейнерів — §20.2.

### 23.3 `aldapctl`
Нові команди: `store init|status|unlock|backup|rekey`, `admin init|totp-show`, `user list|show|block|unblock|link|totp-reset`, `sync review|approve|reject <profile>`. Посилання для встановлення пароля виводиться один раз.

### 23.4 Сповіщення
- Новий `channel.type = "ntfy"`: `server`, `topic`, `token[_file]` (необов'язковий), `priority`. Формат запиту — за офіційною документацією сервісу.
- `telegram`, `virola`, `ntfy` описуються в документації як шаблони вебхука. Чинні конфігурації працюють без змін.
- Перелік дефолтних подій каналу доповнюється `store_locked`, `sync_held`, `local_block_set`, `sync_expiry_warning` (§17.3), `store_backup_failed` (§16.1), `ended_access_repeated` і `ended_access_failed` (§42.12), `breached_list_failed` (§31.8), `breached_passwords_found` (§31.9), `upstream_service_bind_suspended` (§32.4) і `totp_self_enrolled` (§35.6).

---

## 24. Розгортання (доповнення до §10)

### 24.1 Образи
- `aldap` (ядро, `aldapctl`) і `aldap-web` — з одного `Dockerfile`, DHI: збірка у `-dev`, виконання у `static`; користувач 65532; оболонки немає. Базові образи закріплені за digest: публічні, зокрема стендів, — просто в `FROM`, їх оновлює Dependabot; DHI — `build.sh` під час складання.
- Перевірка стану без оболонки: `aldap check --quick`, `aldap-web healthcheck`.
- `aldap-web healthcheck` з власним TLS не залежить від імен у сертифікаті й від `base_url`: ім'я для перевірки береться з сертифіката `[tls] cert`, який завантажив контейнер (перше DNS-ім'я, інакше перша IP-адреса), і сервер має віддати саме цей сертифікат (звірка байт у байт). Без `InsecureSkipVerify` і без нових ключів. За зворотним проксі в сертифікаті вебконтейнера — ім'я, за яким до нього звертається проксі (ім'я контейнера чи сервісу); публічний домен — лише коли браузери звертаються до контейнера напряму (`docs/web.md`).

### 24.2 Три приклади compose
| Файл | Склад |
|---|---|
| `deploy/compose/proxy.yml` | ядро в `proxy` |
| `deploy/compose/proxy-admin.yml` | ядро в `proxy` зі `[store]` і консоль адміністратора |
| `deploy/compose/vault.yml` | ядро у `vault`, консоль адміністратора, сторінка користувача |

- Кожен сервіс: `read_only: true`, `tmpfs` для тимчасових шляхів, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `mem_limit`, `cpus`, `pids_limit`, `ulimits: core: 0`, `healthcheck`.
- Мережі: застосунки ↔ ядро; вебконтейнери ↔ ядро (окрема внутрішня). Сховище — іменований том лише в ядрі. Консоль публікується на внутрішній адресі.
- Секрети — через `secrets:`; кожен лише тому контейнеру, якому потрібен; у `environment:` секретів немає. Опубліковані порти — 1024 і вище.
- Файли працюють без змін із `docker compose` і `podman compose` (rootless). `docs/podman.md` описує запуск після перезавантаження і права на томи.
- Тека `/run/aldap` (сокет `aldapctl`) доступна лише ядру (власник 65532, `0700`): без параметрів `uid=`/`gid=`, які Podman не приймає, і без теки, відкритої на запис усім. У Compose — іменований том, що бере власника й права з теки образу (і в Docker, і в `podman compose`); у Quadlet і `docs/podman.md` — власний механізм Podman. Перевірка в CI на Podman 4.9.3 (раннер `ubuntu-24.04`) — на кожному PR і щоночі (з етапу 31).
- Друга половина ключа в Keyholder: у `vault.yml` — закоментований варіант; `docs/vault.md` пояснює заміну `half2_file` на `[store.key.keyholder]` і секрет `key_file`.

### 24.3 Документація
`docs/vault.md` (режими, сховище, ключ, резервна копія, перехідний період), `docs/web.md` (вебконтейнери, заголовки, браузери, чекліст), оновлені `docs/config.md`, `docs/api.md`, `docs/events.md`, `docs/security.md`, `docs/THREAT_MODEL.md`, `docs/limitations.md`.

### 24.4 Критерії приймання режимів зі сховищем (доповнення до §13)
1. Режим `proxy` без `[store]` поводиться як до появи сховища (golden, `TestProxyModeNoStore`).
2. Зупинка upstream не заважає входу з паролем Insigno; перезапуск ядра під час простою upstream — теж.
3. Викрадений вебконтейнер без дійсної сесії адміністратора не може виконати жодної дії консолі; токен ролі `portal` не відкриває викликів консолі.
4. Жоден лог, подія, відповідь API чи артефакт CI не містить паролів, кодів 2FA, кодів посилань, секретів TOTP, половин ключа.
5. Обидві мови повні; макети й сторінки збігаються за виглядом і текстами; перевірка сумісності браузерів зелена.
6. Незалежний аудит безпеки режиму `vault` (Stage 25e) без відкритих знахідок рівня High і вище; аудит перед версією 1.0 — Stage 38 (§24.7, §29.7).

### 24.5 Відкриті питання (доповнення до §14)
- ⁉️ Автоматичний запуск браузерних тестів саме на Chrome 109 і Firefox 115 — до рішення діє ручний чекліст.

### 24.6 Встановлення з архіву вихідного коду
- Релізи на GitHub не публікуються; образи не публікуються в реєстр і збираються на місці. Встановлення: архів вихідного коду гілки `main` (Code → Download ZIP на сторінці репозиторію) → сервер → розпакування в нову теку → `docker login dhi.io` (обліковий запис Docker Hub і персональний токен) → `./build.sh --dhi` (Podman: `./build.sh --podman --dhi`) → приклад compose §24.2.
- Збірка не потребує `.git`: версія — з `VERSION`, коміт — `none`, без помилки. CI збирає з `git archive` у теці без `.git`.
- `docs/install.md`: вимоги до хоста, перевірка номера коміту архіву, перше встановлення, оновлення (резервна копія сховища, нова тека, збірка, перезапуск), повернення до попередньої версії.
- `release.yml` запускається лише вручну й нічого не публікує: бінарники, SBOM і контрольні суми — артефакти запуску. Тригерів `push` (теги) і `pull_request` немає.

### 24.7 Гілки
- `main` — перевірена лінія `proxy` і `vault`: з неї в будь-який момент збирається встановлення (§24.6).
- `develop` — етапи 26–50. У `main` вона потрапляє після аудитів: Stage 38 (етапи 26–37), Stage 40 (SSO і весь код), Stage 44 (блокування за адресою, довірені браузери й RADIUS), Stage 46 (`aldap-passwd`), Stage 48 (`aldap-keyholder` і зовнішній помічник, Stage 47b), Stage 50 — щоразу за командою власника.
- Версія 1.0.0 — злиття `develop` у `main` після перевірки Stage 38i з вердиктом «МОЖНА ЗАПУСКАТИ» (§47.1), коли всі знахідки виправлено або відкладено рішенням власника, з тегом `v1.0.0` за командою власника. До того — версії 0.x. Далі SemVer: патч — виправлення, мінорна — нові можливості, мажорна — несумісні зміни.
- Виправлення `proxy` чи `vault`, потрібне до того, — окремий PR у `main` з підвищенням патч-версії; після злиття `main` зливається в `develop` (єдиний дозволений merge-коміт; конфлікт `VERSION` вирішується на користь `develop`, обидва записи `CHANGELOG.md` лишаються).

### 24.8 Аудит безпеки
Діє для кожного етапу аудиту (Stage 38, 40, 44, 46, 48, 50, щорічного Stage 51) і для повторних аудитів після виправлень (Stage 38c, Stage 38e, Stage 38g — з відступом §45.1); загальні вимоги — `.claude/rules/audit.md`.
- **Коли.** Перед першим запуском і перед великим випуском; після етапу, що змінив вхід, права чи обробку персональних даних або відкрив щось назовні; після зміни розгортання чи інциденту безпеки; на вимогу власника; щонайменше раз на 12 місяців, доки продукт у вжитку. Кожен аудит — окремий етап у `TASKS.md`.
- **Що перевіряється і навіщо.** Предмет аудиту — власний код цього репозиторію, написаний у його сесіях розробки; аудит замовив власник проєкту. Insigno зберігає й обробляє персональні дані людей: облікові записи, хеші паролів, секрети 2FA, історію входів. Вада тут шкодить людям, тому мета аудиту — знайти й виправити кожну ваду до того, як застосунок отримає справжні дані.
- **Межі.** Сесія перевіряє лише Insigno: код репозиторію і його тимчасову копію на `localhost` з вигаданими людьми. Чужих систем, адрес і людей вона не торкається. Мета — довести ваду й описати виправлення, а не створити засіб атаки: для підтвердження досить тесту, що падає, або найменшого запиту до тимчасової копії.
- **Рівні.** Кожна знахідка, хоч що її знайшло, має один із п'яти рівнів — критична, висока, середня, низька, довідкова — за наслідком і за тим, хто може нею скористатися (означення — `.claude/rules/audit.md`). Рівень сповіщення ZAP ставиться наново за цими означеннями. Знахідки Stage 38 мали три рівні; повторний аудит ставить їм рівні наново.
- **Критична знахідка** не чекає кінця аудиту: сесія одразу пише власникові один простий рядок — що відкрито й кому; якщо та сама вада є у версії, яка вже працює, це стоїть першим. Аудит іде далі, не чекаючи відповіді.
- **Блокери.** Запуск блокують: відкриті критичні й високі знахідки; невиконані вимоги ASVS рівня 2; перевірки, яких не зроблено або зроблено частково. Блокер знімає лише виправлення або письмове прийняття ризику власником — що, чому, до якої дати — записане у звіті. Середні знахідки не блокують; кожна має у звіті запропонований строк виправлення.
- **Якість версії 1.0.** Для версії 1.0 діє суворіше правило: виправлено кожну підтверджену знахідку будь-якого рівня. Відкласти знахідку може лише власник; його рішення з причиною й датою записується у звіті, а в `docs/DECISIONS.md` — без опису атаки. Для версії 1.0 власник зробив одноразовий відступ: §45.1, §45.2.
- **Якщо спрацював захисний фільтр.** Сервіс, у якому працює сесія, може відхилити крок аудиту або продовжити його на іншій моделі. У кожному з цих випадків сесія:
  1. зупиняється й не продовжує інших частин аудиту;
  2. не переформульовує запит, щоб обійти фільтр, і не передає крок іншому агентові чи моделі;
  3. пише власникові: який крок відхилено, що вже перевірено, що лишилося, які є варіанти;
  4. чекає його рішення.
- Відхилений крок має у звіті позначку «не перевірено». Доки такий крок є, вердикт — «НЕ МОЖНА».
- Щоб зупинка не знищила зробленого, сесія зберігає знахідки після кожної частини аудиту там, де зберігаються звіти, і пише власникові одним рядком, що додано; наприкінці — повний звіт. Якщо фільтр обірвав відповідь і попередження не вийшло, перша наступна відповідь сесії починається з нього.
- Аудит виконує окрема сесія, не та, що писала код. У цьому репозиторії вона нічого не змінює: не комітить, не пушить, не створює гілок, PR та issue; виняток — запис про проведений аудит (нижче). GitHub Actions для аудиту не використовуються, `audit.yml` не створюється.
- Складники:
  - перевірка коду окремим агентом, який отримує код і ТЗ, а не пояснення автора, — на іншій моделі, якщо сесія її пропонує;
  - статичний аналізатор понад правила безпеки лінтера;
  - звірка з OWASP ASVS 5.0.0 рівня 2: перед версією 1.0 і перед кожним великим випуском — кожна вимога; в інших аудитах — вимоги, яких торкнулися зміни від останнього перевіреного коміту, і всі невиконані. Вимоги — номерами, текст стандарту не копіюється; матриця (номер, стан, доказ) зберігається зі звітами;
  - динамічне сканування ZAP;
  - скан робочого образу на відомі вразливості;
  - підсумок для перевіреного коміту того, чого вимагають інші правила: аудит вразливостей залежностей, скан секретів по всій історії, ліцензії, захист контейнерів, строки зберігання й перевірене відновлення з резервної копії.
- Чого сесія перевірити не може (наприклад, образ, зібраний на сервері власника), вона записує як «не перевірено» і каже, що має зробити власник.
- ZAP: чинний випуск з офіційного репозиторію, SHA-256 звірено з `ZapVersions.xml`; запуск у сесії одним планом `zap.sh -cmd -autorun`; перед сканом `-addonupdate` оновлює додатки. Перший крок сесії — завантажити й запустити ZAP; якщо не вийшло — питання власникові з варіантами.
- План ZAP: павук і активний скан мають межі часу; завдання `exitStatus` — `errorLevel: High` і `warnLevel: Medium`; увесь скан — одна фонова команда з межею, більшою за суму меж плану. Скан, зупинений межею, — частковий. Сповіщення ігнорується лише в плані, з причиною, і названо у звіті. Версії ZAP і додатків (`-suppinfo`) і хеш плану — у звіті.
- Ціль сканування — тимчасова копія Insigno на `localhost` із вигаданими людьми; робочий сервер — ніколи. Вихідні з'єднання копії — пошта, вебхуки, канали сповіщень, syslog — замінено заглушками або вимкнено: активний скан їх викликає.
- Вхід для сканування: скрипт аудиту входить тестовою людиною звичайним шляхом (пароль і код 2FA з її секрету) і передає ZAP готову сесію, окремо для кожної ролі консолі й для сторінки користувача. Обходу входу, перемикача чи спеціального акаунта в коді Insigno немає. Вихід під час сканування — скан не зараховано.
  - Сторінка користувача: у копії збільшено `[web.portal] session_idle` і `session_max`, або скрипт входить повторно.
  - Консоль (§33.7): сесію продовжує лише підпис ключа, що лежить у браузері, а cookie щоразу замінюється. Тому вхід виконує справжній браузер, він лишається відкритим до кінця сканування, і скрипт після кожної заміни передає ZAP чинне cookie. У копії збільшено `[web.admin] session_proof` (найбільше `"15m"`), `session_idle`, `session_max` і `step_up_after`; свіжий код 2FA, коли він потрібен, вводить той самий скрипт.
  - Вихід, завершення сесій і дії, після яких тестова людина не може увійти, зі сканування з готовою сесією вилучено й перевірено окремо; їх перелік — у звіті.
- Ліміти й блокування під час сканування: адресу сканера й тестові акаунти в копії звільнено наявними ключами `[ratelimit] allow_cidrs` і `allow_accounts`. Власних лічильників невдалих входів вебу (§20.2) ці ключі не вимикають, тому сторінки входу сканують окремим проходом без сесії, на окремій копії; блокування під час нього — очікуваний результат. Ліміти, блокування й виявлення атак перевіряються також на копії зі звичайними налаштуваннями.
- Скан, що не дійшов до сторінок за входом, — невдалий. Досягнуті адреси звіряються з переліком маршрутів застосунку: маршрут, до якого скан не дійшов, — перевірка, якої не зроблено. У звіті — сторінки й виклики API, до яких дійшов скан, і ті, до яких ні.
- **Де звіти.** Звіти, план і скрипти ZAP, вивід сканерів, матрицю ASVS і тести, що доводять знахідки, сесія зберігає поза цим репозиторієм — там, де сказав власник у завданні сесії; там само вона бере попередні звіти. Якщо завдання цього не каже, сесія питає власника. Цей репозиторій того місця не називає й не має на нього посилань: ні в документах, ні в завданнях, ні в коментарях, ні в комітах, ні в pull request. План ZAP у `.zap/` цього репозиторію не лежить.
- **Звіт** — українською, для читача, що читає по діагоналі. Перший рядок — вердикт: «МОЖНА ЗАПУСКАТИ» або «НЕ МОЖНА» з блокерами за видами, критичні першими (наприклад, «НЕ МОЖНА: 1 критична, 2 високі»). Далі лише те, що блокує, по одному простому рядку, критичні першими. Подробиці — після: перевірений коміт, що перевірено, що ні й чому, знахідки за рівнями з місцем, наслідком і виправленням. У чат власникові сесія пише вердикт і те, що блокує.
- Виправлення — окрема сесія, звичайними PR. Кожне має тест, що падає без нього; тест, який відтворює знахідку, до того зберігається зі звітом і з'являється тут лише разом із виправленням; опис PR не містить способу атаки.
- **Повторний аудит.** Після етапу виправлень окрема сесія проходить той самий план знову: перевіряє, що тест кожної знахідки тепер проходить, віддає виправлення на перегляд окремому агентові й складає новий звіт зі станом кожної знахідки попереднього. Вердикт змінює лише новий звіт.
- Цей репозиторій записує про аудит лише три речі, у `docs/AUDIT.md`: дату, перевірений коміт і вердикт.
- Аудит агентом не замінює перевірки на злам людиною: перед першим запуском із персональними даними сесія нагадує про неї власникові.

---

## 25. Режим `standalone`: власний каталог

### 25.1 Режим і склад
- `server.mode = "standalone"`: Insigno сам є каталогом. Користувачі, групи, підрозділи (OU) і власні поля зберігаються у сховищі; upstream немає. Вмикається лише явно; вимагає `[store]` і `[directory.local]`.
- Усе з §16, §17.4, §18–§23 діє так само, як у `vault`: сховище і ключ, блокування тут, паролі Insigno, посилання для встановлення пароля, код 2FA, консоль, сторінка користувача. Паролі в `standalone` — лише власні (виняток на час перенесення — §26.3).
- Один екземпляр — один режим. Каталог, скопійований з AD (`vault`), і власний каталог (`standalone`) — це два окремі екземпляри з окремими сховищами, ключами й консолями.
- У `standalone` секції `[[upstream]]` для профілів заборонені (помилка валідації). Джерело для перенесення описує `[migration]` (§26).
- Режими `proxy` і `vault` не змінюються: `TestUpstreamRequestsGolden`, `TestProxyModeNoStore` і тести `vault` лишаються без змін; файл `directory.db` у них не створюється і не відкривається (`TestNoDirectoryOutsideStandalone`).

### 25.2 Дерево каталогу
- Корінь — `directory.local.base_dn` (напр. `dc=example,dc=org`). Під ним — дерево підрозділів `ou=<назва>` довільної глибини; його будує адміністратор. Порожній каталог при першому запуску отримує `ou=people`, `ou=groups` і групу `cn=users,ou=groups`.
- Користувач: `uid=<логін>,<підрозділ>`; класи `top`, `person`, `organizationalPerson`, `inetOrgPerson`. Група: `cn=<назва>,<підрозділ>`; класи `top`, `groupOfNames`. Користувачі й групи можуть лежати в будь-якому підрозділі.
- Кожен запис має незмінний `entryUUID` (випадковий UUID), `createTimestamp`, `modifyTimestamp`. `entryUUID` — ключ запису у сховищі й стала ознака акаунта для застосунків; переміщення чи перейменування його не змінює.
- Переміщення запису між підрозділами й перейменування змінюють DN; консоль попереджає, що застосунки, які запам'ятали DN, побачать новий запис.
- LDAP читає деякі літери як інші: повноширинні літери й цифри — як звичайні, `ſ` — як `s`, `µ`, `ς` та `İ` — як схожі на них. Дві назви (і дві адреси пошти), які LDAP читає однаково, для каталогу — одна назва. Нова або змінена назва підрозділу чи групи й нова адреса пошти з такою літерою відхиляється, хоч би звідки прийшла: консоль, `aldapctl`, API, імпорт. Записи, створені раніше, лишаються як є, їх називають `aldap check --online` і тривога (§42.2); якщо дві групи мають один DN для LDAP, членство й роль дає та, чия назва записана звичайними літерами, а коли такої немає — жодна.
- Підрозділ видаляється лише порожнім.
- Схема (`subschemaSubentry`) не публікується. RootDSE — як у §4.1, `namingContexts` = бази профілів.

### 25.3 Користувачі
| Поле | Атрибут | Правила |
|---|---|---|
| Логін | `uid` | обов'язковий; `[a-z_][a-z0-9_.-]{0,31}`; унікальний у всьому каталозі без урахування регістру |
| Ім'я, прізвище, повне ім'я | `givenName`, `sn`, `cn`, `displayName` | `sn` і `cn` обов'язкові; `cn` типово складається з імені та прізвища |
| Пошта | `mail` | формат адреси; унікальна, якщо `unique_mail = true` (дефолт) |
| Телефони | `telephoneNumber`, `mobile` | кілька значень |
| Дата народження | `dateOfBirth` | необов'язкова, одне значення, тип «дата»; у LDAP — `YYYYMMDD`, інший формат — `attrs.computed` профілю; персональні дані (§27.5); змінює лише адміністратор; імпорт (§26) переносить її з `dateOfBirth`, `schacDateOfBirth`, `birthDate`; власне поле з такою назвою — ядро не стартує й називає офлайн-команду `aldapctl dir field adopt dateOfBirth`: правильні дати переходять у вбудоване поле, неправильні лишаються у власному полі під новою назвою й перелічуються у звіті; жодне значення не видаляється (з етапу 31) |
| Посада, відділ, організація, табельний номер, опис, мова | `title`, `departmentNumber`, `o`, `employeeNumber`, `description`, `preferredLanguage` | необов'язкові |
| Стан | — | «увімкнено» або «вимкнено»; необов'язковий строк дії |
| Власні поля | за §25.5 | — |

- Вхід (bind і вебсторінки): за DN, за `uid`, за `mail` (якщо пошта унікальна).
- Вимкнений акаунт і акаунт із простроченим строком дії не може увійти (`bind_fail{reason=disabled|expired}`), не показується застосункам і не входить до `member`. Блокування тут (§17.4) діє окремо й так само.
- Новий акаунт не має пароля: адміністратор створює посилання для встановлення пароля (§18.5).

### 25.4 Групи
- `member` — прямі члени: користувачі й інші групи (вкладеність). Цикли заборонені. Порожня група дозволена (атрибут `member` тоді відсутній).
- `memberOf` користувача обчислюється: `directory.local.member_of = "nested"` (дефолт) — прямі й успадковані через вкладеність групи; `"direct"` — лише прямі.
- Назва групи (`cn`) унікальна у всьому каталозі. Необов'язкові `description` і власні поля.
- Віртуальні групи профілю (§4.4) працюють поверх цих груп без змін.
- Групи `admin_group`, `operator_group`, `viewer_group` з `[web.admin]` — DN груп власного каталогу. Аварійний адміністратор діє завжди.

### 25.5 Власні поля
Адміністратор описує поля користувачів і груп у консолі; опис зберігається у сховищі.

| Властивість | Значення |
|---|---|
| Назва атрибута | `[a-zA-Z][a-zA-Z0-9-]{0,63}`; не збігається з вбудованими й службовими |
| Підпис | англійською й українською |
| Тип | `string`, `text`, `integer`, `boolean`, `date`, `email`, `phone`, `url` |
| Кілька значень, обов'язкове, унікальне, найбільша довжина | за потреби |
| Персональні дані | позначка, типово ввімкнена (§27.5) |
| Людина змінює сама | типово ні; якщо так — поле редагується на сторінці користувача після підтвердження паролем |

- Застосунок бачить поле лише тоді, коли воно є в `attrs.allow` його профілю (§4.1); `*` заборонено, як і раніше.
- Зміна типу поля з наявними значеннями і видалення поля зі значеннями вимагають підтвердження з кількістю записів, яких це стосується.

### 25.6 Поля для Linux і ключі SSH
`[directory.posix] enabled = true` (дефолт у `standalone`).

- Користувач отримує класи `posixAccount` і (за наявності ключів) `ldapPublicKey`: `uidNumber`, `gidNumber`, `homeDirectory`, `loginShell`, `gecos`, `sshPublicKey` (кілька значень). Група — клас `posixGroup` (за RFC 2307bis, допоміжний): `gidNumber`, `memberUid`.
- Номери призначаються автоматично від `uid_min` і `gid_min` (дефолт 10000) і ніколи не видаються вдруге, навіть після видалення запису. Номер можна задати вручну; зайнятий номер — відмова. Номер, менший за `uid_min` чи `gid_min`, задає лише роль `admin` (в API — токен із правом `admin`): такі номери мають місцеві облікові записи серверів.
- `gidNumber` користувача — номер групи `primary_group` (дефолт `users`). `homeDirectory` і `loginShell` — за шаблонами `home = "/home/{uid}"` і `shell = "/bin/bash"`; змінюються для окремого акаунта.
- Віртуальна група профілю (§4.4) з `objectclass = "posixGroup"`, у якої `members.ad_groups` містить рівно одну групу власного каталогу, бере `gidNumber` цієї групи; `gid_number` у такій групі — помилка `aldap check`. Решта віртуальних груп задає `gid_number` вручну, як і раніше.
- Ключ SSH перевіряється за форматом (тип, base64, необов'язковий коментар); ключі RSA, коротші за 3072 біти, і DSA відхиляються. Додає й прибирає ключі адміністратор (ролі `operator`, `admin`); самій людині це дозволено лише за `self_service_keys = true` (дефолт `false`) з підтвердженням паролем і кодом 2FA, якщо його підключено.
- Який сервер бачить яких людей, визначає профіль сервера (фільтр за групою), як для будь-якого застосунку.

### 25.7 Профілі, bind і стан доступу
- Профіль у `standalone` — погляд на власний каталог: `bases` і `sources` — DN усередині `base_dn`; фільтри, `attrs`, мапінг, обчислювані атрибути, віртуальні групи, маскування, honeytokens, ліміти й IDS працюють як у §4–§6. Дефолтний обов'язковий фільтр — `(objectClass=inetOrgPerson)`.
- `virtual_base` обов'язковий, як і в інших режимах: застосунок бачить віртуальне дерево (§4.1), справжні DN власного каталогу назовні не виходять.
- Внутрішньо власний каталог віддає профілям знімок у тій самій формі, що й копія каталогу (§17.1), тож пошук і bind із паролем Insigno (§18.1) мають один шлях виконання в `vault` і `standalone`. Зміна в каталозі потрапляє у знімок до завершення виклику, що її зробив.
- Запис через LDAP відхиляється, як і раніше (`unwillingToPerform`, `op_denied`); єдиний виняток — §26.4.
- Запобіжника синхронізації (§17.3) у `standalone` немає: його роль виконують підтвердження масових дій (§25.9, §27.5).

### 25.8 Керування
| Дія | `viewer` | `operator` | `admin` |
|---|---|---|---|
| Перегляд каталогу | так | так | так |
| Створити й змінити користувача; членство в групах; увімкнути й вимкнути; ключі SSH (чутливі) | — | так | так |
| Підрозділи; створити, перейменувати, видалити групу; власні поля; видалити й відновити користувача; імпорт і перенесення (чутливі) | — | — | так |

- Групи ролей консолі, вкладені в них групи й записи людей із роллю змінює лише `admin` (§21.1), поодинці, масово й через членство з будь-якого боку. Дату народження змінює лише `admin` (§25.3): у формі оператора цього поля немає.
- Ті самі дії доступні через API (§29.2), `aldapctl dir` (§29.3).
- Сторінки консолі: «Каталог» (дерево підрозділів зі списком записів), форма користувача, «Групи» з членами, «Поля», «Імпорт». Сторінка «Користувачі» (§21.3) у `standalone` показує власний каталог і отримує кнопку створення.
- Видалення користувача, групи, підрозділу чи поля і масова дія в консолі просять код 2FA в самому підтвердженні, коли остання перевірка 2FA старша за 5 хвилин (або за `step_up_after`, якщо той коротший); правильний код відкриває нові 5 хвилин. Поки код не потрібен, верхній рядок консолі показує зворотний відлік. Масова дія в консолі завжди показує перелік перед виконанням, хоч би скільки акаунтів вона зачіпала.
- Кожна зміна — подія `dir_changed` (§29.1) і запис в історії запису: хто, коли, які поля. Значень полів подія не містить.

### 25.9 Видалення і відновлення
- Видалення користувача чи групи позначає запис на видалення: він одразу зникає для застосунків і не може увійти, але зберігається цілим `privacy.grace_days` (§27.5) і відновлюється з консолі одним кроком.
- Після строку запис видаляється остаточно за §27.5.
- Дія, що за один раз видаляє або вимикає понад `privacy.mass_guard` (дефолт 20) акаунтів, виконується лише після окремого підтвердження з переліком.

---

## 26. Перенесення з іншого каталогу і паролі (`standalone`)

### 26.1 Імпорт із файлів
- `aldapctl dir import --file <f>` приймає LDIF і CSV: підрозділи, користувачів, групи з членством, власні поля.
- Спершу завжди сухий прогін зі звітом: що буде створено, оновлено, пропущено і чому (дублікат логіна чи пошти, невідоме поле, хибний формат). Без `--apply` нічого не змінюється.
- Наявні записи не перезаписуються без `--update`. Імпорт нічого не видаляє.
- Збіг лише за логіном (групи — за назвою, підрозділу — за назвою й місцем) не доводить, що це той самий запис: без `--update` наявний запис не отримує ні ідентифікатора джерела, ні хеша пароля з файлу. З `--update` отримує обидва. Звіт називає такі облікові записи в обох випадках.
- Хеш пароля для облікового запису, який уже пов'язано із записом джерела й який ще не має власного пароля, теж переноситься лише з `--update`; звіт називає кожен такий обліковий запис в обох випадках. Хеш, який уже перенесено раніше, лишається, і звіт про нього не згадує.
- Звіт показує надані права: нових учасників кожної групи, стан кожного нового чи зміненого облікового запису й окремо — хто отримує чи втрачає роль консолі.
- Межі одного імпорту: 100 000 записів, 10 000 нових підрозділів, 10 000 груп зі стовпця `groups`, підрозділи до 20 рівнів углиб (глибші записи пропускаються), із сервера — 256 МіБ значень. Поки імпорт перевіряється чи застосовується, каталог відповідає; імпорти йдуть по одному, і обірваний виклик зупиняє свій імпорт.
- `aldapctl dir apply --file <f>` застосовує той самий файл повторно без змін у вже відповідних записах, тож файл може бути описом бажаного стану.

### 26.2 Імпорт з LDAP або AD
- `[migration]`: `url`, `bind_dn`, `bind_password[_file]`, `tls_ca_file`, `base_dn`, `user_filter`, `group_filter`, `kind = "ad" | "generic"`, мапінг атрибутів, `keep_tree = true` (повторити дерево підрозділів джерела) або `target_ou`.
- Джерело лише читається. Сталий ідентифікатор запису джерела (`objectGUID` або `entryUUID`) зберігається, тож повторний імпорт оновлює ті самі записи, а не створює нові.
- Переносяться підрозділи, користувачі, групи з членством (зокрема вкладеним), стан «вимкнено», строк дії, вибрані атрибути. Службові атрибути джерела й коди 2FA не переносяться.
- Атрибути стану, які сервер віддає лише на запит за назвою (`nsAccountLock`, `pwdAccountLockedTime`, `krbPrincipalExpiration`, `pwdEndTime`), і назви з `[migration.map]` запитуються поіменно. Мапінг атрибута стану стану не скасовує. Блокування після хибних паролів (`pwdAccountLockedTime` із часом) не переноситься, і звіт це називає.
- Звіт про перенесення із сервера і з LDIF завжди каже, скільки користувачів мають позначку про стан, скільки з них вимкнено і скільки мають дату кінця доступу. Якщо позначки немає в жодного, звіт просить порівняти зі списком вимкнених у попередньому каталозі.
- Сухий прогін і правила §26.1 діють так само. Подія `dir_import`.

### 26.3 Паролі під час перенесення
Паролі джерела не читаються і не копіюються, якщо джерело їх не віддає (AD та сервери, що не показують `userPassword`). Для таких джерел діє збереження під час входу:

- `migration.capture_until` (RFC 3339; змінюється в консолі: пізніша дата — лише запитом `change`, §42.8). До цієї дати перенесений акаунт без пароля Insigno перевіряється в джерелі bind'ом його DN у джерелі. Якщо джерело прийняло пароль, Insigno обчислює власний argon2id-хеш цього пароля і зберігає його; відтоді акаунт перевіряється лише в Insigno. Подія `password_captured{account, profile}`.
- Перед запитом до джерела діють ліміти, negative cache, lockdown і стан доступу. Пароль у відкритому вигляді існує лише в пам'яті на час перевірки.
- Збережений так пароль може не відповідати політиці (§18.4): він приймається, акаунт отримує позначку «потрібна зміна», і сторінка користувача після входу веде на зміну пароля. Вхід у застосунки при цьому працює.
- Після дати — лише паролі Insigno; хто не входив, отримує посилання для встановлення пароля. Консоль показує кількість акаунтів без пароля Insigno.
- Це єдиний виняток із правила «пароль каталогу не зберігається» (§18.2); у `vault` правило діє без винятків (`TestDirectoryPasswordNeverStored` лишається).

Якщо джерело віддає хеші (`userPassword`), імпорт приймає схеми `{ARGON2}`, `{SSHA512}`, `{SSHA256}`, `{SSHA}` і `{CRYPT}` з префіксами `$6$`, `$5$`, `$2a$`, `$2b$`, `$2y$`. Такий хеш зберігається зашифрованим і після першого вдалого входу замінюється argon2id-хешем. Хеш `{ARGON2}`, що потребує понад учетверо більше пам'яті чи обчислень, ніж `[vault.hash]`, не приймається (`cost`). Несолоні й відкриті значення (`{MD5}`, `{SHA}`, `{SMD5}`, відкритий текст) не імпортуються; звіт сухого прогону перелічує такі акаунти.

### 26.4 Зміна пароля через LDAP
- `directory.local.ldap_password_change = false` (дефолт). Коли `true` (лише `standalone`), акаунт може змінити **власний** пароль через LDAP: розширена операція Password Modify (RFC 3062) або заміна `userPassword` у власному записі.
- Умови: з'єднання з TLS; bind цим самим акаунтом; для Password Modify з полем старого пароля — він перевіряється. Діють політика, історія й перелік витоків (§18.4), ліміти спроб, події `password_changed{via: ldap}`. Після зміни вебсесії акаунта завершуються. З'єднання, відкрите окремим паролем застосунку (§31), основного пароля не змінює.
- З'єднання належить акаунту, який його відкрив, а не логіну чи адресі пошти: коли їх передано іншій людині, її пароля воно не змінює. Діє воно лише для пароля, яким його відкрито: після скидання чи зміни пароля деінде, коли пароль прострочено або адміністратор вимагає його змінити, коли акаунт заблоковано, вимкнено чи закрито за неактивність — відмова.
- Сервісний акаунт застосунку (client bind) і будь-хто інший чужий пароль змінити не може. Усі інші операції запису відхиляються, як і раніше.
- У профілі з `second_factor = "totp"` зміна пароля через LDAP заборонена. Так само для акаунта з роллю в консолі чи з підключеною 2FA в будь-якому профілі: він змінює пароль на сторінці користувача, з кодом (§32.1).

### 26.5 NT-хеш
- `[vault.nt_hash] enabled = false` (дефолт), `group` — DN групи. Діє у `vault` і `standalone`. Призначення — модуль RADIUS (§37); до його появи значення ніхто не читає, і `aldap check` про це попереджає.
- Коли ввімкнено, під час встановлення, зміни чи збереження пароля (§26.3) для членів групи обчислюється NT-хеш пароля і зберігається у сховищі зашифрованим. Для інших акаунтів він не обчислюється.
- NT-хеш рівноцінний паролю: API, події, журнали й резервні копії у відкритому вигляді його не містять (`TestNoSecretsInOutput`). Акаунт, що вийшов із групи, втрачає NT-хеш при найближчому перерахунку членства; вимкнення налаштування видаляє всі NT-хеші.
- Консоль показує попередження поруч із налаштуванням і кількість акаунтів із NT-хешем.

---

## 27. Персональні дані

Застосунок дає інструменти й попереджає; прогалини в налаштуваннях адміністратора він показує, але нічого через них не блокує і не вгадує, що має компанія. Обсяг — мінімум, якого вимагають Закон України «Про захист персональних даних» (№ 2297-VI), Типовий порядок обробки персональних даних (наказ Уповноваженого № 1/02-14) і GDPR там, де він вимагає більшого: що закон дає на запит, дається на запит; що людина має знати без імені працівника, показується без імені. Перелік норм — `docs/legal.md` (пам'ятка, не юридична порада).

### 27.1 Де діє
| Частина | `proxy` | `vault` | `standalone` |
|---|---|---|---|
| Журнал дій з персональними даними (§27.6): перегляди картки користувача і строк журналу | за наявності `[store]` | так | так |
| Решта розділу: повідомлення, запити й копія даних, зміни ваших даних, заплановане видалення, реєстр, інциденти з даними, «Відповідність» | за наявності `[store]` і хоча б одного профілю із `second_factor` (§35.5) | так | так |

Сторінки й дії розділу в консолі адміністратора — лише роль `admin` (§21.1). Кожне вивантаження персональних даних (копія для письмового запиту, записи про ознайомлення, реєстр обробки) щоразу запитує код 2FA консолі.

### 27.2 Повідомлення про обробку даних
- Текст зберігається у сховищі двома мовами й має версії. Адміністратор редагує українською й англійською вступ і розділи «Де зберігаються» та «Передача за межі країни» (дефолт — «Не передаються»; канали сповіщень персональних даних не отримують, §3.4) — за дозволом `console_edit` групи `privacy` (§32.11); без дозволу консоль їх лише показує, а повідомлення публікується без вступу й розділу «Де зберігаються» і з дефолтом «Передача за межі країни»; назву володільця і контакт із питань персональних даних бере з налаштувань (`privacy.controller_name`, `privacy.contact`).
- Решта розділів складається автоматично, тож текст не розходиться з налаштуваннями:
  - «Хто обробляє» — назва володільця, юридична адреса і контакт для звернень щодо даних (§47.4);
  - «Які дані» — вбудовані поля і власні поля з позначкою «персональні дані»;
  - «Звідки дані» — у `vault` каталог організації; у `standalone` — працівники, які ведуть каталог, і імпорт;
  - «Мета і підстава» — облік людей, які мають доступ, і вхід до робочих застосунків; підстава — законний інтерес володільця (ст. 11 ч. 1 п. 6 Закону), а не згода; налаштування підстави немає;
  - «Кому передаються» — профілі застосунків (назва для людей і поля, які профіль віддає);
  - «Скільки зберігаються» — строки §27.5 і §27.6;
  - «Ваші права» — права ст. 8 ч. 2 Закону, зокрема заперечити проти обробки; спосіб звернення (§27.4) і контакт; право скаржитися до органу із захисту персональних даних або до суду;
  - «Зміни ваших даних» — що людина бачить про зміни (§27.11).
- Ознайомлення — обов'язковий крок сторінки користувача: у сценарії посилання для встановлення пароля повідомлення показується перед «Новий пароль»; після входу, доки людина не натисне «Прочитано», сторінка показує лише повідомлення і «Вийти». Те саме — при першому вході після публікації нової версії. Вхід застосунків через LDAP цього кроку не має.
- «Прочитано» записує акаунт, версію й час. Це інформування, а не згода. Записи зберігаються, доки акаунт не знеособлено (п. 2.9 Типового порядку), і вивантажуються (CSV) по людині й по версії як доказ.
- Чинна версія — за адресою сторінки користувача `/notice`, лише після входу; посилання «Повідомлення про обробку даних» — у нижньому рядку кожної сторінки після входу (§22.1, §47.4).
- Доповнення перед версією 1.0 — §47.2–§47.4: одне повідомлення без сторінок згоди, розділ «Автоматичні рішення», одержувачі з країнами, умови публікації, друк чинної версії.
- Публікація нової версії — чутлива дія; подія `notice_published{version, by}`. Зміна налаштування, яке змінює автоматичний розділ (нове персональне поле, новий профіль, інший строк), позначає повідомлення як застаріле і пропонує опублікувати нову версію.
- Видалення за строками (§27.5) бере строки з опублікованої версії; поки жодної версії не опубліковано — з налаштувань.

### 27.3 Копія даних
Копія — лише за запитом «Копія моїх даних» або письмовим запитом (§27.4) і рішенням адміністратора; самостійного вивантаження немає, екрана з повним переліком даних на сторінці користувача теж:
- адміністратор перевіряє, що запит справді від цієї людини, і натискає «Сформувати» (чутлива дія, код 2FA консолі);
- копія містить: усі поля запису, підрозділ, групи, стан доступу, блокування з причиною, дату зміни пароля, чи підключено 2FA, ключі SSH, окремі паролі для застосунків (§31.7, без паролів і хешів), запити, версії повідомлення, з якими людина ознайомилась; розділ «Ваші входи» — імена для входу, теперішні й колишні, і власна історія входів за строк `privacy.signin_history_days` (§38.5: час, застосунок, адреса, результат, причина відмови, де діяло блокування; лише записи цієї людини); розділ «Дії з вашими даними» (§27.6: дата, дія, мета — без того, хто їх виконав); розділ «Відомості про обробку» (мета, підстава, категорії даних, одержувачі, джерело, строки, де зберігаються, права, скарга, володілець і контакт). Секрети (хеші, секрет 2FA, NT-хеш) і дані інших людей не входять;
- формат — один файл HTML: UTF-8, без скриптів, стилів і зовнішніх ресурсів; мова — мова сторінки користувача на час подання запиту, для письмового запиту її обирає адміністратор. Окремого машиночитного файлу немає: право на перенесення (GDPR ст. 20) стосується згоди й договору, а підстава тут — законний інтерес;
- копія зберігається у сховищі зашифрованою і доступна на сторінці людини `privacy.copy_available_days` (дефолт 7, 1–30); завантаження — один раз, з повторним введенням пароля і коду 2FA, якщо підключено; обірване завантаження вважається виконаним; після завантаження або строку копія видаляється (`data_deleted`);
- у `standalone` копія людини, позначеної до видалення (§25.9), містить усе, що ще зберігається, і стан «позначено до видалення»; у `vault` копія людини, якої в каталозі вже немає, — імена й записи, які лишилися у сховищі. Поки каталог не читається, копія не формується (`503 unavailable`): копії «нічого не зберігається» в цьому разі не буває;
- для письмового запиту копію отримує адміністратор (кожне завантаження — з кодом 2FA консолі) і передає людині тим способом, яким надійшов запит.

### 27.4 Запити
- Блок «Запити щодо даних» на екрані «Обліковий запис»: подати запит і перелік своїх запитів зі станом, строками й відповідями.
- Типи: «Копія моїх даних», «Виправити дані», «Видалити дані чи обмежити обробку», «Заперечення проти обробки». Коментар до 1000 знаків обов'язковий для трьох останніх типів і необов'язковий для копії; це єдиний вільний текст на сторінці користувача, він показується лише як текст. Один відкритий запит кожного типу на людину.
- Запит на сторінці користувача — додатковий спосіб звернення, а не запит ст. 16 ч. 4 Закону (там потрібні прізвище, ім'я, по батькові, місце проживання і реквізити документа, що посвідчує особу); письмовий запит лишається доступним.
- Строки встановлює закон, налаштувань для них немає:
  - розглянути: копія — 10 робочих днів (ст. 16 ч. 5 Закону; робочі — понеділок–п'ятниця, святкові дні не віднімаються, тож строк не довший за законний); інші типи — 10 календарних днів (п. 2.12 Типового порядку);
  - виконати: раніша з двох дат — подання плюс 30 календарних днів (ст. 16 ч. 5 Закону) і те саме число наступного місяця (GDPR ст. 12 ч. 3; якщо такого числа немає — останній день місяця).
- При поданні сторінка показує: «Відповідь з'явиться тут до [дата]» (строк виконання). Стану «Прийнято» немає.
- Сповіщення каналами `[notify]` — при поданні, за 2 робочі дні до строку розгляду і за 5 днів до строку виконання (`data_request_reminder{type, term, date}`, кожне один раз); заголовок сповіщення не містить персональних даних. Перелік дефолтних подій каналу доповнюється `data_request_created` і `data_request_reminder`.
- Рішення ухвалює адміністратор: «виконано» або «відмовлено» з вмотивованою відповіддю (п. 2.14 Типового порядку), яку людина бачить разом із контактом і правом на скаргу. Запит копії виконується кнопкою «Сформувати» (§27.3); відмовити в ньому можна лише тоді, коли не вдалося підтвердити, що запит від цієї людини; людина бачить: «Не вдалося підтвердити, що запит надіслали ви. Ви можете надіслати письмовий запит: {контакт}». Ім'я працівника людина не бачить. Автоматично запит нічого не змінює і не видаляє.
- Поки людина не відкрила відповідь, при кожному вході вона бачить банер «Є відповідь на ваш запит». Листів людині Insigno не надсилає.
- Письмовий запит: у консолі «Зареєструвати письмовий запит» для будь-якого акаунта, зокрема без доступу, позначеного до видалення чи такого, що вже пішов із каталогу, доки сховище має його записи (обов'язкова примітка, як надійшов запит); ті самі строки й сповіщення; закриття з позначкою «відповідь надіслано листом». Лист із відповіддю чи відмовою (з відомостями ст. 17 ч. 3 Закону) готує організація поза Insigno.
- Закриті запити зберігаються стільки ж, скільки журнал дій (§27.6).
- Події `data_request_created{type, source}`, `data_request_closed{type, outcome, by}` — без тексту коментаря і відповіді.

### 27.5 Строки і заплановане видалення
| Що | Коли | Дефолт |
|---|---|---|
| Відлік починається | акаунт втратив доступ: у `standalone` — вимкнено або позначено на видалення; у `vault` — вимкнено в каталозі, строк дії минув або прибрано з вибірок усіх профілів. Блокування тут і тимчасове блокування відліку не запускають | — |
| Строк на помилку | увесь цей час усе зберігається; повернення доступу скасовує відлік і повертає акаунт без втрат | `grace_days = 30` (7–90) |
| Після строку на помилку | видаляються пароль Insigno з історією, секрет 2FA, NT-хеш, чинні посилання, лічильники входів; запис, позначений на видалення (§25.9), знеособлюється одразу | — |
| Знеособлення | з вимкненого акаунта видаляється все, за чим можна впізнати людину, зокрема записи про ознайомлення; у `standalone` запис зникає з каталогу, лишаються `entryUUID`, рік закриття і зайняті номери §25.6 | `anonymise_after_days = 1095` |
| Журнал дій з персональними даними, історія каталогу, закриті запити | до кінця року запису плюс 12 місяців (§27.6) | не змінюється |
| Копія даних | після завантаження або строку | `copy_available_days = 7` (1–30) |
| Інциденти з даними | за віком (§27.10) | `breach_log_days = 1095` |

- Сторінка консолі «Заплановане видалення»: що, чиє і коли буде видалено чи знеособлено в найближчі 7 днів. За 24 години — сповіщення каналами `[notify]` (`deletion_planned{count, at}`, без персональних даних); `deletion_planned` і `deletion_held` входять до дефолтного переліку подій каналу.
- «Відкласти»: обов'язкова причина, не довше `postpone_max_days` (дефолт 30) за раз, можна повторювати; подія `deletion_postponed`.
- Якщо за один прохід видалення чи знеособлення стосується понад `mass_guard` акаунтів, воно не виконується, доки адміністратор не підтвердить; подія `deletion_held{count}`. Перед кожним видаленням, зокрема після підтвердження, стан доступу перевіряється ще раз: акаунт, якому доступ повернули, лишається без змін; якщо копії каталогу застарілі, підтвердження відхиляється (`503 copies_stale`) і нічого не видаляється.
- Кожне виконане видалення чи знеособлення — подія `data_deleted` або `data_anonymised` з видом даних, кількістю і правилом; без вмісту.
- Після кожного проходу видалення файл сховища переписується (`bbolt.Compact`), старий файл видаляється: видалені значення не відновлюються з файлу (п. 2.16 Типового порядку).
- Резервні копії й журнали поза Insigno (stdout, syslog, файли подій) застосунок не чистить: повідомлення про обробку даних і `docs/legal.md` кажуть про це прямо.
- Строки редагуються в консолі за дозволом `console_edit` групи `privacy` (§32.11), без дозволу — лише показуються; значення зі сховища перекриває конфігурацію (як політика паролів, §18.4); видалення бере строки з опублікованої версії повідомлення (§27.2).

### 27.6 Журнал дій з персональними даними
- Ядро записує автоматично (п. 3.11 Типового порядку):
  - збирання — створення або імпорт запису з джерелом; у `vault` — перша поява акаунта в копії каталогу профілю;
  - кожну зміну запису працівником або системою — через консоль, API, `aldapctl`, імпорт;
  - перегляд картки користувача, історії його входів, його записів цього журналу, його запиту і копії даних;
  - вивантаження у файл, зокрема історії входів і пакета діагностики (`aldapctl bundle` теж: кожна людина, про яку його події, зокрема з `events.hash_accounts`), формування і завантаження копії даних;
  - посилання на пароль, на підключення 2FA і на вхід у консоль;
  - реєстрацію й закриття запиту, відкладення видалення;
  - кожне видалення і знеособлення.
- Дані людини показуються й віддаються лише тоді, коли запис про це зроблено; інакше — відмова `503 unavailable`. Зміни й входи не зупиняються: про незроблений запис каже журнал сервера.
- Повторний перегляд тих самих даних тим самим працівником протягом 10 хвилин нового запису не дає; перегляд картки інших переглядів не приховує.
- Людина, якої в копіях каталогу вже немає, — під її колишнім ключем; ім'я, що не належить жодному відомому акаунту, — під ключовим хешем імені: самого імені в журналі немає, акаунтом такий запис не вважається.
- Запис: час; чиї дані; дія; хто виконав (акаунт працівника або «система»); роль; мета і підстава — фіксовані для кожної дії: запит, правило строку або обов'язок.
- Перелік запитів щодо даних не містить їхніх текстів (коментаря, примітки, відповіді): їх видно лише у відкритому запиті, а це записаний перегляд.
- Не записуються: власні дії людини, перегляд списків і пошук, кожне читання застосунком через LDAP (постійну передачу описують профіль, повідомлення і реєстр).
- Адміністратор бачить повний запис на картці користувача (розділ «Журнал дій з персональними даними»); людина — дату, дію й мету лише в копії даних (п. 3.6 Типового порядку: інші працівники мають право на повну інформацію лише щодо власних даних).
- Строк — до кінця календарного року запису плюс 12 місяців; налаштування немає. Історія каталогу (`dir_history`, §25.8) — частина журналу з тим самим строком; при знеособленні DN у ній замінюється на `entryUUID`. У картці запису її бачать усі ролі консолі (§42.11).
- Журнал лише дописується, записи зв'язані хешами, раз на добу ядро дописує печатку поза сховищем (§42.4).
- Порядок ведення журналу описано в реєстрі обробки (§27.7).

### 27.7 Реєстр обробки
Кнопка в консолі й `aldapctl privacy register` складають документ із налаштувань: володілець і контакт; цілі й підстава; категорії людей і даних (поля); одержувачі (профілі застосунків із полями; канали сповіщень персональних даних не отримують, §3.4); строки зберігання; журнал дій з персональними даними і порядок його ведення; адміністратори з ролями (п. 3.5 Типового порядку); опис заходів захисту. Формат — Markdown; вивантаження — з кодом 2FA консолі.

### 27.8 Сторінка «Відповідність»
Перелік того, що заповнює або підтверджує адміністратор, зі станом і посиланням на місце виправлення; рядок із прогалиною — попередження:
1. назва володільця, юридична адреса і контакт для звернень щодо даних (§47.4);
2. повідомлення опубліковане й не застаріле;
3. строки зберігання задані;
4. перевірка паролів за переліком витоків увімкнена;
5. реєстр обробки вивантажено після останньої зміни налаштувань;
6. є запити, строк яких спливає;
7. резервна копія сховища робиться (позначка адміністратора: застосунок цього не бачить);
8. немає незакритих інцидентів з даними, відлік 72 годин яких скінчився;
9. кожен одержувач даних має місце (§47.5);
10. чинну версію повідомлення прочитали всі, хто має доступ (§47.7);
11. строк подій — не менший за 365 днів, і події пересилаються на окремий сервер (§47.6).

### 27.9 Чого застосунок не робить
Зразки внутрішніх документів компанії й листи у відповідь на письмові запити описані лише в `docs/legal.md`. Наглядовий орган і людей про витік Insigno не повідомляє: журнал §27.10 фіксує факти, рішення і строки.

### 27.10 Інциденти з даними
- Сторінка консолі «Інциденти з даними»: що сталося; коли про це дізналися; які дані й чиї (категорії, кількість людей); наслідки; ужиті заходи; чи повідомлено наглядовий орган і людей — з поясненням рішення; закриття з підсумком.
- Записується кожен факт порушення (п. 3.20 Типового порядку), зокрема той, про який повідомляти не треба (GDPR ст. 33 ч. 5). Закон України обов'язку повідомляти Уповноваженого про витік не встановлює.
- Відлік 72 годин від «дізналися» (GDPR ст. 33 ч. 1) — для випадків, на які поширюється GDPR. Сповіщення каналами `[notify]` при створенні (`breach_created`) і за 24 години до кінця відліку (`breach_reminder{id, ends}`, перевірка щогодини); заголовок без персональних даних. `breach_created` і `breach_reminder` входять до дефолтного переліку подій каналу.
- Закритий інцидент можна виправити (`breach_updated`); закрити вдруге — ні.
- Записи зберігаються `privacy.breach_log_days` (дефолт 1095). Події `breach_created`, `breach_updated`, `breach_closed` — `{id, by}`, без вмісту.

### 27.11 Зміни ваших даних
- Блок «Зміни ваших даних» на екрані «Обліковий запис» протягом `privacy.change_notice_days` (дефолт 7, 1–90) днів після того, як працівник або система змінили, видалили чи обмежили доступ до даних людини (ст. 21 ч. 3 Закону: повідомити протягом 10 робочих днів).
- Рядки: дата і одна з фраз «Частину ваших даних змінено», «Частину ваших даних видалено», «Доступ до частини ваших даних обмежено». Без назви поля, значення й імені працівника; без банера й листів.
- Власні дії людини рядків не дають. Видалення за строками наперед описує повідомлення (§27.2).
- Порожній стан: «За останні 7 днів змін не було.» (число — `change_notice_days`).

---

## 28. Основи для майбутніх модулів

Модулі цього розділу **не реалізуються** без окремого рішення власника. Тут записано лише те, що враховується вже зараз, і рішення, ухвалені наперед.

### 28.1 Що враховано вже зараз
- Стала ознака акаунта: `objectGUID` у `vault`, `entryUUID` у `standalone`. Вона не змінюється при перейменуванні й переміщенні і не видається вдруге.
- Групи — єдине джерело ролей і прав для будь-якого майбутнього модуля.
- Перевірка пароля, коду 2FA, стану доступу й лімітів — одна реалізація в ядрі, якою користуються LDAP і вебсторінки; новий протокол підключається до неї, а не дублює її.
- Сесії входу живуть у ядрі; ключі й секрети майбутніх модулів — теж лише в ядрі.
- NT-хеш як вимкнене налаштування (§26.5).

### 28.2 RADIUS
- Рішення власника ухвалено: ТЗ модуля — §37 (етап 43). Нижче — рішення, ухвалені наперед; де вони розходяться з §37, діє §37.
- Призначення: вхід адміністраторів на мережеве обладнання, яке не вміє LDAP.
- Транспорт: RADIUS поверх TLS (RadSec) типово. RADIUS поверх UDP — лише після явного ввімкнення, з попередженням, обов'язковим Message-Authenticator у запиті й відповіді та обмеженням за адресами клієнтів.
- Методи: PAP перевіряється argon2id-хешем; MS-CHAPv2 потребує NT-хеша (§26.5). Який метод обладнання використовує для входу адміністратора, перевіряється на справжньому пристрої до початку реалізації (`docs/DECISIONS.md`, OPEN).
- Групи Insigno відображаються на групи прав обладнання атрибутом відповіді.
- EAP (802.1X, Wi-Fi) — окрема, пізніша черга.

### 28.3 Постачальник входу (OpenID Connect і SAML)
- Рішення власника ухвалено: ТЗ модуля — §46 (етап 39), аудит — Stage 40.

### 28.4 Інше
- Перевірка входу для зворотного проксі (forward auth), вхід без пароля (passkeys), SCIM — можливі модулі; жоден не реалізується.
- Kerberos лишається не-ціллю (§1.2).

---

## 29. Події, API, конфігурація, приймання

### 29.1 Події (доповнення до §6 і §23.1)
| event | level | data |
|---|---|---|
| `dir_changed` | low | `{kind: ou\|user\|group\|field, action: create\|update\|move\|rename\|enable\|disable\|delete\|restore, target, fields[], by}` |
| `dir_import` | medium | `{source: file\|ldap, created, updated, skipped, by}` |
| `password_captured` | medium | `{account, profile}` |
| `notice_published` / `notice_acknowledged` | medium / low | `{version, by}` / `{account, version}` |
| `data_request_created` / `data_request_closed` | medium | `{type: copy\|rectify\|erase\|object, source: page\|letter}` / `{type, outcome, by}` |
| `data_request_reminder` | medium | `{type, term: consider\|fulfil, date}` |
| `data_copy_prepared` / `data_copy_downloaded` | medium | `{account, by}` / `{account, by}` |
| `breach_created` / `breach_updated` / `breach_closed` | high / medium / medium | `{id, by}` |
| `breach_reminder` | high | `{id, ends}` |
| `data_deleted` / `data_anonymised` | medium | `{kind, count, rule}` |
| `deletion_postponed` / `deletion_held` / `deletion_planned` | medium / high / medium | `{account, by, until}` / `{count}` / `{count, at}` |

`password_changed.data.via` доповнюється значенням `ldap`; `bind_ok.data.via` — значенням `source` (§26.3). Значень полів, коментарів запитів і секретів події не містять.

### 29.2 API (`/v1`, доповнення до §8 і §23.2)
| Метод | Шлях | Scope | Опис |
|---|---|---|---|
| GET, POST | `/v1/dir/ous` | dir:read, dir:write | дерево підрозділів; створити |
| GET, PATCH, DELETE | `/v1/dir/ous/{id}` | dir:read, dir:write | підрозділ з історією; перейменувати, перемістити; видалити порожній |
| GET, POST | `/v1/dir/users` | dir:read, dir:write | пошук і сторінкування; створити |
| GET, PATCH, DELETE | `/v1/dir/users/{id}` | dir:read, dir:write | запис; змінити, перемістити, вимкнути; позначити на видалення |
| POST | `/v1/dir/users/{id}/restore` | dir:write | відновити |
| POST | `/v1/dir/users/bulk` | dir:write | вимкнути або позначити на видалення кілька акаунтів; понад `privacy.mass_guard` — лише з підтвердженням саме цього переліку (§25.9) |
| GET, POST, PATCH, DELETE | `/v1/dir/groups`, `/v1/dir/groups/{id}` | dir:read, dir:write | групи й членство |
| GET, POST, PATCH, DELETE | `/v1/dir/fields`, `/v1/dir/fields/{name}` | dir:read, dir:write | власні поля |
| POST | `/v1/dir/import` | dir:write | сухий прогін або застосування |
| GET, PUT | `/v1/privacy/notice` | admin | чернетка: вступ, «Де зберігаються» і «Передача за межі країни» двома мовами, автоматичні розділи, позначка «застаріле» |
| GET, POST | `/v1/privacy/notice/versions` | admin | опубліковані версії; опублікувати нову |
| GET | `/v1/privacy/planned` | admin | заплановане видалення |
| POST | `/v1/privacy/planned/{id}/postpone` | admin | відкласти з причиною |
| POST | `/v1/privacy/planned/held/confirm` | admin | підтвердити утримане видалення понад `mass_guard` |
| GET, POST | `/v1/privacy/requests`, `/v1/privacy/requests/{id}` | admin | запити; зареєструвати письмовий; закрити |
| POST, GET | `/v1/privacy/requests/{id}/copy` | admin | сформувати копію даних; завантажити копію письмового запиту (код 2FA) |
| GET | `/v1/privacy/log?account={id}` | admin | журнал дій з персональними даними людини |
| GET, POST, PATCH | `/v1/privacy/breaches`, `/v1/privacy/breaches/{id}` | admin | інциденти з даними |
| GET | `/v1/privacy/acknowledgements` | admin | записи про ознайомлення по людині чи версії (CSV, код 2FA) |
| GET | `/v1/privacy/register` | admin | реєстр обробки (код 2FA) |
| GET | `/v1/privacy/compliance` | admin | перелік «Відповідність» (§27.8) |
| POST | `/v1/privacy/compliance/backup` | admin | позначка адміністратора: резервна копія сховища робиться (§27.8, п. 7) |

Відповідь на кожну зміну — `id`, `dn` і `version` запису (для власного поля — `name` і `version`). Увесь запис отримує лише той, хто має ще й `dir:read`; картка людини у відповіді — запис у журналі дій з персональними даними (§27.6). `PATCH`, що не називає жодного поля, — `400 bad_request`.

`{id}` — `entryUUID`. Відповіді не містять хешів, секретів 2FA і NT-хешів. Виклики консолі й сторінки користувача для цих дій — у `docs/openapi.yaml` за правилами §20.2.

### 29.3 `aldapctl`
`dir ou|user|group|field list|show|add|set|move|delete|restore`, `dir import|apply`, `privacy notice|publish|planned|postpone|confirm|requests|copy|log|breaches|acknowledgements|register|compliance`.

### 29.4 Конфігурація (доповнення до §3.4 і §15.4)
| Секція і ключі | Опис |
|---|---|
| `server.mode` | додається `standalone` |
| `[directory.local]`: `base_dn`, `unique_mail = true`, `member_of = "nested"`, `ldap_password_change = false` | §25, §26.4 |
| `[directory.posix]`: `enabled = true`, `uid_min = 10000`, `gid_min = 10000`, `primary_group = "users"`, `home = "/home/{uid}"`, `shell = "/bin/bash"`, `self_service_keys = false` | §25.6 |
| `[migration]`: `url`, `bind_dn`, `bind_password[_file]`, `tls_ca_file`, `base_dn`, `user_filter`, `group_filter`, `kind`, `keep_tree`, `target_ou`, `capture_until`, `[migration.map]` | §26.2–§26.3 |
| `[vault.nt_hash]`: `enabled = false`, `group` | §26.5 |
| `[store.backup]`: `dir`, `every = "24h"`, `keep = 14` | §16.1 |
| `profile.<name>`: `password = "main"`, `app_password = "generated"`, `title` | §31 |
| `[vault.policy]`: `breached_urls = []`, `breached_refresh = "168h"`, `breached_max_entries`, `breached_ca_file`, `breached_allow_private = false`, `breached_on_sign_in = "warn"`, `max_age`, `console_max_age`, `expire_warning = "336h"`; `profile.<name>`: `app_password_max_age`; `[[api.token]]`: scope `passwords:read` | §31.8, §31.9 |
| `profile.<name>`: `include_disabled = false`, `console = "read"`; `[web.admin]`: `include_disabled = false`, `user_fields = ["displayName", "mail"]`, `console_apps = false`, `console_edit = []`, `console_read_only = false`, `console_listen = []`; `[web.portal]`: `subtitle` | §32 |
| `[directory]`: `on_service_refusal = "stop"`; `profile.<name>`: `on_service_refusal` (без значення — як у `[directory]`) | §32.4 |
| `[privacy]`: `controller_name`, `contact`, `grace_days = 30`, `anonymise_after_days = 1095`, `copy_available_days = 7`, `breach_log_days = 1095`, `postpone_max_days = 30`, `mass_guard = 20`, `change_notice_days = 7` | §27; строки запитів і журналу дій встановлює закон, ключів для них немає |

Чутливі ключі доповнюються `migration.bind_password`. Користувачі, групи, підрозділи й поля — дані сховища, а не конфігурація.

### 29.5 Модулі (доповнення до §15.3)
| Пакет | Відповідальність | Дані |
|---|---|---|
| `internal/directory` | Власний каталог: підрозділи, користувачі, групи, власні поля, номери, знімок для профілів | `directory.db` |
| `internal/migrate` | Імпорт із файлів і з LDAP/AD, збереження пароля під час входу, імпортовані хеші | `directory.db`, `passwords` |
| `internal/privacy` | Повідомлення, ознайомлення, запити й копія даних, зміни ваших даних, строки, заплановане видалення, журнал дій з персональними даними, реєстр, інциденти з даними | `vault.db` |

Кожен вимикається конфігурацією; вимкнений не реєструє маршрутів і фонових задач.

### 29.6 Розгортання (доповнення до §24)
- Четвертий приклад compose `deploy/compose/standalone.yml`: ядро в `standalone`, консоль адміністратора, сторінка користувача; вимоги §24.2 діють без змін.
- `docs/standalone.md`: режим, дерево, поля, підключення застосунку і сервера Linux, перенесення, резервна копія. У `standalone` сховище — єдине джерело даних: документ вимагає резервної копії з перевіреним відновленням і окремого зберігання половин ключа.
- `docs/legal.md`, `docs/privacy.md` (налаштування §27).

### 29.7 Критерії приймання `standalone` і персональних даних (доповнення до §24.4)
1. `proxy` і `vault` поводяться як до появи `standalone`; `directory.db` поза `standalone` не створюється.
2. Застосунок і сервер Linux отримують користувачів, групи й ключі SSH з власного каталогу; вимкнений чи заблокований акаунт не входить.
3. Перенесення з LDAP і з AD: дерево, користувачі, групи; пароль зберігається під час входу до заданої дати; у `vault` пароль каталогу не зберігається.
4. Відновлення сховища з резервної копії повертає каталог повністю (тест).
5. Людина ознайомлюється з повідомленням, подає запит, отримує копію своїх даних після рішення адміністратора і бачить відповідь на своїй сторінці; жодне видалення не відбувається без запису й раніше строку на помилку; видалене не відновлюється з файлу сховища.
6. Жоден лог, подія, відповідь API чи копія даних не містить паролів, хешів, секретів 2FA, NT-хешів.
7. Незалежний аудит безпеки перед версією 1.0 (Stage 38): усі його знахідки виправлено; після цього — версія 1.0.0 (§24.7).
8. `aldap-keyholder` (Stage 47) працює з тестовими значеннями чинної реалізації протоколу і з клієнтом Insigno; його аудит (Stage 48) — без відкритих знахідок рівня High і вище.
9. Консоль адміністратора і CLI вміють ті самі дії, крім винятків `docs/parity.md` (§29.9, §33); `TestParityMatrix` зелений.
10. `aldap-passwd` (Stage 45) змінює чинний і прострочений пароль AD лише зі старим паролем і кодом 2FA; стан акаунта без правильного пароля не розкривається; аудит (Stage 46) — без відкритих знахідок рівня High і вище.
11. Окремі паролі для застосунків (Stage 32): профіль з `password = "main"` поводиться як до них; відкликаний пароль не входить; паролів і хешів немає в жодному виводі.
12. Правки етапу 31 (§32): один 2FA; консоль приймає лише пароль консолі; вимкнених без слідів діяльності немає в копії й сховищі; відмова облікових даних службового облікового запису не повторюється; режим не видно до входу.

### 29.8 Відкриті питання
- ⁉️ RADIUS на пристроях MikroTik: скільки повторів запиту робить пристрій, чи показує текст відповіді, RadSec на конкретній версії — ручний чекліст першого підключення (§37.6).
- ⁉️ Статті GDPR у `docs/legal.md`: офіційний текст EUR-Lex не читається із сесії; зміст звірено з настановами EDPB 01/2022. Норми України звірено з офіційними текстами 2026-12-14.

### 29.9 Узгодженість клієнтів керування
- Кожна дія адміністратора виконується через API ядра. Консоль адміністратора і CLI — клієнти цього API й уміють ті самі дії; нове додається в обидва одночасно. TUI прибрано в етапі 33 (§33.1).
- Винятки — лише з причиною в `docs/parity.md`:
  - до етапу 34: редагування конфігурації — не в консолі, крім явно дозволеного у файлі (§32.11); з етапу 34 консоль бачить і змінює конфігурацію за дозволом сервера, а зміни, якими можна перенаправити вхід людей чи залишити собі доступ, підтверджуються на сервері (§33.3–§33.5); у CLI — перегляд, перевірка, застосування (у контейнері тека лише для читання, §3.6);
  - створення сховища, зміна його ключа, друга половина ключа, аварійний адміністратор — лише CLI: потрібен доступ до сервера (§33.9);
  - запис і відтворення запитів, архів діагностики — до етапу 34 лише CLI, далі — і консоль за дозволом сервера (§33.3);
  - дії людини над своїм акаунтом — лише сторінка користувача.
- PR, що додає дію в одному клієнті, у тому самому PR додає її в інші або записує виняток. `TestParityMatrix` звіряє матрицю з маршрутами API, командами CLI і сторінками консолі.

---

## 30. Програма зміни пароля в AD (`aldap-passwd`)

### 30.1 Призначення і межі
- Окрема програма й окремий контейнер із власним вебом: людина сама змінює свій пароль AD, зокрема прострочений. Лише **зміна** — людина знає чинний пароль. Скидання без старого пароля («забув пароль») немає і не буде: його робить адміністратор в AD.
- Єдиний компонент, що пише в AD, і лише атрибут пароля самої людини. Ядро Insigno і далі нічого в каталог не пише.
- Потрібне ядро Insigno у режимі `vault`: 2FA людини — та сама, що на сторінці облікового запису (§19.4). Програма передає ядру код і отримує лише «так» чи «ні» окремим викликом API для клієнта `aldap-passwd` з обмеженням частоти; секрет 2FA з ядра не виходить. Без ядра програма пароль не змінює.

### 30.2 Каталог
- З'єднання з контролерами домену — лише LDAPS або StartTLS з перевіркою сертифіката (CA або відбиток); ключа, що вимикає перевірку, немає.
- Службовий акаунт — окремий звичайний акаунт домену без адміністративних прав і без права входу на комп'ютери; не той, яким читає Insigno. Секрет — файлом. Якщо в домені в групи «Everyone» забрано право «Change Password», цьому акаунту дають це право на користувачів, але не «Reset Password».
- Зміна — один запит LDAP Modify атрибута `unicodePwd`: видалення старого значення і додавання нового (MS-ADTS 3.1.1.3.1.5.1). AD сам перевіряє старий пароль, політику й історію. Чинний пароль змінюється від імені людини; прострочений — через службовий акаунт.
- ⁉️ На стенді Samba підтвердити: зміна простроченого пароля службовим акаунтом без прав; які коди помилок AD повертає без правильного пароля; атрибут дати закінчення строку пароля.

### 30.3 Сценарій
1. Людина вводить логін і пароль AD. Пароль правильний, якщо вхід успішний або AD відповідає кодом, який повертає лише за правильного пароля (`532` — строк дії пароля минув; інші — за результатом стенду).
2. Будь-яка інша відмова — один спільний текст і однакова затримка: «Невірний логін або пароль, або акаунт тимчасово заблоковано. Спробуйте за кілька хвилин або зверніться до ІТ». Стан акаунта (заблоковано, вимкнено, строк дії) без правильного пароля не показується: AD повідомляє про блокування й за неправильного пароля.
3. Пароль правильний, але 2FA не підключено — сторінка з кроками: «Відкрити мій обліковий запис» → увійти паролем до робочих застосунків → «Підключити 2FA» → повернутися; поруч — «або зверніться до ІТ». Пароль каталогу має назву за `web.portal.directory_password_name`, пароль, який зберігає Insigno, зветься «пароль Insigno» (§40.4); інших назв систем у текстах немає.
4. Код 2FA обов'язковий завжди; достатньо будь-якої підключеної 2FA.
5. Новий пароль двічі, з правилами, генератором і перевіркою за переліком витоків, як на сторінці облікового запису → екран підтвердження: чий пароль і в якому обліковому записі зміниться, без самих паролів; до підтвердження в AD нічого не змінюється → зміна в AD → «Пароль змінено» і де він діє.
- Підтвердження другою людиною немає: людина змінює лише власний пароль (рішення власника). Стан до зміни не зберігається, бо це пароль; відкат — це новий пароль. Журнал знає лише, хто, коли й з яким наслідком змінив пароль.
- Повторне надсилання форми не змінює пароль удруге; коли зв'язок перервався, сторінка каже, що результат невідомий, і пропонує увійти новим паролем.
- Строк: після пароля і 2FA сторінка показує, коли спливає чинний пароль.
- Посилання з іменем: `<адреса aldap-passwd>/#login=<ім'я>` підставляє ім'я в поле входу за правилами §31.10; людина вводить лише пароль і код.

### 30.4 Захист і події
- Ліміти спроб на ім'я й адресу нижчі за поріг блокування AD, заданий у конфігурації програми; перевірка конфігурації відхиляє ліміт, не нижчий за поріг. Підбір через програму не блокує людей в AD.
- Сесії, CSRF, CSP, заголовки, браузери, тексти й каталоги перекладів `en` і `uk` — як у вебконтейнерів Insigno (§20). Паролів немає в журналах, подіях і помилках.
- Події в ядро: `ad_password_changed{account, expired}`, `ad_password_change_failed{reason}` — без паролів; сповіщення адміністраторам каналами `[notify]` про кожну зміну. Ядро сповіщає про кожне підключення 2FA (`totp_enrolled`), тож чуже підключення видно одразу.
- Персональні дані: програма власного сховища й історії не має; її події зберігає ядро за спільним строком (§47.6); повідомлення, реєстр обробки й копія даних називають зміну пароля каталогу.

### 30.5 Розгортання
- Окремий образ `aldap-passwd` на DHI static, конфігурація TOML, окрема мережа: доступ до контролерів домену і до API ядра; сторінка — лише у внутрішній мережі.
- Перехідний період `vault` (§18.2) можна вимкнути: тоді пароль Insigno і 2FA людина отримує лише через посилання від ІТ, і перше підключення 2FA не може зробити той, хто знає лише пароль AD.

---

## 31. Окремі паролі для застосунків (етап 32)

### 31.1 Призначення і дефолт
- Діє у `vault` і `standalone` для профілів з `auth = "local"`. Людина може мати для застосунку окремий пароль: витік пароля з одного застосунку не відкриває інших, і його можна відкликати окремо.
- Дефолт — пароль Insigno (§18), основний: поведінка наявних профілів і golden не змінюються; сховище лише доповнюється (§16.1).

### 31.2 Налаштування профілю
| Ключ | Опис |
|---|---|
| `password` | `"main"` (дефолт) — лише основний пароль; `"per_profile"` — лише окремий пароль цього профілю, основний не приймається; `"main_or_per_profile"` — будь-який із двох |
| `app_password` | хто задає окремий пароль: `"generated"` (дефолт) — ядро генерує випадковий на сервері (`crypto/rand`, алфавіт виду `chars` §18.6, 24 знаки) і показує один раз; людина його не обирає; `"own"` — людина задає сама за політикою §18.4 (довжина, зламані паролі, історія `history` окремо для профілю). Окремий і основний паролі не збігаються, котрий із них не задавали б пізніше |
| `title` | назва для людей на сторінці користувача; без неї — ім'я профілю |

Консоль попереджає, коли застосунок приймає пароль Insigno: §43.12.

- 2FA — ключ `second_factor` профілю (§19.3) діє для будь-якого пароля профілю; секрет 2FA один на акаунт.
- Перехідний період (§18.2) стосується лише основного пароля: `transition_until` у профілі `per_profile` — помилка `aldap check`. Виняток — `[web.portal] password = "directory"` (§35.7): тоді перехідний період профілю `per_profile` веде до окремого пароля застосунку.
- `password` ≠ `"main"` поза `vault`/`standalone` або з `auth` ≠ `"local"` — помилка `aldap check`.

### 31.3 Bind
- Порядок §18.1: ліміти, negative cache, lockdown, honeytoken, стан доступу й блокування — до перевірки пароля. Якщо `second_factor = "totp"` — код відрізається як у §19.3.
- `per_profile`: пароль звіряється з хешем окремого пароля профілю; без нього — `invalidCredentials`, `bind_fail{reason=no_app_password}`, рахується й кешується як відмова невідомому імені (як `no_local_password`).
- `main_or_per_profile`: завжди два обчислення хешу (наявного або заглушки), щоб час відповіді не показував, який пароль є; пропускна здатність профілю — удвічі нижча (`docs/vault.md`).
- `bind_ok` і `bind_fail` мають `data.password = "main" | "app"`.
- Зміна пароля через LDAP (Password Modify, §26.4) стосується лише основного пароля; у профілі `per_profile` — `unwillingToPerform`, `op_denied`.
- NT-хеш (§26.5) для окремих паролів не обчислюється.

### 31.4 Сторінка користувача
- Екран «Паролі застосунків» в «Обліковому записі»: профілі з `password` ≠ `"main"` (назва `title`), для кожного — чи є пароль, дата створення, час останнього входу.
- Задати (`own`) або згенерувати новий (`generated`) — з підтвердженням основним паролем і кодом 2FA, якщо підключено; згенерований пароль показується один раз з кнопкою копіювання й більше не відображається. Відкликати — з тим самим підтвердженням.
- Макети — англійською й українською, власникові до коду.

### 31.5 Керування
- API ядра: перелік окремих паролів акаунта (профіль, дата створення, останній вхід — без хешів) і відкликання одного чи всіх (ролі `operator`, `admin`). Консоль і CLI — ті самі дії (§29.9).
- Скидання основного пароля адміністратором (посилання §18.5) відкликає й окремі паролі акаунта. Зміна основного пароля самою людиною їх не чіпає.
- Блокування Insigno, вимкнення й стан доступу діють на всі паролі акаунта. Профіль, переведений у `"main"`, окремих паролів не приймає; їхні записи лишаються до відкликання, консоль показує їх як невживані.
- Події: `app_password_set{account, profile, kind}`, `app_password_revoked{account, profile, by}`.

### 31.6 Зберігання
- Як основний пароль (§18.3): argon2id з `[vault.hash]`, сіль, PHC, перерахунок зі старіших параметрів, черга `max_parallel`. Ключ запису — ключ акаунта (§16.1) і ім'я профілю; перейменований профіль — новий профіль.
- API ядра не має виклику, що повертає пароль чи хеш; `TestNoSecretsInOutput` охоплює окремі паролі.

### 31.7 Персональні дані (доповнення до §27)
- Копія даних (§27.3) містить перелік окремих паролів: профіль, дата створення, останній вхід — без паролів і хешів. Реєстр обробки (§27.7) — у категорії даних автентифікації.
- Окремі паролі видаляються разом з основним паролем акаунта за строками §27.5.

### 31.8 Список зламаних паролів за посиланням
- `[vault.policy] breached_urls` — перелік посилань на списки зламаних паролів; ядро саме завантажує й оновлює їх. Діє разом із `breached_file` або замість нього; формат кожного джерела — як у `breached_file` (§18.4, `docs/vault.md`).
- Консоль: група налаштувань `policy` (зміна — лише з дозволом `console_edit`, §32.11): поле посилань, кнопка «Завантажити зараз», стан кожного джерела — час останнього вдалого завантаження, кількість записів, розмір, помилка. CLI `aldapctl breached status|update`; API `GET /v1/breached`, `POST /v1/breached/update` (scope `admin`).
- Завантаження: лише HTTPS із перевіркою сертифіката (системні CA або `breached_ca_file`; ключа, що вимикає перевірку, немає); переспрямування — лише на HTTPS, не більше трьох, кожне перевіряється заново; тайм-аут; стандартна змінна `HTTPS_PROXY`; умовний запит (`ETag`, `If-Modified-Since`).
- Запити у внутрішню мережу заборонені: адреси loopback, приватні, link-local, спільного використання й метаданих хмар відхиляються — і для адреси з посилання, і для кожного переспрямування, і після розв'язання імені. Дозволити можна лише у файлі конфігурації: `breached_allow_private = true` (консоль цей ключ не змінює, §33.9); з ним — попередження `aldap check`.
- Розклад `breached_refresh` (дефолт `"168h"`). Остання вдала копія кожного джерела — у теці стану: `.partial` → перевірка формату → перейменування. Старт не залежить від мережі: читається збережена копія; невдале завантаження лишає попередній список. Невдалим є й завантаження, що дало не список: сторінку HTML чи XML (`format`) або список, у якому менше половини записів збереженого (`shrunk`; менший список приймається, коли посилання видалено й додано знову). Збережена копія, яку не вдається прочитати, — подія `breached_list_failed{reason: damaged}`, і список завантажується цілком, без умовного запиту. Межі: кожне джерело й об'єднаний список — не більше 256 МіБ; `breached_max_entries` (необов'язкове) — перші N рядків кожного джерела (списки зазвичай упорядковані від найчастіших); дублікати об'єднуються.
- Події: `breached_list_updated{source_host, entries}`, `breached_list_failed{source_host, reason}` — лише ім'я хоста, бо посилання може містити токен; невдача — сповіщення адміністраторам. Посилання повністю не потрапляє ні в журнал, ні в події, ні в помилки. `aldap check` і «Огляд» попереджають, якщо список старший за 2 × `breached_refresh`.
- Доки перевірку ввімкнено, а жодного списку ще немає (перше завантаження не вдалося або копію втрачено), нові паролі приймаються без неї: діють тривога консолі (§42.2) і подія `breached_list_missing{sources}`. Тривога зникає, щойно список завантажено.
- Збережена копія звіряється із записаною сумою SHA-256 під час читання й перед умовним запитом. Копія, що не збігається, — пошкоджена (`damaged`): список завантажується заново повністю, без `ETag`.
- Документація наводить приклади джерел, не постачаючи самих списків (умови джерела приймає організація):
  - `https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/xato-net-10-million-passwords.txt` — близько 46 МБ, 5 189 454 паролі, з них 141 033 — не коротші за 15 знаків; SecLists — ліцензія MIT; набір автор передав у суспільне надбання;
  - `https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt` — близько 0,8 МБ, 99 840 паролів, з них 359 — не коротші за 15 знаків; перелік найчастіших паролів із витоків, опублікований NCSC (Сполучене Королівство); умови NCSC — Open Government Licence v3.0 із зазначенням джерела;
  - повний набір Pwned Passwords завеликий для межі 256 МіБ: лише відібрана частина.
- Навіщо список, якщо мінімальна довжина 15 знаків: коротші паролі відкидає сама політика, тож працюють лише довгі записи списку — документація це пояснює.

### 31.9 Строк дії паролів
- Дефолт — строку немає (NIST SP 800-63B-4: періодичну зміну вимагати не можна; примусова зміна — за ознак компрометації). Строк — налаштування, окремо для кожного виду пароля: основний — `[vault.policy] max_age`; пароль консолі адміністратора — `console_max_age`; окремі паролі застосунків — `profile.<name>.app_password_max_age`, для кожного застосунку окремо. Будь-який увімкнений строк — попередження `aldap check` і консолі з посиланням на NIST. Лише `vault` і `standalone`; деінде — помилка `aldap check`.
- Де змінюються (§32.11): `max_age`, `console_max_age`, `expire_warning`, `breached_on_sign_in`, а також `breached_urls`, `breached_refresh`, `breached_max_entries` (§31.8) — група `policy` консолі; `password`, `app_password`, `app_password_max_age` — сторінка застосунку з `profile.<name>.console = "edit"`; `breached_ca_file` і `breached_allow_private` — лише у файлі конфігурації.
- Відлік — від часу встановлення пароля (зберігається для основного пароля й пароля консолі; для окремих паролів — у їхніх записах). Увімкнення чи скорочення строку не робить наявні паролі простроченими раніше, ніж через `expire_warning` від зміни налаштування.
- До строку (`expire_warning`, дефолт `"336h"`): банер на сторінці користувача; у консолі — перелік «спливає / сплив / треба змінити» з фільтром за видом і плитка на «Огляді»; у профілях `auth = "local"`, які дозволяють їх в `attrs.allow`, — атрибути `shadowLastChange`, `shadowMax`, `shadowWarning` за паролем, який приймає профіль (SSSD з `ldap_pwd_policy = shadow` попереджає людину під час входу); API для зовнішньої системи сповіщень (нижче). Листів людям Insigno не надсилає.
- Після строку: пароль не приймається застосунками (`invalidCredentials`, `bind_fail{reason=password_expired}` з `data.password`); на сторінку користувача людина входить чинним паролем і кодом 2FA, але може лише змінити пароль (окремий пароль застосунку — задати чи згенерувати новий); пароль консолі — вхід лише для його зміни в консолі.
- «Треба змінити» діє як прострочений пароль:
  - дія консолі й CLI «Вимагати зміну» (ролі `operator`, `admin`; для акаунта з роллю в консолі — лише `admin`), подія `password_must_change{account, kind, cause: admin, by}`;
  - після кожного вдалого входу — bind застосунку, сторінка користувача, консоль — ядро звіряє введений пароль зі списком зламаних (§31.8; згенеровані паролі застосунків не звіряються). Збіг позначається в записі пароля один раз (позначку знімає зміна пароля): подія `password_breached{account, kind, profile}` без пароля й хеша і позначка «у списку зламаних». Що далі — за `breached_on_sign_in`:
    - `"warn"` (дефолт) — вхід не відхиляється; людина бачить банер на сторінці користувача, адміністратор — позначку в картці користувача, фільтр «У списку зламаних» у переліку паролів і плитку на «Огляді»; кнопка «Вимагати зміну» переводить пароль у стан «треба змінити». Дефолт такий, бо людина може не відкривати сторінку користувача, поки застосунки працюють: попереджає її адміністратор;
    - `"must_change"` — пароль одразу переходить у стан «треба змінити», подія `password_must_change{account, kind, cause: breached}`; лише якщо задано у файлі явно;
    - `"off"` — звірки немає.
  - Канали сповіщень отримують лише загальну подію `breached_passwords_found{count}` без імен (у переліку подій каналу за замовчуванням): перший збіг — одразу, наступні збіги години — одним повідомленням наприкінці години. `password_breached` і `password_must_change` називають людину й лишаються в журналі подій і консолі; у `events` каналу вони — помилка `aldap check` (§3.4).
- API для зовнішньої системи сповіщень: токен зі scope `passwords:read` і `allow_cidrs`; `GET /v1/passwords/expiry?account=<ім'я>` і `GET /v1/passwords/expiry?within=<тривалість>` (лише ті, що спливають у цей строк, прострочені й «треба змінити»). На кожен пароль: ім'я входу, ідентифікатор (`objectGUID` для `ad`, `entryUUID` у `standalone`), вид (`main`, `console`, `app` з іменем профілю), стан (`date`, `never`, `must_change`, `expired`) і дата. Паролів і хешів немає. Кожен акаунт у відповіді — запис у журнал дій з персональними даними (§27.6); система сповіщень (ім'я токена) — отримувач у реєстрі обробки (§27.7) і повідомленні (§27.2). Документація називає її «зовнішня система сповіщень», без назв продуктів.

### 31.10 Посилання на зміну пароля з іменем після `#`
- Зовнішня система сповіщень може дати людині посилання, у якому вже підставлене ім'я; людина вводить лише пароль і код 2FA. Формат стабільний і описаний у документації: сторінка користувача — `<base_url>/password#login=<ім'я>`; `aldap-passwd` — `<адреса>/#login=<ім'я>` (§30.3). Ім'я — у будь-якій формі, яку приймає вхід (UPN, sAMAccountName, `DOMAIN\user`), закодоване для URL.
- Частину після `#` браузер на сервер не надсилає і в `Referer` не передає. Скрипт сторінки бере лише ключ `login`, перевіряє його (не довше 256 знаків, без керівних символів), записує як значення поля (властивість `value`, не розмітку) і прибирає частину після `#` з адресного рядка (`history.replaceState`), як на сторінці `/set`. Інші ключі ігноруються; пароль, коди й інші секрети з посилання не беруться ніколи. Поле видиме й редаговане; без скриптів воно порожнє, і ім'я вводиться вручну.
- Без сесії `/password` веде на вхід; ім'я підставляється в поле входу, після входу (і коду 2FA) людина одразу на «Зміні пароля». Що частина після `#` переживає переспрямування, перевіряється тестом у справжньому браузері (Chromium).
- Поля мають `autocomplete="username"`, `current-password`, `new-password`: менеджер паролів підставляє пароль лише на справжній адресі.
- `/set#<код>` не змінюється: ім'я там вводить людина (§18.5).
- Ліміти, затримки й події — як для звичайного входу; хибні спроби рахуються за поданим ім'ям.
- Документація: формат посилання; посилання давати лише через довірений канал організації, бо звичка «перейти за посиланням і ввести пароль» — те, на що розраховує фішинг; у посиланні немає секретів.

### 31.11 Сторонні проксі, що розшифровують трафік (документація)
- Сторінку користувача не рекомендовано відкривати в інтернет через сторонній проксі чи CDN, що розшифровує трафік (приклад — Cloudflare Tunnel або Cloudflare Access на публічній адресі): там у відкритому вигляді проходять паролі, коди 2FA, кука сесії, персональні дані й згенеровані паролі застосунків; шифрування пароля в браузері цього не закриває, бо сторінку зі скриптом віддає той самий проксі; посередник стає ще однією стороною, що може змінити сторінку, і обробником персональних даних із передачею за межі країни (§27). Варіанти без розшифрування (клієнт VPN проксі на кожному пристрої, ретрансляція TCP без розриву TLS) не дають переваг над VPN організації.
- Рекомендовано: сторінка у внутрішній мережі або через VPN організації; доступ з інтернету — з TLS, що закінчується на Insigno чи на зворотному проксі в мережі організації, за умовами висновку аудиту 25e (`docs/AUDIT.md`, «Висновок: чи може сторінка користувача дивитися в інтернет»).
- Абзац «Не рекомендовано» — у `docs/vault.md` і `docs/standalone.md`. Коду немає: Insigno такі проксі не виявляє й не блокує (`docs/DECISIONS.md`, REJECTED «Cloudflare in front of the user page»).

---

## 32. Правки після розгортання `vault` 0.19 (етап 31)
Рішення власника 2026-12-14 і 2026-12-15 (`docs/DECISIONS.md`). Де цей розділ суперечить попереднім, діє він; попередні місця мають посилання сюди.

### 32.1 Один 2FA на людину
- Один секрет 2FA на акаунт для консолі адміністратора, сторінки користувача, застосунків (`second_factor`), `aldap-passwd` і всього подальшого; один лічильник використаного кроку (§19.1).
- Секрет має походження: `link` (підключено за посиланням від адміністратора з роллю `admin`) або `self` (людина підключила сама на сторінці); посилання «підключити 2FA» для людини без ролі дає `user_link` (§35.4). Вхід у консоль акаунта з роллю — лише із секретом `link`.
- Акаунт адміністративної вибірки (§17.1): підключення й повторне підключення 2FA — лише за посиланням; сторінка користувача показує «підключено» і власного підключення не пропонує. Акаунт без ролі — як у §19.4.
- Акаунт із роллю входить на сторінку користувача лише з паролем і кодом 2FA (`link`); без підключеного 2FA сторінка його не пускає і радить звернутися до адміністратора по посилання; будь-яка зміна пароля чи 2FA такого акаунта — з кодом.
- Скидання (§19.4) прибирає єдиний секрет; для акаунта з роллю — лише адміністратор із роллю `admin`.
- Перехід зі старих даних: є обидва секрети — лишається секрет консолі (`link`), секрет сторінки видаляється; лише секрет консолі — стає єдиним (`link`); лише секрет сторінки — лишається (`self`), для входу в консоль акаунт із роллю отримує посилання (нове підключення замінює секрет). Подія `totp_merged{account, kept}`; банер на сторінці користувача: код тепер один, зайвий запис у застосунку-автентифікаторі можна видалити. Код перенесення — залишок міграції (`CHANGELOG.md`), прибирається окремим PR після оновлення сервера власника.
- Без латок: одна модель 2FA в коді й сховищі; окремий ключ `admin:` для 2FA, `PurposeAdmin2FA` і окремі шляхи консолі прибираються й перейменовуються за змістом (напр. призначення посилання `totp`); псевдонімів старих назв немає.

### 32.2 Окремий пароль консолі адміністратора
- У `vault` і `standalone` акаунт із роллю має окремий пароль консолі. Консоль приймає лише його і код 2FA (§32.1); основний пароль і окремі паролі застосунків (§31) для консолі не діють; пароль консолі не діє для LDAP-bind і сторінки користувача.
- Задається лише за посиланням від адміністратора з роллю `admin` (перше — від аварійного адміністратора); змінюється в самій консолі (чинний пароль консолі + код 2FA). Сторінка користувача його не задає й не змінює.
- Політика — `[vault.policy]` з мінімальною довжиною не меншою за 16 знаків; не збігається з основним паролем і окремими паролями; власна історія. Зберігання — як паролі Insigno (§18.3).
- Перехідного періоду немає: після оновлення основний пароль консоль не приймає; акаунт із роллю входить, коли задав пароль консолі за посиланням. Аварійний адміністратор — без змін. Кроки оновлення — `docs/vault.md`, `CHANGELOG.md`.
- Скидання — посилання від ролі `admin`; втрата ролі — пароль консолі видаляється за §17.2. Подія `console_password_set{account, by}`.

### 32.3 Вимкнені акаунти й сліди діяльності
- Копія каталогу (§17.1) і адміністративна вибірка не отримують і не зберігають акаунти, вимкнені в каталозі (`ad` — біт 2 `userAccountControl` у запиті синхронізації; `generic` — `disabled_filter`), і акаунти з минулим `accountExpires` — за будь-якого `filter` профілю. Дозволити можна лише явно: `profile.<name>.include_disabled = true`, `[web.admin] include_disabled = true` (дефолт `false`); із `true` — попередження `aldap check` і «Огляду», реєстр обробки (§27.7) згадує вимкнені акаунти цього профілю.
- Акаунт, що вийшов із вибірки (прибрали з групи, вимкнули, минув строк дії):
  - без жодних слідів діяльності в Insigno (немає пароля Insigno, 2FA, посилання, блокування, входів і дій у консолі, записів журналу дій з персональними даними, запитів §27) — видаляється з копії й сховища тією ж синхронізацією, без строку на помилку; подія з кількістю, без імен;
  - зі слідами діяльності — не зникає безслідно: стан доступу дізнається точковим запитом за `objectGUID` / `id_attribute` лише по відомих ключах і далі йде за §17.2 і §27.5; у консолі — таблиця «Втратили доступ» і фільтр «вимкнені в каталозі».
- Ядро веде у сховищі позначку діяльності акаунта (час першої й останньої дії: вхід, bind із паролем Insigno, дія в консолі, запит) — без вмісту дій. Самі дії лишаються в подіях у приймачах власника.
- Після оновлення той самий прохід застосовується до наявних записів; для записів, створених до появи позначки, слідами вважаються наявні дані з переліку вище.
- Застосунки `vault`, що отримують відповіді з копії, вимкнених не бачать без `include_disabled = true` — зміна поведінки в `CHANGELOG.md` і `docs/vault.md`.
- Сторінка «Адміністратори»: окрема таблиця для кожної ролі (`admin`, `operator`, `viewer`) і окрема «Втратили доступ».

### 32.4 Причина недоступності каталогу і захист службового облікового запису
- Причина, чому контролер недоступний, — у консолі, події й журналі, а не загальне «недоступний»: DNS; з'єднання (відмова, тайм-аут); TLS; bind службового облікового запису з розшифровкою коду AD (`52e` неправильний пароль, `525` немає такого акаунта, `530`/`531` обмеження часу чи робочої станції, `532`/`701`/`773` пароль чи запис прострочений або треба змінити, `533` вимкнений, `775` заблокований); `strongerAuthRequired` (потрібен підпис або TLS). Поля події: клас причини, `reason_code` (код результату LDAP), `ad_data` (код AD) — без DN і пароля. Текст помилки в журналі — повністю, без секретів.
- Після відмови bind службового облікового запису з причиною облікових даних (49 + `52e`, `525`, `532`, `533`, `701`, `773`, `775`) ядро зупиняє всі bind цього облікового запису для цього upstream (перевірка стану, пул з'єднань, синхронізація копії, пошук перед bind) — до зміни файлу секрету чи конфігурації (перезавантаження) або дії адміністратора «Перевірити зараз» (консоль, CLI); подія високого рівня `upstream_service_bind_suspended{upstream, server, ad_data}`, сповіщення адміністраторам. Поки зупинено — статус «відмовляє службовому обліковому запису».
- Відмова каталогу службовому обліковому запису — каталог відповів на його bind будь-чим, крім успіху (зокрема `530`/`531`, `strongerAuthRequired`), — рішення джерела правди: Insigno нікого не пускає. Відмова будь-якого сервера upstream діє на весь upstream. Недоступність (DNS, з'єднання, тайм-аут, рукостискання TLS — відповіді немає) — не відмова: `vault` працює за копією за будь-яку ціну (§17.2), `proxy` — як раніше.
  - `proxy`: bind людей через цей upstream за будь-якою формою імені (зокрема UPN) і пошук — `unavailable`, подія `bind_fail{reason=service_refused}`; у консоль входить лише аварійний адміністратор.
  - `vault`, дефолт `on_service_refusal = "stop"`: профілі цього upstream відповідають `unavailable` на bind людей (зокрема з паролем Insigno) і на пошук; сторінка користувача для акаунтів цього upstream — «тимчасово недоступно»; адміністратори з каталогу не входять у консоль, аварійний — входить.
  - Явний дозвіл працювати за копією: `[directory] on_service_refusal = "use_copy"` — для всього ядра, зокрема сторінки користувача й консолі; `profile.<name>.on_service_refusal = "use_copy"` або `"stop"` — для одного застосунку, значення профілю переважає загальне в обидва боки. Тоді профіль діє як за недоступного каталогу (§17.2). Лише `vault` і профілі `auth = "local"`; у `proxy` і в профілі `auth = "upstream"` — помилка `aldap check`. З `use_copy` — попередження `aldap check` і «Огляду».
  - Доступ повертається, коли каталог знову приймає bind службового облікового запису: після зміни секрету чи конфігурації, «Перевірити зараз» або, для відмови без причини облікових даних, після першого успішного bind за розкладом перевірки стану. Запізніла відповідь стану не змінює: успіх запиту, розпочатого до відмови, її не знімає, а відмова на bind, розпочатий до «Перевірити зараз», не зупиняє bind знову.
- Статус контролера розрізняє «не відповідає» і «відповідає, але відмовляє службовому обліковому запису» — у консолі, CLI, API стану, метриках.
- `aldap check`: для кожного контролера рядки `connect`, `bind`, `rootdse` з результатом і причиною; не більше однієї спроби bind на контролер, без повтору після відмови облікових даних.

### 32.5 Пароль Insigno адміністратора без застосунків
- Акаунт адміністративної вибірки отримує посилання й задає пароль Insigno і 2FA незалежно від профілів `auth = "local"`; сторінка користувача для такого акаунта показує лише пароль, 2FA і стан доступу. Посилання для акаунта з роллю — лише адміністратор із роллю `admin` у консолі (CLI, API токеном — `403`, як і раніше).

### 32.6 Сторінки до входу
- Жодна сторінка до входу (вхід у консоль, помилки, сторінки без сесії) не показує режим; позначка режиму — лише після входу. Назва й підказка поля пароля не називають режим і продукт: у `vault` і `standalone` — «Пароль консолі адміністратора» з підказкою «Пароль, який ви створили для консолі за посиланням від адміністратора. Інші ваші паролі тут не діють.», у `proxy` — «Пароль» з підказкою, що називає пароль каталогу (§21.2, §40.4).
- Жодна сторінка до входу не показує, який вигляд мають імена користувачів, якщо адміністратор не написав цього сам (§40.5).

### 32.7 Шапка і нижній рядок сторінки користувача
- Розташування шапки — §40.2, §41.2. Напис і назва організації в шапці — одне посилання на головну: із сесією — «Обліковий запис», без сесії — вхід; з кроку коду 2FA і з незавершеного встановлення пароля — на вхід, без обходу кроків.
- Підпис (`portal.sub`) стоїть на кроках входу під написом (§41.2) — стандартний за режимом: `vault` — «Вхід до робочих застосунків» / "Sign-in for work applications"; `standalone` — «Робочий обліковий запис» / "Work account". Перевизначається у файлі (`[web.portal] subtitle = { uk = "…", en = "…" }`) або в консолі (група дозволів `portal`, §32.11).
- Посилання «Ліцензії» і сторінка ліцензій без входу прибираються зі сторінки користувача; у консолі адміністратора лишаються. Підстава: умови MIT, BSD, Apache-2.0 діють під час поширення копій програми, а не під час роботи сторінки; сторінка не віддає сторонніх скриптів, стилів і шрифтів; тексти ліцензій лишаються в образі, архіві встановлення (`THIRD_PARTY_LICENSES.md`) і консолі.

### 32.8 Назва «консоль адміністратора»
- В українських текстах інтерфейсу, документації й ТЗ веб-інтерфейс адміністраторів називається «консоль адміністратора» (не «панель», не «адмінка»): «роль у консолі адміністратора», «пароль консолі адміністратора». Англійські тексти (`panel`), ідентифікатори й шляхи в коді не змінюються. Тест каталогу перекладів: українські тексти не містять «панел».

### 32.9 Застосунки й люди в консолі
- «Користувачі»: колонка «Застосунки» (профілі, у вибірку яких входить людина; назва `title` або ім'я) і фільтр за застосунком; картка — застосунки людини і через що вона потрапила в кожен (піддерево чи джерело, група каталогу, фільтр профілю).
- Сторінка застосунку (перехід за назвою в «Застосунках»): усе, що для нього налаштовано (кожен ключ профілю), і звідки значення (файл чи консоль); вибірка людською мовою і підсумковий фільтр LDAP блоком коду; поля, які бачить застосунок (`attrs.allow` з `map`, `computed`, `mask` — правила, не значення); дата кінця перехідного періоду (переходить сюди зі сторінки «Застосунки»); перелік людей, яким дозволено застосунок (пошук, сторінкування на сервері, кількість, стан доступу, через що потрапив, перехід на картку).
- Технічний логін застосунку (`client_bind`) — на сторінці застосунку: DN, звідки (файл чи консоль), час останнього входу, невдалі спроби; пароль — ніколи. Розділ «Технічні облікові записи»: технічні логіни всіх застосунків з тими самими полями й переходом на застосунок. Службовий обліковий запис підключення до каталогу (`bind_dn` у `[[upstream]]`) у консолі не показується.
- CLI: `aldapctl profile show <name>`, `aldapctl profile users <name>`, `aldapctl app logins`; API — ті самі дані.

### 32.10 Дані людини в консолі
- Які поля про людину показує консоль — `[web.admin] user_fields` (дефолт `["displayName", "mail"]`), лише з того, що вже є в копії (нічого не дозапитується з каталогу); атрибута немає в копії — попередження `aldap check`. Список «Користувачі» — перші два поля під ім'ям входу; картка — блок «Дані з каталогу» з усіма полями `user_fields`. Перегляд картки — запис у журнал дій з персональними даними (§27.6).

### 32.11 Застосунки в консолі й дозволи на редагування (окремий PR)
- Без явного дозволу у файлі конфігурації консоль усе лише показує; з етапу 34 решту відкриває дозвіл сервера (§33). Дозволи файлу:
  - створювати застосунки — `[web.admin] console_apps = true` (дефолт `false`);
  - редагувати застосунок із файлу — `profile.<name>.console = "edit"` (дефолт `"read"`); значення з консолі накладаються поверх файлу; охоплює й дату кінця перехідного періоду;
  - редагувати групи налаштувань, що зараз змінюються в консолі, — `[web.admin] console_edit = ["portal", "policy", "generator", "link", "privacy"]` (організація, контакти ІТ, підпис і умови користування, вигляд і підказки входу (§40); правила паролів; генератор; строк посилань; персональні дані — назва володільця, контакт, строки §27.5 і тексти повідомлення §27.2);
  - загальна заборона `[web.admin] console_read_only = true` (дефолт `false`) переважає всі дозволи. Дозвіл створювати й дозвіл редагувати — різні права, одне одного не перекривають.
- Значення, збережені в консолі раніше, без дозволу не застосовуються, але не видаляються: консоль показує «збережено, не діє — немає дозволу». Закріплене сповіщення на кожній сторінці консолі, поки такі значення є: що саме й точний ключ дозволу у файлі; зникає, коли дозвіл задано або адміністратор із роллю `admin` закрив його (подія).
- Застосунки з консолі — у сховищі; ім'я, що є у файлі, консоль створити не може; кожна зміна — подія, повторне підтвердження входу, лише роль `admin`; об'єднана конфігурація проходить ту саму перевірку, що `aldap check`; невалідна зміна відхиляється; експорт застосунку в TOML. Порт — лише слухачі з файлу або перелік `[web.admin] console_listen`.
- Технічний пароль застосунку з консолі генерує ядро (не коротший за 32 знаки), консоль показує його один раз; у сховищі — зашифрований; повторно не показується, лише «Перевипустити пароль» (старий одразу перестає діяти; подія). Секрет, заданий у файлі (`client_bind.password`, `_file`, `_env`), консоль не перевипускає і не перекриває навіть із `console = "edit"`.
- Із самими лише дозволами файлу консоль не змінює: дозволи самої консолі, `[store]`, підключення до каталогу (`[[upstream]]`), сертифікати TLS і шляхи до файлів, порти поза `console_listen`. З етапу 34 це змінюється за дозволом сервера і з підтвердженням критичних змін на сервері (§33.4, §33.5); `[store]` і ключі запуску — ніколи (§33.9).

---

## 33. Клієнти керування: без TUI, консоль із дозволом сервера (етапи 33 і 34)

### 33.1 Прибирання TUI (етап 33)
- Текстовий інтерфейс `aldapctl` прибирається: консоль адміністратора вміє те саме, а код і залежності без користувачів — лише зайва поверхня. Вилучаються команда `tui`, її файли й тести в `cmd/aldapctl`, залежності `github.com/charmbracelet/bubbletea`, `bubbles`, `lipgloss` і всі непрямі, які після цього не потрібні (`go mod tidy`); `THIRD_PARTY_LICENSES.md` оновлюється.
- `aldapctl` без команди показує довідку, як `aldapctl help`.
- Поле введення секрету без відлуння (`aldapctl admin init`) переходить на `golang.org/x/term` (`ReadPassword`, BSD-3-Clause); поведінка без термінала не змінюється.
- Значення `tui` поля `source` події `unlock` більше не виникає.
- `docs/parity.md` втрачає стовпець TUI; `TestParityMatrix` звіряє API, консоль і CLI.
- Документація: розділи про TUI в `docs/aldapctl.md`, `docs/standalone.md` і згадки в інших документах прибираються. `docs/security.md` отримує розділ «Хто має доступ до сервера»: `aldapctl` через IPC-сокет працює без пароля, бо сокет доступний лише обліковому запису сервера, під яким працює контейнер, і цей обліковий запис і так читає конфігурацію та файли секретів; журнал називає такі дії `ipc`, без імені людини, тому на сервер заходять іменними обліковими записами за ключами SSH, а контейнером керують через `sudo -u`, який записує людину; щоденна робота — у консолі, де адміністратори іменні й мають 2FA. `docs/THREAT_MODEL.md` отримує той самий рядок.

### 33.2 CLI отримує дії консолі (етап 33)
- Застосунки консолі (§32.11): `aldapctl app add|set|password|delete|export` — ті самі перевірки й ті самі дозволи файлу, що в консолі; технічний пароль виводиться один раз.
- Посилання для входу адміністратора в консоль (§32.1): `aldapctl admin link <account>` і `aldapctl admin link-revoke <account>` — лише через IPC-сокет (токен, зокрема з правом `admin`, входу в консоль не створює); подія називає `ipc`.
- Ліцензії компонентів консолі: `aldapctl licenses`.
- Винятками `docs/parity.md` лишаються лише сторінки власного входу в консоль, її мова й статичні файли та закриття сповіщення консолі.

### 33.3 Консоль уміє все: три рівні захисту (етап 34)
- Консоль адміністратора бачить і вміє все, що `aldapctl`, крім винятків §33.9. Правило джерел не змінюється: значення файлу; поверх нього — значення консолі (походження `console`), §33.6.
- Рівні:

| Рівень | Що потрібно | Що охоплює |
|---|---|---|
| 1 | сесія консолі (пароль і 2FA під час входу) | перегляд і щоденні дії за ролями §21.1, як досі |
| 2 | свіжий код 2FA (`step_up_after`) і, де він є, дозвіл файлу §32.11 | чутливі щоденні дії, як досі; нове (роль `admin`): перезавантаження конфігурації, «Зробити копію сховища зараз» |
| 3 | дозвіл сервера (§33.4), роль `admin` | перегляд: чинна конфігурація ядра з походженням кожного ключа, назви ключів секретів і шляхи до файлів, довірені мережі й проксі, мережі й облікові записи без обмежень, облікові записи-приманки, адреса й вибірки каталогу, з якого імпортують, токени API (назва, права, мережі), результат перевірки конфігурації, архів діагностики й файли запису запитів; зміна: будь-який ключ конфігурації поза групами §32.11 і поза ключами запуску §33.9, запис запитів застосунку, «Повторити отримання ключа сховища» |

- Щоденна робота з людьми й застосунками дозволу сервера не потребує.
- Ніколи, навіть із дозволом сервера: значення секретів, хеші, секрети 2FA, NT-хеші, половини ключа сховища (заборона 15). Секрет консоль може лише замінити (§33.5).
- Без дозволу сервера консоль не показує, що ці дані існують: на сторінці застосунку немає рядків секретів і приманок (не `***`, а відсутній рядок); перевірка застосунку не позначає запис-приманку, і звернення до неї здіймає ту саму тривогу, що в роботі застосунку, з іменем адміністратора. З дозволом сервера приманку позначено, тривоги немає, дія — в `admin_action`.
- Рівень кожної дії записано в коді й у стовпці «Рівень» `docs/parity.md`; тест звіряє їх.

### 33.10 Сторінки налаштувань (етап 34)
- Сторінка застосунку і кожна сторінка налаштувань консолі показують усі ключі свого розділу, а не лише задані: чинне значення, походження (`file`, `console`, «за замовчуванням») і коротку підказку, що ключ означає. Ключ рівня 3 без дозволу сервера показується назвою й підказкою, без значення (§33.3). Значення секретів — ніколи.
- Підказки — у каталогах перекладів `en` і `uk`; тест перевіряє, що кожен ключ конфігурації має підказку обома мовами.
- Етап 37 (разом із ключем `approve_mode`): пояснення режимів підтвердження входу (§36.5) показується на сторінці налаштувань застосунку, доки адміністратор не натисне «Зрозуміло»; позначка зберігається в ядрі окремо для кожного облікового запису адміністратора. Біля поля `approve_mode` завжди є коротка підказка й посилання «Як це працює».

### 33.4 Запит і дозвіл сервера (етап 34)
- Консоль створює запит і показує його код (8 знаків з абетки без схожих символів). Запит без відповіді зникає за 10 хвилин; не більше трьох запитів без відповіді на обліковий запис і двадцяти разом.
- Два види запиту:
  - `session` — дозвіл рівня 3 для цієї сесії;
  - `change` — застосування чернетки (§33.6), що містить критичні зміни (§33.5).
- На сервері, лише через IPC-сокет (жоден токен, зокрема з правом `admin`, цих викликів не відкриває):
  - `aldapctl request list` — запити без повних кодів (перші два знаки), з обліковим записом, адресою клієнта й видом;
  - `aldapctl request show <код>` — хто просить, з якої адреси, коли увійшов, що саме; для `change` — точна різниця «було → стане», яку складає ядро (секрети — лише «задано» чи «замінено»);
  - `aldapctl request approve <код> [--for <строк>]`, `reject <код>`, `revoke <код>|--all`.
- `approve` приймає лише повний код: підтверджується той запит, код якого адміністратор бачить у своїй консолі; «підтвердити всі» немає.
- `show` і `approve` для `session` перелічують, що дозвіл відкриє; для `change` першим рядком стоїть кількість критичних змін, позначки — на початку рядка. Список порівнюється поелементно (за `name`, а без нього — за номером): що додано, вилучено, змінено; кожен заданий, замінений чи вилучений секрет у ньому названо.
- `approve` ще раз перевіряє те, на чому тримався запит: сесія не закінчилася, браузер підтверджує її ключ (§33.7), обліковий запис має роль `admin`. Інакше запит недійсний: `409 session_ended`.
- Дозвіл `session`:
  - діє до кінця сесії, але не довше `[web.admin] permit_max` (дефолт і межа — `"1h"`; `--for` — менше);
  - належить одній сесії, її адресі й ключу сесії (§33.7); закінчується з виходом, кінцем сесії, зміною адреси, відмовою перевірки ключа, `revoke` і перезапуском ядра;
  - консоль показує, скільки він ще діє, і кнопку «Продовжити», що створює новий запит, не покидаючи сторінки.
- Запити й дозволи живуть у пам'яті ядра; чернетки — у сховищі. Без `[store]` дозвіл дає лише перегляд і дії, що нічого не зберігають; про причину консоль каже прямо.
- Із дозволом `session` чернетку без критичних змін застосовує сама консоль: сторінка показує повну різницю чернетки, потрібен свіжий код 2FA.
- Кожне створення, підтвердження, відхилення, відкликання й закінчення — подія; кожна застосована зміна — подія з переліком ключів і різницею без секретів та сповіщення адміністраторам каналами `[notify]` (без персональних даних: назви ключів, без облікового запису й значень).
- `console_read_only = true` у файлі (§32.11) і далі переважає: запити `change` не приймаються, жодне значення консолі не діє; перегляд за дозволом `session` працює. Це ж і шлях відновлення, якщо значення консолі зламало роботу: ключ у файлі на сервері вимикає їх усі, не видаляючи.

### 33.5 Критичні зміни (етап 34)
- Критична зміна — та, після якої нападник лишається в системі або отримує дані вже після кінця сесії. Дозволу `session` для неї замало: її застосовує лише підтверджений на сервері запит `change`, і застосовується рівно та різниця, яку показав `aldapctl request show`. Чернетка, змінена після створення запиту, робить запит недійсним.
- Критичний кожен ключ, крім короткого переліку нешкідливих: назва застосунку й опис групи, формат журналу й подій, стиснення файлу подій, межі з'єднань і черг, час зупинки. Зокрема критичні:
  - підключення до каталогу й джерела перенесення: адреси, TLS, CA, відбитки, службовий обліковий запис (`[[upstream]]`, `[migration]`);
  - сертифікати й ключі TLS, TLS слухачів;
  - ролі й дозволи консолі, токени API (створення, права, мережі, видалення);
  - довірені проксі й мережі, від яких залежить адреса клієнта;
  - канали сповіщень і приймачі подій (адреси, куди Insigno надсилає дані); які події пишуться і як;
  - кожен ключ із назвою файлу чи теки;
  - ліміти, блокування, виявлення атак, акаунти-пастки;
  - заміна будь-якого секрету;
  - пізніша дата `migration.capture_until` (§42.8).
- Перелік нешкідливих — у коді, одним списком: новий ключ критичний, доки його туди не внесено. Тест перевіряє, що кожен ключ конфігурації має рівень і позначку «критичний» чи ні, а ключ із типом секрету завжди критичний.
- Повернення критичного ключа до значення файлу — теж критична зміна: його несе чернетка. `aldapctl console reset` на сервері діє одразу.
- Файл запису запитів і файл подій, які задає консоль, — лише власні: наявний файл приймається, тільки якщо це вже запис чи файл подій. Файли конфігурації, сховища, його копій, ключів і сертифікатів жоден вихідний ключ не називає — і у файлі теж; порівнюються справжні шляхи. Із файлу запису консоль віддає лише рядки запису.
- Перевірка чернетки читає лише звичайні файли обмеженого розміру.
- Подію `config_changed` і запити рівня 3 (`server_request`) жоден фільтр подій не прибирає.
- Чернетка з хоча б однією критичною зміною застосовується цілою, одним запитом `change`. Чинний дозвіл `session` для цього не потрібен.
- Заміна секрету: консоль приймає нове значення, зберігає його зашифрованим у чернетці й ніколи не повертає; після застосування воно — значення консолі поверх файлу. Правило §32.11 про технічний пароль застосунку з файлу без дозволу сервера не змінюється.

### 33.6 Чернетка і значення консолі (етап 34)
- Усе, що адміністратор змінює на рівні 3, ядро зберігає як чернетку його облікового запису: одна чернетка на обліковий запис, у сховищі, зашифрована. Збереження — автоматичне під час набору і кнопкою.
- Чернетка не залежить від дозволу й сесії: її не зачіпає кінець дозволу, кінець сесії, закритий браузер, перезапуск ядра, відхилений запит. Набране не втрачається за жодних умов.
- «Зберегти» без чинного дозволу: чернетка зберігається, консоль відповідає «Збережено як чернетку. Щоб застосувати, потрібен дозвіл сервера» і показує код запиту.
- Невалідна чернетка зберігається, але не застосовується: консоль показує помилки перевірки, тієї самої, що `aldap check`, над об'єднаною конфігурацією. Адреси `[api]`, які діють після перезапуску, ядро відкриває для проби ще до застосування; адреса, яку тримає саме ядро (той самий порт на тій самій чи на всіх адресах сервера), зайнятою не вважається. Сертифікат, ключ і центр сертифікації клієнтів `[api]` перевіряються разом з адресою; проба нічого не створює на диску.
- Файли, які називає чернетка (центри сертифікації, сертифікат і ключ, шаблони сповіщень, файл вигаданих людей), ядро читає ще до підтвердження: помилка чернетки називає файл і причину, але не його вміст. Ядро читає лише звичайні файли обмеженого розміру: сертифікати й ключі — до 4 МіБ, файл вигаданих людей — до 16 МіБ, шаблон сповіщення — до 64 КіБ і не більше 500 шаблонів у теці.
- Посилання, що може містити токен (`events.webhook`, `notify.channel`), чернетка, сторінка ключа й перелік значень консолі показують лише схемою й хостом (§31.8). Рядок, у якому скорочене посилання не змінювали, зберігає повне: за іменем запису, а без імені — за місцем. Скорочене посилання, що не належить жодному запису, — помилка перевірки, у файлі теж.
- Запуск ядра зі значеннями консолі для `[api]`: адресу, яку відкрити не вдалося, пропущено до наступного запуску, а решта значень діє, зокрема `client_auth`, `client_ca` і `tls`. Якщо не вдалося використати сертифікат, ключ чи центр сертифікації клієнтів або адреса файлу не сумісна із захистом, заданим у консолі, API на мережевих адресах не відкривається зовсім: зі значеннями самого файлу воно було б менш захищеним. IPC-сокет, LDAP і консоль працюють. Якщо значення консолі разом із файлом не проходять перевірки, не діє жодне. В усіх випадках — подія `config_reload{ok=false}` з усіма причинами й повідомлення в консолі про кожну групу значень, що не діють; ядро запускається. Перечитування файлу нічого з цього не змінює, доки не змінено самих значень.
- Поки сховище замкнене (друга половина ключа — у Keyholder), значень консолі прочитати не можна, а назви ключів — можна. Файл діє без них, але API не дає нікому більше, ніж могла лишити консоль: якщо в ній є значення `api.token`, жоден токен через мережу не приймається; якщо є значення ключів, які API читає лише під час запуску, мережевих адрес API не відкрито. IPC-сокет працює. Подія `config_reload{ok=false}` і повідомлення в консолі називають, що чекає. Щойно сховище відкрито, ядро саме перечитує конфігурацію, і API відкривається вже зі значеннями консолі, без перезапуску. Перелік `aldapctl console values` каже «діє» лише про те, що чинне.
- Без дозволу сервера консоль показує про чернетку лише те, що вона є, скільки в ній змін і коли її змінено; значення — лише з дозволом `session`.
- Видалення чернетки — лише її власником, зі свіжим кодом 2FA, або застосуванням. На сервері: `aldapctl draft list|show|delete`.
- Чернетка пам'ятає версію конфігурації, з якої почалася. Якщо файл чи значення консолі відтоді змінилися, застосування показує ключі, що розійшлися, і просить переглянути їх; мовчазного перезапису немає.
- Чернетка облікового запису, що втратив роль, видаляється разом з іншими його даними (§32.3).
- Значення консолі: після застосування кожен змінений ключ зберігається у сховищі з походженням `console` і діє поверх файлу; значення, що дорівнює значенню файлу, не зберігається; «Повернути значення файлу» прибирає його. На сервері: `aldapctl console values` і `aldapctl console reset <ключ>|--all`.
- Правила §32.11 для груп щоденних налаштувань і застосунків не змінюються: вони лишаються рівнем 2 з дозволом файлу.

### 33.7 Захист сесії консолі (етап 34)
- Адреса: сесія запам'ятовує адресу клієнта під час входу (IPv6 — мережу `/64`). Виклик з іншої адреси завершує сесію та її дозвіл; подія високого рівня і сповіщення.
- Ключ сесії: під час входу скрипт сторінки створює в браузері ключ ECDSA P-256, який неможливо експортувати (Web Crypto, зберігається в IndexedDB); відкритий ключ ядро записує до сесії на кроці 2FA. Вхід без ключа не завершується.
- Продовження сесії — лише підписом цього ключа над одноразовим викликом ядра (до 60 секунд, прив'язаний до сесії). Сесія без чинного підпису довше `[web.admin] session_proof` (дефолт `"5m"`, `"1m"`–`"15m"`) завершується. Скрипт підписує на половині строку.
- За кожного продовження cookie замінюється; попереднє приймається ще 30 секунд і більше не продовжує сесію. Використання попереднього cookie після цього, хибний підпис або підпис чужого ключа завершують сесію та її дозвіл; подія високого рівня і сповіщення.
- Створення запиту (§33.4) і застосування чернетки підписуються окремо: виклик ядра називає дію й геш чернетки.
- Перевірку виконує ядро; вебконтейнер лише передає підпис (заборона 11).
- Консоль адміністратора вимагає ввімкнений JavaScript; без нього сторінка входу пояснює це. Якщо браузер не може створити чи зберегти ключ, вхід відмовляється з поясненням. Сторінка користувача не змінюється.
- Межі, записані в `docs/THREAT_MODEL.md`: ключ і адреса захищають від cookie, винесеного з браузера; вони не захищають від шкідливої програми в тому самому браузері й від захопленого вебконтейнера, який бачить усе, що бачить адміністратор. Від них критичні зміни захищає підтвердження різниці на сервері (§33.5); перегляд рівня 3 лишається прийнятим ризиком, обмеженим часом дозволу й журналом.
- ⁉️ Перевірити на браузерах §20.6: збереження ключа, який неможливо експортувати, в IndexedDB, зокрема в приватному вікні; результат — у ручному чеклісті `docs/web.md`.

### 33.8 Події, API, узгодженість (етап 34)
- Події: `server_request{action: created|approved|rejected|revoked|expired, kind, account, client_ip, by}`, `config_changed{origin: console, keys, by}`, `web_session_ended{reason: address_changed|proof_failed|proof_expired|old_cookie|ended_by_user}` (останнє — §42.14); усі — у `docs/events.schema.json`, без значень секретів.
- Архів діагностики й файл запису запитів у консолі: роль `admin`, дозвіл `session`, свіжий код 2FA, запис у журналі дій з персональними даними (§27.6).
- API для вебу — під `/v1/web/admin/`; команди `request`, `draft`, `console` — лише IPC.
- `docs/parity.md` після етапу 34: винятки — лише §33.9 і сторінки самої консолі.
- Ключі `[web.admin] permit_max`, `session_proof` задаються лише у файлі.
- `web_session_ended` — рівень high, для `proof_expired` і `ended_by_user` — low; входить до дефолтного переліку подій каналу, і канали отримують лише рівень high (`docs/events.md`).
- `config_changed` — рівень medium; входить до дефолтного переліку подій каналу; сповіщення називає лише ключі, без облікового запису й значень. «Повернути значення файлу» дає `config_changed{origin: file, keys, by}`.

### 33.9 Що лишається лише на сервері
- Команди, що працюють без ядра або створюють те, на чому тримається консоль: `store init`, `store rekey`, `store keyholder-slot`, `admin init`, `admin totp-show`, `dir field adopt`.
- Відповідь на запити консолі та відновлення: `request`, `draft`, `console reset`.
- Ключі запуску, які ядро читає до відкриття сховища або які є дозволами самої консолі: `[store]`, `[server] ipc_socket`, файли аварійного адміністратора, зв'язок вебконтейнера з ядром, `console_read_only`, `permit_max`, `session_proof`. Значення консолі для них не приймається.
- Доступ списків витоків до внутрішньої мережі й довіра до їхніх серверів: `vault.policy.breached_allow_private`, `vault.policy.breached_ca_file` (§31.8, §31.9).
- Те, що задано поза Insigno (файл compose: порти, томи, образи), Insigno не бачить і не змінює.

---

## 34. Блокування за неактивність (етап 35)

### 34.1 Два рівні
- Підстава: NIST SP 800-53 AC-2(3) (вимикати облікові записи, неактивні довше строку, який визначає організація) і NIST SP 800-171 3.5.6. Лише `vault` і `standalone`; за замовчуванням вимкнено. У каталог нічого не пишеться, зокрема для профілів `auth = "upstream"`: блокування — в Insigno.
- Обліковий запис: людина ніде нічого не робила довше `[vault.policy] inactive_lock_after` → обліковий запис Insigno блокується цілком (застосунки, сторінка користувача). Діяльність — будь-яка з позначки діяльності (§32.3).
- Блокування діє в кожному застосунку, з копією каталогу чи без неї, і за будь-якою формою імені: до надсилання пароля акаунт визначається однозначно (UPN — запитом до каталогу) разом зі значенням `id_attribute`. Акаунт, якого так визначити не вдалося або який не має ключа записів, отримує відмову, доки строки чи блокування за неактивність діють.
- Застосунок: людина не входила в цей застосунок довше строку → знімається лише доступ до нього (bind у профіль і його окремий пароль); інші застосунки працюють. Діяльність — лише bind у цей профіль. Загальний строк — `[vault.policy] app_inactive_after`; у застосунку `profile.<name>.inactive_after`: не задано — загальний строк; тривалість — свій; `"off"` — правила для застосунку немає.
- Значення застосунку перевизначає лише загальний строк для застосунків. Блокування облікового запису застосунок не скасовує й не послаблює.

### 34.2 Що не рахується і не блокується
- Технічні логіни застосунків (`client_bind`), службовий обліковий запис підключення до каталогу, аварійний адміністратор.
- Відлік починається не раніше, ніж людина отримала доступ (увійшла у вибірку профілю або задала пароль).
- Увімкнення чи скорочення строку не блокує раніше, ніж через строк попередження від зміни налаштування (як §31.9); для записів без позначки діяльності відлік іде від увімкнення.
- Застосунок, що сам періодично входить паролем людини, — це діяльність.

### 34.3 Попередження
- `[vault.policy] inactive_warning` — за скільки до блокування попереджати (дефолт `"336h"`); `"off"` — без попередження, лише подія; у застосунку — `profile.<name>.inactive_warning` (не задано — загальне значення).
- Канали — ті самі, що для строку дії паролів (§31.9): банер на сторінці користувача, перелік і плитка «Огляду» в консолі, API для зовнішньої системи сповіщень (стани `inactive_soon`, `inactive_locked`; вид — обліковий запис чи застосунок). Листів людям Insigno не надсилає.

### 34.4 Повернення доступу
- Обліковий запис: оператор або адміністратор у консолі та CLI (для облікового запису з роллю в консолі — лише `admin`); подія.
- Застосунок: `profile.<name>.inactive_restore = "self" | "admin"` (дефолт `"self"`). `self` — людина сама на сторінці користувача, кнопка «Відновити доступ», лише з кодом 2FA, підключеної раніше, ніж доступ було знято; без такої 2FA — лише оператор або адміністратор (§42.5). `admin` — лише оператор або адміністратор у консолі та CLI. Подія в обох випадках.

### 34.5 Події, консоль, персональні дані
- Події: `account_inactive_locked{account, after}`, `app_access_inactive{account, profile, after}`, `account_inactive_restored{account, by}`, `app_access_restored{account, profile, by}`.
- Консоль: фільтр «Заблоковано за неактивність» у «Користувачах»; на сторінці застосунку — люди без доступу через неактивність. CLI — ті самі дії (§29.9).
- Персональні дані: мета позначки діяльності в реєстрі обробки (§27.7) доповнюється блокуванням неактивних облікових записів; копія даних містить стан і дату.
- Ключі строків належать групі `policy` дозволів консолі (§32.11); ключі застосунку — сторінці застосунку.

---

## 35. 2FA для паролів каталогу (етап 36)

### 35.1 Де діє
- `profile.<name>.second_factor = "totp"` дозволяється і для профілів `auth = "upstream"`: у `vault` і в `proxy` зі `[store]`. У `proxy` без `[store]` — помилка валідації з причиною. Профілі без цього ключа не змінюються: golden `proxy` і `TestProxyModeNoStore` — як були.
- Профіль `auth = "upstream"` із `second_factor` вимагає копії каталогу: `cache.mode = "replica"`, у `proxy` і `vault` однаково; інше значення — помилка валідації з підказкою, що дописати. З копії беруться сталий ключ акаунта, вихід із вибірки (§32.3) і список людей у консолі з позначкою, хто ще не підключив 2FA.
- `aldap check` і консоль нагадують: перш ніж вмикати 2FA для людей, опублікувати повідомлення про обробку даних (§27.2). Це попередження, запуску воно не блокує.
- Пароль каталогу не зберігається ні відкрито, ні хешем, ні похідним значенням (заборона 9, `TestDirectoryPasswordNeverStored`). Тому в профілі `auth = "upstream"` ключ `totp_reuse_window` має бути `"0s"`; інше значення — помилка валідації.
- Застосунок, що сам повторює bind збереженим паролем (поштовий клієнт, синхронізація), з кодом у паролі працювати не може: код одноразовий. Такому застосунку — профіль без `second_factor` або окремий пароль застосунку (§31, `vault`). `aldap check` згадує це для кожного профілю `auth = "upstream"` із `second_factor`; сторінка застосунку в консолі показує підказку, коли відмови з причиною `totp_replayed` ідуть одразу за вдалим входом з тієї самої адреси.

### 35.2 Bind
1. Ліміти, negative cache, lockdown, honeytoken і стан доступу — як у §4.3, до будь-якої перевірки.
2. Останні 6 цифр рядка — код. Рядок без шести цифр наприкінці — `invalidCredentials`.
3. Акаунт без підключеної 2FA — `invalidCredentials`, `bind_fail{reason=totp_not_enrolled}`; пароль у каталог не передається.
4. Спершу перевіряється код (§19.1). Хибний або вже використаний код — `invalidCredentials` (`totp_invalid`, `totp_replayed`); пароль у каталог не передається. Так хибний код не збільшує лічильник хибних паролів у каталозі, і без коду пароль каталогу через Insigno не перебирається.
5. Решта рядка передається в каталог одним bind. Крок коду позначається використаним лише після вдалого bind.
- Password Modify і будь-яка зміна пароля через LDAP у такому профілі відхиляються, як і раніше.
- Технічні логіни застосунків (`client_bind`) другого фактора не мають, як і досі.

### 35.3 Роздільник пароля й коду
- Роздільник — знак `@`, зафіксований у коді, не налаштування. Приймаються «пароль@123456» і «пароль123456».
- Паролі Insigno (§19.3): перевіряються обидва прочитання, під тими самими лімітами й `vault.hash.max_parallel`. Правила паролів (§18.4) забороняють новий пароль Insigno, що закінчується на `@`. Наявний пароль, що закінчується на `@`: якщо прочитання без `@` не підійшло, перевіряється прочитання з `@`, і пароль переходить у стан «треба змінити» (§31.9).
- Паролі каталогу: прочитання одне. Якщо решта рядка після коду закінчується на `@`, цей знак — роздільник, і в каталог іде рядок без нього. Пароль каталогу, що сам закінчується на `@`, вводиться з роздільником («пароль@@123456»). Друге прочитання в каталог не надсилається: один вхід — щонайбільше один bind у каталозі.
- Сторінка підключення 2FA пояснює запис пароля з кодом прикладом.

### 35.4 Підключення 2FA без пароля Insigno
- Завжди: посилання від ІТ із призначенням «підключити 2FA» (механізм §18.5): ім'я, код посилання, пароль каталогу, далі — підключення 2FA. Посилання одного призначення для іншого не діє.
- У `vault` людина з паролем Insigno підключає 2FA на сторінці користувача, як досі.
- За вибором адміністратора, дефолт вимкнено: самостійне підключення після входу паролем каталогу — лише до моменту `[web.portal] self_enroll_until` і лише з мереж `self_enroll_cidrs` (обов'язкові, непорожні, без `0.0.0.0/0` і `::/0`). Поки вікно відкрите — попередження `aldap check` і «Огляду»; кожне таке підключення — подія і сповіщення адміністраторам.
- Вхід на сторінку користувача паролем каталогу й кодом — лише для акаунта без пароля Insigno і з підключеною 2FA. Акаунт із паролем Insigno входить ним, як досі.
- Там, де сторінка приймає пароль каталогу з кодом, вхід — на одному екрані: ім'я, пароль, код 2FA; під полем коду — підказка, коли його лишити порожнім. Код перевіряється до звернення в каталог, тож пароль між кроками ніде не чекає. Решта розгортань має чинний вхід у два кроки.
- За `[web.portal] password = "aldap"` (§35.7) вхід паролем каталогу й кодом поза перехідним періодом відкриває лише стан 2FA; пароль Insigno людина створює за посиланням або в перехідний період, як досі.
- Акаунт із роллю консолі підключає 2FA лише за посиланням (§32), навіть коли вікно самопідключення відкрите. Поза вікном пароль акаунта без 2FA в каталог не надсилається: загальна відмова.
- Після скидання 2FA адміністратором (§19.4) повторне підключення — лише за посиланням або у відкритому вікні.
- Вхід паролем каталогу на сторінці користувача рахують ті самі лічильники й ліміти, що й bind; пароль у вебконтейнері не зберігається й не журналюється.

### 35.5 Сторінка користувача в `proxy`
- У `proxy` зі `[store]` і хоча б одним профілем із `second_factor` сторінка користувача має вхід, підключення 2FA (§35.4), стан власної 2FA, запити на підтвердження входу (§36), розділ персональних даних, мову. Сторінок паролів Insigno, окремих паролів застосунків і генератора немає.
- За тієї самої умови в `proxy` діє весь розділ персональних даних (§27), як у `vault`: повідомлення з «Прочитано», запити, копія даних, видалення після `privacy.grace_days`, реєстр обробки, інциденти, «Відповідність». Решта розгортань `proxy` не змінюється.
- Профіль із `second_factor` без налаштованого клієнта сторінки користувача (`[[web.client]]` з роллю `portal`) — помилка валідації: людині не було б де підключити 2FA.
- Доступність сторінки з інтернету — за умовами висновку аудиту (`docs/AUDIT.md`), як у `vault`.
- Персональні дані: у `proxy` сховище тепер тримає секрети 2FA людей, а не лише адміністраторів. Реєстр обробки (§27.7) це називає; акаунт, що вийшов із вибірки, зі слідом 2FA — за §32.3 і §27.5.

### 35.6 Події й узгодженість
- Причини `bind_fail`: `totp_not_enrolled`, `totp_invalid`, `totp_replayed`. Події `totp_enrolled` і `totp_reset` називають спосіб підключення: посилання, вікно, сторінка.
- Кожне підключення у вікні самопідключення дає, крім `totp_enrolled`, подію `totp_self_enrolled` (medium, `{account, profile}`); вона серед типових подій каналів сповіщень (§23.4). Відкрите вікно без каналу, що її доставляє, — попередження `aldap check`.
- Консоль і CLI: посилання «підключити 2FA» для людини, стан 2FA, скидання — ті самі дії (§29.9).

### 35.7 Сторінка користувача `vault` паролем каталогу (етап 36)
- Мета: людина не має зайвого пароля. Без пароля Insigno вона входить на сторінку користувача паролем каталогу й кодом 2FA, а для застосунків має окремі паролі; пароль Insigno сторінка лише пропонує створити.
- Ключ `[web.portal] password = "aldap" | "directory"`, дефолт `"aldap"`: поведінка наявних розгортань і golden не змінюються (§22.2, §35.4). Лише `vault`; `"directory"` в інших режимах — помилка `aldap check`. Ключ — у «Налаштуваннях» консолі й у CLI (§29.9); увімкнення показує ризик нижче.
- **Персонал режим не стосується.** Акаунт адміністративної вибірки (будь-яка роль консолі) входить на сторінку користувача лише паролем Insigno і кодом 2FA, які задає за посиланням від ІТ (§32); пароль каталогу для нього на сторінці не приймається: загальне повідомлення про невдалий вхід (§22.2), `web_login_fail{app=portal, reason=console_role}`. Аварійний адміністратор — локальний обліковий запис, режим його не стосується. Людина, що вийшла з адміністративної вибірки, далі діє як решта людей: з паролем Insigno — входить лише ним.
- **Сторінка користувача за `"directory"` (решта людей):**
  - акаунт **без** пароля Insigno входить паролем каталогу й кодом 2FA (§35.4): один bind у каталозі на вхід (заборона 19), хибний код до каталогу не доходить, пароль каталогу не зберігається ні в якому вигляді (заборона 9), хибні паролі рахує `account_directory.*` (§38.1); 2FA для такого входу обов'язкова й не вимикається жодним налаштуванням;
  - акаунт без 2FA підключає її лише за посиланням від ІТ або у відкритому вікні самопідключення (§35.4); до підключення сесія дозволяє лише цю дію;
  - сторінка пропонує створити пароль Insigno і не вимагає його: відмова не обмежує сесію; на сторінці — окремі паролі застосунків (§31), 2FA, стан доступу й інші розділи, як для людини з паролем Insigno;
  - акаунт **із** паролем Insigno входить лише ним; пароль каталогу на сторінці для нього не приймається;
  - перехідного періоду на сторінці немає: `transition_until` профілів на вхід на сторінку не впливає.
- **Застосунки (`auth = "local"`) — як за `"aldap"`, перехідний період діє (§18.2):**
  - `password = "main"`: пароль Insigno; акаунт без нього до `transition_until` входить паролем каталогу, після — не входить;
  - `password = "per_profile"`: окремий пароль застосунку; акаунт без нього до `transition_until` входить паролем каталогу, після — лише окремим паролем; обмеження §31.2 щодо `transition_until` у такому профілі за `"directory"` не діє;
  - `password = "main_or_per_profile"`: будь-який із двох; без жодного — до `transition_until` паролем каталогу;
  - акаунт, що має потрібний застосунку пароль, входить лише ним (§18.2);
  - профіль із `second_factor = "totp"` у перехідний період приймає від акаунта без потрібного пароля пароль каталогу разом із кодом 2FA (§35.2): код перевіряється першим, `totp_reuse_window` для такого входу не діє. За `"aldap"` такий вхід відхиляється, як досі.
- Консоль показує для кожного застосунку дату перехідного періоду й кількість акаунтів без потрібного пароля (основного чи окремого).
- Прибрати пароль Insigno (повернути людину до входу паролем каталогу) — лише адміністратор окремою дією з подією, у консолі й CLI (§29.9); сама людина — ні; для акаунта адміністративної вибірки — не можна.
- Перемикання між `"aldap"` і `"directory"` нічого не видаляє (заборона 14): наявні паролі Insigno діють за правилами режиму.
- Ризик, у `docs/vault.md` і в консолі під час увімкнення: хто знає пароль каталогу людини без пароля Insigno і має її 2FA, може створити собі окремий пароль застосунку.
- Реєстр обробки й повідомлення про обробку не змінюються: пароль каталогу не зберігається.

---

## 36. Підтвердження входу (етап 37)

### 36.1 Механізм
- `profile.<name>.second_factor = "none" | "totp" | "approve" | "totp_or_approve"`.
  - `approve` — після правильного пароля ядро створює запит на підтвердження і не відповідає клієнтові, доки людина не підтвердить вхід, не відхилить його або не мине строк.
  - `totp_or_approve` — пароль із чинним кодом приймається одразу; пароль без коду створює запит.
- Діє для профілів `auth = "local"` і `auth = "upstream"` там, де є сторінка користувача: `vault`, `standalone`, `proxy` зі `[store]` (§35.5). Потрібне там, де код до пароля не дописати: MS-CHAPv2 (§37), застосунки, що перетворюють пароль перед відправкою.
- У `totp_or_approve` для паролів каталогу код розпізнається лише з роздільником `@`: рядок без «@ і шести цифр» наприкінці — це пароль, і вхід іде через запит. Один вхід — щонайбільше один bind у каталозі (§35.3). Для паролів Insigno перевіряються обидва прочитання.
- Підтвердити може лише людина, яку надійно впізнано: сесія сторінки користувача, що пройшла код 2FA, або довірена система через API (§36.3). Акаунт без підключеної 2FA у профілі, де підтвердження приймається лише зі сторінки користувача, — `invalidCredentials`, `bind_fail{reason=approve_not_enrolled}`.
- `profile.<name>.approve_by` — звідки приймається підтвердження: `["portal"]` (дефолт), назви токенів API у вигляді `"api:<назва>"`, або те й те.
- Строк очікування — `[approve] timeout` (дефолт `"30s"`, межі `"10s"`–`"5m"`), у застосунку — `profile.<name>.approve_timeout`. Він має бути коротшим, ніж клієнт чекає відповіді; для RADIUS — §37.6. Після строку — `invalidCredentials`, `bind_fail{reason=approve_timeout}`.
- `profile.<name>.approve_mode = "after" | "ahead"` (дефолт `"after"`, §36.5).
- Повторні перевірки одного входу: підтвердження діє 30 секунд для того самого акаунта, застосунку й адреси клієнта, тож клієнт, що перевіряє вхід двічі, не створює другого запиту. Повторно надісланий пакет RADIUS (§37.2) — той самий запит.
- Технічні логіни застосунків (`client_bind`) підтвердження не потребують.

### 36.2 Захист від підтвердження «втомою»
- Запит показує застосунок, адресу клієнта й час. Коду для звіряння немає: підтвердження буває лише у входах застосунків (LDAP, RADIUS), які не можуть показати людині число. Сторінка користувача, консоль і `aldap-passwd` підтвердження замість коду 2FA не приймають.
- На акаунт — не більше трьох запитів, що чекають; наступний вхід відхиляється одразу (`approve_busy`). Одночасних очікувань на все ядро — не більше сталої межі в коді; понад неї вхід відхиляється одразу. Розрив з'єднання клієнтом скасовує запит.
- `[approve] unanswered_limit` (дефолт 5) запитів поспіль без відповіді або `denied_limit` (дефолт 3) відмов поспіль зупиняють підтвердження для акаунта на `pause` (дефолт `"15m"`): входи відхиляються без запиту (`approve_paused`), подія і сповіщення адміністраторам.
- «Це не я»: запит відхиляється, подія високого рівня, сповіщення адміністраторам; адреса клієнта рахується як невдалий вхід (§9). Картка події в консолі пропонує «Вимагати зміну» пароля (§31.9): пароль, імовірно, відомий сторонньому. Автоматично пароль не змінюється.
- Правильний пароль видно з того, що відповідь затримується. Це властивість підтвердження входу як такого; її врівноважують запит, який бачить людина, і «Це не я».

### 36.3 Сторінка користувача й API
- Сторінка користувача: розділ «Запити на вхід» — запити, що чекають, із кнопками «Підтвердити», «Відхилити», «Це не я». Список оновлюється, поки сторінка відкрита; без скриптів — кнопкою «Оновити». Сповіщення браузера показується лише з відкритої сторінки; сервіси push постачальників браузерів не використовуються.
- Посилання `<base_url>/approve#<ідентифікатор>` відкриває запит після входу на сторінку користувача. Саме посилання нічого не підтверджує: скринька пошти нерідко відкривається тим самим паролем, який уже відомий нападникові.
- API:
  - право `approvals:read` — `GET /v1/approvals` (запити, що чекають; параметр `wait` до 30 секунд): ознака людини за `identify_by`, поля токена, застосунок, адреса клієнта, час, строк; лише запити людей, яких система може впізнати. Для зовнішньої системи сповіщень і довіреної системи (§36.7);
  - право `approvals:decide` — `POST /v1/approvals/{id}/approve` і `/deny` з акаунтом, який система впізнала. Ядро приймає рішення, лише якщо акаунт збігається із запитом, токен названо в `approve_by` застосунку, а токен має непорожній `allow_cidrs` (інакше — помилка валідації конфігурації); `POST /v1/approval-windows` — вхід «наперед» (§36.5); `admin` разом з `approvals:decide` в одному токені — помилка валідації;
  - прив'язка системи кодом — `POST /v1/pairings` з правом `approvals:read` (§36.7).
- Право `admin` і IPC-сокет права `approvals:decide` не дають: підтвердження чужого входу адміністратором чи з сервера було б обходом другого фактора. Адміністратор бачить запити, що чекають, і може їх скасувати (консоль і CLI, §29.9).
- Ідентифікатор запиту — 128 випадкових бітів.
- Людям Insigno нічого не надсилає: повідомляє зовнішня система сповіщень, що читає API. Канали сповіщень адміністраторам (§23.4) не змінюються й деталей запитів не отримують. Власного бота месенджера в Insigno немає.

### 36.4 Події й персональні дані
- Події: `approval_requested{id, account, profile, client_ip}` (low), `approval_decided{id, account, profile, client_ip, decision: approved|denied|not_me|timeout|canceled, by: portal|api:<назва>|admin}` (`denied` — medium, `not_me` — high, решта — low; `by` — звідки прийшло рішення, без нього — строк минув, клієнт розірвав з'єднання або ядро зупиняється), `approval_paused{account, until, cause: unanswered|denied}` (high), `approval_refused{id, account, profile, by, cause: application|person}` (medium: рішення системи не прийнято), `system_connected{account, system}` і `system_disconnected{account, system, reason: person|totp|removed}` (low). Причини `bind_fail`: `approve_timeout`, `approve_denied`, `approve_not_enrolled`, `approve_busy`, `approve_paused`, `approve_canceled` (запит скасовано: адміністратором, розривом з'єднання чи зупинкою ядра). `bind_ok` має `data.approval`: `given` — вхід підтверджено, `repeated` — діє підтвердження останніх 30 секунд (§36.1), `window` — вхід у відкрите вікно (§36.5).
- `approval_decided` і `approval_paused` входять до дефолтного переліку подій каналу; канал отримує `approval_decided` лише рівня high («Це не я»), без акаунта, адреси й ідентифікатора запиту.
- Реєстр обробки (§27.7) і повідомлення про обробку отримують обробку «Підтвердження входу»: дані — акаунт, застосунок, адреса входу, час, рішення, канал; мета — захист входу; строк — строк подій; одержувачі — системи, підключені через API (назва з налаштування токена).
- Сторінка користувача показує перелік підключених систем і що їм передається. Копія даних (§27.3) включає цей перелік.

### 36.5 Режими «після» і «наперед»
- `after` (дефолт) — запит на кожен вхід (§36.1–§36.3).
- `ahead` — людина відкриває вхід у застосунок наперед: на сторінці користувача після коду 2FA (кнопка «Відкрити вхід» біля застосунку) або через довірену систему (право `approvals:decide`, токен у `approve_by`). Поки вікно відкрите, вхід із правильним паролем у цей застосунок приймається одразу; кожен такий вхід — подія `approval_window_used{account, profile, client_ip}`.
- Тривалість вікна — `profile.<name>.approve_ahead` (дефолт `"2m"`, межі `"30s"`–`"15m"`). Вікно відкривається для одного застосунку; людина може закрити його раніше.
- Входи у відкрите вікно видно на сторінці користувача списком; «Це не я» біля будь-якого закриває вікно й діє, як «Це не я» для запиту (§36.2).
- Без відкритого вікна вхід відхиляється (`bind_fail{reason=approve_window_closed}`), а сторінка користувача показує «Була спроба входу» з кнопкою «Це не я».
- Події: `approval_window_opened{account, profile, until, by: portal|api:<назва>}`, `approval_window_closed{account, profile, reason: expired|person|not_me}`.
- Різниця, яку пояснює консоль (§33.10): у режимі «після» людина бачить і вирішує кожен вхід; у режимі «наперед» вхід із паролем проходить без окремого рішення, поки вікно відкрите. «Наперед» — для клієнтів, що чекають відповіді лише кілька секунд (вхід адміністратора на обладнання через RADIUS, §37.6).

### 36.6 Захист сесії сторінки користувача
- З цього етапу сесія сторінки користувача підтверджує входи, тож викрадена сесія стала б другим фактором нападника.
- Уся сторінка: cookie сесії замінюється за кожного продовження; попереднє приймається ще 30 секунд і сесію більше не продовжує; його використання після цього завершує сесію — подія високого рівня і сповіщення адміністраторам. Скрипти для цього не потрібні.
- Дії, що діють як другий фактор, — підтвердити чи відхилити вхід, відкрити вікно «наперед» (§36.5), створити окремий пароль застосунку (§31): запит підписує ключ у браузері, і приймається він лише з адреси, з якої людина увійшла (IPv6 — мережа `/64`). Для цих дій потрібен скрипт; решта сторінки, зокрема вхід, працює без скриптів. Скасувати пароль застосунку можна без підпису: це не дає доступу. Крок «Новий пароль» після входу (§22.2) і підключення 2FA у вікні самостійного підключення (§35.4) підпису не потребують, але діють лише з адреси входу.
- Ключ — довірений браузер (§39.2), а коли його немає (2FA не підключено, браузерів понад ліміт, повідомлення про обробку даних не опубліковано чи не прочитано, режим `off`) — тимчасовий ключ сесії, як у консолі (§33.7): він діє лише до кінця цієї сесії й до переліку браузерів не потрапляє. Ця заміна — лише в режимах `off` і `learn`; у режимі `on` дії другого фактора підписує тільки довірений браузер (§39.3).
- Виклик для підпису ядро видає разом зі сторінкою: одноразовий, до 10 хвилин, лише для цієї сесії. Підпис охоплює виклик, назву дії та її предмет (наприклад, застосунок). Прострочений або вже використаний виклик — відмова, і сторінка пропонує спробувати ще раз; підпис, який ключ не створював, завершує сесію з подією високого рівня. Власних запитів скрипт сторінки користувача для цього не надсилає.
- Нове підключення, заміна чи скидання 2FA та вимога змінити пароль завершують сесії акаунта на сторінці користувача й у консолі; сесія, у якій людина сама підключила 2FA, триває.
- Акаунт отримав роль у консолі: сесії сторінки користувача, відкриті до того, завершуються з наступним викликом — для такого акаунта діють суворіші правила входу (§32.1, §35.7).
- Усю сторінку до адреси не прив'язано: на телефоні адреса змінюється з переходом між мережами.
- Перевіряє ядро; вебконтейнер лише передає підпис (заборона 11).

### 36.7 Довірена система
- Довірена система — будь-яка система організації, що через API передає людині запит і повертає її рішення (`approvals:decide`, §36.3; з етапу 42 — `browsers:decide`, §39.4). Insigno від неї не залежить: без неї працюють сторінка користувача й ІТ.
- Як система впізнає людину — ключ токена `identify_by`:
  - `"id"` (дефолт) — стала ознака облікового запису: `objectGUID`, значення `id_attribute` або `entryUUID`; для системи, підключеної до того самого каталогу;
  - `"login"`, `"mail"` — лише явно, з попередженням `aldap check` і консолі: ці значення змінюються й повторюються;
  - `"pairing"` — людина на сторінці користувача отримує одноразовий код («Підключити систему»), вводить його в системі, і система запам'ятовує сталу ознаку; сторінка користувача показує прив'язані системи й дає відв'язати кожну. Код — 8 знаків, діє один раз і 10 хвилин; отримати його можна лише з кодом 2FA, підписом ключа браузера й з адреси входу (§36.6); усі відмови однакові. Прив'язка закінчується зі скиданням 2FA і зі зникненням системи з конфігурації.
- Для `kind = "generic"` без `id_attribute` сталої ознаки немає, тож `id` і `pairing` нікого не впізнають: `aldap check` попереджає.
- Запит до системи містить сталу ознаку й лише ті поля, які названо в налаштуванні токена (`fields`: `login`, `name`, `mail`; дефолт — жодного); рішення приймається, якщо обліковий запис у ньому збігається із запитом.
- `docs/trusted-system.md` (без назв продуктів) — вимоги до такої системи:
  1. рішення людина приймає з пристрою, що має ключ (ключ пристрою з PIN, ключ доступу тощо), а не лише з паролем;
  2. зв'язок людини в системі з обліковим записом задає адміністратор або прив'язка `pairing`, а не сама людина довільно;
  3. людина бачить застосунок, адресу й час і має «Так», «Ні», «Це не я»;
  4. кожен запит вирішується окремо: без «підтвердити всі», без автоматичного «так», без рішення адміністратора системи за людину;
  5. через сторонні сервіси йде лише «є запит», без деталей;
  6. лише HTTPS з перевіркою сертифіката Insigno; токен із найменшими правами, з дозволених адрес, у файлі секрету;
  7. рішення щодо простроченого запиту не надсилається; власний журнал рішень без секретів.
- Документ містить приклад обміну «запит — рішення» і перелік того, що система мусить знати заздалегідь: адресу API й сертифікат, свій токен і назву, спосіб впізнання, види запитів, строк запиту.

---

## 37. RADIUS (етап 43)

### 37.1 Призначення й режими
- Вхід адміністраторів на мережеве обладнання і VPN (PPP) обліковими записами Insigno. Права й профіль PPP — за групами через атрибути відповіді. Блокування в Insigno одразу закриває доступ; входи — у подіях і під тими самими лімітами.
- `vault` і `standalone` — повністю: PAP із паролями Insigno і MS-CHAPv2 з NT-хешем (§26.5).
- `proxy` — лише PAP із перевіркою пароля в каталозі (bind), зокрема з кодом у паролі (§35). MS-CHAPv2 у `proxy` немає: NT-хеш потребує пароля Insigno, а пароль каталогу не зберігається (заборона 9).
- За замовчуванням вимкнено (`[radius] enabled = false`). Без секції нічого не слухає і не змінюється.

### 37.2 Транспорт і клієнти
- RADIUS поверх TLS (RadSec, TCP 2083) — типово: сертифікат сервера, перевірка сертифіката клієнта за CA або відбитком. Спільний секрет RadSec — `radsec` (RFC 6614); клієнта впізнає сертифікат. Сертифікат сервера містить IP-адресу Insigno у SAN: деякі пристрої звіряють сертифікат саме з адресою (§37.6).
- RADIUS поверх UDP — лише явно для клієнта (`transport = "udp"`): попередження `aldap check` і консолі, обов'язковий Message-Authenticator у запиті й відповіді, окремий спільний секрет на клієнта (не коротший 32 байтів), обмеження за адресами. MS-CHAPv2 поверх UDP — окреме попередження: обмін вразливий до офлайн-перебору.
- `[[radius.client]]`: `name`, `allow_cidrs`, `secret[_file]`, `transport`, `profile` — профіль, чия вибірка людей, `auth` і `second_factor` діють для цього клієнта. Пакет від невідомої адреси відкидається без відповіді; подія.
- Ліміти на розмір і кількість пакетів, виявлення повторів, час на з'єднання — сталі в коді, як для вебслухача.
- Повторно надісланий запит (та сама адреса, Identifier і Request Authenticator), поки перший ще чекає підтвердження чи перевірки, не створює нового запиту й не перевіряє пароль удруге: Insigno відповідає один раз, на останню копію.
- Облік (Accounting) у першій версії не підтримується: пакети відкидаються з подією низького рівня.

### 37.3 Методи
- PAP: пароль перевіряється так, як задає профіль, — пароль Insigno (§18.1) або bind у каталозі. Із `second_factor = "totp"` код дописується до пароля (§35.2, §35.3). PAP приймається лише через RadSec або від клієнта з явним UDP. Для VPN документація радить PAP лише в тунелях із власним шифруванням (SSTP, OpenVPN, L2TP/IPsec): у PPTP і L2TP без IPsec шифрування виводиться з обміну MS-CHAP, і з PAP тунель іде без шифрування.
- MS-CHAPv2: перевірка за NT-хешем; лише члени групи `[vault.nt_hash] group`. Код до пароля дописати неможливо, тому другий фактор — підтвердження входу (§36): `second_factor = "approve"`. Профіль із `second_factor = "totp"` запит MS-CHAPv2 відхиляє з причиною.
- CHAP, MS-CHAPv1, EAP — відхиляються. PPTP не підтримується.

### 37.4 Відповідь
- `[[radius.reply]]`: `client`, `group` (DN групи), `attributes` — атрибути відповіді для членів групи (з вкладеними). Діє перший збіг за порядком запису.
- Людина без жодної групи з `[[radius.reply]]` цього клієнта отримує відмову (`radius_reject{reason=no_group}`): доступ без явно заданих прав не видається.
- Словник атрибутів — у коді: стандартні атрибути відповіді й `Mikrotik-Group`; невідомий атрибут — помилка валідації.
- Документація радить задати на пристрої групу за замовчуванням лише для читання (`/user aaa set default-group=read`): пристрій видає її тому, кого сервер пропустив без `Mikrotik-Group` або з групою, якої на пристрої немає.

### 37.5 Захист і події
- Перед перевіркою діють ліміти, negative cache, lockdown, блокування, стан доступу, строк дії пароля й «треба змінити», блокування за неактивність (§34) — ті самі, що для bind.
- Події: `radius_auth{client, account, method, result, reason}`, `radius_reject`, `radius_drop{client_ip, reason}`. Паролі, секрети клієнтів, NT-хеші й відповіді MS-CHAPv2 не потрапляють у події й журнали (`TestNoSecretsInOutput`).
- Fuzz-тести розбору пакета.
- Спільні секрети клієнтів — секрети: у консолі лише заміна, з підтвердженням на сервері (§33.5).
- Назва точки доступу й порт із запиту (`Called-Station-Id`, `NAS-Port`, `NAS-Port-Id`) в історію входів, події й копію даних не потрапляють: зберігається лише клієнт RADIUS і його адреса (§47.8). Клієнт RADIUS — одержувач даних із місцем (§47.5).

### 37.6 Відомості про пристрої MikroTik (пошук 2026-12-20)
Перевірки на пристрої немає: власник її не проводить. Відомості взято з документації виробника; що не підтверджено — у ручному чеклісті першого підключення (`docs/radius.md`).
- Вхід адміністратора (winbox, webfig, ssh, telnet, api) у RouterOS від 6.45 перевіряється лише MS-CHAPv2, без вибору методу. Отже: лише `vault` і `standalone` з NT-хешем (§26.5); код до пароля не дописати; другий фактор — підтвердження входу, на практиці в режимі «наперед» (§36.5).
- VPN (PPP: SSTP, OpenVPN, L2TP, PPTP): метод задає сервер на пристрої (`pap`, `chap`, `mschap1`, `mschap2`).
- Час очікування: `timeout` — 1100 мс за замовчуванням для UDP, `radsec-timeout` — 3300 мс; після нього запит надсилається повторно; найбільше значення — 10 с. Документація Insigno радить задати для служби входу найбільше значення. Скільки повторів робить пристрій — не підтверджено (⁉️, чекліст). Тому режим «після» для входу адміністратора не підходить; `aldap check` попереджає про клієнта RADIUS, чий профіль має `approve_mode = "after"`.
- RadSec: `protocol=radsec`, TCP 2083, спільний секрет — `radsec`; пристрій звіряє сертифікат сервера з IP-адресою. Повідомлення про збої RadSec у деяких версіях 7.x — не офіційні (⁉️, чекліст: перевірити на своїй версії; запасний варіант — UDP з Message-Authenticator).
- Чи показує пристрій людині текст відповіді сервера — не підтверджено (⁉️); Insigno на нього не покладається.
- Джерела — у `docs/DECISIONS.md` (рядок 2026-12-20 «RADIUS method of network equipment», що закриває OPEN).

### 37.7 Реалізація
- Власна, лише потрібне: пакет (RFC 2865), Message-Authenticator (RFC 2869), RadSec (RFC 6614), PAP, MS-CHAPv2 (RFC 2548, RFC 2759) — на стандартній бібліотеці Go і наявних залежностях. Сторонніх залежностей у перевірці паролів немає.
- Сумісність — тестами з незалежним клієнтом `radclient` (лише в тестах, у продукт не входить) і ручним чеклістом першого підключення пристрою (`docs/radius.md`).
- Пакет `internal/radius`; слухач — у ядрі.

### 37.8 Консоль, CLI, документація
- Консоль і CLI: клієнти RADIUS, їхній стан, останні входи; ті самі дії (§29.9). Налаштування `[radius]` — рівень 3 (§33.3).
- Реєстр обробки (§27.7): клієнти RADIUS — одержувачі, як профілі застосунків, з атрибутами відповіді.
- Обмеження, записані в документації:
  - Wi-Fi 802.1X (EAP) — не в першій версії;
  - шлюз RD Gateway через RADIUS приймає лише дзвінок або push, код не ввести;
  - вхід у Windows, RDP, спільні теки, Kerberos і NTLM — робота каталогу (§1.2);
  - налаштування мережі обладнання Insigno не описує й не радить.

---

## 38. Блокування після хибних паролів у межах застосунку (етап 35)

### 38.1 Три лічильники облікового запису
- **У застосунку:** `account.max_failures`, `account.window`, `account.lock_duration` (дефолти `3`, `"10m"`, `"15m"`, як досі) рахують хибні паролі облікового запису в одному застосунку (профілі). Блокування закриває вхід лише в цей застосунок; інші застосунки людини працюють. Однаково для основного пароля, окремого пароля застосунку й пароля каталогу. Сторінка користувача — окремий застосунок зі своїми лічильниками, як досі.
- **Усього:** `account_total.max_failures` (дефолт `10`), `account_total.window` (`"10m"`), `account_total.lock_duration` (`"15m"`) — хибні паролі облікового запису в усіх застосунках разом, сторінку користувача теж. Блокування закриває вхід у всі застосунки й на сторінку користувача. Без цього лічильника нападник мав би `max_failures` спроб на кожен застосунок.
- **У каталозі:** `account_directory.max_failures` (дефолт `4`), `account_directory.window` (`"35m"`), `account_directory.lock_duration` (`"35m"`) — хибні паролі каталогу (профілі `auth = "upstream"`) в усіх застосунках разом і на сторінках, зокрема надіслані, на які каталог не відповів. Каталог скидає свій лічильник лише за певний час після останньої невдачі (часто 30 хвилин), тож невдачі, між якими минуло менше за `window`, рахуються підряд, доки каталог не прийме правильний пароль цього облікового запису. Спроба займає місце в лічильнику ще до надсилання пароля. Блокування закриває вхід у всі профілі `auth = "upstream"` цього облікового запису. Значення має бути меншим за поріг блокування облікового запису в каталозі: `aldap check` попереджає, якщо воно ≥ 5 (попередження, що досі стосувалося `account.max_failures`) або якщо `window` чи `lock_duration` коротші за 30 хвилин. Так Insigno і далі блокує раніше, ніж каталог (G-05).
- Ключ лічильника облікового запису — `AccountKey` (усі форми імені — один обліковий запис), як досі; для лічильника «у застосунку» — ще й ім'я профілю.
- `[profile.<name>.ratelimit]` перевизначає ключі «у застосунку» для свого профілю; `account_total.*` і `account_directory.*` — лише глобальні.

### 38.2 Адреса клієнта
- `ip.max_failures` (новий дефолт `100`), `ip.window` (`"5m"`), `ip.lock_duration` (`"15m"`) рахують **різні облікові записи** (зокрема невідомі імена) з хибним паролем з однієї адреси в одному застосунку. Повторні хибні паролі того самого облікового запису адресу не блокують: їх покривають лічильники 38.1.
- Блокування адреси закриває вхід із неї лише в цей застосунок. Сервер застосунку, що перевіряє паролі через Insigno зі своєї адреси, блокується цілком лише за масового перебору.
- Перевизначення в `[profile.<name>.ratelimit]` — як досі. Ліміти частоти (`ip.bind_rps`, `ip.search_rps`), блокування за приманкою, детектори атак (§10) і `allow_cidrs` не змінюються.
- Документація застосунків (`docs/app-stack.md`): сервер застосунку, що перевіряє паролі через Insigno, — у `ratelimit.allow_cidrs` або з підвищеним `ip.max_failures` у профілі; блокування за справжньою адресою нападника вмикається в самому застосунку.
- Для входів через сторінку користувача й консоль діє окрема, нижча межа (§42.6); хибні паролі технічних логінів застосунків рахуються за адресою (§42.7).

### 38.3 Події, консоль, CLI
- `lock{target: account|ip, scope: app|all|directory, profile?}`, `unlock{…, scope, profile?}`, `bind_blocked{reason: account_locked|ip_locked|…, scope, profile?}`.
- Консоль і CLI: перелік блокувань показує, де діє блокування (застосунок, усі, каталог); зняти можна окремо в застосунку або всі блокування облікового запису (§29.9).
- Сторінка користувача: якщо обліковий запис заблоковано в застосунку, людина бачить, у якому, і час, коли блокування закінчиться, без адрес і кількості спроб.

### 38.4 Сумісність
- Зміна стосується всіх режимів, зокрема `proxy` (рішення власника 2026-12-20, «Lock scope per application»): запити до каталогу за однакових умов ті самі (`TestUpstreamRequestsGolden`), змінюється лише, які входи блокуються.
- Наявні значення `account.max_failures` і `ip.max_failures` у файлах конфігурації приймаються з новим значенням; `aldap check` один раз пояснює зміну й нові ключі; запис у `CHANGELOG.md`.
- `ip.max_failures` тепер рахує різні облікові записи: значення 20 у наявному файлі означає «20 різних облікових записів», а не «20 спроб».

### 38.5 Історія входів для техпідтримки й ІТ-безпеки
- Мета: техпідтримка й ІТ-безпека зручно бачать входи, щоб виявляти зловживання й атаки та запобігати їм.
- Сховище зберігає історію входів: успішні й невдалі входи (LDAP, сторінка користувача, консоль; з етапу RADIUS — і RADIUS), блокування й їх зняття — `privacy.signin_history_days` днів (дефолт `365`, до Stage 38h — `90`; `1`–`365`; `0` — не зберігати; §47.6). Без `[store]` є лише буфер подій у пам'яті (`[events] buffer_size`), і сторінки кажуть про це прямо. Режим `proxy` без `[store]` не змінюється.
- Обсяг історії обмежено. Успішні входи одного облікового запису в один застосунок з однієї адреси за годину — один запис із кількістю й часом останнього; так само відмови лімітів до перевірки пароля (`[ratelimit]`) з однакової причини. 100 імен за годину на причину, застосунок і адресу мають власні записи, відмови решти — один запис без імені. Кожен хибний пароль — окремий запис. За годину додається не більше 5000 записів відмов (з однієї адреси — 1000) і 5000 записів блокувань; решта рахується як втрачені записи журналу (§43.6). Ім'я в записі — до 512 байтів.
- Картка користувача в консолі — розділ «Входи»: час, застосунок, адреса, результат, причина відмови, де діє блокування (§38.3). Доступний усім ролям консолі; роль `viewer` підходить для ІТ-безпеки.
- Сторінка «Події» — відбір за людиною, адресою, застосунком, результатом і періодом; з рядка — «усі входи цієї людини» й «усі входи з цієї адреси».
- CLI й API — ті самі відбори: `aldapctl events --account --address --app --result --since --until`; `GET /v1/events` з тими самими параметрами (§29.9).
- Кожен перегляд входів конкретної людини й кожен відбір за людиною — запис у журналі дій з персональними даними (§27.6), як перегляд картки.
- Вивантаження у файл (CSV) — лише `admin`, зі свіжим кодом 2FA й записом у журналі дій з персональними даними. Для постійного аналізу — приймачі подій (§6).
- Реєстр обробки (§27.7): історія входів, мета — виявлення й запобігання зловживанням і атакам, строк — `privacy.signin_history_days`. Знеособлення облікового запису прибирає його ім'я з історії.
- Запис історії належить обліковому запису за його ключем (§16.1), а не за іменем: логін, переданий іншій людині, не передає їй чужих входів, а знеособлення знаходить і записи з колишнім логіном. Сховище пам'ятає імена, з якими обліковий запис входив (логін, UPN, DN), зокрема колишні: відхилений вхід під колишнім логіном належить тому, хто мав його останнім, а коли логін уже має інша людина — їй. Імена, що діяли до версії 0.105.0 і змінені до оновлення, не відомі: такі записи йдуть зі строком історії. Перелік колишніх імен зникає разом зі знеособленням і коли історія не зберігається. Запис імені, якого немає ні в копіях каталогу, ні серед колишніх, ключа не має: відбір за людиною знаходить його за іменем, копія даних його не містить. Входи аварійного адміністратора консолі не належать жодній людині каталогу, навіть із тим самим логіном. З даних події історія зберігає лише поля з переліку, жодне з яких не називає людину.
- На сторінці користувача списку власних входів немає (рішення власника): входи бачать лише ролі консолі й CLI. Людина отримує свою історію входів лише в копії даних (§27.3; право доступу — GDPR ст. 15, EDPB Guidelines 01/2022 відносять до персональних даних журнали активності; Закон України № 2297-VI ст. 8).

---

## 39. Довірені браузери (етапи 37 і 42)

### 39.1 Мета й назва
- Захист від фішингу: пароль і 2FA, виманені підробленою сторінкою, не відкривають сторінку користувача, консоль адміністратора й `aldap-passwd`. Вхід приймається лише з браузера, який людина додала раніше; режиму «запам'ятати цей браузер» без такого захисту немає.
- Назва в текстах — «Довірені браузери» (en «Trusted browsers»); на сторінці користувача — «Мої браузери»; у налаштуваннях — «Вхід із довірених браузерів».
- Довірений браузер — це ключ ECDSA P-256, який неможливо експортувати (Web Crypto, IndexedDB), створений скриптом сторінки; ядро зберігає відкритий ключ, тип браузера й системи, дату додавання, дні входів і останнє використання. Сховище браузера розділене за адресою сайту, тому сторінка на іншому домені ключа не бачить.
- Ключ належить одній адресі: сторінка користувача й консоль адміністратора мають окремі ключі й окремі списки браузерів.
- Вхід застосунків через LDAP і RADIUS не змінюється: там діють 2FA в паролі (§19.3, §35) і підтвердження входу (§36).

### 39.2 Налаштування й режим «Навчання» (етап 37)
- `[trusted_browsers]`: `portal` і `console` — `"off" | "learn" | "on"`, дефолт `"learn"`; `passwd` — `"off" | "on"`, дефолт `"off"` (`"on"` вимагає `portal = "on"`, інакше помилка валідації). Етап 37 реалізує `"off"` і `"learn"`; значення `"on"` до етапу 42 — помилка валідації. Після «Навчання» нічого не вмикається само: `"on"` задає адміністратор.
- Інші ключі: `max_per_account` (дефолт `5`), `idle` (`"2160h"`), `add_by` (`["self"]`), `promote_days` (`3`), `promote_window` (`"720h"`), `transition` (`"0s"`), `transition_cidrs`, `guest_session` (`"15m"`).
- Ключі секції — рівень 3 консолі й критичні зміни (§33.5): вимкнення захисту послаблює вхід.
- `learn`: під час входу з паролем і 2FA скрипт створює ключ, якщо його ще немає, і ядро записує браузер і день входу. Для людини нічого не змінюється: 2FA питається, як досі. Вхід лише з паролем (2FA не підключено) ключа не створює і в лік не йде.
- Дні входів зберігаються за останні 30 днів. Ключі секції, які нічого не роблять до етапу 42 (`passwd`, `add_by`, `promote_days`, `promote_window`, `transition`, `transition_cidrs`, `guest_session`), з'являються разом із ним; до того вони — невідомі ключі, тобто помилка.
- У `learn` запис понад `max_per_account` не створюється, доки не звільниться місце; браузер без входів довше `idle` видаляється разом із ключем.
- Ключ для дій другого фактора на сторінці користувача (§36.6) у режимах `learn` і `on` — цей самий ключ; у `off`, а в `learn` — і тоді, коли довіреного браузера немає, — тимчасовий ключ сесії (§36.6). У `on` такої заміни немає.
- Інформування — до створення ключа (§39.10).
- Стан «Навчання» в консолі (етап 42): скільки людей мають записаний браузер і скільки ні, з причиною для кожної групи; усі умови запису — в одному місці: опубліковане повідомлення про обробку, 2FA, скрипти в браузері, кілька різних днів входу.

### 39.3 Вхід, коли захист увімкнено (етап 42)

| Де | `"on"` | `"off"`, `"learn"` |
|---|---|---|
| Сторінка користувача | пароль і підпис довіреного браузера, без 2FA | пароль і 2FA, якщо підключено |
| Консоль адміністратора | пароль, 2FA і підпис довіреного браузера | пароль і 2FA |
| `aldap-passwd` (`passwd = "on"`) | чинний пароль і підтвердження на сторінці користувача (§39.6), без 2FA | чинний пароль і 2FA (§30.2) |
| Застосунки (LDAP, RADIUS) | без змін | без змін |

- Підпис — над одноразовим викликом ядра (до 60 секунд), що називає дію й обліковий запис; перевіряє ядро (заборона 11).
- Вхід із браузера без довіреного ключа не дає сесії: після пароля й 2FA сторінка пропонує додати браузер (§39.4) або увійти як із чужого комп'ютера (§39.7).
- Вхід потребує JavaScript; без нього сторінка входу пояснює вимогу. Решта сторінки користувача працює без скриптів, як досі.
- 2FA лишається потрібною людині для додавання браузерів, застосунків і консолі.

### 39.4 Додавання браузера (етап 42)
- Перший браузер: посилання від ІТ із призначенням «додати браузер» (механізм §18.5; консоль і CLI, оператор або адміністратор) або перехідне вікно (§39.9). Після ввімкнення — браузери з «Навчання» (§39.9).
- Новий браузер, коли є доданий (`add_by` містить `"self"`):
  1. на новому браузері людина входить паролем і 2FA; обліковий запис без 2FA запиту не створює — лише посилання від ІТ;
  2. новий браузер показує код із трьох цифр і QR-код; запит діє 5 хвилин; на обліковий запис — не більше трьох запитів, що чекають, і їхні коди не повторюються;
  3. на вже доданому браузері людина відкриває «Мої браузери» → «Додати браузер», вводить код (або сканує QR телефоном), бачить тип браузера, адресу й час і натискає «Так» або «Це не я»; підтвердження підписує ключ доданого браузера;
  4. три хибні введення коду скасовують запит; «Це не я» скасовує запит, піднімає подію високого рівня і сповіщає адміністраторів.
- Запрошення з доданого браузера на новий (зручно, коли новий — телефон): QR-код або код щонайменше з восьми знаків, одноразовий, на 5 хвилин; новий браузер відкриває його, людина вводить пароль і 2FA.
- Довірена система (`add_by` містить `"api:<назва>"`): право `browsers:decide`, ті самі умови, що для `approvals:decide` (§36.3, §36.7). Право `admin` та IPC-сокет запитів не підтверджують; ІТ додає браузер лише посиланням.
- `add_by = []` — лише посилання від ІТ.
- Адміністратор, що втратив усі браузери консолі: `aldapctl admin browser-link <account>` — лише через IPC-сокет. Аварійний адміністратор довірених браузерів не потребує.

### 39.5 Ліміт, простій, блокування, видалення (етап 42)
- Не більше `max_per_account` браузерів на обліковий запис у кожному місці. Запит на браузер понад ліміт відхиляється з поясненням звернутися до техпідтримки; місця людина сама не звільняє.
- Браузер без входів довше `idle` видаляється сам; подія; «Мої браузери» показують, що його прибрано.
- «Мої браузери»: список (тип, дата додавання, останній вхід, стан) і кнопка «Це не я / Втрачено» біля кожного: браузер одразу блокується (вхід із нього не приймається), подія високого рівня, сповіщення адміністраторам. Видалити чи розблокувати браузер людина не може.
- Друга дія біля браузера — «Більше не користуюся» (рішення власника 2026-12-27): браузер блокується так само, але без тривоги й сповіщення; подія `browser_blocked{by: person, reason: retired}` рівня low. Розблокувати чи видалити його людина не може, як і після «Це не я / Втрачено».
- Розблокувати й видалити браузер може лише оператор або адміністратор у консолі та CLI (для облікового запису з роллю в консолі — лише `admin`); подія.

### 39.6 `aldap-passwd` (етап 42; з `aldap-passwd`, §30)
- Власного списку браузерів `aldap-passwd` не має: його адреса інша, і ключ сторінки користувача йому недоступний.
- `passwd = "on"`: після чинного пароля `aldap-passwd` переводить людину на сторінку користувача; довірений браузер підписує виклик «зміна пароля каталогу для цього облікового запису», людина натискає «Так»; сторінка користувача повертає її на адресу `aldap-passwd`, задану в конфігурації (адреса з запиту не береться); `aldap-passwd` звіряє підтвердження в ядрі: одноразове, до 5 хвилин.
- Підтвердження потрібне щоразу. Без розгорнутої сторінки користувача `passwd = "on"` — помилка валідації.

### 39.7 Чужий чи тимчасовий комп'ютер (етап 42)
- Такий браузер довіреним не стає. Після пароля сторінка входу показує код із трьох цифр і QR-код; людина підтверджує з довіреного браузера, як у §39.4.
- Сесія гостя: не довша `guest_session`, прив'язана до адреси, без дій другого фактора (§36.6), без зміни пароля, 2FA й браузерів. Подія `guest_session`.

### 39.8 Копія профілю браузера (етап 42)
- На кожному вході ядро видає браузеру нове контрольне значення, яке зберігається поруч із ключем. Той самий ключ зі старим значенням або з іншого типу системи означає, що ключем користуються дві копії профілю.
- Подія високого рівня `browser_copy_suspected`, сповіщення адміністраторам, попередження людині в «Моїх браузерах». Автоматичного блокування немає: копію видно лише тоді, коли користуються обома.

### 39.9 Увімкнення посеред роботи (етап 42)
- Коли `portal` чи `console` переходить у `"on"`, кандидатами стають браузери з входами з паролем і 2FA принаймні у `promote_days` різних днів за останні `promote_window`, без «Це не я» й без блокувань.
- Кандидат стає довіреним під час першого входу після ввімкнення: пароль, 2FA й підтвердження «Цей браузер довірений: далі вхід без 2FA» — «Гаразд» або «Це не мій браузер» (блокує його, §39.5). Так людина прямо погоджується на постійний ключ.
- Перехідне вікно — для тих, кого «Навчання» не охопило: протягом `transition` після ввімкнення вхід із паролем і 2FA з мереж `transition_cidrs` (обов'язкові, непорожні, без `0.0.0.0/0` і `::/0`) робить браузер довіреним. Дефолт `"0s"` — вікна немає. Поки вікно відкрите, `aldap check` і «Огляд» попереджають; кожне додавання — подія і сповіщення.
- Решта — посилання від ІТ.
- Перед увімкненням консоль показує, скільки людей має кандидатів і скільки не має жодного.

### 39.10 Персональні дані й право
- Підстава — законний інтерес володільця (ст. 11 ч. 1 п. 6 Закону), не згода; мета — захист входу.
- Повідомлення про обробку даних (§27.2) отримує сталий автоматичний рядок, однаковий за будь-якого значення налаштувань: «Для захисту входу Insigno може зберігати у вашому браузері ключ і пам'ятати, з яких браузерів і коли ви входите. Невживаний браузер забувається через 90 днів» (строк — з `idle`). Перемикання режимів не робить повідомлення застарілим.
- Сторінка користувача в усіх режимах (повідомлення є й у `proxy`: §27.1, §35.5): ключ стає довіреним браузером лише після того, як людина ознайомилась із версією повідомлення, що містить цей рядок зі строком, не коротшим за чинний; доки такої версії не опубліковано — пункт сторінки «Відповідність» (§27.8). Ознайомлення під час входу діє з наступного входу.
- На сторінці входу консолі в усіх режимах — рядок під формою входу з тим самим змістом; текст для власного повідомлення організації — у `docs/legal.md`.
- Де розділ персональних даних не працює (§27.1), браузери не записуються.
- Реєстр обробки (§27.7): ключі браузерів, тип браузера й системи, дні входів; строк — `idle` після останнього входу. Копія даних (§27.3) містить список браузерів. Знеособлення облікового запису видаляє їх.
- Право ЄС (ст. 5(3) Директиви 2002/58/EC, WP29 Opinion 04/2012): «Навчання» — захисний запис з обмеженим строком для виявлення зловживань автентифікацією, без згоди; постійний ключ автентифікації в `"on"` людина приймає власною дією — додаванням браузера або підтвердженням §39.9. `docs/legal.md` отримує ці рядки з позначкою ⁉️ там, де офіційний текст не прочитано, і звірену редакцію Закону № 2297-VI.

### 39.11 Події, клієнти, межі
- Події: `browser_learned`, `browser_trusted{by: promotion|link|self|invite|transition|api:<назва>}`, `browser_add_requested`, `browser_add_decided{decision: approved|denied|not_me|expired|cancelled}`, `browser_blocked{by: person|operator}`, `browser_unblocked`, `browser_removed{reason: idle|operator}`, `browser_copy_suspected`, `guest_session`; усі з обліковим записом і місцем (`portal`, `console`), без ключів.
- Консоль і CLI: браузери людини на картці користувача, посилання «додати браузер», блокування, розблокування, видалення — ті самі дії (§29.9).
- Межі, записані в `docs/THREAT_MODEL.md`: ключ лежить у профілі браузера, тому шкідлива програма на комп'ютері копіює його разом із профілем, а якщо пароль збережено в тому самому браузері — обидва фактори (§39.8 лише робить це помітним); розширення браузера з доступом до сторінки може попросити ключ підписати. Від цього захищають ключі в чипі пристрою — можливий майбутній модуль (§28).

---

## 40. Вигляд і тексти сторінки користувача (етап 37f)

### 40.1 Межі налаштувань
- Вигляд тримає код, адміністратор обирає з готового, вільним лишається лише текст. Це правило діє й для майбутніх налаштувань вигляду.
- **Стале, без налаштувань:** назва Insigno, знак, напис та іконки вкладки (§41), розташування, шнурок на вході, шрифти, розміри й форма в межах кожного стилю, самі кольори, градієнти, прозорість і розмиття, решта текстів. Власних кольорів, зображень, CSS, HTML і скриптів немає.
- **Вибір зі списку:** стиль, колір, фон (§40.3), назва пароля каталогу (§40.4), підказка під іменем користувача (§40.5).
- **Вільний текст:** `org_name`, `subtitle`, `support_contacts`, `username_hint_text`. Лише звичайний текст: розмітка показується як текст, посилань немає.
- Кожне налаштування має дефолт: сторінка готова, коли не задано жодного.
- Вигляд консолі адміністратора не змінюється. У ній змінюються лише підказки на вході, назви паролів (§21.2, §40.4), назва сторінки користувача (вона скрізь «сторінка користувача», а не «сторінка паролів») і назва самої консолі з її знаком та написом (§41.2).

### 40.2 Вигляд
- Стилі, розміри, кольори й фони — `docs/portal-look.md`. Макети `docs/ui/mockups/{en,uk}/portal-*` приводяться в етапі 37f до стилю `plain`; окремих макетів для `glass` немає.
- Розмітка, порядок елементів, тексти й скрипти в обох стилях ті самі: стиль — це лише правила таблиці стилів під атрибутом сторінки. Тому стиль можна додати чи прибрати, не змінюючи сторінок.
- Вхід, обидва його кроки (пароль і код 2FA): назва організації посередині, картка висить на шнурку, як бейдж, і починається написом «Insigno» з підписом під ним; напис і підпис стоять посередині картки в обох стилях. На решті сторінок напис і назва організації ліворуч, шнурка немає. Що саме стоїть у шапці й у картці — §41.2. Меню мови й теми завжди праворуч. Довга назва переноситься й не заходить під меню.
- Шнурок — прикраса: прихований від програм читання з екрана, без тексту.
- Порядок полів, логіка й робота без скриптів (§20.3) не змінюються. Нових скриптів і шрифтів немає; зображення — лише знак, напис та іконки вкладки (§41.3, §41.4).
- Правила стилів діють лише під класом сторінки користувача: таблиця стилів спільна з консоллю.
- За `forced-colors` фон і шнурок не малюються, кнопки й поля мають видиму межу.
- Посилання поза карткою має колір тексту довкола й підкреслення: колір акценту на кольоровому тлі не завжди читається.
- У `glass` назва поля стоїть у самому полі, а підказка — під ним; в обох стилях назва лишається `label`, підказка пов'язана з полем, і назву видно й тоді, коли поле заповнене. Поле у фокусі прокручується у видиму частину разом із підказкою.
- У `glass` картка стає суцільною, коли браузер не вміє розмивати тло або людина в системі попросила менше прозорості чи більше контрасту; у режимі більшого контрасту поля й кнопки мають ще й видиму межу. Сторінка лишається цілою і без розмиття.

### 40.3 Стиль, колір і фон
- `[web.portal] style` — `plain` (дефолт, «Звичайний») або `glass` («Скло»: картки з матового скла на тлі обраного кольору).
- `[web.portal] color` — 13 значень: `blue` (дефолт), `pine`, `grass`, `graphite`, `ocean`, `violet`, `plum`, `copper`, `amber`, `olive`, `night`, `azure`, `coffee`.
- `[web.portal] background` — 9 значень: `soft` (дефолт), `dawn`, `halo`, `aurora`, `sunset`, `diagonal`, `pearl`, `deep`, `flat`.
- Колір діє в обох стилях. Фон діє лише в `plain`: у `glass` кожен колір має одне своє тло. Обраний фон зберігається й знову діє після повернення до `plain`; консоль біля нього каже «Діє лише зі стилем «Звичайний»», помилки чи попередження `aldap check` немає.
- Стиль, колір і фон обираються окремо, будь-яке поєднання дозволене. Кожне має значення для світлої й темної тем; тему обирає людина (§20.5).
- Значення ставить сервер атрибутами сторінки з закритого списку. Інше значення — помилка `aldap check`.
- Контраст — `docs/portal-look.md`: тест рахує його для кожної пари кольору й фону і для кожного кольору в `glass` (з прозорістю, у найгіршому місці), в обох темах, за самою таблицею стилів. Значення, що не проходить, змінюють; межу не послаблюють.
- Консоль показує поруч із назвою зразок стилю, кольору й фону.

### 40.4 Назви паролів і підказка під паролем
- Назва пароля підказує людині, де вона його вже вводить. Кожен пароль має одну назву на всіх сторінках користувача і в консолі:

| Пароль | Людині | В консолі |
|---|---|---|
| пароль каталогу | назва за `directory_password_name` | та сама |
| пароль, який зберігає Insigno | пароль Insigno / Insigno password | та сама |
| окремий пароль застосунку (§31) | «пароль для «Пошта»», у списку — пароль застосунку / application password | пароль застосунку / application password |
| пароль консолі (§32.2) | пароль консолі адміністратора / admin console password | та сама |

- Пароль, який зберігає Insigno, скрізь зветься «пароль Insigno» — у `vault` і в `standalone`, на сторінці користувача, в консолі й у документах. Слово Insigno стоїть над полями входу й у шапці, тож назва каже, від чого пароль; на вході підказка ще й пояснює, звідки він. Назва не відмінюється: «пароля Insigno», «паролем Insigno».
- Кожне речення, що описувало цей пароль словами («створений тут», «яким ви входите сюди», «пароль сторінки користувача»), називає його «пароль Insigno». Виняток — поля підтвердження після входу (нижче): там людина могла ввійти й паролем каталогу.
- Слів «основний», «власний», «кабінет», «акаунт» у текстах людини немає.
- `[web.portal] directory_password_name` — назва пароля каталогу:

| Значення | uk | en |
|---|---|---|
| `work` (дефолт) | робочий пароль | work password |
| `computer` | пароль від комп'ютера | computer password |
| `mail` | пароль від робочої пошти | work email password |
| `computer_mail` | пароль від комп'ютера або робочої пошти | computer or work email password |
| `remote_desktop` | пароль від віддаленого робочого стола | remote desktop password |
| `vpn` | пароль від VPN | VPN password |
| `wifi` | пароль від робочого Wi-Fi | work Wi-Fi password |

- Дефолт один для всіх каталогів: лише адміністратор знає, де люди вводять цей пароль. Назв продуктів і свого тексту немає: назва стоїть у багатьох реченнях двома мовами й у різних відмінках. У `standalone` пароля іншого каталогу немає, ключ не діє, і значення, відмінне від дефолту, дає попередження `aldap check`. Консоль називає поле «Як називати пароль каталогу».
- Підказку під паролем на вході обирає Insigno за своїм станом; налаштування для неї немає, бо який пароль діє, знає лише він:

| Коли | uk | en |
|---|---|---|
| `vault`, сторінка приймає лише пароль Insigno | Пароль Insigno, який ви створили тут. Робочий пароль не підійде. | The Insigno password you created here. Your work password does not work. |
| `vault`, перехідний період (§18.2), або сторінка приймає й пароль каталогу з кодом 2FA (§35.4, §35.7) | Уже маєте пароль Insigno? Введіть його. Ще ні? Введіть робочий пароль. | Already have an Insigno password? Enter it. Not yet? Enter your work password. |
| `proxy` (§35.5) | Ваш робочий пароль. | Your work password. |
| `standalone` | Пароль Insigno: пароль вашого робочого облікового запису. | Your Insigno password: the password of your work account. |

- У таблиці — дефолт `work`; за іншим значенням на місці «робочий пароль» стоїть його назва.
- За `password = "directory"` перехідного періоду на сторінці немає (§35.7).
- Окремої плашки про перехідний період над формою немає: усе каже підказка. Людина, що ввійшла з паролем каталогу й має створити новий, читає на сторінці нового пароля, де діятиме новий і де більше не діятиме старий.
- Поля, де людина вже ввійшла, зберігають підказку «Пароль, з яким ви увійшли на цю сторінку».
- Під кожним застосунком стоїть, який ще пароль він приймає від цієї людини зараз, так само, як це вирішує вхід у застосунок (§18.2, §31.3, §35.7):

| Коли застосунок приймає | uk | en |
|---|---|---|
| і пароль Insigno, і він є | Цей застосунок приймає й ваш пароль Insigno. | This application also takes your Insigno password. |
| і пароль Insigno, а його немає | Цей застосунок приймає й пароль Insigno. У вас його ще немає. | This application also takes an Insigno password. You do not have one yet. |
| і пароль каталогу до дати | До 20 січня цей застосунок приймає й ваш робочий пароль. | Until 20 January this application also takes your work password. |
| лише власний пароль застосунку | Цей застосунок приймає лише цей пароль. | This application takes only this password. |

- Відкликання пароля застосунку так само каже, який пароль діятиме після нього.
- Тексти однакові для наявного й ненаявного акаунта: підказка залежить від налаштувань, а не від імені (§22.2).

### 40.5 Підказка під іменем користувача
- Сторінка до входу видна всім, зокрема програмам, що підбирають імена. Тому типові підказки не показують, який вигляд має ім'я, і прикладу імені немає ні на сторінці користувача, ні на вході в консоль.
- `[web.portal] username_hint`:

| Значення | uk | en |
|---|---|---|
| `computer` | Те саме, що й для робочого комп'ютера | The same one as for your work computer |
| `support` | Ім'я, яке вам дала ІТ-підтримка | The name IT support gave you |
| `apps` | Те саме, що й в інших робочих застосунках | The same one as in your other work applications |
| `none` | підказки немає | no hint |
| `custom` | `username_hint_text.uk` | `username_hint_text.en` |

- Дефолт: `computer`, коли всі каталоги мають `kind = "ad"`, інакше `support`.
- `username_hint_text = { uk = "…", en = "…" }` — лише з `custom` і тоді обов'язково обома мовами: один рядок, до 128 символів. Текст без `custom` або `custom` без тексту — помилка `aldap check`.
- Біля поля свого тексту консоль завжди попереджає: «Цей текст бачать усі ще до входу, зокрема програми, що підбирають імена. Краще не показувати, який вигляд має ім'я користувача».
- Під час збереження ядро порівнює слова тексту з іменами входу, UPN і поштою акаунтів копії каталогу. Збіг показується адміністраторові, і зміна застосовується лише після підтвердження саме цих імен; так само в CLI, де питання ставиться в терміналі навіть із `--yes`. Заборони немає: ім'я службового запису може збігатися зі звичайним словом. Для тексту з файлу — попередження на «Огляді» без самого імені. Знайдене ім'я не потрапляє в журнали, події й сповіщення. Без копії каталогу перевірки немає, лишається попередження.
- Та сама підказка — на вході й на кожній сторінці до входу, де людина вводить ім'я.
- Нові люди отримують посилання, що саме підставляє ім'я (§31.10); підказка в ньому не потрібна.

### 40.6 Налаштування й узгодженість
- Ключі `[web.portal]`: `style = "plain"`, `color = "blue"`, `background = "soft"`, `directory_password_name`, `username_hint`, `username_hint_text`, `install = false` (§41.5). Діють у кожному режимі, де є сторінка користувача (`vault`, `standalone`, `proxy` за §35.5), крім винятку §40.4.
- Група дозволів `portal` (§32.11), рівень 2 (§33.3), не критичні (§33.5). У `proxy` група є, коли цей режим має сторінку користувача (§35.5): консоль і CLI змінюють усі її налаштування, крім вибору пароля сторінки (§35.7), якого поза `vault` немає. Консоль і CLI вміють те саме (§29.9); зміна діє без перезапуску.
- Події й журнал дій — як для решти налаштувань групи `portal`.

---

## 41. Назва Insigno, знак і встановлення сторінки користувача (етап 37g)

### 41.1 Назва
- Для людей продукт зветься **Insigno**, консоль адміністратора — **Insigno ALDAP**. Назва однакова обома мовами, не перекладається й не відмінюється. Своєї назви організація не задає: налаштування для цього немає.
- Insigno стоїть у текстах сторінки користувача й консолі, у повідомленні про обробку даних і реєстрі обробки, у сповіщеннях, у повідомленнях командного рядка й журналів, у чинних документах.
- «Insigno ALDAP» — лише назва консолі: її сторінка входу, шапка й нижній рядок. У реченнях консолі продукт зветься Insigno.
- Не змінюється все, що читають програми або набирає адміністратор: назви команд і файлів (`aldap`, `aldapctl`, `aldap-web`, `aldap-keyholder`, `aldap-passwd`), контейнерів і образів, ключі та змінні налаштувань (`ALDAP_*`, `KH_*`), імена заголовків (`X-ALDAP-Signature`, `ALDAP-Events-Source`), назви й поля подій, метрики, відповіді LDAP, шлях модуля, репозиторій, ім'я служби в системі. Показна назва служби — Insigno.
- Сповіщення: у темі й тексті на місці `ALDAP` стоїть «Insigno». За старою темою могли налаштувати правила пошти, тому зміну названо в `CHANGELOG.md`.
- Запис у застосунку-автентифікаторі для нових підключень має назву «Insigno». Підключені раніше записи мають стару назву й діють далі; тексти не посилаються на назву запису.
- Версію до входу не показує жодна сторінка (§32.6): назва на сторінці входу її не розкриває.
- Не змінюються документи, що є історією: попередні версії в `CHANGELOG.md`, `docs/DECISIONS.md`, `docs/STATE.md`, `docs/AUDIT.md`, `docs/TRACEABILITY.md`, виконані етапи `TASKS.md`.

### 41.2 Де стоять назва і знак

| Місце | Що стоїть |
|---|---|
| сторінка користувача, обидва кроки входу | у шапці посередині — назва організації; картка починається написом «Insigno», під ним підпис (`subtitle`, §32.7), обидва посередині картки; знака немає |
| сторінка користувача, решта сторінок до входу | у шапці ліворуч напис «Insigno», під ним назва організації; знака немає |
| сторінка користувача після входу | у шапці ліворуч знак, поруч напис «Insigno», під написом назва організації |
| консоль, сторінка входу | напис «Insigno ALDAP» у два рядки; поруч «Адміністрування»; знака немає |
| консоль після входу | у шапці знак і той самий напис у два рядки; у нижньому рядку звичайним текстом «Insigno ALDAP» і версія |
| вкладка браузера | іконка (§41.4) |

- До входу знака немає на жодній сторінці — ні сторінки користувача, ні консолі.
- Підпис (`subtitle`) стоїть лише на кроках входу. Без `org_name` рядка з назвою організації немає, решта стоїть так само.
- На кроках входу напис — заголовок сторінки (`h1`). Назва вкладки (`title`) кожної сторінки лишається такою, як є.
- Довга назва організації переноситься й не заходить під меню (§40.2). Посилання й меню шапки не змінюються.
- У звичайному тексті назва пишеться «Insigno» шрифтом тексту; напис стоїть лише в місцях цієї таблиці.

### 41.3 Знак і напис
- Малюнки, розміри й кольори — `docs/brand.md`. Знак — людина у дверях: голова й плечі в арці, водночас літера «i».
- Напис — контури слова, вбудовані в сторінку як SVG з доступною назвою («Insigno», у консолі «Insigno ALDAP»). Файла шрифту в продукті немає; зовнішніх зображень і шрифтів сторінка не завантажує.
- Знак у шапці — прикраса: прихований від програм читання з екрана.
- На сторінці користувача знак має кольори головної кнопки, тож іде за стилем, кольором і темою (§40.3). У консолі плитка має колір тексту, фігура — колір поверхні, в обох темах.
- Вбудованих стилів немає: кольори й розміри задає таблиця стилів (заборона 12, §20.6). За `forced-colors` напис і знак лишаються видимими.
- Малюнок один для обох стилів сторінки користувача; розмітка шапки в `plain` і `glass` та сама (§40.2).

### 41.4 Іконки вкладки
- Файли й розміри — `docs/brand.md`: SVG, PNG для браузерів без SVG-іконок, 180 px для головного екрана телефона. Порожня іконка (`data:,`) прибирається.
- Іконка сторінки користувача завжди синя (`#2457d6`, фігура біла), консолі — чорна (`#1d1d1f`, фігура біла). Вони не йдуть за `color`, стилем і темою: людина впізнає вкладку за сталою іконкою.
- Файли віддає вебконтейнер зі своїх вбудованих ресурсів, без входу, так само, як таблицю стилів. Іншого джерела зображень, ніж `'self'`, політика не отримує.

### 41.5 Встановлення сторінки користувача як застосунку
- `[web.portal] install = false` (дефолт: нова можливість сама не вмикається). Вимкнено — сторінка не має опису застосунку й нічого не пропонує.
- Увімкнено:
  - сторінки користувача посилаються на опис застосунку: назва й коротка назва «Insigno», початкова адреса й межі — адреса сторінки користувача, вигляд — окреме вікно (`standalone`), тло `#ffffff`, іконки 192 і 512 px та `maskable` 512 px (`docs/brand.md`); кольору смуги опис не задає;
  - опис віддає вебконтейнер без входу; у ньому немає назви організації чи інших даних налаштувань;
  - після входу сторінка облікового запису має рядок «Встановити Insigno на цей пристрій» / "Install Insigno on this device" з текстом «Сторінка відкриватиметься з власної іконки, в окремому вікні. Входити треба так само, як зараз.» / "The page opens from its own icon, in a window of its own. You sign in the same way as now."
- Рядок прихований, доки скрипт не побачить, що встановлення можливе:
  - браузер повідомив, що готовий встановити, — у рядку кнопка «Встановити» / "Install", яка відкриває запит самого браузера;
  - iPhone чи iPad — у рядку замість кнопки текст «Натисніть «Поділитися», потім «На початковий екран».» / "Tap Share, then Add to Home Screen."; український текст звіряється з назвами в самій системі (ручний чекліст `docs/web.md`);
  - сторінку вже відкрито як застосунок, або браузер встановлення не вміє, — рядка немає.
- Без скриптів рядка немає; решта сторінки працює, як раніше (§20.3). Рядок стоїть на сторінці облікового запису; спливних вікон і банерів немає, до входу сторінка нічого не пропонує.
- Фонової програми браузера (service worker) немає: сторінка не працює без мережі, нічого не зберігає поза звичайною пам'яттю браузера й не надсилає сповіщень, коли закрита. `Cache-Control: no-store` для сторінок лишається.
- Вхід, сеанси, 2FA й довірені браузери (§39) у встановленому застосунку ті самі. Якщо система дає йому окрему пам'ять браузера, це окремий вхід і окремий браузер; Insigno на спільну пам'ять не покладається.
- Консоль адміністратора не встановлюється: опису застосунку вона не має ніколи.
- До політики додається лише `manifest-src 'self'` і лише з `install = true` (§20.3).
- Налаштування — у групі дозволів `portal` (§32.11), рівень 2 (§33.3), не критичне (§33.5); консоль і CLI вміють те саме (§29.9); зміна діє без перезапуску. У консолі: «Пропонувати встановлення як застосунку» / "Offer installing as an application", пояснення «Після входу сторінка користувача пропонує встановити її на телефон чи комп'ютер. Вона відкриватиметься з власної іконки в окремому вікні; вхід і захист не змінюються.» / "After sign-in the user page offers to install it on a phone or a computer. It opens from its own icon in a window of its own; sign-in and protection do not change."

### 41.6 Узгодженість
- Тест шукає слово `ALDAP` у каталогах перекладів, текстах повідомлення про обробку даних, шаблонах сповіщень і в чинних документах (`README.md`, `SPEC.md`, `TESTING.md`, `docs/*.md`, крім історії з §41.1). Дозволено лише: «Insigno ALDAP»; текст у зворотних лапках (код, команди, ключі); імена з §41.1, що не змінюються.
- Каталоги `en` і `uk` мають однакову назву; ключа з іншою назвою продукту немає.
- Макети `docs/ui/mockups/{en,uk}` оновлюються разом зі сторінками: назва, напис, знак, назва пароля (§20.5).

---

## 42. Рішення за аудитом перед версією 1.0 (етап 38b)

Рішення власника від 2026-12-23 за підсумками аудиту (§24.8) і від 2026-12-24 на питання, які лишив етап виправлень (§42.13–§42.16). Що з цього змінює інші розділи, названо в них посиланням сюди.

### 42.1 Що бачать ролі консолі
- Ролі нижче `admin` (`viewer`, `operator`) бачать лише те, що стосується людей:
  - перелік і картки користувачів, їхні входи й відмови (§38.5);
  - блокування людей і адрес; запити підтвердження входу (§36);
  - строки паролів (§31.9) і неактивність (§34);
  - у картці людини — до яких застосунків вона має доступ (лише назви застосунків);
  - у `standalone` — люди, групи, підрозділи, поля й історія змін запису (§25.8, §42.11);
  - тривоги (§42.2).
- Від `operator`: слабкі місця людей — не підключено 2FA, пароль є у списку зламаних. Роль `viewer` їх не бачить: у подіях і списках входів відмова через код чи 2FA має для неї одну нейтральну причину, а не порожню.
- Людина з роллю в консолі: стан її 2FA й паролів бачить лише `admin` (§43.11). Для нижчих ролей його немає в картці, переліку, фільтрах, строках паролів, лічильниках і подіях; картка каже, що дані бачить адміністратор.
- Лише `admin` бачить усе про сервер: події сервера й налаштувань і сирі дані будь-якої події; сторінки застосунків (налаштування, технічні логіни, мережі); адміністраторів і стан їхнього 2FA; налаштування; індикатори й подробиці атак; стан списків зламаних паролів; утриманий знімок каталогу; джерело і стан імпорту; журнал значень (§42.3); сторінки §27.
- Події: кожен тип події має в коді позначку «про людину» або «про сервер», одним списком; тест перевіряє, що позначку має кожен тип. Ролі нижче `admin` бачать лише події про людей, готовим рядком, без сирих даних.
- Сторінки, якої роль не бачить, немає в меню, а виклик відповідає `403`. Відповіді для ролей нижче `admin` складає один фільтр у ядрі: поле, якого немає в переліку дозволених для ролі, у відповідь не потрапляє. Тест перебирає кожен виклик кожною роллю.
- «Огляд» для ролей нижче `admin` — лічильники про людей і тривоги.
- Дії ролей (§21.1) не змінюються. Кнопка дії оператора, що стояла на сторінці, якої він більше не бачить (синхронізація застосунку з каталогом), переноситься на сторінку користувачів. Рівні 2 і 3 (§33.3) діють, як раніше.
- Токени API (`[[api.token]]`) ролей не мають: токен відкриває те, що називають його права, а видає його адміністратор у налаштуваннях сервера. Людині з роллю нижче `admin` токен не дають (`docs/api.md`); вона працює в консолі.

### 42.2 Тривоги
- Тривога — поточний стан, за якого сервер не може нормально працювати або його атакують. Це не журнал: тривога є, доки є причина, і зникає сама. Історії тривог для ролей нижче `admin` немає.
- Перелік — у коді, одним списком; нова причина додається туди. Початковий перелік:
  - каталог недоступний;
  - сховище замкнене;
  - остання резервна копія за розкладом не вдалася;
  - увімкнено режим захисту;
  - сервер атакують (є чинна атака за §10);
  - знімок каталогу утримано;
  - закінчується місце на диску;
  - печатку журналу не записано або перевірка журналу знайшла розбіжність (§42.4) — лише для `admin`;
  - перелік видалених і заблокованих людей не записується, пошкоджений або його не стало (§42.12) — лише для `admin`;
  - перевірку паролів за списком зламаних увімкнено, а списку ще немає (§31.8) — лише для `admin`;
  - хибні паролі технічного логіна зі знайомої адреси його застосунку (§43.7) — лише для `admin`;
  - вебконтейнер передає адресу проксі замість адрес людей (§43.7.1) — лише для `admin`;
  - записи акаунтів без власника (§16.1) — лише для `admin`: колишній ключ підходив кільком людям; після зміни `id_attribute` невідомо, чиї блокування за неактивність; у каталозі немає запису з DN, за яким заблоковано людину; люди з двох каталогів мають той самий ключ;
  - назви у власному каталозі (`standalone`) — лише для `admin`: групи ролі з `[web.admin]` у каталозі немає; назви чи адреси пошти мають літери, які LDAP читає як інші (§25.2);
  - строк запиту щодо персональних даних без відповіді (§27.4) чи 72 години відкритого порушення даних (§27.10) спливають або вже спливли: від миті нагадування до закриття запиту чи порушення — лише для `admin`.
- Ролі нижче `admin` бачать назву тривоги простими словами, відколи вона триває, і рядок «Повідомте адміністратора». Без адрес, імен серверів і застосунків, ключів і значень налаштувань, чисел.
- `admin` бачить ті самі тривоги з подробицями й посиланням на сторінку, де причину усувають.
- Місце — «Огляд» і позначка в меню; вигляд — за наявним дизайном консолі. `aldapctl status` показує ті самі тривоги.
- Місце на диску: ядро перевіряє вільне місце на томах сховища, резервних копій (`store.backup.dir`), файлів подій (`events.file.path`) і печаток (`privacy.seal_dir`). `server.disk_free_warn_percent` (дефолт `10`, 1–50): нижче — тривога й подія `disk_low{volume}` рівня medium, вище — `disk_ok`. Том, якого не вдалося перевірити, тривоги не дає й входів не зупиняє.
- Сповіщення каналами `[notify]` працюють, як раніше: тривоги — те, що показує консоль.

### 42.3 Журнал значень
- Окремий журнал у сховищі зберігає значення до і після зміни:
  - налаштування — кожна зміна значення консолі й кожна застосована чернетка (§33.4): ключ, було, стало, хто, коли, звідки;
  - картки людей у `standalone` (§25) — кожна зміна поля, складу груп, стану й місця запису: поле, було, стало, хто, коли. У `vault` і `proxy` Insigno карток не змінює, тож записів про людей там немає.
- Запис про людину робиться в тій самій транзакції, що й зміна. Для групи він називає групу, до якої людину додано чи з якої її вилучено. Нова картка записів про свої поля не дає: їх показує сама картка. Перейменування групи чи підрозділу карток людей не змінює. Пароль, 2FA, пароль застосунку й пароль консолі — окремі записи «змінено».
- Значення секретів не записуються ніколи: для пароля, хеша, секрету 2FA, токена, ключа й вмісту файлу секрету запис каже лише «змінено» (заборона 15; тип секрету §33.5). Для ключів SSH записується відбиток.
- Бачить лише `admin`, у консолі й у `aldapctl` (§29.9). Записи про налаштування — дані рівня 3 (§33.3); записи про людину дозволу сервера не потребують. Перегляд записів про людину — дія з її даними: записується в журнал §27.6.
- Події `config_changed`, `settings_changed` і `dir_changed` називають лише ключі й поля. Значень немає ні в подіях, ні в каналах сповіщень, ні у файлах журналів.
- Строк — `privacy.change_values_days` (дефолт `90`, 0–3650); `0` — журнал не ведеться, а наявні записи прибирає найближчий прохід видалення. `aldap check` відхиляє значення, більше за `privacy.anonymise_after_days`.
- Записи, старші за строк, прибирає прохід видалення (§27.5). Записи про людину прибираються разом із її знеособленням чи видаленням, хоч якого вони віку. Подія `data_deleted` з видом даних; файл сховища переписується, як у §27.5.
- Значення запечатані ключем сховища, як записи каталогу: у відкритих байтах файлу їх немає (тест).
- Повідомлення про обробку даних (§27.2): розділ «Скільки зберігаються» називає значення до і після зміни даних та їхній строк. Зміна строку дає нову версію повідомлення. Реєстр обробки (§27.7) називає журнал.
- Копія даних людини (§27.3) містить її значення до і після зміни з датою, без імені працівника. Блок «Зміни ваших даних» (§27.11) не змінюється.

### 42.4 Журнал дій з персональними даними: ланцюжок і печатка
- Журнал §27.6 лише дописується. Кожен запис має номер і ланку ланцюжка: хеш запису й хеш попередньої ланки. Ланка нікого не називає й лишається, коли запис прибрано за правилом; про це каже примітка в тому самому ланцюжку.
- Історія каталогу `dir_history` має власний ланцюжок у `directory.db`; його кінець перед кожною печаткою записується в ланцюжок журналу, тож одна печатка тримає обидва.
- Раз на добу (UTC) ядро перевіряє журнал і дописує печатку у файл `aldap-privacy-log.seals` теки `privacy.seal_dir`: дата, номер останньої ланки, її хеш. Один рядок на добу; ядро з цього файлу нічого не видаляє. Даних людей і імен у печатці немає. Останню печатку сховище пам'ятає: файл, якого не стало або який замінено старішим, перевірка називає.
- `privacy.seal_dir` задається лише у файлі конфігурації; ядро теки не створює. Без неї `aldap check` попереджає, коли є `[store]`.
- Тека печаток — окремий змонтований том, не том сховища. Її резервна копія зберігається поза сервером: попередні печатки в копії — доказ того, яким журнал був. Назовні печатку ядро не надсилає.
- Перевірка — у консолі (`admin`) і `aldapctl privacy log verify`: перераховує ланцюжок і звіряє його з печатками, називає перший запис, що не збігається. Розбіжність — подія `privacy_log_mismatch` рівня high і тривога, яка триває, доки перевірка не пройде без розбіжностей; новий запуск ядра перевіряє журнал знову. `aldapctl` завершується з кодом 1. У `proxy` зі сховищем перевірка працює так само.
- Видалення за строком §27.6 прибирає цілий календарний рік; у ланцюжку лишається контрольна точка — хеш останнього запису видаленого року. Знеособлення ланцюжка не ламає: хеш рахується від запису, у якому людину названо сталим ідентифікатором. Зміна `id_attribute` (§16.1) — теж: пари колишніх і нових ключів тримає примітка ланцюжка.
- Записи, зроблені до появи ланцюжка, входять у нього під час першого запуску; що з ними було раніше, перевірка не доводить.
- Теку не задано, вона недоступна або печатку не вдалося записати — тривога для `admin` (§42.2) і подія; входи не зупиняються.
- Приклади `deploy/compose/` мають для печаток окремий том.
- Ланцюжок для решти журналів і печатка щогодини — §43.6.

### 42.5 Повернення доступу після неактивності
- `inactive_restore = "self"` (§34.4): людина повертає собі доступ до застосунку сама лише з кодом 2FA, підключеної раніше, ніж доступ було знято.
- Без 2FA або з 2FA, підключеною після того, — лише оператор чи адміністратор у консолі або CLI. Сторінка користувача каже звернутися до ІТ-підтримки й підключити 2FA тут не пропонує.

### 42.6 Межа адреси для сторінки користувача й консолі
- Для входів через сторінку користувача й консоль адресу закриває `ratelimit.ip.web_max_failures` різних облікових записів із хибним паролем за `ip.window` (дефолт `20`; лише глобально). Для LDAP діє `ip.max_failures` (§38.2).
- Адреса — адреса клієнта за правилами довірених проксі (§38.2). Повторні хибні паролі одного облікового запису адресу не закривають.
- Сторінка користувача й консоль рахують адресу окремо; закрито ту з них, на якій межу досягнуто, на `ip.lock_duration`.

### 42.7 Технічні логіни застосунків
- Хибний пароль технічного логіна застосунку (`client_bind`) рахується за адресою, з якої він прийшов: закривається ця адреса в цьому застосунку. Вхід технічного логіна з інших адрес працює.
- Адресу закривають `account.max_failures` хибних паролів технічного логіна за `account.window` на `ip.lock_duration`. Адреса з `allow_cidrs` не закривається.
- Лічильники облікових записів (§38.1) технічних логінів не рахують. Детектори атак (§10) і `allow_cidrs` не змінюються. Блокування технічного логіна вручну діє з кожної адреси.
- Сторінка технічних логінів показує невдалі спроби за адресами (лише `admin`, §42.1).
- Коли адреса самого застосунку не закривається і де технічний логін не приймається — §43.7.

### 42.8 Строк збору паролів
- Пізніша дата `migration.capture_until`, ніж чинна, — критична зміна (§33.5): її застосовує лише підтверджений на сервері запит `change`.
- Раніша дата і завершення збору зараз — дія рівня 2 з кодом 2FA, як раніше. Те саме в `aldapctl`.
- «Пізніша» — ніж та, що діє: задана в консолі або з конфігурації. Повернення до дати з файлу, пізнішої за чинну, — теж критична зміна. Сторінка «Імпорт» кладе пізнішу дату в чернетку. Підтверджена дата замінює задану на сторінці.

### 42.9 З'єднання без шифрування
- Приймачі подій і канали сповіщень типово приймають лише шифровані з'єднання: `[[events.webhook]]` і канал `webhook` — `https://`; пошта — `tls = "starttls"` або `"tls"`; `[events.syslog]` — `network = "tls"` (TLS поверх TCP; `tls_ca_file` — CA сервера, без нього системні корені).
- Нешифроване з'єднання з іншим вузлом (`http://`, `tls = "none"`, syslog `udp` чи `tcp`) `aldap check` і запуск ядра відхиляють, доки цей приймач чи канал не має `allow_plaintext = true`. З дозволом: WARN під час запуску, подія `insecure_config`, рядок у «Слабших налаштуваннях» «Огляду».
- З'єднання в межах сервера — loopback і unix-сокет — дозволу не потребують.
- Збережені в консолі значення для приймачів і каналів із таким з'єднанням після оновлення не діють, решта значень консолі діє; консоль каже, що саме не діє й чому.
- Сумісність: файл конфігурації з нешифрованим з'єднанням без дозволу після оновлення не приймається. `aldap check` називає ключ і рядок, який треба додати; зміну названо в `CHANGELOG.md` і в нотатках випуску.

### 42.10 Windows: експериментальна підтримка
- Підтримка Windows — експериментальна: у CI ядро лише збирається, на Windows воно не перевірялося.
- Попередження «Insigno на Windows — експериментальна підтримка: на Windows не перевірялося. Для справжніх даних людей не рекомендовано.» / "Insigno on Windows is experimental: it has not been tested on Windows and is not recommended for production.":
  - консоль — постійний рядок на «Огляді», коли ядро працює на Windows; закрити його не можна;
  - `aldap check` і журнал запуску ядра на Windows;
  - `README.md`, `docs/windows.md`, `docs/service.md`, нотатки випуску.
- На інших системах попередження немає. Ручний чекліст `docs/windows.md` лишається кроком власника.
- Служба працює під віртуальним записом `NT SERVICE\<ім'я служби>`; `aldap service install` друкує команди, що дають цьому запису доступ до файлів із конфігурації.
- Тека сховища й тека половин ключа: Insigno створює їх лише для SYSTEM і Administrators. Наявну теку чи файл, до яких має доступ ще хтось, крім запису служби, ядро й `aldapctl` не приймають і називають команду `icacls`.
- Власник теки сховища, теки половин ключа й файлів у них — лише SYSTEM, Administrators або запис служби: власник завжди може змінити, хто має доступ. Іншого власника ядро й `aldapctl` не приймають і називають команду, що його міняє. Половини ключа, прочитані з файлів, перевіряються так само, як сховище, під час кожного читання.

### 42.11 Історія змін запису
- Історію змін запису власного каталогу (§25.8: хто, коли, що і які поля; без значень) і позначку «на видалення» з її часом бачать усі ролі консолі: техпідтримці це потрібно для роботи.
- Решту журналу дій з персональними даними (§27.6) — перегляди, копії даних, запити людей — і сторінку запланованого видалення (§27.5) бачить лише `admin`.
- Значення до і після зміни — лише в журналі значень (§42.3).

### 42.12 Відновлення з копії: видалені й заблоковані люди
- Копія сховища не знає, чий доступ закрито після неї. Тому ядро веде перелік поза сховищем і його копіями: файл `aldap-ended-access.list` теки `privacy.seal_dir`.
- Рядок переліку: номер, час, що сталося (позначено на видалення, відновлено, видалено остаточно, вимкнено, увімкнено, змінено дату завершення доступу, заблоковано, розблоковано), ключ запису акаунта, кінець блокування чи дата завершення доступу, код автентичності під ключем сховища. Імен, логінів і причин у файлі немає. Рядки лише дописуються.
- Позначка на видалення, вимкнення, увімкнення й дата завершення доступу — для людей власного каталогу; блокування Insigno — у всіх режимах зі сховищем. Зміна потрапляє в перелік одразу; раз на годину ядро звіряє його зі сховищем і дописує, чого бракує.
- Сховище пам'ятає номер і код автентичності останнього рядка, який воно враховує. Якщо сховище відновлено зі старішої копії, ядро під час старту — до першого входу — повторює пізніші рядки: позначає людину на видалення з колишньою датою, вимикає її (позначену на видалення теж), повертає дату завершення доступу, блокує. Дата завершення повертається лише тоді, коли закриває доступ раніше, ніж у копії: пізніше продовження не повторюється. З двох блокувань, у копії й у переліку, діє те, що закінчується пізніше. Остаточно видалених знову стирає найближчий прохід видалення з усіма його правилами (§27.5): строк рахується від дня, коли доступ закрито, а не від дня видалення. Те, що після копії відновлено, увімкнено чи розблоковано, не повторюється, але й не скасовує стану з копії: доступ повертає лише адміністратор.
- Поки сховище замкнене, блокування з переліку діють за ключем запису, зокрема довші за ті, що в копії.
- Повторене — подія `ended_access_repeated` рівня high із кількістю, без імен; у консолі таке блокування позначено «відновлення з копії». Далі діють рішення адміністратора: повторене раз не повторюється.
- Рядок, якого ядро не писало, не враховується: тривога й подія `ended_access_failed{reason: damaged}`. Файлу немає — `missing`: ядро починає перелік зі стану сховища, тривога діє 7 діб. Файл не читається чи не записується — `unavailable`: тривога, доки це триває; входи не зупиняються, а повторення відбувається, щойно файл доступний.
- Немає у файлі рядка з тим номером і кодом, які пам'ятає сховище, — це інший перелік: файл повернули після старту з порожньою текою або замінили старішим. Непрочитаним вважається весь перелік: ядро спершу повторює все, що в ньому є, — до першого входу, якщо це старт, — і лише потім дописує стан сховища, тож закритий доступ не стає в переліку відкритим. Позначка на видалення отримує в такому разі теперішню дату: строк, щоб її зняти, починається заново. Подія `ended_access_failed{reason: other}` і тривога на 7 діб: перевірити, чи не закрито доступ тим, кому його повернуто, і чи це найновіша копія файлу.
- Без `privacy.seal_dir` переліку немає; тривога й попередження — ті самі, що для печаток (§42.4).
- Документація резервних копій каже: файл переліку переносять разом із копією, до першого старту; що після відновлення повторюють вручну; як навмисно повернути видаленого (прибрати файл до старту).

### 42.13 Слова організації в паролях
- Правило політики паролів (§18.4): пароль не містить слова з переліку слів організації, без урахування регістру. Діє там, де діє політика, під час встановлення і зміни пароля; чинні паролі повторно не перевіряються.
- Автоматична частина, `[vault.policy] deny_org_words` (дефолт `true`). Ядро складає її з налаштувань, адміністратор нічого не вводить:
  - назви продукту: `insigno`, `aldap`;
  - слова назви організації: `[web.portal] org_name` і `[privacy] controller_name`;
  - частини імені вузла з `[web.portal] base_url`;
  - частини домену пошти й UPN людини, чий пароль перевіряється (після `@`). Пошта враховується там, де ядро її вже має: у `standalone`, у каталозі `type = "generic"` і в копії каталогу з атрибутом `mail`; нових персональних даних для цієї перевірки ядро не читає;
  - частини `dc=` кореня каталогу;
  - імена профілів застосунків і їхні назви для людей (`title`).
- Перелік адміністратора, `[vault.policy] deny_words` (дефолт порожній, до 200 слів): місто, назви продуктів і проєктів, скорочення. Редагується разом із політикою: «Налаштування» консолі й `aldapctl` (§29.9).
- Слово — літери й цифри, від 4 до 64 знаків. Коротше слово не береться ні з налаштувань, ні від адміністратора: форма відхиляє його з поясненням. З імені вузла, домену й кореня каталогу не береться остання частина (`org`, `com`, `local`); ім'я з однієї частини береться цілим. Слово шукається в паролі як підрядок.
- Типово паролі — лише ASCII (`ascii_only`), тому слово кирилицею ні з чим не збігається: підказка біля поля власних слів каже дописати його латиницею.
- «Налаштування» показують чинну автоматичну частину — кожне слово з джерелом, лише для читання — і поле власних слів. Вимкнений `deny_org_words` — попередження в консолі та `aldap check`.
- «Новий пароль» показує правило в переліку з живою перевіркою; відмова називає слово, що збіглося, — лише самій людині: у подіях, журналах і відповіді LDAP є тільки назва правила `org_words`. Перелік слів сторінка отримує разом із правилами: він не секрет і не персональні дані; слова домену самої людини — разом із її сеансом чи після правильної пари посилання.
- Пароль, збережений під час перенесення (§26.3), чи імпортований, у якому є слово організації, лишається чинним для застосунків, і сторінка користувача просить його змінити. Пароль застосунку, який генерує ядро, цим правилом не перевіряється: він випадковий.
- Генератор (§18.6) не видає пароля зі словом із переліку; тест перебирає налаштування.
- Вимоги: OWASP ASVS 5.0.0, 6.1.2 і 6.2.11.

### 42.14 Свої сесії: блок «Де відкрито»
- Екран «Обліковий запис» сторінки користувача і сторінка свого облікового запису в консолі мають блок «Де відкрито»: усі сесії цієї людини в цьому застосунку, що пройшли вхід. Для людей сесія зветься «сеанс».
- У консолі блок бачить адміністратор кожної ролі. Сторінка аварійного адміністратора показує лише цей блок: його пароль і застосунок 2FA записано у файлі конфігурації.
- Рядок: позначка «цей браузер» для поточної; адреса, з якої була остання дія; браузер і система одним коротким рядком; час входу; час останньої дії. `aldap-web` передає ядру лише назву браузера й системи: заголовок `User-Agent` цілим не зберігається і не показується.
- Біля кожної іншої сесії — «Завершити»; окремо — «Завершити всі інші», що закриває й незавершені входи цього облікового запису.
- Підтвердження — як для інших чутливих дій тієї самої сторінки: сторінка користувача — чинний пароль і код 2FA, якщо підключено; консоль — свіжий код 2FA (§21.1).
- Рядок називає сесію випадковою позначкою, з якої не можна отримати її cookie. Чужа або невідома позначка дає ту саму відповідь і нічого не завершує. Коли завершувати нічого (сесія вже завершилася, форма надійшла вдруге), відповідь успішна, а пароль і код не перевіряються.
- Перелік є лише в пам'яті ядра: у сховище, події й журнали адреса та назва браузера з нього не потрапляють.
- Завершена сесія на наступний запит отримує сторінку входу; у консолі її не продовжує й підпис ключа браузера (§33.7).
- Подія `web_session_ended{reason: ended_by_user, app, count}` рівня low.
- Блок працює без скриптів (§20.3), іде за наявним дизайном (заборона 16), тексти — у каталогах `en` і `uk`. Дії над своїми сесіями — лише в браузері: виняток у `docs/parity.md`.
- Як і раніше, зміна пароля, підключення 2FA і блокування завершують усі сесії облікового запису.
- Вимога: OWASP ASVS 5.0.0, 7.5.2.

### 42.15 `includeSubDomains`
- `aldap-web`: ключ `hsts_include_subdomains` (дефолт `true`; змінна `ALDAP_WEB_HSTS_INCLUDE_SUBDOMAINS`), окремо для сторінки користувача й консолі. З ним заголовок — `Strict-Transport-Security: max-age=31536000; includeSubDomains`, без нього — `max-age=31536000`. `preload` не надсилається.
- Браузер поширює правило лише на імена нижче імені сторінки; сусідні імена воно не зачіпає. Відмова на запит з іменем поза `allowed_hosts` має правило лише для самого імені, без `includeSubDomains`: таке ім'я належить іншій системі, і запит прийшов сюди помилково.
- Вимикати — лише коли сторінка стоїть на імені, нижче якого є системи без HTTPS. Опис ключа, `docs/web.md` і `docs/install.md` кажуть це прямо, з прикладом; після вимкнення браузер бере нове правило з наступної відповіді сторінки.
- Вимкнений ключ — попередження в журналі під час старту `aldap-web`.
- Вимога: OWASP ASVS 5.0.0, 3.4.1.

### 42.16 Строки оновлень
- `docs/operations.md` називає строки, у які виходить версія Insigno з виправленою залежністю: 15 діб — критична вразливість або така, що вже вживається в атаках; 30 — висока; 90 — середня; низька — з наступною версією. Відлік — від дня, коли виправлена версія залежності існує.
- Залежність без відомих вразливостей оновлюється з наступною версією, не пізніше щорічного аудиту (§24.8).
- Образ збирається, коли встановлюється версія: збірка бере чинний базовий образ. Перезбірки за календарем немає.
- Коли встановлювати версію, вирішує той, хто тримає сервер: документ дає пораду, а не обов'язок.
- Вимоги: OWASP ASVS 5.0.0, 15.1.1 і 15.2.1.

---

## 43. Рішення за повторним аудитом (етап 38d)

Рішення власника від 2026-12-25 за підсумками повторного аудиту (§24.8). Що з цього змінює інші розділи, названо в них посиланням сюди.

### 43.1 Види символів у паролі
- `[vault.policy] require_upper`, `require_lower`, `require_digit`, `require_symbol` — дефолт `false` (§18.4). Адміністратор вмикає будь-який із них у «Налаштуваннях» або `aldapctl`; підказка каже, що стандарт радить покладатися на довжину й перелік зламаних паролів.
- Довжина, перелік зламаних паролів, слова організації (§42.13), історія паролів діють, як раніше. Чинні паролі діють далі. Значення, задані у файлі чи консолі, лишаються.
- «Новий пароль» показує лише правила, які діють. Генератор `chars` і далі бере знаки кожного виду: сторонні системи з власною політикою приймають такий пароль.
- Вимога: OWASP ASVS 5.0.0, 6.2.5.

### 43.2 Допуск коду 2FA
- `[totp] tolerance` — скільки сусідніх кроків по 30 секунд приймається до й після поточного: `0` (дефолт) або `1`. Значення одне для сторінки користувача, консолі, застосунків і підключення 2FA. `1` — попередження в консолі та `aldap check`.
- З `0` код діє лише протягом свого кроку. Правильний код сусіднього кроку — відмова, але невдалою спробою не рахується й нічого не блокує. Відмова та сама, що для хибного коду; підказка біля поля: «Код змінюється кожні 30 секунд. Дочекайтеся нового й введіть його».
- Використаний код удруге не приймається за будь-якого значення; `totp_reuse_window` (§19.3) не змінюється.
- Документ оновлення й `CHANGELOG.md` називають зміну: годинники сервера й телефонів мають бути точними.
- Вимога: OWASP ASVS 5.0.0, 6.5.5.

### 43.3 Старі набори шифрів TLS
- Набори з AES-CBC приймаються лише у з'єднаннях із каталогом (`[[upstream]]`, джерело перенесення): контролер домену на Windows Server 2012 R2 із сертифікатом RSA сучасніших може не мати.
- Слухачі LDAP, API, сторінка користувача й консоль їх типово не приймають. `tls.legacy_ciphers` (дефолт `false`; також `profile.<name>.tls.legacy_ciphers`) дозволяє їх для старого застосунку; увімкнений — попередження в консолі та `aldap check`. Для вебу ключа немає.
- `aldap check --online` називає набір, погоджений із кожним сервером каталогу.
- Вимога: OWASP ASVS 5.0.0, 12.1.2. Відступ для з'єднань із каталогом прийнято до дати §43.10.

### 43.4 Версії Active Directory
- Підтримуються контролери домену від Windows Server 2012 R2. Старіші не перевіряються й не підтримуються. Документи називають мінімальну версію; попередження в консолі немає.

### 43.5 Вебконтейнери не виходять назовні
- `aldap-web` після відкриття своїх адрес і до першого запиту обмежує себе засобом ядра Linux (Landlock): нові вихідні з'єднання TCP — лише на порт `core_url`. Обмеження діє на весь процес і до його кінця не знімається.
- Правило називає порт, а не адресу. Де ядро вміє обмежувати й UDP, обмежується й він: тоді дозволено лише потрібне для розв'язання імені ядра Insigno.
- Сокети інших протоколів поверх IP (MPTCP, SCTP), SMC, `io_uring` і виклики іншої архітектури процес собі забороняє (seccomp): правило Landlock їх не бачить.
- Ядро Linux без такої можливості — застосунок стартує, у журналі попередження, у консолі (роль `admin`) й `aldapctl status` видно, чи діє обмеження. Стан вебконтейнер передає ядру Insigno з кожним викликом.
- Приклади `deploy/compose/`: мережі сторінок не мають виходу з сервера назовні, а імен поза прикладом контейнери сторінок не шукають (DNS теж виводить дані). Тест прикладів перевіряє обидва боки: сторінки відкриваються, а з'єднання з вебконтейнера назовні не встановлюється. `docs/podman.md` каже те саме для Podman.
- Мережа прикладу пакетів не зупиняє: з'єднання не встановлюється, бо інші хости не знають маршруту до мережі контейнера. Хост із таким маршрутом, окремі пакети UDP і служби самого сервера закривають два правила брандмауера з `docs/web.md`; для сторінки користувача в інтернеті вони обов'язкові (`docs/AUDIT.md`, «Висновок»). Тест прикладів перевіряє й ці правила.
- Ядро Insigno цього обмеження не має: воно завантажує перелік зламаних паролів (§31.8) і базу країн (§44.2). `docs/operations.md` називає, куди саме воно звертається, щоб правило брандмауера цього не перекрило.
- Контейнер додаткових прав не отримує: `cap_drop: ALL` лишається.
- Вимоги: OWASP ASVS 5.0.0, 13.2.4 і 13.2.5.

### 43.6 Ланцюжок і печатка кожного журналу
- Розширює §42.4. Власний ланцюжок, крім журналу дій з персональними даними й історії каталогу, мають:
  - історія входів у сховищі (§38.5): входи, відмови, блокування та їх зняття;
  - журнал значень (§42.3);
  - файл подій `[events.file]`: кожен рядок несе свій номер і ланку. Ланцюжок триває через ротацію й перезапуск; режим `proxy` без сховища має лише його.
- Кінці всіх ланцюжків стоять в одній печатці, у тому самому файлі теки `privacy.seal_dir`. Печатка ставиться раз на годину й під час зупинки ядра; година без нових записів печатки не дає. Файл печаток у старому форматі читається далі.
- Запис із лічильником (успішні входи й зведені відмови за годину, §38.5) входить у ланцюжок, коли його година минула; до того перевірка називає його незавершеним, а не розбіжністю.
- Видалення за строком і знеособлення ланцюжків не ламають: лишається контрольна точка, як у §42.4. Межі строків перевірка рахує сама, а не бере із записаного: контрольній точці вона вірить лише щодо видаленого до першої печатки журналу і не далі за час тієї печатки.
- Примітка ланцюжка виправдовує розбіжність лише тоді, коли програма могла її зробити: на місці імен в історії входів не лишається нічого, у журналі значень карток і в історії каталогу — лише `entryUUID` знеособленої людини, якої в каталозі вже немає; журнал значень налаштувань таких приміток не має. Інша примітка — розбіжність.
- Для кожного журналу перевірка показує, скільки записів збігаються лише завдяки примітці (знеособлення, видалення разом із людиною, перенесення на інший ключ акаунта) і коли зроблено останню таку примітку; час примітки не може бути ранішим за печатку, після якої її дописано.
- Ланцюжок пишеться поза шляхом входу: збій або черга журналу вхід не затримують і не зупиняють. Втрачені записи називає примітка в ланцюжку, тривога й подія.
- Перевірка одна на всі журнали: консоль (`admin`) і `aldapctl log verify`; `aldapctl privacy log verify` лишається тим самим викликом. Розбіжність — подія `log_mismatch{log}` рівня high і тривога (§42.2). Вивантажені файли подій перевіряє `aldapctl log verify --file`.
- Перевірка, яка не вдалася, печаток не зупиняє. Журнал, який не читається, названо в результаті, у тривозі `log_seal` з причиною `unchecked` і в події `log_unchecked`; решту журналів перевірено. Файл подій, який не відкривається чи обривається, і нечитаний запис про останню печатку — розбіжності `unreadable` журналів `events` і `seals`. Перевірка нічого в журнали не записує.
- Рядок файлу подій має поле `chain`: номер, хеш попереднього рядка, за ротації — номер найстаршого рядка, що лишився, а після втрати — кількість втрачених. Файл, який ротує чи обрізає стороння програма, перевірка називає розбіжністю: ротує його саме ядро.
- Рядок печатки, час якого пізніший за можливий, — розбіжність `ahead`: такий рядок печаткою «сьогодні» не вважається, і наступні ставляться далі. Крок годинника назад до години розбіжністю не є.
- У `proxy` без `[store]` теку `privacy.seal_dir` задавати дозволено, коли є `[events.file]`.
- Межа: печатка показує зміну, але не заважає їй; записи, новіші за останню печатку, перевірка не доводить. Чи було знеособлення, видалення або перенесення, названі приміткою, насправді, перевірка не доводить теж: їх порівнює з журналом дій людина. `docs/THREAT_MODEL.md` каже це прямо й радить копіювати теку печаток на інший сервер та надсилати події туди ж.
- Вимога: OWASP ASVS 5.0.0, 16.4.2.

### 43.7 Технічні логіни застосунків
- Уточнює §42.7. Технічний логін (`client_bind`) приймається лише у своєму застосунку. У чужому застосунку, на сторінці користувача й у консолі це ім'я — невідоме: відповідь і час ті самі, що для будь-якого невідомого імені, а спроба на технічний логін і його застосунок не впливає.
- Хибний технічний пароль у своєму застосунку завжди відхиляється. Що далі — вирішує адреса:

| Звідки | Технічний пароль від 20 знаків | Коротший |
|---|---|---|
| адреса, з якої цей технічний логін уже входив правильно | лише тривога, адреса не закривається | адреса закривається (§42.7) |
| будь-яка інша адреса | адреса закривається (§42.7) | адреса закривається (§42.7) |

- Знайомі адреси ядро запам'ятовує за застосунком після правильного входу: у сховищі, без нього — у пам'яті. Адреса без правильного входу 90 днів забувається. Заміна технічного пароля чи DN очищує перелік.
- Тривога одна на застосунок і адресу, з лічильником спроб, а не окрема на кожну; подія `technical_login_failed{profile, count}` — теж зведена. Адресу бачить лише `admin` (§42.1). Тривога починається з `account.max_failures` хибних паролів, між якими минуло менше `account.window`, і зникає, коли їх немає довше за `account.window`; подія — не частіше ніж раз на `account.window`.
- Ліміт частоти (`ip.bind_rps`) діє й для знайомої адреси.
- Insigno не відрізняє запит самого застосунку від імені, яке хтось увів у його форму входу: обидва приходять з адреси застосунку. `docs/THREAT_MODEL.md` описує це й радить застосункам обмежувати спроби у своїй формі.

#### 43.7.1 Адреса проксі замість адреси людини
- Уточнює §20.3. Коли проксі передає лише адресу з `trusted_proxies`, люди входять далі: живучість важливіша. Усі вони мають одну адресу, тож і один ліміт хибних спроб (`ratelimit.ip.web_max_failures`).
- Така адреса нічого не відкриває: вікно самостійного підключення 2FA (`self_enroll_cidrs`) для неї закрите, відомою мережею людини (§20.2) вона не стає, `ratelimit.allow_cidrs` на сторінки не діє.
- Вебконтейнер пише про це попередження в журнал, не частіше ніж раз на хвилину. Ядро дізнається про таку адресу із заголовка запиту й показує тривогу (§42.2): застосунок, адреса проксі, що виправити. Тривога зникає сама, коли надходять адреси людей: перша така форма щонайменше через 15 хвилин після останньої з адресою проксі.
- Під час старту вебконтейнер попереджає про кожну мережу (не одну адресу) в `trusted_proxies`: будь-яка адреса з неї вважається проксі й може назвати довільну адресу браузера.

### 43.8 Сеанс після підтвердження кодом
- Підтвердження чутливої дії кодом 2FA в консолі дає сесії новий ідентифікатор, а колишній перестає діяти, як після входу. Одночасний запит зі старим ідентифікатором у межах кількох секунд не завершує сесії.
- Межа — 10 секунд. Запит зі старим ідентифікатором у цей час обслуговується без нового підтвердження: чутлива дія для нього знову потребує коду. Після межі він завершує сесію, як кожне замінене cookie (§33.7).
- Новий ідентифікатор ядро дає вебконтейнерові в заголовку відповіді, хоч який виклик перевірив код; ключ браузера, адреса, дозвіл рівня 3 і строки сесії лишаються.
- Вимога: OWASP ASVS 5.0.0, 7.2.4.

### 43.9 Відмови API у подіях
- Кожна відмова API за токеном, правом чи адресою — подія, для читання теж: `api_denied{reason, method, path, token_name}`. Невідомий токен у події не називається й не показується навіть частиною.
- Повтори з однієї адреси з тією самою причиною зводяться в одну подію з лічильником за хвилину: відмови не заливають журнал. Подія надходить наприкінці хвилини, рядок журналу про першу відмову — відразу.
- Те саме для викликів вебконтейнерів (§20.2). `path` — шлях із таблиці викликів, а не адреса запиту: в адресі може бути ім'я людини. Відмовлений виклик не має ще й події `api_call`.
- Вимоги: OWASP ASVS 5.0.0, 16.3.1, 16.3.2 і 16.3.3.

### 43.10 Прийняті відступи від стандарту
Власник прийняв ці відступи до **2027-12-25** або до щорічного аудиту (Stage 51), що настане раніше; тоді кожен переглядається.

| Вимоги ASVS 5.0.0 | Що лишається | Чому |
|---|---|---|
| 6.2.4, 6.2.12 | перелік зламаних паролів не постачається з продуктом, перевірку можна вимкнути | адміністратор обирає джерело; вимкнена — попередження |
| 6.3.3 | 2FA для людей необов'язкова | рішення організації; у консолі обов'язкова завжди |
| 6.5.2, 11.5.1 | код посилання — 60 бітів, у сховищі HMAC | діє щонайбільше 72 години, п'ять спроб |
| 11.2.2 | ключ даних замінюється лише новим сховищем | половини ключа замінюються окремо |
| 11.2.3 | дозволено ключ RSA-2048 | дефолт — P-256 |
| 11.4.1, 11.4.2 | NT-хеш за окремим увімкненням | MS-CHAPv2 інакше не працює |
| 12.1.2 | набори AES-CBC для з'єднань із каталогом | §43.3 |
| 12.2.2 | вбудований центр сертифікатів | внутрішня мережа; зовнішній сертифікат задається ключем |
| 12.3.1 | з'єднання без шифрування — лише з попередженням або дозволом | §42.9 |
| 13.2.1 | заміна токенів раз на рік — порада | токени мають права, мережі, а за потреби — клієнтський сертифікат |
| 6.3.1 | люди за проксі, що не передає їхніх адрес, мають спільний ліміт хибних спроб: стороння людина може на якийсь час закрити сторінку всім | вхід не припиняється через помилку в налаштуванні проксі; тривога в консолі (§43.7.1) |
| 14.3.1 | сторінка без зв'язку із сервером лишається відкритою до закриття | вихід завершує сеанс і замінює сторінку |
| 7.3.1 (з етапу 39) | сеанс сторінки користувача за замовчуванням не обривається за бездіяльністю | §46.12 |
| 7.6.2, 10.7.1 (з етапу 39) | перед першим відкриттям застосунку SSO людину не питають | одне повідомлення про обробку даних; підстава — законний інтерес, а не згода (§47.2) |

- До тієї самої дати лишаються: підтримка Windows «експериментальна» (§42.10); межа часу відповіді сторінки користувача в перехідний період (`docs/limitations.md`).
- Нічні перевірки `develop` почнуть працювати, коли їхні файли потраплять у `main` разом із версією 1.0; до того вразливості залежностей перевіряє кожен PR.

### 43.11 Правила ролей
- Заблокувати чи розблокувати обліковий запис із роллю в консолі може лише `admin` (§21.1). Блокування, яке поставив `admin`, оператор не знімає.
- Те саме для блокування входу вручну на строк (сторінка «Блокування»): акаунт із роллю блокує лише `admin`, і блокування, яке він поставив, знімає лише він. Блокування, що поставили ліміти, оператор знімає, як раніше.
- У API токен без права `admin` має ті самі межі, що й `operator`; IPC-сокет і `aldapctl` діють як `admin`.
- Блокування, поставлене до версії 0.102.0, не має позначки, хто його поставив, і знімає його лише `admin`.
- Дату народження змінює лише `admin`, хоч яким шляхом: консоль, API (токен із правом `admin`), імпорт. Токена `dir:write` замало.
- Стан 2FA й паролів людей із роллю в консолі бачить лише `admin`.

### 43.12 Попередження про пароль Insigno в застосунку
- Програма, якій людина дала пароль, може зберегти його на пристрої й показати. Пароль застосунку відкриває лише один застосунок, а пароль Insigno — усі, тому консоль попереджає там, де вибирають паролі застосунку.
- Форма змін застосунку з файлу (`auth = "local"`): під полем «Які паролі приймає застосунок» для `main` і `main_or_per_profile` — «Програма може зберегти пароль Insigno на пристрої й показати його. Для пошти й месенджерів виберіть пароль застосунку.»; для `per_profile` попередження немає. Воно змінюється разом із вибором, без збереження форми.
- Редактор ключа `profile.<name>.password`: той самий текст за тим самим правилом, за значенням у полі.
- Форма нового застосунку (`vault`, `standalone`): застосунок консолі завжди приймає пароль Insigno, тому попередження є завжди — «Застосунок прийматиме пароль Insigno, і програма може зберегти його на пристрої й показати. Для пошти й месенджерів додайте застосунок у файлі конфігурації: там можна задати пароль застосунку.»
- З етапу 39 форма нового застосунку дає вибрати, які паролі він приймає (§46.5): попередження стоїть біля вибору за тим самим правилом, що у формі змін.
- Дефолт `main`, вхід і наявні застосунки не змінюються. У `proxy`, на сторінці й у переліку застосунків, на сторінці користувача, в `aldapctl` і `aldap check` попередження немає.

---

## 44. Блокування за адресою (етап 41)

Рішення власника від 2026-12-24, 2026-12-25 і 2026-12-27. Етап перевіряє адресу входу за країною (§44.1–§44.8) і за переліками адрес (§44.9, §44.10). Захист Insigno не спирається лише на проксі чи брандмауер: країну адреси він визначає сам, за базою на своєму сервері. Адреси людей нікуди не надсилаються.

### 44.1 Налаштування
| Ключ `[geo]` | Дефолт | Опис |
|---|---|---|
| `mode` | `"off"` | `"off"`; `"allow"` — вхід лише з країн переліку; `"deny"` — вхід звідусіль, крім країн переліку |
| `countries` | `[]` | коди ISO 3166-1 alpha-2; порожній перелік із `"allow"` чи `"deny"` — помилка валідації |
| `unknown` | `"pass"` | країну не визначено: `"pass"` — пропустити; `"mode"` — за режимом (`allow` — відмова, `deny` — пропуск); `"refuse"` — відмова |
| `portal`, `console`, `api` | `true` | де діє перевірка |
| `allow_cidrs` | `[]` | мережі, які не перевіряються |
| `exceptions` | `true` | дозволено винятки для людей (§44.5) |
| `exception_max` | `"720h"` | найдовший виняток (30 днів), до `"2160h"` |
| `no_exceptions` | `[]` | країни, для яких винятків не буває |
| `download` | `true` | завантажувати базу; `false` — лише `db_file` |
| `db_url` | вбудована адреса DB-IP Lite | `https://`; `{YYYY-MM}` замінюється роком і місяцем |
| `db_file` | — | базу кладе адміністратор |

- `profile.<name>.geo` (дефолт `true`) — перевірка адреси, з якої підключається застосунок (LDAP; з етапу 43 — і RADIUS). Це адреса сервера застосунку, а не людини.
- Без секції `[geo]` нічого не змінюється: база не завантажується, країна ніде не показується. Режим `proxy` без неї не змінюється.
- Усі ключі — рівень 3 і критичні (§33.5). Консоль має окрему сторінку «Країни»; ті самі дії — в `aldapctl geo` (§29.9).

### 44.2 База країн
- Формат — MMDB (IPv4 і IPv6); читає бібліотека `github.com/oschwald/maxminddb-golang/v2` (ISC, §2.2). Дефолтне джерело — DB-IP IP to Country Lite (CC BY 4.0), виходить щомісяця. З продуктом база не постачається.
- Ядро завантажує базу під час першого ввімкнення `download` і далі раз на добу питає, чи є новіша; невдача — повтор через годину. Правила з'єднання — ті самі, що для переліків зламаних паролів (§31.8): лише HTTPS, перевірка сертифіката не вимикається, без внутрішніх адрес, з межею розміру й часу. Місяця ще немає в джерелі — це не помилка: лишається чинна база.
- Нова база замінює чинну лише після перевірок: архів і файл цілі; тип — база країн; дата збірки новіша за чинну й не в майбутньому; розмір у межах; кількість мереж не менша за половину чинної; контрольні адреси дають країну. Заміна атомарна, без перезапуску; попередній файл лишається для повернення.
- `db_file` проходить ті самі перевірки під час старту й перезавантаження. Задано обидва джерела — діє новіша база.
- База старша за 60 днів, не завантажується або не пройшла перевірки — тривога для `admin` (§42.2) і подія `geo_db_failed{reason}`; працює чинна база. Успіх — `geo_db_updated{build_date}`.
- Повної адреси джерела в журналах і подіях немає: лише вузол, як у §31.8.

### 44.3 Увімкнення
- Доки чинної бази немає, `mode` не можна змінити з `"off"`: консоль показує перемикач недоступним і каже чому, `aldapctl` і чернетка відмовляють. Якщо режим задано у файлі, а бази ще немає, ядро стартує, для кожної адреси діє `unknown`, і є тривога.
- Перед застосуванням консоль і `aldapctl geo preview` показують, кого зміна відріже: чинні сеанси; входи за останні 30 днів із країн, що закриваються (кількість людей; імена — за посиланням, перегляд записується, §27.6); сервери застосунків.
- Зміна, після якої адреса самого адміністратора закрита, не застосовується: спершу додати країну чи мережу. Перевіряється ще раз у ядрі під час застосування.
- `aldapctl` на сервері через IPC-сокет країною не обмежується ніколи; `aldapctl geo off` вимикає перевірку одразу, з підтвердженням і подією.

### 44.4 Перевірка
- Порядок: адреса з `geo.allow_cidrs`, внутрішня, локальна чи службова адреса — перевірки немає. Далі — країна за базою, режим, виняток.
- Перевірка йде до пароля, до каталогу й до лічильників хибних паролів: адреса із закритої країни не може ні вгадувати, ні блокувати акаунти.
- LDAP і RADIUS: відмова — як для заблокованої адреси (`lock_response`). API: `403` до перевірки токена, з подією.
- Сторінка користувача й консоль: адреса клієнта — за правилами `trusted_proxies` (§20.3). Закрита країна отримує сторінку «Вхід звідси закрито» (`403`): без назви країни, без контактів, без форми й без посилань, крім обов'язкового посилання на джерело бази (§44.7). Кнопки «попросити доступ» немає.
- Якщо для цієї країни є хоча б один чинний виняток, показується звичайна сторінка входу. Ім'я без чинного винятку отримує ту саму відмову з тим самим часом, що хибний пароль: пароль не перевіряється, спроба рахується лише за адресою.
- Сеанс, чия адреса стала закритою — людина переїхала, перелік змінено, виняток скінчився — завершується на наступному запиті.
- Посилання для пароля й 2FA, `/notice`, маніфест і стилі із закритої країни теж закриті.
- Аварійний адміністратор перевіряється, як усі: із закритої країни входить лише через сервер.

### 44.5 Винятки для людей
- Виняток — людина, країна, строк «від — до». Діє для сторінки користувача; для консолі — лише якщо людина має роль і виняток дав `admin`. На адреси застосунків винятки людей не впливають: для них — `allow_cidrs`.
- Два шляхи:
  1. **Запит людини.** Екран «Обліковий запис», блок «Вхід з-за кордону»: країна, дати. Підтвердження — пароль і код 2FA; без підключеної 2FA запит недоступний, блок пояснює це. Запит доступу не відкриває: рішення ухвалює роль від `operator`.
  2. **Звернення до техпідтримки.** Роль від `operator` дає виняток на картці людини.
- Рішення й видача — чутливі дії зі свіжим кодом 2FA (рівень 2). Для людини з роллю в консолі — лише `admin`. Власний запит ніхто не схвалює.
- Картка запиту показує: людину, країну, строк, коли подано, адресу й країну, звідки подано, останні входи людини. Рішення — «Дозволити», зокрема на коротший строк, або «Відмовити».
- Одна людина має щонайбільше один запит без рішення й п'ять чинних винятків. Запит без рішення спливає, коли минає його кінцева дата, найпізніше через 14 днів. Країна з `no_exceptions` у переліку вибору відсутня.
- Людина бачить на своїй сторінці стан запиту й чинні винятки зі строком і може скасувати їх. `operator` скасовує будь-який. Скасування завершує сеанси з цієї країни.
- Новий запит — позначка на «Огляді» й у меню та сповіщення каналами `[notify]` без персональних даних.
- Потрібне сховище: у `proxy` без `[store]` винятків для людей немає.

### 44.6 Події
| Подія | Рівень | Дані |
|---|---|---|
| `geo_blocked` | medium | `{where, country, count}`; повтори з однієї адреси зводяться за хвилину |
| `geo_request` | low | `{account, country, from, until, client_ip}` |
| `geo_exception` | medium | `{account, country, from, until, action: granted, refused, revoked, expired, by}` |
| `geo_changed` | high | `{mode, by}` і ключі, що змінилися |
| `geo_db_updated`, `geo_db_failed` | low, medium | §44.2 |

- Події входу мають поле `country`, коли `[geo]` діє й країну визначено. Ролі нижче `admin` бачать країну входу людини; налаштування й стан бази — лише `admin` (§42.1).

### 44.7 Персональні дані, ліцензія бази, межі
- Нові дані: країна входу; запити й винятки. Мета — захист облікових записів від чужих входів; підстава — та сама, що для історії входів (§38.5). Країна зберігається разом із входом і стільки ж; винятки й запити — `privacy.signin_history_days` після кінця.
- Реєстр обробки (§27.7), повідомлення (§27.2) і копія даних (§27.3) називають їх. Повідомлення каже, що країна визначається приблизно, на сервері організації. Причини поїздки Insigno не питає.
- Рішення й видача винятку записуються в журнал дій з персональними даними (§27.6).
- Посилання «IP Geolocation by DB-IP» на `https://db-ip.com` — на кожній сторінці, що показує країну або результат перевірки, і в «Ліцензіях»: цього вимагає ліцензія. Для іншого джерела текст і посилання задають `geo.credit_text` і `geo.credit_url`.
- Межі, які називають `docs/limitations.md` і `docs/THREAT_MODEL.md`: VPN чи чужий комп'ютер у дозволеній країні обходять перевірку; база помиляється, зокрема для мобільних мереж і нових діапазонів. Це додатковий шар, а не заміна паролю, 2FA й лімітам.

### 44.8 Контакти до входу
- Контакти підтримки (`support_contacts`) показуються лише після входу. На сторінках входу, посилання для пароля, підключення 2FA й застосунку їх немає; там, де вони стояли, — «Зверніться до ІТ-відділу» без адрес і телефонів.
- Повідомлення `/notice` доступне лише після входу (§47.4); контакт для звернень щодо даних організація повідомляє людям і поза Insigno.

### 44.9 Переліки адрес
Рішення власника від 2026-12-27. Крім країни, адресу перевіряють за переліками, які ядро завантажує на свій сервер. Адреси людей нікуди не надсилаються.

| Ознака | Джерело за замовчуванням | Дія за замовчуванням |
|---|---|---|
| `tor` | перелік вихідних вузлів, який публікує Tor Project | `"refuse"` |
| `drop` | Spamhaus DROP | `"refuse"` |
| `vpn` | перелік мереж VPN X4BNet (MIT) | `"mark"` |
| `datacenter` | перелік мереж центрів обробки даних X4BNet (MIT) | `"mark"` |
| `relay` | перелік адрес iCloud Private Relay, який публікує Apple | `"mark"` |

- `[geo.flags]`: для кожної ознаки — `"refuse"` (не пускати), `"mark"` (пускати з позначкою в подіях) або `"off"` (не перевіряти). Усі `"off"` і жодного джерела — вихідних запитів немає.
- Переліки діють і тоді, коли `geo.mode = "off"`; без секції `[geo]` нічого не змінюється.
- Відмова — до перевірки пароля, до каталогу й до лічильників хибних паролів (як у §44.4). Сторінка користувача й консоль відповідають так само й за той самий час, що на хибний пароль: без пояснень і контактів; спроба рахується лише за адресою. LDAP і RADIUS — `lock_response`; API — `403` до перевірки токена.
- Не перевіряються: `geo.allow_cidrs`, внутрішні, локальні й службові адреси. Вимикачі `portal`, `console`, `api` і `profile.<name>.geo` діють і для переліків.
- Винятки для людей (§44.5) стосуються лише країн; для адрес організації — `allow_cidrs`.
- Зміна дії на `"refuse"` показує, кого вона відріже (§44.3), і не застосовується, якщо закриває адресу самого адміністратора. `aldapctl geo off` вимикає й переліки.
- Завантаження — раз на добу, не частіше ніж раз на годину; правила з'єднання — ті самі, що в §44.2 і §31.8. Новий перелік замінює чинний лише після перевірок: файл цілий і в межах розміру; формат розпізнано; кількість мереж не менша за половину чинної; немає мережі, ширшої за `/8` для IPv4 і `/16` для IPv6. Заміна атомарна.
- Перелік не оновлюється три доби або не пройшов перевірок — працює чинний; тривога для `admin` (§42.2) і подія `geo_list_failed{source, reason}`. Успіх — `geo_list_updated{source, networks}`.
- Події входу мають поле `flags`, коли адреса є хоча б в одному переліку; `geo_blocked` має поле `flag`. «Події» й історія входів відбирають за ознакою.
- Ознаки адреси зберігаються разом із входом і стільки ж (§47.6); повідомлення, реєстр обробки й копія даних їх називають (§44.7).
- У першій версії немає: відкритих проксі й правил за номером автономної системи (доступні бази — під CC BY-SA або з ключем), міста (§47.8), онлайн-сервісів перевірки адреси — з ними адреса людини виходила б назовні.
- Умови кожного джерела сесія етапу перевіряє в офіційному джерелі й записує в `docs/geo.md` і «Ліцензії». Джерело, умови якого такого використання не дозволяють, до типових не входить: це питання власникові.
- Межі (`docs/limitations.md`, `docs/THREAT_MODEL.md`): переліки неповні й запізнюються; це додатковий шар, а не заміна паролю, 2FA й лімітам.

### 44.10 Власні джерела переліків
- Адміністратор додає власне джерело `[[geo.source]]`: `name`, `url`, `flag` (одна з ознак §44.9 або власна назва), `every` (дефолт `"24h"`, не менше `"1h"`), `enabled`. Типові джерела — такі самі записи: кожне можна вимкнути.
- Формати: адреса чи мережа в рядку (коментарі після `#` і `;`), перший стовпець CSV, діапазони «від — до», рядки JSON з полем `cidr`; стиснення gzip і zip. IPv4 і IPv6.
- Лише `https://`; внутрішні адреси й переспрямування на них відхиляються; межа розміру; у журналах і подіях — лише вузол (§31.8). Адреса з ключем доступу зберігається як секрет: консоль її не показує, лише замінює (§33.5).
- Нове власне джерело починає з `"mark"`. Перехід на `"refuse"` — критична зміна (§33.5): `admin`, свіжий код 2FA, попередній показ входів за останні 30 днів, які вона зачепила б.
- Перелік, що накриває адресу самого адміністратора, і мережа, ширша за межу §44.9, не застосовуються.
- Сторінка джерел у консолі й `aldapctl geo sources` показують для кожного: час останнього оновлення, кількість мереж, останню помилку; дія «Оновити зараз» (§29.9).
- Ліцензію власного джерела перевіряє організація; форма каже про це.
- Онлайн-сервіси, які питають про кожну адресу окремо, не підтримуються.

---

## 45. Рішення після повторного аудиту (етапи 38f і 38g)

Повторний аудит Stage 38e дав вердикт «НЕ МОЖНА» (`docs/AUDIT.md`). Тут — рішення власника, як закінчити роботу до версії 1.0. Знахідки названо лише номерами N56–N86 (§24.8).

### 45.1 Порядок до версії 1.0
- **Stage 38f** виправляє всі високі й середні знахідки й закриває незавершену перевірку: N56–N86. Кожна має тест, що падає без виправлення.
- **Stage 38g** — окрема сесія, яка не писала виправлень. Вона перевіряє лише ці виправлення: тести знахідок, перегляд різниці коду, сусідні шляхи того самого коду, чотири додаткові перевірки входу з її завдання. Запуск блокує лише невиправлена знахідка з N56–N86, перевірка, якої не зроблено, або нова критична чи висока вада в самих виправленнях.
- Після вердикту «МОЖНА ЗАПУСКАТИ» — версія 1.0.0 за командою власника (§24.7), далі SSO (§46).
- Перевірка Stage 38g дала вердикт «НЕ МОЖНА»: далі — Stage 38h і Stage 38i (§47.1).
- Це одноразовий відступ від §24.8: «Повторний аудит» проходить увесь план знову, а «Якість версії 1.0» вимагає виправити кожну знахідку. Причина: SSO вже потрібен, а решта знахідок не блокує запуску. Прийнятий ризик: у коді, якого виправлення не торкнулися, можуть лишитися незнайдені вади. Увесь код знову перевіряє Stage 40.
- Для дальших аудитів §24.8 діє без змін.

### 45.2 Що відкладено
- Низькі й довідкові знахідки Stage 38e і вимоги ASVS, виконані частково, — після версії 1.0, разом із виправленнями за аудитом Stage 40, не пізніше **2027-06-30**.

### 45.3 Вимоги, які уточнюють виправлення
- Коли виправлення змінює поведінку, вимогу в цей документ вносить той самий PR, що й виправлення: описана раніше, вона назвала б ваду. Сценарій `TESTING.md` — так само.
- Зміну, яку помітить застосунок, скрипт чи адміністратор, названо в `CHANGELOG.md` з дією під час оновлення.

### 45.4 Документи не запускають тестів дарма
- Документ-запис — `docs/AUDIT.md`, `docs/STATE.md`, `docs/DECISIONS.md`, `TASKS.md` — не читає жоден тест, код чи збірка: зміна запису ніколи не запускає повний CI. Таблиця «Шлях пароля каталогу на сторінку» переходить із `docs/AUDIT.md` у `docs/vault.md`, розділ «User page», англійською; у `docs/AUDIT.md` на її місці — посилання. Висновок, його умови й назва розділу не змінюються.
- PR, у якому змінено лише документи, а серед них є такий, що його читає тест (`read_by_code` у `scripts/changes.sh`), запускає тести, які звіряють документи з кодом, і завдання «privacy, secrets, docs», а не весь CI: код той самий, що й у базовому коміті. Неясний випадок — повний CI.
- Перелік таких документів і їхніх тестів — в одному місці. Тест падає, коли документ із переліку не має свого тесту або запис потрапив до переліку.
- PR, який змінює хоч один файл коду, збірки чи налаштування CI, проходить повний CI, як і досі.

---

## 46. SSO: вхід у застосунки через Insigno (етап 39)

Людина входить один раз на сторінці користувача, а застосунки пускають її без нового введення пароля. Insigno — постачальник входу для OpenID Connect і SAML 2.0. Основний пароль застосунки не бачать і не зберігають.

### 46.1 Основне
- `[sso] enabled = false` за замовчуванням: без нього немає ні нових адрес, ні нових значень за замовчуванням, поведінка й golden `proxy` не змінюються.
- Працює в усіх режимах, де є сторінка користувача. Потрібні `[store]` і `web.portal.base_url`: ця адреса — адреса постачальника входу, і після підключення застосунків її зміна вимагає змінити налаштування кожного з них (консоль попереджає).
- **Протокол обробляє ядро.** Ключі підпису, коди, токени, сеанси й рішення «пустити чи відмовити» не виходять із ядра; `aldap-web` лише передає запит і відповідь (заборона 11).
- Вхід один для всіх: ім'я й пароль → код 2FA → застосунок. Кроки не налаштовуються; конструктора входу, скриптів і виразів у налаштуваннях немає. Нова поведінка — окреме рішення й код із тестами.
- Алгоритми, строки кодів і токенів, PKCE — сталі безпечні значення без вибору.
- Бібліотеки — `github.com/zitadel/oidc` і `github.com/zitadel/saml` (Apache-2.0). Код самого продукту ZITADEL має ліцензію AGPL-3.0: його не копіювати й не переносити.
- Перевірки, від яких залежить безпека (§46.7, §46.8), мають тести в цьому репозиторії, навіть коли їх робить бібліотека.

### 46.2 Сеанс
- Сторінка входу одна, і сеанс один: сеанс сторінки користувача — це й сеанс SSO.
- Коли `[sso] enabled = true`: `web.portal.session_max` за замовчуванням `"9h"`, `web.portal.session_idle` — `"0s"` (без обриву за бездіяльністю: поки людина працює в застосунку, Insigno її не бачить). Без SSO — чинні `"1h"` і `"10m"`.
- Межі `session_max` — від `"15m"` до `"720h"`; понад `"24h"` — попередження біля поля й в `aldap check`, без заборони. `session_idle` — `"0s"` або від `"1m"` до значення `session_max`.
- Заміна cookie сеансу (§36.6) діє і без обриву за бездіяльністю. Cookie лишається `SameSite=Strict`: запит, що прийшов з іншого сайту, отримує сторінку Insigno, яка продовжує вхід уже зі свого сайту.
- Консоль адміністратора не змінюється: власний вхід, власний сеанс, SSO її не відкриває.
- Застосунок може просити новий вхід (`prompt=login`, `max_age`, `ForceAuthn`): сторінка просить пароль і код знову.

### 46.3 Повторне підтвердження
- Довгий сеанс на залишеному комп'ютері не дає змінити доступ: чутливі дії просять пароль і код 2FA (без підключеної 2FA — пароль). Підтвердження діє 10 хвилин.
- Просять: зміна пароля; створення пароля застосунку; підключення й заміна 2FA; завантаження копії своїх даних; завершення інших своїх сеансів (§42.14). Зміна пароля завжди просить чинний пароль, навіть у межах 10 хвилин.
- Не просять: відкрити застосунок, переглянути сторінку, відкликати пароль застосунку, «Вийти».
- Підтвердити чужий для цього браузера вхід (§36) і відкрити вікно «наперед» (§36.5) можна, лише якщо пароль і код введено не раніше ніж годину тому; інакше сторінка просить їх знову. Відхилити вхід можна завжди.
- Перевіряє ядро. Після підтвердження сеанс має новий ідентифікатор (§43.8), а адресою для дій другого фактора (§36.6) стає адреса, з якої підтверджено.

### 46.4 Вимога 2FA
- `[sso] require_2fa = true` за замовчуванням: у застосунок через SSO пускає лише сеанс, у якому введено код 2FA. `profile.<name>.sso.require_2fa = "" | "on" | "off"` переважає загальне значення; `""` — як загальне.
- Знята вимога — попередження біля поля, рядок у «Слабших налаштуваннях» «Огляду» і в `aldap check`. Зміна — критична (§33.5).
- Людина без 2FA бачить пояснення й кнопку підключення; після підключення вхід у застосунок продовжується. Коли самостійне підключення закрите (§35.4), сторінка каже звернутися до ІТ.
- Коли довірені браузери ввімкнено (етап 42), другим фактором є й підпис довіреного браузера (§39.3).

### 46.5 Застосунок: два незалежні способи входу
- Окремих типів застосунків немає. Застосунок — це `profile.<name>` з одним способом входу або з обома:
  - «Вхід паролем (LDAP)» — як досі, коли є `listen`;
  - «Вхід через Insigno (SSO)» — коли є таблиця `[profile.<name>.sso]`. Застосунок лише з SSO не має `listen`.
- Спільні для обох способів: назва, блокування людини, строки неактивності (§34; вхід через SSO рахується входом у застосунок), перелік у консолі.
- Ключі `[profile.<name>.sso]`:

| Ключ | Значення |
|---|---|
| `protocol` | `"oidc"` або `"saml"`, обов'язковий |
| `access`, `access_groups` | `"none"` (дефолт), `"groups"` чи `"all"`; групи — повні DN |
| `require_2fa` | §46.4 |
| `groups` | групи, назви яких отримує застосунок (§46.6) |
| `show` | показувати в розділі «Застосунки», дефолт `true` |
| `start_url` | адреса, яку відкриває плитка |
| `redirect_uris`, `post_logout_redirect_uris`, `backchannel_logout_uri`, `client` (`"confidential"` чи `"public"`), `client_secret_hash[_file]` | лише `oidc` (§46.7) |
| `entity_id`, `acs_url`, `slo_url`, `name_id` (`"mail"` чи `"login"`), `request_cert_file`, `idp_initiated` | лише `saml` (§46.8) |

- **Новий застосунок не доступний нікому**, доки адміністратор не вибере групи або «усі». У застосунку з обома способами людина мусить ще й входити в його вибірку (`bases`, `filter`).
- Стан доступу (пароль, блокування, вимкнення, кінець доступу) ядро перевіряє під час кожного входу в застосунок і кожного оновлення токена, а не лише на початку сеансу.
- SSO-застосунок додають однією формою в консолі, у CLI або у файлі. Форма показує, що вписати в застосунку: адреси, ідентифікатор, сертифікат. Секрет показано один раз.
- Консоль дає вибрати, які паролі приймає застосунок (`password`: пароль Insigno, окремий пароль застосунку, обидва), і для застосунку, створеного в консолі. Попередження §43.12 лишається біля вибору; речення «додайте застосунок у файлі конфігурації» з форми зникає.
- Усі ключі, крім назви, значка, `show` і `start_url`, — критичні зміни (§33.5).
- **Значок.** Типово — перша літера назви. Адміністратор може вибрати значок із вбудованого набору або завантажити власний:
  - лише PNG і JPEG, тип — за вмістом файлу; SVG і посилання на інші сайти не приймаються;
  - розмір файлу й сторони картинки обмежено до розбору; ядро перемальовує картинку й зберігає лише власну копію PNG без метаданих, у сховищі, разом із резервною копією;
  - віддається з постійним типом і `nosniff`;
  - завантажує лише `admin` зі свіжим кодом 2FA; подія.

### 46.6 Що отримує застосунок
- Постійний ідентифікатор людини, логін, ім'я, пошту й назви лише тих груп, які вибрав адміністратор. Решти даних — ні. Застосунок OpenID Connect отримує лише те, про що просить (`openid`, `profile`, `email`, `groups`).
- Ідентифікатор (`sub`) — випадковий; ядро створює його під час першого входу людини через SSO і зберігає. Він не змінюється після перейменування, переміщення, зміни `id_attribute` чи перенесення в `standalone` і ніколи не видається вдруге.
- Групи порівнюються за повним DN у тій самій канонічній формі, що й ролі консолі.
- Поле, яке людина змінює сама (§25.5), не може бути ознакою входу (`name_id`), а пошта з такого поля йде в токен як неперевірена. Однакова ознака входу у двох людей — відмова обом і тривога.

### 46.7 OpenID Connect
- Лише код авторизації з PKCE (`S256`), для кожного застосунку, також із секретом. Застосунок, що не вміє PKCE, не підключається; `docs/sso.md` каже про це.
- Немає: неявного входу, входу паролем через токен, коду пристрою, обміну токенів, самостійної реєстрації застосунків.
- Код: одноразовий, до 60 секунд, прив'язаний до застосунку, адреси повернення, PKCE і сеансу. Повторний код — відмова, відкликання виданих за ним токенів і подія.
- Адреса повернення — лише точний збіг із налаштованою, `https://` (виняток — loopback для застосунку на комп'ютері). Невідомий застосунок або чужа адреса — сторінка помилки Insigno, без переходу.
- ID token — підпис `RS256`, ключ RSA від 3072 бітів, діє 10 хвилин. Алгоритм задає ядро, а не токен чи запит. Access token — непрозорий, 10 хвилин, діє лише для даних про людину в Insigno.
- Refresh token — лише коли застосунок просить `offline_access`; прив'язаний до застосунку й сеансу, живе не довше за сеанс, замінюється щоразу. Повторне використання колишнього відкликає весь ланцюжок; подія.
- Секрет застосунку створює ядро (32 випадкові байти) й показує один раз; у сховищі — лише хеш. Застосунок без секрету (`client = "public"`) — лише з PKCE.
- Невдалі перевірки секрету рахуються за застосунком і адресою й не впливають на вхід людей.
- Ключ підпису ядро замінює раз на рік або за командою адміністратора; колишній лишається серед відкритих ключів, доки діють підписані ним токени.

### 46.8 SAML 2.0
- Вхід починає застосунок: запит через перехід або форму; відповідь — лише формою на `acs_url` з налаштувань. Інша адреса в запиті — відмова.
- Запит на вхід — лише прохання: за непідписаним запитом ядро нічого, крім входу, не робить. З `request_cert_file` приймаються лише підписані запити.
- Підписано і відповідь, і твердження; лише SHA-256 і новіші, підпис чи геш SHA-1 — відмова. Твердження діє 5 хвилин, названо застосунок, адресу й запит, на який воно відповідає.
- Розбір XML: межа розміру до розбору, без DTD і зовнішніх сутностей; fuzz.
- Запит атрибутів і отримання твердження за посиланням (artifact) вимкнено.
- `idp_initiated = false` за замовчуванням. Для застосунку, що не вміє починати вхід, адміністратор умикає вхід від Insigno, з попередженням; відповідь тоді надсилається лише після натискання людини — плитки або кнопки «Відкрити», а не за самим посиланням.
- У кожного застосунку свій ключ і сертифікат: заміна не зачіпає інших. Попередження — за 60 днів до кінця строку; на час заміни консоль показує обидва сертифікати.

### 46.9 Сторінка користувача
- Та сама адреса, той самий вхід і дизайн (§40, заборона 16). Після входу — два розділи: «Застосунки» (перший) і «Обліковий запис» (наявна сторінка). Перемикач — під шапкою; заголовок обох розділів — ім'я людини й логін; «Вийти» — в обох.
- Немає жодного доступного застосунку для показу — одразу «Обліковий запис», без перемикача.
- «Застосунки» — плитки зі значком і назвою, по дві в ряд на телефоні й по три на комп'ютері. Лише застосунки, до яких людина має доступ. Натискання відкриває застосунок уже з входом; прихований зі списку застосунок відкривається зі своєї адреси.
- Над плитками — те, що чекає людину: запит «Підтвердити вхід», строк пароля, пароль із витоку, відповідь на запит щодо даних. Без 2FA, коли вона потрібна, — блок «Спершу підключіть 2FA», а плитки із замком не відкриваються.
- Вхід, розпочатий у застосунку: сторінка входу називає застосунок. Обов'язкові кроки (повідомлення про обробку, новий пароль, 2FA) — до переходу; після них вхід продовжується.
- Немає доступу: «У вас немає доступу до застосунку «…»» і контакти ІТ; у застосунок людина не повертається.
- Перехід у застосунок робить окрема сторінка відповіді, бо політика сторінок забороняє надсилати форми на інші сайти. Для форми SAML політика цієї однієї сторінки називає лише адресу цього застосунку. Без скриптів — кнопка «Продовжити».
- Вхід, кнопки й вихід працюють без скриптів (§20.3).
- Посилання на зміну пароля AD з'явиться в етапі 45; подробиці власник визначає до нього.

### 46.10 Вихід і втрата доступу
- **«Вийти» в Insigno** завершує цей сеанс і надсилає кожному застосунку, відкритому з нього, вимогу завершити свій: OpenID Connect — запит від ядра до `backchannel_logout_uri`; SAML — запит через браузер на `slo_url`. Прихованих вікон із застосунками немає.
- **«Вийти» в застосунку** веде на Insigno, і сторінка питає, чи вийти також з Insigno та решти застосунків. Без відповіді людини сеанс не завершується, хто б не прислав запит.
- Застосунки, які не вміють виходити або не відповіли, сторінка називає: «Ще відкрито: … Вийдіть там окремо».
- Сеанси на інших пристроях тривають; для них — «Де відкрито» (§42.14).
- **Блокування, вимкнення, кінець доступу, вихід із групи:** Insigno одразу перестає пускати й завершує сеанси людини, а застосункам, у які вона входила за час `session_max`, надсилає вимогу завершити всі її сеанси. Цей перелік — у сховищі: перезапуск ядра його не губить. Застосунок, який вимоги не підтримує, тримає людину до кінця власного сеансу; консоль називає такі застосунки до блокування й після нього.
- Запит до `backchannel_logout_uri`: лише адреса з налаштувань, `https://`, без переходів, з межею часу й трьома спробами; невдача — подія й рядок на картці людини.

### 46.11 Консоль, події, збої
- Консоль і CLI мають ті самі дії (§29.9): застосунки, ключі, сертифікати, перевірка налаштувань застосунку, завершення сеансів людини.
- Сторінка застосунку показує останні входи через SSO й останню відмову з причиною людською мовою: чужа адреса повернення, немає доступу, немає 2FA, невірний секрет.
- Події: `sso_login`, `sso_logout` (low); `sso_denied`, `sso_client_denied`, `sso_logout_failed` (medium); `sso_token_reused`, `sso_key_changed` (high). У жодній немає кодів, токенів і секретів (`TestNoSecretsInOutput`). Входи й відмови йдуть в історію входів (§38.5).
- Замкнене сховище або немає зв'язку з ядром — сторінка каже, що вхід у застосунки тимчасово недоступний; відкриті сеанси застосунків тривають. `docs/sso.md` радить мати в кожному застосунку запасного адміністратора з власним паролем.

### 46.12 Персональні дані, відступи, межі
- Застосунки SSO — одержувачі даних: повідомлення (§27.2), реєстр (§27.7) і копія даних (§27.3) називають застосунок і поля, які він отримує. Новий застосунок чи нове поле позначає повідомлення як застаріле. Форма нагадує про розділ «Передача за межі країни», якщо застосунок працює поза організацією.
- Нові дані: ідентифікатор людини для застосунків — доки акаунт не знеособлено; перелік застосунків для вимоги вийти — не довше за `session_max`; входи — строк історії входів.
- З етапу 39 до прийнятих відступів §43.10 додається 7.3.1: сеанс сторінки користувача за замовчуванням не обривається за бездіяльністю. Чому: інакше SSO переривався б під час роботи; чутливі дії захищає §46.3, а обрив можна задати.
- Перед першим відкриттям застосунку людину не питають: повідомлення про обробку даних одне (§47.2). Відступ від ASVS 7.6.2 і 10.7.1 — у §43.10.
- Застосунок SSO — одержувач даних із місцем (§47.5): без місця не зберігається, а збережений раніше закритий. Форма й повідомлення кажуть, що застосунок сам бачить IP-адресу людини.
- Межі, які називають `docs/THREAT_MODEL.md` і `docs/limitations.md`: ключ підпису відкриває всі застосунки, тому лежить лише в ядрі; недоступний Insigno зупиняє нові входи в усі застосунки; власний сеанс застосунку Insigno не бачить.

### 46.13 Zimbra
Приклад у `docs/sso.md`; кожен пункт власник перевіряє на тестовому домені до ввімкнення для людей.
- Один застосунок з обома способами: SAML — для вебпошти; LDAP з окремим паролем застосунку (`password = "per_profile"`) — для поштових програм і телефонів. SAML є лише в платному виданні.
- `name_id = "mail"`: пошта точно збігається з основною адресою скриньки; скринька вже існує; вхід за псевдонімом не працює.
- Перевірка пароля — лише зовнішня, без повернення до локальних паролів (`zimbraAuthFallbackToLocal` вимкнено).
- Звичайна сторінка входу вебпошти лишається доступною за прямою адресою, і пароль застосунку відкрив би її без 2FA: цю адресу закриває зворотний проксі перед Zimbra.
- Перевірку призначення твердження (audience) у налаштуваннях SAML Zimbra не вимикати, хоча деякі посібники це радять.
- Перевірити: хто починає вхід (чи потрібен `idp_initiated`), вихід, IMAP, SMTP, ActiveSync; лише випуск, який виробник підтримує.

---

## 47. Персональні дані, події й одержувачі даних перед версією 1.0 (етапи 38h і 38i)

Рішення власника від 2026-12-27. Перевірка Stage 38g дала вердикт «НЕ МОЖНА» (`docs/AUDIT.md`). Разом із її виправленнями до версії 1.0 закриваються прогалини щодо персональних даних і подій. Знахідки названо лише номерами (§24.8).

### 47.1 Порядок до версії 1.0
- **Stage 38h** виправляє N58 до кінця й N87–N91, перевіряє N108 і реалізує §47.2–§47.8. Кожна знахідка має тест, що падає без виправлення.
- **Stage 38i** — окрема сесія, яка не писала Stage 38h. Вона перевіряє лише зміни Stage 38h: тести знахідок, різницю коду від коміту, перевіреного Stage 38g, сусідні шляхи того самого коду, нові сторінки й виклики, вимоги ASVS, яких торкнулися зміни. Вердикт — за §24.8. Виправлень сесія не робить.
- Після вердикту «МОЖНА ЗАПУСКАТИ» — версія 1.0.0 за командою власника (§24.7), далі SSO (§46).
- Одноразовий відступ §45.1 поширюється на Stage 38i з тієї самої причини.
- N92–N107 — низькі й довідкові знахідки перевірки Stage 38g: за §45.2, не пізніше 2027-06-30.

### 47.2 Одне повідомлення, без сторінок згоди
- Людина читає одне повідомлення про обробку даних (§27.2) один раз для всього: сторінки користувача, застосунків LDAP, RADIUS і SSO, історії входів, блокувань, довірених браузерів. Окремих сторінок згоди немає: ні перед першим відкриттям застосунку (§46), ні для IP-адреси, ні для власного пристрою.
- Чому: підстава обробки — законний інтерес володільця (ст. 11 ч. 1 п. 6 Закону), а не згода. Згода працівника роботодавцеві не вважається вільною, тож сторінка згоди нічого не додає.
- Власний пристрій людини обробляється так само, як робочий. Insigno бачить лише те, що надсилає браузер чи застосунок: IP-адресу, тип браузера, а з етапу 42 — ключ довіреного браузера. Повідомлення каже про це.
- Кнопка під повідомленням — «Прочитано» (раніше «Ознайомлений»). Запис той самий: акаунт, версія, час; записи, зроблені раніше, чинні.
- Посилання в нижньому рядку — «Правила користування» (раніше «Умови користування»), необов'язкове: `web.portal.terms_url`. Це документ організації; чи людина його відкривала, Insigno не записує.
- Відступ від ASVS 5.0.0 7.6.2 і 10.7.1 — у §43.10, діє з етапу 39.

### 47.3 Що повідомлення каже людині
Автоматичні розділи (§27.2) доповнюються:
- «Хто обробляє» — назва володільця, юридична адреса, контакт для звернень щодо даних (§47.4).
- «Які дані» — історія входів і події про людину: час, застосунок, IP-адреса, результат, причина відмови; з етапу 41 — країна й ознаки адреси; строк (§47.6).
- «Мета і підстава» — «облік людей, які мають доступ, і вхід до робочих застосунків» (раніше «облік працівників»): доступ мають не лише працівники.
- «Автоматичні рішення» — новий розділ: блокування після хибних спроб, за неактивність, а з етапу 41 — за адресою; що для цього береться; як зняти блокування; право знати механізм автоматичної обробки й право на захист від автоматизованого рішення (ст. 8 ч. 2 п. 12 і 13 Закону).
- «Кому передаються» і «Передача за межі країни» — з одержувачів і їхніх країн (§47.5), зокрема приймачі подій.
- Тест звіряє види записів сховища, що містять дані людини, з розділами повідомлення, реєстру обробки (§27.7) і копії даних (§27.3): вид без рядка в них — тест падає.

### 47.4 Без чого версію не опублікувати; де видно повідомлення
- Версія повідомлення не публікується без трьох значень: назви володільця (`privacy.controller_name`), юридичної адреси (`privacy.controller_address`, нове поле) і контакту для звернень щодо даних (`privacy.contact`, стає обов'язковим; консоль радить адресу електронної пошти). Консоль, CLI й API кажуть, чого бракує.
- На чинному встановленні опублікована версія лишається чинною, входи працюють; «Відповідність» (§27.8) показує прогалину, доки значень немає.
- Де стоять сервер і резервні копії, Insigno не питає й не публікує: це може бути комерційною таємницею. Розділ «Де зберігаються» необов'язковий. Вважається, що дані — у країні володільця.
- Виняток: сервер або резервні копії розміщує інша компанія за кордоном. Тоді вона — одержувач за §47.5 з видом «постачальник розміщення», країною й підставою; назви місця й адрес повідомлення не містить.
- `/notice` без входу закрито: відповідь така сама, як для сторінки, якої немає. Посилання в нижньому рядку є лише після входу. Сценарій посилання для пароля показує повідомлення, як і досі (§27.2).
- Консоль (`admin`): «Надрукувати або зберегти чинну версію», обома мовами — для людей, які не можуть увійти.
- `docs/legal.md`: контакт для звернень щодо даних має бути відомий людям і поза Insigno.

### 47.5 Одержувачі даних і країна
- Одержувач — кожен, кому Insigno віддає дані людей:
  - застосунок: профіль LDAP, клієнт RADIUS (етап 43), застосунок SSO (етап 39);
  - приймач подій: `[events.syslog]`, `[[events.webhook]]`, `[events.stdout]` із подіями (§47.6);
  - токен API, чиї права дають читати дані людей або події про них; перелік таких прав — у коді, в одному місці;
  - система, що показує запити на підтвердження входу (§36);
  - постачальник розміщення (§47.4).
- Канали сповіщень `[notify]` персональних даних не отримують (§3.4) і одержувачами не є. `[events.file]` — файл на тому самому сервері, не одержувач.
- Кожен одержувач має місце — ключ `data_location`: `"own"` — «на серверах організації», тобто в країні володільця, або код країни ISO 3166-1 alpha-2.
- Країна з переліку — держави Європейської економічної зони й держави, що приєдналися до Конвенції Ради Європи № 108 (ст. 29 Закону), — підстави не потребує. Для іншої країни потрібна підстава `transfer_basis` — текст, наприклад номер договору (ст. 29 ч. 4 Закону). Перелік країн — у коді, в одному місці, з датою й джерелом; `docs/legal.md` його називає.
- Російська Федерація й Республіка Білорусь не приймаються з жодною підставою.
- Одержувач без місця або без потрібної підстави даних не отримує:
  - застосунок: вхід і пошук дістають ту саму відповідь і за той самий час, що людина без доступу до застосунку; запиту до каталогу немає; хибною спробою це не рахується; причину називають історія входів і події;
  - приймач подій не отримує нічого;
  - токен API — `403`;
  - нового одержувача без місця консоль, CLI й API не зберігають.
- Адміністратор бачить це одразу:
  - тривога (§42.2) і рядок «Огляду» з кількістю закритих одержувачів;
  - позначка на одержувачі з дією «Вказати»;
  - `aldap check` — помилка з назвою ключа й код виходу 1; перевірка охоплює й одержувачів, заданих у консолі, а коли сховище замкнене — каже, що їх не перевірено;
  - журнал сервера — помилка під час старту й перечитування та раз на годину з кількістю відмов;
  - подія `recipient_blocked` рівня high, повтори зведено.
- Ядро з таким одержувачем стартує: закритий лише він.
- Правило діє й на чинних встановленнях: після оновлення одержувач без місця закритий. Тому порядок оновлення — спершу `aldap check` нової версії на чинних налаштуваннях; `CHANGELOG.md` називає це першим рядком, `docs/operations.md` — у порядку оновлення.
- У `proxy`, де розділ персональних даних не діє (§27.1), одержувач без місця працює, як досі; `aldap check` дає попередження. Режим `proxy` не змінюється.
- Місце й підставу задає лише `admin`; зміна — подія `recipient_changed{kind, name, by}` і запис у журналі значень (§42.3). Зміна позначає повідомлення застарілим.
- З етапу 41 заявлена країна застосунку порівнюється з країною його адреси за базою (§44); розбіжність — попередження, не відмова.

### 47.6 Події: один запис, одне місце, один строк
- Усе, що показує сторінка «Події», зберігається у сховищі: входи, відмови, блокування, зміни паролів і 2FA, атаки, дії адміністраторів, зміни налаштувань, службові події (каталог, сховище, сертифікати, резервні копії). Після перезапуску сторінка, `aldapctl events` і `GET /v1/events` показують те саме, що до нього. Вид події, який не зберігається, названо в коді в переліку винятків із причиною.
- Строк один — `privacy.signin_history_days`; дефолт стає `365` (був `90`), межі ті самі. Задане раніше значення не змінюється. Значення менше за 365 і `0` — попередження в «Слабших налаштуваннях», у «Відповідності» й в `aldap check`.
- Чому рік: записи про операції з даними зберігаються рік після кінця року запису (п. 3.11 Типового порядку); звичайний строк журналів безпеки — 12 місяців.
- Записи — під ланцюжком і печаткою (§43.6): події у сховищі мають один ланцюжок, історія входів — його частина.
- Обсяг обмежено. Однакові події зводяться, як у §38.5; кожен вид має межу за годину, понад неї — лише лічильник. Справжні хибні паролі мають власну межу, окрему від відмов до перевірки пароля: повінь відмов їх не ховає. Лічильники за годину мають спільну межу для всіх адрес. Пам'ять виявлення атак має спільну межу для всіх адрес; історія заблокованої адреси не росте.
- Буфер у пам'яті (`events.buffer_size`) лишається для відкритого потоку подій.
- Журнал контейнера (stdout) містить лише технічні повідомлення: без імен людей, DN і адрес клієнтів. `[events.stdout]` за замовчуванням вимкнено (було ввімкнено); увімкнений — це приймач подій з місцем за §47.5. Що пише технічний журнал, називає `docs/operations.md`.
- `[events.file]` вимкнено, як і досі. Увімкнений — пише файл на добу й видаляє файли, старші за той самий строк; `max_size_mb` і `max_files` лишаються верхньою межею. Ланцюжок файлу не змінюється.
- Пересилання подій на окремий сервер (`[events.syslog]`, `[[events.webhook]]`) за замовчуванням вимкнено. Доки жодного приймача не налаштовано — попередження в «Слабших налаштуваннях», у «Відповідності» й в `aldap check`: копії журналів на окремій системі немає (ASVS 5.0.0, 16.4.3). Це попередження, не тривога.
- Черги приймачів подій обмежено й обсягом у байтах, не лише кількістю.
- Повідомлення, реєстр обробки, копія даних і знеособлення охоплюють ці записи, як історію входів (§38.5): копія даних людини містить події про неї; знеособлення прибирає ім'я.
- У `proxy` без `[store]` нічого з цього не змінюється: є буфер у пам'яті, дефолт `[events.stdout]` — як досі.
- Печатки пишуться в теку `privacy.seal_dir`, резервні копії — у `store.backup.dir`, як і досі; зберігання їх на окремому сервісі — Stage 47b, ТЗ не записано.

### 47.7 Хто не прочитав повідомлення
- Консоль (`admin`): перелік людей, які мають доступ і не прочитали чинної версії; вивантаження CSV — з кодом 2FA й записом у журналі дій з персональними даними (§27.6); адреса сторінки користувача для розсилки, без кодів і імен.
- «Відповідність» показує кількість таких людей як прогалину.
- Застосунки таким людям не закриваються: вхід через LDAP і RADIUS від прочитання не залежить. Сторінка користувача показує повідомлення після входу, як і досі (§27.2).

### 47.8 Про місце входу — лише країна
- Про місце входу зберігається лише країна (етап 41). Міста, координат, карти входів і звіту про пересування немає й не додається. RADIUS не зберігає назви точки доступу й порту (§37.5).
- Чому: «місцеперебування та/або шляхи пересування» — дані, обробка яких становить особливий ризик (Порядок повідомлення, наказ Уповноваженого № 1/02-14, п. 1.2). За роз'ясненнями Уповноваженого місцеперебування — це місце, де людина була в певний час; країна входу такого місця не називає, точне місце — називало б.
- Поля каталогу «місто» й «адреса» лишаються полями каталогу: із входами вони не поєднуються, а які поля отримує застосунок, обирає профіль.
- Ознаки «підрядник» немає: правила однакові для всіх людей, які мають доступ.
- `docs/legal.md` — пам'ятка для організації, не юридична порада:
  - оцінка законного інтересу для історії входів, блокувань і перевірки адреси;
  - власні пристрої людей;
  - чому повідомляти Уповноваженого про обробку не потрібно і три випадки, коли це змінюється: зберігання точного місця; використання входів, щоб контролювати, де була людина; точне місце людей поза трудовими відносинами;
  - передача за кордон (ст. 29 Закону) і як її показують налаштування §47.5;
  - контакт для звернень щодо даних і друкована версія повідомлення (§47.4).
