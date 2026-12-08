# ALDAP — Технічне завдання

**ALDAP** — LDAP-проксі з віртуальним каталогом, захистом від перебору облікових даних та телеметрією для IDS/IPS.
Стоїть між застосунками (LDAP-клієнтами) та Active Directory / будь-яким LDAPv3-сервером.
Застосунок бачить лише той каталог, який описано у профілі, і ніколи не має прямого доступу до AD.

Ліцензія: **MIT**. Мова: **Go**. Конфіг: **TOML**. Контейнер: **Docker Hardened Images (DHI)**.

Версія ТЗ: 2.0 (2026-12-07): режими `proxy` і `vault`, власні паролі, копія каталогу на диску, блокування ALDAP, код 2FA, панель адміністратора і сторінка користувача (§15–§24); оновлено §0–§2. 1.2 (2026-12-06): `DOMAIN\user` і sAMAccountName без домену прив'язуються за DN акаунта, знайденого за sAMAccountName; `user_bind.default_domain` не діє (§4.3). 1.1 (2026-12-06): додано `profile.<name>.sources` — фільтр окремого піддерева (§3.3, §4.2, §4.4, §5.1).

---

## 0. Терміни

| Термін | Значення |
|---|---|
| **Upstream** | Реальний каталог: AD DC або інший LDAP-сервер. Може складатись із кількох серверів (failover). |
| **Profile** | Опис одного застосунку-клієнта: порт, TLS, upstream, правила віртуальної бази, ліміти. |
| **Virtual base** | Дерево DN, яке бачить клієнт (напр. `ou=app,dc=aldap`). В AD його не існує. |
| **Virtual group** | Група, яку ALDAP збирає сам за фільтром/з груп AD і віддає клієнту як звичайний `groupOfNames`/`group`. |
| **Client bind** | Локальний логін/пароль застосунку для сервісного bind'у до ALDAP. До AD не має стосунку. |
| **User bind** | Bind кінцевого користувача (UPN/sAMAccountName/DN + пароль), який ALDAP прокидає в upstream. |
| **Event** | Структурована JSON-подія аудиту (схема `aldap.event.v1`). |
| **Lock** | Тимчасове блокування акаунта або IP усередині ALDAP (не в AD). |
| **Mode** | Режим роботи ядра: `proxy` або `vault` (§15). |
| **Local password** | Власний пароль акаунта в ALDAP (режим `vault`); до каталогу стосунку не має. |
| **Directory copy** | Копія вибірки профілю з каталогу; у `vault` зберігається на диску (§17). |
| **Block here** | Блокування ALDAP: рішення адміністратора, сильніше за стан у каталозі (§17.4). |
| **Password link** | Одноразове посилання для встановлення пароля, яке створює адміністратор (§18.5). |
| **2FA code** | Код із застосунку-автентифікатора (TOTP, §19). |
| **Admin panel**, **User page** | Вебконтейнер `aldap-web` у ролі `admin` і `portal` (§20–§22). |
| **Keyholder** | Окремий сервіс, що зберігає другу половину ключа сховища (§16.3). |

---

## 1. Цілі та не-цілі

### 1.1 Цілі
1. Дати застосунку (у прикладах — профіль `app`) вибірку користувачів з кількох OU/CN, відфільтровану канонічними LDAP-фільтрами, без зміни структури AD.
2. Працювати в усіх комбінаціях транспорту:
   - клієнт → ALDAP: `ldap://` (389), `ldap://`+StartTLS, `ldaps://` (636);
   - ALDAP → upstream: `ldap://`, `ldap://`+StartTLS, `ldaps://`.
   ALDAP може термінувати TLS своїм сертифікатом, коли upstream LDAPS не має.
3. Віртуальна база: злиття кількох bases, мапінг атрибутів і objectClass, обчислювані атрибути, віртуальні групи, вкладені групи, маскування.
4. Захист AD від перебору облікових даних: блокування у ALDAP спрацьовує раніше, ніж lockout в AD.
5. Телеметрія для зовнішніх IDS/IPS/ITSM: події, вебхуки, pull-API, активні дії (блок через API).
6. Повна конфігурація без інтерфейсу (compose/systemd), секрети через файли/змінні.
7. Текстовий клієнт керування (TUI) `aldapctl`.
8. Failover між кількома DC, кеш/репліка, hot-reload.
9. Власні паролі ALDAP (режим `vault`): застосунки працюють, коли каталог недоступний; решта даних — з каталогу.
10. Власне блокування акаунта, сильніше за стан у каталозі.
11. Вебпанель адміністратора (обидва режими) і сторінка користувача для встановлення та зміни пароля (режим `vault`).
12. Одна кодова база і два образи; режим `proxy` лишається дефолтним і незмінним.

### 1.2 Не-цілі (свідомо НЕ реалізується)
- Будь-який запис в upstream (add/modify/delete/modDN/password change). Усі такі запити відхиляються з `unwillingToPerform`.
- Зміна паролів у каталозі (upstream) будь-яким способом; синхронізація чи перенесення паролів каталогу в ALDAP. Власні паролі ALDAP у режимі `vault` — §18.
- Kerberos/GSSAPI bind до upstream. Лише simple bind (plain/StartTLS/LDAPS).
- Вебінтерфейс поза панеллю адміністратора і сторінкою користувача (§20–§22). SCIM. Зовнішня БД. Кластер зі спільним станом.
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
                         │   │ events   │─────▶│ notify │   │ api (http)│◀─┼── aldapctl (TUI/CLI)
                         │   │ bus      │─────▶│ sinks  │   │ /metrics  │◀─┼── IPS / ITSM
                         │   └──────────┘      └────────┘   └───────────┘  │
                         └──────────────────────────────────────────────────┘
```

### 2.1 Компоненти (пакети Go)

| Пакет | Відповідальність |
|---|---|
| `cmd/aldap` | Демон: парсинг конфігу, запуск listener'ів, API, notify, graceful shutdown, служба (systemd/Windows). Підкоманди: `run`, `check`, `version`, `gen-ca`, `gen-cert`, `service install/uninstall`. |
| `cmd/aldapctl` | TUI (Bubble Tea) + CLI. Працює лише через API ALDAP (unix socket / TCP). |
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

Пакети версії 2.0 (сховище, власні паролі, 2FA, API для вебу, вебконтейнер) — §15.3.

### 2.2 Залежності та ліцензії

| Модуль | Призначення | Ліцензія |
|---|---|---|
| `github.com/jimlambrt/gldap` | LDAP-сервер **лише** для `internal/testdir` (тестовий каталог); не для `internal/listener` | MIT |
| `github.com/go-ldap/ldap/v3` | LDAP-клієнт до upstream; кодеки фільтрів (`DecompileFilter`) і контролів для `internal/listener` | MIT (транзитивно BSD-3: x/crypto, sspi) |
| `github.com/go-asn1-ber/asn1-ber` | BER; основа власного LDAP-фронтенда `internal/listener` | MIT |
| `github.com/BurntSushi/toml` | TOML | MIT |
| `github.com/charmbracelet/bubbletea`, `bubbles`, `lipgloss` | TUI | MIT |
| `github.com/kardianos/service` | Служба Windows/systemd/launchd | zlib |
| `github.com/prometheus/client_golang` | /metrics | Apache-2.0 |
| `github.com/Microsoft/go-winio` | IPC через named pipe на Windows (ACL) | MIT |
| `go.etcd.io/bbolt` | Вбудоване сховище ключ-значення (`internal/store`) | MIT |
| `golang.org/x/crypto` (`argon2`) | Хешування власних паролів | BSD-3 |
| `github.com/skip2/go-qrcode` або `rsc.io/qr` | QR для підключення 2FA; вибір і перевірка ліцензії — на етапі реалізації | MIT / BSD-3 |
| EFF Large Wordlist (дані, не код) | Список слів генератора паролів | CC BY, із зазначенням авторства |
| стандартна бібліотека | HTTP, SMTP, TLS, шаблони, crypto | BSD-3 |

**Правило:** нову залежність можна додати лише з ліцензією MIT/BSD/ISC/Apache-2.0/zlib/MPL-2.0 (без copyleft GPL/AGPL/LGPL). `make licenses` генерує `THIRD_PARTY_LICENSES.md`, CI перевіряє allowlist. Дані (списки слів) допускаються також під CC BY із зазначенням авторства в `THIRD_PARTY_LICENSES.md` і на сторінці ліцензій.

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
| `include` | []string | `[]` | glob-шаблони додаткових TOML (профілі/upstream'и окремими файлами). Дублювання імен — помилка. |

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
| `health_interval` | duration, дефолт `10s` |
| `health_check` | `rootdse` (дефолт) / `bind` / `search`. `bind` = bind сервісним акаунтом; `search` = bind + пошук `(objectClass=*)` base scope по `base_dn`. |
| `failover.fail_threshold` | int, дефолт `3` послідовних невдач → сервер `down` |
| `failover.recover_threshold` | int, дефолт `2` послідовних успіхів → `up` |
| `failover.prefer_primary` | bool, дефолт `true` — повертатись на перший живий у списку |
| `pool.size` | int, дефолт `4` з'єднань на сервер |
| `pool.max_idle` | duration, дефолт `5m` |
| `timeouts.connect/bind/search` | duration, дефолти `5s/5s/30s` |
| `page_size` | int, дефолт `500` |
| `audit_service_account` | bool, дефолт `true`: при старті перевірити членство сервісного акаунта в `Domain Admins`/`Enterprise Admins`/`Administrators`/`Account Operators` → WARN + подія `insecure_config` |

#### `[ratelimit]` (глобально; `[profile.<name>.ratelimit]` перевизначає будь-який ключ)
| Ключ | Дефолт | Опис |
|---|---|---|
| `enabled` | `true` | |
| `ip.max_failures` | `20` | невдалих bind'ів з IP за `ip.window` |
| `ip.window` | `5m` | |
| `ip.lock_duration` | `15m` | |
| `ip.bind_rps` | `10` | token bucket, burst = `ip.bind_burst` (`20`) |
| `ip.search_rps` | `50` | burst `100` |
| `account.max_failures` | `3` | **має бути менше за lockout threshold в AD**; `aldap check` попереджає, якщо ≥ 5 |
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
| `buffer_size` | кільцевий буфер у пам'яті, дефолт `100000` подій |
| `hash_accounts` | bool: замінити `account` на `sha256(salt‖account)`; `salt_file` |
| `include` / `exclude` | списки типів подій (глобальний фільтр) |
| `[events.stdout]` | `enabled`, `format=json` |
| `[events.file]` | `path`, `max_size_mb=100`, `max_files=10`, `compress=true` |
| `[events.syslog]` | `network=udp/tcp/unix`, `address`, `facility`, RFC5424 |
| `[[events.webhook]]` | `url`, `events=[...]`, `batch_size=100`, `batch_interval=2s`, `timeout=5s`, `retry.max=5`, `retry.backoff=1s..60s`, `hmac_secret[_file]` → заголовок `X-ALDAP-Signature: sha256=<hex>`, `headers={}`, `tls_ca_file`, `queue_size=10000`, `on_overflow=drop_oldest/block` |

#### `[notify]` та `[[notify.channel]]`
| Ключ | Опис |
|---|---|
| `cooldown` | дефолт `10m` на (канал, тип події, ключ) |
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

Шаблони отримують структуру події (розділ 6) + `Hostname`, `Version`.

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
- `account.max_failures` ≥ 5 → warn; `tls_insecure_skip_verify=true` → warn; `transport=ldap` без StartTLS → warn; inline-пароль → warn;
- `--online`: з'єднання з кожним upstream, bind, RootDSE, тестовий пошук по кожному `bases` і `sources[].base` (читання самого об'єкта бази, без атрибутів), аудит прав сервісного акаунта;
- `--profile <name> --as-client`: емуляція клієнтського запиту і вивід, що клієнт побачить.

### 3.6 Hot reload
`SIGHUP`, `POST /v1/reload`, `aldapctl reload`. Нова конфігурація валідується; при помилці стара лишається, подія `config_reload{ok=false}`. Зміна `listen` — відкриває/закриває listener'и без розриву решти; зміна правил профілю — атомарна (нові з'єднання/запити бачать нові правила; поточні запити завершуються за старими). Стан rate limit не скидається.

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
RootDSE віддається ALDAP'ом: `namingContexts` = усі `virtual_base` активних профілів на цьому listener'і (зазвичай один), `supportedLDAPVersion=3`, `supportedControl` = paged results (1.2.840.113556.1.4.319) + те, що ALDAP реально підтримує, `supportedSASLMechanisms` порожньо, `vendorName=ALDAP`.
Subschema не емулюється повністю: `cn=Subschema` повертає мінімальний набір (objectClasses/attributeTypes, що використовуються у профілі), оскільки деякі клієнти його читають.

### 4.2 Обробка Search
1. **Валідація**: розмір запиту, глибина/довжина фільтра, base у межах `virtual_base`, scope.
2. **Класифікація base**: RootDSE → локальна відповідь; `<virtual_base>` / `ou=users` / `ou=groups` → відповідні гілки; `cn=...,ou=groups` → одна група; `cn=...,ou=users` → один користувач (RDN → пошук в upstream за `rdn_attr`).
3. **Переписування фільтра**: парсинг у AST → мапінг імен атрибутів (client→upstream за `attrs.map`, зворотний для computed/virtual-атрибутів: фільтр по computed-атрибуту обчислюється пост-фактум на стороні ALDAP, по `memberOf` віртуальної групи — через membership-набір групи); атрибут поза `attrs.allow`+`attrs.map`+computed → для `recon` подія і фільтр-терм замінюється на `FALSE` (а не помилка — щоб не підказувати схему); AND з `filter`, AND з фільтром джерела (`sources[].filter`), AND NOT з `exclude_filter` — **ефективний фільтр** джерела, що будується в одному місці (`profile.Rules.Restrict`) на AST, ніколи конкатенацією рядків.
4. **Виконання**: для кожного піддерева (`bases`, потім `sources`) — paged search з ефективним фільтром цього піддерева в upstream із запитом тільки тих upstream-атрибутів, що потрібні для allow/map/computed/mask + `distinguishedName`,`objectGUID`,`memberOf` (якщо потрібно). Паралельно по bases, ліміт `limits.upstream_parallel=4`. Якщо профіль має фільтроване джерело, ALDAP читає з upstream базу кожного такого джерела (base scope, без атрибутів, кеш 5 хв). Запис, що лежить під фільтрованим джерелом за налаштованим написанням бази або за написанням, яке повернув каталог, повертається лише із запиту цього джерела. Якщо каталог не знаходить базу (noSuchObject, зокрема прихованої ACL), не повертає її запису або повертає DN, який ALDAP не розбирає, пошук відхиляється. Інша помилка читання зберігає попереднє читання; без нього пошук відхиляється.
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
- Коди помилок upstream (`invalidCredentials`, `AcceptSecurityContext error, data 52e/533/775/701/773`) мапляться: 52e → невірний пароль; 533 (disabled), 775 (locked), 701 (expired), 773 (must change) → клієнту `invalidCredentials`, в подію — справжня причина `reason=disabled|locked_in_ad|expired|must_change`. **Важливо:** `locked_in_ad` → подія рівня `medium` (перебір дійшов до AD).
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
| `replica` | фоновий повний sync профілю (усі `bases` і `sources` × ефективний фільтр свого піддерева, усі потрібні атрибути) кожні `cache.sync_interval=5m` у пам'ять; відповіді — тільки з пам'яті; `cache.sync_jitter=20%`; при невдачі sync — остання копія лишається, подія `replica_sync_failed`; `aldapctl sync <profile>` — примусово. User bind завжди йде в upstream (паролі не кешуються). |

### 5.2 Failover
Кожен сервер upstream має стан `up/down/unknown`, лічильники послідовних успіхів/невдач, останню помилку, p50/p95 латентність. Health-check — за `health_check`. Запит іде на перший `up` у порядку списку (`prefer_primary`) або round-robin (`strategy=roundrobin`). Невдача операції на сервері = невдача health (fail-fast), повторити на наступному `up` (лише для ідемпотентних: search, bind сервісним; user bind повторюється лише при мережевій помилці, не при `invalidCredentials`). Події `upstream_down/up` з `server`, `reason`.

### 5.3 Graceful
SIGTERM/`aldapctl stop`: закрити listener'и, дочекатись активних запитів до `shutdown_timeout`, завершити з'єднання `unavailable` notice (RFC 4511 §4.4.1), скинути event-черги (webhook — dочекатись до таймауту), зупинитись.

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
| `bind_fail` | low/medium | `{reason: invalid_password|unknown_account|disabled|locked_in_ad|expired|must_change|anonymous|not_member|upstream_error, failures}` |
| `bind_blocked` | medium | `{reason: ip_locked|account_locked|negative_cache|lockdown|rate_limited}` |
| `lock` | medium | `{target: ip|account, key, until, failures, source: ratelimit|ids|api|honeytoken}` |
| `unlock` | low | `{target, key, source: expiry|api|tui}` |
| `attack_start` / `attack_summary` / `attack_end` | medium/high | `{kind, attack_id, ips[], accounts_count, failures, rate_per_min, first_seen, last_seen}` |
| `recon` | medium | `{signature, filter_norm, base, attrs}` |
| `anomaly` | medium | `{reason: new_ip|new_filter|new_base|new_attrs|rps_spike|fingerprint, observed, baseline}` |
| `honeytoken` | high | `{account, op: bind|search}` |
| `search` | low | `{base, scope, filter_norm, attrs_requested[], attrs_denied[], results, upstream_queries, cache_hit, denied_terms[]}` |
| `op_denied` | medium | `{op: add|modify|delete|modrdn|compare|extended, oid}` |
| `session_summary` | low | `{binds_ok, binds_fail, searches, results_total, denied, duration_ms, bytes_in, bytes_out, fingerprint}` |
| `rate_limited` | low | `{target, key, rps}` |
| `tarpit` | low | `{ip, conns}` |
| `lockdown` | high | `{state: on|off, source}` |
| `upstream_down` / `upstream_up` | high/medium | `{server, reason, consecutive}` |
| `stale_served` / `replica_sync_failed` / `replica_synced` | medium/low | `{age_s, entries}` |
| `cert_expiring` / `cert_renewed` | medium/low | `{subject, not_after, days_left}` |
| `config_reload` | low/high | `{ok, errors[]}` |
| `insecure_config` | medium | `{what}` |
| `shadow_diff` | low | `{added[], removed[]}` (кількості + до 20 прикладів) |
| `startup` / `shutdown` | low | `{version, profiles[]}` |

Правила:
- Паролі, токени, cookie — ніколи. Фільтр логується нормалізованим (без значень? — ні: значення лишаються, бо потрібні IDS; але значення атрибутів `unicodePwd`/`userPassword` у фільтрі редагуються у `***`).
- `seq` монотонний у межах процесу; `GET /v1/events?since=<seq>`.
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
| GET | `/v1/events` | events:read | `?since=<seq>&limit=1000&types=a,b` з буфера |
| GET | `/v1/events/stream` | events:read | SSE, `Last-Event-ID` = seq |
| POST | `/v1/lockdown` | locks:write | `{state: on|off}` |
| GET | `/v1/config` | admin | конфіг з `***` замість секретів |
| PUT | `/v1/config` | admin | повний TOML у тілі; валідація; атомарний запис (`.tmp`+rename) + reload; бекап попереднього `aldap.toml.bak.<ts>` |
| POST | `/v1/reload` | admin | |
| POST | `/v1/profiles/{name}/sync` | admin | примусовий replica sync |
| POST | `/v1/profiles/{name}/test` | admin | `{base, scope, filter, attrs}` → що побачить клієнт + діагностика (`denied_terms`, `upstream_queries`) |
| POST | `/v1/baseline/{profile}/learn` | admin | `{duration}` |
| GET | `/metrics` | status:read / public | Prometheus |
| GET | `/healthz` | public | 200, якщо процес живий; `/readyz` — 200, якщо ≥1 upstream `up` для кожного профілю `proxy` |

Автентифікація: `Authorization: Bearer <token>`; IPC-сокет — без токена, scope `admin`. Усі відповіді `application/json`; помилки `{error, code}`. Audit: кожен виклик зі scope `locks:write`/`admin` → подія `api_call{method,path,token_name,client_ip}`.

---

## 8. `aldapctl` (TUI + CLI)

Підключення: `--socket` (дефолт IPC) або `--url https://host:8636 --token-file`.

**CLI:** `status`, `upstreams`, `profiles`, `locks [--json]`, `unlock <ip|account>`, `lock <ip|account> --for 1h`, `lockdown on|off`, `events [--follow] [--types]`, `indicators`, `reload`, `config get|set <file>`, `test <profile> --base --filter --attrs`, `sync <profile>`, `baseline learn <profile> --for 24h`, `record start|stop <profile>`, `replay <file> --profile`, `bundle --out aldap-bundle.tgz` (конфіг без секретів, останні 10k подій, версії, health, `go version`, метрики), `version`.

**TUI** (`aldapctl` без аргументів): вкладки `Status | Upstreams | Profiles | Locks | Events | Indicators | Config`. Events — live-стрім з фільтром по типу/профілю/IP, пошук, пауза. Locks — список, `u` unlock, `l` lock. Config — перегляд, відкрити в `$EDITOR`, валідувати, застосувати. Гарячі клавіші за конвенцією Bubble Tea (`?` — довідка). Усі дії підтверджуються (`y/n`). Кольори — lipgloss, адаптивні до темної/світлої теми, працює без 256 кольорів.

---

## 9. Безпека

- Процес: non-root (UID 65532 у DHI static), read-only FS, `cap_net_bind_service` або порти > 1024 з мапінгом у compose; seccomp-профіль `deploy/seccomp.json`.
- TLS: мін. 1.2, набори шифрів Go-дефолт без RC4/3DES; серверний сертифікат ECDSA P-256 (дефолт) або RSA-2048 (`tls.key_type`), строк 825 днів (вбудований CA — 10 років); приватні ключі 0600.
- Паролі client_bind зберігаються у пам'яті як argon2id-хеш (параметри: t=3, m=64MiB, p=4), порівняння constant-time; у конфігурації — plaintext (бо застосунок все одно шле plaintext), але підтримується `client_bind.password_hash = "$argon2id$..."` як альтернатива.
- Пам'ять: паролі user bind — `[]byte`, обнуляються після використання; не потрапляють у рядки логів/подій/panic traces (recover-обгортка редагує).
- BER: ліміт розміру пакета `limits.max_request_bytes`; відмова на вкладеність > 64; fuzz-тести на парсер фільтрів і DN.
- Захист від DoS: ліміти з'єднань на IP/глобально, idle timeout, read deadline на перший пакет `5s`, ліміт одночасних пошуків на з'єднання `4`.
- Негативні відповіді не розкривають існування акаунта/атрибута/бази (один код `invalidCredentials`/`noSuchObject`, вирівняний час).
- Конфіг: невідомі ключі — помилка (захист від друкарських помилок у security-ключах).
- `tls_insecure_skip_verify`, `transport=ldap` без TLS, inline-паролі — WARN при старті + подія `insecure_config`.
- Залежності: `govulncheck` у CI; `go.sum` закріплений; `-trimpath -buildvcs=false`, `CGO_ENABLED=0`.
- SBOM (CycloneDX) і підпис образу/бінарників (`cosign`) у release-пайплайні.

---

## 10. Збірка та розгортання

### 10.1 Бінарники
`make build` → `dist/aldap_<os>_<arch>`, `dist/aldapctl_<os>_<arch>` для `linux/amd64`, `linux/arm64`, `windows/amd64`. `-ldflags "-s -w -X main.version=... -X main.commit=... -X main.date=..."`.

### 10.2 Docker (DHI)
`Dockerfile` — multi-stage:
- build: `dhi.io/golang:<GO_MINOR>-debian13-dev` (тег параметризований `ARG DHI_GOLANG_TAG`), `CGO_ENABLED=0`;
- runtime: `dhi.io/static:<DHI_STATIC_TAG>` (ARG), non-root, `COPY --chown=65532:65532`, `HEALTHCHECK` через `aldap check --quick` (не потребує shell), `VOLUME /etc/aldap /var/lib/aldap`, `EXPOSE` не фіксуємо (порти з профілів).
`build.sh --dhi` вимагає попереднього `docker login dhi.io`; `--plain` — `golang:1.x-alpine` + `scratch` для локальних тестів; `--windows`, `--linux` — бінарники; `--all`.
Теги DHI на момент написання підлягають перевірці в каталозі `https://hub.docker.com/hardened-images/catalog/` — скрипт приймає їх як змінні `DHI_GOLANG_TAG`, `DHI_STATIC_TAG` і виводить підказку, якщо pull не вдався.

### 10.3 compose
`docker-compose.yml`: сервіс `aldap`, `read_only: true`, `tmpfs: /tmp`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `secrets:` для паролів, volume для `aldap.toml` і CA, `healthcheck`. Приклад з двома профілями. Опційно сервіс `samba-dc` для локального тестування (profile `test`).

### 10.4 systemd
`deploy/aldap.service`: `DynamicUser=yes`, `LoadCredential=ad_pass:/etc/aldap/secrets/ad_pass` (→ `bind_password_file=${CREDENTIALS_DIRECTORY}/ad_pass`), `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `SystemCallFilter=@system-service`, `RuntimeDirectory=aldap` (для сокета), `StateDirectory=aldap`, `Restart=on-failure`, `ExecReload=/bin/kill -HUP $MAINPID`.

### 10.5 Windows
`aldap.exe service install --config C:\ProgramData\ALDAP\aldap.toml` через `kardianos/service`; лог у Event Log + файл; IPC — named pipe з ACL «Administrators + SYSTEM». ⚠️ Не тестується у CI (немає Windows-раннера в базовій конфігурації) — позначено як best effort; ручний чекліст у `docs/windows.md`.

---

## 11. Спостережуваність

Prometheus-метрики (префікс `aldap_`): `connections_active{profile}`, `binds_total{profile,result}`, `bind_duration_seconds{profile}`, `searches_total{profile,cache}`, `search_results{profile}` (histogram), `upstream_queries_total{upstream,server,op,result}`, `upstream_latency_seconds{upstream,server,op}`, `upstream_up{upstream,server}`, `locks_active{target}`, `attack_active{kind}`, `events_total{event}`, `events_dropped_total{sink}`, `notify_total{channel,result}`, `cache_entries{profile}`, `replica_age_seconds{profile}`, `profile_cost{profile}` (histogram upstream_queries на один клієнтський запит), `cert_expiry_seconds{listener}`, `build_info`.

Текстовий лог демона (stdout/journald) — про роботу процесу, не аудит; `log_format=json` для збирачів.

---

## 12. Сумісність з клієнтами

Обов'язково перевірити (інтеграційні тести з реальними клієнтськими бібліотеками/утилітами):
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
5. `aldapctl` TUI запускається, показує статус/locks/events, unlock працює.
6. Покриття unit-тестами ≥ 80% для `ldapfilter`, `vdir`, `ratelimit`, `ids`, `config`, `events`.
7. `docs/`: README (швидкий старт compose за 5 хвилин), `config.md` (усі ключі), `events.md`, `api.md` (з OpenAPI), `app-stack.md`, `windows.md`, `security.md`, `THIRD_PARTY_LICENSES.md`.
8. Жоден тест/лог/подія не містить паролів (grep-тест по артефактах CI).

---

## 14. Відкриті питання (позначені для верифікації під час реалізації)

- ⁉️ Чи має застосунок власне налаштування CA — перевіряється для кожного застосунку; інакше CA ALDAP додається в довірені ОС його хоста чи контейнера.
- ⁉️ Точні теги DHI (`golang`, `static`) на момент збірки.
- ⁉️ Формат cookie paged results, який застосунок очікує між викликами (стандартний opaque — припущення).
- ⁉️ Поведінка `kardianos/service` на Windows Server 2012 R2 — не перевірено.

---

## 15. Режими роботи і модулі

### 15.1 Режими
| `server.mode` | Поведінка |
|---|---|
| `proxy` (дефолт) | Як у §1–§14: паролі користувачів перевіряє лише upstream. Без секції `[store]` сховище не створюється і не відкривається, нових listener'ів немає. |
| `vault` | Додатково: власні паролі ALDAP для профілів з `auth = "local"` (§18), копія каталогу на диску (§17), сторінка користувача (§22). Вимагає `[store]`. |

- Змінна середовища `ALDAP_SERVER_MODE`. Невідоме значення — помилка.
- `vault` вмикається лише явно. Наявність інших контейнерів, файлів сховища чи секції `[web]` режиму не змінює.
- `profile.<name>.auth = "upstream"` (дефолт) або `"local"`. `local` дозволено лише з `mode = "vault"` і `cache.mode = "replica"`; інакше помилка валідації.
- Сумісність: конфігурація, чинна до версії ТЗ 2.0, працює без змін і дає ту саму поведінку. `TestUpstreamRequestsGolden` лишається без змін; `TestProxyModeNoStore` доводить, що без `[store]` файли сховища не створюються і не відкриваються.

### 15.2 Що доступно в якому складі
| Можливість | `proxy` без `[store]` | `proxy` зі `[store]` | `vault` |
|---|---|---|---|
| Проксі, віртуальний каталог, ліміти, IDS, події | так | так | так |
| Панель адміністратора: аварійний адміністратор | так (за наявності `[web]`) | так | так |
| Панель: адміністратори з каталогу, блокування ALDAP | ні | так | так |
| Власні паролі, посилання для встановлення пароля, сторінка користувача, код 2FA для застосунків | ні | ні | так |

### 15.3 Модулі
Нові частини — окремі пакети з власними даними. Ядро проксі отримує їх через інтерфейси, визначені на стороні споживача. Кожну частину вимикає конфігурація; вимкнена не відкриває портів, не реєструє маршрутів і фонових задач.

| Пакет | Відповідальність | Дані |
|---|---|---|
| `internal/store` | Файли сховища, шифрування записів, ключ із двох половин, резервна копія | `store.dir` |
| `internal/keyholder` | Клієнт Keyholder (§16.3) | — |
| `internal/dirstate` | Копія каталогу на диску, стан доступу, запобіжник синхронізації, блокування ALDAP | `replica.db`; `blocks` |
| `internal/vault` | Власні паролі: хеші, політика, історія, посилання, перехідний період | `passwords`, `links`, `settings` |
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
| `[web.portal]`: `session_idle = "10m"`, `session_max = "1h"`, `org_name`, `support_contacts` | §22 |

Чутливі ключі (§3.2) доповнюються: `store.key.keyholder.key`, `web.client[].token`, `web.admin.emergency_password_hash`, `web.admin.emergency_totp_secret`. Вміст файлів половин ключа — секрет.

`aldap-web` має власну конфігурацію (TOML і змінні `ALDAP_WEB_*`): `core_url`, `core_ca_file`, `token[_file]`, `listen`, `tls.cert`, `tls.key`, `trusted_proxies`, `allowed_hosts`, `base_url`. Невідомі ключі — помилка.

---

## 16. Сховище і ключ

### 16.1 Файли
- `store.dir` — каталог на локальному диску (не мережевому), права 0700, файли 0600; монтується лише в контейнер ядра. Файли: `vault.db` (паролі, 2FA, посилання, блокування, налаштування панелі, адміністратори, лічильники) і `replica.db` (копія каталогу).
- Формат — вбудоване сховище ключ-значення `go.etcd.io/bbolt`, один процес-власник. Другий запуск на тих самих файлах — помилка старту.
- Кожне значення шифрується AES-256-GCM ключем даних (DEK) з унікальним nonce; AAD = назва розділу ‖ ключ запису, тож запис, перенесений в інше місце, не проходить перевірку. Ключ запису акаунта — `objectGUID` (для `kind = "generic"` — SHA-256 від upstream DN у нижньому регістрі).
- Схема має номер версії; міграції лише додають; відкриття новішої схеми старішим бінарником — помилка.
- `aldapctl store backup --out <file>` — узгоджена копія обох файлів без зупинки; копія зашифрована тим самим ключем. Відновлення — заміна файлів при зупиненому ядрі. `docs/vault.md` пояснює: копія без обох половин ключа марна; втрата будь-якої половини означає втрату сховища.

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
- Поки половину не отримано: профілі `auth = "local"` відповідають на bind `unavailable`, сторінка користувача показує «тимчасово недоступно»; профілі `auth = "upstream"` і панель з аварійним адміністратором працюють.
- Отримана половина на диск не записується.

---

## 17. Копія каталогу, стан доступу, блокування

### 17.1 Копія на диску
- У `vault` копія профілю (`cache.mode = "replica"`, §5.1) після кожної успішної синхронізації записується в `replica.db`. При старті без доступного upstream копія завантажується з диска. Вік копії видно в `/v1/status`, панелі й метриці `aldap_replica_age_seconds{profile}`.
- Крім атрибутів профілю, копія зберігає службові поля акаунта: `objectGUID`, DN, `sAMAccountName`, `userPrincipalName`, `userAccountControl`, `accountExpires` (для `generic` — відповідники з конфігурації upstream). Клієнтам вони віддаються лише за правилами профілю.
- Адміністративна вибірка — члени груп із `[web.admin]` з урахуванням вкладених — синхронізується так само і зберігається у сховищі (потрібен `[store]`).

### 17.2 Стан доступу
Акаунт має доступ у профілі, якщо він є у вибірці профілю, не вимкнений у каталозі, строк його дії не минув і немає блокування ALDAP.

| Стан у каталозі | Наслідок |
|---|---|
| Вимкнено (`ACCOUNTDISABLE`) | bind відхиляється (`reason=disabled`) після найближчої синхронізації |
| Строк дії минув (`accountExpires`) | те саме (`reason=expired`); між синхронізаціями перевіряється за годинником ALDAP |
| Прибрано з вибірки профілю | як невідомий акаунт |
| Тимчасове блокування каталогу (lockout) | не враховується (`directory.respect_lockout = false`, дефолт): перебір паролів каталогу не блокує входи з власними паролями |
| Каталог недоступний | діє останній відомий стан; нікого не блокує |

### 17.3 Запобіжник синхронізації
- Якщо нова синхронізація прибирає або вимикає понад `directory.guard_percent` (дефолт 20) акаунтів чинної копії профілю, а чинна копія має щонайменше `directory.guard_min_users` (дефолт 20) акаунтів, новий знімок не застосовується, чинна копія лишається, подія `sync_held{profile, before, lost, percent}`.
- Адміністратор (роль `admin`) у панелі або через `aldapctl sync review <profile>` бачить перелік змін і затверджує чи відхиляє знімок. Доки рішення немає, наступні синхронізації порівнюються з чинною копією.
- Перша синхронізація, коли копії ще немає, запобіжником не обмежується.

### 17.4 Блокування ALDAP («Заблокувати тут»)
- Запис у сховищі: акаунт, причина (обов'язкова), хто, коли, необов'язковий строк. Діє на всі профілі й на сторінку користувача. Сильніше за каталог: знімає його лише адміністратор (ролі `operator`, `admin`) або настання строку.
- Наслідок: bind → `invalidCredentials`, подія `bind_fail{reason=blocked_local}`; акаунт зникає з результатів пошуку і з `member` віртуальних груп; вебсесії акаунта завершуються. Уже відкритий сеанс у застосунку ALDAP завершити не може (`docs/limitations.md`).
- Працює в обох режимах за наявності `[store]`. Події `local_block_set`, `local_block_removed`.
- Відмінність від Lock (§0): Lock — тимчасове, автоматичне або через API, у пам'яті; блокування ALDAP — рішення адміністратора, у сховищі.

---

## 18. Власні паролі (`vault`)

### 18.1 Bind у профілі `auth = "local"`
1. Ідентифікатор нормалізується як у §4.3, але акаунт шукається в копії каталогу; upstream не запитується.
2. Перед перевіркою діють ліміти, negative cache, lockdown, honeytoken (§4.3) і стан доступу (§17.2).
3. Пароль звіряється з argon2id-хешем зі сховища за сталий час. Для невідомого акаунта обчислюється хеш-заглушка з тими самими параметрами.
4. Якщо `second_factor = "totp"` — §19.3.
5. Акаунт без власного пароля: у перехідний період — §18.2; інакше `invalidCredentials`, `bind_fail{reason=no_local_password}`.

- Одночасних обчислень хеша не більше `vault.hash.max_parallel`; решта чекає в черзі з обмеженням часу.
- Password Modify і будь-яка зміна пароля через LDAP відхиляються, як і раніше (`unwillingToPerform`, `op_denied`).
- Client bind (§4.3) не змінюється.

### 18.2 Перехідний період
- `profile.<name>.transition_until` (RFC 3339). Початкове значення — з конфігурації, далі його змінює адміністратор у панелі. Порожнє — перехідного періоду немає.
- До цієї дати акаунт **без** власного пароля у профілі `auth = "local"` перевіряється в upstream, як у `proxy` (`bind_ok`, `data.via = "directory"`). Акаунт **із** власним паролем — лише власним. Після дати — лише власні паролі.
- У перехідний період акаунт без власного пароля входить на сторінку користувача паролем каталогу (bind в upstream) і мусить одразу встановити власний (§22.2); подія `self_enrolled`.
- Пароль каталогу не зберігається ніде — ні відкрито, ні хешем (`TestDirectoryPasswordNeverStored`).
- Панель показує для кожного профілю дату і кількість акаунтів без власного пароля.
- Коли upstream недоступний, акаунти без власного пароля увійти не можуть; з власним — можуть.

### 18.3 Зберігання
- argon2id з параметрами `[vault.hash]`: дефолт `memory = "64MiB"`, `time = 3`, `threads = 1`. Валідатор не приймає менше за `19MiB`, `2`, `1`. Сіль — 16 випадкових байтів на запис. Формат PHC. Після успішного входу хеш зі старішими параметрами перераховується.
- Історія: останні `history` хешів (дефолт 5); новий пароль не може збігатися з жодним із них.
- API ядра не має виклику, що повертає хеш.

### 18.4 Політика паролів
Початкові значення — з `[vault.policy]`. Далі політика редагується в панелі (§21.3) і зберігається у сховищі; значення зі сховища має пріоритет, панель показує відмінність від конфігурації і дає скинути до неї.

| Ключ | Дефолт | Примітка |
|---|---|---|
| `min_length` | 15 | допустимо 8–128; менше 15 — попередження в панелі та `aldap check` |
| `max_length` | 128 | |
| `require_upper`, `require_lower`, `require_digit`, `require_symbol` | `true` | символ — будь-який із 32 знаків пунктуації ASCII; сторінка показує повний перелік |
| `ascii_only` | `true` | дозволені друковані знаки ASCII (0x20–0x7E) |
| `deny_username` | `true` | пароль не містить імені користувача (без урахування регістру) |
| `history` | 5 | |
| `breached_file` або `breached_check = "off"` | — | у `vault` одне з двох обов'язкове (помилка валідації); `off` — попередження в панелі. Файл: один пароль або SHA-1 у рядку |

Примусової зміни пароля за строком немає. Політику перевіряє ядро; перевірка в браузері — лише підказка.

### 18.5 Посилання для встановлення пароля
- Створює адміністратор (ролі `operator`, `admin`) для акаунта: новий користувач або забутий пароль. Чинний пароль діє, доки не встановлено новий.
- Код посилання — 60 випадкових бітів, запис `XXXX-XXXX-XXXX` (Crockford Base32; регістр і дефіси не враховуються). У сховищі — лише HMAC-SHA256 коду ключем сховища. Адміністратору посилання показується один раз.
- Вигляд: `<base_url>/set#<код>`. Частину після `#` браузер на сервер не надсилає; скрипт сторінки переносить її в поле форми і прибирає з адресного рядка (`history.replaceState`). Без скриптів код вводиться вручну.
- Строк `vault.link.ttl` (дефолт `30m`, межі `5m`–`72h`). Посилання одноразове. Нове посилання для акаунта скасовує попереднє. Після `vault.link.max_attempts` (дефолт 5) хибних кодів посилання скасовується.
- Ім'я користувача людина вводить сама. Відповідь на хибну пару «ім'я, код» однакова для всіх причин.
- Той самий механізм використовується для підключення 2FA адміністратора з каталогу (§19.2). Призначення записане в посиланні; посилання одного призначення для іншого не діє.
- Події `password_link_created`, `password_link_used`, `password_link_revoked`.

### 18.6 Зміна пароля і генератор
- Користувач змінює пароль на сторінці після входу: чинний пароль (і код 2FA, якщо підключено) та новий. Після встановлення чи зміни всі вебсесії акаунта завершуються; події `password_set`, `password_changed` не містять пароля і хеша.
- Генератор працює лише в браузері (`crypto.getRandomValues`, відбір без зміщення); значення потрапляє на сервер тільки з формою. Вид обирає користувач; типовий вид і розміри задає `[vault.generator]` або панель:
  - `words` — `words` слів (дефолт 4, межі 3–8) зі списку EFF Large Wordlist (7 776 слів), перша літера велика, між словами один випадковий роздільник із `- . _ + =`, наприкінці дві цифри;
  - `chars` — `length` знаків (дефолт 20, не менше `min_length`) з алфавіту без схожих на вигляд `l I O 0 1`, з кожним обов'язковим класом.
- Згенерований пароль завжди задовольняє чинну політику; тест перебирає комбінації налаштувань.

---

## 19. Код 2FA (TOTP)

### 19.1 Параметри
RFC 6238: SHA-1, 6 цифр, крок 30 с, приймається поточний крок ±1. Секрет — 160 бітів, у сховищі зашифрований. Використаний крок для того самого акаунта вдруге не приймається (виняток — §19.3). Хибні коди рахують ті самі лічильники, що й хибні паролі.

### 19.2 Адміністратори
- Код 2FA обов'язковий для кожного входу в панель. Налаштування, яке це вимикає, не існує.
- Аварійний адміністратор: ім'я, argon2id-хеш пароля і секрет TOTP беруться з файлів секретів (`[web.admin]`). Працює завжди, зокрема без `[store]` і без upstream. `aldapctl admin init --dir <secrets>` створює файли (не перезаписує, виводить лише імена). `aldapctl admin totp-show` показує секрет для підключення застосунку — лише через IPC-сокет і з попередженням.
- Адміністратор із каталогу: роль визначає членство в групах `admin_group`, `operator_group`, `viewer_group` (з вкладеними; діє найвища роль). Пароль: у `proxy` — пароль каталогу (bind в upstream), у `vault` — власний пароль ALDAP.
- Самого членства в групі для входу недостатньо: перший вхід можливий лише після підключення 2FA за посиланням від чинного адміністратора ролі `admin`.

### 19.3 Застосунки (`second_factor = "totp"`)
- Пароль у bind = власний пароль + 6 цифр коду без роздільника. Акаунт без підключеного 2FA в такому профілі — `invalidCredentials`, `bind_fail{reason=totp_not_enrolled}`.
- `totp_reuse_window` (дефолт `0s`): протягом вікна той самий рядок «пароль і код» з тієї самої адреси клієнта приймається повторно — для застосунків, що повторюють bind збереженими даними. У пам'яті зберігається лише HMAC рядка. `0s` — кожен bind потребує свіжого коду.
- Дефолт `second_factor = "none"`.

### 19.4 Користувачі
- Необов'язковий. Підключення — на сторінці користувача після входу: секрет показано як QR і текстом, на телефоні — посиланням `otpauth://`; підтвердження чинним кодом і паролем.
- Якщо 2FA підключено, вхід на сторінку вимагає код.
- Скидає адміністратор (ролі `operator`, `admin`). Події `totp_enrolled`, `totp_reset`.

---

## 20. Вебконтейнери: спільні вимоги

### 20.1 Склад
- Бінарник і образ `aldap-web`; підкоманди `admin` і `portal`; без підкоманди — помилка. Один процес виконує одну роль.
- Вебконтейнер не має файлів сховища, ключів і секретів каталогу. Його єдиний секрет — токен доступу до API ядра для своєї ролі.
- Панель адміністратора призначена для внутрішньої мережі; сторінка користувача може бути доступна з інтернету.

### 20.2 API ядра для вебу
- Окремий listener `[web] listen` у ядрі, лише TLS (вбудований CA або зовнішній сертифікат). `aldap-web` довіряє лише вказаному CA.
- `[[web.client]]`: `name`, `role = "admin" | "portal"`, `token[_file]` (щонайменше 32 байти), `allow_cidrs`. Токен ролі `portal` не має доступу до викликів панелі, і навпаки.
- Шляхи `/v1/web/admin/*` і `/v1/web/portal/*` описує `docs/openapi.yaml`. Адресу клієнта й User-Agent вебконтейнер передає в полях запиту; ядро приймає їх лише від автентифікованого вебклієнта.
- Сесії створює і зберігає ядро (у пам'яті; перезапуск ядра їх завершує): ідентифікатор — 256 випадкових бітів; строк бездіяльності та повний строк — з `[web.admin]` і `[web.portal]`. CSRF-токен ядро видає разом із сесією і перевіряє на кожному виклику, що змінює стан.
- Лічильники невдалих входів вебу зберігаються у сховищі й окремі від лічильників LDAP: невдалі входи на сторінку не блокують вхід у застосунки. Обмеження діють за акаунтом і за адресою клієнта; відповідь не розкриває, яке саме спрацювало.
- Чутливі дії (§21.1) вимагають свіжого коду 2FA, якщо від останньої перевірки минуло більше `step_up_after` (дефолт `10m`).

### 20.3 HTTP
- Лише HTTPS: власний TLS або зворотний проксі. `trusted_proxies` — єдине джерело довіри до заголовків з адресою клієнта; PROXY protocol підтримується. `allowed_hosts` обов'язковий; інший `Host` — відповідь 400.
- Заголовки: `Strict-Transport-Security`; `Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`; `Referrer-Policy: no-referrer`; `X-Content-Type-Options: nosniff`; `Cross-Origin-Opener-Policy: same-origin`; `Cache-Control: no-store` для сторінок.
- Cookie сесії: префікс `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`. Нічого чутливого в `localStorage` і `sessionStorage`.
- Форми — `POST` з CSRF-токеном і перевіркою `Origin`. Вбудованих (inline) скриптів і стилів немає.
- Усі основні дії працюють без скриптів. Один файл скрипта лише покращує: читання коду з посилання, генератор, показ пароля, жива перевірка правил, копіювання.
- Шаблони `html/template`, ресурси вбудовані (`embed`); сторонніх ресурсів і CDN немає.
- Обмеження розміру тіла запиту, тайм-аути читання й запису, ліміт з'єднань.

### 20.4 Мови і тексти
- Каталоги перекладів `en` (основна) і `uk` — у файлах; жодного видимого рядка в коді чи шаблонах. Тест перевіряє однаковий набір ключів у всіх каталогах і відсутність невикористаних. Нова мова — новий файл каталогу.
- Вибір мови: cookie → `Accept-Language` (`uk` або `ru` → `uk`; інакше `en`). Перемикач завжди доступний у меню (§20.5).
- Тексти беруться з макетів `docs/ui/mockups/` обома мовами. Терміни: «посилання для встановлення пароля», «код 2FA», «застосунок-автентифікатор», «каталог», «блокування тут», «тимчасове блокування». Слово «код» без уточнення не вживається.
- Сторінка користувача не називає систем і продуктів (каталог, LDAP, ALDAP тощо); назва організації й контакти підтримки беруться з налаштувань. Панель адміністратора називає їх там, де це потрібно для дії.
- Повідомлення про помилку каже, що сталося і що робити; без кодів і внутрішніх назв.

### 20.5 Вигляд
- Еталон вигляду й текстів — `docs/ui/mockups/` і `docs/ui/README.md`. Розмітка макетів, їхні вбудовані стилі й відкритий стан меню еталоном не є: у продукті одна таблиця стилів із класами.
- Теми: системна (дефолт), світла, темна. Вибір зберігається в cookie; сервер ставить атрибут теми на `<html>`. Кольори — змінні CSS і `prefers-color-scheme`.
- Мова й тема — в одному меню «три крапки» у правому верхньому куті кожної сторінки; меню — `<details>`, працює без скриптів.
- Адаптивність від 320 px: на вузькому екрані бічне меню панелі стає над вмістом, широкі таблиці прокручуються у власному блоці.
- Доступність: `label` для кожного поля, підказка над полем, видимий фокус, контраст тексту не менше 4.5:1, цілі дотику не менше 44 px, стан показано не лише кольором, усе досяжне з клавіатури.

### 20.6 Браузери
- Підтримуються Chrome і Edge 109+, Firefox 115+, Safari 16+.
- Заборонено в стилях і скриптах: `light-dark()`, `:has()`, атрибут `popover`, `:user-invalid`, вкладеність CSS, `oklch()`, `color-mix()`, `@scope`, anchor positioning, View Transitions. `scripts/check-web-compat.sh` перевіряє це в CI.
- Дозволено, зокрема: змінні CSS, `prefers-color-scheme`, `color-scheme`, flex і grid з `gap`, контейнерні запити, `<details>`, `<dialog>`.
- Ручний чекліст для Chrome 109 і Firefox 115 — у `docs/web.md`.

---

## 21. Панель адміністратора (`aldap-web admin`)

### 21.1 Ролі
| Дія | `viewer` | `operator` | `admin` |
|---|---|---|---|
| Перегляд усіх сторінок | так | так | так |
| Зняти тимчасове блокування | — | так | так |
| Заблокувати й розблокувати тут; створити й скасувати посилання для встановлення пароля; скинути 2FA користувача (чутливі) | — | так | так |
| Затвердити чи відхилити знімок каталогу; змінити налаштування й дату перехідного періоду; створити посилання для 2FA адміністратора (чутливі) | — | — | так |

Аварійний адміністратор має роль `admin`. Кожна дія, що змінює стан, — подія `admin_action{action, target, by, role, client_ip}`.

### 21.2 Вхід
Одна форма: тип облікового запису (каталог або аварійний адміністратор), ім'я користувача, пароль, код 2FA. Усе надсилається разом; відповідь на будь-яку помилку однакова. Угорі показано чинний режим. Над полем пароля сказано, який пароль очікується:
- `vault`, обліковий запис каталогу — пароль ALDAP Vault, встановлений на сторінці паролів; пароль каталогу не приймається;
- `proxy`, обліковий запис каталогу — пароль каталогу (LDAP/AD);
- аварійний адміністратор — пароль із конфігурації сервера.

### 21.3 Сторінки
| Сторінка | Зміст |
|---|---|
| Огляд | Режим; сервери каталогу зі станом; вік і розмір копії каталогу; стан сховища і джерело другої половини ключа; кількість блокувань тут і тимчасових; застосунки (джерело паролів, код 2FA після пароля, перехідний період і кількість акаунтів без пароля); останні події; банер утриманого знімка (§17.3); попередження про слабші налаштування |
| Користувачі | Пошук за іменем; фільтри: усі, заблоковані тут, вимкнені в каталозі, без пароля, заблоковані тимчасово; сторінкування на сервері. Колонки: користувач, доступ, пароль, 2FA, останній вхід |
| Картка користувача | Доступ у каталозі й тут, форма блокування (причина обов'язкова, строк необов'язковий); тимчасові блокування зі зняттям; пароль і створення посилання (показ один раз, строк, копіювання); 2FA зі скиданням; історія дій |
| Блокування | Тимчасові блокування акаунтів і адрес (§7), блокування тут |
| Події | Буфер подій із фільтрами (§7) |
| Застосунки | Профілі без секретів; лише перегляд, крім дати перехідного періоду |
| Адміністратори | Хто має ролі за групами каталогу, стан 2FA, створення посилання для підключення 2FA |
| Налаштування | Політика паролів (§18.4), строк посилання, генератор, назва організації й контакти підтримки для сторінки користувача. Кожне поле має пояснення; значення поза рекомендованими межами показано з попередженням |

У `proxy` сторінки, колонки й дії, що стосуються власних паролів, не показуються.

---

## 22. Сторінка користувача (`aldap-web portal`)

Лише у `vault`.

### 22.1 Екрани
| Екран | Зміст |
|---|---|
| Вхід | Ім'я користувача, пароль із кнопкою показу. Код 2FA запитується другим кроком після правильного пароля і лише якщо 2FA підключено |
| Встановлення пароля | Ім'я користувача і код із посилання (підставлений із посилання або введений вручну), далі — «Новий пароль» |
| Новий пароль | Правила з живою перевіркою і повним переліком символів; генератор двох видів; повтор пароля |
| Обліковий запис | Стан доступу; пароль і його зміна; 2FA і його підключення; вихід |
| Підключення 2FA, зміна пароля | Окремі кроки з підтвердженням чинним паролем |

### 22.2 Правила
- Повідомлення про невдалий вхід одне для всіх причин (хибні дані, блокування, вимкнений акаунт) і називає одну дію.
- У перехідний період екран входу має підказку. Вхід паролем каталогу для акаунта без власного пароля веде одразу на «Новий пароль»; до встановлення пароля сесія дозволяє лише цю дію.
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
| `settings_changed` | medium | `{keys[], by}` |

`bind_fail.reason` доповнюється значеннями `blocked_local`, `no_local_password`, `totp_not_enrolled`, `totp_invalid`, `store_locked`. `bind_ok.data` — полем `via: local|directory`. Паролі, коди 2FA, коди посилань, секрети TOTP у події не потрапляють.

### 23.2 API (`/v1`)
| Метод | Шлях | Scope | Опис |
|---|---|---|---|
| GET | `/v1/blocks` | locks:read | блокування ALDAP |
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
Нові команди: `store init|status|unlock|backup|rekey`, `admin init|totp-show`, `user list|show|block|unblock|link|totp-reset`, `sync review|approve|reject <profile>`. TUI отримує вкладку `Users` з тими самими діями. Посилання для встановлення пароля виводиться один раз.

### 23.4 Сповіщення
- Новий `channel.type = "ntfy"`: `server`, `topic`, `token[_file]` (необов'язковий), `priority`. Формат запиту — за офіційною документацією сервісу.
- `telegram`, `virola`, `ntfy` описуються в документації як шаблони вебхука. Чинні конфігурації працюють без змін.
- Перелік дефолтних подій каналу доповнюється `store_locked`, `sync_held`, `local_block_set`.

---

## 24. Розгортання (доповнення до §10)

### 24.1 Образи
- `aldap` (ядро, `aldapctl`) і `aldap-web` — з одного `Dockerfile`, DHI: збірка у `-dev`, виконання у `static`; користувач 65532; оболонки немає. Базові образи релізної збірки закріплені за digest.
- Перевірка стану без оболонки: `aldap check --quick`, `aldap-web healthcheck`.

### 24.2 Три приклади compose
| Файл | Склад |
|---|---|
| `deploy/compose/proxy.yml` | ядро в `proxy` |
| `deploy/compose/proxy-admin.yml` | ядро в `proxy` зі `[store]` і панель адміністратора |
| `deploy/compose/vault.yml` | ядро у `vault`, панель адміністратора, сторінка користувача |

- Кожен сервіс: `read_only: true`, `tmpfs` для тимчасових шляхів, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `mem_limit`, `cpus`, `pids_limit`, `ulimits: core: 0`, `healthcheck`.
- Мережі: застосунки ↔ ядро; вебконтейнери ↔ ядро (окрема внутрішня). Сховище — іменований том лише в ядрі. Панель публікується на внутрішній адресі.
- Секрети — через `secrets:`; кожен лише тому контейнеру, якому потрібен; у `environment:` секретів немає. Опубліковані порти — 1024 і вище.
- Файли працюють без змін із `docker compose` і `podman compose` (rootless). `docs/podman.md` описує запуск після перезавантаження і права на томи.
- Друга половина ключа в Keyholder: у `vault.yml` — закоментований варіант; `docs/vault.md` пояснює заміну `half2_file` на `[store.key.keyholder]` і секрет `key_file`.

### 24.3 Документація
`docs/vault.md` (режими, сховище, ключ, резервна копія, перехідний період), `docs/web.md` (вебконтейнери, заголовки, браузери, чекліст), оновлені `docs/config.md`, `docs/api.md`, `docs/events.md`, `docs/security.md`, `docs/THREAT_MODEL.md`, `docs/limitations.md`.

### 24.4 Критерії приймання версії 2.0 (доповнення до §13)
1. Режим `proxy` без `[store]` поводиться як до версії 2.0 (golden, `TestProxyModeNoStore`).
2. Зупинка upstream не заважає входу з власним паролем; перезапуск ядра під час простою upstream — теж.
3. Викрадений вебконтейнер без дійсної сесії адміністратора не може виконати жодної дії панелі; токен ролі `portal` не відкриває викликів панелі.
4. Жоден лог, подія, відповідь API чи артефакт CI не містить паролів, кодів 2FA, кодів посилань, секретів TOTP, половин ключа.
5. Обидві мови повні; макети й сторінки збігаються за виглядом і текстами; перевірка сумісності браузерів зелена.
6. Незалежний аудит безпеки (Stage 26) без відкритих знахідок рівня High і вище.

### 24.5 Відкриті питання (доповнення до §14)
- ⁉️ Автоматичний запуск браузерних тестів саме на Chrome 109 і Firefox 115 — до рішення діє ручний чекліст.
- ⁉️ Версія ліцензії списку слів EFF (CC BY) — звірити з офіційною сторінкою перед включенням файла.
