# TESTING.md — стратегія тестування ALDAP

## Рівні

| Рівень | Tag | Що | Де запускається |
|---|---|---|---|
| Unit | — | чиста логіка: парсери, AST, rate limit, IDS, config, events, cache | `make test`, CI на кожен push |
| Fuzz | — | `ldapfilter`, DN, BER-вхід listener'а, рядок «пароль і код», код посилання | `make fuzz` (2 хв), CI nightly 10 хв |
| Integration (in-memory) | `integration` | ALDAP ↔ `internal/testdir` (gldap testdirectory з AD-подібною схемою), 1–2 upstream-сервери в процесі | `make integration`, CI на кожен push |
| E2E clients | `integration` | `ldapsearch` (OpenLDAP utils у CI-образі), Python `ldap3` (у Docker), go-ldap як клієнт | `make integration` |
| Samba AD | `integration_samba` | ALDAP ↔ реальний Samba AD DC (Docker), 2 DC для failover | `make integration-samba`, CI nightly + перед релізом |
| Security | — | `govulncheck`, `gosec` (у golangci), ліцензії, `TestNoSecretsInOutput` | CI на кожен push |
| TUI | — | Bubble Tea model tests, golden-вивід CLI | `make test` |

Пороги покриття (`go test -coverprofile`, перевірка у `make ci`):
`ldapfilter` 90, `vdir` 85, `config` 85, `ratelimit` 85, `ids` 85, `events` 85, `store` 85, `keyholder` 85, `dirstate` 85, `vault` 85, `totp` 85, `webapi` 85, `web` 85, `web/core` 85, `web/ui` 85, `web/admin` 85, `upstream` 80, `api` 80, `cache` 80, `notify` 75, `listener` 70, загальне ≥ 80. Пороги пакетів перевіряє `scripts/cover-packages.sh` у `make test`.

## In-memory тестовий каталог (`internal/testdir`)
На базі `gldap/testdirectory` з доповненнями:
- AD-подібна схема: `objectCategory`, `objectClass=user/computer/group`, `userAccountControl` з bit-match `:1.2.840.113556.1.4.803:`, `sAMAccountName`, `userPrincipalName`, `memberOf`, `member`, `objectGUID`, `distinguishedName`; `LDAP_MATCHING_RULE_IN_CHAIN` для груп (спрощена реалізація: транзитивне замикання).
- Paged results.
- Імітація кодів bind-помилок AD: user з `uac&2` → `data 533`, `lockoutTime>0` → `775`, `pwdLastSet=0` → `773`.
- Хуки: лічильник викликів (щоб довести, що негативний кеш/lock не ходять в upstream), штучна затримка, примусова «смерть» (для failover).
- Фікстура `testdata/ad.ldif`: 2 OU (`OU=Office`, `OU=Branch`), `CN=Users`, 25 users (3 disabled, 1 locked, 1 must-change), 6 computers, групи `Staff` ⊃ `Managers` ⊃ `Directors` (вкладені), `Contractors`.

## Обов'язкові сценарії (інтеграція, in-memory і Samba)

### Віртуальна база
1. Search по `<virtual_base>` sub `(objectClass=*)` → `ou=users`, `ou=groups`, усі користувачі з двох bases, групи; жодного `computer`.
2. Search `(sAMAccountName=jdoe)` → 1 запис, DN переписано у `cn=...,ou=users,<virtual_base>`, атрибути лише з `attrs.allow`, `uid` змаплено з `sAMAccountName`.
3. Search по атрибуту поза allow → 0 результатів, `resultCode=success`, подія `search{denied_terms}` і `recon` (якщо сигнатура).
4. Disabled користувач не повертається; `(userAccountControl:1.2.840.113556.1.4.803:=2)` від клієнта → 0.
5. Колізія RDN між bases → обидва повертаються з суфіксом, WARN.
6. Computed `mail` для користувача без `mail`; mask телефону; фільтр по computed атрибуту (`(mail=x@corp.local)`) працює через пост-фільтрацію.
7. Група `app-users`: `member` містить усіх, хто пройшов фільтр, з обох bases; `(memberOf=cn=app-users,...)` → ті самі; nested: член `Directors` є членом `Staff`.
8. Paged: клієнт просить 10 → 3 сторінки, cookie працює, після завершення cookie порожній; відкидання cookie іншого з'єднання → `unwillingToPerform`.
9. sizeLimit клієнта < результат → `sizeLimitExceeded` з частковими даними.
10. Будь-який Add/Modify/Delete/ModDN/Compare/Extended(passwd) → відмова + `op_denied`.

### Bind
11. Client bind вірний/невірний; anonymous → відмова.
12. User bind: UPN, `DOMAIN\user`, `sAMAccountName`, віртуальний DN — усі 4 форми → успіх (`DOMAIN\user`, `sAMAccountName` і віртуальний DN — bind за DN акаунта; чужий явний UPN не підміняє акаунт); невірний пароль → `invalidCredentials`, подія `reason=invalid_password`.
13. Disabled/locked/must_change → клієнту `invalidCredentials`, у події справжній reason; `locked_in_ad` level=medium.
14. `require_membership`: користувач не у фільтрі → відмова.
15. Constant-time: 100 невдалих bind'ів (неіснуючий vs невірний пароль) — різниця медіан < 10% (тест із толерансом, позначений `-short` skip).

### Транспорт
16. Клієнт `ldaps` → ALDAP → upstream `ldap` (plain): працює, WARN `insecure_config` про plaintext до upstream.
17. Клієнт `ldap` + `starttls_required` → bind без StartTLS → `confidentialityRequired`.
18. Upstream `ldaps` з невірним CA → всі сервери down, `/readyz` 503, при `tls_insecure_skip_verify=true` — працює + `insecure_config`.
19. mTLS від клієнта (`client_auth=require`) → без сертифіката з'єднання відхилено.

### Failover, кеш
20. Два upstream; зупинити перший → `upstream_down`, запити йдуть на другий; підняти → повернення на primary (`prefer_primary`).
21. `ttl`: другий однаковий запит не ходить в upstream (лічильник); після TTL — ходить.
22. Усі upstream down + `stale_while_down` → відповідь зі `stale_served`; без нього → `unavailable`.
23. `replica`: upstream вимкнено після sync → search працює, user bind → `unavailable`.

### Rate limit / IDS
24. 3 невдачі одного акаунта → `lock{account}`; 4-та спроба з ПРАВИЛЬНИМ паролем → `bind_blocked`, upstream не викликано; після `lock_duration` → успіх.
25. Негативний кеш: та сама (акаунт, пароль) двічі → другий раз upstream не викликано.
26. 20 невдач з IP по різних акаунтах → `lock{ip}`; акаунти з `allow_accounts` не лочаться; IP з `allow_cidrs` не лімітується.
27. Spray: 1 пароль × 6 акаунтів за 1 хв → `attack_start{kind=spray}`; через quiet_period → `attack_end`; summary між ними.
28. Enumeration: 12 різних акаунтів без успіху → `attack_start{kind=enumeration}`.
29. Recon: `(objectClass=*)` sub від `virtual_base` з атрибутом `nTSecurityDescriptor` → `recon{signature=sd_dump}`.
30. Honeytoken bind → `honeytoken{level=high}` + `lock{ip, source=honeytoken}` на 24h; search з `(mail=<honey>)` → те саме.
31. Baseline: learn 10 с (в тесті), потім bind з нового IP → `anomaly{new_ip}`; новий фільтр → `anomaly{new_filter}`.
32. Lockdown on → bind з IP поза `lockdown.allow_cidrs` → `bind_blocked{lockdown}` без upstream; off → працює.
33. Tarpit: IP у стані attack → відповідь не раніше `tarpit.delay`, не більше `max_conns` одночасно.

### Події, API, notify
34. Кожна згенерована подія валідна за `docs/events.schema.json`.
35. Webhook: батч 100 або 2 с; `X-ALDAP-Signature` перевіряється HMAC; 500 від приймача → ретрай з backoff; переповнення черги → `events_dropped_total` і `drop_oldest`.
36. SSE: клієнт відключився на seq=N, перепідключився з `Last-Event-ID: N` → отримує N+1…
37. Scopes: токен `events:read` на `POST /v1/locks` → 403; `admin` → 200 і подія `api_call`.
38. `PUT /v1/config` з невалідним TOML → 400, файл не змінено; валідний → бекап створено, reload, `config_reload{ok=true}`.
39. Notify: `attack_start` → telegram+virola+email (моки) по одному разу; повторна подія в cooldown → не шлеться; під час атаки — digest раз на інтервал.
40. `aldapctl unlock` через IPC знімає lock; через TCP без токена → 401.

### Безпека
41. `TestNoSecretsInOutput`: прогнати всі сценарії з паролями-маркерами `S3CR3T-<uuid>`, зібрати stdout/stderr/події/файли логів/бандл → grep маркерів = 0.
42. Fuzz: 2 хв без panic на `ldapfilter.Parse`, `dn.Parse`, listener BER-вхід (через gldap).
43. Великий запит > `max_request_bytes` → з'єднання закрито, подія `rate_limited{reason=oversize}`.
44. 40 з'єднань з одного IP при `max_conns_per_ip=32` → 33-тє відхилено.
45. `aldap check` на конфігу з `attrs.allow=["*"]` → помилка; з inline-паролем → warn; `account.max_failures=5` → warn.

### Сумісність
46. `ldapsearch -x -H ldaps://... -D cn=app,ou=... -w ... -b ou=users,... '(uid=*)' uid mail` — очікуваний вивід (golden).
47. `ldapsearch -x -ZZ -H ldap://...` — StartTLS.
48. Python `ldap3` (Docker `python:3-slim`): simple bind UPN, paged search 50, читання `memberOf`.
49. Застосунок у стеку — ручний чекліст у `docs/app-stack.md` (не автоматизується).

## Обов'язкові сценарії версії 2.0 (`SPEC.md` §15–§24)

### Режими, сховище, ключ
50. `proxy` без `[store]`: файли сховища не створюються і не відкриваються (`TestProxyModeNoStore`); запити до upstream — golden без змін.
51. Невідомий `server.mode`; `auth = "local"` у `proxy`; `auth = "local"` без `cache.mode = "replica"` — помилки валідації.
52. Сховище: запис читається після перезапуску; другий процес на тих самих файлах — помилка старту.
53. Хибна половина ключа → «не той ключ»; зіпсований байт файла → «пошкоджено»; повідомлення різні й без вмісту записів.
54. Запис, перенесений під інший ключ або в інший розділ, не розшифровується.
55. `store init` не перезаписує наявні файли й виводить лише імена.
56. `store backup` під навантаженням дає копію, що відкривається; `rekey` не змінює даних.
57. Keyholder: успішне отримання; хибний відбиток сертифіката — запит не надсилається; відповідь 404 — без повторів, `store_locked`; помилка транспорту — повтор із паузою.
58. Keyholder недоступний при старті: профіль `local` відповідає `unavailable`, профіль `upstream` працює; `store unlock` відкриває сховище.
59. Половини ключа, DEK і відповідь Keyholder не з'являються в логах, подіях, API, `bundle`.

### Блокування ALDAP
60. Блокування: bind → `invalidCredentials` з `reason=blocked_local`; акаунт зникає з пошуку і з `member`.
61. Блокування сильніше за каталог: увімкнений у каталозі акаунт лишається заблокованим; після строку блокування доступ повертається.
62. `/v1/blocks` без scope `locks:write` — відмова; події `local_block_set` і `local_block_removed`.

### Копія каталогу і стан доступу
63. Перезапуск ядра без upstream: копія завантажується з диска, bind із власним паролем працює.
64. Вимкнений у каталозі акаунт після синхронізації — bind відхилено (`disabled`).
65. Строк дії минає між синхронізаціями — bind відхилено за годинником ALDAP.
66. Тимчасове блокування каталогу не впливає на bind із власним паролем.
67. Запобіжник: зникнення 25% акаунтів — знімок утримано, чинна копія діє, `sync_held`; 15% — застосовано.
68. Затвердження застосовує знімок; відхилення лишає копію; перша синхронізація не обмежується.
69. Копія менша за `guard_min_users` запобіжником не обмежується.
70. Службові поля акаунта не віддаються клієнту поза правилами профілю.

### Власні паролі і код 2FA
71. Bind із власним паролем: UPN, `DOMAIN\user`, sAMAccountName, віртуальний DN; upstream не запитується.
72. Хибний пароль і невідомий акаунт — той самий код і вирівняний час.
73. Понад `max_parallel` одночасних bind: черга без перевищення пам'яті; тайм-аут черги.
74. Перехідний період: акаунт без пароля проходить через upstream, з паролем — лише власним; після дати — `no_local_password`.
75. Після входу паролем каталогу в перехідний період у сховищі немає нових записів пароля (`TestDirectoryPasswordNeverStored`).
76. Політика: кожне правило окремо; межі довжини; ім'я користувача в паролі; історія; перелік витоків.
77. Значення політики зі сховища перекриває конфігурацію; скидання повертає значення конфігурації.
78. Посилання: одноразове; строк; нове скасовує попереднє; п'ять хибних кодів скасовують; хибне ім'я і хибний код дають однакову відповідь.
79. Посилання одного призначення не діє для іншого.
80. Код 2FA для застосунку: «пароль і код» приймається; хибний код і акаунт без 2FA — відмова; повтор — відмова при `totp_reuse_window = "0s"` і прийом у межах вікна з тієї самої адреси.
81. TOTP: вектори RFC 6238; крок ±1; використаний крок удруге не приймається.
82. Password Modify через LDAP у `vault` — `unwillingToPerform`.

### API ядра для вебу
83. Виклик без токена, з токеном іншої ролі, з адреси поза `allow_cidrs` — відмова; тест перебирає всі маршрути обох ролей.
84. Сесія: строк бездіяльності, повний строк, завершення після зміни пароля і блокування; ідентифікатор — 256 бітів із криптографічного джерела.
85. Виклик, що змінює стан, без CSRF-токена чи з чужим — відмова.
86. Вхід адміністратора: аварійний — без `[store]` і без upstream; з каталогу — пароль каталогу в `proxy`, власний у `vault`; без підключеного 2FA — відмова попри членство в групі.
87. Ролі: кожна дія з §21.1 для кожної ролі; чутлива дія після `step_up_after` вимагає код 2FA.
88. Лічильники входів вебу переживають перезапуск; невдалі входи на сторінку не створюють Lock для LDAP.
89. Налаштування панелі зберігаються у сховищі; `settings_changed` не містить секретів.
90. Жодна відповідь API не містить хеша пароля чи секрету TOTP; код посилання є лише у відповіді на його створення.

### Вебконтейнери
91. Заголовки безпеки й атрибути cookie на кожній сторінці; інший `Host` — 400; адреса клієнта із заголовка приймається лише від `trusted_proxies`.
92. Жодного вбудованого скрипта чи стилю в жодній відповіді; `scripts/check-web-compat.sh` — 0.
93. Каталоги `en` і `uk`: однаковий набір ключів, немає невикористаних; `Accept-Language` `uk` і `ru` → `uk`, інше → `en`; cookie перекриває.
94. Сторінка користувача: однакові відповідь і час для наявного й відсутнього акаунта; акаунт без доступу не може встановити пароль.
95. Шлях «посилання → новий пароль → вхід у застосунок» без скриптів (код уведено вручну).
96. Генератор: для кожної комбінації правил політики обидва види дають пароль, що проходить перевірку ядра.
97. `proxy`: панель не показує сторінок і дій власних паролів; маршрутів сторінки користувача немає.

Ручний чекліст браузерів — `docs/web.md`: Chrome 109, Firefox 115, Safari 16, ширина 320 px, без скриптів, обидві теми, обидві мови.

## Samba AD стенд (`deploy/samba-dc/`)
- `docker compose -f deploy/samba-dc/compose.yml up -d` → `dc1` (+ опційно `dc2` як joined DC; якщо join у контейнерах нестабільний — `dc2` = другий незалежний Samba з тим самим LDIF і документоване обмеження).
- Провізія: `samba-tool domain provision --realm=TEST.ALDAP --domain=TEST --server-role=dc --use-rfc2307`; LDIF `testdata/ad.ldif` адаптований; `ldaps` з self-signed CA, експорт CA у `testdata/samba-ca.pem`.
- Тести під tag `integration_samba` читають `ALDAP_TEST_SAMBA_URL`, `..._BIND_DN`, `..._BIND_PASSWORD_FILE` (+ `..._USER_PASSWORD_FILE`, `..._ADMIN_PASSWORD_FILE`, `..._CA`, `..._COMPOSE`; деталі — `docs/samba.md`). Паролі генерує `deploy/samba-dc/init.sh` у `deploy/samba-dc/secrets/` (не в репо).
- Failover-тест: `docker stop dc1` → перевірка → `docker start dc1`.

## CI (`.github/workflows/ci.yml`)
- `push`/`pull_request`: lint, vet, vuln, licenses, unit+integration (in-memory) з race detector, coverage gate, build matrix (linux/amd64, linux/arm64, windows/amd64), docker build `--plain`, shellcheck, `TestNoSecretsInOutput`.
- `schedule` nightly: fuzz 10 хв, `integration_samba`, docker build `--dhi` (якщо є secret `DHI_USERNAME`/`DHI_TOKEN`, інакше skip з попередженням).
- `release` (tag `v*`): бінарники, SBOM, cosign, образ DHI (якщо логін), GitHub Release.

## Артефакти тестів
`coverage.out`, `coverage.html`, `fuzz corpus`, `junit.xml` (через `gotestsum`), логи Samba — у `artifacts/`.
