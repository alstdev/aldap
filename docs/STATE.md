# STATE — де ми зараз

Оновлюється наприкінці кожного етапу (5–10 рядків). Читати першим після `CLAUDE.md`.

## Stage 27a — `standalone`: «Каталог», форма й картка користувача, масові дії, версія 0.24.0 (2026-12-13)
- Stage 27 поділено на 27a–27c (рішення власника 2026-12-12): 27a — ця частина; 27b — «Групи» і «Поля»; 27c — самообслуговування на сторінці користувача (макети схвалено).
- Панель: `/directory` (дерево підрозділів, записи, фільтри, сторінки, дії з підрозділом, позначки для масових дій), `/directory/user` (картка), `/directory/user/new|edit` (форма з перевіркою зміни DN і збереженням введеного), підтвердження масової дії з переліком.
- API ядра для вебу `/v1/web/admin/dir/*`: ролі §25.8, у `proxy`/`vault` — 404; видалення й масові дії — код 2FA у підтвердженні, коли перевірка старша за min(5 хв, `step_up_after`); `GET session` → `confirm_until`, панель показує відлік.
- Каталог: дати ключів SSH (старі ключі без дати її не отримують), масова дія панелі завжди з переліком (`BulkInput.Always`), `409 in_use` з назвами профілів для підрозділу — бази пошуку.
- Відмінності від макетів (список користувачів без відображуваних імен, групи без посилань до 27b, одна форма на картці, картка позначеного користувача без частин акаунта) — `docs/DECISIONS.md`.
- Тести: `internal/web/admin/dir_test.go`, `dir_mockups_test.go` (en/uk), `cmd/aldap/stage27_test.go` (справжнє ядро); Chromium: en/uk, світла й темна теми, 1280/360/320 — без переповнення й помилок.
- Далі: Stage 27b — сторінки «Групи» і «Поля», видалення групи й поля з кодом 2FA, посилання на групи, «Створити групу тут».

## ТЗ: Keyholder — Stage 32 і Stage 33 (2026-12-13)
- Лише документація. Номер «Stage 30a» скасовано: `aldap-keyholder` — Stage 32 після аудиту Stage 31, його аудит безпеки — Stage 33. Stage 31 без Keyholder.
- `develop` потрапляє в `main` після Stage 31 і після Stage 33, щоразу за командою власника.
- Далі: Stage 27.

## Stage 26 завершено: Stage 26d — позначка на видалення, відновлення, масові дії, TUI, версія 0.23.0 (2026-12-13)
- Видалення користувача чи групи позначає запис: застосунки, панель і сторінка користувача його не бачать, вхід — відмова; запис зберігається цілим (групи, власний пароль, 2FA, номери, `uid`/`cn`/`mail` зайняті) і відновлюється одним кроком. Основну групу позначити не можна.
- API: `DELETE`/`…/restore` для користувачів і груп, `?deleted=`, `POST /v1/dir/users/bulk` (до 1000); понад `privacy.mass_guard` — `409 confirm` з переліком і підтвердженням (HMAC за ключем процесу, 15 хв, прив'язане до записів і версій).
- `[privacy]`: `grace_days`, `mass_guard`; поза `standalone` — лише дефолти. Остаточного видалення немає до Stage 30.
- `aldapctl dir user delete|restore|disable`, `dir group delete|restore`, `--deleted`; перелік масової дії підтверджується лише в терміналі, `--yes` його не підтверджує.
- TUI, вкладка `Users`: `n` створює, `e` змінює користувача в `$EDITOR` (`NAME=VALUE`, файл 0600, лише змінене з версією; відхилений текст зберігається).
- Вхід, відхилений під час позначки, лишається відхиленим на `ratelimit.negative_cache_ttl` після відновлення (SPEC §4.3, не послаблюється).
- Покриття `internal/directory` 94.0%. Тест демона: `cmd/aldap/stage26d_test.go` (TESTING 111).
- Далі: Stage 27 — сторінки панелі `standalone` (спершу макети власникові).

## Stage 26c — `standalone`: поля для Linux, ключі SSH, власні поля, версія 0.22.0 (2026-12-13)
- `[directory.posix]` (`enabled`, `uid_min`, `gid_min`, `primary_group`, `home`, `shell`): `posixAccount`, `ldapPublicKey`, `posixGroup` у знімку; профіль показує їх через `attrs.allow`.
- Номери `uidNumber`/`gidNumber` видаються кожному запису (і з `enabled = false`), ніколи вдруге, зокрема після перезапуску; ручний номер — вільний і ще не виданий; старі записи отримують номери на першому старті. Основну групу не можна перейменувати; reload без неї — відмова.
- Ключі SSH через `golang.org/x/crypto/ssh`: Ed25519, ECDSA, `sk-*`, RSA ≥ 3072; DSA, сертифікати, опції — відмова. Змінює лише адміністратор (самообслуговування — Stage 27).
- Власні поля: `/v1/dir/fields`, `aldapctl dir field …`, значення через `fields`/`--attr`; зміни визначення перевіряються за значеннями, зміна типу й видалення зі значеннями — з підтвердженням кількості; видалене поле зі значеннями позначається й відновлюється.
- OPEN: `posixGroup` справжніх груп через профіль (`docs/DECISIONS.md` 2026-12-13); поки — `gid_number` віртуальної групи вручну.
- Покриття `internal/directory` 93.7%. Тест демона: `cmd/aldap/stage26c_test.go`.
- Далі: Stage 26d — позначка на видалення й відновлення, масові дії, `[privacy]`, вкладка `Users` у TUI (0.23.0).

## Stage 26b — `standalone`: профілі над власним каталогом, функції `vault`, версія 0.21.0 (2026-12-13)
- Профіль у `standalone` читає власний каталог через копію в пам'яті (`vdir.Own` над `directory.Snapshot`): пошук, `memberOf` (`directory.local.member_of`), віртуальні групи через `members.ad_groups`, bind за DN застосунку, `uid` і `mail` із власним паролем; дефолти `auth = local`, `cache.mode = replica`, `filter`, `rdn_attr = uid`.
- Зміна каталогу синхронізує копії всіх профілів до завершення виклику; таймер оновлює знімок у момент завершення строку акаунта; перезапуск відновлює копії з `directory.db`. Запобіжника синхронізації й копії на диску в `standalone` немає.
- Вимкнений, прострочений і заблокований тут акаунт: немає в пошуку й `member`, bind — відмова з причиною. Запис через LDAP — `unwillingToPerform`.
- Функції `vault` у `standalone` на акаунтах усього каталогу: посилання, сторінка користувача, 2FA, блокування, список користувачів, вхід у панель із груп власного каталогу; перехідного періоду немає; список зламаних паролів обов'язковий.
- OPEN: `virtual_base` у `standalone` поки обов'язковий (SPEC §25.7 дозволяє справжні DN) — `docs/DECISIONS.md` 2026-12-13.
- Покриття: `internal/directory` 93.4%, `internal/vdir` 94.4%. Тест демона з LDAP-клієнтом: `cmd/aldap/stage26b_test.go`.
- Далі: Stage 26c — власні поля, поля для Linux, ключі SSH (0.22.0).

## Stage 26a — `standalone`: конфігурація, `directory.db`, модель, API, `aldapctl dir`, версія 0.20.0 (2026-12-12)
- Stage 26 поділено на 26a–26d (рішення власника, `docs/DECISIONS.md` 2026-12-12); кожна частина — окремий PR у `develop` і мінорна версія.
- Конфігурація: `server.mode = "standalone"`, `[directory.local] base_dn`, `unique_mail`; `[upstream.*]` і (до 26b) `[profile.*]` у цьому режимі — помилка; демон стартує без профілів лише в `standalone`.
- `directory.db` (рішення власника): формат і шифрування решти файлів сховища через `internal/store`, ключі — лише `entryUUID`, заголовок з ідентифікатором сховища; `proxy`/`vault` не стартують за наявності файлу, `standalone` відмовляється від сховища з акаунтами (`ErrOtherMode`). Резервна копія всіх файлів одного моменту.
- `internal/directory` (покриття 92.8%): підрозділи, користувачі, групи з вкладеністю, історія, засів дерева при першому старті, `dir_changed`.
- API `/v1/dir/{ous,users,groups}` зі scopes `dir:read`/`dir:write` (читання аудитуються); `aldapctl dir ou|user|group …`; `docs/standalone.md` (початок), `api.md`, `events.md`, `aldapctl.md`, `vault.md`, OpenAPI, схема подій.
- Далі: Stage 26b — знімок для профілів, пошук, `memberOf`, bind із власним паролем, стан доступу, функції `vault` у `standalone`, інтеграційний тест.

## ТЗ: Stage 30a, зміни Stage 30, гілки (2026-12-12)
- Лише документація. `SPEC.md` §16.4 (`aldap-keyholder`), §24.7 (гілки), §27 (копія даних за запитом, чотири типи запитів, два строки, банер відповіді, письмові запити, інциденти з даними), §29; `TASKS.md` Stage 30 переписано, Stage 30a додано, Stage 31 охоплює обидва; `TESTING.md` 163–185; `CLAUDE.md` правило 7.
- Гілки: етапи 26–31 зливаються в `develop`; `main` лишається лінією `vault`/`proxy` до аудиту Stage 31.
- Далі: Stage 26 у гілці `develop`.

## Stage 25f — рішення за аудитом `vault`, встановлення з архіву, нижній рядок вебу, версія 0.19.0 (2026-12-12)
- Шість рядків OPEN аудиту 25e закрито кодом із тестами: E-17 (обрізана синхронізація — невдача в обох режимах, запити до каталогу й golden без змін), В.3 (`sync_expiry_warning`), В.5/В.8 (посилання для акаунта з роллю в панелі — лише `admin`, API `403`), E-21, E-22, V4-8 (`[[upstream]] id_attribute`, перенесення ключів, `store_keys_migrated`, запобіжник від помилки в назві атрибута).
- Встановлення з архіву `main` (`docs/install.md`); `release.yml` — лише ручний запуск; CI збирає бінарники й образ `--plain` з розпакованого `git archive`.
- Веб: нижній рядок панелі (версія ядра, інша версія панелі, «Ліцензії»), сторінка ліцензій панелі за новим макетом `admin-licenses.html` (код переліку спільний із `portal`), «Умови користування» на сторінці користувача (`web.portal.terms_url`).
- `CheckNoInline`: вузький виняток для `<a href="https://…" rel="noopener noreferrer">` з негативними тестами (зміна тесту безпеки за рішенням власника про `terms_url`).
- Документи: `AUDIT.md` (усе закрито), `limitations.md`, `TRACEABILITY.md` (§16–§24), `events.md`, `vault.md`, `web.md`, `web-api.md`, `cache.md`, OpenAPI, макети.
- Далі: Stage 26 — `standalone`: власний каталог.

## ТЗ: Stage 25f — рішення за аудитом, встановлення з архіву, нижній рядок вебу (2026-12-12)
- Лише документація, коду й версії не змінено. `TASKS.md`: етап 25f між 25e і 26; `TESTING.md` 151–162; `SPEC.md` §3, §5.1, §15.4, §16.1, §17, §18.1, §18.5, §21, §22.1, §23.1, §24.6, §27.2.
- Шість рядків OPEN аудиту 25e закрито рішеннями власника (рекомендовані варіанти); E-17 змінює й режим `proxy` з дозволу власника.
- Релізів на GitHub немає: встановлення з архіву вихідного коду `main` і збірка на сервері; `release.yml` — лише ручний запуск.
- Нижній рядок: панель — версія й ліцензії (новий макет `admin-licenses.html`), сторінка користувача — умови користування й ліцензії; повідомлення про обробку даних — етап 30.
- Далі: Stage 25f.

## Stage 25e — незалежний аудит режиму `vault`, версія 0.18.1 (2026-12-11)
- Аудит В.1–В.12 (`SPEC.md` §15–§24): десять областей перевіряли окремі субагенти зі свіжим контекстом, плюс власний прохід аудитора. Знахідок 50: High 2, Medium 12, Low 30, Info 6. З них 39 виправлено з тестами, що падали до виправлення, 11 записано як обмеження або прийнято. Відкритих High і вище немає.
- Документи: `docs/AUDIT.md` «Stage 25e» (знахідки, ручний чекліст розгортання, висновок щодо інтернету, залишкові ризики), `docs/THREAT_MODEL.md` (7 сценаріїв), `docs/TRACEABILITY.md` (§15–§24: 258 вимог, 21 прогалина), `docs/security.md`, `docs/limitations.md`, `docs/DECISIONS.md`.
- Сторінка користувача може бути доступна з інтернету лише за восьми умов `docs/AUDIT.md`, «Висновок» (`docs/vault.md`, «User page»).
- Рішення власника (`OPEN` у `docs/DECISIONS.md`): обрізана синхронізація в `proxy` (E-17), E-21, E-22, V4-8, кінцеві дати наперед, посилання для облікових записів з роллю в панелі.
- Toolchain go1.26.12 (E-43: govulncheck у CI знайшов чотири вразливості `net/http` у go1.26.11); у сесії `govulncheck` іде з `-db https://storage.googleapis.com/go-vulndb` і чистий. Тег `dhi.io/golang:1.26.12-debian13-dev` з сесії не підтверджено ⁉️.
- `make integration-samba` зелений (11 тестів). BLOCKED: `podman compose` і справжній Keyholder (ручний чекліст).
- Далі: Stage 26 — `standalone`: власний каталог.

## ТЗ: аудит режиму `vault` — Stage 25e (2026-12-11)
- Лише документація, коду й версії не змінено. `TASKS.md`: новий етап 25e між 25 і 26 — незалежний аудит безпеки `vault` (`SPEC.md` §15–§24, області В.1–В.12, модель загроз, висновок щодо виставлення сторінки користувача в інтернет). Етап 31 лишається повним аудитом і повторно перевіряє виправлення 25e. `SPEC.md` §24.4 посилається на 25e.
- Етап виконує окрема сесія, яка не брала участі в етапах 18–25.
- До завершення 25e сторінку користувача не виставляти в інтернет (`docs/vault.md`, «User page»).
- Далі: Stage 25e, потім Stage 26.

## Stage 25d — розгортання: приклади `proxy` і `vault`, документи, версія 0.18.0 (2026-12-10); Stage 25 завершено
- 25c злито в `main` (PR 27). Зроблено 25d: `deploy/compose/proxy.yml` (ядро саме, `proxy` без сховища) і `deploy/compose/vault.yml` (ядро `vault`, панель, сторінка користувача; мережа `web` 10.89.30.0/24; кожен вебконтейнер має лише свій токен і допускається ядром лише зі своєї адреси); конфігурації в `deploy/compose/proxy/`, `deploy/compose/vault/{aldap,admin,portal}/`.
- `vault`: `auth = "local"`, без перехідного періоду, `breached_check = "off"`; варіант Keyholder закоментовано в `aldap.toml` і `vault.yml` (секрет `keyholder_key`).
- Документи: `docs/web.md` «Running in containers» (три приклади, перший запуск `vault.yml`, перехід на Keyholder), `docs/vault.md` «List of breached passwords», `README`.
- Тести: `cmd/aldap/stage25d_test.go` (три приклади, `TestComposeExample_Proxy`, `TestComposeExample_Vault`), `cmd/aldap-web/example_test.go` (вебконфігурації всіх прикладів); загальні тести захисту compose діють на нові файли.
- Перевірено в сесії з Docker проти Samba-стенду: `docker compose config` трьох файлів; `proxy.yml` — bind застосунку й користувача; `vault.yml` — усі сервіси здорові, Chromium: вхід аварійного адміністратора з 2FA → посилання з повною адресою → сторінка користувача → новий пароль → bind застосунку новим паролем проходить, паролем каталогу — ні.
- BLOCKED: `podman compose` і справжній Keyholder (немає в сесії); OPEN: чекліст у Chrome 109, Firefox 115 і Safari 16; `kind = "generic"`.
- Далі: Stage 26 — `standalone`: власний каталог.

## Stage 25c — сторінка користувача: код 2FA, зміна пароля, підключення застосунку, адреса в посиланні, версія 0.17.0 (2026-12-10)
- 25b злито в `main` (PR 26). Зроблено 25c: сторінки `/sign-in/code` (другий крок входу), `/password` (зміна пароля: чинний пароль, код 2FA за наявності застосунку, правила, генератор), `/app` і `/app/confirm` (секрет показується один раз: QR-код, адреса `otpauth://`, ключ; підключення паролем і першим кодом) у `internal/web/portal` (`signin.go`, `password.go`, `app.go`); кнопки на сторінці облікового запису.
- QR: `rsc.io/qr` (BSD-3-Clause), `internal/web/ui/qr.go` — PNG як `data:`-зображення; також на сторінці підключення 2FA адміністратора в панелі. Ліцензію додано на сторінку ліцензій і в `THIRD_PARTY_LICENSES.md`; SPEC §2.2 називає обрану бібліотеку.
- Ключ ядра `[web.portal] base_url`: із ним відповіді створення посилання для пароля мають `url`; панель показує повну адресу («Копіювати посилання»), `aldapctl user link` і TUI друкують її. Без ключа — лише код.
- Запис у застосунку-автентифікаторі користувача названо організацією з налаштувань, а не продуктом (`userIssuer`, `totp.KeyURI` без issuer).
- Тести: `internal/web/portal/second_test.go` (кроки, відмови, токени, секрет один раз, секрети в журналі), порівняння з макетами `portal-sign-in-code`, `portal-change-password`, `portal-connect-app`, скрипт на нових сторінках; `cmd/aldap/stage25c_test.go` на справжньому демоні (підключення застосунку, вхід із кодом, зміна пароля, вхід застосунку; адреса в посиланні від панелі до входу застосунку).
- Перевірено в Chromium сесії: усі нові сторінки й QR у панелі; en/uk, обидві теми, ширини 1280, 360 і 320; QR-код прочитано декодером.
- Рішення — `docs/DECISIONS.md` (рядки «… (Stage 25c)»).
- OPEN: чекліст у Chrome 109, Firefox 115 і Safari 16; `kind = "generic"`.
- Далі: 25d — `deploy/compose/proxy.yml`, `vault.yml` (варіант із Keyholder), перевірка трьох прикладів, `docs/vault.md` (файл відомих витоків), `docs/web.md`, `README`.

## Stage 25b — сторінка користувача: скрипт, генератор, список слів, ліцензії, версія 0.16.0 (2026-12-10)
- 25a злито в `main` (PR 25). Зроблено 25b: скрипт сторінки користувача в `internal/web/ui/static/aldap.js` — код із посилання (з адреси після `#` у поле, з адреси прибирається), кнопка показу пароля, одноразове надсилання форми, жива перевірка правил, генератор двох видів (слова; випадкові символи).
- Власний список слів: `internal/web/portal/words.txt` (7 776 слів, 3–9 літер), `TestWordList_Properties`; потрапляє в сторінку «Новий пароль» прихованим елементом, CSP без змін.
- Сторінка ліцензій `/licenses` (без входу, працює без ядра) і посилання на неї внизу кожної сторінки користувача; тексти ліцензій у `internal/web/portal/licenses/`, тести звіряють їх із джерелами, а перелік — із модулями `cmd/aldap-web`. Макет ліцензій уточнено: замість `golang.org/x/sys` (не входить у вебконтейнер) — стандартна бібліотека Go.
- Тести скрипта: `internal/web/webtest` (`RunScript`, `dom.js`) запускає скрипт у `node` на сторінках, які написав сервер; `make test` потребує `node`. Сценарій 96 — `TestStage25b_GeneratorMeetsPolicy` (224 політики, обидва види, перевірка `vault.Policy.Check`); `TestStage25b_LiveRulesAgreeWithCore`; `TestStage25b_GeneratedPasswordSignsIn` (справжній демон, bind через LDAP згенерованим паролем); `TestScript_GeneratedMatchesMockups`.
- Перевірено в Chromium сесії: показ пароля, код з адреси, жива перевірка, обидва види генератора й копіювання, подвійне натискання «Зберегти пароль», сторінка ліцензій; en/uk, світла й темна теми, ширини 1280, 360 і 320.
- Рішення — `docs/DECISIONS.md` (рядки «… (Stage 25b)»).
- OPEN: чекліст у Chrome 109, Firefox 115 і Safari 16; `kind = "generic"`.
- Далі: 25c — `rsc.io/qr`, сторінка коду 2FA під час входу, зміна пароля, підключення застосунку з QR, адреса сторінки користувача в посиланні (`[web.portal]` ядра).

## Stage 25a — сторінка користувача: каркас і екрани з макетами, версія 0.15.0 (2026-12-10)
- Stage 25 поділено на 25a–25d (рішення власника, `docs/DECISIONS.md`). Зроблено 25a: `aldap-web portal` (пакет `internal/web/portal`, виклики `/v1/web/portal/*` у `internal/web/core/portal.go`): вхід, встановлення пароля за посиланням (два кроки), новий пароль (також перший власний пароль у перехідний період), обліковий запис, вихід, сторінки помилок.
- Правила §22.2: однаковий текст відмови входу й посилання для всіх причин; пароль не повертається на сторінку; порушені правила політики позначаються; після встановлення пароля — повторний вхід; у `proxy` і без ядра сторінки кажуть, що сервіс недоступний.
- `Referrer-Policy: same-origin` замість `no-referrer` (рішення власника; SPEC §20.3, рядок «Origin of a form» закрито). SPEC §2.2 і §18.6: власний список слів замість списку EFF (сам список — у 25b).
- Тести: `internal/web/portal` (вхід, посилання, новий пароль, обліковий запис, заголовки й cookie, секрети в журналі, порівняння з вісьмома макетами обома мовами), `internal/web/core/portal_test.go`, `cmd/aldap/stage25a_test.go` на справжньому демоні: сценарій 95 (посилання → новий пароль → bind LDAP), 94 (однакові сторінки відмов; акаунт без доступу), 97 (сторінка користувача в `proxy`).
- Макети чотирьох екранів без макета намальовано й показано власникові: код 2FA під час входу, зміна пароля, підключення застосунку, ліцензії (`docs/ui/mockups/*/portal-*.html`).
- Перевірено в Chromium сесії: вхід, відмова, посилання, новий пароль, обліковий запис, меню, вихід; en/uk, світла й темна теми, ширини 1280, 360 і 320; форми надсилаються зі справжнього браузера.
- Не зроблено в 25a (далі за планом): код 2FA під час входу, зміна пароля, підключення 2FA (25c) — акаунт із підключеним застосунком поки не входить на сторінку; скрипт, генератор, список слів, сторінка ліцензій (25b); compose і документи (25d).
- OPEN: чекліст у Chrome 109, Firefox 115 і Safari 16; `kind = "generic"`.
- Далі: 25b — скрипт (код із посилання, показ пароля, генератор, жива перевірка правил), власний список слів, сторінка ліцензій.

## ТЗ 2.1 — режим `standalone`, персональні дані (2026-12-10)
- Лише документація, коду й версії не змінено. `SPEC.md` 2.1: §25 власний каталог (`standalone`), §26 перенесення з LDAP чи AD і паролі, §27 персональні дані, §28 основи для майбутніх модулів (RADIUS, постачальник входу — не реалізуються), §29 події, API, конфігурація, приймання.
- `TASKS.md`: етапи 26–29 `standalone`, 30 персональні дані; аудит безпеки перенесено на етап 31. Етап 25 без змін.
- `TESTING.md`: сценарії 98–150. `CLAUDE.md`: заборони 6, 8, 9 уточнено, додано 13–16. `docs/legal.md`: перелік норм щодо персональних даних.
- Рішення й два відкриті питання — `docs/DECISIONS.md` (рядки 2026-12-10 від «Standalone mode»).
- Макетів нових сторінок немає: їх малює сесія етапу, що будує сторінку (етапи 27, 28, 30), і показує власникові до коду.
- Далі: Stage 25 — сторінка користувача.

## Stage 24d — образ вебконтейнера, приклад compose, чекліст браузерів, версія 0.14.0 (2026-12-10)
- Stage 24 завершено. Зроблено 24d: цілі `dhi-web` і `plain-web` у `Dockerfile` (лише `aldap-web`, користувач 65532, без тому й без команди за замовчуванням, перевірка стану `aldap-web healthcheck`); `build.sh` збирає обидва образи (`IMAGE`, `WEB_IMAGE`).
- `deploy/compose/proxy-admin.yml` з каталогами `proxy-admin/aldap` (конфігурація ядра: `proxy`, `[store]`, копія каталогу, `[web]`, аварійний адміністратор) і `proxy-admin/admin` (`web.toml`). Сервіси: `aldap`, `admin`, одноразовий `aldapctl` (профіль `tools`). Мережа панелі з ядром — `internal`; панель публікується на `127.0.0.1:8443` (`ALDAP_ADMIN_ADDR`, `ALDAP_ADMIN_PORT`).
- `docs/web.md`: розділ «Running in containers» (перший запуск, що видно при пропущеному кроці) і чекліст браузерів із 13 кроків зі станом перевірок.
- Тести: `cmd/aldap/stage24_test.go` (захист сервісів, вебконтейнер без даних ядра, конфігурація прикладу), `cmd/aldap-web/example_test.go`; `stage18_test.go` бачить файли `deploy/compose`, чотири базові образи, обидва образи в `build.sh`. CI: job `docker-plain` збирає обидва образи й перевіряє `docker compose config` прикладів.
- Перевірено в сесії: обидва образи `plain` зібрано, приклад запущено з нуля за кроками `docs/web.md` (`dockerd` сесії, без каталогу за ним), вхід аварійного адміністратора справжнім браузером, усі сторінки панелі; чекліст пройдено скриптом у Chromium сесії (en/uk, 1280/360/320).
- Виправлено за результатом CI: лічильник обмежувача з'єднань (`internal/listener`, `Limiter.Acquire`) на мить показував більше за ліміт під час відмов — тепер відмова лічильника не чіпає (`TestLimiter_CountNeverAboveLimit`); нестабільна перевірка `hasNot` у тестах панелі не враховує приховані поля форм.
- BLOCKED: чекліст у Chrome 109 і Firefox 115 (збірки недоступні із сесії) — `TASKS.md`. Не перевірено: `podman compose`, збірка DHI (немає входу до `dhi.io`), приклад із справжнім каталогом.
- OPEN: чекліст у старих браузерах; форма й `Origin`; адреса сторінки користувача в посиланні (Stage 25); `kind = "generic"`.
- Далі: Stage 25 — сторінка користувача, генератор, QR, `deploy/compose/proxy.yml` і `vault.yml`.

## Stage 24c — панель адміністратора: дії, версія 0.13.0 (2026-12-10)
- Зроблено 24c: форми картки (блокування з причиною й останнім днем, зняття блокування, зняття тимчасового блокування, посилання для пароля і його скасування, відключення застосунку-автентифікатора), зняття блокування на сторінці «Блокування», сторінка утриманого оновлення `/sync?app=<профіль>` із рішенням, кінець перехідного періоду на «Застосунках», посилання 2FA на «Адміністраторах», форма налаштувань.
- Код: `internal/web/core/actions.go` (11 викликів, межі значень), `internal/web/admin/{actions,settings}.go`, шаблони `stepup.html`, `sync.html`, блок стилів «Actions», копіювання коду в `aldap.js`.
- Правила: токен сесії в прихованому полі кожної форми; після дії — `303` на сторінку з `notice` зі сталого переліку; `404`/`409` ядра → «стан уже змінився»; чутлива дія зі старою перевіркою 2FA → сторінка коду, форма якої несе значення дії; код посилання — лише у відповіді форми.
- У `proxy`: форм про власні паролі немає, їхні адреси — 404.
- Тести: `internal/web/admin/actions_test.go` (сесія й токен, ролі, що пропонує сторінка, кожна дія, перевірка значень, повторне надсилання, збої ядра, код 2FA, посилання один раз, `proxy`, налаштування), `TestUserActions_MatchMockup`, `TestClient_ActionCalls`, `TestWebClient_AdminContract` (дії проти справжнього сервера ядра), `TestWebClient_Bounds`.
- Відхилення від макета `admin-user-actions.html`: посилання показано кодом без адреси сторінки користувача; форма блокування і створене посилання — у відповідях на окремі запити; поки показано створене посилання, кнопки «Створити посилання» немає.
- OPEN: адреса сторінки користувача в посиланні (до Stage 25); форма й `Origin`; `kind = "generic"`.
- Далі: 24d — образ `aldap-web`, `deploy/compose/proxy-admin.yml`, чекліст браузерів у `docs/web.md`.

## Stage 24b — панель адміністратора: сторінки перегляду, версія 0.12.0 (2026-12-10)
- Зроблено 24b: меню панелі й сторінки «Користувачі» (`/users`: пошук, фільтри з кількістю, 25 на сторінку), картка (`/users/card?account=<DN>`), «Блокування» (`/locks`), «Події» (`/events`, 200 найновіших, групи `show`), «Застосунки» (`/apps`), «Адміністратори» (`/admins`), «Налаштування» (`/settings`, лише значення). Сторінки нічого не змінюють.
- Код: `internal/web/core/panel.go` (вісім викликів читання й типи), `internal/web/admin/{users,pages}.go`, сім шаблонів, блоки стилів «Lists», «Card of a user», «Settings», `ui.Catalog.Span`, `ui.Chip.Icon`.
- Ядро: `counts`, `locked_until`, `last_failure`, `password_set` у `GET users`; `checked` у картці (`internal/webapi/panel.go`, `cmd/aldap/webpanel.go`, `docs/openapi.yaml`).
- У `proxy`: немає колонок «Пароль» і «Застосунок-автентифікатор», фільтра «Без пароля» (адреса з ним — 404), розділів картки про пароль і 2FA, політики й генератора в налаштуваннях.
- Тести: `TestUsers_MatchesMockup`, `TestUser_MatchesMockup` (відмінності — `usersDiff`, `userDiff`: без відображуваних імен, без дій), `internal/web/admin/pages_test.go` (сесія, збої ядра, погані адреси, екранування, стани, `proxy`), `TestClient_PanelCalls`, `TestWebClient_AdminContract` для нових викликів.
- Відхилення від макетів: обліковий запис показано іменем входу й UPN (копія каталогу не має відображуваних імен); рядок тимчасового блокування без «Остання адреса» (адреса є в історії).
- OPEN: без змін (форма й `Origin`; адреса сторінки користувача в посиланні — 24c; `kind = "generic"`).
- Далі: 24c — дії (блокування, розблокування, посилання для пароля, скидання 2FA, чутливі дії, утримана копія, перехідний період, форма налаштувань, посилання 2FA адміністратора).

## Stage 24a — вебконтейнер: каркас, вхід, огляд, версія 0.11.0 (2026-12-10)
- Stage 24 поділено на 24a–24d (`docs/DECISIONS.md`). Зроблено 24a: програма `aldap-web` (`admin`, `healthcheck`, `version`; `portal` відмовляє до Stage 25), конфігурація TOML + `ALDAP_WEB_*`, заголовки, cookie `__Host-`, `allowed_hosts`, `base_url`, `trusted_proxies`, `proxy_protocol`, ліміти.
- Пакети: `internal/web` (слухач, перевірки кожного запиту), `web/core` (клієнт вебAPI ядра з власними типами), `web/ui` (каталоги `en`/`uk`, шаблони, одна таблиця стилів, один скрипт), `web/admin` (панель), `web/webtest`. Бінарник не містить пакетів ядра (`TestWebBinary_NoCorePackages`).
- Сторінки панелі: вхід, підключення 2FA за посиланням (ключ текстом, без QR), огляд; сторінки помилок. У `proxy` приховано все про власні паролі.
- Ядро: додаткові поля в `GET /v1/web/admin/overview` і `logins_today` в `apps` (`internal/webapi/panel.go`, `cmd/aldap/webpanel.go`, `docs/openapi.yaml`).
- `scripts/check-web-compat.sh` (`make web-compat`, крок job `lint`); `docs/web.md`.
- Тести: `TestSignIn_MatchesMockups`, `TestOverview_MatchesMockup` (тексти сторінок проти макетів, відмінності — явним списком `overviewDiff`), `TestCatalogs_Complete`, `TestCatalogs_KeysInUse`, `TestTemplates_NoVisibleStrings`, `TestEveryAnswer_HeadersAndCookies`, `TestWebClient_AdminContract` (клієнт проти справжнього сервера ядра), `TestNoSecretsInOutput` для вебу.
- OPEN: «Origin of a form» (Safari 16.0–16.3 не надсилає форми); «Address of the user page in a password link» (рішення потрібне у 24c); стан доступу для `kind = "generic"` (без змін).
- Далі: 24b — сторінки перегляду (користувачі, картка, блокування, події, застосунки, адміністратори, налаштування), навігація; скоротити `overviewDiff`.

## Stage 23d — вкладка `Users` у TUI, версія 0.10.0 (2026-12-09). Stage 23 завершено
- Зроблено: вкладка `Users` (восьма, клавіша `8`) — список як у `user list`; `enter` показує обліковий запис (`user show`), `b` блокує (причина обов'язкова, необов'язкова тривалість), `u` розблоковує, `l` створює посилання, `t` відключає 2FA; кожна зміна питає `[y/n]`.
- Код посилання показується один раз на окремому екрані й ніде не лишається після його закриття.
- Код: `cmd/aldapctl/tui.go` (`usersKey`, `overlay`, `parseBlockInput`), `tui_view.go` (`userRows`, `overlayView`, довідка без порожніх рядків), `tui_keys.go`; `userRows` у `users.go` спільний для `user show` і TUI.
- Тести: `TestTUI_Users`, `TestTUI_UsersNotAvailable`, `TestTUI_UsersMatchCLI` (дії вкладки = команди `aldapctl user`), `TestParseBlockInput`; `TestTUI_Fits80x24` і `TestTUI_HelpListsEveryKey` охоплюють нову вкладку.
- Stage 23 закрито: 23a–23d злито, сценарії 83–90 виконано (`TESTING.md`).
- OPEN: стан доступу для `kind = "generic"` (без змін).
- Далі: Stage 24 — вебконтейнер і панель адміністратора (`cmd/aldap-web`, `internal/web`).

## Stage 23c — виклики сторінки користувача, версія 0.9.0 (2026-12-09)
- Зроблено: `/v1/web/portal/` — `info`, `login`, `login/code`, `session`, `logout`, `link/check`, `link/password`, `account`, `password/set`, `password/change`, `totp/start`, `totp/confirm` (лише режим `vault`, облікові записи профілів `auth = "local"`, токен ролі `portal`); сесії з кроком (`totp`, `set_password`; `403 wrong_step`), нова сесія після коду; `[web.portal]` `session_idle`, `session_max`.
- Вхід: власний пароль і код 2FA другим кроком; у перехідний період обліковий запис без власного пароля входить паролем каталогу (один bind поруч з одним обчисленням хешу) і може лише задати власний пароль (подія `self_enrolled`).
- Завершення сесій: після задання чи зміни пароля — усі вебсесії облікового запису (сторінка й панель); доступ перевіряється на кожному виклику (блокування, вимкнення, строк дії, вихід із копії).
- Налаштування сторінки у сховищі (`internal/vault/page.go`): генератор `[vault.generator]`, `org_name`, `support_contacts` у `[web.portal]`; поле `page` у `PUT /v1/web/admin/settings`; `settings_changed` з назвами ключів.
- Код: `internal/webapi/portal.go` (інтерфейс `Portal`, поле `Route.Step`), `cmd/aldap/webportal.go` (реалізація на контролері), `vault.SetPasswordAfter` (код 2FA витрачається лише для прийнятого пароля).
- Огляд безпеки перед злиттям: лічильники невдалих входів ведуться за обліковим записом, на який указує ім'я (`AdminName`, `PortalName`; виправлено й для панелі з 23b), код 2FA перевіряється до нового пароля, сесії незавершеного входу рахуються окремо, вхід, що збігся зі зміною пароля, сесії не відкриває.
- Тести: 83 (усі маршрути, обидві ролі, на демоні), 84 і 90 повністю — `cmd/aldap/stage23c_test.go`, `internal/webapi/portal_test.go`, `internal/vault/page_test.go`; `TestCSRF` охоплює виклики сторінки; покриття webapi 94%, vault 95%.
- OPEN: стан доступу для `kind = "generic"` (без змін).
- Далі: Stage 23d — вкладка `Users` у TUI (дії як в `aldapctl user`), закриття Stage 23.

## Stage 23b — адміністратори з каталогу, виклики панелі, версія 0.8.0 (2026-12-09)
- Зроблено: вхід `kind = "directory"` (вибірка адміністраторів зі сховища, порядок: роль → стан доступу й блокування → 2FA панелі → пароль → код; у `proxy` — один bind до каталогу, у `vault` — власний пароль); підключення 2FA панелі за посиланням `admin_2fa` (`enroll/start`, `enroll/confirm`); сесія перевіряє роль і доступ на кожному виклику.
- Виклики панелі `/v1/web/admin/`: `overview`, `users`, `users/{account}` (`block`, `link`, `totp`), `locks`, `blocks`, `events`, `apps` (`transition`), `admins` (`link`), `settings`, `sync/{profile}/held`; ролі й чутливі дії — у таблиці маршрутів `internal/webapi/server.go`.
- Код: `internal/webapi/{directory,panel}.go` (інтерфейси `Directory`, `Panel`), `cmd/aldap/{webadmins,webpanel}.go` (реалізація на контролері); `vaultState.twofa` — записи 2FA й посилання є завжди, коли є `[store]`; строк дії посилань у сховищі (`internal/vault/settings.go`).
- Події `admin_action`, `settings_changed`; причини `web_login_fail`: `totp_not_enrolled`, `no_access`, `link_invalid`.
- Тести: 86 (каталог, обидва режими), 87, 89, 90 для панелі — `cmd/aldap/stage23b_test.go` (стенд `startPanel` зі спільним годинником вебу і сховища), `internal/webapi/{directory,panel}_test.go`; покриття webapi 95%.
- Налаштування сторінки користувача (генератор, назва організації, контакти) перенесено до 23c разом із `[web.portal]`.
- OPEN: стан доступу для `kind = "generic"` (без змін).
- Далі: Stage 23c — `[web.portal]`, виклики `/v1/web/portal/*`, завершення сесій після зміни пароля і блокування; сценарії 83, 84, 90 повністю; тест «токен `portal` не відкриває жодного виклику панелі».

## Stage 23a — listener вебу, сесії, аварійний адміністратор, версія 0.7.0 (2026-12-09)
- Stage 23 поділено на 23a–23d (`TASKS.md`, `docs/DECISIONS.md`); зроблено 23a.
- Зроблено: `internal/webapi` (клієнти з ролями, порядок перевірок, сесії та CSRF у пам'яті, підвищення довіри, лічильники входів із записом у сховище, аварійний адміністратор, однакова відмова з вирівнюванням часу); `cmd/aldap/web.go` (listener `[web]`, лише TLS, reload); конфігурація `[web]`, `[[web.client]]`, `[web.admin]` `emergency_*`, `session_*`, `step_up_after`; сховище — схема 4 (`web_counters`); події `web_login_ok|fail`, `web_blocked`.
- API й CLI: `/v1/web/admin/{info,login,session,logout,step-up}`; `GET /v1/admin/totp` (область `ipc`: лише IPC-сокет); `aldapctl admin init|totp-show`.
- Тести: 83, 85, 88, 84 (строки, ідентифікатор), 86 (аварійний) — `internal/webapi/*_test.go`, `cmd/aldap/stage23a_test.go`, `cmd/aldapctl/admin_test.go`, `internal/api/admin_test.go`; покриття webapi 94%.
- Перед етапом: тести вартості зіставлення (`TestAudit14_A3_*`) рахують операції, а не час (нічне падіння на `main`).
- Рішення власника: пороги входів вебу — значення `[ratelimit]` з окремими лічильниками; без `[store]` лічильники в пам'яті; клієнт `portal` у `proxy` — помилка конфігурації.
- OPEN: стан доступу для `kind = "generic"` (без змін).
- Далі: Stage 23b — вхід адміністратора з каталогу (групи, ролі, 2FA за посиланням), виклики панелі §21, налаштування у сховищі, події `settings_changed`, `admin_action` (сценарії 86 каталог, 87, 89, 90).

## Stage 22 — власні паролі, версія 0.6.0 (2026-12-09)
- Зроблено: `internal/vault` (argon2id у форматі PHC, черга `max_parallel` з тайм-аутом 5 с → `busy`, хеш-заглушка, перерахунок параметрів, історія, політика з перекриттям у сховищі, перелік витоків, посилання, записи 2FA, вікно повтору) і `internal/totp` (RFC 6238, розбір рядка «пароль і код»); bind у профілі `auth = "local"` (`internal/vdir/local.go`): пошук імені в копії без upstream, перехідний період `transition_until`, `second_factor = "totp"`.
- Сховище: схема 3 (кошики `passwords`, `links`, `totp`, `settings`), `Store.MAC`. Конфігурація: `[vault.hash|policy|link]`, ключі профілю `second_factor`, `totp_reuse_window`, `transition_until`; у режимі vault обов'язковий `breached_file` або `breached_check = "off"`.
- API й CLI: `/v1/users`, `/v1/users/{account}`, `/v1/users/{account}/link`, `/v1/users/{account}/totp`; `aldapctl user list|show|link|totp-reset`; події `password_*`, `totp_*`, причини `totp_not_enrolled`, `totp_invalid`, `busy`, `store_error`, `bind_ok.data.via`.
- Тести: сценарії 71–82 і власний пароль у 63 та 66 (`internal/vault/*_test.go`, `internal/totp/totp_test.go`, `internal/vdir/local_test.go`, `cmd/aldap/own_passwords_test.go`: `TestDirectoryPasswordNeverStored`, `TestNoSecretsInOutput_OwnPasswords`); fuzz `FuzzSplitPassword`, `FuzzParseCode` (у `make fuzz` і нічному CI); покриття vault 95%, totp 97%.
- Обмеження: сторінка, де користувач уводить код посилання, з'явиться з вебінтерфейсом (Stage 23+); до того діє перехідний період (`docs/limitations.md`).
- Нова версія лінтера позначає `G402` у двох давніх місцях `tls_insecure_skip_verify`: додано локальні винятки з причиною (`docs/DECISIONS.md`).
- OPEN: стан доступу для `kind = "generic"` (без змін).
- Далі: Stage 23 — API ядра для вебу, адміністратори.

## Stage 21 — копія каталогу на диску, стан доступу, запобіжник, версія 0.5.0 (2026-12-09)
- Зроблено: `replica.db` (копія профілю в режимі vault, прив'язана до відбитка конфігурації; старт без upstream — `source=disk`), службові поля AD у копії, стан доступу bind (`unknown_account`, `disabled`, `expired`, `locked_in_ad` лише з `respect_lockout`), запобіжник (утримання, `/v1/sync/{profile}/held`, `aldapctl sync review|approve|reject`, події `sync_held|approved|rejected`), вибірка адміністраторів `[web.admin]` у сховищі (схема 2).
- Код: `internal/dirstate/{access,guard,replica,admins}.go`, `internal/vdir/access.go`, `internal/cache/replica.go` (Guard, Restore, Held), `internal/store` (`replica.db`, `ReplaceBucket`), `cmd/aldap/{replicadisk,admins}.go`, `internal/api/sync.go`.
- Тести: сценарії 63–70 (`internal/vdir/access_test.go`, `internal/cache/guard_test.go`, `internal/dirstate/*_test.go`, `cmd/aldap/stage21_test.go`), Samba — `TestSamba_AccessState`; `make integration-samba` у сесії зелений (11 тестів; dockerd з дзеркалом `mirror.gcr.io` через ліміт Docker Hub).
- Перенесено в Stage 22: bind із власним паролем у сценаріях 63 і 66 (КП Stage 22).
- OPEN: стан доступу для `kind = "generic"` (лише вибірка) — `docs/DECISIONS.md`.
- Далі: Stage 22 — власні паролі.

## Stage 20 — сховище, ключ, режими, блокування ALDAP, версія 0.4.0 (2026-12-09)
- Зроблено: `server.mode`, `profile.<name>.auth`; `internal/store` (bbolt, AES-256-GCM, ключ із двох половин, перевірка ключа, схема, один процес, перевірки прав і локального диска, резервна копія, зміна ключа); `internal/keyholder` (клієнт з відбитком сертифіката, повтори лише на транспортних помилках) і підставний сервер `khtest`; `internal/dirstate` (блокування ALDAP).
- Демон: `cmd/aldap/vault.go` (відкриття, закритий стан, запит половини у фоні, перемикання джерела другої половини через reload з перевіркою), `cmd/aldap/blocks.go`; vdir: bind, пошук, групи, репліка; API `/v1/blocks`, `/v1/store*`; `aldapctl blocks`, `user block|unblock`, `store init|status|unlock|backup|rekey|keyholder-slot`.
- Тести: сценарії 50–62 (`cmd/aldap/store_test.go`, `cmd/aldapctl/store_test.go`, `internal/{store,keyholder,dirstate,api,vdir,config,ratelimit}`); golden без змін; покриття store 87.9%, keyholder 92.2%, dirstate 92.7%; пороги пакетів — `scripts/cover-packages.sh` у `make test`.
- Документація: `docs/vault.md`, `docs/events.md`, `docs/api.md`, `docs/aldapctl.md`, `docs/limitations.md`, OpenAPI, схема подій, `docs/config.md`; рішення — `docs/DECISIONS.md` (2026-12-09).
- Ліцензії: `go.etcd.io/bbolt` (MIT) — рядок у `THIRD_PARTY_LICENSES.md` записано вручну (хости `go.etcd.io`, `go.yaml.in`, `google.golang.org` недоступні з сесії); звірити з job `lint`.
- Далі: Stage 21 — копія каталогу на диску, стан доступу, запобіжник.

## Stage 19 — нейтральні приклади і шаблони сповіщень, версія 0.3.0 (2026-12-08)
- Зроблено: профіль-приклад `app` у `SPEC.md`, `aldap.toml.example`, `docs/`, `deploy/`, тестах; приклад стеку — `deploy/app-stack`, `docs/app-stack.md`, podman-юніти `aldap-app.*`; образ застосунку задається обов'язковою змінною `APP_IMAGE`.
- Новий тип каналу `ntfy` (`internal/notify/channels.go`, валідація в `internal/config/validate.go`), тести з підставним сервером (`internal/notify/ntfy_test.go`), рядки валідації в `TestValidate_Rules`.
- `docs/notify.md`: `telegram`, `virola`, `ntfy` — шаблони вебхука; конфігурації попередніх версій — `TestValidate_ChannelsUnchanged`, `TestStage8_NotifyAttack`.
- Назва продукту лишилася лише як тип каналу, у його тестах і описі (`git grep -i`).
- Перед етапом: PR із перенесеними оновленнями Dependabot (0.2.1).
- Далі: Stage 20 — сховище, ключ, режими, блокування ALDAP.

## Stage 18 — відповідність спільним правилам, версія 0.2.0 (завершено 2026-12-08)
- Зроблено: версія у файлі `VERSION` (0.2.0; `CHANGELOG.md` без `[Unreleased]`, попереднє — 0.1.0); digest базових образів на кожну збірку (`build.sh` → build-аргументи `*_DIGEST`, `dist/base-images.txt`, мітки); Dependabot; сканування секретів gitleaks з модуля `tools/` (`make secrets`, самоперевірка на підкладеному токені); `scripts/changes.sh` і легкий шлях для змін лише в документації; `timeout-minutes`, `concurrency`, `persist-credentials: false`; ліміти в усіх compose, LDAPS на хості 1636, `restart: always`; `docs/podman.md` (перезавантаження, `podman unshare chown`, cgroup); `make docs-check`.
- Тести: `cmd/aldap/stage18_test.go` (workflow, Dependabot, версія, класифікатор і пошук документів, які читає код, compose, digest у `Dockerfile`, `build.sh` з підставним `docker`, `check-secrets.sh`); мутації перевірено вручну.
- Перевірено в сесії: Samba 10/10 з лімітами; quick start з лімітами проти стенду (healthy, LDAPS 1636, `check --online`); образ `--plain` з digest. DHI-збірка — BLOCKED (`dhi.io`).
- Середовище: локальна копія мала стару SHA-1-історію — репозиторій тепер SHA-256, потрібен новий клон; github.com releases недоступні (gitleaks — через Go module proxy); `docs.podman.io` недоступний.
- OPEN (DECISIONS 2026-12-08): `ldap3` без хешів у CI, коментарі `# v6` біля дій, `golangci-lint@latest`, `MPL-2.0` в `ALLOWED_LICENSES`.
- Злито: PR 3 (fast-forward у `main`), CI зелений: ci, samba, release (dry run). Легкий шлях перевірено pull request лише з цим записом: виконуються `changes` і `privacy, secrets, docs`, решта job пропущена умовою.
- Далі: Stage 19 — нейтральні приклади і шаблони сповіщень (версія 0.3.0).

## Stage 17 — ТЗ 2.0 (завершено 2026-12-07)
- Зроблено: `SPEC.md` 2.0 (§15–§24) — режими `proxy` і `vault`, сховище з ключем із двох половин (друга — файл або Keyholder), копія каталогу на диску, блокування ALDAP, власні паролі з перехідним періодом, посилання для встановлення пароля, код 2FA, вебконтейнер `aldap-web` (панель адміністратора і сторінка користувача).
- Лише документація: коду не змінено. Макети — `docs/ui/mockups/` (18 сторінок двома мовами), опис — `docs/ui/README.md`. Спільні правила — `.claude/rules/`.
- `CLAUDE.md`: заборони 6 і 8–12, вебстек, мови. `TESTING.md`: сценарії 50–97. `TASKS.md`: етапи 18–26.
- Відкрите: автоматизація браузерних тестів на Chrome 109 і Firefox 115 (`docs/DECISIONS.md`, OPEN); до рішення діє ручний чекліст.
- Далі: Stage 18 — відповідність спільним правилам (CI, compose, образи).

## Stage 16 — фільтр окремого піддерева `profile.<name>.sources` (завершено 2026-12-06)
- Зроблено: `[[profile.<name>.sources]]` (`base` + необов'язковий `filter`), ефективний фільтр в одному місці (`profile.Rules.Restrict`/`Outside`) на всіх шляхах: пошук, читання, bind, `require_membership`, групи, репліка, TTL-кеш, тестовий endpoint, `check --online`, API, aldapctl, TUI. `SPEC.md` 1.1/1.2.
- Golden-запис запитів на коді до змін (`TestUpstreamRequestsGolden`): профілі без `sources` шлють побайтово ті самі запити.
- Незалежний аудит (`docs/AUDIT.md`, Stage 16): F2 (Medium, старіша — підміна акаунта через UPN при bind `DOMAIN\user`/голим іменем, відтворено на Samba) і F1 (Low — написання DN) виправлені; F4 (mock) виправлено; F3, F5, F6 прийнято.
- Поведінка змінилася: bind `DOMAIN\user` і голим ім'ям — за DN акаунта, знайденого за sAMAccountName; `user_bind.default_domain` не діє (попередження); `#hex` біля фільтрованих джерел — помилка.
- Перевірено локально: unit (1840 тестів, покриття 91.0%), integration `-race`, Samba 10/10, `golangci-lint` 0 (усі теги), `make privacy`, `windows-ctl`, fuzz `FuzzParseDN` 60 с, образ `--plain` збирається. `govulncheck`/`licenses`/`shellcheck` — лише в CI.
- Середовище: `TestDaemon_Ldap3` потребує `ldap3` на хості (pip у контейнері не проходить TLS-проксі сесії); Docker daemon запускається вручну.
- Другий незалежний прохід аудиту (`docs/AUDIT.md`): V1–V4 (Low) виправлені — розміщення записів за написанням бази фільтрованого джерела каталогом (`vdir/filtered.go`), İ/ı у порівнянні DN, один бюджет невдач для UPN поза піддеревами, mock. Samba 10/10, integration `-race`, golden без змін.
- Третій незалежний прохід (`docs/AUDIT.md`): W1, W2 (Low) виправлені — noSuchObject, відсутній запис чи нерозібраний DN бази фільтрованого джерела відхиляють пошук (повтор через 30 с), транзитна помилка зберігає попереднє читання; mock порівнює `(attr:=v)` як рівність. Відкритих знахідок немає.
- CI: `actions/checkout` v6.1.0 (v4 не вміє SHA-256-репозиторій); toolchain go1.26.11 і `dhi.io/golang:1.26.11-debian13-dev` — govulncheck у CI знайшов GO-2026-6859 (`net/http`).
- Власнику: секрети Actions `FORBIDDEN_TOKENS`, `DHI_USERNAME`, `DHI_TOKEN`.
- Далі: рев'ю людиною; за потреби — нормалізація Unicode у порівнянні DN (потрібна залежність `golang.org/x/text`).

## Stage 15 — очищення від персональних даних (завершено 2026-12-06)
- Зроблено: шлях модуля `aldap`; образ лише локальний (`release.yml` без push, Compose з `pull_policy: never`); прибрано посилання на репозиторій, назви робочих гілок, абсолютний шлях, зазначення виконавця; тестове ім'я замінено (`Tina Tanner`).
- Додано: `scripts/check-privacy.sh`, `make privacy` (входить у `make ci`), job `privacy` у CI, тести `TestCheckPrivacy_Tree`, `TestCheckPrivacy_Commits`.
- Репозиторій створено заново одним комітом без історії (`docs/DECISIONS.md`, «Repository without history», «Commit identity»).
- Власнику: секрети Actions `FORBIDDEN_TOKENS`, `DHI_USERNAME`, `DHI_TOKEN` у новому репозиторії.
- Далі: фільтр на джерело профілю (`profile.<name>.sources`).

## Stage 14 — аудит безпеки і відповідності ТЗ (завершено 2026-10-30; PR у main відкрито, не злито)
- Зроблено: аудит 10 областей А окремими субагентами, кожна знахідка відтворена тестом (`TestAudit14_*`); 5 High і більшість Medium/Low виправлені (`sec:` коміти + пакет у `stage-14: wip`); `docs/AUDIT.md`, `docs/THREAT_MODEL.md`, `docs/TRACEABILITY.md` (373 вимоги, 49 сценаріїв), рядки в DECISIONS, запис у CHANGELOG.
- Перевірено руками: новий `deploy/seccomp.json` — контейнер плоского образу стартує з `--read-only --cap-drop ALL --user 65532`, старий — ні.
- Відкрито (Low/прийнято): digest-піни DHI, ruleset тегів GitHub, `image`-job на PR, відтворюваність збірки (див. AUDIT, «Залишкові ризики»).
- Фінальний незалежний прохід виконано (субагент лише з кодом і SPEC.md; його worktree був від `main`, тож PoC перевірено на поточній гілці): виправлено FP-1 (Critical: пошук без bind), FP-2, FP-6, FP-7b; FP-8 прийнято з WARN; FP-9, FP-10 не підтверджено.
- НЕ виконано (потрібні дії вручну): прогони fuzz і samba через `workflow_dispatch` (у сесії немає доступу до запуску workflow); `govulncheck`, `licenses`, `shellcheck` — у GitHub CI на PR.
- Середовище: `vuln.go.dev` заблокований (govulncheck лише в CI), `dhi.io` недоступний; Docker daemon піднімається вручну.
- Локально зелено: gofmt, vet, lint 0, windows-ctl, unit/integration `-race` (govulncheck, licenses, shellcheck — лише GitHub CI, див. AUDIT); виправлено флак таймінг-оракула: поріг паддінгу `client_bind` тепер ковзне середнє реальних перевірок (`Rules.observeClientVerify`), `testdir.Counts.UserBinds()` відокремлює bind'и користувачів від сервісних.
- Зупинився: PR відкрито. Далі — рев'ю людиною, запуск fuzz/samba вручну, ручний чекліст із `docs/AUDIT.md`; digest-піни DHI, `image`-job на PR, SOURCE_DATE_EPOCH — відкриті Low/Medium (прийнято).

## Stage 13 — Samba AD, DHI, реліз (завершено 2026-10-26)
- Зроблено: `deploy/samba-dc/` (2 незалежні DC, LDIF + `provision.py`, паролі й CA генерує `init.sh` у git-ignored `secrets/`, CA → `testdata/samba-ca.pem`), `make integration-samba`, `cmd/aldap/samba_test.go` (8 тестів: застосунок, bind-форми, lock + `badPwdCount`=3, негативний кеш, recon, honeytoken, PROXY, failover, webhook HMAC, SSE, `check --online`) — локально зелено за ~15 с; `.github/workflows/samba.yml` (≤ 15 хв).
- Реліз: `.github/workflows/release.yml` (бінарники 3 платформ, SHA256SUMS + keyless cosign, SBOM, DHI-образ у GHCR, notes з CHANGELOG; dry run на PR/dispatch), `scripts/release-notes.sh`, `docs/release.md`. DHI-теги закріплено за публічним build-log DHI (`TestDHITagsPinned`).
- Виправлено: власник `/var/lib/aldap`, `/run/aldap` в образах (65532); `build.sh` підписує digest після push; Quadlet `StopTimeout=` → `PodmanArgs=--stop-timeout=40` (знайдено `quadlet -dryrun` Podman 4.9.3).
- Quick start: `deploy/quickstart/`, `deploy/app-stack/`, README з 3 варіантами; Compose і стек застосунку (зі стенд-ін клієнтом) перевірено з чистої копії проти Samba-стенду; `docs/limitations.md`; у DECISIONS 0 OPEN.
- BLOCKED: реальний застосунок у стеку, Podman під systemd, pull з dhi.io, локальні `make vuln`/`make licenses` (працюють у CI).
- Середовище: Docker daemon запускається вручну (`dockerd`), Docker Hub дає 429 → образи з `mirror.gcr.io`; apt лише через `archive.ubuntu.com` по HTTPS з CA проксі (build secret `apt_ca`).
- Зупинився: після коміту `stage-13: Samba AD, DHI, release`, PR у main.
- Далі: власник — секрети `DHI_USERNAME`/`DHI_TOKEN`, перейменувати `[Unreleased]` → `[X.Y.Z]`, тег `vX.Y.Z`; ручні чеклісти застосунку/Podman/Windows (`docs/limitations.md`).

## Stage 12b — Socket activation, PROXY protocol, застосунок (завершено 2026-10-26)
- Зроблено: `cmd/aldap/activation.go` — успадковані сокети systemd (`LISTEN_PID/FDS/FDNAMES`, лише TCP, змінні прибираються з env), належать процесу: accept-горутина на сокет + «лізинг» для `listener.Server`; reload їх не закриває, навіть коли прибирає `systemd:<name>`. `socketPool` — запис = кілька сокетів (`lns`), `DirectSource` для успадкованих. `internal/listener/proxyproto.go` — PROXY v1/v2 (власний парсер), читання заголовка поза accept-циклом у межах first-packet timeout, per-IP ліміт за IP із заголовка, `insecure_config{proxy_protocol_untrusted}`. Конфіг: `profile.<name>.proxy_protocol`, `systemd:<name>` у `listen` (валідація імені, унікальність, `trusted_cidrs` обов'язковий, /0 заборонено).
- Виправлено баг: `ratelimit.Policy.PreBind` для `allow_cidrs` пропускав lock акаунта і негативний кеш; тепер звільняє лише від IP-лімітів. `ids` — `KnownSource` (успадкований сокет, довірений PROXY, `allow_cidrs` профілю) не рахується детектором `client_ip_masked`.
- Deploy/docs: `deploy/podman/aldap-app.socket` + `aldap-app.container`; `docs/podman.md` (socket activation, system-сервіс з `User=` з попередженням), `docs/proxy-protocol.md` (Traefik ≥ 3.5.2, `serversTransport` + `@file`), `docs/app-stack.md`, `docs/security.md`, `docs/listener.md`.
- Тести: `internal/listener/proxyproto_test.go`, `cmd/aldap/activation_test.go` (дескриптори через dup3), `cmd/aldap/stage12b_test.go` (integration: socket activation + reload, PROXY + rate limit/IDS/masked, `allow_cidrs` застосунку — падає на старому коді), `TestPolicy_AllowCIDRsKeepAccountLimits`, `TestKnownSource_AllowCIDRs`, `TestPodmanSocketActivation`, кейси masked.
- Рішення (DECISIONS 2026-10-26): socket activation, PROXY protocol (недовірений пір без заголовка обслуговується під своєю IP), фікс `allow_cidrs`, known sources. OPEN: перевірка на хості з Podman/systemd (BLOCKED), власний CA у застосунку.
- Окремим комітом `chore: remove committed binary` прибрано `aldap` з кореня, `/aldap` і `/aldapctl` у `.gitignore`.
- Зупинився: після коміту `stage-12b: socket activation, PROXY protocol`, PR у main.
- Далі: Stage 13 — Samba AD, DHI, реліз.

## Stage 12 — Hot reload, graceful, служба (завершено 2026-10-25)
- Зроблено: `internal/listener` — покоління конфігурації (`Server.Reconfigure`, лічильник запитів у польоті на покоління, `Check`), «kick» з'єднання після поточного запиту (Notice of Disconnection), новий drain (idle — одразу, busy — після запиту, cut лише на `shutdown_timeout`), лімітери з `SetLimit`. `cmd/aldap/sockets.go` — пул сокетів за адресою поза поколіннями; `daemon.takeOver` (open нових → handOver фонових циклів → Reconfigure/serve/drain → retire старих upstream/shadow після їхніх запитів). sd_notify, `aldap service` (kardianos/service v1.3.0, Event Log, вбудований `deploy/aldap.service`), `409 config_read_only`.
- Podman (доручення власника): `build.sh --podman` (`--format docker`), Quadlet `deploy/podman/aldap.container`, `docs/podman.md` (pasta без custom network; slirp4netns лише Podman < 6), детектор `[ids.client_ip_masked]` → `insecure_config{what=client_ip_masked}` + WARN.
- Тести: `cmd/aldap/stage12_test.go` (КП: reload під час paged search; add/remove listen; стан rate limit; drain з активним запитом), `internal/listener/reload_test.go`, `internal/ids/masked_test.go`, `cmd/aldap/service_test.go` (fake service manager, sd_notify, Event Log tee, unit/Quadlet sync). Покриття: `ids` ≈96%.
- Рішення (DECISIONS 2026-10-25): hot reload, retire, paged search, drain, лімітери, sd_notify, `aldap service`, masked IPs, read-only config, Podman. OPEN: `aldapctl stop`; перевірка Podman на реальному хості (BLOCKED).
- Спостережено: `deploy/aldap.service` був `Type=notify` без sd_notify — виправлено в коді; `LoadCredential=` з відсутнім файлом не дасть стартувати юніту (задокументовано). Бінарник `aldap` у корені досі закомічений (прибрано у Stage 12b).
- Зупинився: після коміту `stage-12: hot reload, graceful shutdown, service`, PR у main.
- Далі: Stage 13 — Samba AD, DHI, реліз.

## Stage 11 — Record/replay, shadow (завершено 2026-10-25)
- Зроблено: `internal/record` — `Recorder` (запис клієнтських пошуків профілю у формат replay: черга 1024 без очікування, файл 0600 / звуження прав / відмова для symlink, ротація `max_size_mb`/`max_files` у звичайні `file.1…N`), `Search`/`Read`/`Compare` (спільні з `aldapctl replay`, + `ts`, `size_limit`), `RedactFilter` (значення атрибутів `*pwd*|*password*|*credential*|*secret*` → `***`, крім `pwdLastSet` тощо; нерозібрані фільтри не пишуться), `Shadow` (тіньова директорія у фоні: `max_parallel` слотів без очікування, `timeout`, recover, `shadow_diff` з ≤ 20 DN на бік). `vdir.Tap` (після запису відповіді, пейджинг — один раз) і `Directory.Evaluate`. Демон: рекордери у стані процесу (переживають reload без зміни секції record), shadow на покоління демона (Close на stop), `POST /v1/profiles/{name}/record` працює (`409 no_record_file`), `aldapctl record start/stop` і `replay` на спільному форматі. Опис — `docs/record.md`.
- Перед Stage 11: коміт `config: secret headers` — `headers` = `config.Headers` (`***` у GET /v1/config, логах, подіях, bundle), `***` як значення → помилка, `headers_file` (TOML-таблиця, права як у секрет-файлів), warn на inline Authorization/Proxy-Authorization/Cookie/X-API-Key; OPEN → DECIDED.
- Покриття: `record` ≈94%. Тести: `internal/record` (формат, редагування, ротація/права, symlink, неблокування, shadow diff/ліміти/timeout/panic, реальні mock-директорії з «зависаючою» тіньовою), `internal/vdir/stage11_test.go` (семантика Tap), `cmd/aldap/record_test.go` (запис без паролів/bind/cookie, replay 0 → n після зміни фільтра, `shadow_diff`), `cmd/aldap/stage11_test.go` (`integration`: бінарник aldapctl — record start/stop, replay, config set, replay з різницями), `TestNoSecretsInOutput_Headers`.
- Рішення (DECISIONS 2026-10-25): secret headers, формат запису = replay, рекордер, що містить запис, файл запису, виконання shadow. OPEN Stage 10 (`headers`, `aldapctl record`, формат replay) закрито.
- Спостережено: у репозиторії закомічено бінарник `aldap` у корені (з `stage-4`); `go build ./cmd/aldap/` у корені його перезаписує — не чіпав, власнику вирішити.
- Зупинився: після коміту `stage-11: record, replay, shadow`, PR у main.
- Далі: Stage 12 — hot reload без розриву, graceful drain, служба.

## Stage 10 — `aldapctl` CLI + TUI (завершено 2026-10-23)
- Зроблено: `cmd/aldapctl` — лише через API (IPC без токена / named pipe; TCP `--url` + `--token-file`, `--ca-file`, mTLS, `http` лише на loopback, без redirect), без доступу до конфігу/стану демона. CLI SPEC §8 + `config validate`, `--json`, підтвердження `[y/N]` на терміналі / `--yes` у скриптах для всіх змін стану (exit 3), коди 0/1/2/3. TUI (Bubble Tea v1): 7 вкладок, live events (backlog 500, кільце 2000, фільтр/пошук/пауза, reconnect без дублікатів), u/l/d/R/s/b з y/n, config draft через `$EDITOR` + validate (dry run) + apply, `?` у 2 колонки; 80×24, 16 ANSI-кольорів + маркери без кольору. `bundle` (подвійне маскування, headers, токен), `replay` через `/test`. Документація — `docs/aldapctl.md`.
- Перед Stage 10: коміт `config: validate computed attrs` — `attrs.computed` і `honeytoken_template` з функціями профілю (`ProfileTemplateFuncs` + `TestTemplateFuncsInSync`), regex/арність `regexReplace`; OPEN → DECIDED.
- Супутнє: `PUT /v1/config?dry_run=true`, `POST /v1/profiles/{name}/record` (501 до Stage 11), `go_version` у `/v1/status`; `ServeIPC` приймає named pipe (раніше демон на Windows відхиляв власний pipe); `secret.Inline` порожній → `""`, `***` як inline-секрет → помилка валідації; `make windows-ctl` у CI.
- Покриття: `cmd/aldapctl` ≈84%. Тести: `cli_test.go` (golden, `--help`, y/n/--yes для кожної мутації, помилки), `contract_test.go` (реальний `internal/api` по IPC і TCP, SSE, `TestNoSecretsInOutput_Bundle`, транспорт, redirect), `tui_test.go` (80×24/40×10, help, навігація, unlock/lock/apply, events, editor, no-color), `cmd/aldap/stage10_test.go` (`integration`: бінарник aldapctl проти демона).
- Рішення (DECISIONS 2026-10-23): Bubble Tea v1, go-localereader, транспорт, підтвердження, dry run, masked secrets, bundle, TUI, windows-ctl. OPEN: headers у `GET /v1/config`, `aldapctl record` (501), формат replay.
- Зупинився: після коміту `stage-10: aldapctl CLI and TUI`, PR у main.
- Далі: Stage 11 — `internal/record` (запис у формат replay з docs/aldapctl.md, бекенд `Record`), shadow.

## Stage 9 — Кеш і репліка (завершено 2026-10-23)
- Зроблено: `internal/cache` — `TTL` (обгортка пошуку upstream: ключ = переписаний запит, LRU за `max_entries` записів каталогу, `stale_while_down` до `stale_max`, коли всі сервери down / upstream `unavailable`) і `Replica` (повний sync bases × filter з усіма атрибутами профілю + membership, `sync_interval` ± jitter, повтор ≤ 30 с після збою, остання копія лишається, `replica_synced`/`replica_sync_failed`, `Trigger` для `POST /v1/profiles/{name}/sync` → 202). `vdir`: пошук іде через кеш або репліку, bind (і lookup віртуального DN, `require_membership`) — завжди в upstream; репліка оцінює фільтр локально на віртуальних записах, до першого sync — `unavailable`; колізії RDN у replica — по всьому профілю (OPEN Stage 5 закрито); `stale_served` з контекстом з'єднання, `cache_hit` у `search`, мітки `searches_total{cache}`. Демон: кеші в `runtimeState`, переживають reload незміненого профілю (відбиток профіль+upstream), інакше інвалідуються; `cache_entries`, `replica_age_seconds`. Схема: `stale_served`/`replica_*` вимагають `age_s`, `entries`. Опис — `docs/cache.md`.
- Перед Stage 9: коміт `notify: virola path override` — дефолтні шляхи Virola за офіційною документацією, опційний `path_template` з валідацією; OPEN «Virola message endpoint» → DECIDED.
- Покриття: `cache` 97.7%, `vdir` 94.5%. Тести: `internal/cache/cache_test.go` (ключ, hit/expiry, stale-матриця, LRU/sweep, replica sync/jitter/run/trigger, схема подій), `internal/vdir/stage9_test.go` (TESTING 21–23 на testdir, bind завжди в upstream, стабільний DN при колізії, honeytokens у replica, membership TTL для `none`), `cmd/aldap/stage9_test.go` (`integration`: TESTING 21–23 e2e, примусовий sync, reload зберігає/інвалідує кеш), `cmd/aldap/cache_test.go`.
- Рішення (DECISIONS 2026-10-23): шар і ключ TTL, одиниця `max_entries`, умови stale, bind і кеш, оцінка в репліці, події репліки, кеш і reload, примусовий sync, `cache.mode` без upstream, мітки `searches_total`.
- Відкрите: у `none`/`ttl` суфікс колізії RDN і далі за result set / membership set (задокументовано); bind за віртуальним DN із суфіксом колізії шукає за значенням `rdn_attr` і відмовляє, коли збігів кілька (як і раніше); `aldapctl sync` — Stage 10; OPEN — `attrs.computed` валідація; шлях Virola звірити на реальному сервері через `path_template`.
- Зупинився: після коміту `stage-9: cache and replica`, PR у main.
- Далі: Stage 10 — `aldapctl` CLI + TUI.

## Stage 8 — Notify (завершено 2026-10-23)
- Зроблено: `internal/notify` — `Notifier` у `runtimeState` (переживає reload), читає `Bus.Subscribe(4096)`, на кожен канал черга 256 + воркер; канали telegram / virola / email (tls/starttls/none) / webhook (body_template → JSON, HMAC); вбудовані шаблони на тип події + `template_dir`, функції `get/join/json/md/html/upper/lower/default`; cooldown (канал, подія, ключ); digest замість окремих повідомлень під час атаки (кожні `digest_interval`, фінальний перед останнім `attack_end`, атака без записів 1 год+ вважається завершеною); ретраї з backoff для всіх каналів; `aldap_notify_total{channel,result=ok|error|cooldown|digested|dropped}`. Конфіг: невідомі `events` → помилка (`lock_account`/`lock_ip`), `parse_mode`, шаблони з функціями, `timeout/retry` для всіх каналів. Опис — `docs/notify.md`.
- Перед Stage 8: коміт `ci: reduce Actions minutes` (push лише main/v*, fuzz 2 хв щодня / 10 хв у неділю) і `deps: go-winio` — named pipe на Windows з ACL SYSTEM+Administrators, BLOCKED зі Stage 7 закрито; звіт ліцензій для linux+windows (`scripts/licenses.sh`); ручний чекліст `docs/windows.md`.
- Покриття: `notify` 84.6%. Тести: `internal/notify` (TESTING 39 з моками Telegram/Virola/SMTP, cooldown, aliases/min_level, кожен тип події × кожен канал, template_dir, parse modes, ретраї/429, неблокування шини й каналів, email-режими, body_template, reload, `TestNoSecretsInOutput_Notify`), `cmd/aldap/stage8_test.go` (`integration`: spray → attack_start рівно один раз у telegram/virola/email, digest, attack_end, секрети не в логах).
- Рішення (DECISIONS 2026-10-23): Actions minutes, named pipe, звіт ліцензій, notifier, ключ cooldown, digest, `lock_account`, `min_level`, шаблони, ретраї, секрети.
- Відкрите: OPEN — шлях Virola (`/messages` за SPEC vs `/text-messages` в опублікованому описі Virola Web API) звірити на реальному сервері; OPEN — валідація `attrs.computed` не знає функцій профілю; CI GitHub не запускався (білінг акаунта) — `make ci` прогнано локально.
- Зупинився: після коміту `stage-8: notifications`, PR у main.
- Далі: Stage 9 — кеш і репліка.

## Stage 7 — API, метрики, IPC (завершено 2026-10-23)
- Зроблено: `internal/api` — усі ендпоїнти SPEC §7 (таблиця маршрутів `Routes()`), API-listener, IPC unix socket 0600 без токена (scope `admin`), окремий metrics-listener; токени constant-time (SHA-256 + `subtle`), scopes (`admin` ⊇ усі), `allow_cidrs`, `rate_limit_rps` на адресу; TLS поза loopback обов'язковий (валідатор + перевірка фактично прив'язаної адреси на старті), `tls.builtin`, mTLS; `api_call` на кожен `locks:write`/`admin` виклик, зокрема відхилений. Дані — з моделей Stage 6: `Bus.Since`/`Subscribe` (events, SSE з `Last-Event-ID`, добір з кільцевого буфера при переповненні черги), `Limiter` (locks з `reason`, lockdown), `ids.Indicators` (`json|stix-lite|plain`), `metrics.Handler`. `cmd/aldap/control.go` — `controller` (api.Backend: профілі, upstream'и, readyz, test, sync→409/501, GET config з `***`, PUT config: валідація в пам'яті → бекап `aldap.toml.bak.<ts>` → атомарний запис → reload → відкат файлу), `apiRuntime` живе поза daemon і переживає reload; `serve` обробляє reload з API як SIGHUP; `reload` при збої старту піднімає попередню конфігурацію з пам'яті. Документація: `docs/api.md`, `docs/openapi.yaml` (виправлено `upstream_queries`, scope `/metrics`, коди помилок).
- Покриття: `api` 95.7%, `cmd/aldap` (unit) 81.2%, загальне ≈90%. Тести: `internal/api` (кожен маршрут × кожен scope → 403/401, аудит, CIDR, rate limit, SSE resume/gap/shutdown, транспорт, IPC socket, `TestOpenAPIRoutes`, `TestNoSecretsInOutput_API`), `cmd/aldap/control_test.go` (controller, serve з TLS/metrics/IPC, збої старту), `cmd/aldap/stage7_test.go` (`integration`: TESTING 36–38, 40, відмова без TLS на 0.0.0.0).
- Попередній коміт `test: fix flaky TestDaemon_BuildErrors`: причина в CI — ядро повторно видало щойно закритий ephemeral-порт для двох профілів; `freePort` більше не видає порт двічі, усі фіксовані порти в тестах замінено.
- Рішення (DECISIONS 2026-10-23): API на рівні процесу, порівняння токенів, подвійна перевірка TLS, аудит відхилених викликів, PUT config, SSE, формати індикаторів, виправлення OpenAPI, ендпоїнти до їхніх етапів, IPC-файл.
- Відкрите: BLOCKED — named pipe на Windows (потрібна залежність `go-winio`, рішення власника); зміни `listen`/`tls`/`ipc_socket` API застосовуються після перезапуску (Stage 12); бекапи `aldap.toml.bak.*` не чистяться.
- Зупинився: після коміту `stage-7: API, metrics, IPC`, PR у main.
- Далі: Stage 8 — `internal/notify` (telegram, virola, email, webhook; шаблони, cooldown, digest) через `Bus.Subscribe`.

## Stage 6 — Події, rate limit, IDS (завершено 2026-10-19)
- Зроблено: `internal/events` — envelope `aldap.event.v1` (ULID без залежностей, `seq` на процес, `host`), `Bus` (кільцевий буфер, `Since/Last/Subscribe/Flush`, include/exclude, `hash_accounts`, редагування паролів у фільтрах), sinks stdout/file(ротація+gzip)/syslog(RFC 5424)/webhook(батчі, ретраї, HMAC `X-ALDAP-Signature`, `drop_oldest|block`), `schematest` (власний валідатор підмножини JSON Schema для `docs/events.schema.json`). `internal/ratelimit` — `Limiter` (спільний стан) + `Policy` (конфіг профілю через `config.Ratelimit.With`): вікна невдач IP/акаунт → `lock`/`unlock`, token bucket bind/search, негативний кеш, прогресивна затримка, constant-time fail, `lock_response`, allowlists, tarpit, lockdown (ручний/auto); реалізує `vdir.Guard` (MemoryLocks видалено; заблокований IP не може й шукати). `internal/ids` — spray/stuffing/slow_brute/enumeration → `attack_start/summary/end`, recon-сигнатури, baseline/anomaly (learn), fingerprint, індикатори зі згасанням; реалізує `vdir.Observer` і `listener.Fingerprinter`. `internal/listener` — `session_summary`, відбиток TLS ClientHello + перший LDAP-пакет. `internal/metrics` — реєстр Prometheus (нова залежність `prometheus/client_golang`), підключено до listener/vdir/upstream/events/ratelimit/ids/tlsutil. Демон: `runtimeState` (bus/limiter/ids/metrics) переживає reload, sweep-цикл 1 с. Документація: `docs/events.md`, `docs/security.md`.
- Покриття: `events` 92%, `ratelimit` 97%, `ids` 95%, `metrics` 100%, загальне ≈92%. Тести: unit у кожному пакеті з валідацією подій за схемою; `cmd/aldap/stage6_test.go` (`integration`): TESTING 24–34 e2e (lock після 3 невдач без upstream, негативний кеш, IP lock, lockdown, spray+summary+end, enumeration, recon, honeytoken 24h, anomaly new_filter/new_ip, tarpit, валідність усіх подій і `session_summary`).
- Рішення (DECISIONS 2026-10-19): envelope/bus, schematest, Guard замість MemoryLocks, ключ акаунта, lock поглинає вікно невдач, scope негативного кешу, заблоковані bind'и живлять IDS, lockdown/tarpit, модель атак, recon/anomaly, score індикаторів, залежність prometheus.
- Попередній коміт `ci: fix flaky tests` (PR #5): гонка WaitGroup у gldap через `testdir.Stop`, лічильники health-probe у тестах upstream, sleep → очікування стану, gotestsum v1.13.0 + `::error`-анотації, runner `ubuntu-24.04`, `setup-go@v6`.
- Відкрите: `/v1/indicators`, `/v1/locks`, `/v1/lockdown`, SSE, `/metrics` — маршрути Stage 7 (моделі готові); `make licenses` локально лише з GOROOT-трюком, URL ліцензій `go.yaml.in/yaml/v3`/`protobuf` виставлені вручну — звірити з CI; hot reload без розриву (Stage 12).
- Зупинився: після коміту `stage-6: events, rate limit, IDS`, PR у main.
- Далі: Stage 7 — `internal/api` (ендпоїнти §7, OpenAPI, токени/scopes, IPC, SSE з `Last-Event-ID` через `Bus.Since`, `/metrics` через `metrics.Handler`, `POST /v1/locks`/`lockdown` через `Limiter`, `/v1/indicators` через `ids.Indicators`).

## Stage 5 — Віртуальний каталог (завершено 2026-10-19)
- Зроблено: `internal/vdir` — віртуальні групи (`groups.go`: bases+filter ∪ ad_groups (AD in-chain / generic обхід `member` з `nested_depth`) ∪ include − exclude, ∩ profile.filter; кеш membership на `cache.ttl`; `member`/`memberOf` завжди віртуальні; `(member=)`/`(memberOf=)`), `attrs.computed`/`attrs.mask`/`objectclass.map` (`internal/profile/attrs.go`), локальний матчер `match.go` і пост-фільтрація до маскування, honeytokens (`honeytoken.go`: entry-пастки у пошуку/групах, події `honeytoken`+`lock`, `MemoryLocks`, `bind_blocked{ip_locked}`), `mode=honeypot` (без upstream), `mode=mock` (`mock.go`, TOML/CSV), `Directory.Test` + `aldap check --as-client` (`cmd/aldap/asclient.go`), `listener.NewConn`. Опис — `docs/vdir.md`.
- Покриття: `vdir` ≈95%, `profile` ≈96%. Тести: `internal/vdir/stage5_test.go` (сценарій застосунку, джерела груп, generic nested, computed/mask/objectclass, honeytokens, honeypot, mock, Test/locks), `cmd/aldap/stage5_test.go` (`integration`: сценарій застосунку e2e через ldaps/go-ldap, honeypot+mock, `check --as-client`, `TestDaemon_Ldap3` з `testdata/ldap3_test.py`; CI ставить `ldap3` через pip).
- Рішення (DECISIONS 2026-10-19): memberOf завжди віртуальний; TTL membership = `cache.ttl`; computed читають upstream-імена; post-filter до mask; honeypot-семантика; формат mock; `--as-client`.
- Спостережено: `TestIntegration_FailoverAndReturnToPrimary` (`internal/upstream`, Stage 3) один раз упав у повному `make integration` під `-race`, 4 повтори пройшли — ймовірний flake за часом, код Stage 3 не змінювався.
- Відкрите: IP-lock за honeytoken живе в `vdir.MemoryLocks` до Stage 6 (пошуки з заблокованого IP не блокуються); суфікс колізії RDN визначається в межах result set / membership set (Stage 9); `require_membership` перевіряє лише `filter` (членство в групі ⊂ filter).
- Зупинився: після коміту `stage-5: virtual directory`, PR у main.
- Далі: Stage 6 — `internal/events` (шина, envelope `aldap.event.v1`, sinks), `internal/ratelimit` (реалізує `vdir.Locker`), `internal/ids`.

## Stage 4 — Listener і базовий проксі (завершено 2026-10-18)
- Зроблено: `internal/listener` — власний LDAP-фронтенд на `go-asn1-ber` (gldap v0.1.14 не дає `Serve(net.Listener)`, ліміту розміру пакета, дедлайнів на запит, IP клієнта — записано OPEN у DECISIONS, gldap лишається для `testdir`): транспорти `ldap/ldaps/starttls/ldap+starttls`, `starttls_required`, `max_request_bytes` по BER-заголовку, дедлайни 5s/`idle_timeout`, ліміти з'єднань (глобально/на IP), послідовна обробка запитів, StartTLS, Notice of Disconnection, усі write/compare/extended → `op_denied`. `internal/profile` (правила, argon2id client_bind, нормалізація bind-імен). `internal/vdir` (RootDSE, `cn=Subschema`, контейнери, пошук користувачів по кількох bases з дедуплікацією, allowlist/map, paged results до клієнта, bind усіх форм, `require_membership`, події `search`/`bind_ok`/`bind_fail`). `internal/tlsutil` (вбудований CA, auto-init/renew, `cert_expiring`, external, mTLS). `internal/events` (спільний `Event`/`Sink`, slog-sink до Stage 6). `aldap run` (graceful, SIGHUP reload повним перезапуском), `gen-ca`, `gen-cert`. Конфіг: `tls.key_type`, `client_bind.password_hash`. Опис — `docs/listener.md`.
- Покриття: `listener` 88%, `vdir` 92%, `profile` 98%, `tlsutil` 88%, `events` 100%, `cmd/aldap` 90%, загальне 92%. Тести: go-ldap як клієнт, `ldapsearch -x/-ZZ/-E pr=5` (скіп без ldap-utils), TLS-термінація ldaps→ALDAP→plain upstream з `insecure_config{plaintext_upstream}`, `TestNoSecretsInOutput_Daemon`, fuzz `FuzzParseMessage`.
- Закрито OPEN: govulncheck закріплено на `golang.org/x/vuln` v1.9.0 (Makefile `GOVULN_VERSION`, CI `make vuln`); базова версія Go піднята до 1.26 (`toolchain go1.26.9`, Dockerfile `GO_MINOR=1.26`), бо govulncheck знайшов 7 вразливостей stdlib у go1.25.14, виправлених лише в go1.26.9.
- Відкрите: підтвердження власником відмови від gldap як сервера; `mode = honeypot|mock` пропускаються з WARN; hot-swap listener'ів при reload; `ldap3`-тест (Stage 5); локально `make vuln` і Docker блоковані (CI).
- Зупинився: після коміту `stage-4: listener and basic proxy`, PR у main.
- Далі: Stage 5 — `internal/vdir`: віртуальні групи (`groups.*`, `member`/`memberOf`, nested), computed/mask/objectclass.map, honeytokens, `ldap3`-тест.

## Stage 3 — Upstream, пул, failover (завершено 2026-10-18)
- Зроблено: `internal/upstream` (`New/Start/Close`, `Search` з paging і failover, `UserBind` на bind-only пулі з `BindError{Reason, Data}`, `RootDSE`, `AuditServiceAccount`, `Check` для `--online`, `Status/Healthy`; стани `unknown/up/down` з порогами, події `upstream_down/up/insecure_config` через `EventSink`; `SerializeFilter` — абсолютні фільтри не йдуть в upstream). `internal/testdir` (gldap + TCP-проксі, LDIF-фікстура `testdata/ad.ldif`, paging, 803/804/1941, AD bind-коди, хуки `Calls/SetDelay/Kill/Restart`). `aldap check --online`. Опис — `docs/upstream.md`.
- Покриття: `upstream` 92.5%, `testdir` 93.4%, `cmd/aldap` 91%. Інтеграційні (`-tags integration`): failover/повернення на primary, 2 сторінки paging, reason-мапінг, ldaps/StartTLS, аудит, `check --online`.
- Залежності: `gldap` v0.1.14, `go-ldap/v3` v3.4.14 (v3.4.15 вимагає Go 1.26), `go-hclog` (MIT, через gldap).
- Рішення (DECISIONS): StartTLS-невдача = збій з'єднання без fallback; лише транспортні помилки рахуються проти сервера; bind-only пул без явного reset; referrals не follow; errcheck вимкнено для тестів/testdir.
- Відкрите: `make licenses` локально лише з toolchain 1.25 у PATH; `govulncheck@latest` вимагає Go ≥ 1.26 (CI через GOTOOLCHAIN=auto); URL ліцензії `yaml.v3` у звіті не резолвився офлайн — звірити з CI.
- Зупинився: після коміту `stage-3: upstream pool and failover`, PR у main.
- Далі: Stage 4 — `internal/listener` (gldap-сервер, TLS/StartTLS, маршрутизація до профілю, BER↔AST фільтрів, `unwillingToPerform` на write-операції).

## Stage 2 — Парсер фільтрів і DN (завершено 2026-10-18)
- Зроблено: `internal/ldapfilter` — парсер RFC 4515 (`Parse`, `ParseWithLimits`, ліміти глибини 20/64 і довжини 4096), `String()`/`Normalize()` (канонічна форма для `filter_norm`), `EscapeValue`/`UnescapeValue`; операції `Inject`, `Exclude`, `MapAttrs`, `Walk`, `Split` (Upstream/Local/Denied → `(|)`), `Simplify`; DN RFC 4514 (`ParseDN`, `String`, `Equal`, `Canonical`, `IsUnder`, `Rewrite`, `Parent/Child`, `EscapeRDNValue`); fuzz `FuzzParseFilter`/`FuzzParseDN`; корпус 334 фільтри у `internal/ldapfilter/testdata/filters.txt`. `config.Validator` тепер використовує ці парсери; структурні перевірки видалено. Опис — `docs/ldapfilter.md`.
- Покриття: `ldapfilter` 98.9%. Fuzz 2 хв на обидві цілі — без падінь.
- Супутнє: виправлено CI (`secrets` в `if:` → job `env`; тригер на `claude/**`; `build.sh` атестації лише з `ATTEST=1`), `aldap check` показує `(environment only)` без файлу.
- Відкрите: конвертація BER ↔ AST для фільтрів із wire (Stage 4, listener); обчислення `postfilter` над entry (Stage 5, vdir).
- Зупинився: після коміту `stage-2: filter and DN parser`.
- Далі: Stage 3 — `internal/upstream` (пул, failover).

## Stage 1 — Конфіг і секрети (завершено 2026-10-18)
- Зроблено: `internal/secret` (форми `X`/`X_file`/`X_env`, взаємовиключність, обрізання `\n`, warn на права > 0640, редагування в fmt/JSON/slog), `internal/config` (модель усіх секцій SPEC §3.4 з тегами `toml`/`doc`, дефолти, `include` з glob, невідомі ключі → помилка, env-overlay `ALDAP_*` через reflection, `Validate()` з шляхами ключів), `aldap check [--config] [--json] [--quick]`, `docs/config.md` + `TestConfigDocsInSync`.
- Покриття: `config` 90.6%, `secret` 97%, `cmd/aldap` 95%.
- Нова залежність: `github.com/BurntSushi/toml` (MIT, SPEC §2.2).
- Відкрите: синтаксис фільтрів/DN поки структурний (Stage 2 підключає парсери через `Validator.ParseFilter/ParseDN`); `--online` повертає код 2 до Stage 3.
- Зупинився: після коміту `stage-1: config and secrets` у `main`.
- Далі: Stage 2 — `internal/ldapfilter` (читати SPEC §0, §4.2, §9, §12; TESTING «Рівні», «Безпека»).

## Stage 0 — Каркас репозиторію (завершено 2026-10-18)
- Зроблено: `go.mod` (`aldap`, Go 1.25), `cmd/aldap` і `cmd/aldapctl` з командою `version` (ldflags), заглушки `internal/*` за CLAUDE.md, `.gitignore`, `.claude/settings.json`, `THIRD_PARTY_LICENSES.md`.
- Виправлено в існуючому каркасі: Makefile (CGO лише для тестів з `-race`, shellcheck без обов'язкового `scripts/*.sh`), `.golangci.yml` (local-prefixes, errcheck для `fmt.Fprint*`), `scripts/licenses.tpl`.
- Перевірено локально: `make lint vet licenses test integration shellcheck build` зелені, покриття 92%.
- Не перевірено локально: `make vuln` (proxy блокує `vuln.go.dev`), `docker build --target plain` (немає Docker daemon) — обидва виконуються в CI.
- Зупинився: після коміту `stage-0: scaffold` у `main`.
- Далі: Stage 1 (виконано, див. вище).
