# STATE — де ми зараз

Оновлюється наприкінці кожного етапу (5–10 рядків). Читати першим після `CLAUDE.md`.

## Stage 38f, частина 2a: ключі записів у `proxy` й імена зі знаками, версія 0.109.0 (2026-12-26)
- N59, N60, перша частина N61; `SPEC.md` §3, §16.1, §36.7, §42.2; сценарії 550–554.
- `KeyScheme` діє в `vault` і в `proxy` із `[store]`: `vdir.Options.Keys` і `Waits` (не `AccessOptions`), `keyMover.configure` — усі режими, крім `standalone`.
- `ldapfilter.DN.Canonical` екранує значення; колишній текст — `FormerCanonical`, колишній ключ — `dirstate.FormerDNKey`. Нове місце, що шукає блокування за DN, дивиться під обома (`Blocks.ofDNKeys`).
- Одноразове перенесення — `cmd/aldap/keytext.go` (`respell`); виконано — `keyRecord.Text`. Копія каталогу у сховищі — формат 2, формат 1 перетворюється під час читання (`rekeyGroups`).
- Тривога `account_records`: нова причина додає `reason` (`api.RecordsShared`), а не нову тривогу.
- Далі: 38f-2b (N57, N58, решта N61), потім 38f-2c (N62).

## Stage 38f, частина 1: межі запиту, версія 0.108.0 (2026-12-26)
- N56; `SPEC.md` §9; сценарій 549.
- Запит перевіряє `scanMessage` (`internal/listener/message.go`) до декодера. Нове значення, яке ядро розбирає як BER, додати туди ж, а не перевіряти після розбору.
- Далі: 38f-2 — закритий доступ лишається закритим (N57–N62).

## Stage 38f, частина 0: документи не запускають тестів дарма (2026-12-26)
- `SPEC.md` §45.4; сценарії 507, 508. Код і версія не змінилися.
- Перелік документів, які читають тести, — `scripts/changes.sh` (`read_by_code`): документ, пакет, назви тестів. Новий тест, що читає документ, без рядка там валить `TestDocTests_Listed`.
- PR лише з документів: записи — «privacy, secrets, docs»; документ із переліку — ще й завдання `doc-tests` зі своїми тестами; файл коду чи `THIRD_PARTY_LICENSES.md` — повний CI.
- Таблиця «Шлях пароля каталогу на сторінку» — у `docs/vault.md`, «User page»; `docs/AUDIT.md` на неї посилається.
- Далі: 38f-1 (N56), потім 38f-2.

## ТЗ: етапи 38f і 38g, SSO, новий порядок етапів (2026-12-26)
- `SPEC.md` §45 — як закінчити роботу до версії 1.0 після Stage 38e; §46 — SSO (OpenID Connect і SAML). Код і версія не змінилися.
- `TASKS.md`: Stage 38f (виправлення, N56–N86, частини 38f-0 — 38f-5), Stage 38g (перевірка лише цих виправлень), Stage 39 (SSO, шість частин), Stage 40 (аудит SSO і всього коду).
- Нові номери: блокування за країною — 41, довірені браузери — 42, RADIUS — 43, їхній аудит — 44, `aldap-passwd` — 45 і 46, `aldap-keyholder` — 47 і 48; 49–51 без змін. Записи цього файлу й `docs/DECISIONS.md` до 2026-12-26 мають номери свого дня.
- Сценарії `TESTING.md` 507, 508 (документи й CI) і 509–548 (SSO). Сценарії виправлень додають PR виправлень (`SPEC.md` §45.3).
- Відкрите питання власникові до Stage 39 — «Consent before an application is opened for the first time» (`docs/DECISIONS.md`).
- Далі: Stage 38f, починаючи з 38f-0.

## Stage 38e: повторний аудит (2026-12-26)
- Повторний аудит після Stage 38d проведено на `333a460` (`develop`, 0.107.0) сесією, яка не писала виправлень. Вердикт: «НЕ МОЖНА: 13 високих; 1 перевірку не завершено». Запис — `docs/AUDIT.md`; звіт зі станом кожної знахідки — там, де сказав власник.
- N1–N55 мають стан: повністю не виправлених немає, частину виправлено не до кінця. Критичні частини коду цього разу перечитано цілком, а не лише зміни.
- Одну перевірку зупинено, бо спрацював захисний фільтр сервісу (`SPEC.md` §24.8); власник вирішив продовжувати етап без неї. Її закриває виправлення з тестом.
- Кроки Stage 38e позначено в `TASKS.md`. Критерій приймання не виконано: є відкриті знахідки без рішення власника.
- У цьому репозиторії змінено лише `docs/AUDIT.md`, `TASKS.md` і цей файл; код і версія не змінилися.
- Далі: рішення власника щодо відкритих знахідок і окремий етап виправлень (кожне з тестом, що падає без нього). Після нього — новий повторний аудит. Злиття `develop` у `main` як 1.0.0 — лише після вердикту «МОЖНА ЗАПУСКАТИ» (`SPEC.md` §24.7, §24.8).

## Stage 38d, частина 5b: збірка й документи, версія 0.107.0 (2026-12-26)
- N50–N55; `SPEC.md` §43.4, §43.10; документи за ASVS 11.1.1, 11.1.2, 14.2.4, 16.1.1. Етап 38d завершено: усі N1–N55 мають виправлення або записане рішення.
- Публічні базові образи — тег і digest у `FROM`; новий Dockerfile без digest не проходить `TestDockerfileBaseDigests`. Після зміни версії Go в `go.mod` міняти й рядок `FROM golang`.
- `make vuln` перевіряє й модуль `tools/`; новий модуль Go додати в цю ціль (`TestMakefile_VulnCoversModules`).
- `make privacy` і `make secrets` у неповній копії репозиторію зупиняються: у сесії спершу `git fetch --unshallow origin`.
- Новий ключ, хеш чи сіль — рядок у `docs/operations.md` «Keys and certificates»; новий прийнятий відступ — у `SPEC.md` §43.10, у `docs/limitations.md` і в `TestStage38d_AcceptedDeviations`.
- Ручні кроки власника: контролер домену на Windows Server 2012 R2 (сценарій 485), перелік прав і власників на справжньому Windows (`docs/windows.md`).
- Далі: Stage 38e — повторний аудит окремою сесією.

## Stage 38d, частина 5a: сервер і середовище, версія 0.106.0 (2026-12-26)
- N45–N49; `SPEC.md` §43.3, §43.5, §42.10. Частину 38d-5 поділено на 5a і 5b.
- Набори шифрів — лише з `internal/ciphers`: новий `tls.Config` бере `Modern()`, з'єднання з каталогом — `WithCBC()`; інакше падає `TestEveryTLSConfig_Suites`. Відмову старому клієнтові LDAP журнал називає рядком `TLS refused`.
- Вивід чужих значень у термінал — лише через `internal/term`.
- Половина ключа з файлу — `store.ReadHalf`; права й власник на Windows — `internal/store/acl.go` (розбір SDDL іде й на Linux), на справжньому Windows не перевірено (`docs/windows.md`).
- Вихід вебконтейнера — `internal/egress` (Landlock і фільтр seccomp), стан — заголовок `X-Aldap-Web-Egress`. Нове з'єднання `aldap-web` не до ядра Insigno не працюватиме. Тест обмежує окремий процес (`testdata/probe`), бо обмеження не знімається до кінця процесу.
- Приклади compose перевіряє `scripts/check-compose-egress.sh` (потрібні Docker і root); для rootless Podman — `internal: true` (`docs/podman.md`).
- Мережа прикладу лише не дає відповіді повернутися, пакетів не зупиняє; решту закривають правила брандмауера з `docs/web.md`, і той самий скрипт їх перевіряє.
- Стан сервера каталогу після відмови — за `Upstream.epoch` (`internal/upstream`): результат запиту, що почався раніше, не враховується; нове місце, що викликає `observe`, бере `begin()` до перевірки відмови.
- Далі: 38d-5b — збірка й документи (N50–N55; §43.4, §43.10, документи за ASVS).

## Stage 38d, частина 4b: персональні дані в журналах, версія 0.105.0 (2026-12-26)
- N35, N39–N44; `SPEC.md` §27.3, §27.6, §38.5. Частину 38d-4 завершено.
- Чий запис: `daemon.signinKey` (`cmd/aldap/signinhistory.go`) — за іменем тепер, інакше за колишнім (`dirstate.Logins`, відро `logins`, схема 22). Імена запам'ятовує `noteLogins` після кожної копії каталогу й зміни власного каталогу; видаляють `forgetLost`, `forgetGone` і прохід видалення без історії.
- Записи без людини каталогу — `events.KeyEmergency` замість ключа й `Record.OfEmergency()`: нове місце, що збирає людей із записів, перевіряє його.
- Люди діагностичного пакета — `recordKeys` (`cmd/aldap/diagnostics.go`) із самих записів; нове поле `data`, що називає людину, — до `events.People` і `hideNames`.
- Відмови самого слухача (критичне службове поле) йдуть через `listener.Refuser` у ліміти адреси.
- Далі: 38d-5a — сервер і середовище (N45–N49; §43.3, §43.5).

## Stage 38d, частина 4a: ланцюжки й печатки всіх журналів, версія 0.104.0 (2026-12-26)
- N36–N38; `SPEC.md` §43.6.
- Журнал сховища з ланцюжком — `chain.Log` (`internal/chain/log.go`): `Put` і ланка в одній транзакції, `Hold`/`Settle` для запису, що ще змінюється, `Forget`, `Moved`, `Cut`. Новий журнал: змінна `chain.Log`, `ends()` і `checkStore()` у `cmd/aldap` (`logseal.go`, `logcheck.go`), назва в `internal/api/logseal.go`, `cmd/aldapctl`, консолі, схемі подій.
- Файл подій: поле `chain` дописує `fileChain` (`internal/events/filechain.go`), решта приймачів його не має. Нове поле запису історії входів, що називає людину, `readLinked` (`internal/signin/chain.go`) відносить до імен само, якщо його немає в `keptData`.
- Печатка — `sealState` процесу (`cmd/aldap/logseal.go`), діє й без сховища; кожне звертання до тому — через `onVolume`.
- У тестах: `r.d.state.seals.pass()` ставить печатку, `verified(t, r)` перевіряє журнали; лічильник входу дістає ланку після `history.h.Settle()`.
- Далі: 38d-4b — персональні дані в журналах (N35, N39–N44).

## Stage 38d, частина 3b: чернетка й старт консолі, версія 0.103.0 (2026-12-25)
- N24, N28–N33; `SPEC.md` §33.6 і §43.12 (попередження про пароль Insigno, рішення власника). Частину 38d-3 завершено.
- Групи значень консолі, що не діють, — `consoleState.left` (`cmd/aldap/consoleapps.go`): кожна має вид, ключі й причину. Запуск API — `startConsole`, перечитування — `reloadConsole` (`cmd/aldap/listenprobe.go`): рішення запуску діє, доки значення консолі для `[api]` ті самі.
- Кожен файл, названий у конфігурації, читати через `secret.ReadRegular` чи `secret.OpenRegular`; новий ключ із файлом, який можна задати в консолі, додати до `unreadableFiles` (`cmd/aldap/draftfiles.go`).
- Новий ключ із посиланням, що може містити токен, — до `linkPatterns` (`internal/config/links.go`): його ховають і зберігають одні й ті самі правила.
- Помічник `levelRun.save` розбирає відповіді в одну змінну: помилки чернетки без помилок читати через `draftNow`.
- Далі: 38d-4a — ланцюжки й печатки (N36–N38; §43.6).

## Stage 38d, частина 3a: ролі, сеанс консолі, відмови API, версія 0.102.0 (2026-12-25)
- N19–N23, N25–N27, N34; `SPEC.md` §43.8, §43.9, §43.11.
- Що роль нижче `admin` не робить з акаунтом із роллю — `cmd/aldap/roleguard.go`; помилка `api.ErrAdminOnly`, у вебі — `actionFailed`, в API — `roleError` (обидва пишуть `admin_denied`). Зміна дати народження — `checkBirth` у `internal/directory/roles.go`, для консолі, API й імпорту разом.
- Що нижчі ролі бачать — `internal/webapi/rolefilter.go`: `reasonClasses` (кожна причина відмови має клас), `credentialFields`. Нова причина `bind_fail`, `bind_blocked` чи `web_login_fail` без класу валить `TestStage38d_ReasonClasses`.
- Кожен виклик, що перевіряє код 2FA в консолі, іде через `checkCode`: він замінює cookie й ставить заголовок `X-Aldap-Session`. Помічники тестів ідуть за новим cookie самі (`env.cookies`, `webRun.cookies`).
- Відмови API — `internal/api/denials.go`, спільні для обох API; подія надходить наприкінці хвилини, у тесті — після `Flush()`.
- Далі: 38d-3b — чернетка й старт консолі (N24, N28–N33) і попередження про пароль Insigno (§43.12).

## Stage 38d, частина 2b: технічні логіни, адреси за проксі, сесії, версія 0.101.0 (2026-12-25)
- N7, N8, N11, N12, N14; `SPEC.md` §43.7, §43.7.1. Частину 38d-2 завершено.
- Знайомі адреси технічного логіна — `cmd/aldap/techaddrs.go`: запис `techaddr/<профіль>` у `BucketSettings`, без сховища — пам'ять. Політика застосунку питає про адресу через `SetTechnical(login, known)`; автоматичне блокування імені з інших застосунків у своєму не діє.
- Адреса проксі замість адреси людини: вебконтейнер (`ClientIsProxy`) додає заголовок `X-Aldap-Client-Proxy`; у ядрі `call.proxied`. Правило, що відкриває щось за адресою, бере `call.person()`, а не `call.addr`.
- Крок сторінки, що діє лише з адреси входу, починається з `atSignIn`. Сесія сторінки має ознаку `console`: чи був у акаунта доступ до консолі під час входу.
- Нова причина тривоги: `internal/api`, `cmd/aldap/alerts.go`, `cmd/aldapctl`, `internal/web/core`, `internal/web/admin/alerts.go`, тексти, `docs/openapi.yaml`.
- Далі: 38d-3a — консоль і API (N19–N23, N25–N27, N34; §43.8, §43.9, §43.11).

## Stage 38d, частина 2a: паролі, коди 2FA, імпорт, версія 0.100.0 (2026-12-25)
- N9, N10, N13, N15–N18; `SPEC.md` §43.1 (види символів типово не вимагаються) і §43.2 (`[totp] tolerance`, дефолт `0`).
- `totp.Verify` повертає `Match` (`NoMatch`, `Neighbor`, `Accepted`); відмова сусіднього кроку — `vault.ErrCodeNeighbor`, `webapi.ErrCodeNeighbor`, причина `totp_neighbor`; рахує чи ні — `countsCode` (`internal/webapi`) і `serviceReasons` (`internal/ratelimit`). Уже використаний або давніший крок рахується як хибний код.
- Тести, що за один крок вводять кілька кодів, беруть `neighborCodes` (`cmd/aldap/own_passwords_test.go`); `startPanelProfile` додає його сам, коли застосунок має `second_factor`.
- Тривога «списку зламаних паролів ще немає» — `breachedAlerts` (`cmd/aldap`), подія `breached_list_missing`.

## Stage 38d, частина 1: закритий доступ лишається закритим, версія 0.99.0 (2026-12-25)
- Поділ етапу на дев'ять PR — у `TASKS.md`. Тут N1–N6.
- За яким атрибутом складено ключі — відкритий запис `keyattr/<upstream>/<атрибут>[,<колишні>]` у `BucketSettings` (`cmd/aldap/keymove.go`): його видно із замкненого сховища. Колишні ключі акаунта — `Account.LeftKeys`; сховище без цього запису — `KeyScheme.Unknown`, вхід відповідає `unavailable` (`locksUnread` у `internal/vdir`).
- Блокування за неактивність, що лишилося під колишнім ключем: `SetLeft`, `LeftRefusal`, `Adopt` (`internal/inactivity`).
- Перелік закритого доступу має рядок `ends` (дата завершення доступу); день, коли доступ закрито, — `End.Closed()`; строк остаточно видаленого рахується від нього.
- Далі: 38d-2a — паролі, коди 2FA, імпорт.

## ТЗ після повторного аудиту: Stage 38d, 38e і 39 (2026-12-25)
- `SPEC.md` §43 — рішення власника за повторним аудитом; §44 — блокування за країною. `TASKS.md`: Stage 38d (виправлення, N1–N55, п'ять частин), Stage 38e (повторний аудит), Stage 39 (блокування за країною, після версії 1.0). Сценарії `TESTING.md` 470–504.
- Номери етапів від 39 зсунуто на один: довірені браузери — 40, RADIUS — 41, спільний аудит — 42, далі до щорічного аудиту — 51. Старіші розділи цього файлу й рядки `docs/DECISIONS.md` мають колишні номери.
- Код і версія не змінилися.
- Далі: Stage 38d окремою сесією; після нього — Stage 38e; після вердикту «МОЖНА ЗАПУСКАТИ» — злиття `develop` у `main` як 1.0.0 за командою власника.

## Stage 38c: повторний аудит (2026-12-25)
- Повторний аудит після Stage 38b проведено на `98c6c6c` (`develop`, 0.98.0) сесією, яка не писала виправлень. Вердикт: «НЕ МОЖНА: 3 високі; 1 невиконана вимога ASVS рівня 2». Запис — `docs/AUDIT.md`; звіт зі станом кожної знахідки — там, де сказав власник.
- Кроки Stage 38 і Stage 38c позначено в `TASKS.md`. Критерій приймання Stage 38c не виконано: є відкриті знахідки без рішення власника.
- У цьому репозиторії змінено лише `docs/AUDIT.md`, `TASKS.md` і цей файл; код і версія не змінилися.
- Далі: виправлення відкритих знахідок окремою сесією (звичайні PR, кожне з тестом, що падає без нього) і рішення власника щодо решти; після них — новий повторний аудит. Злиття `develop` у `main` як 1.0.0 — лише після вердикту «МОЖНА ЗАПУСКАТИ» (`SPEC.md` §24.7, §24.8).

## Stage 38b, частина 7c: `includeSubDomains`, версія 0.98.0 (2026-12-24)
- `internal/web/middleware.go` (`hsts`): повне правило — для кожного імені з `allowed_hosts`; чуже ім'я отримує правило лише для себе. Ключ `hsts_include_subdomains`, вимкнений — попередження під час старту.
- Stage 38b завершено: частини 38b-0 … 38b-5 і 38b-7 злито в `develop`, версія 0.98.0.
- Далі: Stage 38c — повторний аудит окремою сесією, яка не писала виправлень.

## Stage 38b, частина 7b: блок «Де відкрито», версія 0.97.0 (2026-12-24)
- Ядро: `internal/webapi/ownsessions.go` (перелік, завершення, подія); сесію виклику назовні й усередині називає `mark`, а не cookie. Перелік приходить у `GET account` обох застосунків.
- Підтвердження на сторінці користувача — `PortalConfirm` (`cmd/aldap/pagepassword.go`): пароль, яким відкрито сторінку, і код 2FA; у консолі — звичайний свіжий код.
- Назва браузера й системи — `internal/useragent`; вебконтейнер передає ядру два коди, заголовок `User-Agent` цілим не передається. Новий браузер додавати туди й у назви (`internal/web/ui/sessions.go`).
- Нове поле у відповіді консолі, яке мають бачити ролі нижче `admin`, вносити в `roleViews` (`internal/webapi/rolefilter.go`), інакше воно мовчки зникає.

## Stage 38b, частина 7a: слова організації в паролях, версія 0.96.0 (2026-12-24)
- Що таке слово — `internal/config/orgwords.go`; збирання з налаштувань — `cmd/aldap/orgwords.go` (`collectWords`): нове налаштування з назвою організації додавати туди й у джерела (`internal/vault/orgwords.go`, `settings.auto_words.source.*`).
- Кожен новий пароль перевіряє `checkNew` (`internal/vault/orgwords.go`): правило `org_words` і перелік зламаних. Обліковий запис для нового пароля будує `daemon.passwordAccount` (з поштою з копії), а не `vaultAccount`.
- Знайдене слово бачить лише людина у відповіді API; у журналі, подіях і відповіді LDAP — тільки назва правила.

## Відповіді власника перед Stage 38c: частина 38b-7 (2026-12-24)
- П'ять питань, які лишила частина 38b-5, закрито рішеннями власника (`docs/DECISIONS.md`, рядки 2026-12-24 з «: the answer» у назві).
- Потребують коду — `SPEC.md` §42.13 (слова організації в паролях), §42.14 (блок «Де відкрито»: свої сесії на сторінці користувача й у консолі), §42.15 (`includeSubDomains`); сценарії `TESTING.md` 463–469.
- Без коду: речення про токен ролі прибрано з §42.1 і сценарію 443; строки оновлень у `docs/operations.md` — 15, 30 і 90 діб, без перезбірки за календарем (§42.16).
- Далі: Stage 38b, частина 38b-7 (три PR: 7a, 7b, 7c); після неї — Stage 38c окремою сесією.

## Повторний аудит — окремий етап Stage 38c (2026-12-24)
- Stage 38b завершено: частини 38b-0 … 38b-5 злито в `develop`, версія 0.95.0.
- Повторний аудит винесено з етапу виправлень в окремий етап: `TASKS.md`, Stage 38c (рішення власника 2026-12-24). Частини 38b-6 більше немає.
- Питання власникові, відкриті на той час (токен ролі для `aldapctl`, строки оновлень, слова організації в паролях, перелік своїх сесій, `includeSubDomains`), закрито: розділ вище.
- Після частини 38b-7 — Stage 38c окремою сесією; після звіту «МОЖНА ЗАПУСКАТИ» — злиття `develop` у `main` як 1.0.0 за командою власника.

## Stage 38b, частина 5c: збірка, межі ресурсів і документи, версія 0.95.0 (2026-12-24)
- Скан образів — `build.sh` (`scan`), сканер — `tools/grype/Dockerfile` (тег і digest оновлює Dependabot); у CI — job `docker-plain` (`SCAN=1`). База вразливостей — з `grype.anchore.io`: де хост закрито, `--plain` збирається без `SCAN=1`.
- Нічні перевірки `develop` (`vuln-develop` у `ci.yml`, матриця в `samba.yml`) діють, лише коли ці файли є в `main`: розклади GitHub бере з типової гілки.
- `gosec` G304 увімкнено: файл за шляхом із налаштувань читає `secret.ReadRegular`; інше місце — рядковий `//nolint` з причиною.
- Відмова вебклієнтові (`internal/webapi/clients.go`, `refusedClient`) — подія `api_call` без шляху виклику.
- `docs/operations.md` — з'єднання, ключі, класи даних, журнали, важкі операції, строки оновлень. Новий ключ, вихідне з'єднання чи журнал записувати туди.
- Питання власникові (OPEN 2026-12-24 у `docs/DECISIONS.md`): строки оновлень, слова організації в паролях, перелік своїх сесій, `includeSubDomains`.
- 38b-5 завершено. Далі: Stage 38c — повторний аудит окремою сесією.

## Stage 38b, частина 5b: з'єднання без шифрування і Windows, версія 0.94.0 (2026-12-24)
- Перелік нешифрованих з'єднань — `(*Config).PlainSinks()` (`internal/config/plaintext.go`): новий тип приймача чи каналу додавати туди, інакше його не перевірять. Дозвіл — `allow_plaintext` у таблиці приймача чи каналу.
- Значення консолі, збережені до 0.94.0: `applyConsole` відкидає лише ключі `isPlainKey` (`cmd/aldap/plaintext.go`), решта діє; `UnappliedPlaintext` — рядок у консолі.
- syslog через TLS — `internal/events/syslog.go`, рамка RFC 5425.
- Windows — `cmd/aldap/platform.go` (`hostOS` підміняють тести), права — `internal/store/acl.go` (розбір SDDL, перевіряється всюди) і `acl_windows.go`; канал — `internal/api/pipeacl.go`. На Windows нічого не запускалося: чекліст `docs/windows.md`.
- Далі: 38b-5c — збірка, приклади й документи.

## Stage 38b, частина 5a: сервер, версія 0.93.0 (2026-12-24)
- Включені файли — `internal/config/load.go`: лише в межах теки файлу налаштувань, читає `config.ReadInclude` (звичайний файл до 4 МіБ), помилка не цитує вмісту.
- Сертифікати API і вебAPI — `cmd/aldap/livetls.go`: reload порівнює вміст файлів і міняє конфігурацію TLS для нових з'єднань; слухачі профілів LDAP перебудовуються, як і раніше.
- Копія сховища для вивантаження — спершу файл `store-copy-*.tmp` у `store.dir` (`internal/store/backup.go`), потім мережа; планові копії «з майбутнього» — `BackupsBefore`, тривога `backup_ahead`.
- Вивід `aldapctl` — лише через `putf`/`putln` (`cmd/aldapctl/term.go`); `TestTerminal_EveryPrint` читає сирцевий код і не пропускає прямого `fmt.Fprintf`.
- Списки зламаних паролів — `internal/breached`: причини `shrunk` і `damaged`.
- Далі: 38b-5b — з'єднання без шифрування (§42.9) і Windows (§42.10).

## Stage 38b, частина 4e: видалені й заблоковані люди після відновлення з копії, версія 0.92.0 (2026-12-24)
- Перелік — `aldap-ended-access.list` у `privacy.seal_dir` (`internal/dirstate/endlist.go`, рядки пише спільний із печатками `internal/chain/lines.go`). Сховище пам'ятає номер останнього врахованого рядка (`BucketSettings`, `ended_access`).
- Ядро — `cmd/aldap/endedaccess.go`: `open()` повторює пізніші рядки до першого входу (і після розмикання сховища), `pass()` дописує, чого бракує. Новий спосіб закрити людині доступ, який треба пережити відновлення, додавати в `accessNow` і `dirstate.Now`.
- Блокування з переліку без імені отримують його з копії каталогу (`Blocks.Nameless`, `Describe`).
- 38b-4 завершено. Далі: 38b-5 — сервер, збірка, документи.

## Stage 38b, частина 4d: журнал значень для карток людей, версія 0.91.0 (2026-12-24)
- Записи — розділ `dir_values` (`directory.db`, формат 3), `internal/directory/values.go`. Їх дає різниця записів у `commit` (`noteValues`), тож новий спосіб змінити людину пише їх сам; нове поле людини — у `(*userData).fields()`, інакше його не буде ні тут, ні в історії (`TestValues_EveryField`).
- Секрети — `vault.Options.Changed` → `noteSecret` (`cmd/aldap/changevalues.go`): окрема транзакція після зміни секрету; збій — рядок у журналі сервера, зміна діє.
- Читання — `controller.CardChanges` (`recordRead` до показу), консоль `/directory/user/changes`, `aldapctl dir user changes`.
- Повідомлення про обробку — `Inputs.ValueDays` (лише `standalone`), причина `change_values_days`; копія даних — `CopyData.Values`.
- Далі: 38b-4e — видалені й заблоковані люди після відновлення з копії.

## Stage 38b, частина 4c: журнал дій з персональними даними, версія 0.90.0 (2026-12-24)
- Ланцюжок — `internal/chain` (`Writer`, `Read`, `Hold`, файл печаток `Seals`); розділи `privacy_chain` (`vault.db`) і `dir_chain` (`directory.db`). Запис у журнал — лише через `Log.Record`/`RecordAll`/`Collect`, в історію каталогу — через `internal/directory/chain.go`; прямий `Put` у `privacy_log` чи `dir_history` перевірка назве зміненим записом.
- Правомірне прибирання запису потребує контрольної точки (`Cut`) або примітки (`Note`): нове правило видалення без неї ламає перевірку.
- `cmd/aldap/logseal.go` — щоденна перевірка й печатка, тривоги (`api.AlertSeal`, лише `admin`: `api.AlertsBelowAdmin`), `VerifyPrivacyLog`.
- Читання даних людини — `recordRead` **до** показу, з помилкою — відмова; зміна — `recordData` після неї. Нове місце, що показує чи віддає дані людини, має починати з `recordRead`.
- Людина поза копіями — `cmd/aldap/logperson.go`; ключ `name:…` не є акаунтом (`privacy.IsNameKey`).
- Далі: 38b-4d — журнал значень для карток людей.

## Stage 38b, частина 4b: історія входів і події, версія 0.89.0 (2026-12-24)
- `events.Event.Key` — ключ запису акаунта; ставить відправник (`vdir`, `webapi`), а для подій без ключа — `runtimeState.keyOf` → `daemon.signinKey` за індексами копій. Його зберігає лише історія входів (`signin.stored`, поле `account_key`); приймачі подій і API його не мають.
- `signin.Query.Keys` переважає імена; `Keyed` відкидає записи без ключа (копія даних). `BucketSigninHistory` переходить із `id_attribute` разом з іншими записами (`keymove.go`), записи в черзі — `History.Move`.
- Нова подія входу з новим полем у `data`: поле потрапляє в історію лише після додавання в `keptData` (`internal/signin/history.go`); поле з іменем людини туди не додавати.
- Нова дія `admin_action`, ціль якої не називає людини, — у `plainTargets` (`internal/events/names.go`), інакше з `hash_accounts` ціль буде хешем.
- Перед видаленням `privacy.Executor.LostAccess` питає стан доступу ще раз; `ErrCopiesStale` — копії застарілі.
- Далі: 38b-4c — журнал дій з персональними даними.

## Stage 38b, частина 4a: імпорт, версія 0.88.0 (2026-12-24)
- Імпорт планується на копії каталогу в пам'яті (`Directory.Batch` → `fork`, `collect`, `adopt` у `internal/directory/batch.go`): замок береться лише для копії й запису; каталог змінився тричі поспіль — `ErrBatchChanged`.
- Індекси каталогу: `ous` (підрозділ за батьком і назвою), `kids` (кількість записів у підрозділі). Новий індекс — у `index`, `unindex`, `reindex`, `fork` і `checkIndexes` тесту.
- Планувальник: межі — `internal/migrate/record.go`; збіг лише за логіном — `sameLogin` (`plan.go`); ролі до й після — `Tx.RoleHolders`. `context` передається в план: довгий цикл перевіряє `p.ctx.Err()`.
- `upstream.SearchRequest`: `MaxBytes` (межа значень) і `NameOnly` (значення відкидаються одразу).
- `Guarded` відхиляє номер Linux, менший за `uid_min`/`gid_min` (`ErrLowNumber`).
- Далі: 38b-4b — історія входів і події.

## Stage 38b, частина 3, PR 2: блокування й каталог, версія 0.87.0 (2026-12-24)
- Ключі записів акаунта — `dirstate.Account` (`ID`, `PrevKey`, `NoID`); хто шукає запис людини, має весь `Account`, а не DN. Блокування — `Blocks.Of(&acct)`, не `Find(key)`.
- Новий розділ сховища із записами людей — у `accountBuckets` (`cmd/aldap/keymove.go`), інакше `TestAccountBuckets_Complete` падає.
- Bind у застосунку без копії: `accountAttrs` (`internal/vdir/bind.go`) додає `id_attribute` до запиту, `boundAccount` дає акаунт із ключами; `Inactivity.Active(profile)` каже, чи потрібен точний акаунт.
- Перевірка службового запису — `internal/upstream/audit.go`; `ErrNotAudited` — «не перевірено», а не «пройшло». У фікстурі `testdata/ad.ldif` є `objectSid` службових записів і адміністративних груп.
- Частину 38b-3 завершено. Далі: 38b-4 — імпорт і персональні дані.

## Stage 38b, частина 3, PR 1: ліміти, версія 0.86.0 (2026-12-24)
- Пароль, набраний на сторінці чи в консолі й перевірений у ядрі, йде через `ratelimit.PageTry` (`internal/ratelimit/page.go`): місце в лічильниках — до перевірки, `Failed`/`NoAnswer` — після, `Done` — завжди. Нова дія сторінки, що перевіряє пароль каталогу, мусить робити так само.
- Лічильник каталогу рахує серію (`window.run`): вікно — найбільша перерва між невдачами, а не їхній загальний строк.
- `upstream.ErrNoAnswer` — пароль надіслано, відповіді немає: інший сервер не пробують, лічильник каталогу рахує. `directoryChecked` (`internal/vdir/bind.go`) каже, чи рахувати невдачу за каталогом.
- Технічний логін — `Policy.SetTechnical`, лічильник `loginFails` за адресою; журнал спроб за адресами — `clientBindLog` (`cmd/aldap/apps.go`, лише в пам'яті).
- `ratelimit.ip.web_max_failures` — ліміт адреси для сторінок; `ip.max_failures` — лише для LDAP.
- Далі: PR 2 частини 38b-3 — блокування й каталог (V1-9 … V1-12, V3-5, C2-12, C2-14).

## Stage 38b, частина 2: паролі, сеанси, 2FA, версія 0.85.0 (2026-12-24)
- Лічильники сторінки користувача за місцем — `internal/webapi/places.go` (`personCounter`): нова дія сторінки, що перевіряє пароль чи код, іде через `userStep`, і місце враховується саме.
- Сесії акаунта завершує `endWebSessions` (`cmd/aldap/pagepassword.go`) і `endOthers` (`internal/webapi/session.go`): нова дія, що змінює 2FA або вимагає зміни пароля, мусить викликати одну з них.
- Замок на акаунт — `internal/vault/locks.go`; з запису, який лишає вхід, замок лише пробують (`tryLock`).
- Час імпортованих хешів — `internal/vault/importedtime.go`; заглушка чекає `DummyCost(довжина пароля)`.
- Перший пароль Insigno підтверджує пароль каталогу (`PortalSetPassword(…, current, password)`), бо його хеш чи похідне значення тримати заборонено.
- Довідкову P1-9 закрито: занадто широка мережа ядра й адреса з бітами вузла — попередження `aldap check` (`/0` — помилка, як і раніше).
- Далі: 38b-3 — ліміти, блокування, каталог.

## Stage 38b, частина 1b, PR 3: журнал значень налаштувань, версія 0.84.0 (2026-12-24)
- Журнал — `internal/changes` (сховище, схема 19, кошик `change_values`); запис і видалення — `cmd/aldap/changevalues.go`. Нова дія, що змінює налаштування, пише туди «було» й «стало» (`logValues`, `logStored`) і отримує `by` та `ip`.
- Читання: `GET /v1/config/changes` (лише IPC), `GET /v1/web/admin/config/changes` (`admin`, дозвіл сервера); сторінка — `internal/web/admin/changes.go`; CLI — `cmd/aldapctl/changes.go`.
- `config_changed` більше не містить значень. Строк — `privacy.change_values_days`, діє і в `proxy` зі сховищем.
- Тести: `TestStage38b_ValueLog`, `TestStage38b_ValueLogTerm`, `TestChanges_*`, `TestConfigChanges`.
- Для 38b-4 лишилося: картки людей у цьому журналі, повідомлення про обробку даних і копія даних (§42.3).
- Далі: 38b-2 — паролі, сеанси, 2FA.

## Stage 38b, частина 1b, PR 2: тривоги, версія 0.83.0 (2026-12-24)
- Нова причина тривоги: `api.AlertCauses`, функція в `cmd/aldap/alerts.go`, текст у `internal/web/admin/alerts.go` і в `aldapctl` (`alertText`); тест `TestAlerts_EveryCause`.
- Тривоги йдуть у відповіді `GET session`; для нижчих ролей їх складає `oneOfEach` у `rolefilter.go`.
- Місце на диску — `cmd/aldap/diskwatch.go`; у тестах `cmd/aldap` том завжди має 50 % (`alerts_test.go`, `init`), тест зі своїм томом підміняє `disks.free`.
- Для 38b-4 лишилося: тривога про печатку журналу (лише `admin`) і том `privacy.seal_dir`.
- Далі: PR 3 — журнал значень налаштувань (§42.3).

## Stage 38b, частина 1b, PR 1: що бачать ролі, версія 0.82.0 (2026-12-24)
- Відповіді для ролей нижче `admin` складає `internal/webapi/rolefilter.go`: `roleViews` — поля для кожного виклику; новий виклик нижче `admin` без рядка там відповідає відмовою (`TestRoleViews_EveryCall`).
- `withoutPermit` там само прибирає з відповідей ролі `admin` значення рівня 3, доки немає дозволу сервера.
- Новий тип події позначити в `internal/events/subject.go` (`TestSubjects_EveryKind`).
- Консоль: `navKeys` і `eventGroups` мають позначку `admin`; назви застосунків для фільтрів — `AdminAppNames`, а не `AdminApps`; картка людини з роллю для нижчих ролей має `Restricted`.
- Тести: `cmd/aldap/audit38_views_test.go`, `internal/web/admin/roleviews_test.go`.
- Чекає рішення власника: токен ролі для `aldapctl` (`docs/DECISIONS.md`, «Role token for aldapctl», OPEN).
- Далі: PR 2 — тривоги (§42.2), PR 3 — журнал значень (§42.3).

## Stage 38b, частина 1a: права й рівні консолі, версія 0.81.0 (2026-12-24)
- Хто має роль у консолі, змінює лише `admin`: `directory.Guarded` (`internal/directory/roles.go`) — каталог для нижчих ролей і токенів без права `admin`. Нову зміну каталогу додавати й туди.
- Відмова за роллю — подія `admin_denied` (`s.denied`, `internal/webapi`).
- Критичний кожен ключ поза `harmlessKeys` (`internal/config/consolevalues.go`); `fileKeys` — ключі лише з файлу.
- Різниця запиту `change` поелементна: `internal/config/itemdiff.go`; посилання без ключів — `internal/config/links.go`.
- Адресу `[api]` перевіряє й відкочує `cmd/aldap/listenprobe.go`; пізніший `capture_until` — `cmd/aldap/migration.go`.
- Файли, які задає консоль, перевіряють `checkWithValues` і `validatePathCollisions`; запис віддається рядками (`internal/record/lines.go`).
- Тести: `TestAudit38_*` у `cmd/aldap`, `cmd/aldapctl`, `internal/webapi`, `internal/web/admin`.
- Далі: 38b-1b — що бачать ролі, тривоги, журнал значень.

## Stage 38b, частина 0: відповіді LDAP, версія 0.80.0 (2026-12-24)
- Копія каталогу й тестовий каталог незмінні після побудови: `entry.freeze` (`internal/vdir/static.go`) рахує канонічні DN наперед. Новий атрибут із DN-синтаксисом додавати до `dnAttrs` — більше нічого не треба.
- Критичне поле запиту, якого сервер не підтримує, — код 12: `message.unsupportedCritical` (`internal/listener/message.go`). Нове підтримуване поле додавати туди й у `supportedControl`.
- Тести: `TestAudit38_S1_*` (`internal/vdir`), `TestAudit38_A1_*` (`internal/listener`).
- Далі: 38b-1a — права й рівні консолі.

## Після аудиту Stage 38 (2026-12-24)
- Аудит Stage 38 проведено 2026-12-23 на коміті `0bdd8bc` (0.79.1). Звіт і пакети знахідок — у власника, поза репозиторієм (`SPEC.md` §24.8).
- Рішення власника за аудитом — `SPEC.md` §42; сценарії `TESTING.md` 443–460; рядки `docs/DECISIONS.md` 2026-12-23 зі «Stage 38b».
- Порядок аудиту оновлено 2026-12-24 за спільними правилами (`SPEC.md` §24.8): п'ять рівнів, блокери, повторний аудит, місце звітів.
- Дата, перевірений коміт і вердикт з'являться в `docs/AUDIT.md` після повторного аудиту (Stage 38c).
- Далі: Stage 38b частинами, по черзі: 38b-0, 38b-1a, 38b-1b, 38b-2, 38b-3, 38b-4, 38b-5; після них — повторний аудит, Stage 38c. Де лежать пакети й звіти, власник каже сесії в її завданні.

## Виправлення після 37g: вигляд сторінок, версія 0.79.1 (2026-12-23)
- Напис і підпис стоять посередині картки входу (`.portal .card-name` у `aldap.css`); `TestBrowser_SignInMiddle`.
- Переглянуто всі сторінки користувача й консолі; знайдені вади вигляду виправлено окремими комітами. Що переглянуто й у яких поєднаннях — в описі PR.
- Вигляд консолі, який можна виміряти, перевіряє `TestBrowser_ConsoleLook`, форми сторінки користувача — `TestBrowser_FormsEven`; нову сторінку з формою чи таблицею додавати до їхніх переліків.
- Клас `form-grid-even` (поля одного рядка на одній висоті) ставиться лише формі без помилок: під помилкою рівняються назви.
- Крапку після скороченої назви місяця прибирає `Catalog.fill`; `TestCatalog_OneFullStop`.
- Зауваги до текстів не виправлено: `docs/DECISIONS.md`, «Wording found in the review of the pages», OPEN.
- Далі: Stage 38 — аудит безпеки перед 1.0, окрема сесія; порядок доповнено 2026-12-23 (`SPEC.md` §24.8): мета й межі, зупинка через захисний фільтр, сесія консолі для ZAP.

## Stage 37g, частина 3: встановлення сторінки користувача, версія 0.79.0 (2026-12-23); етап 37g завершено
- `[web.portal] install` (дефолт `false`) іде тим самим шляхом, що й решта налаштувань сторінки: `internal/vault/page.go`, `cmd/aldap/webportal.go`, `portal/info`, консоль, `aldapctl settings`.
- `internal/web/portal/install.go` — опис застосунку `/manifest.webmanifest`; `offerInstall` разом ставить посилання на нього й `manifest-src 'self'`. Консоль цього не викликає (`TestConsole_NoManifest`).
- Рядок — остання частина сторінки облікового запису, прихований; показує його скрипт (`beforeinstallprompt`, для iPhone й iPad — за назвою браузера).
- Іконки 192, 512 і `maskable` — `ui.AppIcons`, лише в наборі сторінки користувача; `TestAppIcons_FollowDocument`.
- `webtest`: кроки `window` і `prompts`, поля `Navigator` і `Display`. У `make browser` Chromium сам повідомляє про готовність встановити сторінку.
- Не перевірено: iPhone, iPad, Android, справжнє вікно застосунку — кроки I1–I10 у `docs/web.md`; українські назви пунктів меню iPhone звіряє крок I3.
- Далі: Stage 38 — аудит безпеки перед 1.0, окрема сесія.

## Stage 37g, частина 2: напис, знак, іконки вкладки, версія 0.78.0 (2026-12-23)
- Малюнки — частини `logo`, `logo-console`, `mark` у `internal/web/ui/templates/brand.html`; розміри й кольори — у таблиці стилів. З `docs/brand.md` їх звіряє `TestBrand_FollowsDocument`.
- Де що стоїть, вирішують `page.SignInStep` (клас сторінки входу) і `page.SignedIn` (є токен форми сеансу, і шапка веде на обліковий запис) у `internal/web/portal/portal.go`. Нова сторінка після входу має задати `CSRF`, інакше знака в шапці не буде.
- Іконки — `internal/web/ui/static/{portal,console}`; набір обирає аргумент `ui.NewRenderer`. PNG намальовано з SVG у Chromium; розміри й кольори перевіряє `TestIcons_FollowDocument`.
- `webtest.VisibleText` читає доступну назву рисунка, тож макети звіряються й за написом.
- Тести: `TestBrand_*`, `TestIcons_*`, `TestBrowser_Brand`.
- Далі: 37g-3 — встановлення сторінки користувача (0.79.0), завершення етапу.

## Stage 37g, частина 1: назва Insigno, версія 0.77.0 (2026-12-23)
- Назва стоїть у каталогах (`brand.name` — «Insigno ALDAP», лише консоль; у реченнях — Insigno), у `internal/privacy/text`, у шаблонах `internal/notify`, у повідомленнях `cmd/` і журналів, у чинних документах і макетах.
- «Пароль Insigno» замінив «пароль сторінки користувача» й описи «створений тут»; у документах — «власний пароль». Поля API (`own_passwords`, `main`) ті самі.
- Запис застосунку-автентифікатора — `totp.Issuer`, один для всіх нових секретів; назва організації там більше не вживається.
- Стару назву шукають `TestCatalogs_ProductName`, `TestText_ProductName`, `TestTemplates_ProductName` і `scripts/check-docs.sh` (документи; `TestCheckDocs_ProductName`).
- Опубліковані повідомлення про обробку даних мають стару назву до публікації наступної версії.

## Stage 37f, частина 3: стиль `glass`, версія 0.76.0 (2026-12-22); етап 37f завершено
- `[web.portal] style` приймає `plain` і `glass`; у консолі поле «Стиль» зі зразками. Списки — `internal/config/validate.go` і `internal/web/core/panel.go` (`PageStyles`).
- `aldap.css`: частина «Glass» у розділі «User page»; кольори — змінні `--gl-*`, `--gd-*` за таблицями `docs/portal-look.md`. Розмітки сторінок стиль не чіпає (`TestLook_OneMarkup`).
- Розмиття — лише всередині `@supports`, значеннями в самому правилі; суцільна картка — основа. `scripts/check-web-compat.sh` стереже `-webkit-` і змінні CSS.
- `internal/web/ui/glass_test.go` рахує контраст шар за шаром (тло, тінь, скло, заливка); новий текст на новій заливці додавати й туди.
- Тести: `TestLook_Glass*`, `TestBrowser_Glass*`, `TestSettings_Look`, `TestStage37f_Look`.
- Не перевірено: Safari на iPhone і Mac, Firefox, Chrome 109, слабкий комп'ютер — кроки G1–G8 у `docs/web.md`.
- Окремим комітом виправлено стару помилку: видалений застосунок мить після відповіді ще приймав вхід (`listener.Server.Stop`, `socketPool.drain`). У `main` порт після перечитування закривається так само у фоні; видалення застосунків там немає.
- Далі: Stage 37g — назва Insigno, знак, іконки вкладки, встановлення сторінки користувача (`SPEC.md` §41, `docs/brand.md`); потім Stage 38 — аудит безпеки окремою сесією.

## Stage 37f, частина 2: назви паролів і підказки, версія 0.75.0 (2026-12-22)
- Ключі `[web.portal] directory_password_name` (сім назв, дефолт `work`), `username_hint`, `username_hint_text`: списки й перевірки в `internal/config/validate.go`, сховище — `internal/vault/page.go`.
- Назви стоять у `[password_name]` каталогів у чотирьох формах; `ui.Catalog.NamePassword` сам підставляє `{password}`, `{password_start}`, `{password_of}`, `{password_with}`. Новий текст із назвою пароля пише ці заповнювачі, а не слова.
- Пароль, створений на сторінці, для людини назви не має («тут»); у консолі — «пароль сторінки користувача».
- `mainOf` у `cmd/aldap/apppasswords.go` каже, який ще пароль приймає застосунок; `TestStage37f_WhichPasswords` звіряє його з bind. Зміна правил входу в `internal/vdir/local.go` має змінити й `mainOf`.
- `cmd/aldap/pagehint.go` — звірка своєї підказки з іменами копії каталогу: `409 confirm` з `names`, повтор із `confirm_names`; попередження «Огляду» для файлу.
- Тести: `TestStage37f_*`, `TestSignIn_PasswordHint`, `TestUsernameHint`, `TestApps_WhichPasswords`, `TestCatalogs_Password*`, `TestCatalogs_NoProductName`, `TestSettings_PasswordName|UsernameHint|HintNames|PageTexts`.
- Далі: 37f-3 — `glass` (0.76.0), завершення етапу.

## Stage 37f, частина 1: стиль `plain`, кольори й фони, версія 0.74.0 (2026-12-22)
- Ключі `[web.portal] style` (лише `plain`), `color`, `background`: списки в `internal/config/validate.go`, сховище — `internal/vault/page.go`, сторінка — `lookOf` у `internal/web/portal/portal.go`, атрибути `<body>`.
- `aldap.css`: розділ «User page» наприкінці; кольори — змінні `--l-*`, `--d-*` за таблицями `docs/portal-look.md`. Поле в розмітці стоїть перед назвою й підказкою, порядок на екрані дає сітка: `glass` розмітки не чіпає.
- Група `portal` діє в `proxy` зі сторінкою користувача (`GroupExists`), крім пароля сторінки; генератор — лише за власних паролів.
- Макети `portal-*` мають розмітку справжніх сторінок і таблицю стилів продукту.
- Тести: `TestLook_*`, `TestBrowser_Look`, `TestStage37f_*`, `TestSettings_Look*`, `TestSettings_PageLook`, `TestConsole_NoLook`.
- Далі: 37f-2 — назви паролів і підказки (0.75.0), 37f-3 — `glass` (0.76.0).

## Документація після етапу 37 (2026-12-22)
- `SPEC.md` §40 — вигляд і тексти сторінки користувача; `docs/portal-look.md` — два стилі (`plain`, `glass`), розміри, 13 кольорів, 9 фонів; `TASKS.md` Stage 37f; `TESTING.md` 405–426.
- `SPEC.md` §24.8 — порядок аудитів: лише в сесії, звіт лише власникові, виправлення окремою сесією; Stage 38, 41, 43, 45 приведено до нього.
- `.claude/rules/` оновлено, нові `audit.md` і `data.md`; `CLAUDE.md` — розділ «Винятки зі спільних правил».
- Рішення — `docs/DECISIONS.md`, рядки 2026-12-22 від «Look of the user page» до кінця.
- Далі: Stage 37f (код), потім Stage 38 — аудит окремою сесією.

## Stage 37e: довірена система, версія 0.73.0 (2026-12-22); етап 37 завершено
- `internal/api/trusted.go` — права `approvals:read`, `approvals:decide`: `GET /v1/approvals?wait=`, `/approve`, `/deny`, `/v1/approval-windows`, `/v1/pairings`; `admin` та IPC рішень не приймають. `cmd/aldap/trusted.go` — впізнання людини, `portalsystems.go` — перелік для сторінки й персональних даних.
- Конфігурація: `approve_by`, `api.token[].identify_by`, `api.token[].fields` (критичні, рівень 3); попередження `warnTrustedSystems`.
- `internal/pairing` — код і прив'язки, кошик `systems`, схема 18; прив'язка діє з чинною 2FA і токеном `identify_by = "pairing"`.
- Сторінка користувача: перелік систем, «Підключити» (код), «Відключити»; запити застосунків без `portal` — без кнопок.
- Персональні дані: системи — одержувачі в повідомленні й реєстрі, перелік у копії даних.
- `docs/trusted-system.md`; `TestTrustedSystemDoc` звіряє його з API й OpenAPI.
- Тести: `TestStage37e_*`, `TestSystem_*`, `TestSystems_*`, `TestBrowser_Systems`. У Firefox і Safari сторінки перевіряти вручну (`docs/web.md`).
- Далі: Stage 38 — аудит безпеки окремою сесією; відкрите — події перших мілісекунд старту (`docs/DECISIONS.md`, OPEN).

## Stage 37d: режим «наперед» і пояснення режимів, версія 0.72.0 (2026-12-22)
- `internal/approve/windows.go` — вікна й перелік входів у пам'яті; `internal/vdir/approve.go` — вхід лише у відкрите вікно, причина `approve_window_closed`; `bind_ok data.approval = "window"`.
- Конфігурація: `approve_mode`, `approve_ahead` (критичні, рівень 3); `validateProfileApproval` у `internal/config`.
- API ядра: `portal/approvals/window`, `portal/approvals/not-me` (підпис ключа, дії `approval-window` і `approval`), `admin/guides`, `admin/guides/{name}/seen`; події `approval_window_opened|used|closed`.
- Сторінка `/approve`: розділи «Застосунки, вхід у які ви відкриваєте самі» і «Входи в ці застосунки за останню добу»; на головній — посилання «Відкрити вхід».
- Консоль: пояснення двох режимів на сторінці застосунку, позначка «Зрозуміло» — `cfgstore.Seen`, посилання «Як це працює» біля `approve_mode`.
- Тести: `TestWindow*`, `TestStage37d_*`, `TestGuide*`, `TestSeen`, `TestBrowser_ApprovalsAhead`, `TestBrowser_ConsoleGuide`.
- Відкрито: події перших мілісекунд старту (`docs/DECISIONS.md`, OPEN); через це зрідка падає `TestBreached_Daemon`.
- Далі: 37e — `approve_by`, права `approvals:read` і `approvals:decide`, `identify_by`, `pairing`, `docs/trusted-system.md`, завершення етапу.

## Stage 37c: підтвердження входу людиною «після», версія 0.71.0 (2026-12-22)
- `internal/approve` — черга запитів у пам'яті: ліміти, пауза, 30 секунд після підтвердження, події; `internal/vdir/approve.go` — очікування bind (`listener.Conn.Hold`), стан акаунта після відповіді; `ratelimit.Policy.Release` — утриманий вхід не займає місця.
- Конфігурація: `second_factor = "approve" | "totp_or_approve"`, `approve_timeout`, `[approve]`; ключа `approve_by` ще немає (37e).
- API ядра: `portal/approvals`, `portal/approvals/answer` (підпис ключа, дія `approval`), `admin/approvals`, `/v1/approvals` — перегляд і скасування; `aldapctl approval list|cancel`. Виклику, що підтверджує, для `admin` та IPC немає.
- Сторінка `/approve` («Запити на вхід»): список оновлюється картинкою `/approve/changed` без `connect-src`; сповіщення браузера з відкритої сторінки. Консоль: розділ на «Блокуваннях», «Вимагати зміну» з події «Це не я».
- Повідомлення про обробку й реєстр називають підтвердження, лише коли застосунок його просить (причина `approvals`).
- Тести: `internal/approve`, `TestApprove_*`, `TestHold_*`, `TestPolicy_Approval`, `TestValidate_Approve`, `TestApprovals*`, `TestApproval_Commands`, `TestBrowser_Approval*`, `TestStage37c_*`.
- Далі: 37d — режим «наперед» (§36.5) і пояснення режимів у консолі (§33.10).

## Stage 37b: довірені браузери, режим «Навчання», версія 0.70.0 (2026-12-22)
- `internal/browsers` — записи браузерів (кошик `browsers`, схема сховища 17), ліміт, строк `idle`, події `browser_learned` і `browser_removed`; `[trusted_browsers]` — `internal/config` (`Config.Trusted`), `on` і ключі етапу 39 — помилка.
- `internal/webapi/browsers.go` — коли записувати: пароль і перевірений код (`session.coded`), ключ форми, працює розділ персональних даних, на сторінці користувача — людина прочитала версію повідомлення з рядком про браузери (`privacy.KnowsBrowsers`). Відповідь — `trusted` у сесії й `browser_days` в `info`.
- Скрипт: `signInKey` бере збережений ключ або створює новий; маркер `data-browser-key` на сторінках після входу позначає ключ постійним. Нових запитів немає.
- Повідомлення, реєстр, копія даних, видалення з секретами й під час знеособлення; строк `idle` — причина «застаріло» (`browser_days`).
- Тести: `internal/browsers`, `TestBrowsers_*`, `TestTrustedBrowser_*`, `TestBrowserTerm`, `TestKnowsBrowsers`, `TestStage37b_*`, `TestBrowser_TrustedKey`.
- Далі: 37c — підтвердження входу «після» (§36.1–§36.4). Перелік запитів оновлюється без власних запитів скрипта (`connect-src` лишається забороненим): перехід, на який сервер відповідає `204`, коли змін немає.

## Stage 37a: захист сесії сторінки користувача, версія 0.69.0 (2026-12-22)
- Етап 37 поділено на 37a–37e (`TASKS.md`); рішення власника 1А (у `proxy` ключ — лише після «Ознайомлений») і 2А (тимчасовий ключ сесії, коли довіреного браузера немає, лише `off` і `learn`).
- Ядро: `internal/webapi/session.go` — cookie зі сталою частиною (`refs`), `renew` видає нову, `useIssuedLocked` замінює стару за першого використання нової; продовжує лише `GET portal/session` (`Route.Extends`). `internal/webapi/portalkey.go` — виклик сторінки, підпис `aldap page action`, адреса входу; `checkPageAction` — для кожної нової дії другого фактора (37c, 37d).
- Вебконтейнер: `extend` ставить нове cookie, `signing.go` і шаблони `sign-*` — форма з підписом; скрипт — `data-page-sign`, база `aldap-page`, без власних запитів (CSP не змінено).
- Подія `web_session_ended` — і для сторінки користувача (`app = "portal"`, `kind = "user"`).
- Тести: `TestPortalCookie_*`, `TestPortalKey_*`, `TestPage_ReplacesCookie`, `TestApps_Unsigned`, `TestStage37a_*`, `TestBrowser_Page*`. Виправлено хиткі `TestStage36c_DirectoryDown` і `TestStage36d_DirectoryDown`.
- Далі: 37b — `[trusted_browsers]`, «Навчання», інформування (§39.2, §39.10).

## Stage 36f: сторінка користувача `vault` паролем каталогу, версія 0.68.0 (2026-12-22)
- Ключ `web.portal.password` (`aldap` — дефолт, `directory`) — у файлі, «Налаштуваннях» консолі й CLI; чинне значення в ядрі — `v.directoryPage()`, лише `vault`.
- Вхід і підтвердження змін паролем каталогу — `cmd/aldap/pagepassword.go` (код, один bind, крок коду); сесія `whole_page` відкриває всю сторінку, крім підключення 2FA; власний пароль лише пропонується (`create_password`).
- Перехідний період за `directory`: `per_profile` і профілі з кодом (`internal/vdir/local.go`, `fromDirectory`, `codeFallback`, `checkCodeFirst`); за `aldap` усе, як було (`transitionApplies`).
- Прибирання власного пароля: `vault.RemovePassword`, `DELETE /v1/users/{account}/password`, консоль, `aldapctl user password-remove`; подія `password_removed`.
- Порти тестів `cmd/aldap` — випадкові, 20000–31999, без повторів (`cmd/aldap/ports_test.go`): усунуто `address already in use`.
- Тести: `TestStage36f_*`, `TestDirectoryPasswordNeverStored_OwnPage`, `TestDirectoryPage_*`, `TestTransition_*`, `TestValidate_PortalPassword`, `TestRemovePassword`, `TestSettings_PagePassword`, `TestUser_PasswordRemove`.
- Етап 36 завершено (36a–36f). Далі: Stage 37 — підтвердження входу (§36, §39.2).

## Stage 36e: розділ персональних даних у `proxy`, версія 0.67.0 (2026-12-22)
- Розділ діє там, де `(*config.Config).PrivacySection()`: `vault`, `standalone` і `proxy`, поки профіль перевіряє код перед паролем каталогу. У ядрі — `v.section()` (nil, поки вимкнено), перемикається разом із перечитуванням конфігурації (`configureSection`); у маршрутах — `PrivacyOn`.
- Втрата доступу в `proxy`: `followsLoss`, `tracked` (лише профілі з кодом), копія в пам'яті (`replicaDisk.memory`); блокування знеособлення не чіпає, поки акаунт є в каталозі (`forgetsBlock`).
- Копія даних за паролем каталогу й кодом — `copyConfirm`; сесія паролем каталогу відкриває запити й копію за `personal_data` (лише `proxy`).
- Тексти повідомлення й реєстру для `proxy` — ключі з суфіксом `_proxy` (`catalog.in`); «Відповідність» без пункту про витоки паролів.
- Тести: `TestStage36e_*`, `TestProxy_*`, `TestPortalDirectory_PersonalData`, `TestRequests_DirectoryPassword`, `TestValidate_ProxyPrivacy`, `TestPrivacy_FollowsTheConfiguration`. Виправлено хиткий `TestStage35d_WarningAndRestore`.
- Далі: 36f — `[web.portal] password = "directory"` у `vault`, перехідний період у профілях із кодом, прибирання власного пароля адміністратором, підсумкова документація (§35.7).

## Stage 36d: сторінка користувача в `proxy`, один екран входу, вікно самопідключення, версія 0.66.0 (2026-12-22)
- Ядро: `cmd/aldap/directorysignin.go` — вхід паролем каталогу (`directorySignIn`): код до каталогу, один bind, далі крок коду; вікно (`enrolSignIn`, `selfEnrolAccount`) перевіряє строк, мережу, роль і стан 2FA на кожному кроці. `portalPerson` — акаунт сторінки в будь-якому режимі, `portalSelf` — лише де є власні паролі.
- Сесія паролем каталогу (`session.dirPassword`, `directory_password`): лише маршрути з `noPassword`, решта — `404`; закінчується після скидання 2FA, появи власного пароля чи (у `vault`) ролі в консолі.
- API: `PortalSignIn(UserCredentials)`, крок `connect_app`, `login/totp/start|confirm`; `PortalInfo.DirectoryCode` і `SelfEnroll`.
- Вебконтейнер: поле коду на сторінці входу (`directoryOnly`, `directoryPaths` у `internal/web/portal/portal.go`), `/app` як крок входу.
- Конфіг: `web.portal.self_enroll_until`, `self_enroll_cidrs`; попередження `config.KeySelfEnrollUntil` «Огляд» показує, лише поки вікно відкрите (`warningHolds`). Подія `totp_self_enrolled`, походження 2FA `window`.
- Тести: `TestStage36d_*`, `TestDirectoryPasswordNeverStored_Page`, `TestPortalDirectory_*`, `TestPortalEnrol_Window`, `TestOneScreen_*`, `TestWindow_*`, `TestValidate_SelfEnroll`.
- Далі: 36e — розділ персональних даних у `proxy` (рішення власника 3В) і облік втрати доступу (§27.1, §27.5, §32.3).

## Stage 36c: посилання «підключити 2FA», версія 0.65.0 (2026-12-21)
- Призначення посилання `totp` (`vault.PurposeTOTP`, схема сховища 16, кошик `totp_links`), походження 2FA `user_link` (`vault.OriginUserLink`); консоль приймає лише `link`.
- Ядро: `cmd/aldap/totplinks.go` — створення, скасування, три кроки сторінки; пароль каталогу перевіряє один `UserBind` після правильної пари (`directoryPassword`), відмови рахує `limiter.UserPage`. `accountStore` відкриває сховище і в `proxy`, коли профіль перевіряє код (`cfg.DirectoryCodes`).
- Вебконтейнер: `/connect-app`, `/notice`, `/password`, `/confirm` (`internal/web/portal/applink.go`); виклики `totp-link/check|start|confirm` (`internal/webapi/portaltotp.go`).
- Консоль, API і CLI: картка «Застосунок-автентифікатор» у `vault` і `proxy`, `POST/DELETE /v1/users/{account}/totp-link`, `aldapctl user totp-link|totp-link-revoke`; скидання 2FA і `/v1/users` працюють у `proxy` із профілем, що перевіряє код.
- У `proxy` сторінка користувача поки що обслуговує лише посилання: вхід — у 36d.
- Тести: `TestStage36c_*`, `TestDirectoryPasswordNeverStored_Link`, `TestPortalTOTPLink_*`, `TestAppLink_*`, `TestUsers_TOTPLink`, `TestUserCommands_TOTPLink`, `TestLink_Purpose`.
- Виправлено лічильник bind тестового каталогу (`internal/testdir`): службовий bind на мить виглядав як bind людини.
- Далі: 36d — вхід на сторінку користувача паролем каталогу й кодом на одному екрані (`proxy`), вікно `self_enroll_until` / `self_enroll_cidrs`.

## Stage 36b: код 2FA для паролів каталогу, версія 0.64.0 (2026-12-21)
- `second_factor = "totp"` для `auth = "upstream"` у `vault` і `proxy` зі `[store]`: перевірки конфігурації (`validateDirectoryCode`, `validateDirectoryCodes`), два попередження `aldap check` (застосунок із збереженим паролем; повідомлення про обробку даних).
- Bind: `internal/vdir/code.go` — `lookCode` до каталогу, `useCode` після вдалого bind; `vault.LookTOTP`, `vault.UseTOTP`; причина `totp_replayed`; обмежувач знає рядок лише за хешем коду (`guardHash`), `Outcome.Forget`.
- Консоль у `proxy`: код можна ввімкнути, коли у файлі є клієнт `portal` і профіль із кодом (`mayAskCode`), останній код не вимикається (`codeRefused`); застосунок консолі з кодом дістає копію (`internal/appstore/render.go`).
- Списки людей: `no_totp` (консоль, API, `aldapctl profile users`); підказка `repeated_codes` (`cmd/aldap/directorycodes.go`) на сторінці застосунку й у `aldapctl profile show`.
- Тести: `TestCode_*` (`internal/vdir`), `TestStage36b_*`, `TestDirectoryPasswordNeverStored_Code`, `TestRepeatedCodes`, `TestValidate_DirectoryCode*`.
- Далі: 36c — посилання «підключити 2FA», вікно `self_enroll_until` / `self_enroll_cidrs`, скидання 2FA в `proxy`.

## Stage 36a: роздільник `@`, перевірка стану вебконтейнера, «Ваші входи», версія 0.63.0 (2026-12-21)
- Рішення власника за етапом 36 записано: `SPEC.md` §27.1, §35.1, §35.4, §35.5, §35.7; `docs/DECISIONS.md` 2026-12-21; поділ 36a–36f — у `TASKS.md`.
- `totp.Readings`: рядок із `@` перед кодом має два прочитання; `vdir.localPassword` перебирає їх як одну спробу, відмова коштує хешів обох.
- `vault.Policy.CheckOwn` — правило `separator` для власних паролів і паролів застосунків; наявний пароль із `@` наприкінці приймається раз і позначається «треба змінити» (`vault.RequiredSeparator`, `vaultState.endsWithSeparator`).
- `aldap-web healthcheck` бере ім'я з власного сертифіката (`ownCertificate`), `base_url` не впливає.
- Копія даних: `copySignins` (`cmd/aldap/privacycopy.go`) і `signinsTable` (`internal/privacy/copydoc.go`), записи дня зведено, до 5000 рядків.
- Тести: `TestStage36a_Separator`, `TestStage36a_CopySignins`, `TestLocal_Separator`, `TestHealthcheck_OwnCertificate`, `TestCopy_SignIns`.
- Далі: 36b — `second_factor` для `auth = "upstream"` (`internal/vdir/bind.go`, `internal/config/validate.go`).

## ТЗ після Stage 35 (2026-12-21) — лише документація
- `SPEC.md` §35.7: сторінка користувача `vault` паролем каталогу (`[web.portal] password`); §18.2, §22.2, §31.2 — посилання на неї.
- `SPEC.md` §27.3, §38.5: власна історія входів — у копії даних (закрито OPEN 35e).
- `SPEC.md` §24.1: `aldap-web healthcheck` бере ім'я з власного сертифіката, `base_url` не впливає.
- `SPEC.md` §24.7, §29.7: версія 1.0.0 — злиття в `main` після аудиту Stage 38 і виправлення знахідок; Stage 38 — «Аудит безпеки перед версією 1.0».
- Номери ТЗ «2.0» і «2.1» прибрано; рядок історії на початку `SPEC.md` — за датами.
- `TASKS.md` Stage 36: три нові пункти; `TESTING.md` 393–404.
- Далі: Stage 36.

## Stage 35f: історія входів у консолі й вивантаження, версія 0.62.0 (2026-12-21) — Stage 35 завершено
- Ядро: `signin.Recent` (відбір із буфера), `controller.Signins` (історія або буфер; вивантаження — запис `export`/`signin_history` у журналі кожної людини з копій), картка — 20 найновіших входів і `sign_ins_from`; перегляд картки називає `signin_history`.
- Внутрішній API консолі: `GET /v1/web/admin/sign-ins`, `POST /v1/web/admin/sign-ins/export` (лише `admin`, код 2FA в тілі щоразу, `admin_action` `signin_export`); `GET /v1/web/admin/events` — `after` замість `since`.
- Консоль: розділ «Входи» на картці користувача (зокрема на сторінці власного каталогу), відбори на «Подіях» (людина, адреса, застосунок, результат, дати) з посиланнями з рядка, примітка про буфер, вивантаження CSV (BOM, заголовки мовою консолі, машинні значення, захист від формул).
- Паритет: вивантаження — рівень 1, у CLI — `aldapctl events --json` з тими самими відборами (`docs/parity.md`).
- Макети: розділ «Входи» на картці (`admin-user*`, en/uk).
- Тести: `TestBrowser_ConsoleSigninExport` (Chromium), `TestClient_SigninExport`, `TestRecent_Buffer`, `TestRouteTable_SignIns`, `TestSignins_Selection`, `TestSigninExport_Code`, `TestEvents_SignIns`, `TestEventsExport_CSV`, `TestCSVCell_Formula`, `TestUser_SignIns`, `TestStage35f_CardAndExport`, `TestStage35f_ConsolePages`; `TestWeb_EmergencyLogin_NoStoreNoUpstream` чекає рядків журналу.
- OPEN лишається: чи потрібна історія в копії даних (35e).
- Далі: Stage 36 — 2FA для `proxy` і паролів каталогу у `vault`.

## Stage 35e: історія входів у сховищі, відбори API і CLI, версія 0.61.0 (2026-12-21)
- `internal/signin`: історія з шини подій (успіхи години — один запис із `count`/`last`), відбори `Query`, `Find`, `Prune`, `Forget`; сховище — схема 15, кошик `signin_history`; `store.ForEachRange`, `DeleteBefore`.
- `cmd/aldap/signinhistory.go`: підписка на шину, строк `privacy.signin_history_days` (0 — нічого не пишеться), завдання проходу видалення з `data_deleted{kind=signin_history}`; у `proxy` з `[store]` — окремий щоденний прохід (ключ дозволено лише там); знеособлення прибирає імена; `PrepareSignins` доповнює імена з копій і пише `view`/`signin_history` у журнал.
- API: `GET /v1/events` — `after` (номер), відбори `account`, `address`, `app`, `result`, `since`, `until`, заголовок `ALDAP-Events-Source`; `?since=` стріму відхиляється. CLI: `aldapctl events --after`, ті самі прапорці відбору (`--account` у `events` — ім'я, окремий набір прапорців).
- Консоль: рядок строку історії в «Налаштуваннях» (група `privacy`); реєстр обробки — мета й строк історії; перевірка відповідності показує строк.
- Тести: `TestHistory_*`, `TestForEachRange_Cases`, `TestDeleteBefore_Cases`, `TestEvents_SigninQuery*`, `TestParseEventTime_Cases`, `TestEvents_SigninSelection`, `TestEvents_SelectionUsage`, `TestParseLine_Account`, `TestRegister_*`, `TestStage35e_ProxyStore`, `TestStage35e_ProxyStoreOff`, `TestStage35e_VaultPerson`.
- OPEN: чи потрібна історія в копії даних (`docs/DECISIONS.md`).
- Далі: 35f — розділ «Входи» на картці, відбори на «Подіях» (і `since` внутрішнього виклику консолі → `after`), вивантаження CSV для `admin`, сторінки кажуть, коли є лише буфер.

## Stage 35d: попередження, повернення доступу, консоль, CLI, сторінка користувача, версія 0.60.0 (2026-12-21)
- `internal/inactivity/states.go`: стани `inactive_soon`/`inactive_locked` з датою за обрію (`States`, `LocksOf`); `cmd/aldap/inactivelist.go` — перелік, повернення (`InactivityRestoreAs`, `PortalRestoreAccess`), копія даних.
- API: `GET /v1/inactivity` (право `inactivity:read` з `allow_cidrs`, запис у журналі дій з персональними даними), `POST /v1/users/{account}/restore-access`; 503, поки копії не поточні.
- Консоль: перелік «Неактивність», плитка огляду, фільтр і позначки на «Користувачах», блок на картці, повернення (свіжа 2FA; обліковий запис із роллю — лише адміністратор), ключі в «Налаштуваннях» і на сторінці застосунку (дні).
- Сторінка користувача: банер із датами, повернення застосунку `inactive_restore = "self"` кодом 2FA (`/restore`).
- CLI: `aldapctl inactivity`, `user restore-access`, `settings set` (ключі неактивності), `app set --inactive-*`; паритет у `docs/parity.md`.
- Події `account_inactive_restored`, `app_access_restored` з `by` і `source`; реєстр обробки, повідомлення про дані й копія даних.
- Тести: `TestInactivity_*` (api, webapi, admin, aldapctl), `TestPortal_RestoreAccess`, `TestInactive_Account`, `TestInactive_Restore`, `TestAppEdit_Inactivity`, `TestStage35d_WarningAndRestore`, `TestStage35d_WarningOff`.
- Далі: 35e — історія входів у сховищі, відбори в API і CLI (`--after`).

## Stage 35c: блокування за неактивність у ядрі, версія 0.59.0 (2026-12-21)
- Конфіг: `[vault.policy] inactive_lock_after`, `app_inactive_after`, `inactive_warning`; `profile.<name>.inactive_after`, `inactive_warning`, `inactive_restore` (`internal/config/inactive.go`); лише `vault` і `standalone`; правило застосунку для `mode = "proxy"` потребує `cache.mode = "replica"`.
- `internal/inactivity`: облік (початки відліку, bind щогодини, блокування), прохід `Sweep`, `Restore`, `Forget`; сховище — схема 14, кошик `inactivity`.
- `internal/vdir`: відмова до перевірки пароля без звернення до каталогу (`inactiveCheck`, `localLock`), подія `bind_blocked{account_inactive|app_inactive}`; успішний bind записується (`markBound`).
- `cmd/aldap/inactive.go`: прохід кожні 15 хв, лише коли всі копії поточні; події `account_inactive_locked`, `app_access_inactive`; винятки — службовий обліковий запис підключення, технічні логіни, аварійний адміністратор; сторінка користувача відмовляє заблокованому.
- Тести: `TestTracker_*`, `TestInactive_*`, `TestValidate_Inactive`, `TestStage35c_Off`, `TestStage35c_Locks`.
- Далі: 35d — попередження, повернення доступу, консоль, CLI, сторінка користувача, `GET /v1/inactivity`.

## Stage 35b: адреса в межах застосунку, зняття одного блокування, сторінка користувача, версія 0.58.0 (2026-12-21)
- `internal/ratelimit`: вікно адреси — за адресою й профілем, рахує різні облікові записи (`distinct`); блокування адреси `scope=app` лише в своєму профілі; `UnlockIn`, `UnlockScope`; дефолт `ip.max_failures` — 100, пояснення зміни в `aldap check`.
- Вхід у вебі: лічильник адреси рахує кожне ім'я один раз (імена — в запечатаному значенні запису).
- Зняття одного блокування: `DELETE /v1/locks/{target}/{key}?scope=&profile=`, той самий виклик консолі, кнопка на кожне блокування на картці, `aldapctl unlock --profile|--scope`.
- Сторінка користувача: `GET account` → `locks` (область, застосунок, до коли), рядки в розділі «Доступ до робочих застосунків».
- `testdir.WithLockout` — поріг блокування каталогу; `TestStage35b_DirectoryBeforeLockout` (сценарій 346), `TestStage35b_AddressPerApplication` (347), `TestStage35b_PageShowsLocks` (348).
- Документація: `docs/app-stack.md` (порада §38.2), `docs/security.md`, `docs/api.md`, `docs/web-api.md`, OpenAPI, `docs/aldapctl.md`, `docs/parity.md`, `docs/TRACEABILITY.md` (розділ Stage 35).
- Далі: 35c — блокування за неактивність у ядрі.

## Stage 35a: три лічильники облікового запису, версія 0.57.0 (2026-12-21)
- Конфіг: `ratelimit.account_total.*` (10/10m/15m), `ratelimit.account_directory.*` (4/10m/35m), лише глобальні; попередження ≥ 5 — на `account_directory.max_failures`; пояснення зміни значення `account.max_failures` (`internal/config/lockscope.go`).
- `internal/ratelimit`: області `app`/`all`/`directory`, ключі лічильників з областю й профілем, негативний кеш за профілем, ескалація окремо для кожного лічильника, `Record(Outcome)`, `UserPage`, `PageLocked`, `PageFailed`; `Unlock` знімає всі блокування облікового запису.
- `internal/vdir`: `Guard.Record`, `Guard.DirectoryLocked`; входи перехідного періоду й захоплення пароля рахуються в лічильнику каталогу.
- Сторінка користувача: хибний пароль рахується в ядрі в лічильниках «усього» й «у каталозі»; консоль — ні.
- Події `lock`, `unlock`, `bind_blocked` — `scope`, `profile`; консоль («Блокування», картка) і `aldapctl locks` показують, де діє блокування.
- Тести: `TestScope_*` (`internal/ratelimit/stage35a_test.go`), `TestLockScope_*`, `TestStage35a_LockScope`, переписано `TestAudit14_A5_ProfilesShareCounters` (рішення власника 2026-12-20).
- Далі: 35b — адреса в межах застосунку, зняття блокування в одному застосунку, сторінка користувача.

## ТЗ: довірені браузери, історія входів, порядок етапів 39–49 (2026-12-21)
- Лише документація: `SPEC.md` §39 (довірені браузери), §36.6 (захист сесії сторінки користувача), §36.7 (довірена система), §38.5 (історія входів).
- `TASKS.md`: Stage 35 — історія входів; Stage 37 — захист сесії сторінки користувача, режим «Навчання», довірена система, право; новий Stage 39 — довірені браузери; RADIUS і далі — Stage 40–49.
- `TESTING.md` 354–392; `docs/DECISIONS.md` — рядки 2026-12-21; `CLAUDE.md` — заборона 20.
- Далі: Stage 35 — блокування за неактивність і в межах застосунку, історія входів.

## Stage 34f: сторінки налаштувань з усіма ключами, версія 0.56.0 (2026-12-20)
- Конфіг: `Config.ViewAll` і `Profile.AllSettings` — усі ключі з шаблоном docs/config.md (`pattern`) і позначкою `empty`; `View` і `Settings` без змін (версія конфігурації чернеток, `GET /v1/profiles/{name}`).
- Ядро: «Конфігурація сервісу» на `ViewAll`; сторінка застосунку на `AllSettings`; `GET settings` додає `origins` (`settingOrigins`).
- Веб API: без дозволу ключ рівня 3 на сторінці застосунку — лише `key`, `pattern`, `level3`, `hidden`, однаково для заданого й незаданого.
- Консоль: спільні клітинки ключа (`key-cells`, `keyrows.go`), підказка таблиці в «Конфігурації сервісу», походження під кожним полем «Налаштувань»; макети `admin-app`, `admin-settings-privacy` оновлено.
- Каталоги: 449 підказок `[keyhint]` en/uk за шаблоном ключа.
- Тести: `TestKeyHints_Complete`, `TestView_AllKeys`, `TestProfile_AllSettings`, `TestSettings_Origins`, `TestSettingOrigins`, `TestConfigPage_Hints`, оновлено `TestAppPage_Level3`, `TestStage34b_ServerPermission`.
- Stage 34 завершено. Ключ сесії в IndexedDB на браузерах §20.6 — за баг-трекерами браузерів (DECISIONS, DECIDED 2026-12-20; рядок OPEN закрито); приватні вікна й Safari 16 не перевірено — кроки 14 і 15 ручного чекліста `docs/web.md`.
- Далі: Stage 35 — блокування за неактивність і в межах застосунку.

## Stage 34e: решта дій консолі, версія 0.55.0 (2026-12-20)
- Дії над сервісом (`internal/webapi/service.go`, консоль `internal/web/admin/service.go`): перезавантаження конфігурації, копія сховища зараз (`store.RunNow`, `aldapctl store backup-now`, `POST /v1/store/backup`), повторний запит половини ключа сховища (рівень 3), скасування посилання адміністратора.
- Запис запитів (`internal/webapi/recording.go`, `cmd/aldap/recording.go`, сторінка `/apps/record`): стан, файли за номером, завантаження (свіжий код 2FA), відтворення до 500 пошуків; журнал дій з персональними даними — `export` і `view`.
- Архів діагностики: маскування `aldapctl bundle` винесено в `internal/diag`; ядро збирає ті самі частини (`api.Server.Bundle`), консоль — `/settings/diagnostics`; люди з подій архіву — `export`.
- Тести: `TestStage34e_*`, `TestService_*`, `TestRecord_*`, `TestRecording_*`, `TestDiagnostics_Download`, `TestNoSecretsInOutput_ConsoleBundle`, `TestRedact`.
- Далі: 34f — сторінки налаштувань з усіма ключами розділу, підказки `en` і `uk` (§33.10).

## Stage 34d: критичні зміни, версія 0.54.0 (2026-12-20)
- Запит `change` (`internal/webapi/requests.go`): браузер підписує геш чернетки; ядро зберігає точну різницю (чинне значення з походженням і нове для кожного ключа) і застосовує лише її, один раз; зміна чернетки чи відмова роблять запит `invalid`; відповідь видно сесії 10 хв.
- Ядро (`cmd/aldap/drafts.go`): `PrepareChange`, `ChangeDiff`, `ApplyChange`; критичну чернетку застосовує лише підтверджений запит; сіль чернетки (`cfgstore.Draft.Salt`) для гешу в зведенні.
- Конфіг: список критичних ключів доповнено (що дає застосунок, як людина входить); секрет усередині значення — `***`, `***` як секрет не приймається; значення з назвами ключів файлу.
- CLI: `aldapctl request show` показує різницю, `approve` застосовує чернетку й називає ключі.
- Консоль: «Попросити застосувати на сервері» на сторінці чернетки, код і команда, відповідь сервера.
- Тести: `TestStage34d_*`, `TestChange_*`, `TestDraft_Change*`, `TestRequestCommands_Change`, `TestShownValue`, `TestSecretSet`.
- Далі: 34e — перезавантаження, копія сховища, запис запитів, архів діагностики, «Повторити отримання ключа сховища».

## Stage 34c: чернетки й значення консолі, версія 0.53.0 (2026-12-20)
- Конфіг (`internal/config/consolevalues.go`): класи ключів (запуск, група `console_edit`, рівень 3), критичні й «після перезапуску»; значення консолі — JSON над копією конфігурації (файл → значення консолі → «Налаштування» й застосунки), `console_read_only` вимикає всі.
- Сховище: схема 13, кошик `console_config` (`internal/cfgstore`): чернетка на обліковий запис (до 256 ключів) і значення консолі.
- Ядро (`cmd/aldap/drafts.go`): збереження (рівень 1), перегляд з дозволом, застосування (дозвіл, свіжий код, підпис над гешем), розбіжність і «Залишити значення чернетки», перевірка як `aldap check`, відкат за невдалого перезавантаження; критичні — `409 change_required` до 34d. Подія `config_changed` з різницею без секретів; сповіщення — `origin` і назви ключів.
- IPC: `/v1/drafts...`, `/v1/console/values...`; `aldapctl draft list|show|delete`, `console values|reset`.
- Консоль: «Змінити» на сторінці конфігурації, сторінка ключа з полем за типом і автозбереженням, «Чернетка змін» із застосуванням.
- Критичними позначено також винятки з лімітів, блокування й звітів детектора та `attrs.allow` (`docs/DECISIONS.md`, OPEN).
- Тести: `TestStage34c_*`, `TestDraft_*`, `TestDrafts_*`, `TestDraftCommands`, `TestBrowser_ConsoleDraft`, `TestConsoleKey_*`.
- Далі: 34d — критичні зміни й запит `change`.

## Stage 34b: запити й дозвіл сервера, версія 0.52.0 (2026-12-20)
- Ядро (`internal/webapi/requests.go`): запити `session` у пам'яті, коди з 8 знаків, 10 хв, 3/обліковий запис і 20 разом; дозвіл на сесії до `[web.admin] permit_max` (1 год); кінець із виходом, сесією, адресою, відмовою ключа, `revoke`, перезапуском. Подія `server_request`.
- Рівні: `Route.Level()`, `Route.Permit` → `403 permit_required`; стовпець «Level» у `docs/parity.md` з кодом (`TestParityMatrix`).
- IPC: `/v1/requests...` (`internal/api/requests.go`), `aldapctl request list|show|approve|reject|revoke`.
- Рівень 3: `GET /v1/web/admin/config` (`config.View()` з походженням, секрет — лише «задано»); сторінка застосунку без рядків рівня 3; перевірка застосунку без дозволу — тривога з `by`, з дозволом — приманку позначено.
- Консоль: «Конфігурація сервісу» (`/settings/config`), код запиту на кожній сторінці, лічильник і «Продовжити», підписані форми (`form[data-sign]`).
- Тести: `TestStage34b_ServerPermission`, `TestRequests_*`, `TestPermit_*`, `TestBrowser_ConsolePermitRequest`, `TestRequestCommands`.
- Далі: 34c — чернетки й значення консолі.

## Stage 34a: захист сесії консолі, версія 0.51.0 (2026-12-20)
- Поділ Stage 34 на 34a–34f — `TASKS.md`, `docs/DECISIONS.md` «Splitting Stage 34»; пояснення режимів підтвердження (сценарій 343) перенесено в Stage 37.
- Ядро (`internal/webapi/sessionkey.go`, `session.go`): ключ ECDSA P-256 браузера при вході консолі, прив'язка до адреси (IPv6 — `/64`), виклик і підпис кожні пів `session_proof`, заміна cookie з 30 с для старої, підпис дії (`checkAction`) для 34b–34c; сесія консолі без ключа не діє.
- Подія `web_session_ended` (high, `proof_expired` — low), канали отримують лише high; ключ `[web.admin] session_proof`.
- Консоль: поле `key` форми входу, пояснення без JavaScript, цикл підпису в `aldap.js`; CSP консолі з `connect-src 'self'` (сторінка користувача без змін, рішення власника).
- Драйвер Chromium перенесено в `internal/web/webtest/browser.go`; `make browser` запускає й `TestBrowser_Console*`.
- BLOCKED: Chrome 109, Firefox 115, Safari 16, приватні вікна — ручний чекліст `docs/web.md`, кроки 14–17.
- Далі: 34b — запити й дозвіл сервера, рівні, підпис дії на сторінках, `aldapctl request`.

## ТЗ: доповнення етапів 34, 35, 37, 39 (2026-12-20)
- Лише документація: `SPEC.md` §33.10 (усі ключі з підказками на сторінках налаштувань), §36.5 (режими підтвердження «після», дефолт, і «наперед»), §38 (блокування в межах застосунку), §37.6 (відомості про MikroTik замість перевірки на пристрої); правки §9, §36.1–§36.2, §37.2–§37.4, §37.7.
- `TASKS.md`: Stage 34, 35, 37, 39 доповнено; `TESTING.md` 320, 341 змінено, 342–353 додано; `docs/DECISIONS.md` — рядки 2026-12-20, OPEN «RADIUS method of network equipment» закрито.
- Далі: Stage 34 — консоль уміє все.

## Stage 33b: дії консолі в CLI, версія 0.50.0 (2026-12-19) — Stage 33 завершено
- Маршрути ядра (`internal/api/consoleapps.go`): `POST /v1/profiles`, `PATCH`/`DELETE /v1/profiles/{name}`, `POST .../password`, `GET .../toml` (право `admin`); `POST`/`DELETE /v1/admins/{account}/link` — лише IPC-сокет.
- `PATCH` бере лише передані поля, ядро зливає їх зі збереженими під замком конфігурації (`PatchApp`); перевірки й дозволи файлу ті самі, що в консолі.
- `aldapctl app add|set|password|delete|export`, `admin link|link-revoke` (з `--url` — помилка використання), `licenses [--text]`.
- Пакет `internal/licenses`: тексти й переліки для `aldap-web` і `aldapctl` (linux, windows) з `NOTICE`; тести звіряють тексти з джерелами, переліки — з `go list -deps`, ідентифікатори — з `THIRD_PARTY_LICENSES.md`. Сторінка «Ліцензії» читає той самий перелік.
- Тести: `TestStage33_*` (`cmd/aldap`), `TestConsoleApps_*`, `TestAdminLinks_IPCOnly`, `TestAppCommands`, `TestAdminLinkCommands`, `TestLicensesCommand`, `TestLicenses_*`.
- `docs/parity.md`: нові команди; «Відкликати посилання» в консолі — прогалина до Stage 34.
- Виправлено тест `TestStage30e_Standalone`: «перший рік» брався з дати створення облікового запису, і з 2026-12-20 (годинник тесту переходить через Новий рік до першого запису журналу) тест падав і на `develop`. `TestWebBinary_NoCorePackages` знає пакет `internal/licenses` (лише тексти).
- `make privacy`: перевірка пошти пропускає лише тексти ліцензій `internal/licenses/texts/*.txt` (рішення власника 2026-12-20, `TestCheckPrivacy_LicenseTexts`); `MPL-2.0` прибрано з `ALLOWED_LICENSES`.
- Далі: Stage 34 — консоль уміє все: дозвіл сервера, чернетки, захист сесії.

## Stage 33a: TUI прибрано, версія 0.49.0 (2026-12-19)
- Вилучено TUI: шість файлів `cmd/aldapctl/tui*.go`, команду `tui`, хуки `runTUI`; `aldapctl` без команди друкує довідку (код 0), `aldapctl tui` — невідома команда (код 2).
- Поле пароля `admin init` — `golang.org/x/term`: raw-режим і `Terminal.ReadPassword`, ні тексту, ні маски; Ctrl+C / Ctrl+D — код 3; стан термінала відновлюється на кожному виході. Тест на справжньому псевдотерміналі (`secret_linux_test.go`, лише стандартна бібліотека); тест ловить відлуння, якщо raw-режим прибрати.
- `go.mod` без `charmbracelet` і ~20 непрямих модулів (`TestNoTUIModules`); `THIRD_PARTY_LICENSES.md`: рядки bbolt, yaml, protobuf, qr і go-ldap узято з попередньої версії — їхні хости в сесії заблоковані.
- `docs/parity.md` без стовпця TUI; `TestParityMatrix` звіряє API, консоль і CLI. `ratelimit.SourceTUI` і значення `tui` у схемі подій прибрано (його ніхто не надсилав).
- Документація: `aldapctl.md`, `standalone.md`, `vault.md`, `podman.md`, `api.md`, `windows.md`, `limitations.md`, `events.md`, OpenAPI, `TRACEABILITY.md`; `security.md` — «Who has access to the server»; рядок у `THREAT_MODEL.md`.
- Рішення власника щодо 33b записано в `DECISIONS.md`: токен `admin` для `app`, код посилання для `/connect`, прогалина «Revoke the link» у консолі — Stage 34, `licenses` — два переліки.
- Далі: 33b — дії консолі в CLI (`app`, `admin link|link-revoke`, `licenses`) і маршрути API.

## ТЗ: етапи 36, 37 і 39 (2026-12-19)
- Лише документація: `SPEC.md` §35 (2FA для паролів каталогу, сторінка користувача в `proxy`), §36 (підтвердження входу), §37 (RADIUS); правки §1, §19.3, §26.5, §28.2, §29.8.
- `TASKS.md`: пункти й критерії приймання Stage 36, 37, 39, 40; аудит Stage 38 доповнено. ТЗ ще не записано лише для Stage 45–48.
- `TESTING.md` 297–341; `docs/DECISIONS.md` — рядки 2026-12-19; `CLAUDE.md` — заборони 6 і 19.
- Далі: Stage 33 — прибрати TUI; CLI отримує дії консолі.

## ТЗ: етапи 33–35 і новий порядок етапів 33–48 (2026-12-19)
- Лише документація: `SPEC.md` §33 (без TUI; CLI отримує дії консолі; консоль уміє все з дозволом сервера, чернетки, захист сесії) і §34 (блокування за неактивність); правки §1, §2, §8, §20, §24.7, §29.9, §32.11.
- `TASKS.md`: Stage 33 — прибрати TUI; 34 — консоль із дозволом сервера; 35 — блокування за неактивність; 36 — 2FA для `proxy` (був 34); 37 — підтвердження входу (був 35); 38 — аудит версії 2.1 (був 33); 39–48 — колишні 38–47. Етап «TUI наздоганяє консоль» скасовано.
- `TESTING.md` 259–296; `docs/DECISIONS.md` — рядки 2026-12-19; `CLAUDE.md` — заборони 17 і 18.
- ТЗ етапів 36, 37 і 39 ще не записано.
- Далі: Stage 33 — прибрати TUI; CLI отримує дії консолі.

## Stage 32f: посилання на «Зміну пароля» з іменем після `#`, версія 0.48.0 (2026-12-19) — Stage 32 завершено
- `/password` без сесії веде на `/sign-in?next=password`; вхід і код 2FA несуть `next` (лише значення `password`), після них — «Зміна пароля».
- Скрипт бере лише ключ `login` (до 256 байтів, без керівних символів), пише його у поле входу як значення, переводить фокус на пароль і прибирає частину після `#`; сторінка посилання для пароля імені не бере.
- Тест у Chromium (`make browser`, тег `browser`): протокол DevTools через канал без бібліотеки; не крок `make ci`.
- Документація: формат посилання, абзац «Не рекомендовано» про проксі з розшифруванням (§31.11), точна вимога NIST SP 800-63B-4 (розділ 3.1.1.2).
- 32e: виправлено гонку фонового циклу `breached_passwords_found` із підміною `vaultClock` у тестах.
- Посилання `aldap-passwd` (`/#login=`) — у Stage 40.
- Далі: Stage 33 — аудит безпеки версії 2.1.

## Stage 32e: «треба змінити» і звірка зі списком зламаних після входу, версія 0.47.0 (2026-12-19)
- `internal/vault/required.go`: позначки «у списку зламаних» і «треба змінити» (`admin`, `breached`) у записі кожного пароля; зміна пароля знімає обидві; `MarkBreached`, `RequireChange`, `FlagsOf`.
- Bind із паролем «треба змінити» відхиляється (`must_change`) без блокування акаунта; портал і консоль — лише зміна пароля, сесія каже причину (`cause`).
- `cmd/aldap/signin.go`: звірка після вдалого входу (bind — у фоні, портал — до коду, консоль — після коду), `breached_on_sign_in` (`warn`/`must_change`/`off`), лічильник `breached_passwords_found` (перший одразу, решта години наприкінці).
- «Вимагати зміну» в API, вебі, консолі й CLI; перелік строків: `passwords:read` з `allow_cidrs`, ідентифікатор, стан `must_change`, позначка «зламаний» лише для консолі, записи `export`/`password_age` у журнал дій з ПД; токен — отримувач у повідомленні й реєстрі.
- Події з іменем людини в `events` каналу — помилка `aldap check`; схема подій забороняє акаунт у `breached_passwords_found`.
- Далі: 32f — посилання `/password#login=`, тест у Chromium, документація §31.10, §31.11.

## Stage 32d: строк дії паролів, версія 0.46.0 (2026-12-19)
- Ключі `max_age`, `console_max_age`, `expire_warning`, `profile.<name>.app_password_max_age`; дефолт — без строку; попередження NIST у `aldap check` і налаштуваннях консолі.
- `internal/vault/age.go`: записи `age/` (межа й час увімкнення чи скорочення), `Expires` не дає пароля простроченим раніше за `expire_warning` від зміни; `SetTimes` без хешів. `cmd/aldap/age.go`: межі в силі (файл і значення консолі), перевірка bind, перелік, атрибути `shadow*`.
- Bind: `password_expired` без блокування акаунта; портал і консоль після строку — лише зміна пароля (крок `set_password` у вебсесії).
- Перелік «Строк дії паролів» і плитка в консолі, банер і дати на сторінці паролів, `aldapctl passwords expiry`, `GET /v1/passwords/expiry` (поки scope `admin`), налаштування в групі `policy` і на сторінці застосунку.
- Нестабільний `TestAudit25e_Panel2FAReconnect_EndsSessions` (32c): помічник панелі чекає самого переліку адміністраторів.
- Далі: 32e — «треба змінити», звірка зі списком зламаних після входу, `breached_passwords_found`, scope `passwords:read` з журналом дій з персональними даними.

## Stage 32c: списки зламаних паролів за посиланням, версія 0.45.0 (2026-12-18)
- Пакети `internal/netguard` (внутрішня мережа, перевірка адреси під час зʼєднання й через `HTTPS_PROXY`) і `internal/breached` (завантаження HTTPS, переспрямування, межі, копії в теці `breached` сховища, розклад, умовний запит); поріг покриття обох — 85 %.
- Ключі `breached_urls`, `breached_refresh`, `breached_max_entries`, `breached_ca_file`, `breached_allow_private`; посилань без `breached_file` досить для `vault` і `standalone`; попередження `aldap check` про застарілий список.
- Ядро обʼєднує файл і копії (`vault.MergeBreached`) у межах 256 МіБ; події `breached_list_updated`, `breached_list_failed` (типова подія каналу, SPEC §23.4 доповнено); API `GET /v1/breached`, `POST /v1/breached/update`.
- Консоль (група `policy`, таблиця стану, «Завантажити зараз», банер «Огляду»), API вебу, CLI `aldapctl breached status|update` і ключі `settings set`; TUI — у Stage 36.
- Посилання показується лише як `https://<host>/…`; рядок у такому вигляді зберігає посилання на тому самому місці, деінде відхиляється.
- Далі: 32d — строк дії паролів (§31.9 без «треба змінити»).

## Stage 32b: керування паролями застосунків, версія 0.44.0 (2026-12-18)
- Сторінка користувача: розділ «Паролі застосунків» в «Обліковому записі», сторінки створення (показ один раз із копіюванням), власного пароля (політика, правило `main_password`) і відкликання; підтвердження паролем і кодом 2FA за лімітами входу; виклики `POST /v1/web/portal/app-passwords/{generate,set,revoke}`.
- Консоль: розділ у картці акаунта (і в картці каталогу в `standalone`), відкликання одного чи всіх із підтвердженням і свіжим кодом; ролі `operator`, `admin` (SPEC §21.1 доповнено).
- API ядра, CLI (`user app-passwords`, `user app-password-revoke … <profile>|--all`), TUI (`enter`, `a`); `docs/parity.md`.
- Скидання основного пароля посиланням адміністратора відкликає паролі застосунків у момент використання посилання (`vault.RedeemLink`).
- Макети `portal-account-apps`, `portal-app-password-{new,shown,own,revoke}`, `admin-user-app-passwords` (en, uk) з тестами збігу.
- Далі: 32c — списки зламаних паролів за посиланням (§31.8).

## Stage 32a: окремі паролі застосунків — ядро, версія 0.43.0 (2026-12-18)
- Сховище: кошик `app_passwords` (схема 12), запис під ключем акаунта з паролями за профілями (хеш argon2id, історія, дата, вид, останній вхід не частіше разу на годину); видаляється разом із секретами акаунта; вартість хешів читається для заглушки.
- `internal/vault/app.go`: генерація (24 знаки, `crypto/rand`), власний пароль за політикою, історією профілю й без збігу з основним, перевірки `CheckApp` і `CheckMainOrApp` (завжди два обчислення), відкликання одного чи всіх, перелік без хешів.
- Профіль: `password`, `app_password`; помилки `aldap check`. Bind: `per_profile` (`no_app_password`), `main_or_per_profile`; кожна відмова в такому профілі — дві заглушки (знахідка під час роботи: інакше час відповіді показував, чи є в акаунта пароль); `data.password` у `bind_ok`/`bind_fail`; зміна пароля через LDAP у `per_profile` — `op_denied`.
- Копія даних, повідомлення про обробку й реєстр називають паролі застосунків; події `app_password_set`, `app_password_revoked`; `TestNoSecretsInOutput_AppPasswords`.
- Нестабільний `TestStage6_IPLockAndLockdown` чекає другої події `lockdown`, а не читає журнал один раз.
- Далі: 32b — керування (API, сторінка користувача, консоль, CLI, TUI, відкликання під час скидання пароля). До 32b задати окремий пароль може лише ядро (тести); профіль `per_profile` без 32b людям непридатний.

## Злиття `main` 0.19.3 у `develop`, версія 0.42.2 (2026-12-18)
- `main` 0.19.3 злито в `develop` (єдиний дозволений merge-коміт): сповіщення без персональних даних.
- Шляхи лише `develop`: у `scrub` додано ключі подій власного каталогу, персональних даних, резервних копій і `upstream_service_bind_suspended` — лише тип, кількості, дати й коди; акаунт, DN і ім'я адміністратора (`by`) не надсилаються.
- Редактор повідомлення про обробку й реєстр більше не називають канали сповіщень (вони не одержувачі персональних даних): поле `channels` прибрано з `GET /v1/privacy/notice`, рядок — із реєстру, каталогів перекладів і макета; сторінка відповідності один раз просить нове вивантаження реєстру.
- `SPEC.md` §27.2, §27.7; `docs/notify.md`, `docs/privacy.md`, `docs/api.md`, `docs/openapi.yaml`.
- Далі: Stage 32 частинами 32a–32f.

## ТЗ: доповнення етапу 32 (2026-12-18)
- `SPEC.md` §31.8–§31.11: список зламаних паролів за посиланням; строк дії паролів (дефолт — вимкнено, окремо для кожного виду), «треба змінити», API для зовнішньої системи сповіщень; посилання на зміну пароля з іменем після `#`; застереження про сторонні проксі, що розшифровують трафік. Правки §18.4, §22.1, §29.4, §30.3.
- `TASKS.md` Stage 32 і Stage 40, `TESTING.md` 245–256, `docs/DECISIONS.md` (REJECTED «Cloudflare in front of the user page» і чотири рядки DECIDED).
- Коду немає. Далі: Stage 32 — за командою власника.

## Злиття `main` 0.19.2 у `develop`, версія 0.42.1 (2026-12-18)
- `main` 0.19.2 злито в `develop` (єдиний дозволений merge-коміт): вирівняний час хибного пароля, перечитування вартості збережених хешів.
- Шляхи лише `develop`: хибний пароль консолі чекає так само; хибний пароль до імпортованого хешу чекає решту часу заглушки замість ще одного обчислення (змінює рядок «Imported hashes in the store» Stage 28a).
- Вартість заглушки враховує паролі консолі й імпортовані `{ARGON2}`; запис і видалення пароля консолі та видалення секретів людини позначають вартість для перечитування.
- Лишилося: перенесений `{CRYPT}`, повільніший за заглушку, відповідає пізніше за невідоме ім'я (`docs/limitations.md`).
- Тести: `TestEqualize_ConsolePassword_RaisedCosts`, `TestLearnCosts_ConsoleHashes`, `TestLearnCosts_ImportedArgon2`, `TestEqualize_Imported_WaitsNotComputes`, `TestLearnCosts_AfterErase`; кожен падає без своєї правки.
- Далі: Stage 32 — лише за командою власника.

## Виправлення `main`, версія 0.19.3 (2026-12-18)
- Аудит сповіщень `[notify]` на персональні дані (`docs/AUDIT.md`, «Сповіщення: персональні дані»): 8 знахідок, з них 5 Medium; усі виправлено.
- `internal/notify/privacy.go` `scrub`: перед кожним шаблоном (вбудованим, `template_dir`, `subject_template`, `body_template`) і тілом вебхука за замовчуванням запис без імені акаунта, хешу, адреси й порту клієнта, ідентифікатора з'єднання; `data` — лише дозволені ключі типу події; адреси атаки — кількість.
- Шаблони `lock`, `unlock`, `honeytoken`, `cert_expiring`, `attack_*`, `digest`, `default` без персональних даних; поля для старих шаблонів лишилися порожніми.
- ТЗ: §3.4 (правило), §27 (канали — не одержувачі персональних даних), `TESTING.md` 257, `docs/notify.md`, `THREAT_MODEL.md`, `TRACEABILITY.md` P-14a, `DECISIONS.md`.
- Тести A2 (екранування) перевіряють те саме через назву профілю й додатково — що ім'я акаунта не надіслано; новий `TestNotify_NoPersonalData` падає без `scrub`.
- Далі: злиття `main` у `develop` (події лише `develop`), потім Stage 32.

## Виправлення `main`, версія 0.19.2 (2026-12-18)
- `vault.Check`: хибний пароль до хешу, дешевшого за заглушку (після підвищення вартості — ще не перерахованого), відповідається не раніше за заглушку; ядро чекає середній час заглушки, нічого більше не обчислює (`equalize`).
- Збережені хеші перечитуються після запису хешу не частіше разу на хвилину (`learnCosts`): заглушка знижується без перезавантаження; середній час заглушки скидається, коли змінюється її вартість.
- Тести часу (`TestAudit25e_LoweredCosts_PlaceholderNotFaster`, `TestDummy_CostsLikeVerify`) міряють обидві сторони почергово, межі ті самі; нові тести `TestEqualize_*`, `TestLearnCosts_AfterRecompute`, `TestPlaceholder_AverageForgottenOnChange`.
- `SPEC.md` §18.1, `docs/vault.md` «Hash», `docs/limitations.md`, `docs/AUDIT.md` E-7, `TRACEABILITY.md` 18.1-3, `DECISIONS.md` 2026-12-18.
- `.gitleaks.toml`: два винятки `develop` (вигадані ключ 2FA і технічний пароль макетів 31d, 31g) без змін — скан `main` читає й коміти `develop`, нічний CI `main` з 2026-12-15 був червоний.
- Далі: злиття `main` у `develop` (0.42.1).

## Stage 31g — дозволи консолі, застосунки консолі, технічний пароль, версія 0.42.0 (2026-12-18)
- §32.11: `[web.admin] console_apps`, `console_edit` (групи `portal`, `policy`, `generator`, `link`, `privacy`), `console_read_only`, `console_listen`, `profile.<name>.console`; без дозволу консоль лише показує, зміна — `403 not_allowed` з назвою ключа.
- Збережені раніше значення без дозволу лишаються в сховищі й не діють; закріплене сповіщення на кожній сторінці консолі називає ключ і значення, адміністратор закриває його (`notice_close`).
- Застосунки консолі: `internal/appstore`, схема 11; перевірка разом із файлом як `aldap check`, відновлення записів після невдалого перезавантаження; технічний пароль 36 символів показано раз, у сховищі лише хеш; перевипуск; експорт у TOML.
- Значення консолі над застосунком файлу (назва, група, 2FA); перехідний період — лише з `console = "edit"`; `aldapctl app transition`.
- Сторінки консолі: «Новий застосунок», «Зміни застосунку», сторінка пароля, картка консолі на сторінці застосунку, «Лише перегляд» і «Збережено тут» у налаштуваннях; макети 31g скопійовано в `docs/ui/mockups/{en,uk}/`.
- Документація: OpenAPI, `docs/web-api.md` «Permissions of the console», `docs/web.md`, `docs/api.md`, `docs/aldapctl.md`, `docs/events.md`, `docs/parity.md` (винятки консолі з причинами).
- Stage 31 завершено. Далі: Stage 32 — окремі паролі для застосунків, лише за командою власника.

## Stage 31f — застосунки й люди, технічні логіни, `user_fields`, дата народження, версія 0.41.0 (2026-12-18)
- §32.9: `profile.<name>.title`; сторінка застосунку з походженням кожного ключа (`file`, `environment`, `default`, `console`), вибіркою, правилами полів, технічним логіном, людьми копії й перевіркою пошуку (`admin`, `app_test`); вкладка «Технічні логіни» (облік у пам'яті з початку роботи служби).
- API `GET /v1/profiles/{name}`, `/v1/profiles/{name}/users`, `/v1/apps/logins`; вебAPI `GET apps/{profile}`, `GET logins`, `POST apps/{profile}/test`; CLI `profile show`, `profile users`, `app logins`.
- «Користувачі» й картка: застосунки й те, як людину включено; §32.10 `[web.admin] user_fields` (до 16, без атрибутів паролів, попередження `aldap check`).
- §25.3: `dateOfBirth` у `standalone` (форма, картка, LDAP `YYYYMMDD`, імпорт, копія даних); власне поле з такою назвою зупиняє старт до `aldapctl dir field adopt dateOfBirth`.
- `docs/parity.md` без прогалин консолі; лишилась прогалина CLI — перехідний період застосунку (31g).
- Далі: 31g (§32.11) — без зупинки, за командою власника 2026-12-18 (виконано, див. вище).

## Stage 31e — вимкнені акаунти й сліди діяльності, «Огляд», дії консолі, версія 0.40.0 (2026-12-15)
- §32.3: копії `vault` і вибірка адміністраторів без вимкнених і завершених акаунтів (`include_disabled`), позначка діяльності (схема 10), сліди діяльності; акаунт без слідів іде зі сховища тією ж синхронізацією, зі слідами — запис утраченого доступу з перевіркою в каталозі.
- «Адміністратори»: таблиця на роль, останній вхід, «Втратили доступ»; `GET /v1/admins/lost`, `aldapctl admins lost`.
- §32.4 на сторінках: «Огляд» із причиною стану серверів, копіями, обміном ключами TLS і попередженням про відмову; «Перевірити зараз» (`/v1/upstreams/{name}/check`, `aldapctl upstreams check`); вхід консолі й сторінки користувача — `503 service_refused`.
- П'ять дій консолі (ручне блокування, режим захисту, підозрілі, повторне навчання, «Синхронізувати зараз») і `aldapctl dir capture`; `docs/parity.md` без прогалин 31e.
- `docs/openapi.yaml` знову розбирається; `TestOpenAPI_NoDuplicateKeys`.
- Залишок етапу: 31f (застосунки й люди, технічні логіни, перевірка профілю в консолі, `user_fields`, `dateOfBirth`), 31g (§32.11).
- Далі: 31f — лише за командою власника.

## Stage 31d — один 2FA, пароль консолі, сторінки до входу, шапка сторінки користувача, версія 0.39.0 (2026-12-15)
- Один запис 2FA на акаунт із походженням `link`/`self`; перенесення старого 2FA консолі під час розблокування (`totp_merged`, банер на сторінці користувача); крок коду — один на консоль, сторінку й застосунки.
- Пароль консолі (`vault`, `standalone`): посилання консолі (`console_links`, схема 9) задає пароль і за потреби підключає застосунок; сторінка «Ваш вхід у консоль»; видалення пароля й посилання після втрати ролі (`console_password_removed`).
- Акаунти з роллю на сторінці користувача: лише з кодом застосунку за посиланням (`totp_required`), без власного підключення; адміністратор без застосунків `auth = "local"` (§32.5).
- Сторінки консолі: вхід з підказкою за рішенням власника, `/connect`, `/account`, «Адміністратори», блок «Вхід у консоль» на картці; сторінки до входу без назви режиму. Шапка сторінки користувача з підписом за режимом і `[web.portal] subtitle`; ліцензій на сторінці користувача немає.
- `GET /v1/admins`, `aldapctl admins`; OpenAPI, `docs/web-api.md`, `docs/web.md`, `docs/vault.md`, `docs/events.md`, SPEC §21.2 і §32.6.
- Рішення власника: макети на погодження не показуються (заборона 16 змінена); прогалини консолі — усі шість у 31e; підказка пароля входу — як у макеті.
- Залишок етапу: 31e (вимкнені й сліди діяльності, таблиці «Адміністраторів» за ролями, шість дій консолі, «Огляд», застосунки й люди, `user_fields`), 31f (дозволи консолі, підпис шапки з консолі).
- Далі: 31e — лише за командою власника.

## Stage 31c — відмова каталогу службовому обліковому запису, узгодженість клієнтів, версія 0.38.0 (2026-12-15)
- Ядро (§32.4): причина недоступності сервера (клас, код LDAP і AD) у статусі, подіях, сповіщенні, метриці, `aldapctl`, TUI і `aldap check`; відмова bind службового облікового запису зупиняє вхід усім, `on_service_refusal = "use_copy"` у `[directory]` чи профілі — вхід за копією у `vault`.
- Обмін ключами TLS: жодного `CurvePreferences`, метрики груп обміну ключами; `gidNumber` `posixGroup` з групи власного каталогу; `disabled_filter` для `kind = "generic"`; резервні копії сховища за розкладом; тека сокета під Podman і перевірка Podman у CI.
- `docs/parity.md` і `TestParityMatrix`; нове: `aldapctl settings|settings set` (`/v1/settings`), `aldapctl user link-revoke` і клавіша TUI `L`; тест `config set` у теці лише для читання (193).
- Прогалини, що лишились: у CLI адміністратори — 31d, перехідний період — 31f, кінець збереження паролів — 31e; у консолі шість дій лише CLI — рішення власника (OPEN у `docs/DECISIONS.md`).
- Залишок на сторінках («Огляд», «Перевірити зараз», «тимчасово недоступно») — 31e.
- Далі: 31d — лише за командою власника, після погодження макетів 31b.

## Stage 31b — макети етапу 31, «консоль адміністратора» в документах (2026-12-15)
- Макети нових і змінених сторінок етапу 31: 30 сторінок англійською й українською в `docs/ui/mockups/stage-31/` (перелік і частина, що їх будує, — `docs/ui/README.md`); показано власникові.
- Частина, що будує сторінку, переносить її макет у `docs/ui/mockups/{en,uk}/` замість старого; до того тести порівнюють сторінки зі старими макетами.
- В українських текстах ТЗ і документації «панель» → «консоль» (§32.8); каталоги перекладів і наявні українські макети — у 31d разом із тестом.
- Рішення сесії щодо сторінок і відкрите питання про підказку пароля входу в консоль у `vault` — `docs/DECISIONS.md` (2026-12-15).
- Коду немає, версія не змінюється.
- Далі: 31c (без змін сторінок) — за командою власника; 31d–31f — після погодження макетів.

## Stage 31a — оновлення залежностей, рішення за планом етапу, версія 0.37.1 (2026-12-15)
- Stage 31 поділено на 31a–31f (`TASKS.md`, `docs/DECISIONS.md`); кожну наступну частину сесія починає лише за командою власника.
- `golang.org/x/crypto` 0.61.0 (з ним `x/sys` 0.51.0, `x/text` 0.45.0), `actions/setup-go` v7.1.0, `docker/login-action` v4.8.0; Dependabot — `target-branch: develop` (діє лише з `main`, OPEN для власника).
- Рішення власника записано в ТЗ: відмова каталогу службовому обліковому запису — ніхто не входить, за копією лише з `on_service_refusal = "use_copy"` (§32.4, §17.2, §29.4); тека сокета без відкриття на запис усім і Podman у CI на кожному PR (§24.2); `dateOfBirth` під час оновлення (§25.3); `TESTING.md` 213, 243–244.
- Далі: 31b (макети) — за командою власника.

## ТЗ: рішення 76–77 (2026-12-15)
- «Other unrecognized upstream bind errors» — варіант (a): клієнту `invalidCredentials`, справжній результат LDAP — у журналі (WARN `upstream bind error`).
- PR Dependabot #61–#63 у `main` закрито; оновлення залежностей — першим PR Stage 31, Dependabot — у `develop`.
- Далі: Stage 31.

## Stage 30f — реєстр, інциденти з даними, «Відповідність», версія 0.37.0 (2026-12-15)
- `internal/privacy`: журнал інцидентів (`breach/` у сховищі розділу, без зміни схеми), відлік 72 годин, нагадування `breach_reminder` один раз за 24 години, зміна й закриття одним записом, строк зберігання `breach_log_days`.
- Реєстр обробки в Markdown з налаштувань і переліку адміністраторів (зокрема аварійного); кожне вивантаження записується з відбитком, незалежним від мови.
- «Відповідність»: вісім пунктів зі станом, прогалиною й посиланням на місце виправлення; позначка резервної копії.
- Консоль: вкладки «Інциденти з даними» і «Відповідність», сторінки інциденту, нового й закритого інциденту; реєстр — з кодом 2FA.
- API `/v1/privacy/breaches|register|compliance`; `aldapctl privacy breaches|breach|register|compliance`; `docs/privacy.md`.
- Нові макети `admin-privacy-breach-new` і `admin-privacy-breach-closed` (похідні від погодженого) — показати власникові.
- Stage 30 завершено. Далі: Stage 31 — узгодження консолі й CLI (`docs/parity.md`).

## Stage 30e — строки й заплановане видалення, версія 0.36.0 (2026-12-15)
- `internal/privacy/planned.go`: відлік утрати доступу (`planned_deletion`, схема 8), щоденний прохід о 03:00 — секрети після `grace_days`, знеособлення після `anonymise_after_days`, утримання понад `mass_guard`, «Відкласти», строки зберігання журналу, закритих запитів та історії каталогу.
- Втрата доступу, знайдена після повної перевірки, відлічується не раніше від неї; у `vault` рішення лише за копіями всіх профілів, синхронізованими не раніше доби тому.
- `standalone`: остаточне видалення позначених записів і груп, надгробки (`entryUUID`, рік, зайняті номери), автори історії — `entryUUID`.
- Після кожного видалення файли сховища переписуються (`store.Compact`).
- Консоль: «Заплановане видалення» і «Утримане видалення» (код 2FA); API `/v1/privacy/planned`; `aldapctl privacy planned|postpone|confirm`.
- Новий макет `admin-privacy-planned-held` — показати власникові.
- Далі: 30f — реєстр обробки, інциденти з даними, «Відповідність», `docs/privacy.md`.

## Stage 30d — копія даних, версія 0.35.0 (2026-12-15)
- `internal/privacy`: копія формується в ядрі з каталогів розділу, закриває запит як виконаний і зберігається зашифрованою в `vault.db` (`data_copies`, схема 7) на `copy_available_days`; прострочені видаляються щогодини (`data_deleted`).
- Консоль (`admin`): на сторінці запиту копії — мова, код 2FA, «Сформувати копію» і відмова; копію письмового запиту завантажує адміністратор щоразу з кодом 2FA і записом у журналі.
- Сторінка користувача: готова копія завантажується один раз із паролем і кодом 2FA; далі — «завантажено» або «строк минув».
- API `POST/GET /v1/privacy/requests/{id}/copy`; `aldapctl privacy request copy|download`; події `data_copy_prepared`, `data_copy_downloaded`, `data_deleted`.
- Новий макет `admin-privacy-request-copy-ready` (стан, якого не було на макетах) — показати власникові.
- Ущільнення сховища після видалень — у 30e.
- Далі: 30e — строки зберігання, заплановане й остаточне видалення, знеособлення.

## Stage 30c — журнал дій з персональними даними і запити, версія 0.34.0 (2026-12-15)
- Журнал дій з персональними даними в `vault.db` (`privacy_log`, схема 6) з будь-яким `[store]`; у `proxy` — лише перегляди картки; у `standalone` історія каталогу читається в журнал без дій самої людини.
- Запити (`data_requests`): чотири типи, строки за законом, нагадування щогодини, письмовий запит, закриття з відповіддю; дія під час відкритого запиту називає його.
- Консоль: вкладка «Запити», сторінка запиту, письмовий запит, журнал на картці (лише `admin`); сторінка користувача: «Запити щодо даних», банер відповіді, «Зміни ваших даних», подання й перегляд запиту.
- API `/v1/privacy/requests`, `/v1/privacy/log`; `aldapctl privacy requests|request|request add|request close|log`.
- Запит копії поки лише відхиляється — «Сформувати копію» прийде в 30d.
- Далі: 30d — копія даних за запитом.

## Stage 30b — повідомлення про обробку даних, версія 0.33.0 (2026-12-15)
- `internal/privacy`: повідомлення з версіями, автоматичні розділи з налаштувань, текст адміністратора двома мовами, ознайомлення (розділи `privacy`, `notice_acks` у `vault.db`, схема 5).
- Ознайомлення — обов'язковий крок після коду 2FA і перед обов'язковим паролем, у сценарії посилання — перед новим паролем; `/notice` без входу, посилання в нижньому рядку.
- Консоль (`admin`): «Персональні дані» → «Повідомлення» і попередній перегляд; публікація й вивантаження CSV — з кодом 2FA; розділ «Персональні дані» на сторінці налаштувань.
- API `/v1/privacy/*`, `aldapctl privacy …` (ті самі дії, що в консолі); `[privacy]` діє у `vault` і `standalone`.
- Без назви володільця повідомлення не публікується (`controller_required`).
- Сторінка попереднього перегляду — новий макет, складений з наявних; показати власникові.
- Далі: 30c — журнал дій з персональними даними, блоки сторінки облікового запису, запити.

## Stage 30a — персональні дані: рішення, ТЗ, макети, без коду (2026-12-14)
- Етап 30 поділено на 30a–30f (`TASKS.md`, `docs/DECISIONS.md`). Обсяг — мінімум, якого вимагають Закон № 2297-VI, Типовий порядок (наказ № 1/02-14) і GDPR там, де він вимагає більшого.
- Норми України звірено з офіційними текстами (`docs/legal.md`); OPEN «Articles of the personal data law» закрито; статті GDPR — ⁉️ (EUR-Lex не читається із сесії).
- SPEC §27 переписано: повідомлення — обов'язковий крок, підстава — законний інтерес; без екрана «Мої дані» й історії входів; копія — один файл HTML; строки запитів за законом; журнал дій з персональними даними (п. 3.11 Типового порядку) замість журналу доступу; «Зміни ваших даних» (§27.11); остаточне видалення з `bbolt.Compact`.
- Ключі `[privacy]`: прибрано `signin_history_days`, `access_log_days`, `request_consider_days`, `request_due_days`; додано `change_notice_days`.
- Макети: 21 сторінка англійською й українською (`docs/ui/README.md`); пункт меню «Персональні дані» з розділами — новий шаблон; макети показуються власникові до коду.
- Узгоджено з правками етапу 31: «консоль адміністратора» (§32.8), шапка й нижній рядок сторінки користувача (§32.7), окремі паролі в копії (§31.7), «журнал дій з персональними даними» в §32.3 і §32.10, група дозволу `privacy` для налаштувань персональних даних (§32.11); сценарії Stage 30 — 234–242.
- Далі: 30b після погодження макетів власником.

## ТЗ: правки етапу 31 і порядок етапів 34–47 (2026-12-15)
- Stage 31 доповнено правками після розгортання `vault` 0.19 (`SPEC.md` §32, `TESTING.md` 221–233); застосунки в консолі (§32.11) — окремим PR.
- Порядок: 34 — 2FA для паролів каталогу, 35 — підтвердження входу, 36 — TUI, 37 — аудит 34–36, 38–39 — RADIUS і аудит, 40–41 — `aldap-passwd` і аудит, 42–43 — `aldap-keyholder` і аудит, 44–45 — SSO і аудит, 46–47 — перевірка входу для зворотного проксі. Етапи 34, 35, 38, 44–47 без ТЗ — не починати.
- Паритет: консоль і CLI зараз, TUI — Stage 36.
- Блок Stage 30 не змінено. Далі: Stage 30.

## ТЗ: окремі паролі для застосунків, нумерація 32–37 (2026-12-14)
- Новий Stage 32 «Окремі паролі для застосунків» (`SPEC.md` §31, `TESTING.md` 214–220); аудит версії 2.1 — Stage 33, `aldap-passwd` — 34, його аудит — 35, `aldap-keyholder` — 36, його аудит — 37.
- Stage 31 доповнено: копії сховища за розкладом (§16.1, `[store.backup]`), tmpfs без `uid=`/`gid=` під Podman (§24.2); `TESTING.md` 212–213.
- Блок Stage 30 не змінено. Далі: Stage 30.

## Злиття `main` 0.19.1 у `develop`, версія 0.32.3 (2026-12-14)
- `main` 0.19.1 злито в `develop` (єдиний дозволений merge-коміт). Слухач — як у `develop`: код `internal/listener` і `controls_test.go` після злиття збігаються з `develop` байт у байт.
- Перенесено: `unavailable` для відмов каталогу щодо з'єднання чи сервера (діє й на збереження пароля з `[migration]` у `standalone`), `GOMEMLIMIT` у `vault.yml`.
- `composeMemory` спільний для прикладів `vault` і `standalone` (`cmd/aldap/stage25d_test.go`).
- OPEN для власника: «Other unrecognized upstream bind errors».
- Далі: Stage 30.

## Виправлення `main`, версія 0.19.1 (2026-12-14)
- Перенесено з `develop` (коміт `50e7a9f`) лише виправлення слухача: керівні елементи запиту за RFC 4511 §4.1.11, значення декодується тільки для paged results; тести `TestParseMessage_RequestControls`, `TestBind_PasswordPolicyRequestControl`.
- `deploy/compose/vault.yml`: `GOMEMLIMIT: 768MiB` під `mem_limit: 1g`; `TestComposeExample_Vault_MemoryLimit`; `docs/vault.md` «Hash».
- Bind: відмова каталогу щодо з'єднання чи сервера (`protocolError`, `authMethodNotSupported`, `strongerAuthRequired`, `confidentialityRequired`) → `unavailable`, `upstream_error`, ліміти не рахують; `SPEC.md` §4.3, `docs/listener.md`, `docs/upstream.md`, `TRACEABILITY.md` VB-07a.
- Інші коди лишилися `invalidCredentials`: 389 Directory Server ними відповідає про стан чи існування акаунта до перевірки пароля. OPEN «Other unrecognized upstream bind errors» — для власника.
- `.gitleaks.toml`: виняток `develop` для тестового вектора NT-хешу — скан `main` читає й коміти `develop`, нічний CI `main` з 2026-12-13 був червоний.
- Далі: злиття `main` у `develop` (0.32.3), потім Stage 30.

## ТЗ: рішення власника за відкритими рядками (2026-12-14)
- Закрито десять рядків OPEN `docs/DECISIONS.md` (рядки 2026-12-14). Відкритими лишилися «RADIUS method of network equipment» (етапи після 36 не погоджені) і «Articles of the personal data law» (Stage 30).
- `main` 0.19.1 (окремий PR у `main`, потім `main` у `develop`): виправлення керівних елементів запиту з 29b, `GOMEMLIMIT` у `vault.yml`, невідома помилка bind каталогу → `unavailable`.
- Stage 31: `gidNumber` віртуальної групи з однієї групи (§25.6), `disabled_filter` для `generic` (§3, §17.2), `virtual_base` обов'язковий у `standalone` (§25.7); `TESTING.md` 209–211.
- Stage 32: критичні службові поля запиту; прогалини спільних правил CI.
- Далі: виправлення `main` 0.19.1, потім Stage 30.

## Stage 29c — відновлення, навантаження, обмеження й загрози, версія 0.32.2 (2026-12-13); Stage 29 завершено
- `TestStage29_RestoreUnderLoad`: резервна копія під час створення користувачів, змін групи, встановлення паролів і пошуків застосунку → новий екземпляр → каталог, групи, поля й власні паролі на місці.
- `TestLoad_TenThousand` (`integration_load`, `make integration-load`, `.github/workflows/load.yml` щотижня): 10 000 користувачів, 1 000 груп, 21 віртуальна група; результати й висновки — `docs/standalone.md` «Load».
- Знайдено й виправлено: base-пошук `vdir.Own` перебирав увесь знімок, і зміна каталогу з 20 віртуальними групами `members.ad_groups` тривала 23 с; індекс за канонічним DN — 0,7 с (`TestOwn_SearchBase_SameAsScan`). Пік пам'яті без `GOMEMLIMIT` — 1183 MiB (> `mem_limit` 1 GiB): приклад задає `GOMEMLIMIT: 768MiB`, пік 846 MiB (`TestComposeExample_Standalone_MemoryLimit`).
- Документація: резервна копія, копія CA, відновлення й перенесення в контейнерах — обидві процедури виконано з прикладом (новий проєкт із порожнім томом; імпорт із тестового каталогу через StartTLS і збереження пароля під час входу); `docs/limitations.md`, `docs/THREAT_MODEL.md` (розділ `standalone` і серверів Linux).
- OPEN для власника: `GOMEMLIMIT` у `vault.yml` (зміна `vault` → `main`); виправлення слухача з 29b для `main`.
- Не перевірено: `podman compose`, образи DHI, інші дистрибутиви Linux, пам'ять у контейнері під обмеженням cgroup.
- Далі: Stage 30 — персональні дані.

## Stage 29b — підключення застосунку й сервера Linux, версія 0.32.1 (2026-12-13)
- `docs/standalone.md`: «Connecting an application» і «Connecting a Linux server» — окремий профіль `linux`, SSSD (`sssd.conf`), ключі SSH через `sss_ssh_authorizedkeys`, рядки PAM для `sshd`, `mkhomedir`, поведінка без зв'язку з ALDAP і ліміти за адресою.
- Виправлено слухач (усі режими): керівний елемент запиту password policy від SSSD без значення розривав з'єднання («malformed request»). Тепер декодується лише значення paged results. Те саме виправлення для `main` чекає власника (`docs/DECISIONS.md`, OPEN).
- Розрив безпеки на сервері Linux: ключ вимкненого акаунта з кешу SSSD приймався. Закрито рядками `pam_localuser` + `account required pam_sss.so` у `/etc/pam.d/sshd`; без них `TestLinux_Server/disabled_key_cached` падає.
- Стенд `deploy/linux-client` (Ubuntu 24.04 LTS, SSSD, OpenSSH), `make integration-linux`, `.github/workflows/linux.yml`; `TestLinux_Server` (`integration_linux`): getent, групи, ключі, вхід ключем і паролем, локальний акаунт, відмови. `TestLinuxClient_DocsInSync` і `TestLinuxClient_ProfileFitsExample` — у `make test`.
- Не перевірено: інші дистрибутиви (Debian, RHEL), `podman`.
- Далі: 29c — відновлення під навантаженням, навантажувальний тест, перенесення й резервна копія в документації, `docs/limitations.md`, `docs/THREAT_MODEL.md`.

## Stage 29a — приклад compose `standalone`, версія 0.32.0 (2026-12-13)
- Stage 29 поділено на 29a–29c (`docs/DECISIONS.md` 2026-12-13): 29a — приклад compose; 29b — підключення застосунку й сервера Linux, перевірка входу в контейнері; 29c — відновлення під навантаженням, навантажувальний тест, `docs/limitations.md`, `docs/THREAT_MODEL.md`.
- `deploy/compose/standalone.yml` і `deploy/compose/standalone/{aldap,admin,portal}`: ядро в `standalone`, консоль, сторінка користувача; мережа `web` 10.89.40.0/24; секретів сервера каталогу немає; варіант Keyholder закоментовано, як у `vault.yml`.
- Тести: `TestComposeExample_Standalone` (`cmd/aldap/stage29_test.go`), спільна перевірка `pagesExample` для `vault` і `standalone`, `TestComposeExamples_Four`, `TestAudit25e_WebAPI_ListensOnWebNetworkOnly`, `TestComposeExample_WebConfig` — на новий приклад.
- Перевірено в сесії з Docker і образами `plain`, зібраними з локальних бінарників (`--build-context build-plain=…`): `docker compose config` чотирьох прикладів; перший старт за `docs/web.md`; усі сервіси здорові; імпорт LDIF з хешами, bind застосунку (вимкнений і поза `bases` — відмова); Chromium: вхід аварійного адміністратора з 2FA, «Каталог», «Користувачі»; група адміністраторів + `admin_group` + `reload` → користувач у «Адміністраторах».
- Не перевірено: `podman compose` (немає в сесії), образи DHI.
- Далі: 29b — підключення сервера Linux (SSSD, ключі SSH) і перевірка входу в контейнері.

## ТЗ: етапи 31–36 (2026-12-13)
- Лише документація. Stage 31 — узгодження консолі, TUI і CLI та обмін ключами TLS; 32 — аудит 2.1; 33 — `aldap-passwd` (зміна пароля в AD); 34 — його аудит; 35 — `aldap-keyholder`; 36 — його аудит.
- `SPEC.md` §3 (код `532`), §9, §24.7, §29.7, §29.9, §30; `CLAUDE.md` заборони 1, 6, 16, 17 і правило 7; `TESTING.md` 186–208.
- `develop` потрапляє в `main` після 32, 34 і 36, щоразу за командою власника.
- Далі: Stage 29.

## Stage 28 — перенесення, зміна пароля через LDAP, NT-хеш, версії 0.27.0–0.31.0 (2026-12-13); Stage 28 завершено
- Поділено на 28a–28e: імпорт LDIF і CSV з хешами паролів (0.27.0); імпорт із сервера LDAP і AD та збереження пароля під час входу до `capture_until` (0.28.0); зміна власного пароля через LDAP і `[vault.nt_hash]` (0.29.0); сторінка консолі «Імпорт» — перевірка, звіт, підтвердження, імпорт (0.30.0); паролі перенесених користувачів, їхні стани й NT-хеші в «Налаштуваннях» (0.31.0).
- 28e: на «Імпорті» — лічильники перенесених користувачів за паролями й останній день збереження паролів (у сховищі, має перевагу над `capture_until`; `PUT`/`DELETE dir/import/capture`, аудит `dir_capture_set`/`dir_capture_reset`); фільтр «Перенесені без пароля»; на картці — звідки пароль, позначка «Потрібно змінити», день збереження для користувача без пароля; «NT-хеші» в налаштуваннях лише для читання.
- Тести: `TestStage28e_MovedPasswords` (справжнє ядро з тестовим сервером каталогу), `TestDirImport_Capture`, `TestImport_Capture*`, `TestCard_PasswordStates`, `TestUsers_MovedFilter`, порівняння з макетами `admin-import`, `admin-user-moved`, `admin-settings-nt-hash` (en/uk); Chromium: en/uk, обидві теми, 1280/360/320.
- Samba: `TestSamba_Migration` — імпорт зі стенда й збереження пароля під час входу.
- Далі: Stage 29 — розгортання `standalone` і сервери Linux.

## Stage 27c — `standalone`: самообслуговування на сторінці користувача, версія 0.26.0 (2026-12-13); Stage 27 завершено
- Сторінка користувача: ім’я, «Ключі SSH» (за `[directory.posix] self_service_keys`), «Дані, які ви можете змінити»; `/keys/new`, `/keys/remove`, `/details` — з чинним паролем і кодом 2FA; відмовлене значення зберігає введене й не витрачає код; конфлікт версії зберігає введене.
- Каталог: `ChangeSSHKey`, `UpdateOwnFields`, `UpdateUserAfter` (підтвердження під замком перед записом); властивість поля `self_service` (лише поля користувачів).
- API ядра для вебу: `portal/keys`, `portal/keys/remove`, `portal/details`, `directory` у `portal/account`; ядро: `cmd/aldap/webportaldir.go`.
- Консоль і `aldapctl dir field`: «Змінює сам користувач»; виправлено збереження властивості під час зміни поля.
- Тести: `TestStage27_SelfService`, `TestStage27_SelfServiceKeysOff` (справжнє ядро), `portaldir_test.go`, `directory_test.go` (макети en/uk), `TestFields_SelfService`; Chromium: en/uk, обидві теми, 1280/360/320, без скрипта.
- Далі: Stage 28 — перенесення, зміна пароля через LDAP, NT-хеш.

## Stage 27b — `standalone`: «Групи» і «Поля», версія 0.25.0 (2026-12-13)
- Консоль: `/groups` (пошук, позначені, сторінки), `/groups/group` (дані, «Входить до», члени з лічильниками й вкладеними, додавання й вилучення, видалення, історія), `/groups/new|edit` (форма з перевіркою зміни DN), `/fields`, `/fields/field`, `/fields/new`, підтвердження нового типу поля з кількістю значень.
- API ядра для вебу: `dir/groups*`, `dir/fields*` з ролями §25.8; видалення групи й поля — з кодом 2FA поза п’ятихвилинним вікном; `count` у `409 conflict`/`409 confirm`; `group_info` на картці користувача.
- Назви груп на картці користувача й у «Каталозі» — посилання; «Створити групу тут» у підрозділі.
- Відмінності від макетів (історія групи без імен членів, властивість «Змінює сам користувач» — у 27c, «Cost center») — `docs/DECISIONS.md`.
- Тести: `groups_test.go`, `fields_test.go`, `dir_test.go` (ролі, код, режими), `dir_mockups_test.go` (+7 сторінок, en/uk), `TestStage27_GroupsAndFields` (справжнє ядро); Chromium: en/uk, світла й темна, 1280/360/320 — без переповнення.
- Далі: Stage 27c — самообслуговування на сторінці користувача (ключі SSH, поля «Змінює сам користувач»).

## Stage 27a — `standalone`: «Каталог», форма й картка користувача, масові дії, версія 0.24.0 (2026-12-13)
- Stage 27 поділено на 27a–27c (рішення власника 2026-12-12): 27a — ця частина; 27b — «Групи» і «Поля»; 27c — самообслуговування на сторінці користувача (макети схвалено).
- Консоль: `/directory` (дерево підрозділів, записи, фільтри, сторінки, дії з підрозділом, позначки для масових дій), `/directory/user` (картка), `/directory/user/new|edit` (форма з перевіркою зміни DN і збереженням введеного), підтвердження масової дії з переліком.
- API ядра для вебу `/v1/web/admin/dir/*`: ролі §25.8, у `proxy`/`vault` — 404; видалення й масові дії — код 2FA у підтвердженні, коли перевірка старша за min(5 хв, `step_up_after`); `GET session` → `confirm_until`, консоль показує відлік.
- Каталог: дати ключів SSH (старі ключі без дати її не отримують), масова дія консолі завжди з переліком (`BulkInput.Always`), `409 in_use` з назвами профілів для підрозділу — бази пошуку.
- Відмінності від макетів (список користувачів без відображуваних імен, групи без посилань до 27b, одна форма на картці, картка позначеного користувача без частин акаунта) — `docs/DECISIONS.md`.
- Тести: `internal/web/admin/dir_test.go`, `dir_mockups_test.go` (en/uk), `cmd/aldap/stage27_test.go` (справжнє ядро); Chromium: en/uk, світла й темна теми, 1280/360/320 — без переповнення й помилок.
- Далі: Stage 27b — сторінки «Групи» і «Поля», видалення групи й поля з кодом 2FA, посилання на групи, «Створити групу тут».

## ТЗ: Keyholder — Stage 32 і Stage 33 (2026-12-13)
- Лише документація. Номер «Stage 30a» скасовано: `aldap-keyholder` — Stage 32 після аудиту Stage 31, його аудит безпеки — Stage 33. Stage 31 без Keyholder.
- `develop` потрапляє в `main` після Stage 31 і після Stage 33, щоразу за командою власника.
- Далі: Stage 27.

## Stage 26 завершено: Stage 26d — позначка на видалення, відновлення, масові дії, TUI, версія 0.23.0 (2026-12-13)
- Видалення користувача чи групи позначає запис: застосунки, консоль і сторінка користувача його не бачать, вхід — відмова; запис зберігається цілим (групи, власний пароль, 2FA, номери, `uid`/`cn`/`mail` зайняті) і відновлюється одним кроком. Основну групу позначити не можна.
- API: `DELETE`/`…/restore` для користувачів і груп, `?deleted=`, `POST /v1/dir/users/bulk` (до 1000); понад `privacy.mass_guard` — `409 confirm` з переліком і підтвердженням (HMAC за ключем процесу, 15 хв, прив'язане до записів і версій).
- `[privacy]`: `grace_days`, `mass_guard`; поза `standalone` — лише дефолти. Остаточного видалення немає до Stage 30.
- `aldapctl dir user delete|restore|disable`, `dir group delete|restore`, `--deleted`; перелік масової дії підтверджується лише в терміналі, `--yes` його не підтверджує.
- TUI, вкладка `Users`: `n` створює, `e` змінює користувача в `$EDITOR` (`NAME=VALUE`, файл 0600, лише змінене з версією; відхилений текст зберігається).
- Вхід, відхилений під час позначки, лишається відхиленим на `ratelimit.negative_cache_ttl` після відновлення (SPEC §4.3, не послаблюється).
- Покриття `internal/directory` 94.0%. Тест демона: `cmd/aldap/stage26d_test.go` (TESTING 111).
- Далі: Stage 27 — сторінки консолі `standalone` (спершу макети власникові).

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
- Функції `vault` у `standalone` на акаунтах усього каталогу: посилання, сторінка користувача, 2FA, блокування, список користувачів, вхід у консоль із груп власного каталогу; перехідного періоду немає; список зламаних паролів обов'язковий.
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
- Шість рядків OPEN аудиту 25e закрито кодом із тестами: E-17 (обрізана синхронізація — невдача в обох режимах, запити до каталогу й golden без змін), В.3 (`sync_expiry_warning`), В.5/В.8 (посилання для акаунта з роллю в консолі — лише `admin`, API `403`), E-21, E-22, V4-8 (`[[upstream]] id_attribute`, перенесення ключів, `store_keys_migrated`, запобіжник від помилки в назві атрибута).
- Встановлення з архіву `main` (`docs/install.md`); `release.yml` — лише ручний запуск; CI збирає бінарники й образ `--plain` з розпакованого `git archive`.
- Веб: нижній рядок консолі (версія ядра, інша версія консолі, «Ліцензії»), сторінка ліцензій консолі за новим макетом `admin-licenses.html` (код переліку спільний із `portal`), «Умови користування» на сторінці користувача (`web.portal.terms_url`).
- `CheckNoInline`: вузький виняток для `<a href="https://…" rel="noopener noreferrer">` з негативними тестами (зміна тесту безпеки за рішенням власника про `terms_url`).
- Документи: `AUDIT.md` (усе закрито), `limitations.md`, `TRACEABILITY.md` (§16–§24), `events.md`, `vault.md`, `web.md`, `web-api.md`, `cache.md`, OpenAPI, макети.
- Далі: Stage 26 — `standalone`: власний каталог.

## ТЗ: Stage 25f — рішення за аудитом, встановлення з архіву, нижній рядок вебу (2026-12-12)
- Лише документація, коду й версії не змінено. `TASKS.md`: етап 25f між 25e і 26; `TESTING.md` 151–162; `SPEC.md` §3, §5.1, §15.4, §16.1, §17, §18.1, §18.5, §21, §22.1, §23.1, §24.6, §27.2.
- Шість рядків OPEN аудиту 25e закрито рішеннями власника (рекомендовані варіанти); E-17 змінює й режим `proxy` з дозволу власника.
- Релізів на GitHub немає: встановлення з архіву вихідного коду `main` і збірка на сервері; `release.yml` — лише ручний запуск.
- Нижній рядок: консоль — версія й ліцензії (новий макет `admin-licenses.html`), сторінка користувача — умови користування й ліцензії; повідомлення про обробку даних — етап 30.
- Далі: Stage 25f.

## Stage 25e — незалежний аудит режиму `vault`, версія 0.18.1 (2026-12-11)
- Аудит В.1–В.12 (`SPEC.md` §15–§24): десять областей перевіряли окремі субагенти зі свіжим контекстом, плюс власний прохід аудитора. Знахідок 50: High 2, Medium 12, Low 30, Info 6. З них 39 виправлено з тестами, що падали до виправлення, 11 записано як обмеження або прийнято. Відкритих High і вище немає.
- Документи: `docs/AUDIT.md` «Stage 25e» (знахідки, ручний чекліст розгортання, висновок щодо інтернету, залишкові ризики), `docs/THREAT_MODEL.md` (7 сценаріїв), `docs/TRACEABILITY.md` (§15–§24: 258 вимог, 21 прогалина), `docs/security.md`, `docs/limitations.md`, `docs/DECISIONS.md`.
- Сторінка користувача може бути доступна з інтернету лише за восьми умов `docs/AUDIT.md`, «Висновок» (`docs/vault.md`, «User page»).
- Рішення власника (`OPEN` у `docs/DECISIONS.md`): обрізана синхронізація в `proxy` (E-17), E-21, E-22, V4-8, кінцеві дати наперед, посилання для облікових записів з роллю в консолі.
- Toolchain go1.26.12 (E-43: govulncheck у CI знайшов чотири вразливості `net/http` у go1.26.11); у сесії `govulncheck` іде з `-db https://storage.googleapis.com/go-vulndb` і чистий. Тег `dhi.io/golang:1.26.12-debian13-dev` з сесії не підтверджено ⁉️.
- `make integration-samba` зелений (11 тестів). BLOCKED: `podman compose` і справжній Keyholder (ручний чекліст).
- Далі: Stage 26 — `standalone`: власний каталог.

## ТЗ: аудит режиму `vault` — Stage 25e (2026-12-11)
- Лише документація, коду й версії не змінено. `TASKS.md`: новий етап 25e між 25 і 26 — незалежний аудит безпеки `vault` (`SPEC.md` §15–§24, області В.1–В.12, модель загроз, висновок щодо виставлення сторінки користувача в інтернет). Етап 31 лишається повним аудитом і повторно перевіряє виправлення 25e. `SPEC.md` §24.4 посилається на 25e.
- Етап виконує окрема сесія, яка не брала участі в етапах 18–25.
- До завершення 25e сторінку користувача не виставляти в інтернет (`docs/vault.md`, «User page»).
- Далі: Stage 25e, потім Stage 26.

## Stage 25d — розгортання: приклади `proxy` і `vault`, документи, версія 0.18.0 (2026-12-10); Stage 25 завершено
- 25c злито в `main` (PR 27). Зроблено 25d: `deploy/compose/proxy.yml` (ядро саме, `proxy` без сховища) і `deploy/compose/vault.yml` (ядро `vault`, консоль, сторінка користувача; мережа `web` 10.89.30.0/24; кожен вебконтейнер має лише свій токен і допускається ядром лише зі своєї адреси); конфігурації в `deploy/compose/proxy/`, `deploy/compose/vault/{aldap,admin,portal}/`.
- `vault`: `auth = "local"`, без перехідного періоду, `breached_check = "off"`; варіант Keyholder закоментовано в `aldap.toml` і `vault.yml` (секрет `keyholder_key`).
- Документи: `docs/web.md` «Running in containers» (три приклади, перший запуск `vault.yml`, перехід на Keyholder), `docs/vault.md` «List of breached passwords», `README`.
- Тести: `cmd/aldap/stage25d_test.go` (три приклади, `TestComposeExample_Proxy`, `TestComposeExample_Vault`), `cmd/aldap-web/example_test.go` (вебконфігурації всіх прикладів); загальні тести захисту compose діють на нові файли.
- Перевірено в сесії з Docker проти Samba-стенду: `docker compose config` трьох файлів; `proxy.yml` — bind застосунку й користувача; `vault.yml` — усі сервіси здорові, Chromium: вхід аварійного адміністратора з 2FA → посилання з повною адресою → сторінка користувача → новий пароль → bind застосунку новим паролем проходить, паролем каталогу — ні.
- BLOCKED: `podman compose` і справжній Keyholder (немає в сесії); OPEN: чекліст у Chrome 109, Firefox 115 і Safari 16; `kind = "generic"`.
- Далі: Stage 26 — `standalone`: власний каталог.

## Stage 25c — сторінка користувача: код 2FA, зміна пароля, підключення застосунку, адреса в посиланні, версія 0.17.0 (2026-12-10)
- 25b злито в `main` (PR 26). Зроблено 25c: сторінки `/sign-in/code` (другий крок входу), `/password` (зміна пароля: чинний пароль, код 2FA за наявності застосунку, правила, генератор), `/app` і `/app/confirm` (секрет показується один раз: QR-код, адреса `otpauth://`, ключ; підключення паролем і першим кодом) у `internal/web/portal` (`signin.go`, `password.go`, `app.go`); кнопки на сторінці облікового запису.
- QR: `rsc.io/qr` (BSD-3-Clause), `internal/web/ui/qr.go` — PNG як `data:`-зображення; також на сторінці підключення 2FA адміністратора в консолі. Ліцензію додано на сторінку ліцензій і в `THIRD_PARTY_LICENSES.md`; SPEC §2.2 називає обрану бібліотеку.
- Ключ ядра `[web.portal] base_url`: із ним відповіді створення посилання для пароля мають `url`; консоль показує повну адресу («Копіювати посилання»), `aldapctl user link` і TUI друкують її. Без ключа — лише код.
- Запис у застосунку-автентифікаторі користувача названо організацією з налаштувань, а не продуктом (`userIssuer`, `totp.KeyURI` без issuer).
- Тести: `internal/web/portal/second_test.go` (кроки, відмови, токени, секрет один раз, секрети в журналі), порівняння з макетами `portal-sign-in-code`, `portal-change-password`, `portal-connect-app`, скрипт на нових сторінках; `cmd/aldap/stage25c_test.go` на справжньому демоні (підключення застосунку, вхід із кодом, зміна пароля, вхід застосунку; адреса в посиланні від консолі до входу застосунку).
- Перевірено в Chromium сесії: усі нові сторінки й QR у консолі; en/uk, обидві теми, ширини 1280, 360 і 320; QR-код прочитано декодером.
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
- `deploy/compose/proxy-admin.yml` з каталогами `proxy-admin/aldap` (конфігурація ядра: `proxy`, `[store]`, копія каталогу, `[web]`, аварійний адміністратор) і `proxy-admin/admin` (`web.toml`). Сервіси: `aldap`, `admin`, одноразовий `aldapctl` (профіль `tools`). Мережа консолі з ядром — `internal`; консоль публікується на `127.0.0.1:8443` (`ALDAP_ADMIN_ADDR`, `ALDAP_ADMIN_PORT`).
- `docs/web.md`: розділ «Running in containers» (перший запуск, що видно при пропущеному кроці) і чекліст браузерів із 13 кроків зі станом перевірок.
- Тести: `cmd/aldap/stage24_test.go` (захист сервісів, вебконтейнер без даних ядра, конфігурація прикладу), `cmd/aldap-web/example_test.go`; `stage18_test.go` бачить файли `deploy/compose`, чотири базові образи, обидва образи в `build.sh`. CI: job `docker-plain` збирає обидва образи й перевіряє `docker compose config` прикладів.
- Перевірено в сесії: обидва образи `plain` зібрано, приклад запущено з нуля за кроками `docs/web.md` (`dockerd` сесії, без каталогу за ним), вхід аварійного адміністратора справжнім браузером, усі сторінки консолі; чекліст пройдено скриптом у Chromium сесії (en/uk, 1280/360/320).
- Виправлено за результатом CI: лічильник обмежувача з'єднань (`internal/listener`, `Limiter.Acquire`) на мить показував більше за ліміт під час відмов — тепер відмова лічильника не чіпає (`TestLimiter_CountNeverAboveLimit`); нестабільна перевірка `hasNot` у тестах консолі не враховує приховані поля форм.
- BLOCKED: чекліст у Chrome 109 і Firefox 115 (збірки недоступні із сесії) — `TASKS.md`. Не перевірено: `podman compose`, збірка DHI (немає входу до `dhi.io`), приклад із справжнім каталогом.
- OPEN: чекліст у старих браузерах; форма й `Origin`; адреса сторінки користувача в посиланні (Stage 25); `kind = "generic"`.
- Далі: Stage 25 — сторінка користувача, генератор, QR, `deploy/compose/proxy.yml` і `vault.yml`.

## Stage 24c — консоль адміністратора: дії, версія 0.13.0 (2026-12-10)
- Зроблено 24c: форми картки (блокування з причиною й останнім днем, зняття блокування, зняття тимчасового блокування, посилання для пароля і його скасування, відключення застосунку-автентифікатора), зняття блокування на сторінці «Блокування», сторінка утриманого оновлення `/sync?app=<профіль>` із рішенням, кінець перехідного періоду на «Застосунках», посилання 2FA на «Адміністраторах», форма налаштувань.
- Код: `internal/web/core/actions.go` (11 викликів, межі значень), `internal/web/admin/{actions,settings}.go`, шаблони `stepup.html`, `sync.html`, блок стилів «Actions», копіювання коду в `aldap.js`.
- Правила: токен сесії в прихованому полі кожної форми; після дії — `303` на сторінку з `notice` зі сталого переліку; `404`/`409` ядра → «стан уже змінився»; чутлива дія зі старою перевіркою 2FA → сторінка коду, форма якої несе значення дії; код посилання — лише у відповіді форми.
- У `proxy`: форм про власні паролі немає, їхні адреси — 404.
- Тести: `internal/web/admin/actions_test.go` (сесія й токен, ролі, що пропонує сторінка, кожна дія, перевірка значень, повторне надсилання, збої ядра, код 2FA, посилання один раз, `proxy`, налаштування), `TestUserActions_MatchMockup`, `TestClient_ActionCalls`, `TestWebClient_AdminContract` (дії проти справжнього сервера ядра), `TestWebClient_Bounds`.
- Відхилення від макета `admin-user-actions.html`: посилання показано кодом без адреси сторінки користувача; форма блокування і створене посилання — у відповідях на окремі запити; поки показано створене посилання, кнопки «Створити посилання» немає.
- OPEN: адреса сторінки користувача в посиланні (до Stage 25); форма й `Origin`; `kind = "generic"`.
- Далі: 24d — образ `aldap-web`, `deploy/compose/proxy-admin.yml`, чекліст браузерів у `docs/web.md`.

## Stage 24b — консоль адміністратора: сторінки перегляду, версія 0.12.0 (2026-12-10)
- Зроблено 24b: меню консолі й сторінки «Користувачі» (`/users`: пошук, фільтри з кількістю, 25 на сторінку), картка (`/users/card?account=<DN>`), «Блокування» (`/locks`), «Події» (`/events`, 200 найновіших, групи `show`), «Застосунки» (`/apps`), «Адміністратори» (`/admins`), «Налаштування» (`/settings`, лише значення). Сторінки нічого не змінюють.
- Код: `internal/web/core/panel.go` (вісім викликів читання й типи), `internal/web/admin/{users,pages}.go`, сім шаблонів, блоки стилів «Lists», «Card of a user», «Settings», `ui.Catalog.Span`, `ui.Chip.Icon`.
- Ядро: `counts`, `locked_until`, `last_failure`, `password_set` у `GET users`; `checked` у картці (`internal/webapi/panel.go`, `cmd/aldap/webpanel.go`, `docs/openapi.yaml`).
- У `proxy`: немає колонок «Пароль» і «Застосунок-автентифікатор», фільтра «Без пароля» (адреса з ним — 404), розділів картки про пароль і 2FA, політики й генератора в налаштуваннях.
- Тести: `TestUsers_MatchesMockup`, `TestUser_MatchesMockup` (відмінності — `usersDiff`, `userDiff`: без відображуваних імен, без дій), `internal/web/admin/pages_test.go` (сесія, збої ядра, погані адреси, екранування, стани, `proxy`), `TestClient_PanelCalls`, `TestWebClient_AdminContract` для нових викликів.
- Відхилення від макетів: обліковий запис показано іменем входу й UPN (копія каталогу не має відображуваних імен); рядок тимчасового блокування без «Остання адреса» (адреса є в історії).
- OPEN: без змін (форма й `Origin`; адреса сторінки користувача в посиланні — 24c; `kind = "generic"`).
- Далі: 24c — дії (блокування, розблокування, посилання для пароля, скидання 2FA, чутливі дії, утримана копія, перехідний період, форма налаштувань, посилання 2FA адміністратора).

## Stage 24a — вебконтейнер: каркас, вхід, огляд, версія 0.11.0 (2026-12-10)
- Stage 24 поділено на 24a–24d (`docs/DECISIONS.md`). Зроблено 24a: програма `aldap-web` (`admin`, `healthcheck`, `version`; `portal` відмовляє до Stage 25), конфігурація TOML + `ALDAP_WEB_*`, заголовки, cookie `__Host-`, `allowed_hosts`, `base_url`, `trusted_proxies`, `proxy_protocol`, ліміти.
- Пакети: `internal/web` (слухач, перевірки кожного запиту), `web/core` (клієнт вебAPI ядра з власними типами), `web/ui` (каталоги `en`/`uk`, шаблони, одна таблиця стилів, один скрипт), `web/admin` (консоль), `web/webtest`. Бінарник не містить пакетів ядра (`TestWebBinary_NoCorePackages`).
- Сторінки консолі: вхід, підключення 2FA за посиланням (ключ текстом, без QR), огляд; сторінки помилок. У `proxy` приховано все про власні паролі.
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
- Далі: Stage 24 — вебконтейнер і консоль адміністратора (`cmd/aldap-web`, `internal/web`).

## Stage 23c — виклики сторінки користувача, версія 0.9.0 (2026-12-09)
- Зроблено: `/v1/web/portal/` — `info`, `login`, `login/code`, `session`, `logout`, `link/check`, `link/password`, `account`, `password/set`, `password/change`, `totp/start`, `totp/confirm` (лише режим `vault`, облікові записи профілів `auth = "local"`, токен ролі `portal`); сесії з кроком (`totp`, `set_password`; `403 wrong_step`), нова сесія після коду; `[web.portal]` `session_idle`, `session_max`.
- Вхід: власний пароль і код 2FA другим кроком; у перехідний період обліковий запис без власного пароля входить паролем каталогу (один bind поруч з одним обчисленням хешу) і може лише задати власний пароль (подія `self_enrolled`).
- Завершення сесій: після задання чи зміни пароля — усі вебсесії облікового запису (сторінка й консоль); доступ перевіряється на кожному виклику (блокування, вимкнення, строк дії, вихід із копії).
- Налаштування сторінки у сховищі (`internal/vault/page.go`): генератор `[vault.generator]`, `org_name`, `support_contacts` у `[web.portal]`; поле `page` у `PUT /v1/web/admin/settings`; `settings_changed` з назвами ключів.
- Код: `internal/webapi/portal.go` (інтерфейс `Portal`, поле `Route.Step`), `cmd/aldap/webportal.go` (реалізація на контролері), `vault.SetPasswordAfter` (код 2FA витрачається лише для прийнятого пароля).
- Огляд безпеки перед злиттям: лічильники невдалих входів ведуться за обліковим записом, на який указує ім'я (`AdminName`, `PortalName`; виправлено й для консолі з 23b), код 2FA перевіряється до нового пароля, сесії незавершеного входу рахуються окремо, вхід, що збігся зі зміною пароля, сесії не відкриває.
- Тести: 83 (усі маршрути, обидві ролі, на демоні), 84 і 90 повністю — `cmd/aldap/stage23c_test.go`, `internal/webapi/portal_test.go`, `internal/vault/page_test.go`; `TestCSRF` охоплює виклики сторінки; покриття webapi 94%, vault 95%.
- OPEN: стан доступу для `kind = "generic"` (без змін).
- Далі: Stage 23d — вкладка `Users` у TUI (дії як в `aldapctl user`), закриття Stage 23.

## Stage 23b — адміністратори з каталогу, виклики консолі, версія 0.8.0 (2026-12-09)
- Зроблено: вхід `kind = "directory"` (вибірка адміністраторів зі сховища, порядок: роль → стан доступу й блокування → 2FA консолі → пароль → код; у `proxy` — один bind до каталогу, у `vault` — власний пароль); підключення 2FA консолі за посиланням `admin_2fa` (`enroll/start`, `enroll/confirm`); сесія перевіряє роль і доступ на кожному виклику.
- Виклики консолі `/v1/web/admin/`: `overview`, `users`, `users/{account}` (`block`, `link`, `totp`), `locks`, `blocks`, `events`, `apps` (`transition`), `admins` (`link`), `settings`, `sync/{profile}/held`; ролі й чутливі дії — у таблиці маршрутів `internal/webapi/server.go`.
- Код: `internal/webapi/{directory,panel}.go` (інтерфейси `Directory`, `Panel`), `cmd/aldap/{webadmins,webpanel}.go` (реалізація на контролері); `vaultState.twofa` — записи 2FA й посилання є завжди, коли є `[store]`; строк дії посилань у сховищі (`internal/vault/settings.go`).
- Події `admin_action`, `settings_changed`; причини `web_login_fail`: `totp_not_enrolled`, `no_access`, `link_invalid`.
- Тести: 86 (каталог, обидва режими), 87, 89, 90 для консолі — `cmd/aldap/stage23b_test.go` (стенд `startPanel` зі спільним годинником вебу і сховища), `internal/webapi/{directory,panel}_test.go`; покриття webapi 95%.
- Налаштування сторінки користувача (генератор, назва організації, контакти) перенесено до 23c разом із `[web.portal]`.
- OPEN: стан доступу для `kind = "generic"` (без змін).
- Далі: Stage 23c — `[web.portal]`, виклики `/v1/web/portal/*`, завершення сесій після зміни пароля і блокування; сценарії 83, 84, 90 повністю; тест «токен `portal` не відкриває жодного виклику консолі».

## Stage 23a — listener вебу, сесії, аварійний адміністратор, версія 0.7.0 (2026-12-09)
- Stage 23 поділено на 23a–23d (`TASKS.md`, `docs/DECISIONS.md`); зроблено 23a.
- Зроблено: `internal/webapi` (клієнти з ролями, порядок перевірок, сесії та CSRF у пам'яті, підвищення довіри, лічильники входів із записом у сховище, аварійний адміністратор, однакова відмова з вирівнюванням часу); `cmd/aldap/web.go` (listener `[web]`, лише TLS, reload); конфігурація `[web]`, `[[web.client]]`, `[web.admin]` `emergency_*`, `session_*`, `step_up_after`; сховище — схема 4 (`web_counters`); події `web_login_ok|fail`, `web_blocked`.
- API й CLI: `/v1/web/admin/{info,login,session,logout,step-up}`; `GET /v1/admin/totp` (область `ipc`: лише IPC-сокет); `aldapctl admin init|totp-show`.
- Тести: 83, 85, 88, 84 (строки, ідентифікатор), 86 (аварійний) — `internal/webapi/*_test.go`, `cmd/aldap/stage23a_test.go`, `cmd/aldapctl/admin_test.go`, `internal/api/admin_test.go`; покриття webapi 94%.
- Перед етапом: тести вартості зіставлення (`TestAudit14_A3_*`) рахують операції, а не час (нічне падіння на `main`).
- Рішення власника: пороги входів вебу — значення `[ratelimit]` з окремими лічильниками; без `[store]` лічильники в пам'яті; клієнт `portal` у `proxy` — помилка конфігурації.
- OPEN: стан доступу для `kind = "generic"` (без змін).
- Далі: Stage 23b — вхід адміністратора з каталогу (групи, ролі, 2FA за посиланням), виклики консолі §21, налаштування у сховищі, події `settings_changed`, `admin_action` (сценарії 86 каталог, 87, 89, 90).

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
- Зроблено: `SPEC.md` 2.0 (§15–§24) — режими `proxy` і `vault`, сховище з ключем із двох половин (друга — файл або Keyholder), копія каталогу на диску, блокування ALDAP, власні паролі з перехідним періодом, посилання для встановлення пароля, код 2FA, вебконтейнер `aldap-web` (консоль адміністратора і сторінка користувача).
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
