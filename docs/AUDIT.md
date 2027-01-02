# Звіт аудиту безпеки ALDAP (Stage 14)

Дата: 2026-10-26/27. Базовий коміт: `2cc919b` (main після Stage 13).

## Метод

- Код розглядався як чужий і ворожий; коментарі, `docs/STATE.md` і `docs/DECISIONS.md` не бралися на віру.
- Кожну область розділу А перевіряв окремий субагент зі свіжим контекстом (лише шляхи до коду та розділи SPEC, без висновків координатора). Висновки зведено й кожну знахідку перевірено на коді координатором: тести субагентів скопійовано в основне дерево (`*/audit14_a<N>_test.go`) і запущено — усі знахідки нижче відтворилися до виправлення.
- Знахідка без тесту, що падає до виправлення, позначена «не підтверджено» і в таблицю знахідок не входить.
- Жодне виправлення не видаляє і не послаблює тести, ліміти чи перевірки. Там, де існуючий тест закріплював саме вразливу поведінку (fallback RDN на реальний DN; lockdown без `ratelimit.allow_cidrs`; PreBind без PostBind), тест змінено на безпечний інваріант — це вказано в коміті.
- Серйозність — за підходом CVSS 3.1 (вектор, привілеї, вплив на конфіденційність/цілісність/доступність AD, ALDAP або IPS).

Звіти субагентів (повні, з переліком перевірок «ок / знахідка / не застосовно») зберігаються в артефактах сесії; їхні результати зведено в розділі «Перевірки за областями».

## Підсумок за серйозністю

| Серйозність | Знайдено | Виправлено | Прийнято / відкрито |
|---|---|---|---|
| Critical | 1 (FP-1, фінальний прохід) | 1 | 0 |
| High | 7 (5 у проходах А + FP-2, FP-6) | 7 | 0 |
| Medium | 23 (21 + FP-7b, FP-8) | 20 (A3-5 частково; FP-7b) | 3 (A9-3, A9-4, FP-8 — прийнято, WARN) |
| Low | 25 | 21 (A10-11 частково) | 4 (A9-5, A9-7, A10-10, A10-14) |
| Info | перелік нижче | — | — |

Одна Critical (FP-1: пошук без bind читав увесь віртуальний каталог) знайдена фінальним незалежним проходом і виправлена; усі Critical/High виправлені окремими `sec:` комітами з регресійними тестами, що падали до виправлення. Локально зелено: `gofmt`, `go vet`, `golangci-lint` (0), `windows-ctl`, unit і integration під `-race`. Не виконано в сесії: прогони fuzz і samba через `workflow_dispatch`, `govulncheck`, `licenses`, `shellcheck` (див. «Статус етапу»).

## Знахідки

Колонки: ID · серйозність · компонент · опис · відтворення (тест, що падав) · виправлення (коміт) або обґрунтування.

### High

| ID | Компонент | Опис | Відтворення | Виправлення |
|---|---|---|---|---|
| **A1-1** | `internal/vdir/bind.go`, `internal/ratelimit` | Ключ lock/негативного кешу виводився з *поданого* імені. Віртуальний DN (`rdn_attr=cn`) і UPN з префіксом, що не дорівнює sAMAccountName (`john.doe@corp` vs `jdoe`), давали одному акаунту 2–3 окремі бюджети: 6–9 невірних паролів доходили до DC при `account.max_failures=3` — порушення мети SPEC §1.1.4 (блок ALDAP раніше за lockout AD). | `TestAudit14_A1_VirtualDNLockKey_RDNAttrCN`, `TestAudit14_A1_UPNPrefixDiffersFromSAM` (6 upstream-bind'ів замість 3) | `417124b`: ім'я резолвиться у канонічний акаунт (sAMAccountName / uid) сервісним акаунтом (для віртуального DN — з уже зробленого lookup; для UPN/DOMAIN/bare — кешований lookup 5 хв), `Policy.Rekey` переносить резервацію й повторно перевіряє lock/негативний кеш під канонічним ключем; `ratelimit.AccountKey` — єдина нормалізація |
| **A5-1** | `internal/ratelimit` | Гонка PreBind/PostBind: N паралельних bind'ів проходили перевірку до запису першої невдачі — 12–20 невірних паролів одним пакетом доходили до AD. | `TestAudit14_A5_ParallelPreBindRace_Account`, `TestAudit14_A5_ParallelPreBindRace_NegativeCache`, `TestAudit14_A5_ParallelBindsReachUpstream` (daemon, 12 доходили) | `417124b`: PreBind резервує спробу (по акаунту, по IP, по парі акаунт+пароль); записані невдачі + резервації < бюджету; однакова пара допускається одна в польоті; PostBind звільняє; таблиця резервацій fail-closed |
| **A5-2** | `internal/ratelimit` (lockdown) | `lockdown.auto` вмикався від high `attack_start` (≈15 bind'ів з одного IP), а lockdown поважав лише `lockdown.allow_cidrs` — застосунок, вказаний лише в `ratelimit.allow_cidrs` (розкладка `deploy/app-stack`), відрізався повністю. | `TestAudit14_A5_LockdownIgnoresRatelimitAllowCIDRs`, `TestAudit14_A5_AutoLockdownCutsOffAllowCIDRsApp` | `00581b1`: lockdown обслуговує й джерела `ratelimit.allow_cidrs`; решта відхиляється без upstream |
| **A3-2** | `internal/vdir/directory.go` (`fetchUsers`), `internal/ldapfilter` (`Split`) | Терм на `memberOf` або computed-атрибут переносив увесь фільтр у пост-фільтр, а upstream-пошук виконувався з `SizeLimit=0`: один запит витягував і трансформував усіх користувачів усіх bases (повний скан каталогу на запит, обмежений лише `search_rps`). | `TestAudit14_A3_PostFilterPullsWholeDirectory` (40 000 записів заради відповіді з 10) | `50d880e`: кандидати пост-фільтрованого пошуку обмежені `limit+1` як і звичайного; урізаний набір → `sizeLimitExceeded`; без віртуальних груп `memberOf` класифікується як denied (false), upstream не питається |
| **A9-1** | `deploy/seccomp.json`, `docker-compose.yml` | Профіль не містив `arch_prctl`, `statx`, `faccessat2`, `fchmodat`, `pidfd_open`, `pidfd_send_signal`, `waitid`, `statfs`, `restart_syscall`: runc 1.5 не міг запустити контейнер, а `aldap` падав із SIGSEGV після відмови `arch_prctl` — штатний compose-запуск із цим профілем не працював. | strace `aldap check` і `aldap run`; `docker run --read-only --cap-drop ALL --user 65532 --security-opt seccomp=old` → контейнер не стартує (rc 127); `TestSeccompCoversObservedSyscalls` (10 відсутніх) | `4f133cf` + профіль у `stage-14: wip`: усі потрібні syscall'и, `socket` лише AF_UNIX/AF_INET/AF_INET6; перевірено запуском: `check --quick` rc 0, `aldap run` слухає порт |

### Medium

| ID | Компонент | Опис | Відтворення | Виправлення |
|---|---|---|---|---|
| **A1-2** | `internal/vdir/bind.go` | Ключ lock для client_bind був сирим рядком DN: будь-яке інше написання (`CN=App, OU=…`, `cn=\61pp,…`) давало новий бюджет і новий запуск argon2id (64 MiB, ~200 мс) — обхід lock + CPU/RAM-ампліфікація. | `TestAudit14_A1_ClientBindLockKeyCanonical` | `417124b`: ключ = канонічний `ClientBindDN.String()` |
| **A5-4** | `internal/ratelimit` | Повні таблиці fail-open: нові ключі не зберігались (lock не записувався, вікно не росло, bucket пропускав). Заповнивши таблицю сміттям, нападник отримував необмежені спроби на свіжу жертву. | `TestAudit14_A5_TableFullFailOpen_Account/_IP` | `417124b`: батчеве витіснення найменш корисних записів; таблиця резервацій відмовляє при переповненні |
| **A5-5** | `internal/ratelimit`, дефолти | З дефолтами (3 невдачі, lock 15 хв, lock «з'їдає» вікно) нападник щоцикл отримував новий бюджет: 3+3 за 30 хв ≥ порогу lockout AD (Samba-стенд 5). | `TestAudit14_A5_ADLockoutNotPrevented` (9 спроб за 30 хв) | `417124b`: повторний lock протягом 24 год подвоює тривалість (до 24 год); одна невдача на «пробації» (2×lock_duration після закінчення) блокує знову — ≤4 спроби в будь-якому 30-хвилинному вікні |
| **A5-6** | `internal/ratelimit` | Невдачі з причинами `anonymous` (ім'я без пароля, до AD нічого не йде) і `upstream_error` (збій каталогу) рахувались як невдачі акаунта: 3 порожні bind'и блокували жертву без жодного звернення до AD; збій AD + повтори застосунку самоблокували користувачів. | `TestAudit14_A5_NonCredentialFailuresLockAccount` | `417124b`: до акаунта зараховуються лише credential-невдачі (той самий перелік, що й для негативного кешу) |
| **A5-3** | `internal/ids` | Витіснення джерел LRU: нападник з MaxSources свіжих адрес (IPv6-ротація, PROXY-заголовок) між пакетами стирав власну історію й лишався під порогами spray/stuffing/enumeration. | `TestAudit14_A5_SourceEvictionClearsAttackHistory` | `89b3352`: витісняються найменш цікаві джерела (найменше спроб, потім найстарші) батчами; джерела активної атаки не витісняються |
| **A3-3** | `internal/vdir`, `internal/events`, `internal/ids/baseline` | Кільцевий буфер обмежував кількість записів, а не їх розмір: base до 1 MiB, 50 000 імен атрибутів, bind-ім'я 262 KB копіювались у кожну подію (100 000 записів = десятки GiB), у baseline і таблиці акаунтів. | `TestAudit14_A3_SearchEventFieldsUnbounded`, `TestAudit14_A3_BindEventAccountUnbounded`, `TestAudit14_A3_RecordFieldSizeUnbounded` | `dc8bebb`: base ≤ 8192, списки ≤ 64 імен (+`attrs_truncated`), bind-ім'я ≤ 1024 до подій/логів/guard; шина обрізає будь-який рядок до 64 KiB; baseline зберігає обрізані значення |
| **A3-4** | `internal/vdir/match.go` | Рівність по DN-атрибутах (`member`, `memberOf`, `manager`) парсила кожне значення кожного запису для кожного терма: 74 терми × 20 значень × 1000 записів = 3,3 с CPU на пошук (×5 з `max_result_size`). | `TestAudit14_A3_DNEqualityORCost` | `5c9957c`: канонічні форми DN мемоізуються на записі — один парсинг на значення; значення з фільтра парсяться один раз через обмежений кеш (`filterDNCache`, 4096 значень ≤ 512 байт, повне скидання при заповненні) — `TestAudit14_A3_FilterDNCacheBounded` |
| **A3-5** | `internal/vdir/directory.go` (paging) | Стан paged results обмежений лише кількістю курсорів (8 × `max_result_size` на з'єднання, без межі в байтах і часі): ~13 MiB на з'єднання × 1024 з'єднань ≈ 13 GiB у гіршому разі, доки з'єднання живе. | `TestAudit14_A3_PagingStateRetention` (вимірювання) | `pagingTTL` 10 хв: покинуті курсори звільняються; залишковий ризик — межа в байтах задокументована в «Залишкових ризиках» |
| **A4-1** | `internal/vdir` (`transform`, `newMember`, replica) | Користувач без значення `rdn_attr` (реалістично для `rdn_attr = mail|userPrincipalName|uid`) отримував реальний DN upstream як віртуальний RDN — також у `member`/`memberUid` груп і репліці — розкриваючи naming context і структуру OU кожному клієнту. | `TestAudit14_A4_Finding_RDNFallbackLeaksUpstreamDN` | `cecadd9`: непрозорий RDN (hex objectGUID або хеш DN) у всіх шляхах |
| **A7-1** | `internal/api/stream.go` | Кількість SSE-стрімів не обмежена: токен `events:read` відкриває тисячі стрімів (≈311 KB + goroutine кожен, назавжди). | `TestAudit14_A7_Finding_StreamNoCap` (300 прийнято) | ключ `api.max_streams` (дефолт 64) → 503 `too_many_streams`; новий стрім без `Last-Event-ID`/`since` починає з останніх 1000 записів |
| **A7-2** | `internal/events/bus.go`, `internal/api/handlers.go` | `GET /v1/events?limit=1` копіював усе кільце (183 MB, 342 мс під м'ютексом шини, який потрібен `Emit` на шляху LDAP); `stream?since=0` відтворював 100 000 записів (31 MB) на з'єднання. | `TestAudit14_A7_Finding_EventsFullRingCopy` | `Bus.Each`/бінарний пошук початку; копіюються лише відповідні записи; backfill стріму порціями по 256 |
| **A6-1** | `internal/events/webhook.go` | HTTP-клієнт webhook слідував редиректам: 307/308 пересилав батч, налаштовані заголовки (API-ключі, Authorization) і HMAC-підпис на довільний Location. | `TestAudit14_A6_WebhookFollowsRedirect` | `c5378df`: `ErrUseLastResponse`, 3xx — помилка без повтору |
| **A6-2** | `internal/tlsutil/ca.go` | `WriteKeyPair` писав через `os.WriteFile`: заздалегідь створений 0644 `server.key` отримував свіжий приватний ключ зі широкими правами; symlink на місці `server.key`/`ca.key` перезаписував ціль. | `TestAudit14_A6_ServerKeyKeepsWideMode`, `_ServerKeySymlinkFollowed`, `_CAKeyDanglingSymlinkFollowed` | `3b8bb5e`: запис у новий O_EXCL temp-файл з потрібним режимом + fsync + rename |
| **A9-2** | `.github/workflows/*` | 35 посилань на сторонні actions за змінними тегами (переміщений тег виконує чужий код у release-job з `id-token`/`packages: write`). | `TestActionsPinnedBySHA` | `6538811`: усі закріплені за SHA (перевірено `git ls-remote`), тег — у коментарі |
| **A9-3** | `Dockerfile`, `build.sh` | Базові образи DHI закріплені за тегом, не за digest; `golang:1.26-alpine` плаваючий. | огляд; digest із публічного build-log DHI: `golang:1.26.10-debian13-dev` sha256:5bff7bbb…7544, `static:20250419-debian13` sha256:c60b3fca…7e55 | **Прийнято** (рішення DECISIONS 2026-10-26 «DHI tags»): digest заморожує security-перебірки образів; digest не перевірений pull'ом (`dhi.io` недоступний). Пом'якшення: Dependabot/Renovate для docker digest — задача власника |
| **A9-4** | налаштування GitHub (поза кодом) | Немає ruleset/branch protection на `main` і захисту тегів `v*`: будь-який writer або витік токена створює тег, і `release.yml` підпише й опублікує його з чинною ідентичністю. | `gh api` → порожньо / 404 | **Прийнято, дія власника**: ruleset на `refs/tags/v*` (обмеження + підпис), required checks на `main`, protected environment для release/image |
| **A10-1** | `internal/config/validate.go` | `allow_cidrs` / `lockdown.allow_cidrs` / `api.token[].allow_cidrs` приймали `0.0.0.0/0` та `::/0` (опечатка `10.0.0.0/0`): усі звільнені від лімітів/lockdown, токен чинний звідусіль; `lockdown.auto` без жодного allow — самоблокування. | `TestAudit14_A10_MissingRules/{*_allow_all_*, lockdown_auto_nobody_allowed}` | `/0` → ERROR, `lockdown.auto` без allow-списків → WARN |
| **A10-2** | валідатор профілю | Для `kind=generic` проксі-профіль без `filter` (SPEC: обов'язковий) відкривав для пошуку й bind'у кожен об'єкт під `bases`. | `_MissingRules/generic_no_filter` | ERROR |
| **A10-3** | `internal/secret`, валідатор | `*_file` міг вказувати на будь-який шлях, зокрема на приватний ключ TLS/CA, salt, файл токена API: вміст став би bind-паролем, надісланим на upstream нападника в обхід маскування `GET /v1/config`. | `_MissingRules/{bind_password_file_is_*,client_bind_password_file_is_api_token_file}` | `validatePathCollisions`: секрет-файл = ключ/salt/токен → ERROR |
| **A10-4** | валідатор, `events.FileSink` | `events.file.path` / `record.file` могли збігатися з CA-ключем, TLS-ключем, salt, mock-файлом: події дописувались би в ключ. | `_MissingRules/{events_file_is_*,record_file_is_salt_file}` | вихідний файл = будь-який вхідний → ERROR; `FileSink` відмовляє не-регулярному файлу/лінку |
| **A8-1** | `internal/vdir/groups.go` | `include` з `@` матчив `userPrincipalName` АБО `mail`; `mail` в AD не унікальний і часто self-writable → користувач додавав себе у віртуальну групу, виставивши mail = UPN включеного адміністратора. | `TestAudit14_A8_GroupInclude_MailImpersonation` | `a9a22e6`: на AD — лише UPN; generic (без UPN) — mail |

### Low

| ID | Компонент | Опис | Відтворення | Статус |
|---|---|---|---|---|
| **A1-3** | `internal/vdir/bind.go` | Bind по honeytoken з порожнім паролем відповідав як anonymous до перевірки пасток — ні події `honeytoken`, ні lock IP. | `TestAudit14_A1_HoneytokenEmptyPasswordIsHit` | виправлено `b1db61f` |
| **A1-4** | `internal/ratelimit` | `allow_accounts`/`lockdown.allow_accounts` у формі UPN або `DOMAIN\user` ніколи не збігались із ключем. | `TestAudit14_A1_AllowAccountsForms` | виправлено `417124b` (`AccountKey`) |
| **A1-5** | `internal/profile/argon2.go`, `internal/config` | Параметри `client_bind.password_hash` не обмежені: `m=4294967295` → OOM на першому bind'і; `m=8` — слабкий хеш; `aldap check` проходив. | `TestAudit14_A1_PasswordHashParamBounds` | виправлено: межі m 8 MiB..1 GiB, t 1..16, p 1..16 у `config.CheckArgon2Costs` (валідатор і парсер) |
| **A1-6** | `internal/vdir/bind.go` | Невдалий bind на `client_bind.dn` на ~200 мс довший (argon2id), ніж на невідомий DN — DN сервісного логіна вгадується за часом. | `TestAudit14_A1_ClientBindTimingOracle` | виправлено: невдалі bind'и вирівнюються до вартості верифікації; поріг — не один замір при компіляції профілю, а ковзне середнє реальних перевірок `client_bind` (вага 1/4, стеля 4× заміру: потік спроб не робить усі невдачі як завгодно повільними). Тест порівнює медіани трьох чергових спостережень зі свіжими паролями (повтор — негативний кеш) без пом'якшення порогу (>100 мс і >25 %) |
| **A2-1** | `cmd/aldapctl` | Керівні символи (CR/LF/ESC) з bind-імені доходили до терміналу в `aldapctl events` і TUI — підробка/стирання рядків на екрані оператора. | `TestAudit14_A2_EventLineNoControlChars` | виправлено: значення з пробілом або недрукованими рунами квотуються (`strconv.Quote`) |
| **A3-1** | `internal/listener` | Глибина BER не обмежена 64 (SPEC §9), діяв дефолт бібліотеки 1000. | `TestAudit14_A3_BERDepthOver64Refused` | виправлено `f574ee7` |
| **A4-2** | `internal/vdir/directory.go` | Panic (`boundsError`) у single-user lookup, якщо `rdn_attr` написаний в іншому регістрі, ніж ключ honeytoken-шаблону (`samaccountname`); з'єднання розривалось; `MatchHoneytoken` не бачив RDN-форму. | `TestAudit14_A4_Finding_HoneytokenRDNAttrCasePanic` | виправлено `cecadd9` + помилка компіляції для пастки без `rdn_attr` |
| **A6-3** | `cmd/aldap/control.go` | `PUT /v1/config` і бекап наслідували режим існуючого файлу (0644 з inline-секретами). | `TestAudit14_A6_ApplyConfigKeepsWorldReadableMode` | виправлено: новий файл ≤ 0640, бекапи 0600 |
| **A6-4** | `internal/config/load.go` | Помилка парсера TOML цитувала токен: `bind_password = hunter` (без лапок) друкував пароль у `aldap check`, логу старту і відповіді `PUT /v1/config`. | `TestAudit14_A6_CheckParseErrorsNoSecret/bare_word` | виправлено: лише рядок, останній ключ і вид помилки, цитати замінено `"…"` |
| **A6-5** | `internal/listener` | Обнулялась лише копія пароля; сирий буфер повідомлення (і дерево BER) зберігали його до GC. | `TestAudit14_A6_WireBufferNotZeroed` | виправлено: сирий буфер обнуляється після обробки; рядок для go-ldap — залишковий ризик (DECISIONS 2026-10-18) |
| **A7-3** | `internal/config`, `cmd/aldap/control.go` | `GET /v1/config` (і bundle) віддавав `client_bind.password_hash` відкрито — офлайн-підбір пароля застосунку. | `TestAudit14_A7_Finding_ConfigGetPasswordHash` | виправлено: тип `secret.Inline` → `***`; `***` на PUT відхиляється |
| **A8-2** | `internal/upstream/health.go` | `health_check=rootdse` (дефолт) читав RootDSE анонімно: DC з вимогою підпису LDAP на plain `ldap://` відмовляв кожному bind'у кодом 8, але сервер лишався `up` без `upstream_down`. | `TestAudit14_A8_Health_RootDSE_MasksRefusedServiceBind` | виправлено: проба `rootdse` робить сервісний bind, якщо задано `bind_dn` |
| **A8-3** | `internal/upstream` | Відмови `strongerAuthRequired`/`confidentialityRequired` звітувались лише як `upstream_error` — код результату губився в `check --online` і WARN-логах, штовхаючи до `tls_insecure_skip_verify`. | `TestAudit14_A8_Check_ServiceBindRefused_NamesCause`, `TestAudit14_A8_Bind_SigningRequired_Diagnostics` | виправлено: `BindError.Error()` для `upstream_error` містить результат LDAP; `check` додає підказку про ldaps/StartTLS |
| **A7-I1..I3** | `internal/api` | I1: 403 `forbidden_source` як оракул валідності токена з недозволеної мережі; I2: дубльовані значення токенів (останній виграє); I3: `/metrics` через IPC ігнорує `metrics.enabled=false`. | `TestAudit14_A7_Info_DuplicateTokenValues`, `_IPCIgnoresMetricsDisabled` | I2 (`Configure` відмовляє) і I3 виправлені; I1 прийнято (оракул потребує валідного токена) |
| **A9-5** | `release.yml` (`image`) | Job `image` працює на `pull_request` (зміни `build.sh`/`Dockerfile`) із `DHI_TOKEN` у env і `packages: write`: PR із гілки того ж репо може викрасти токен (fork-PR секретів не отримують). | огляд workflow | **Відкрито (Low)**: умова `if` лише для push/dispatch або protected environment |
| **A9-6** | `release.yml` | Ім'я тега через outputs → `${{ }}` у `run:` (refname допускає `$()`/`;`). | огляд | виправлено `6538811`: `env:` + перевірка `vMAJOR.MINOR.PATCH[-suffix]` |
| **A9-7** | `Makefile`, `build.sh` | Збірки не відтворювані: `DATE` = годинник, `git describe --dirty`; `SOURCE_DATE_EPOCH` ігнорується (при однакових `-ldflags` два збирання дали однаковий sha256). | два збирання | **Відкрито (Low)**; syft/cosign — плаваючі версії в CI |
| **A10-5** | `internal/config/load.go` | Підключені файли могли перевизначати глобальні таблиці (вимкнути rate limit, ввімкнути API з власним токеном, змінити лог). | `TestAudit14_A10_IncludeOverridesGlobalTables` | include лише `[upstream.*]`/`[profile.*]` (`ErrIncludeScope`) |
| **A10-6** | валідатор | `aldap check` мовчав там, де `run` відмовляє: `client_auth=require` профілю без CA, зовнішній cert профілю не перевірявся, API mTLS на loopback без TLS, `metrics.listen` не-loopback без TLS. | `_MissingRules/{profile_tls_*,api_require_*,metrics_*}` | перевірки додані |
| **A10-7** | валідатор | Немає верхніх меж: `max_request_bytes` 1 GiB, `max_conns_per_ip` 1e9, `nested_depth` 1e6; `max_filter_depth` > 64 тихо обрізається. | `_MissingRules/{max_*,nested_depth_huge}` | стелі й ERROR |
| **A10-8** | валідатор | Ключі іншого типу каналу приймались мовчки (`tls_insecure_skip_verify` на webhook ігнорується); `virtual_base` рівний/під реальним base; вимкнені захисти (`ratelimit.enabled`, `constant_time_bind_fail`, детектори IDS, `audit_service_account`) без попередження. | `_MissingRules/{*_channel_*,virtual_base_*,*_disabled,*_off}` | ERROR для чужих ключів і `virtual_base`, WARN для вимкнених захистів |
| **A10-10** | `internal/config/load.go` | Явні нулі (`retry.max=0`, `queue_size=0`, `batch_size=0`, `timeout="0s"`) тихо замінюються дефолтами. | тест (знято) | **Прийнято**: нуль = «за замовчуванням» задокументовано в `docs/config.md`; безпечного значення «0» ці ключі не мають |
| **A10-11** | `internal/secret`, читачі файлів | `*_file` без перевірки регулярного файлу й ліміту розміру: FIFO підвішує `check`/старт/`PUT dry_run`, великий файл читається цілком. | `TestAudit14_A10_FIFODoesNotHang`, `_LargeFileCapped` | секретні файли: лише регулярні, ≤ 64 KiB, `O_NONBLOCK`; **частково** — читачі PEM/mock/template лишились без ліміту |
| **A10-12** | `internal/config/env.go` | `X` і `X_FILE` одночасно в env — тихо виграє останній (SPEC §3.2: помилка). | `_EnvTwoSecretSources` | `ErrMultipleSources` |
| **A10-13** | `internal/config/env.go` | Таблиці `my-app` і `my_app` мають одну env-назву — перевизначення потрапляло недетерміновано. | `_EnvAmbiguousTableName` | `ErrAmbiguousTable` |
| **A10-14** | `internal/secret` | Тексти помилок проби файлу розрізняють «немає / каталог / немає прав» — оракул існування шляху для читача `aldap check`/admin API. | тест (знято) | **Прийнято (Low)**: admin = оператор; оракул потребує права писати конфіг |

### Info (без змін коду або лише документація)

- **Б (відповідність ТЗ, `docs/TRACEABILITY.md`):** 373 вимоги — 351 виконано, 14 частково, 8 свідомо змінено, 0 не виконано (SEC-05 після аудиту — виконано). З 49 сценаріїв TESTING.md: 31 покритий повністю, 16 частково, **немає тесту** лише для №15 (constant-time bind: статистичний тест медіан <10 %; є лише детермінований pad) — прогалина тестів, не коду. Схема подій `events.schema.json` не має `additionalProperties:false` під `data` і не описує `data` для 17 із 30 типів (мутація: зайве поле `data` у `op_denied` не ловиться) — прогалина контролю відповідності; `config.md` ↔ код і `openapi.yaml` ↔ маршрути (метод/шлях/scope) синхронізуються в обидва боки.
- A1: колізії ключа між доменами (`x@a` vs `x@b`, `CORP\x` vs `OTHER\x`) — одна жертва може бути заблокована через іншу з тим самим sAMAccountName в іншому домені; один ALDAP обслуговує один домен.
- A3: обрана ідентичність зберігається після StartTLS (RFC 4513 §3.1.1 дозволяє) — зафіксовано в DECISIONS; довірений PROXY-пір повністю визначає адресу клієнта (включно з `allow_cidrs`) — властивість протоколу, задокументовано в `docs/proxy-protocol.md`; `on_overflow=block` зупиняє goroutine з'єднання — за конфігурацією; replica тримає весь віртуальний каталог у пам'яті — за дизайном; 1 MiB wire-фільтр коштує ~0,3 с декомпіляції до текстових лімітів — обмежено `search_rps`.
- A4: `memberOf` в `attrs.allow` змушує тягнути реальний `memberOf` з AD (не віддається); виключені/комп'ютерні акаунти можуть bind'итись при `require_membership=false` (SPEC робить членство опційним — задокументовано в `docs/vdir.md`); `members.bases` ширше за `profile.bases` виводить RDN поза bases; `:dn:` на дозволеному атрибуті прокидається (не підтверджено на AD); фільтрація по маскованому атрибуту за оригіналом — SPEC §4.6; бінд-імена `<SID=…>`/`<GUID=…>` прокидаються як FormAccount при порожньому `default_domain` — потрібен пароль (не підтверджено).
- A6: inline-секрети (`secret.Inline`) лишаються в `d.cfg` на час життя процесу (потрібні для `GET /v1/config` round-trip); API без recover-обгортки — `net/http` друкує значення panic у Debug; `Duration.UnmarshalText` відлунює значення; IPC-сокет: вікно umask між `ListenUnix` і `Chmod` на тимчасовому імені (не підтверджено).
- A8: `ldap://h:0`/`:99999` проходять парсинг (падають на dial); валідатор не відхиляє `?query`/`#frag` у `servers` (відхиляє `ParseServerURL` при старті); user bind з тайм-аутом повторюється на наступному DC (можливий подвійний badPwdCount); один `tls_server_name` на всі `servers`; аудит сервісного акаунта не бачить `adminCount`, `primaryGroupID`, well-known SID і локалізовані назви груп — рекомендації в «Залишкових ризиках».
- A2: кастомні шаблони Telegram з `template_dir` надсилаються без екранування (задокументовано в `docs/notify.md`); наївний `body_template` без `json` ламається на `"` і скидається з `ResultError` (задокументовано); під час активної атаки навіть `honeytoken` потрапляє в digest (`notify.Handle`) — затримка алерту до `digest_interval`.

## Перевірки за областями (стисло)

| Область | Перевірено | Результат |
|---|---|---|
| А.1 Автентифікація | unauthenticated bind (10 форм імен × порожній/nil пароль) — ніколи не йде в upstream, сесія не надається; пароль з NUL/пробілів/не-UTF-8/60 KiB–512 KiB — передається байт у байт, префікс не автентифікує; argon2id t=3/m=64 MiB/p=4, constant-time; негативний кеш — сіль на процес, лише credential-невдачі, успіх ніколи не кешується | 1 High, 1 Medium, 4 Low (виправлено) |
| А.2 Ін'єкції | усі upstream-фільтри — AST + серіалізатор RFC 4515 (`*`, `()`, `\`, NUL, C0); RDN/DN — RFC 4514 (`EscapeRDNValue`); віртуальний DN з `*` не матчить усіх; зворотний напрямок (значення з upstream у DN) — екранується; Telegram MarkdownV2 екранується повністю, email — Q-encoding/quoted-printable (CRLF не інжектується), webhook/Virola — `encoding/json`; JSONL/syslog/SSE/webhook-батчі — один запис на кадр | 1 Low (aldapctl) |
| А.3 Протокол і DoS | довжина перевіряється до читання тіла, 2^31..2^63/indefinite відкидаються, slowloris закривається дедлайном на повідомлення, fuzz 1,2 M виконань без падінь; 33-тє з'єднання/IP відхиляється, глобальний ліміт на accept(), TLS-handshake під first-packet deadline; StartTLS: буферизовані байти → розрив, небуферизовані ламають handshake; PROXY: недовірений → розрив + подія, фрагментований/TLV-сміття/>4096 — ок; paging cookie 128 біт, прив'язана до з'єднання | 1 High, 3 Medium, 1 Low |
| А.4 Обхід vdir | 28 варіантів base/scope → upstream отримує лише `bases`; `*`/`+`/`1.1`/`;binary`/`;range`/OID — лише allowlist; 29 пар denied-фільтрів (вкл. `(!(denied=*))`, `(!(!(…)))`, extensible, `:dn:`) — ідентичні результати без оракула; комп'ютери/вимкнені/exclude не прослизають через пошук, групи, include, `require_membership`, replica, ttl; усі write/compare/extended → відмова + `op_denied`, інвентар викликів go-ldap: лише Bind/Search/StartTLS | 1 Medium, 1 Low |
| А.5 Rate limit/IDS | reload зберігає стан; профілі ділять лічильники; `allow_cidrs` лише IP-ліміти; honeytoken-lock поважає `allow_cidrs`; IPv4-mapped IPv6 нормалізується; недовірений PROXY відкидається; заблоковані bind'и живлять детектори | 2 High, 4 Medium |
| А.6 TLS і секрети | мін. TLS 1.2 усюди, набори шифрів — `SPEC.md` §43.3, перевірка сертифіката upstream + SNI + IP SAN, `tls_insecure_skip_verify` лише явно з WARN+подією, StartTLS без fallback; API без TLS поза loopback відхиляється двічі; notify — без редиректів, URL без токена в помилках; IPC 0600; record 0600 + Lstat; bundle 0600; матриця `TestNoSecretsInOutput` і таблиця обнулення — у звіті субагента | 2 Medium, 3 Low |
| А.7 API | повна матриця маршрут × scope збігається зі SPEC §7 і `x-scope`; HEAD/OPTIONS/PATCH/TRACE/нормалізація шляху — без обходу; токен лише в `Authorization: Bearer`; `X-Forwarded-For` не читається; rate limit до авторизації; `MaxBytesReader` 4 MiB; `api_call` для всіх викликів з 401/403/429 | 2 Medium, 1 Low, 3 Info |
| А.8 Upstream | referrals не слідуються (wire-тест з пасткою-слухачем: 0 з'єднань); URL без userinfo/path/query; bind-only пул ніколи не шукає; invalidCredentials не повторюється на іншому DC; paged cookie не переносяться між DC; `tls_ca_file` виключає системні корені | 1 Medium, 2 Low |
| А.9 Ланцюг постачання | govulncheck недоступний (проксі блокує `vuln.go.dev`) — прямі залежності звірені з базою advisories (0 діючих), `go1.26.10` = найновіший 1.26.x; ліцензії: 0 copyleft у 36 модулях; Dockerfile non-root, без shell, read-only; `aldap.service` має всі директиви §10.4 + додаткове посилення (`systemd-analyze security` = 1.4 OK); два збирання → однаковий sha256; секретів у дереві й останніх 50 комітах немає; cosign-команда верифікації в `docs/release.md` збігається з workflow | 1 High, 3 Medium, 3 Low |
| А.10 Конфіг | невідомі ключі → ERROR на всіх рівнях (54 опечатки, включені файли, env); усі дефолти SPEC §3.4 (124 ключі) збігаються з кодом і `docs/config.md`; `ALDAP_*` не обходить WARN і валідатор; парсер TOML не відлунює пароль (окрім bare-word, виправлено A6-4) | 4 Medium, 9 Low, 1 Info (A10-9: toml приймає ключі в іншому регістрі й застосовує їх — прийнято) |

## LDAP signing / channel binding (A8, Windows Server 2025)

Поведінка ALDAP (лише simple bind, без SASL) проти DC з дефолтами Windows Server 2025 (підпис LDAP вимагається, channel binding «When supported»):

| Транспорт до DC | Сервісний bind | User bind | Health `rootdse` |
|---|---|---|---|
| `ldaps://` | приймається (TLS задовольняє вимогу цілісності; CBT не стосується simple bind) | приймається | приймається |
| `ldap://` + `starttls = true` | приймається | приймається | приймається |
| `ldap://` plain | **відмова, resultCode 8 `strongerAuthRequired`** (`00002028 … integrity checking …`) → після A8-2/A8-3: сервер `down`, `check --online` називає код і підказує ldaps/StartTLS | відмова 8 → `bind_fail{upstream_error}` з кодом у WARN; клієнту `invalidCredentials`; без повтору й негативного кешу | анонімний RootDSE приймається (підпис вимагається для bind'ів) — ⁉️ не підтверджено на живому DC 2025 |

Джерела: learn.microsoft.com/windows-server/identity/ad-ds/ldap-signing; KB4520412 / ADV190023 (`ldap-session-security-settings-requirements-adv190023`); KB935834. Сторінки Microsoft читались через пошукові фрагменти (проксі середовища блокує learn/support.microsoft.com) — позначено ⁉️ у `docs/upstream.md`.

## Залишкові ризики та ручний чекліст

Що не закрито в коді й чому:

1. **Паролі в пам'яті до GC.** Рядок, який приймає `go-ldap.Bind(string)`, не обнулити; дерево BER (`ber.Packet`) зберігає копії до GC. Прийнято (DECISIONS 2026-10-18 «Password memory»); сирий буфер і копія обнуляються.
2. **Paging state без межі в байтах.** 8 курсорів × `max_result_size` × з'єднань; TTL 10 хв додано. Оператор обмежує `server.max_connections`, `limits.max_result_size`, `limits.max_conns_per_ip`.
3. **Довірений PROXY-пір** визначає адресу клієнта повністю, включно з `allow_cidrs` і `lockdown.allow_cidrs`. Компрометація Traefik = компрометація per-IP захисту (`docs/proxy-protocol.md`).
4. **Блокування акаунта жертви** 3 невірними паролями — властивість механізму (SPEC); `allow_accounts` для сервісних, `lock_response`, ескалація lock подовжує недоступність і для жертви.
5. **`locks:write` і `admin`** можуть заблокувати будь-який IP/акаунт або ввімкнути lockdown — за дизайном; усі виклики аудитуються (`api_call`).
6. **Admin-токен читає файли** через `include`/`*_file` та існування шляхів через `dry_run` — admin = оператор; обмеження `include` текою конфігу — див. А.10.
7. **A7-I1..I3** (оракул 403, дублі токенів, `/metrics` через IPC) — прийнято як Low/Info.
8. **Аудит сервісного акаунта** не покриває `adminCount=1` і прав, наданих не через чотири адміністративні групи. Основна група, сталі SID, перейменовані й локалізовані групи — закрито в 38b-3 (0.87.0).
9. **Постачання:** digest-піни DHI (A9-3), ruleset/захист тегів GitHub (A9-4), `image`-job на PR (A9-5), відтворюваність збірки (A9-7) — відкриті/прийняті, див. таблицю.
10. **Читачі файлів без ліміту** (A10-11 частково): CA/cert/mock/template читаються `os.ReadFile` без обмеження розміру — довіряється оператору, який пише конфіг.

Ручний чекліст для власника (потребує реального стенду):

- [ ] **AD / Windows Server 2025**: `aldap check --online` проти DC з «Require signing» по `ldap://` → очікувано помилка з кодом 8 і підказкою; по `ldaps://` і `starttls` — ок; анонімне читання RootDSE по 389 — перевірити, чи дозволене (клітинка ⁉️ вище).
- [ ] **AD**: перевірити, що після 3 невірних паролів `badPwdCount` = 3 і `lockoutTime` = 0; повторити через `lock_duration` — одна невдача має заблокувати знову на 30 хв (ескалація).
- [ ] **AD**: `audit_service_account` на акаунті з primaryGroupID = 512 (Domain Admins як primary group) — попередження й `insecure_config` (з 0.87.0).
- [ ] **Застосунок**: власний CA / перевірка сертифіката (SPEC §14); формат paged cookie; поведінка при `sizeLimitExceeded` для `(memberOf=…)` у каталогах > `max_result_size`.
- [ ] **Podman/systemd**: socket activation, `User=`, Quadlet під systemd — `docs/podman.md`.
- [ ] **Windows**: named pipe ACL, Event Log, `kardianos/service` на Server 2012 R2 — `docs/windows.md`.
- [ ] **Контейнер**: запуск під `deploy/seccomp.json` з `--read-only --cap-drop ALL --user 65532` (див. А.9).
- [ ] **IPS/ITSM**: webhook-приймач повертає 3xx → батч не пересилається (помилка в логах), HMAC перевіряється.

## Фінальний незалежний прохід (субагент лише з кодом і SPEC.md)

Субагент без доступу до цього документа отримав worktree від `main` (до виправлень Stage 14), тож частина його знахідок (FP-3, FP-4, FP-5, FP-7 у частині `baseline.reported`, розмір події, FP-9, FP-10) описує вже виправлений код: його PoC-тести повторно запущені на поточній гілці й проходять. Нижче лише знахідки, що відтворюються на поточному коді.

| ID | Серйозність | Компонент | Опис | Відтворення | Виправлення |
|---|---|---|---|---|---|
| **FP-1** | **Critical** | `internal/vdir/directory.go` (`search`) | Пошук не перевіряв стан bind: клієнт, який не робив bind (або чий bind невдалий), при `anonymous_bind=false` читав увесь віртуальний каталог (UPN, mail, групи, honeytoken-записи). SPEC §4.3: анонімна сесія не має прав. | `TestFinalPass_UnboundSearchRefused/OverTCP/FailedBindThenSearch` (22 записи отримані без bind через реальний TCP) | `sec:` коміт цього етапу: `requireBind` → `strongAuthRequired` + `op_denied{op=search, reason=not_bound}`; RootDSE/subschema, honeypot, `anonymous_bind=true` не змінені; `Directory.Test/Evaluate` працюють як bound-сесія. Регресійні тести `TestAudit14_FP1_*`, `TestDaemon_TLSTermination` (після невдалого bind пошук відхиляється) |
| **FP-2** | **High** | `internal/listener/message.go` (`parseMessage`) | Запит 1 MiB (у межах `max_request_bytes`) із 520k порожніх імен атрибутів: декодер алокував 192 MiB (×194) і ~1,6 с CPU до автентифікації; 32 з'єднання з IP — ~6 GiB. | `TestFinalPass_ParseMemoryAmplification` (×194) | `sec:` коміт: `scanBER` — прохід без алокацій перед декодером (глибина 64, довжини, ≤ 10 000 елементів); `TestAudit14_FP2_*` (пам'ять ≤ розміру запиту, межа елементів, узгодженість зі глибиною декодера, сміття); тести A3, що вимірювали «необмежений» розмір, оновлено на межу |
| **FP-6** | **High** | `internal/api/handlers.go` (`lockKey`) | Ручний lock акаунта через API/aldapctl/IPS зберігався як `ToLower(key)`, а bind рахується за `ratelimit.AccountKey` (без realm/домену): lock від UPN із подій не діяв. | `TestAudit14_FP6_AccountLockKeyIsTheBindKey` (до виправлення: «stored as alice.adams@test.aldap», 3 lock'и на один акаунт) | `sec:` коміт: ключ нормалізується `ratelimit.AccountKey` для POST і DELETE; старий тест `TestLocks_CreateListDeleteLockdown` закріплював помилку (`test\jdoe`) — очікування змінено на `jdoe` |
| FP-10 | — | `internal/listener` (BER) | **Не підтверджено.** PoC субагента будував вкладеність через `AppendChild` до додавання дочірніх елементів, тож у проводі був один рівень. Правильно побудований 200-рівневий пакет відхиляється («nesting depth 64 exceeds maximum 64»). | `TestAudit14_FP2_ScanAgreesWithDecoder` (глибини 60–70 + 200) | не потрібне; обмеження глибини тепер ще й у `scanBER` |
| **FP-7b** | **Medium** | `internal/ids/indicators.go` (`evictIndicator`) | При повній таблиці індикаторів (100 000) кожен новий ключ евікував один запис після скану всієї таблиці з `math.Pow` на запис: 23 мс на bind під глобальним mutex IDS, через який проходить кожен bind. Потрібні сотні тисяч адрес-джерел (IPv6-ротація, ботнет). | `TestFinalPass_EvictSourceIsLinear` → `TestAudit14_FP7_FullIndicatorTableIsAmortized` (до виправлення 4,5 мс/bind при 30 000) | `sec:` коміт: пакетна евікція 1 % за один прохід; `TestAudit14_FP7_EvictionKeepsHighScores` — високі бали (honeytoken) переживають потік свіжих адрес. Залишок: пауза десятки мс раз на ~1000 нових ключів |
| FP-8 | Medium → прийнято + WARN | `internal/vdir/bind.go`, `internal/config` | Bind за UPN/`DOMAIN\user`/sAM не застосовує `filter`/`exclude_filter` при `require_membership=false` (дефолт); форма віртуального DN застосовує. За SPEC §4.3 це задум. | `TestFinalPass_ExcludedAccountCanBind` (відтворюється, поведінка за ТЗ) | Прийнято в `DECISIONS`; `aldap check`/валідація попереджає, коли `exclude_filter` або нестандартний `filter` задані без `require_membership = true` (`TestValidate_MembershipWarningScope`). Ручний чекліст: профілі з `exclude_filter` мають вмикати `require_membership` |
| FP-9 | — | `internal/vdir/bind.go` | **Не підтверджено.** PoC порівнював ключ guard до identity lookup для чотирьох форм; після `Rekey` ключ канонічний. Повний шлях: 5 написань одного акаунта (UPN, bare, `DOMAIN\user`, віртуальний DN при `rdn_attr=cn`, UPN у верхньому регістрі) дають рівно 3 спроби до каталогу при `max_failures=3`. | `TestAudit14_FP9_FourSpellingsOneBudget` | не потрібне |

Не підтверджено (код-рев'ю субагента без PoC; тест, що падає, не написано, у таблицю знахідок не входять):

- Блокування акаунта без урахування IP — DoS «3 невдачі з будь-якого IP на 15 хв» (за задумом SPEC §9: блок ALDAP раніше за lockout AD; пом'якшення — `allow_accounts`, `ratelimit.allow_cidrs`).
- Honeytoken-bind блокує IP на 24 год: спільний IP застосунку, якого немає в `ratelimit.allow_cidrs`, ставить застосунок в outage (відомий компроміс, описаний у `docs/security.md`).
- Змішані local+upstream терми в `Or/Not` дають повний пейджинг (на поточному коді обмежено `limit+1`, A3-2); накопичення upstream-відповідей у replica sync.
- `events.hash_accounts` хешує лише поле `account`; `data.key`, `data.account`, `filter_norm` лишаються відкритим текстом. Закрито у Stage 38b: імена в полях `data` приховуються (`docs/events.md`).
- `intrusion.honeytoken.enabled=false` лишає lock на 24 год (`vdir.New` підставляє дефолт).
- IP-ключі лімітів — per-/128: IPv6-ротація обходить IP-ліміти (залишковий ризик, див. нижче).
- CI: `golangci-lint@latest`/`go-licenses@latest` у Makefile, `version: latest` в golangci-lint-action, образи `:latest` у compose; `release.yml` на `pull_request` дає job `image` доступ до `DHI_TOKEN` (A9-5). Субагент читав `main`, де Actions були на плаваючих тегах — на гілці аудиту вони закріплені за SHA (A9-2).

## Статус етапу

| Вимога ТЗ | Статус |
|---|---|
| Critical/High виправлені окремими `sec:` комітами з регресійним тестом | виконано (1 Critical + 7 High; FP-1, FP-2, FP-6 — коміти `471d973`, `0e6b49f`, `8ffffb3`) |
| Medium виправлені або прийняті з обґрунтуванням | виконано (прийнято: A9-3, A9-4, FP-8) |
| `docs/THREAT_MODEL.md`, `docs/AUDIT.md`, `docs/TRACEABILITY.md` | виконано |
| Фінальний незалежний прохід (субагент лише з кодом і SPEC.md) | виконано; знайдено 1 Critical + 2 High + 2 Medium, що відтворюються; решта — вже виправлене, не підтверджене або прийняте (розділ вище) |
| Повний `make ci` локально | `gofmt`, `go vet` (з тегом `integration`), `golangci-lint` 0, `windows-ctl`, unit `-race` (20 пакетів), integration `-race` (20 пакетів) — зелені. Не виконано в сесії: `govulncheck` (`vuln.go.dev` недоступний), `licenses` (go-licenses падає на Go 1.26: «net/http/httptest does not have module info»; `go.mod` відносно `main` не змінений), `shellcheck` (не встановлений; shell-скрипти відносно `main` не змінені). Ці три кроки мають пройти в GitHub CI на PR |
| Нічний fuzz і samba через `workflow_dispatch` | **не виконано** — у сесії немає доступу до запуску workflow; запустити вручну (Actions → fuzz, Actions → samba). Локально: `FuzzParseMessage` 30 с чисто після `scanBER` |
| PR у `main` | відкрито; не зливається агентом |

---

# Stage 16 — незалежний аудит `profile.<name>.sources`

## Метод

- Субагент без доступу до цього документа й до історії розробки отримав worktree на коміті функції (`15e179b`) і на базовому коміті (`0797f93`) для порівняння. Він мав код, `SPEC.md` і ТЗ етапу. Завдання: знайти кожне місце, де читаються користувачі чи піддерева профілю, і спробувати обійти фільтр джерела. Кожну знахідку він підтверджував PoC-тестом.
- Знахідки F1, F2 і F4 виправлені комітом `b988628`. На кожне виправлення є регресійний тест, який перевірено мутаційно: на коді до виправлення тест падає, на новому проходить.
- F2 додатково відтворено на Samba AD (`TestSamba_UPNConfusion`). Зі старим кодом `TEST\kim.king` з паролем `svc-aldap` проходив навіть з `require_membership = true`.
- Другий незалежний прохід: окремий субагент без доступу до цього документа атакував виправлення `b988628` (pinning bind, порівняння DN, `groupBaseMembers`, mock) у власному worktree. Він знайшов V1–V4. Кожну знахідку відтворено PoC-тестом, виправлено, і регресійний тест перевірено мутаційно: на коді до виправлення падає, на новому проходить. Обходу pinning через ім'я bind (27 варіантів написання) він не знайшов.
- Третій незалежний прохід: новий субагент без доступу до цього документа атакував виправлення V1–V4 (`52ebace`): читання баз фільтрованих джерел, `dropFiltered`, `scopedTarget`, згортання DN, mock. Він знайшов W1 і W2 (Low). Обидві відтворено PoC-тестами, виправлено, регресійні тести перевірено мутаційно. Обходу розміщення записів через написання DN цілі, бази пошуку чи бази групи він не знайшов.

## Місця застосування (перевірені аудитом)

| Місце | Фільтр джерела | Висновок |
|---|---|---|
| Пошук і читання клієнта, пейджинг, TTL-кеш (`directory.go` `splitFilter` → `scoped`, `fetchUsers`) | так, `Restrict` для кожного джерела; записи під іншим фільтрованим джерелом відкидаються (`dropFiltered`) | OK; V3 виправлено |
| Репліка (`replica.go` `SyncReplica`, `replicaUsers`) | так; `dropFiltered` під час синхронізації | OK |
| Bind за віртуальним DN, `require_membership` (`bind.go` `lookupUser`) | так (`scopedTarget`: ціль розміщується за обома написаннями бази фільтрованого джерела) | OK; F2 (старіша) виправлена, V2 і V3 виправлені |
| Ключ rate limit (`bind.go` `resolveIdentity`, тепер лише для UPN; `pinAccount` для `DOMAIN\user`/голого імені) | ні: кожне піддерево профілю, а якщо акаунт там не знайдено — `AccountBases` (як `pinAccount`); лише атрибут ідентичності | Клієнту не повертається; V1 виправлено; DECISIONS «Sources: bind identity», «User bind: account DN» |
| `members.bases` (`groups.go` `groupBaseMembers`, також типові бази груп) | всередині фільтрованого джерела — так; навколо — записи під фільтрованими джерелами відкидаються (за налаштованим написанням бази і за написанням каталогу), джерело шукається зі своїм фільтром | F1 і V3 виправлено |
| Читання баз фільтрованих джерел (`filtered.go` `filteredSources`) | ні: base-читання самого контейнера без атрибутів (`1.1`) | Лише DN контейнера; кеш 5 хв. noSuchObject, відсутній запис чи нерозібраний DN — відмова пошуку незалежно від попередніх читань (повтор через 30 с; W1); інша помилка зберігає попереднє читання (повтор через 30 с), без нього — відмова |
| `ad_groups` (`adGroupMembers`) | так (`searchScoped`) | OK |
| Обхід generic-груп (`walkGroup`): читання групи й `objectClass` учасників | ні (лише об'єкти груп) | Нічого не віддається клієнту; OK |
| Обхід generic-груп: розв'язання DN учасника | так (base scope); DN поза джерелами нічого не дає | OK |
| `include` за DN, UPN, sAMAccountName (`findAccount`) | так | OK |
| Тестовий endpoint, `check --as-client` (`test.go` `Test`) | так; текст фільтра лише в admin-scope | OK |
| Тіньові правила (`test.go` `Evaluate`, `record.go` `buildShadow`) | так; тіньова база поверх фільтрованого джерела — помилка | OK; F1 щодо написання DN виправлено |
| Перевірки перекриття (`profile/sources.go`, `config/validate.go`) | порівняння DN | F1 виправлено |
| Ключ TTL-кешу (`cache/ttl.go` `Key`), відбиток конфігурації (`cmd/aldap/cache.go`) | ключ містить нормалізований фільтр; відбиток — `Sources` | OK, колізій немає |
| `check --online` (`check.go` `profileBases`), `/v1/profiles`, aldapctl, TUI | лише base і ознака `filtered` | OK |
| Honeytoken DN (`profile/groups.go`) | синтетичний запис | OK |

## Знахідки

| ID | Серйозність | Статус | Опис | Виправлення і тести |
|---|---|---|---|---|
| **F2** | **Medium** (старіша: є на `0797f93`) | виправлено | `DOMAIN\user` і голе ім'я переписувалися в `user@default_domain`. AD прив'язує такий UPN до власника явного `userPrincipalName` (MS-ADTS 5.1.1.1.1), а `require_membership` перевіряв акаунт із sAMAccountName `user`. Пароль одного акаунта автентифікував сесію як інший, і `bind_ok` містив чужий `upstream_dn`. Потрібен лише той, хто може задати UPN (делегований адміністратор OU). | `pinAccount`: пошук `(sAMAccountName=user)` (`uid`) без фільтрів профілю під `base_dn` і піддеревами профілю поза ним, bind DN знайденого акаунта, `require_membership` за тим самим DN. Жодного або кілька акаунтів → відмова до bind в upstream. `default_domain` не діє, `aldap check` попереджає. `SPEC.md` 1.2, DECISIONS «User bind: account DN». Тести: `TestBind_UPNConfusion` (4 комбінації `require_membership` × `sources`), `TestBind_PinsAccount`, `TestBind_AccountOutsideSubtrees`, `TestNormalizeBindName`, `TestAccountBases`, `TestValidate_DefaultDomainNoEffect`, `TestSamba_UPNConfusion` |
| **F1** | **Low** | виправлено | Належність до піддерева визначалася порівнянням рядків DN, а `#hex`-значення не можна порівняти з рядковим записом. Фільтроване джерело, база групи чи `bases`, записані через OID (`2.5.4.3=`), довгі імена (`commonName=`) або `#hex`, ALDAP не впізнавав, а каталог розв'язував. Користувачі фільтрованого джерела потрапляли в групу чи пошук без фільтра; валідатор це пропускав. | Порівняння DN зводить OID і довгі імена типів RFC 4519 до коротких, згортає регістр (через верхній і нижній) і повноширинний ASCII. `#hex` у піддеревах профілю з фільтрованим джерелом — помилка валідації й `Compile`. Бази груп відкидають записи під кожним фільтрованим джерелом, а не лише під вкладеними. DECISIONS «DN comparison». Тести: `TestDN_EqualCanonical`, `TestDN_HasHex`, `TestSources_Rejected` (8 нових випадків), `TestCompile_Sources`, `TestSources_DNSpellings` (обгортка апстріму, що розв'язує псевдоніми, включно з невідомим ALDAP `x-dc`) |
| F3 | Info | прийнято | Повтор того самого піддерева в `bases` раніше був допустимий, тепер це помилка валідації. Старий конфіг з таким повтором не проходить `check` і reload, але працююча конфігурація зберігається (закрита відмова). | DECISIONS «Sources: overlap»; уточнено «Sources: base_dn» |
| F4 | Info (старіша) | виправлено | Mock-upstream обчислював фільтр двозначно: `(!(in-chain))` давав TRUE, тож `exclude_filter` з in-chain правилом у mock-режимі нікого не виключав. | `entry.evaluate`: тризначна логіка RFC 4511 §4.5.1.7 для mock. DECISIONS «Mock: three-valued filters». Тести: `TestEntryEvaluate`, mock-сценарій у `stage5_test.go` |
| F5 | Info | прийнято | Пошук ідентичності для ключа rate limit проходить фільтровані джерела без їхнього фільтра. До клієнта нічого не доходить, але sAMAccountName акаунта поза вибіркою може потрапити в дані guard/IDS. | DECISIONS «Sources: bind identity» |
| F6 | Info | прийнято | Текст фільтра джерела видно лише в admin-scope (`upstream_requests`, `effective_filter` тестового endpoint) — та сама область, що `GET /v1/config`. | DECISIONS «Sources: exposure» |
| **V3** | **Low/Medium** | виправлено | База фільтрованого джерела з символом, який каталог ігнорує (м'який перенос U+00AD, BOM, U+200B; так само інша нормалізація), для каталогу означала те саме піддерево, а для ALDAP — інше. Групи з `members.bases` навколо джерела показували користувачів, яких фільтр джерела відкидає. Якщо таке написання стояло в суфіксі (`DC=te<U+00AD>st`), перевірка перекриття конфігурації не спрацьовувала, і незафільтрована база віддавала таких користувачів у самому списку. | Записи розміщуються за написанням бази, яке повертає сам каталог (base-читання, `filteredSources`). Записи під іншим фільтрованим джерелом відкидаються в кожному запиті (`dropFiltered`: `fetchUsers`, `lookupUser`, `searchScoped`, `SyncReplica`, `groupBaseMembers`). Явна ціль розміщується за обома написаннями (`scopedTarget`). Тести: `TestSources_IgnorableSpelling`, `TestSources_IgnorableSuffix`, `TestSources_FilteredReadFails`, `TestSources_NoFilteredNoRead`. DECISIONS «Sources: directory spelling» |
| **V2** | **Low** | виправлено | `foldRune` (верхній, потім нижній регістр) склеював İ, ı, I та i. Простий case folding (RFC 4518, каталог) їх розрізняє. Акаунт у контейнері `OU=Kıev` проходив `require_membership` профілю з базою `OU=Kiev`; так само розв'язувалися DN учасників груп та `include`. | İ (U+0130) і ı (U+0131) не згортаються. `TestFoldRune_WithinSimpleFold` перебирає всі кодові точки: згортка не виходить за орбіту простого case folding (крім повноширинних форм ASCII). `TestBind_TurkishIOutsideBase` (каталог зі згорткою go-ldap `EqualFold`). DECISIONS «DN comparison» |
| **V1** | **Low** (старіша) | виправлено | Акаунт під `base_dn`, але поза піддеревами профілю, з префіксом UPN, що відрізняється від sAMAccountName, мав два бюджети невдалих спроб: `DOMAIN\user` шукався в `AccountBases`, UPN — лише в піддеревах профілю. До каталогу доходило 6 хибних паролів при `max_failures = 3`. | `resolveIdentity`: акаунт, не знайдений у піддеревах профілю, шукається в `AccountBases`. Для знайдених запити не змінилися (golden без змін). `TestBind_OneBudgetAcrossForms`. DECISIONS «Sources: bind identity» |
| **V4** | **Low** (лише mock) | виправлено | Mock обчислював як False `:dn:`, атрибути, названі OID або довгим ім'ям (`2.5.4.11`, `organizationalUnitName`), extensible без правила (`(ou:=x)`) та значення з іншими пробілами. Під NOT `exclude_filter` такі записи пропускав. | `entry.evaluateLeaf`: `:dn:` з рівністю перевіряється за RDN запису; імена й OID атрибутів RFC 4512/4519/4524/2798 зводяться до одного; невідомий числовий OID і `:dn:` з правилом дають Undefined (mock нікого не показує); незначущі пробіли RFC 4518. `TestMock_ExcludeSpellings`. DECISIONS «Mock: three-valued filters» |
| **W1** | **Low** | виправлено | Відповідь noSuchObject на base-читання бази фільтрованого джерела вважалася порожнім джерелом. Каталог дає noSuchObject і для контейнера, який ACL сервісного акаунта приховує, тоді як записи під ним видно з батьківського піддерева. Тоді `dropFiltered` не мав написання бази, і групова база навколо джерела (`members.bases`) повертала користувачів, яких фільтр джерела відкидає. | `filteredSources`: noSuchObject, нуль або кілька записів і нерозібраний DN — `errFilteredBase`, відмова пошуку незалежно від попередніх читань, повтор через 30 с; транзитна помилка зберігає попереднє читання з повтором через 30 с. `TestSources_HiddenFilteredBase`, `TestSources_FilteredRetry`. DECISIONS «Sources: directory spelling» |
| **W2** | **Low** (лише mock) | виправлено | Mock порівнював extensible без правила на DN-атрибутах (`(memberOf:=CN=X, OU=Y)`) і `objectCategory` як рядки, а не як рівність (DN, ім'я класу); з кількох імен атрибута (`cn`/`commonName`) брав значення лише першого. Під NOT `exclude_filter` такий запис пропускав. | `entry.leafAs`/`assertEqual`: `(attr:=v)` — та сама рівність, що `(attr=v)`; значення DN, що не розбирається, — Undefined; значення під усіма іменами атрибута. `TestMock_RulelessDNExclude`. DECISIONS «Mock: three-valued filters» |

Спроби обходу, що не вдалися (аудит): клієнтські фільтри з OR, NOT, absolute true/false, extensible match (включно з `:dn:`), memberOf на реальні й віртуальні групи, `distinguishedName`, `objectGUID`, `*` в RDN; бази пошуку вище, нижче й рівні джерелу, реальні DN upstream, усі scope, пейджинг і `sizeLimit`; ключі TTL-кешу й репліка; `include` і обхід груп з незвично записаними DN (закрита відмова); бази груп усередині, рівні, навколо й поза фільтрованим джерелом у звичайному написанні; reload з поганими `sources` (працююча конфігурація зберігається).

Golden (вимога 2): аудит записав 7 додаткових конфігурацій (≈500 запитів) на обох комітах. Запити побайтово однакові, крім повтору бази (F3), який тепер є помилкою конфігурації.

## Вердикт за вимогами ТЗ 2.5 (після виправлень)

| Вимога | Статус |
|---|---|
| 1. Лише звуження | виконано: клієнтські входи не розширюють вибірку; написання DN, що розходиться з каталогом (F1, V3), впізнається, розміщується за написанням каталогу або закривається відмовою; підміна акаунта через UPN (F2) і контейнер-двійник з İ/ı (V2) закриті |
| 2. Ідентичні запити без `sources` | виконано: golden без змін. Окремо змінено лише bind `DOMAIN\user`/голим іменем (F2, поза функцією `sources`): пошук за sAMAccountName і bind за DN |
| 3. Закрита відмова | виконано: помилки `Restrict`, непідтримуваний scope, нерозібрані DN, невдале перше читання бази фільтрованого джерела і база, якої каталог не знаходить або не показує (W1), дають відмову або відсутність запиту |
| 4. Жодних нових клієнтських входів | виконано |
| 5. Не більше розкриття в логах і подіях | виконано: `/v1/profiles` показує base і `filtered`; текст фільтра — лише admin-scope |
| 6. Валідація і гаряче перезавантаження | виконано: синтаксис, невідомі ключі, перекриття (тепер з урахуванням псевдонімів типів, регістру й ширини), `#hex`, `base_dn`, `shadow.bases`, змінні середовища; reload з помилкою зберігає працюючу конфігурацію |

## Залишкові ризики

- Порівняння DN не згортає форми нормалізації Unicode (NFC/NFD) і тип кани: для цього потрібна нова залежність (`golang.org/x/text`). Відкидання записів під фільтрованими джерелами від цього не залежить: воно спирається й на написання, яке повертає сам каталог (V3). Розбіжність лишається в дозвільних рішеннях щодо явних DN (розміщення DN учасника групи, `include` чи DN акаунта для `require_membership`): тут ALDAP згортає регістр (простий case folding), ширину й послідовності пробілів (RFC 4518). Каталог, який послідовності пробілів не згортає, міг би вважати окремими контейнери, що для ALDAP однакові. Щоб цим скористатися, потрібне право створити поруч із налаштованою базою контейнер з таким іменем. ⁉️ Чи згортає AD пробіли в значеннях RDN, не перевірено (Samba `ldb` згортає).
- Акаунти поза `base_dn` і піддеревами профілю, а також акаунти довірених доменів більше не прив'язуються через `DOMAIN\user` чи голе ім'я — лише через UPN.
- Samba відхиляє явний UPN, що дорівнює неявному UPN іншого акаунта (`sAMAccountName@realm`); AD його допускає. На Samba F2 відтворено з UPN в іншому суфіксі.
- **Доступність (W1).** Якщо базу фільтрованого джерела видалено, перейменовано або ACL сервісного акаунта її приховує, кожен пошук профілю відхиляється, доки читання бази не вдасться (повтор кожні 30 с). Це свідома закрита відмова; у лозі є запис рівня Error «filtered source base cannot be placed, searches are refused». Його варто моніторити. ⁉️ Що AD повертає noSuchObject для прихованого ACL контейнера, записи під яким видно з батьківського піддерева, — твердження аудитора, на AD не перевірено. Виправлення від цього не залежить.
- **`lock_response = "busy"`.** Якщо цю опцію ввімкнено, відповідь `busy` на bind за UPN акаунта поза піддеревами профілю показує, що UPN належить заблокованому акаунту. Тепер такий UPN має спільний бюджет із `DOMAIN\user` (V1). За замовчуванням (`invalidCredentials`) відповідь не відрізняється від хибного пароля.

# Stage 25e — незалежний аудит режиму `vault`

## Метод

- Код етапів 18–25 написала інша сесія; аудит вважав його чужим і ворожим. Обсяг — `SPEC.md`
  §15–§24: сховище й ключ, Keyholder, копія каталогу й стан доступу, власні паролі, посилання й
  2FA, API ядра для вебконтейнерів, вебконтейнер, консоль адміністратора, сторінка користувача,
  розгортання, ланцюг постачання і незмінність режиму `proxy` (В.1–В.12).
- Кожну з областей В.1–В.10 перевіряв окремий субагент зі свіжим контекстом, без доступу до цього
  документа й до історії розробки, у власному worktree базового коміту етапу. Завдання — знайти
  обхід і підтвердити його PoC-тестом. Аудитор додатково пройшов вхід у вебзастосунки сам (F1–F7;
  більшість збіглася зі знахідками областей).
- Знахідки мають наскрізні номери E-1…E-43; у дужках — номер області (V6-1 тощо). Знахідки без
  номера E — обмеження й зауваження без зміни коду.
- Виправлення робили окремі субагенти за областями. Аудитор переносив їхні коміти на гілку етапу
  й незалежно перевіряв кожен регресійний тест: тест запускався на коді до виправлення, а де нові
  тестові точки входу на старому коді не компілюються, — мутацією, тобто з вимкненим
  виправленням. Кожен тест падає без виправлення і проходить з ним. Після кожного перенесення
  проходили тести зачеплених пакетів і `golangci-lint`.
- Етап вимагає питання власникові до коду, якщо виправлення змінює поведінку, описану в SPEC, або
  торкається понад одного пакета. Власник доручив вирішувати такі питання за рекомендацією
  аудитора й звітувати наприкінці. Кожне виправлення має рядок у `docs/DECISIONS.md`; те, що
  потребує рішення власника, позначено там `OPEN`.
- В.11 і В.12 — перевірки без змін коду (нижче).

## Знахідки

| ID | Область | Серйозність | Статус | Опис | Виправлення і тести |
|---|---|---|---|---|---|
| **E-1** | В.6 (V6-1) | **High** | виправлено | Таблиця лічильників входу вебзастосунків (100 000 записів, спільна для консолі й сторінки) після заповнення не рахувала нових цілей. Дешеві відмови `portal/link/check` з різними іменами заповнювали її, і далі ліміти адреси й облікового запису не діяли ні для кого. | Повна таблиця спершу відкидає лічильники, що вже не можуть заблокувати, потім близько відсотка найменш цінних; нова ціль рахується завжди; очищення — один запис у сховище (`DeleteMany`). `TestAudit25e_CountersFull_NewTargetIsCounted`, `…_OfLocksStillCounts`, `…_PartialCountSurvives`, `TestCounters_Full`, `TestCounters_SweepIsOneWrite` |
| **E-4** | В.9 (V9-1, V9-2) | **High** | виправлено | Перевірка пароля, коду 2FA чи коду посилання рахувалася лише після завершення. Пачка паралельних запитів без облікових даних проходила повз ліміт облікового запису й адреси (20 перевірок пароля одного облікового запису при ліміті 3); з паролем — так само пачка кодів 2FA. | Кожна перевірка резервує місце в лічильниках адреси й облікового запису до початку; невдачі й резерви разом доходять до ліміту; відмовлений резерв відповідає як блокування. `TestAudit25e_SignInBurst_KeepsAccountLimit`, `TestAudit25e_CodeBurst_KeepsAccountLimit`, `TestCounters_BeginHoldsAttempts` |
| **E-2** | В.6 (V6-2) | Medium | виправлено | Ліміт адреси рахував IPv6 за повною адресою: вузол з мережею `/64` міняв адресу на кожну спробу й не обмежувався зовсім. | IPv6 рахується за `/64`, IPv4 — за адресою; події зберігають повну адресу. `TestAudit25e_IPv6Rotation_SameNetworkCounts` |
| **E-3** | власний прохід (F3) | Medium | виправлено | Перевірки сторінки (argon2id) могли зайняти всі місця черги хешування; bind'и застосунків тоді чекали й отримували `busy`. | Виклики API для вебконтейнерів займають не більше половини `vault.hash.max_parallel` (щонайменше одне місце). `TestAudit25e_WebShareOfHashing`, `TestAudit25e_WebShareOfOneSlot`, `TestAudit25e_PageChecksAreWebCalls` |
| **E-6** | В.9 (V9-3) | Medium | виправлено | У перехідний період, коли черга хешування зайнята або клієнт обірвав з'єднання, відмова каталогу на хибний пароль не рахувалася: каталог отримував паролі поза лімітом ALDAP. | Відмова каталогу на пароль рахується завжди, навіть коли обчислення-заглушка не відбулося. `TestAudit25e_TransitionBurst_KeepsAccountLimit`, `TestAudit25e_TransitionBind_CountedWhenHashBusy` |
| **E-8** | В.1 (V1-1) | Medium | виправлено | Після `aldapctl store rekey` попередня обгортка ключа даних лишалася у звільненій сторінці `vault.db` і в його пізніших копіях: старі половини відкривали поточні записи. | Повторне шифрування записує `vault.db.rekey` з новим заголовком і всіма розділами, синхронізує й перейменовує поверх `vault.db`. `TestAudit25e_Rekey_NoOldWrappedKeyLeft` |
| **E-9** | В.1 (V1-2) | Medium | виправлено | Обрізаний файл сховища завершував увесь процес (SIGSEGV у bbolt) замість відмови «файл пошкоджено». | Перед відкриттям довжина файла звіряється з розміром у мета-сторінці; коротший файл — `ErrCorrupted` з ім'ям файла. `TestAudit25e_Open_TruncatedFileIsDamage` (у дочірньому процесі) |
| **E-17** | В.3 (V3-1) | Medium | виправлено (у `proxy` — закрито в 25f) | Синхронізація копії, яку каталог обрізав за своїм лімітом розміру, ставала копією: у `vault` кожен обліковий запис за межею обрізання отримував відмову. | У режимі `vault` обрізаний пошук користувачів чи учасників груп — невдала синхронізація, копія лишається. У `proxy` так само — закрито в 25f за рішенням власника. `TestAudit25e_ReplicaSync_TruncatedUsers`, `…_TruncatedMembership`, `TestStage25f_ReplicaSync_TruncatedProxy`, `TestStage25f_ReplicaSync_TruncatedMembershipProxy`, `TestStage25f_ReplicaSync_CutKeepsCopy` |
| **E-18** | В.3 (V3-2) | Medium | виправлено | Запобіжник синхронізації рахував лише вимкнені облікові записи: знімок, у якому строк дії закінчився в більшості облікових записів, застосовувався без затримки. | Рахуються всі, кого знімок робить недоступними для входу: вимкнені, прострочені, заблоковані в каталозі (з `respect_lockout`). `TestAudit25e_Guard_CountsExpiredAccounts`, `TestAudit25e_GuardCompare_RefusedAccounts`, `TestAudit25e_SyncPage_RefusedChanges` |
| **E-19** | В.3 (V3-3) | Medium | виправлено | Старт із закритим сховищем: перша синхронізація не порівнювалася з копією на диску, бо та ще не читалася, тож запобіжник обходився. | Після відкриття сховища копія, синхронізована раніше, порівнюється з копією з диска (`Replica.Recheck`); понад ліміт діє копія з диска, а нова затримується. `TestAudit25e_StoreLockedStart_GuardsAgainstDiskCopy` (integration), `TestAudit25e_Recheck_GuardsCopyAppliedBeforeDisk` |
| **E-28** | В.7 (V7-1) | Medium | виправлено | З `proxy_protocol` мовчазне з'єднання довіреного проксі тримало цикл приймання з'єднань вебконтейнера до тайм-ауту читання заголовка: інші браузери чекали (у тесті 4,8 с). | Заголовок PROXY читається в горутині свого з'єднання. `TestAudit25e_ProxyProtocol_SilentPeerDoesNotHoldAccept` |
| **E-29** | В.7 (V7-2) | Medium | виправлено | Один клієнт міг зайняти всі 256 з'єднань вебконтейнера. | Адреса поза `trusted_proxies` має не більше 64 з'єднань (IPv6 — за `/64`). `TestAudit25e_ConnectionLimit_OnePeerCannotTakeAll`, `…_PerPeer`, `…_PeerKey` |
| **E-34** | В.10 (V10-1) | Medium | виправлено | Без `.dockerignore` увесь каталог з секретами потрапляв у контекст збирання образу. | `.dockerignore` у корені й у `deploy/samba-dc`. `TestAudit25e_Dockerignore_ExcludesSecrets`, `…_KeepsBuildInputs` |
| **E-43** | В.11 | Medium | виправлено | `govulncheck` у CI знайшов у go1.26.11 чотири досяжні з коду вразливості `net/http`: GO-2026-7037 (надмірні виділення пам'яті під час розбору типу вмісту — з розбору форм сторінки користувача), GO-2026-7049, GO-2026-7051 (IDNA) і GO-2026-7052. | Toolchain go1.26.12 і `dhi.io/golang:1.26.12-debian13-dev` (`TestDHITagsPinned` тримає їх разом); `govulncheck` падав до виправлення — у CI і в сесії з go1.26.11. ⁉️ Тег DHI з сесії не підтверджено |
| E-5 | В.9 (V9-5) | Low | виправлено | Запит із заблокованої адреси спершу шукав набране ім'я в копії й лише потім отримував відмову. | Заблокована адреса відмовляється до пошуку імені. `TestAudit25e_LockedAddress_NoLookup` |
| E-7 | В.9 (V9-4), В.4 (V4-6) | Low | виправлено | Після зниження вартості `[vault.hash]` збережений хеш перевірявся з колишньою, вищою вартістю, а заглушка невідомого імені — з новою: час відповіді показував, які імена мають власний пароль (у тесті 115 мс проти 22 мс). | Заглушка рахується з вартістю найповільнішого збереженого хеша, поки та вища за поточну; збережені хеші читаються після старту, після кожного перезавантаження і, коли хеш записано, не частіше разу на хвилину (з 0.19.2). Хибний пароль до хеша, дешевшого за заглушку (після підвищення вартості), відповідається не раніше за заглушку: ядро чекає, не обчислюючи (з 0.19.2). `TestAudit25e_LoweredCosts_PlaceholderNotFaster`, `TestEqualize_RaisedCosts_WrongNotFaster`, `TestEqualize_RaisedCosts_WrongPasswordWaits`, `TestLearnCosts_AfterRecompute` |
| E-27 | В.6 (V6-3) | Low (Medium, де каталоги мають спільні імена) | виправлено | Лічильник облікового запису рахувався за sAMAccountName: облікові записи з однаковим ім'ям у двох каталогах мали один лічильник — невдачі одного блокували іншого, успіх одного скидав невдачі іншого. | Рахунок за ім'ям і ключем облікового запису. `TestAudit25e_TwinAccounts_CountedApart`, `TestAccountCounter_Bounded` |
| E-10 | В.1 (V1-3) | Low | виправлено | Не всі мережеві файлові системи розпізнавалися, а помилка `statfs` вважалася локальним диском. | Додано 9P, kAFS, Lustre, GPFS, BeeGFS, Coda, NCP і FUSE (значення звірено з `x/sys/unix` і `coreutils`); помилка `statfs` — відмова. `TestAudit25e_NetworkFS_Magics`, `…_StatfsError` |
| E-11 | В.1 (V1-4) | Low | виправлено | Обрізана резервна копія вважалася записаною. | `aldapctl` приймає архів лише з маркером кінця tar. `TestAudit25e_BackupCheck_CutArchive` |
| E-12 | В.1 (V1-5) | Low | виправлено | Резервне копіювання, довше за тайм-аут запису API (60 с), завжди обривалося. | Тайм-аут запису діє на кожен запис, а не на всю відповідь. `TestAudit25e_StoreBackup_LongerThanWriteTimeout` |
| E-13 | В.1 (V1-6) | Low | виправлено | Невдале повторне шифрування після заміни файла видаляло нові половини, які вже відкривали сховище. | `ErrKeyUnchanged` лише до перейменування; нові половини видаляються лише тоді. `TestAudit25e_StoreRekey_FailureKeepsHalves` |
| E-14 | В.2 (V2-1) | Low | виправлено | Відмову Keyholder з обрізаним тілом повторювали як втрачене з'єднання (до трьох запитів). | Відповідь не 200 з отриманим заголовком — остаточна. `TestAudit25e_Refusal_CutBodyIsFinal` |
| E-15 | В.2 (V2-2) | Low | виправлено | Запит до Keyholder після рукостискання не зважав на контекст: зупинка й перезавантаження чекали тайм-ауту слота. Скасований `store unlock` після виправлення записував хибну причину блокування. | Обмін завершується з контекстом; скасований `store unlock` зберігає причину. `TestAudit25e_Context_EndsExchange`, `TestAudit25e_UnlockCancelled_KeepsReason` |
| E-20 | В.3 (V3-4) | Low | виправлено | Обрізаний пошук учасників замінював вибір адміністраторів консолі неповним. | Обрізаний пошук — невдале читання, збережений вибір лишається. `TestAudit25e_AdminSelection_Truncated` |
| E-23 | В.4 (V4-3) | Low | виправлено | Список зламаних паролів, який не може виконати перевірку (порожній файл, UTF-16, дайджести NTLM або SHA-1 з лічильником в іншому записі), приймався: перевірка вважалася ввімкненою, але нічого не знаходила. | Такий список — помилка з номером рядка, без його вмісту: старт зупиняється, перезавантаження відмовляється. `TestAudit25e_BreachedList_FailsClosed` (7 випадків) |
| E-24 | В.4 (V4-4) | Low | виправлено | Перезавантаження з `[vault.policy]`, правильною самою по собі, але неправильною разом зі значеннями, збереженими в консолі (`min_length` понад збережений `max_length`), приймалося, і далі жоден пароль не задавався. | У `vault` таке перезавантаження відмовляється, чинна політика лишається. `TestAudit25e_Reload_KeepsStoredPolicyValid`, `TestAudit25e_Reload_KeepsPolicyValid` |
| E-25 | В.5 (V5-1), власний прохід (F7) | Low | виправлено | Хибний код посилання для облікового запису з чинним посиланням записувався у сховище (лічильник спроб), а для імені без посилання — ні: час відповіді (107 мкс проти 1–2 мкс) показував, хто має чинне посилання. | Відмова без посилання записує у сховище запис розміру посилання, якому не відповідає жоден код. `TestAudit25e_LinkRefusal_SameWork` |
| E-26 | В.5 (V5-2) | Low | виправлено | Скорочений `totp_reuse_window` не діяв на рядки «пароль і код», прийняті раніше: рядок, прийнятий 10 хв тому, приймався знову при вікні 1 хв. | Повтор рахується лише в межах коротшого з двох вікон: чинного під час прийняття й чинного зараз. `TestAudit25e_ReuseWindow_Shortened` |
| E-32 | В.8 (V8-1) | Low | виправлено | Повторне підключення 2FA консолі не завершувало сесій, відкритих зі старою 2FA. | Підтвердження завершує сесії консолі цього облікового запису. `TestAudit25e_Panel2FAReconnect_EndsSessions` |
| E-33 | В.8 (V8-2) | Low | виправлено | Перезавантаження із заміною секретів аварійного адміністратора не зупиняло входу, що вже йшов зі старими секретами. | Заміна записує завершення; такий вхід відмовляється. `TestAudit25e_EmergencyRotation_DuringSignIn` |
| E-36 | В.10 (V10-3) | Low | виправлено | API ядра для вебконтейнерів у прикладах слухало `:8637`, тобто й мережу LDAP-клієнтів. | `web.listen` — адреса ядра в мережі `web`. `TestAudit25e_WebAPI_ListensOnWebNetworkOnly` |
| E-37 | В.10 (V10-4) | Low | виправлено | Команди першого запуску в документації створювали файли секретів, доступні на читання всім. | `umask 077` у підоболонці, каталог 0700, файли 0400. `TestAudit25e_SecretFiles_CreatedPrivate` |
| E-38 | В.10 (V10-5) | Low | виправлено | Сервіси прикладів Compose писали журнали без обмеження розміру. | Кожен сервіс має блок `logging` з `docker-compose.yml`. `TestAudit25e_ContainerLogs_Bounded` |
| E-39 | власний прохід (F4) | Low | виправлено | Кожен запит сторінки без автентифікації копіював усі облікові записи копії (≈2,2 МБ на запит для 20 000 користувачів). | Пошук за індексами копії. `TestAudit25e_ReplicaLookup_CostIndependentOfSize`, `TestReplicaLookup_Names` |
| E-40 | власний прохід | Low | виправлено | `OPTIONS *` відповідала сама бібліотека net/http: 200 навіть із чужим `Host` і без заголовків безпеки, які `docs/web.md` обіцяє для кожної відповіді. | `DisableGeneralOptionsHandler`. `TestAudit25e_OptionsAsterisk_GoesThroughChecks` |
| E-41 | власний прохід | Low | виправлено | Лічильники входу зберігалися під ключем `застосунок/ціль/ім'я`: копія `vault.db` без жодної половини ключа показувала набрані імена (серед них — пароль, введений у поле імені) й адреси недавніх невдач. | Ім'я запису — MAC ідентифікатора; ім'я й адреса лише в зашифрованому значенні; старі записи переносяться під час читання. `TestAudit25e_StoredCounters_NoPlainNames` |
| E-21 | В.4 (V4-1) | Low | закрито в 25f | Повторний однаковий bind невідомого імені отримує відмову з кешу відмов без хеша. Для наявного облікового запису без власного пароля, без 2FA або заблокованого в ALDAP той самий повтор щоразу коштує хеш, і такий обліковий запис не блокується після `account.max_failures`. Два однакові bind'и відрізняють його від невідомого імені. | Закрито в 25f: ключ ліміту залежить від стану облікового запису, повтор відповідається без хеша, після зміни стану чинна пара приймається одразу; `proxy` без змін. `TestStage25f_LocalStateRepeat`, `TestStage25f_LocalStateProxyUnchanged` |
| E-22 | В.4 (V4-2) | Low | закрито в 25f | Коли обліковий запис заблоковано за його іменем, bind з іншим його іменем (UPN чи DN) відмовляється одразу після пошуку, без хеша-заглушки, затримки й вирівнювання часу; невідоме ім'я тієї самої форми коштує хеш. Час відповіді показує, що ім'я належить наявному заблокованому обліковому запису. | Закрито в 25f: відмова рахується за поданим іменем і адресою, відповідь — після тієї самої затримки, що й для невідомого імені, без хеша. `TestStage25f_LockedOtherName` |
| V4-8 | В.4 | Low | закрито в 25f | Для каталогів, крім AD (`kind = "generic"`), записи облікового запису (власний пароль з історією, 2FA, посилання, блокування ALDAP) мають ключ — SHA-256 канонічного DN (SPEC §16.1). Обліковий запис, створений знову з тим самим DN, успадковує їх: колишній власник входить із власним паролем і 2FA. | Закрито в 25f: `[[upstream]] id_attribute` — ключ записів; зміна переносить записи (`store_keys_migrated`), без атрибута — попередження. `TestStage25f_IDAttributeMove`, `TestStage25f_IDAttributeLocal`, `TestMoveKeys_Cases` |
| E-31 | В.7 (V7-4) | Low | обмеження | Посилання з іншого сайту замінює токен форми, тож форма, відкрита в іншій вкладці, відмовляється один раз. | `SameSite=Strict` лишається (`limitations.md`); `TestCookies_Attributes` |
| E-35 | В.10 (V10-2) | Low | обмеження | Консоль і сторінка в одній мережі `web`: контейнер сторінки досягає входу консолі. | Потрібен `web.listen` з кількома адресами — рішення власника (`limitations.md`) |
| V10-6 | В.10 | Low | обмеження | Вебконтейнери мають вихідний доступ у мережу й інтернет. | Правило брандмауера хоста; пункт 6 чек-листа (`limitations.md`) |
| V4-5 | В.4 | Low | обмеження | Ліміти LDAP-bind рахують IPv6 за адресою; у `vault` кожен bind до невідомого імені коштує хеш, тож `/64` тримає чергу хешування повною. | Зміна лімітів LDAP змінила б режим `proxy` (`limitations.md`) |
| F6 | власний прохід | Low | обмеження | У перехідний період невдачі сторінки й LDAP разом доходять до політики блокування каталогу. | Перехідний період закритий, поки сторінка в інтернеті (висновок нижче, `limitations.md`) |
| E-16 | В.2 (V2-3) | Info | виправлено | Ядро не стирало ключа слота Keyholder після використання, хоча `docs/vault.md` це обіцяв. | Стирання після кожного використання. `TestAudit25e_SlotKey_WipedAfterUse` |
| E-30 | В.7 (V7-3) | Info | виправлено | Непрозора ціль запиту (`http:@host/`) робила `base_url` частиною користувача іншого хоста в перенаправленні. | Така ціль — 400; перенаправлення будується з походження `base_url` і шляху. `TestAudit25e_Redirect_OpaqueTarget`, `…_Location` |
| E-42 | В.4 (V4-7) | Info | виправлено | Сторінка перевіряла, що власного пароля ще немає, поза замком, під яким пароль записується: самореєстрація, що пройшла цю перевірку, замінювала пароль, заданий тим часом посиланням або іншою самореєстрацією. | Перевірка повторюється під замком; відповідь — як для облікового запису, що вже має пароль. `TestAudit25e_SelfEnroll_DoesNotReplacePassword` |
| V10-7 | В.10 | Info | обмеження | Усі контейнери працюють як uid 65532, власник секретів і сховища. | Окремі користувачі — налаштування рушія (`limitations.md`) |
| V6-i | В.6 | Info | прийнято / виправлено | Порожній `allow_cidrs` означає будь-яке джерело з токеном — не було в документації (виправлено в `docs/config.md`); зона IPv6 у `X-Aldap-Client-Addr` дає окремий лічильник, але цей заголовок надсилає лише автентифікований вебконтейнер. | — |
| V8-i | В.8 | Info | прийнято | Відповідно до SPEC: адміністратор із роллю `admin` може видати посилання на 2FA консолі будь-якому адміністраторові, собі теж (у вікні повторного підтвердження це заміна 2FA без старого фактора); підвищення ролі через групу каталогу діє з наступного виклику; `POST sync/{profile}/held` з порожнім `id` вирішує щодо поточного знімка (консоль завжди надсилає `id`). | Рішення власника, якщо поведінку треба змінити |

## Підсумок

| Серйозність | Виправлено (з 25f) | Обмеження або прийнято | Усього |
|---|---|---|---|
| Critical | 0 | 0 | 0 |
| High | 2 | 0 | 2 |
| Medium | 12 | 0 | 12 |
| Low | 25 | 5 | 30 |
| Info | 3 | 3 | 6 |
| **Усього** | **42** | **8** | **50** |

- Відкритих знахідок рівня High і вище немає. Обидві знахідки High (E-1, E-4) — лічильники входу
  вебзастосунків; обидві виправлено з тестами, що падали до виправлення.
- E-17 виправлено в обох режимах: у `proxy` — у Stage 25f за рішенням власника.
- Закрито в 25f: E-17 (`proxy`), E-21, E-22, V4-8, кінцеві дати, зсунуті наперед (В.3, подія
  `sync_expiry_warning`), посилання на пароль для облікових записів з роллю в консолі (В.5, В.8:
  лише роль `admin`).
- Обмеження — у `docs/limitations.md` з обґрунтуванням; рішення власника (`OPEN`) — у
  `docs/DECISIONS.md`.

## В.11 Ланцюг постачання

- `go mod verify`: усі модулі збігаються з `go.sum`.
- Ліцензії нових залежностей режиму `vault` перевірено за файлами `LICENSE` у кеші модулів:
  `go.etcd.io/bbolt` — MIT, `rsc.io/qr` — BSD-3-Clause, `golang.org/x/crypto` — BSD-3-Clause. Вони
  збігаються з `THIRD_PARTY_LICENSES.md`; версії закріплено в `go.mod` і `go.sum`.
- `rsc.io/qr` давно не оновлюється. Він кодує лише адресу `otpauth://`, яку формує саме ядро, тож
  вхід від нападника до нього не доходить.
- CI запускає `make vuln` і `make licenses` на кожному push і за розкладом. На гілці етапу CI
  знайшов чотири вразливості стандартної бібліотеки go1.26.11 (E-43); toolchain піднято до
  go1.26.12. Проксі сесії відмовляє `vuln.go.dev`, тому в сесії `govulncheck` запущено з базою
  `storage.googleapis.com/go-vulndb` (оновлена 2026-12-10): з go1.26.11 він знаходить E-43, з
  go1.26.12 досяжних з коду вразливостей немає. На рівні модуля він ще називає GO-2026-7038 у
  `encoding/json/v2`; код цей пакет не імпортує.
- Дії GitHub Actions закріплено повним SHA; базові образи `build.sh` передає за digest.

## В.12 Режим `proxy` не змінився

- `TestUpstreamRequestsGolden` і `TestProxyModeNoStore` проходять на голові гілки етапу.
- Golden-файл `internal/vdir/testdata/upstream_requests.golden` востаннє змінено на Stage 16; від
  коміту перед Stage 17 він не відрізняється.
- Ліміти LDAP-bind (SPEC §9) не змінено. Тому V4-5 записано як обмеження, а не виправлено.
- `TestNoDirectoryOutsideStandalone` ще не існує: режим `standalone` — пізніший етап.

## Ручний чек-лист розгортання (В.10)

Podman Compose і справжній Keyholder у сесії аудиту недоступні (`BLOCKED`). Чек-лист — для
`deploy/compose/vault.yml` під rootless Podman; `<c svc>` означає
`$(podman compose -f vault.yml ps -q svc)`.

1. `grep -c 'pull_policy: never' vault.yml` → 4; `cat ../../dist/base-images.txt` → кожен базовий
   образ як `name:tag@sha256:<64 hex>`.
2. `podman inspect -f '{{.ImageDigest}}' <c aldap>` (і `admin`, `portal`) → той самий digest, що
   `podman images --digests` локально зібраних `aldap/aldap` і `aldap/aldap-web`.
3. `podman unshare ls -ln vault/secrets` → каталог `drwx------ 65532`, кожен файл
   `-r-------- 65532`.
4. `podman inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' <c portal>` → у `/run/secrets`
   лише `web_portal_token`, `portal_cert`, `portal_key`; у `admin` — лише його три файли; в `aldap`
   немає сертифіката чи ключа вебконтейнерів.
5. `podman network inspect aldap-vault_web -f '{{.Internal}} {{range .Subnets}}{{.Subnet}}{{end}}'`
   → `true 10.89.30.0/24`; `aldap`, `admin`, `portal` у ній з адресами `.10`, `.20`, `.30`.
6. `podman run --rm --network aldap-vault_apps docker.io/library/busybox nc -w3 aldap 8637 </dev/null`
   → `Connection refused` (E-36). `podman run --rm --network container:<c portal>
   docker.io/library/busybox wget -T5 -qO- http://example.org` → має не вдатися; без правила
   брандмауера хоста вдається (`docs/limitations.md`).
7. `grep -E 'NoNewPrivs|Seccomp:|CapEff' /proc/$(podman inspect -f '{{.State.Pid}}' <c X>)/status`
   для кожного сервісу → `1`, `2`, `0000000000000000`;
   `podman inspect -f '{{.HostConfig.ReadonlyRootfs}}' <c X>` → `true`.
8. `podman compose -f vault.yml exec aldap /usr/local/bin/aldapctl store status` → `unlocked` через
   `/run/aldap/aldap.sock`; `podman inspect -f '{{.HostConfig.Tmpfs}}' <c aldap>` → `/run/aldap` як
   tmpfs `mode=0700,uid=65532`, без шляху хоста.
9. `podman port <c X>` → в `aldap` лише `636→0.0.0.0:1636`, в `admin` — `127.0.0.1:8443`, у
   `portal` — `127.0.0.1:8444`; `ss -ltn | grep -E ':863[67]'` на хості → порожньо.
10. `podman healthcheck run <c X>` для `aldap`, `admin`, `portal` → код 0; `podman ps` →
    `(healthy)`.
11. З фіктивними файлами у `vault/secrets`: `podman build --target build-plain -t ctxcheck ../..
    && podman run --rm ctxcheck find /src -path '*secrets*' -o -name '*.key' -o -name '*.pem'` →
    порожньо (E-34).
12. Перенести другу половину на Keyholder (`docs/web.md`, «Second key half from a Keyholder»),
    `up -d --wait` → сховище відкрите; `exec aldap /usr/local/bin/aldap check --online` → відбиток
    збігається, різниця годинників менша за 60 с; файл `store_half2` на хості видалено. Після нових
    `url` чи `fingerprint` і `aldapctl reload` сховище лишається відкритим.
13. Зупинити Keyholder, `podman compose -f vault.yml restart aldap` → сховище закрите з причиною
    `keyholder_connect`, повтори від 5 с з подвоєнням до 5 хв, локальні bind'и недоступні, `aldap`
    працює. Keyholder повернувся → `store_unlocked` без втручання. Хибний відбиток →
    `keyholder_fingerprint`, без повторів до `aldapctl store unlock`.
14. `podman inspect -f '{{json .HostConfig.LogConfig}}' <c X>` → обмеження розміру 50 МБ (Podman
    зберігає `json-file` як `k8s-file`); записати, чи застосовано `max-file` (E-38).
15. `loginctl enable-linger $USER; systemctl --user enable podman-restart.service`, перезавантаження
    без входу в систему → `aldap`, `admin`, `portal` здорові, сховище відкрите.

## Висновок: чи може сторінка користувача дивитися в інтернет

Так, після виправлень цього етапу й лише за таких умов:

1. **Паролі каталогу не йдуть через сторінку.** Поки сторінка доступна з інтернету, жоден зі шляхів
   таблиці в [vault.md](vault.md), «User page» (п'ять рядків: шлях, налаштування, спосіб закрити), не
   відкрито. Номери шляхів нижче — порядок її рядків.

   Підключення 2FA за посиланням пароля каталогу не потребує, але людина далі входить на сторінку саме
   ним. Якщо організація свідомо лишає один із шляхів відкритим, обов'язкові умови: код 2FA перевіряється
   перед паролем (другий і третій шлях — завжди так), вікно самостійного підключення відкрите лише для
   внутрішніх мереж (`self_enroll_cidrs`) і на короткий час, `ratelimit.account_directory` суворіший за
   політику блокування каталогу, а сторінку публікує TLS організації без посередників. На п'ятому шляху
   пароль перевіряється раніше за код, тож до кінця збору паролів сторінка лишається у внутрішній мережі
   або за VPN організації. Залишковий ризик:
   захоплений вебконтейнер бачить паролі каталогу, введені під час захоплення, а сторонній у перехідний
   період або до кінця збору паролів перенесених людей може вичерпати ліміт `account_directory`,
   спільний для сторінки, консолі й застосунків, і закрити людині вхід паролем каталогу до кінця
   блокування (`docs/limitations.md`).
2. **Справжня адреса браузера.** Сторінку публікує лише її вебконтейнер: з власним сертифікатом
   або за зворотним проксі зі списку `trusted_proxies` (TCP-проксі — з PROXY protocol). Без цього
   всі браузери мають одну адресу, і ліміт адреси спільний для всіх.
3. **Окрема мережа.** Контейнер сторінки не в мережі LDAP-клієнтів; API ядра для вебконтейнерів
   слухає лише мережу `web` (E-36). Контейнер сторінки не має виходу назовні (`docs/web.md`
   «Outgoing connections»): у брандмауері хоста діють два правила для кожної мережі сторінок із того самого
   розділу. Сама мережа прикладу лише не дає відповіді повернутися, пакетів вона не зупиняє.
4. **Паролі.** Список зламаних паролів підключено, політику паролів не послаблено, вартість
   `[vault.hash]` не нижча за типову.
5. **Ліміти.** Ліміти входу (адреса — 20 різних облікових записів із хибним паролем за 5 хв,
   `ratelimit.ip.web_max_failures`; обліковий запис — 3 за 10 хв; блокування на 15 хв) не піднято.
6. **Нагляд.** Події `web_blocked`, `web_login_fail` і `store_locked` та запис журналу «web sign-in
   counters are full» відстежуються.
7. **Посилання.** Посилання на пароль передається окремим від імені каналом, `[vault.link] ttl`
   короткий.
8. **Розгортання.** Ручний чек-лист вище пройдено на цільовому хості.

## Залишкові ризики

- **Рішення власника щодо E-17 (`proxy`), E-21, E-22, V4-8, В.3 і В.5/В.8** ухвалено й виконано в
  Stage 25f (рядки 2026-12-12 у `docs/DECISIONS.md`); відкритих рішень за цим аудитом немає.
- **E-41.** Записи лічильників під відкритими іменами, збережені до виправлення, переносяться під
  час першого читання, але їхні байти лишаються у звільнених сторінках `vault.db` і в резервних
  копіях, зроблених раніше, доки сторінки не використано знову. `aldapctl store rekey` переписує
  файл без звільнених сторінок (E-8).
- **E-7.** Після підвищення вартості `[vault.hash]` старі хеші перевіряються швидше за заглушку
  невідомого імені, доки їхні власники не ввійдуть знову. Після зниження вища вартість заглушки
  діє до наступного перезавантаження чи перезапуску після того, як усі хеші перераховано.
- **E-23, E-24.** Список, у якому дайджестів іншого виду менше половини рядків, приймається: такі
  рядки вважаються паролями. Під час старту узгодженість `[vault.policy]` зі збереженими
  значеннями не перевіряється; неправильна політика відмовляє кожному заданню пароля, доки її не
  виправлено в консолі чи в конфігурації.
- **Лічильники входу вебзастосунків** записуються у сховище під своїм замком: під час масового
  підбору входи на консоль і сторінку чекають на запис, але ліміти не слабшають.
- **Журнали контейнерів.** `deploy/quickstart/compose.yml` і `deploy/app-stack/compose.yml` не
  обмежують розміру журналів; обмеження мають `docker-compose.yml` і приклади `deploy/compose/`
  (E-38).
- **Не перевірено в сесії:** ручний чек-лист вище (Podman Compose, справжній Keyholder),
  браузери Chrome 109, Firefox 115 і Safari 16.
- **Тег `dhi.io/golang:1.26.12-debian13-dev`** (E-43) з сесії не підтверджено: `dhi.io` недоступний,
  а пошук у журналі збірок DHI 2026-12-11 не знайшов цього тегу. Доки DHI його не опублікує, збірка
  образу DHI (`docker-dhi`, випуск) падає. CI збирає цей образ лише з обліковими даними DHI; збірка
  з публічних образів від тегу не залежить.
- **Прогалини трасування:** 21 вимога §15–§24 без тесту, з частковим тестом або з відмінністю
  від SPEC — `docs/TRACEABILITY.md`, розділ «Stage 25e», «Прогалини».

---

# Сповіщення: персональні дані (2026-12-18)

Базовий коміт: `8e5e585` (`main`, 0.19.2). Підстава — рішення власника 2026-12-18: у сповіщення не потрапляє нічого з персональних даних, тексти загальні.

## Метод

- Перевірено все, що отримує канал `[notify]`: вбудовані шаблони, `template_dir`, `subject_template`, `body_template`, тіло вебхука за замовчуванням, зведення під час атаки, ключ затримки повторів.
- Для кожного типу події з дефолтного переліку каналу й тих, які адміністратор може додати, переглянуто поля запису й `data` в коді, що створює подію.
- Персональні дані: ім'я акаунта і його хеш (псевдонімізовані дані лишаються персональними), адреса й порт клієнта, ідентифікатор з'єднання, DN, ім'я людини (зокрема адміністратора), текст, який ввела людина.

## Знахідки

| № | Рівень | Що | Виправлення | Тест |
|---|---|---|---|---|
| N-1 | Medium | Шаблон `default` виводив ім'я акаунта або його хеш, адресу клієнта й усі поля `data` (`by` з іменем адміністратора, причина блокування, введена працівником) | `scrub`: поля запису очищено, `data` — лише дозволені ключі | `TestNotify_NoPersonalData` |
| N-2 | Medium | `lock`, `unlock` (`lock_account` у дефолтному переліку) — ім'я заблокованого акаунта чи адреса (`data.key`) | ключ не передається; повідомлення каже, що заблоковано акаунт чи адресу | `TestNotify_NoPersonalData`, `TestNtfy_Publish` |
| N-3 | Medium | Атака і зведення — адреси джерел (до 10) | кількість джерел (`sources_count`, `.Digest.Sources`) | `TestScenario39_CooldownAndDigest`, `TestScrub` |
| N-4 | Medium | Тіло вебхука за замовчуванням — увесь запис (`account`, `account_hash`, `client_ip`, `client_port`, `conn_id`, `data`) | запис після `scrub` | `TestAudit14_A2_WebhookBodyTemplate` |
| N-5 | Medium | `template_dir`, `subject_template`, `body_template` могли вивести будь-яке поле | шаблони отримують запис після `scrub` | `TestNotify_NoPersonalData`, `TestTemplateDir_OverrideNotEscaped` |
| N-6 | Low | `honeytoken` — ім'я акаунта-пастки й адреса клієнта | лише операція й профіль | `TestNotify_NoPersonalData` |
| N-7 | Low | `cert_expiring` — суб'єкт сертифіката (може містити адресу пошти) | не передається; профіль і дата | `TestNotify_NoPersonalData` |
| N-8 | Info | ТЗ (§27.2, §27.7) називало канали сповіщень одержувачами персональних даних і передачею за межі країни | ТЗ змінено: канали персональних даних не отримують | — |

Тести безпеки A2 (екранування в Telegram, пошті, Virola, вебхуку) лишилися з тими самими перевірками: ворожий текст подається через назву профілю, яка й далі доходить до шаблонів, і кожен тест додатково перевіряє, що ім'я акаунта не надіслано. Без `scrub` падають `TestNotify_NoPersonalData`, `TestAudit14_A2_WebhookBodyTemplate`, `TestAudit14_A2_TelegramCustomTemplateUnescaped`.

## Залишкові ризики

- **Експорт подій `[events]`** (stdout, файл, syslog, `[[events.webhook]]`) містить усю подію, зокрема ім'я акаунта (або хеш з `hash_accounts`) і адресу клієнта. Це журнал організації для її систем, а не сповіщення; правило §3.4 його не змінює.
- **Назви профілів і каталогів** — ідентифікатори конфігурації, вони доходять до сповіщень. Назвати профіль іменем людини може лише адміністратор у файлі конфігурації; це не перевіряється.
- **Причина недоступності каталогу** (`upstream_down`, `data.reason`) — текст помилки з'єднання: адреса й порт сервера каталогу, не людини.

# Stage 38, 38c, 38e, 38g, 38i, 38k, 38n і 38p — аудит безпеки перед версією 1.0

Порядок — `SPEC.md` §24.8. Звіти, плани сканування й тести знахідок зберігаються поза цим репозиторієм; тут записано лише дату, перевірений коміт і вердикт.

| Аудит | Дата | Перевірений коміт | Вердикт |
|---|---|---|---|
| Stage 38 | 2026-12-23 | `0bdd8bc` (`develop`, 0.79.1) | НЕ МОЖНА: 4 високі |
| Stage 38c, повторний після виправлень Stage 38b | 2026-12-25 | `98c6c6c` (`develop`, 0.98.0) | НЕ МОЖНА: 3 високі; 1 невиконана вимога ASVS рівня 2 |
| Stage 38e, повторний після виправлень Stage 38d | 2026-12-26 | `333a460` (`develop`, 0.107.0) | НЕ МОЖНА: 13 високих; 1 перевірку не завершено |
| Stage 38g, перевірка лише виправлень Stage 38f (`SPEC.md` §45.1) | 2026-12-27 | `f3deff0` (`develop`, 0.114.0) | НЕ МОЖНА: 1 висока |
| Stage 38i, перевірка лише змін Stage 38h (`SPEC.md` §47.1) | 2026-12-28 | `aaacdb7` (`develop`, 0.118.0) | НЕ МОЖНА: 1 знахідка Stage 38h не закрита (N89, низька) |
| Stage 38k, перевірка лише змін Stage 38j (`SPEC.md` §48.1) | 2026-12-29 | `e29ef3e` (`develop`, 0.119.2) | НЕ МОЖНА: 1 нова середня знахідка у виправленні N113 (N127) |
| Перевірка лише виправлення N127 (`SPEC.md` §48.2) | 2026-12-29 | `65dd142` (гілка PR, 0.119.3) | НЕ МОЖНА: N127 закрито частково, 1 нова середня у виправленні. Усе виправлено наступними комітами того самого PR; повторної перевірки не було — рішення власника |
| Stage 38n, перевірка лише виправлення N127 і змін Stage 38m (`SPEC.md` §49.1) | 2026-12-30 | `e7d105a` (`develop`, 0.119.4) | НЕ МОЖНА: 2 середні, N127 закрито не до кінця (N138, N139); 1 вимогу §49.4 не виконано дослівно (N144, низька) |
| Stage 38p, перевірка лише змін Stage 38o (`SPEC.md` §50.1) | 2027-01-02 | `7bd7071` (`develop`, 0.124.0) | НЕ МОЖНА: 3 середні (N154–N156); 7 низьких, через які правила §50.2, §50.3 чи §50.6 виконано не до кінця (N157–N160, N164, N170, N171) |
