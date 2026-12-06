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
| **A5-2** | `internal/ratelimit` (lockdown) | `lockdown.auto` вмикався від high `attack_start` (≈15 bind'ів з одного IP), а lockdown поважав лише `lockdown.allow_cidrs` — застосунок, вказаний лише в `ratelimit.allow_cidrs` (розкладка `deploy/virola-stack`), відрізався повністю. | `TestAudit14_A5_LockdownIgnoresRatelimitAllowCIDRs`, `TestAudit14_A5_AutoLockdownCutsOffAllowCIDRsApp` | `00581b1`: lockdown обслуговує й джерела `ratelimit.allow_cidrs`; решта відхиляється без upstream |
| **A3-2** | `internal/vdir/directory.go` (`fetchUsers`), `internal/ldapfilter` (`Split`) | Терм на `memberOf` або computed-атрибут переносив увесь фільтр у пост-фільтр, а upstream-пошук виконувався з `SizeLimit=0`: один запит витягував і трансформував усіх користувачів усіх bases (повний скан каталогу на запит, обмежений лише `search_rps`). | `TestAudit14_A3_PostFilterPullsWholeDirectory` (40 000 записів заради відповіді з 10) | `50d880e`: кандидати пост-фільтрованого пошуку обмежені `limit+1` як і звичайного; урізаний набір → `sizeLimitExceeded`; без віртуальних груп `memberOf` класифікується як denied (false), upstream не питається |
| **A9-1** | `deploy/seccomp.json`, `docker-compose.yml` | Профіль не містив `arch_prctl`, `statx`, `faccessat2`, `fchmodat`, `pidfd_open`, `pidfd_send_signal`, `waitid`, `statfs`, `restart_syscall`: runc 1.5 не міг запустити контейнер, а `aldap` падав із SIGSEGV після відмови `arch_prctl` — штатний compose-запуск із цим профілем не працював. | strace `aldap check` і `aldap run`; `docker run --read-only --cap-drop ALL --user 65532 --security-opt seccomp=old` → контейнер не стартує (rc 127); `TestSeccompCoversObservedSyscalls` (10 відсутніх) | `4f133cf` + профіль у `stage-14: wip`: усі потрібні syscall'и, `socket` лише AF_UNIX/AF_INET/AF_INET6; перевірено запуском: `check --quick` rc 0, `aldap run` слухає порт |

### Medium

| ID | Компонент | Опис | Відтворення | Виправлення |
|---|---|---|---|---|
| **A1-2** | `internal/vdir/bind.go` | Ключ lock для client_bind був сирим рядком DN: будь-яке інше написання (`CN=Virola, OU=…`, `cn=\76irola,…`) давало новий бюджет і новий запуск argon2id (64 MiB, ~200 мс) — обхід lock + CPU/RAM-ампліфікація. | `TestAudit14_A1_ClientBindLockKeyCanonical` | `417124b`: ключ = канонічний `ClientBindDN.String()` |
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
| А.6 TLS і секрети | мін. TLS 1.2 усюди, шифри Go-дефолт, перевірка сертифіката upstream + SNI + IP SAN, `tls_insecure_skip_verify` лише явно з WARN+подією, StartTLS без fallback; API без TLS поза loopback відхиляється двічі; notify — без редиректів, URL без токена в помилках; IPC 0600; record 0600 + Lstat; bundle 0600; матриця `TestNoSecretsInOutput` і таблиця обнулення — у звіті субагента | 2 Medium, 3 Low |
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
8. **Аудит сервісного акаунта** не покриває `adminCount=1`, `primaryGroupID` 512/519/544/548, well-known SID і перейменовані/локалізовані групи — рекомендація: порівнювати `objectSid` з well-known RID.
9. **Постачання:** digest-піни DHI (A9-3), ruleset/захист тегів GitHub (A9-4), `image`-job на PR (A9-5), відтворюваність збірки (A9-7) — відкриті/прийняті, див. таблицю.
10. **Читачі файлів без ліміту** (A10-11 частково): CA/cert/mock/template читаються `os.ReadFile` без обмеження розміру — довіряється оператору, який пише конфіг.

Ручний чекліст для власника (потребує реального стенду):

- [ ] **AD / Windows Server 2025**: `aldap check --online` проти DC з «Require signing» по `ldap://` → очікувано помилка з кодом 8 і підказкою; по `ldaps://` і `starttls` — ок; анонімне читання RootDSE по 389 — перевірити, чи дозволене (клітинка ⁉️ вище).
- [ ] **AD**: перевірити, що після 3 невірних паролів `badPwdCount` = 3 і `lockoutTime` = 0; повторити через `lock_duration` — одна невдача має заблокувати знову на 30 хв (ескалація).
- [ ] **AD**: `audit_service_account` на акаунті з primaryGroupID = 512 (Domain Admins як primary group) — очікувано *не* спрацює (залишковий ризик 8).
- [ ] **Virola**: власний CA / перевірка сертифіката (SPEC §14); формат paged cookie; поведінка при `sizeLimitExceeded` для `(memberOf=…)` у каталогах > `max_result_size`.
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
- `events.hash_accounts` хешує лише поле `account`; `data.key`, `data.account`, `filter_norm` лишаються відкритим текстом.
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

## Місця застосування (перевірені аудитом)

| Місце | Фільтр джерела | Висновок |
|---|---|---|
| Пошук і читання клієнта, пейджинг, TTL-кеш (`directory.go` `splitFilter` → `scoped`, `fetchUsers`) | так, `Restrict` для кожного джерела | OK |
| Репліка (`replica.go` `SyncReplica`, `replicaUsers`) | так | OK |
| Bind за віртуальним DN, `require_membership` (`bind.go` `lookupUser`) | так (`scoped`) | OK; F2 (старіша) виправлена |
| Ключ rate limit (`bind.go` `resolveIdentity`, тепер лише для UPN; `pinAccount` для `DOMAIN\user`/голого імені) | ні: кожне піддерево профілю (і `base_dn` для `pinAccount`), лише атрибут ідентичності | Клієнту не повертається; DECISIONS «Sources: bind identity», «User bind: account DN» |
| `members.bases` (`groups.go` `groupBaseMembers`, також типові бази груп) | всередині фільтрованого джерела — так; навколо — записи під фільтрованими джерелами відкидаються, джерело шукається зі своїм фільтром | F1 виправлено |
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

Спроби обходу, що не вдалися (аудит): клієнтські фільтри з OR, NOT, absolute true/false, extensible match (включно з `:dn:`), memberOf на реальні й віртуальні групи, `distinguishedName`, `objectGUID`, `*` в RDN; бази пошуку вище, нижче й рівні джерелу, реальні DN upstream, усі scope, пейджинг і `sizeLimit`; ключі TTL-кешу й репліка; `include` і обхід груп з незвично записаними DN (закрита відмова); бази груп усередині, рівні, навколо й поза фільтрованим джерелом у звичайному написанні; reload з поганими `sources` (працююча конфігурація зберігається).

Golden (вимога 2): аудит записав 7 додаткових конфігурацій (≈500 запитів) на обох комітах. Запити побайтово однакові, крім повтору бази (F3), який тепер є помилкою конфігурації.

## Вердикт за вимогами ТЗ 2.5 (після виправлень)

| Вимога | Статус |
|---|---|
| 1. Лише звуження | виконано: клієнтські входи не розширюють вибірку; написання DN, що розходиться з каталогом (F1), впізнається або закривається відмовою; підміна акаунта через UPN (F2) закрита |
| 2. Ідентичні запити без `sources` | виконано: golden без змін. Окремо змінено лише bind `DOMAIN\user`/голим іменем (F2, поза функцією `sources`): пошук за sAMAccountName і bind за DN |
| 3. Закрита відмова | виконано: помилки `Restrict`, непідтримуваний scope і нерозібрані DN дають відмову або відсутність запиту |
| 4. Жодних нових клієнтських входів | виконано |
| 5. Не більше розкриття в логах і подіях | виконано: `/v1/profiles` показує base і `filtered`; текст фільтра — лише admin-scope |
| 6. Валідація і гаряче перезавантаження | виконано: синтаксис, невідомі ключі, перекриття (тепер з урахуванням псевдонімів типів, регістру й ширини), `#hex`, `base_dn`, `shadow.bases`, змінні середовища; reload з помилкою зберігає працюючу конфігурацію |

## Залишкові ризики

- Порівняння DN не згортає форми нормалізації Unicode (NFC/NFD) і тип кани: для цього потрібна нова залежність (`golang.org/x/text`). Для баз груп таке написання закривається відмовою (учасників бракує). Перекриття піддерев профілю, записаних у таких формах, не виявляється. Ручний чекліст: DN у конфігу записувати так, як їх показує каталог.
- Акаунти поза `base_dn` і піддеревами профілю, а також акаунти довірених доменів більше не прив'язуються через `DOMAIN\user` чи голе ім'я — лише через UPN.
- Samba відхиляє явний UPN, що дорівнює неявному UPN іншого акаунта (`sAMAccountName@realm`); AD його допускає. На Samba F2 відтворено з UPN в іншому суфіксі.
