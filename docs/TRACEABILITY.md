# ALDAP — матриця трасованості вимог (SPEC.md v1.0 → код → тести)

> **Походження і межі.** Матрицю склав субагент зі свіжим контекстом за станом коду на коміті `2cc919b`
> (до виправлень аудиту); координатор перевірив механічно, що **248 із 248** названих тестів існують у
> репозиторії (решта збігів — префікси-шаблони `TestEngine_`, `TestSamba_` тощо), а зміст рядків — вибірково, не повністю.
> Зміни після аудиту, що впливають на рядки: SEC-05 (глибина BER > 64) — **виконано** (`sec: refuse BER nesting deeper than 64`);
> нові ключі й поведінка: `api.max_streams`, `client_bind.password_hash` маскується як секрет, `include` лише upstream/profile,
> правила валідатора A.10 — див. `docs/AUDIT.md`.


Дата аудиту: 2026-10-26. Об'єкт: робоче дерево репозиторію (модуль `aldap`, шляхи нижче — від кореня репозиторію) на момент аудиту.
Метод: кожна вимога перевірена читанням/grep коду та відкриттям тесту, який її реально асертить (а не лише викликає). Твердження `docs/STATE.md`, `CHANGELOG.md`, `TASKS.md` не бралися до уваги. `docs/DECISIONS.md` використано лише для рядків, що обґрунтовують свідомі відхилення (цитуються як `DECISIONS YYYY-MM-DD «topic»`).
Покриття шести пакетів §13.6 виміряно командою `go test -cover` під час аудиту.

Статуси: `виконано` / `частково` / `не виконано` / `свідомо змінено (DECISIONS YYYY-MM-DD «topic»)`.

---

## 1. §1 Цілі, не-цілі та заборони CLAUDE.md

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| G-01 | Вибірка користувачів з кількох OU/CN за канонічними фільтрами без зміни AD | 1.1.1 | `internal/vdir/directory.go:705` `fetchUsers` (паралельно по `bases`), `:766` `dedupeKey`; `internal/ldapfilter/filter.go:95` `Parse` | `TestSearch_MergeDedupeExclude` (`internal/vdir/vdir_test.go`), `TestDaemon_App` (`cmd/aldap/stage5_test.go`), `TestSamba_AppDirectory` | виконано | |
| G-02 | Транспорт клієнт→ALDAP: ldap, ldap+StartTLS, ldaps | 1.1.2 | `internal/listener/listener.go:120` `newGeneration`, `conn.go:578` `startTLS`; `config.go:239` `transport` | `TestBindSearch_Plain`, `TestLDAPS`, `TestStartTLS_Flows` (`internal/listener/listener_test.go`); `TestDaemon_Ldapsearch` (`-ZZ`) | виконано | |
| G-03 | Транспорт ALDAP→upstream: ldap, ldap+StartTLS, ldaps; термінація TLS своїм сертифікатом | 1.1.2 | `internal/upstream/conn.go:66` `dialer.dial`, `:37` `buildTLSConfig`; `internal/tlsutil/manager.go` | `TestIntegration_TLS` (`internal/upstream/integration_test.go`), `TestDaemon_TLSTermination` (`cmd/aldap/daemon_test.go`) | виконано | |
| G-04 | Віртуальна база: злиття bases, map атрибутів/objectClass, computed, групи, nested, маскування | 1.1.3 | `internal/vdir/directory.go:779` `transform`, `:816` `mask`; `internal/vdir/groups.go`; `internal/profile/attrs.go` | `TestTransform_ComputedMaskObjectClass`, `TestGroups_App`, `TestGroups_Generic` (`internal/vdir/stage5_test.go`) | виконано | |
| G-05 | Блокування у ALDAP спрацьовує раніше за lockout AD | 1.1.4 | `internal/ratelimit/ratelimit.go:676` `PostBind` (`account.max_failures=3`), `validate.go:388` warn при ≥5 | `TestPolicy_AccountLock` (`internal/ratelimit/ratelimit_test.go`), `TestStage6_AccountLockAndNegativeCache`, `TestSamba_AccountLock` | виконано | |
| G-06 | Телеметрія для IDS/IPS/ITSM: події, вебхуки, pull-API, активні дії (блок через API) | 1.1.5 | `internal/events/bus.go`, `webhook.go`; `internal/api/handlers.go:193` `handleLockCreate` | `TestWebhookSink_Cases`, `TestEvents_SinceLimitTypes`, `TestLocks_CreateListDeleteLockdown` (`internal/api/api_test.go`) | виконано | |
| G-07 | Повна конфігурація без UI; секрети через файли/змінні | 1.1.6 | `internal/config/load.go:74` `Load`, `env.go:109` `applyEnv`; `internal/secret/secret.go:176` `Resolve` | `TestEnv_MinimalWithoutFile`, `TestResolver_Resolve` | виконано | |
| G-08 | TUI `aldapctl` | 1.1.7 | `cmd/aldapctl/tui.go`, `tui_keys.go:9` (7 вкладок) | `TestTUI_Navigation`, `TestTUI_UnlockConfirm`, `TestRunTUI_Interactive` (`cmd/aldapctl/tui_test.go`) | виконано | |
| G-09 | Failover між DC, кеш/репліка, hot-reload | 1.1.8 | `internal/upstream/upstream.go:212` `candidates`, `:242` `do`; `internal/cache/ttl.go`, `replica.go`; `cmd/aldap/run.go:126` `reload` | `TestIntegration_FailoverAndReturnToPrimary`, `TestTTL_StaleWhileDown`, `TestReplica_SyncKeepsLastCopy`, `TestStage12_ListenAddRemove` | виконано | |
| N-01 | Жодного запису в upstream; add/modify/delete/modDN/password change → `unwillingToPerform` | 1.2 | `internal/listener/conn.go:483` `deny` (compare → `compareFalse`), `message.go:384` `deniedOp`; жодного `Add/Modify/Del/ModifyDN/PasswordModify` на go-ldap-клієнті (grep) | `TestDenied_Operations` (`internal/listener/listener_test.go`: коди + `op_denied` на кожну з 7 операцій) | виконано | Compare → `compareFalse` + `op_denied` (DECISIONS 2026-10-18 «Compare op») |
| N-02 | Жодної зміни паролів | 1.2 | `conn.go:563` `handleExtended` → будь-який extended (крім StartTLS) → `deny` з `oid` | `TestDenied_Operations` (`PasswordModify` → `unwillingToPerform`, `op_denied{oid}`) | виконано | Виняток — зміна власного пароля в `standalone` за `directory.local.ldap_password_change` (§26.4, Stage 28c): `listener/password.go`, `vdir/password.go`; вимкнено — `TestStage28c_PasswordChangeOff` |
| N-03 | Без Kerberos/GSSAPI до upstream; лише simple bind | 1.2 | `internal/upstream/upstream.go:513` `UserBind` → `c.Bind(dn, password)`; `listener/conn.go:518` SASL → `authMethodNotSupported` | `TestProtocol_Edges/sasl` (`internal/listener/listener_test.go:504`) | виконано | |
| N-04 | Без веб-UI/SCIM/зовнішньої БД/кластера | 1.2 | Пакети `internal/*` (перелік) — HTML/SCIM/SQL відсутні (grep `sqlclosecheck`-лінтер увімкнено, але SQL-коду немає) | немає (негативна вимога) | виконано | |
| N-05 | Без YAML у конфігурації | 1.2 | `internal/config/load.go:142` `decode` — лише `BurntSushi/toml`; `yaml` у коді зустрічається тільки як назва файлу `openapi.yaml` | `TestLoad_Errors` (приймає лише TOML) | виконано | `go.yaml.in/yaml/v3` — лише indirect (prometheus/common) |
| B-01 | Заборона 1: ніякого запису в upstream; клієнтські запити → `unwillingToPerform` + `op_denied` | CLAUDE.md | як N-01 | `TestDenied_Operations` | виконано | |
| B-02 | Заборона 2: паролі/токени ніколи не логуються; обов'язковий `TestNoSecretsInOutput` | CLAUDE.md | `internal/secret/secret.go:36-55` `Inline/Value.String/LogValue/MarshalText` → `***`; `internal/events/redact.go:12`; `internal/vdir/directory.go:936` `redactFilter`; `listener/conn.go:355` recover друкує лише тип | `TestNoSecretsInOutput_Config`, `_Headers`, `_Daemon` (`cmd/aldap/daemon_test.go:600`), `_API`, `_Notify`, `_Upstream`, `_Bundle`; `TestRunCheck_NoSecretsInOutput`; CI крок `go test -run TestNoSecretsInOutput -tags integration ./...` | виконано | |
| B-03 | Заборона 3: `*` в `attrs.allow` відхиляється | CLAUDE.md | `internal/config/validate.go:632` (`*` та `+` → помилка) | `TestValidate_Rules/profile_attrs_star` | виконано | |
| B-04 | Заборона 4: `tls_insecure_skip_verify` дефолт `false`, ніколи не вмикається «для тестів» | CLAUDE.md | `config.go:64` (zero-value false); єдине `InsecureSkipVerify = true` — `internal/upstream/conn.go:53` під `if cfg.TLSInsecureSkipVerify`; тести використовують CA `internal/testdir/tls.go` | `TestLoad_DefaultsAndTypes`, `TestIntegration_TLS` | виконано | |
| B-05 | Заборона 5: не спрощувати rate limit/IDS заради тестів | CLAUDE.md | Логіка `ratelimit.go:603/676`, `ids.go:322-410` відповідає SPEC-порогам | `TestPolicy_*`, `TestEngine_*` | виконано | Перевірено, що тести асертять SPEC-пороги (6 акаунтів для spray, 3 невдачі для lock) |
| B-06 | Заборона 6: без веб-UI, SCIM, Kerberos, запису паролів | CLAUDE.md | як N-02…N-04 | — | виконано | |
| B-07 | Заборона 7: невідомі ключі конфігу — помилка | CLAUDE.md | `internal/config/load.go:169` `md.Undecoded()` → `ErrUnknownKey`; `env.go:109` невідома `ALDAP_*` → помилка | `TestLoad_Errors/unknown_*` (`config_test.go:188-190`), `TestEnv_Overrides/unknown*` (`:395-397`), `TestRunCheck_Cases/unknown_key` | виконано | |

## 2. §2.1 Пакети та §2.2 Залежності

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| P-01 | `cmd/aldap`: демон; підкоманди `run`, `check`, `version`, `gen-ca`, `gen-cert`, `service install/uninstall` | 2.1 | `cmd/aldap/main.go:42-55`; `service.go:137-141` (також `start/stop/restart/status/run`) | `TestRun_Commands` (`cmd/aldap/main_test.go`), `TestRunService_Actions`, `TestGenCA_GenCert` | виконано | |
| P-02 | `cmd/aldapctl`: TUI (Bubble Tea) + CLI тільки через API (unix socket/TCP) | 2.1 | `cmd/aldapctl/main.go:157` `commands`, `client.go:60` `newClient` (IPC або `--url`) | `TestCLI_Golden`, `TestContract_RealAPI`, `TestClient_Transport` | виконано | |
| P-03 | `internal/config`: модель TOML, env/secret-files, валідація, hot-reload, `include` | 2.1 | `internal/config/{config,load,env,validate,defaults}.go` | `TestLoad_Include`, `TestEnv_Overrides`, `TestValidate_Rules` | виконано | |
| P-04 | `internal/secret`: резолвер `*_file`, `*_env`, inline | 2.1 | `internal/secret/secret.go:176` `Resolve`, `:219` `Probe` | `TestResolver_Resolve`, `TestSource_Check` | виконано | |
| P-05 | `internal/listener`: власний LDAP-фронтенд на `go-asn1-ber` + кодеки go-ldap; gldap не використовується | 2.1 | `internal/listener/message.go:115` `parseMessage` (`ber.DecodePacketErr`, `ldap.DecodeControl`); імпортів `gldap` у listener немає | `TestBindSearch_Plain`, `FuzzParseMessage` | виконано | DECISIONS 2026-10-18 «Listener not on gldap» |
| P-06 | `internal/profile`: bases, обов'язковий фільтр, allowlist, мапінги | 2.1 | `internal/profile/rules.go:84` `Compile` | `TestCompile_Errors`, `TestAttrs`, `TestClassifyBase` | виконано | |
| P-07 | `internal/vdir`: переписування DN/фільтрів, злиття, групи, nested, computed/masked, honeytokens | 2.1 | `internal/vdir/{directory,groups,honeytoken,bind,static,replica,mock}.go` | `TestSearch_Users`, `TestGroups_*`, `TestHoneytokens` | виконано | |
| P-08 | `internal/ldapfilter`: парсер/серіалізатор RFC 4515 з AST, переписування, AND-ін'єкція, перевірка допустимості | 2.1 | `internal/ldapfilter/filter.go:95`, `ops.go:20 Inject`, `:55 MapAttrs`, `:140 Split` | `TestParse_Shapes`, `TestInjectExclude_Cases`, `TestSplit_Cases`, `TestCorpus_RoundTrip` | виконано | |
| P-09 | `internal/upstream`: пул, health-check, failover, paged results, referral handling | 2.1 | `internal/upstream/{pool,health,upstream}.go`; referrals ігноруються (`upstream.go:427,440`) | `TestPool_Lifecycle`, `TestHealth_KindsAndEvents`, `TestSearch_PagingAndFailover` | виконано | Referrals: DECISIONS 2026-10-18 «Referrals» |
| P-10 | `internal/cache`: `none`/`ttl`/`replica`, stale-while-down | 2.1 | `internal/cache/ttl.go:192`, `replica.go:109` | `TestTTL_StaleWhileDown`, `TestReplica_RunAndTrigger` | виконано | |
| P-11 | `internal/ratelimit`: token bucket IP/акаунт, негативний кеш, затримки, tarpit, lockdown, honeypot | 2.1 | `internal/ratelimit/ratelimit.go:603 PreBind`, `:577 tarpit`, `:388 SetLockdown` | `TestPolicy_BucketsLockdownTarpit`, `TestPolicy_NegativeCache` | виконано | |
| P-12 | `internal/ids`: spray, stuffing, slow brute, enumeration, recon, baseline/anomaly, fingerprint | 2.1 | `internal/ids/{ids,recon,baseline,indicators,masked}.go` | `TestEngine_Spray`, `TestEngine_StuffingAndSlowBrute`, `TestEngine_Enumeration`, `TestEngine_Recon`, `TestEngine_Baseline` | виконано | |
| P-13 | `internal/events`: шина, схема `aldap.event.v1`, кільцевий буфер, sinks stdout/jsonl/syslog/webhook | 2.1 | `internal/events/{bus,record,sinks,syslog,webhook,configure}.go` | `TestBus_WrapAndRing`, `TestFileSink_Rotation`, `TestSyslogSink_Cases`, `TestWebhookSink_Cases` | виконано | |
| P-14 | `internal/notify`: telegram, virola, email, webhook; cooldown/дайджест | 2.1 | `internal/notify/{notify,channels,template}.go` | `TestScenario39_CooldownAndDigest`, `TestEmail_Modes`, `TestVirola_Path`, `TestWebhook_BodyTemplate` | виконано | |
| P-15 | `internal/api`: HTTP/JSON + SSE + `/metrics`; токени зі scope; OpenAPI | 2.1 | `internal/api/{api,auth,handlers,stream,indicators}.go` | `TestScopes_EveryRoute`, `TestStream_LastEventID`, `TestOpenAPIRoutes` | виконано | |
| P-16 | `internal/tlsutil`: вбудований CA, випуск/перевипуск, імпорт зовнішнього, перевірка строку | 2.1 | `internal/tlsutil/ca.go`, `manager.go:255 Check` | `TestCA_GenerateLoad`, `TestManager_BuiltinLifecycle`, `TestManager_ExternalExpiring` | виконано | |
| P-17 | `internal/record`: record/replay, shadow-режим | 2.1 | `internal/record/{recorder,shadow,compare,format}.go` | `TestRecorder_StartStopAndMode`, `TestShadow_Diff`, `TestStage11_RecordReplayShadow` | виконано | |
| P-18 | `internal/metrics`: Prometheus | 2.1 | `internal/metrics/metrics.go:46 New` | `TestMetrics_Exposition` | виконано | |
| P-19 | `internal/testdir`: in-memory LDAP на gldap (єдине місце gldap) з AD-подібною схемою | 2.1 | `internal/testdir/{server,handlers,match}.go` (єдині імпорти `gldap`) | `TestBind_ADCodes`, `TestSearch_Paging`, `TestServer_StartTLSAndLDAPS` | виконано | |
| D-01 | `github.com/jimlambrt/gldap` — лише testdir; MIT | 2.2 | `go.mod` v0.1.14; імпорт тільки в `internal/testdir` | — | виконано | |
| D-02 | `github.com/go-ldap/ldap/v3` — клієнт до upstream + кодеки; MIT | 2.2 | `go.mod` v3.4.14; `internal/upstream`, `internal/listener` | — | виконано | |
| D-03 | `github.com/go-asn1-ber/asn1-ber` — BER фронтенда; MIT | 2.2 | `go.mod` v1.5.8; `internal/listener/message.go` | — | виконано | |
| D-04 | `github.com/BurntSushi/toml`; MIT | 2.2 | `go.mod` v1.6.0; `internal/config/load.go` | — | виконано | |
| D-05 | `charmbracelet/bubbletea`, `bubbles`, `lipgloss`; MIT | 2.2 | `go.mod` v1.3.10 / v1.0.0 / v1.1.0 | — | виконано | DECISIONS 2026-10-23 «Bubble Tea v1» |
| D-06 | `github.com/kardianos/service`; zlib | 2.2 | `go.mod` v1.3.0; `cmd/aldap/service.go` | `TestServiceConfig_Platforms` | виконано | |
| D-07 | `github.com/prometheus/client_golang`; Apache-2.0 | 2.2 | `go.mod` v1.25.0 | — | виконано | DECISIONS 2026-10-19 «New dependency prometheus/client_golang» |
| D-08 | `github.com/Microsoft/go-winio`; MIT | 2.2 | `go.mod` v0.6.4; `internal/api/ipc_windows.go` | `TestListenIPC_Pipe` (windows) | виконано | DECISIONS 2026-10-23 «Named pipe on Windows» |
| D-09 | Правило ліцензій: лише MIT/BSD/ISC/Apache-2.0/zlib/MPL-2.0; `make licenses` генерує `THIRD_PARTY_LICENSES.md`; CI перевіряє allowlist | 2.2 | `Makefile` `ALLOWED_LICENSES`, `scripts/licenses.sh`; `.github/workflows/ci.yml:36-37` (`make licenses` + `git diff --exit-code`) | немає (CI-крок) | виконано | `Unlicense` додано до allowlist (пермісивна, не copyleft) |
| D-10 | Модулі в `go.mod` require (direct), яких немає в таблиці §2.2 | 2.2 | `github.com/hashicorp/go-hclog` v1.6.3 (testdir, через gldap) — DECISIONS 2026-10-18 «Stage 3 dependencies»; `github.com/prometheus/client_model` v0.6.3 (`internal/metrics/metrics.go:14` `dto`) — DECISIONS не згадує окремо (транзитивна до client_golang, Apache-2.0); `golang.org/x/crypto` v0.57.0 (`internal/profile/argon2.go:11`, argon2id, SPEC §9) — у §2.2 згадана як транзитивна BSD-3 | — | частково | `client_model` та прямий `x/crypto` не мають рядка в DECISIONS; ліцензії допустимі, `THIRD_PARTY_LICENSES.md` генерується автоматично |

## 3. §3 Конфігурація

### 3.1–3.3 Джерела, секрети, env

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| C-01 | Пріоритет: env > файли секретів > toml(+include) > дефолти | 3.1 | `internal/config/load.go:74` `Load` (Default → файл → include → `applyEnv`); секрети резолвляться при старті (`cmd/aldap/daemon.go:252`) | `TestEnv_Overrides`, `TestLoad_DefaultsAndTypes` | виконано | |
| C-02 | Три взаємовиключні форми секрету `X`/`X_file`/`X_env`; валідатор забороняє >1 | 3.2 | `internal/secret/secret.go:118` `Source.Check`; `validate.go:232` `checkSecret` | `TestSource_Check`, `TestValidate_Rules/upstream_two_sources` | виконано | |
| C-03 | Inline дозволено, але `aldap check` попереджає | 3.2 | `validate.go:247` warn «inline secret» | `TestValidate_Rules/upstream_inline_warn` | виконано | |
| C-04 | `X_file`: прочитати файл, обрізати кінцевий `\n` | 3.2 | `secret.go:209` `TrimRight "\r\n"` | `TestResolver_Resolve` | виконано | |
| C-05 | Перелік чутливих ключів (bind_password, client_bind.password, api.tokens[].token, notify.*.token/bot_token, email.password, webhook.hmac_secret) — усі типу секрет | 3.2 | `config.go:67,315,490,528,537,551,564,640` — тип `secret.Inline` + `_file/_env` | `TestConfigDocsInSync` (type=secret без дефолту) | виконано | `tls.key` — шлях (string), вміст читається `tlsutil` |
| C-06 | Секрети не потрапляють у логи/події/API (`GET /v1/config` → `***`)/`aldapctl bundle` | 3.2 | `secret.go:36-55`; `cmd/aldap/control.go:124` `ConfigTOML`; `cmd/aldapctl/bundle.go:116` `redactTOML` | `TestNoSecretsInOutput_API`, `TestNoSecretsInOutput_Bundle`, `TestBundle_Redact` | виконано | |
| C-07 | Схема env `ALDAP_<SECTION>_<KEY>`, іменовані таблиці `ALDAP_UPSTREAM_<NAME>_<KEY>`, верхній регістр, `-`→`_`, списки через кому | 3.3 | `env.go:109` `applyEnv`, `:98` `normalizeName`, `:275` `splitList` | `TestEnv_Overrides`, `TestEnv_Leaves` | виконано | DECISIONS 2026-10-18 «Table names from env», «Env coverage» (вільні таблиці та масиви таблиць з env не задаються) |
| C-08 | Мінімальна конфігурація повністю через env (один upstream + один профіль) | 3.3 | `env.go:198` `namedEntry` створює таблиці | `TestEnv_MinimalWithoutFile` (`config_test.go:299`) | виконано | |

### 3.4 Ключі конфігурації (поле Go → дефолт → валідація)

Усі поля — `internal/config/config.go` (рядок), дефолти — `internal/config/defaults.go` (`Default()` :58, `DefaultUpstream()` :128, `DefaultProfile()` :144, `DefaultWebhook()` :167, `DefaultChannel()` :176), валідація — `internal/config/validate.go`. Документація — `docs/config.md`, синхронізована тестом `TestConfigDocsInSync`.

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| K-S1 | `server.log_level` дефолт `info` | 3.4 | `config.go:33`; дефолт :62 = info ✓; `validate.go:281` oneOf | `TestValidate_Rules/server_log_level` | виконано | |
| K-S2 | `server.log_format` дефолт `text` | 3.4 | `config.go:34`; дефолт ✓; `validate.go:280-290` oneOf | `TestLoad_DefaultsAndTypes` | виконано | |
| K-S3 | `server.ipc_socket` дефолт `/run/aldap/aldap.sock` / `\\.\pipe\aldap`; права 0600 | 3.4 | `config.go:35`; `defaults.go:49` `DefaultIPCSocket`; `internal/api/ipc_unix.go:46` chmod 0600 | `TestIPC_Socket` (`ipc_unix_test.go:41` перевіряє 0600) | виконано | |
| K-S4 | `server.shutdown_timeout` дефолт `30s` | 3.4 | `config.go:36`; дефолт ✓; `validate.go:280` positive | `TestValidate_Rules/server_timeout` | виконано | |
| K-S5 | `server.max_connections` дефолт `1024` | 3.4 | `config.go:37`; дефолт ✓; `internal/listener/listener.go:549` `Limiter` | `TestLimits` (listener), `TestLoad_DefaultsAndTypes` | виконано | |
| K-S6 | `server.include` glob-шаблони; дублювання імен — помилка | 3.4 | `config.go:38`; `load.go:113` `loadFile` (вкладені include не слідуються) | `TestLoad_Include` (`config_test.go:213`) | виконано | |
| K-T1 | `tls.mode` `builtin-ca` (дефолт) / `external` | 3.4 | `config.go:43`; дефолт ✓; `validate.go:296` | `TestValidate_Rules/tls_external_no_cert` | виконано | |
| K-T2 | `tls.ca_dir`; створюється `gen-ca` або авто при `auto_init=true` | 3.4 | `config.go:44-45`; дефолт `/var/lib/aldap/ca`, `AutoInit=true`; `cmd/aldap/genca.go:31`; `tlsutil/manager.go` | `TestGenCA_GenCert`, `TestManager_BuiltinLifecycle` | виконано | |
| K-T3 | `tls.cert`, `tls.key` для `external` | 3.4 | `config.go:46-47`; `validate.go:302-307` required + `checkCertFile` | `TestValidate_Rules/tls_external_no_cert` | виконано | |
| K-T4 | `tls.auto_renew_before` дефолт `720h` | 3.4 | `config.go:48`; дефолт ✓; `manager.go:195` `dueForRenewal` | `TestManager_BuiltinLifecycle` | виконано | |
| K-T5 | `tls.expiry_alert_before` дефолт `336h` → `cert_expiring` | 3.4 | `config.go:49`; дефолт ✓; `manager.go:268-278` | `TestManager_ExternalExpiring` | виконано | |
| K-T6 | `tls.san` додаткові SAN | 3.4 | `config.go:50`; `cmd/aldap/daemon.go:479` → `tlsutil.Options.SANs` | `TestParseSANs_Covers` | виконано | DECISIONS 2026-10-18 «Server certificate SANs» |
| K-T7 | `tls.min_version` `1.2` (дефолт) / `1.3` | 3.4 | `config.go:52`; дефолт ✓; `manager.go:121-127`; `validate.go:311` | `TestValidate_SectionMethods` | виконано | |
| K-T8 | `tls.client_auth` `none/request/require` + `client_ca` | 3.4 | `config.go:53-54`; `validate.go:312-314`; `manager.go:129-133` | `TestManager_ClientAuth`, `TestValidate_Rules/tls_client_ca` | виконано | |
| K-U1 | `upstream.servers` []URL `ldap://`/`ldaps://`; схема визначає транспорт | 3.4 | `config.go:59`; `validate.go:472-487`; `internal/upstream/url.go:23` | `TestParseServerURL_Cases`, `TestValidate_Rules/upstream_bad_url` | виконано | |
| K-U2 | `starttls`, `starttls_required` | 3.4 | `config.go:61-62`; `validate.go:488-493`; `upstream/conn.go:66` | `TestIntegration_TLS`, `TestValidate_Rules/upstream_starttls_required` | виконано | DECISIONS 2026-10-18 «StartTLS failure» (без fallback у plaintext) |
| K-U3 | `tls_ca_file` | 3.4 | `config.go:63`; `upstream/conn.go:39` | `TestIntegration_TLS` | виконано | |
| K-U4 | `tls_insecure_skip_verify` дефолт `false`; WARN при кожному старті + `insecure_config` | 3.4 | `config.go:64`; `upstream/upstream.go:148-150` | `TestValidate_Rules/upstream_insecure_warn`; `TestHealth_KindsAndEvents` (insecure_config) | виконано | |
| K-U5 | `tls_server_name` | 3.4 | `config.go:65`; `upstream/conn.go:38` `ServerName` | `TestIntegration_TLS` | виконано | |
| K-U6 | `bind_dn`, `bind_password[_file|_env]` тільки читання | 3.4 | `config.go:66-69`; `validate.go:499-507` | `TestValidate_Rules/upstream_pw_without_dn`, `upstream_dn_without_pw` | виконано | |
| K-U7 | `base_dn` | 3.4 | `config.go:70`; `validate.go:507` DN syntax; `check.go` порівняння з `defaultNamingContext` | `TestValidate_Rules/upstream_bad_dn`, `TestCheck_Findings` | виконано | |
| K-U8 | `kind` `ad` (дефолт) / `generic`; AD-специфіки (objectCategory-фільтр, bit-match, memberOf, IN_CHAIN, paged, referrals ignored) | 3.4 | `config.go:60`; `defaults.go:130`; `load.go:183` `DefaultADFilter`; `vdir/groups.go:219` `ruleInChain`; `upstream.go:406` paging завжди; referrals `:427,440` | `TestEnv_MinimalWithoutFile` (default filter), `TestGroups_App`, `TestSearch_PagingAndFailover` | виконано | |
| K-U9 | `health_interval` дефолт `10s` | 3.4 | `config.go:71`; дефолт ✓; `health.go:13` | `TestHealth_KindsAndEvents` | виконано | |
| K-U10 | `health_check` `rootdse` (дефолт)/`bind`/`search` | 3.4 | `config.go:72`; дефолт ✓; `health.go:47` `probe`; `validate.go:457-461` | `TestHealth_KindsAndEvents` (`upstream_test.go:630-641` перевіряє dial/bind/search для кожного виду) | виконано | |
| K-U11 | `failover.fail_threshold=3`, `recover_threshold=2`, `prefer_primary=true` | 3.4 | `config.go:87-89`; дефолт ✓; `upstream/server.go:87` `record` | `TestServer_Record`, `TestIntegration_FailoverAndReturnToPrimary` | виконано | `unknown→up` без `upstream_up` — DECISIONS 2026-10-18 «unknown → up» |
| K-U12 | `pool.size=4`, `pool.max_idle=5m` | 3.4 | `config.go:95-96`; дефолт ✓; `pool.go:33` | `TestPool_Lifecycle` | виконано | |
| K-U13 | `timeouts.connect/bind/search` = `5s/5s/30s` | 3.4 | `config.go:101-103`; дефолт ✓ | `TestLoad_DefaultsAndTypes` | виконано | |
| K-U14 | `page_size` дефолт `500` | 3.4 | `config.go:73`; дефолт ✓; `upstream.go:414` | `TestIntegration_PagedSearch` | виконано | |
| K-U15 | `audit_service_account=true`: членство у Domain Admins/Enterprise Admins/Administrators/Account Operators → WARN + `insecure_config` | 3.4 | `config.go:74`; `upstream/audit.go:12` `AdminGroups`, `:35`, `:64` `runAudit` | `TestAudit_Cases` (`upstream_test.go:697-708`), `TestIntegration_AuditAndCheck` | виконано | DECISIONS 2026-10-18 «audit_service_account timing» (асинхронно) |
| K-R1 | `ratelimit.enabled=true` | 3.4 | `config.go:108`; дефолт ✓; `ratelimit.go:604` | `TestPolicy_ConstantTimeAndDisabled` | виконано | |
| K-R2 | `ip.max_failures=20`, `ip.window=5m`, `ip.lock_duration=15m` | 3.4 | `config.go:123-125`; дефолт ✓; `validate.go:379-381`; `ratelimit.go:685` | `TestPolicy_IPLockAndAllowlists` | виконано | |
| K-R3 | `ip.bind_rps=10` burst `20`; `ip.search_rps=50` burst `100` | 3.4 | `config.go:126-129`; дефолт ✓; `ratelimit.go:637,787` | `TestPolicy_BucketsLockdownTarpit` | виконано | |
| K-R4 | `account.max_failures=3` (< AD lockout; warn ≥5), `window=10m`, `lock_duration=15m` | 3.4 | `config.go:134-136`; дефолт ✓; `validate.go:387-389` | `TestValidate_Rules/ratelimit_account_warn`, `TestPolicy_AccountLock` | виконано | |
| K-R5 | `negative_cache_ttl=60s` (акаунт, SHA-256(salt‖пароль)) | 3.4 | `config.go:109`; дефолт ✓; `ratelimit.go:226` `HashPassword`, `:622-633` | `TestPolicy_NegativeCache` | виконано | Кешуються лише незмінні причини — DECISIONS 2026-10-19 «Negative cache scope» |
| K-R6 | `delay.base=250ms` ×2 до `delay.max=4s` | 3.4 | `config.go:141-142`; дефолт ✓; `ratelimit.go:742` `failureDelay` | `TestPolicy_ConstantTimeAndDisabled` (cap 4s) | виконано | |
| K-R7 | `constant_time_bind_fail=true` → p95 успішних | 3.4 | `config.go:110`; дефолт ✓; `ratelimit.go:752` | `TestPolicy_ConstantTimeAndDisabled` (pad 25ms) | виконано | |
| K-R8 | `lock_response` `invalidCredentials` (дефолт) / `busy` | 3.4 | `config.go:111`; дефолт ✓; `validate.go:377` | `TestPolicy_BucketsLockdownTarpit` (`busy`) | виконано | |
| K-R9 | `allow_cidrs` (IP без лімітів), `allow_accounts` (без блокування) | 3.4 | `config.go:112-113`; `ratelimit.go:557,617` | `TestPolicy_IPLockAndAllowlists`, `TestPolicy_AllowCIDRsKeepAccountLimits` | виконано | DECISIONS 2026-10-26 «allow_cidrs lifts only IP limits» |
| K-R10 | `tarpit.enabled=false`, `delay=30s`, `max_conns=64` для IP у стані attack | 3.4 | `config.go:147-149`; дефолт ✓; `ratelimit.go:577` | `TestPolicy_BucketsLockdownTarpit`, `TestStage6_Tarpit` | виконано | |
| K-R11 | `lockdown.auto=false` при `attack_start` рівня high; `lockdown.allow_cidrs/allow_accounts` | 3.4 | `config.go:154-156`; `cmd/aldap/daemon.go:105-110` `onAttack` → `SetLockdown`; `ratelimit.go:560` | `TestStage6_IPLockAndLockdown`, `TestPolicy_BucketsLockdownTarpit` | виконано | DECISIONS 2026-10-19 «Lockdown and tarpit semantics» |
| K-R12 | `[profile.<name>.ratelimit]` перевизначає будь-який ключ | 3.4 | `config.go:263,374-422` `RatelimitPatch`; `ratelimit_patch.go` `With` | `TestRatelimit_With`, `TestValidate_Rules/profile_patch_warn` | виконано | |
| K-R13 | Стан лише в пам'яті; `aldapctl locks`/`unlock` | 3.4 | `ratelimit.go:175` `Limiter` (мапи); `cmd/aldapctl/main.go:161-162` | `TestCLI_Golden` (locks), `TestCLI_Mutating` (unlock) | виконано | |
| K-I1 | `ids.spray` `window=10m`, `min_accounts=5`, `same_password_hash=true` → `attack_start{kind=spray}` | 3.4 | `config.go:196-199`; дефолт ✓; `ids.go:322` | `TestEngine_Spray` | виконано | |
| K-I2 | `ids.stuffing` `window=5m`, `min_pairs=20` | 3.4 | `config.go:204-206`; дефолт ✓; `ids.go:362` | `TestEngine_StuffingAndSlowBrute` | виконано | |
| K-I3 | `ids.slow_brute` `window=6h`, `min_failures=30`, `max_rate_per_min=2` | 3.4 | `config.go:211-214`; дефолт ✓; `ids.go:386` | `TestEngine_StuffingAndSlowBrute` | виконано | |
| K-I4 | `ids.enumeration` `min_accounts=10` послідовно без успіху | 3.4 | `config.go:219-220`; дефолт ✓; `ids.go:306` (streak) | `TestEngine_Enumeration` | виконано | |
| K-I5 | `ids.recon` сигнатури (root dump, nTSecurityDescriptor, sIDHistory, trustPartner, msDS-*, adminCount, SPN sweep, base поза профілем) → `recon{signature}` | 3.4 | `config.go:167`; `ids/recon.go:107` `Signatures` (усі 8) | `TestEngine_Recon` (`ids_test.go:218-231`) | виконано | DECISIONS 2026-10-19 «Recon and anomaly details» |
| K-I6 | `ids.anomaly` базова лінія (IP, фільтри, bases, attrs, RPS p95), `learn_for=24h`, `aldapctl baseline learn` → `anomaly{reason}` | 3.4 | `config.go:225-226`; дефолт ✓; `ids/baseline.go:92`; `ids.go:182` `Learn` | `TestEngine_Baseline`, `TestAdmin_ConfigReloadSyncTestLearn` | виконано | |
| K-I7 | `ids.honeytoken` → `honeytoken` + негайний `lock_ip` | 3.4 | `config.go:231-232` (`enabled`, `lock_duration=24h`); `vdir/honeytoken.go:66` | `TestHoneytokens`, `TestStage6_ReconHoneytokenAnomaly` | виконано | |
| K-I8 | `ids.fingerprint` (вимкнено за замовчуванням): TLS ClientHello JA3-подібний + LDAP перший пакет → `anomaly{reason=fingerprint}` | 3.4 | `config.go:170`; дефолт false ✓; `listener/conn.go:85` `HelloFingerprint`, `:134`; `ids/baseline.go:53` | `TestEngine_IndicatorsAndNote` (`ids_test.go:337-344`), `TestConn_Helpers` | виконано | |
| K-I9 | `attack_summary` кожні `summary_interval=5m`; `attack_end` після `quiet_period=15m`; рівні low/medium/high | 3.4 | `config.go:161-162`; дефолт ✓; `ids.go:501` `Tick`, `:450` `level` | `TestEngine_Spray` (summary після 5m, end після 15m) | частково | Рівень `low` не присвоюється атакам (лише medium/high, `ids.go:450-468`); DECISIONS 2026-10-19 «Attack model of the IDS» описує medium/high |
| K-P1 | `profile.listen` один або список | 3.4 | `config.go:237`; `validate.go:561` | `TestValidate_Rules/profile_bad_listen` | виконано | + `systemd:<name>` (DECISIONS 2026-10-26 «Socket activation») |
| K-P2 | `profile.transport` `ldaps` (дефолт для 636)/`ldap`/`starttls`/`ldap+starttls`; `starttls_required=true` → `confidentialityRequired` | 3.4 | `config.go:239-240`; дефолт завжди `ldaps` (`defaults.go:146`); `listener/conn.go:521,553` | `TestStartTLS_Flows`, `TestValidate_Rules/profile_transport` | свідомо змінено (DECISIONS 2026-10-18 «`profile.transport` default») | Дефолт `ldaps` незалежно від порту |
| K-P3 | `profile.tls.*` перевизначення `[tls]` | 3.4 | `config.go:241,280-291` `TLSOverride`; `cmd/aldap/daemon.go:410-435` | `TestEffectiveTLS_Overrides` | виконано | |
| K-P4 | `profile.upstream` ім'я upstream | 3.4 | `config.go:242`; `validate.go:614-616` | `TestValidate_Rules/profile_unknown_upstream` | виконано | |
| K-P5 | `profile.mode` `proxy`/`honeypot`/`mock` (+`mock.file` TOML/CSV) | 3.4 | `config.go:243-244,296`; `vdir/mock.go:43` `LoadMock`; `cmd/aldap/daemon.go:290` | `TestHoneypot`, `TestMock`, `TestDaemon_HoneypotMock` | виконано | DECISIONS 2026-10-18 «mode = honeypot», 2026-10-19 «Mock file format» |
| K-P6 | `profile.virtual_base`; усі DN переписуються; bases поза → `noSuchObject` | 3.4 | `config.go:245`; `profile/rules.go:390` `ClassifyBase`; `vdir/directory.go:355-358` | `TestClassifyBase`, `TestSearch_Users` | виконано | |
| K-P7 | `profile.bases` реальні DN (scope sub) | 3.4 | `config.go:246`; `directory.go:721` `ScopeSub` | `TestSearch_MergeDedupeExclude` | виконано | |
| K-P8 | `profile.filter` AND до клієнтського; дефолт для `ad` — person/user/not disabled | 3.4 | `config.go:247`; `load.go:181-186` `finalize`; `defaults.go:9` `DefaultADFilter`; `vdir/groups.go:184` `profileFilter` | `TestEnv_MinimalWithoutFile`, `TestSearch_Users` | виконано | |
| K-P9 | `profile.exclude_filter` NOT-ується | 3.4 | `config.go:248`; `ldapfilter/ops.go:43` `Exclude` | `TestInjectExclude_Cases`, `TestSearch_MergeDedupeExclude` | виконано | |
| K-P10 | `attrs.allow` allowlist, `*` заборонено; операційні — лише якщо перелічені | 3.4 | `config.go:301`; `validate.go:630-634`; `vdir/directory.go:517` `requestedAttrs` | `TestValidate_Rules/profile_attrs_star`, `TestSearch_Users` (`attrs_denied`) | виконано | `objectClass` у фільтрі приймається завжди — DECISIONS 2026-10-18 «objectClass in filters» |
| K-P11 | `attrs.map` `client = "upstream"` | 3.4 | `config.go:302`; `profile/rules.go:232` `compileAttrs`, `:319` `UpstreamAttr` | `TestAttrs`, `TestMapAttrs_Cases` | виконано | |
| K-P12 | `attrs.computed` go-template з функціями `or, printf, lower, upper, trim, default, first, join, regexReplace` | 3.4 | `config.go:303`; `profile/attrs.go:89` `CompileComputed`; `defaults.go:30` `ProfileTemplateFuncs`; `validate.go:1041` | `TestComputed` (`attrs_test.go:22`), `TestTemplateFuncsInSync`, `TestValidate_ProfileTemplateFuncs` | виконано | DECISIONS 2026-10-19 «Computed attributes» (шаблон читає upstream-імена) |
| K-P13 | `attrs.mask` патерни | 3.4 | `config.go:304`; `profile/attrs.go:179` `CompileMask` | `TestMask` | виконано | див. §4.6 |
| K-P14 | `objectclass.map` | 3.4 | `config.go:309`; `rules.go:198` `MapObjectClass` | `TestTransform_ComputedMaskObjectClass` | виконано | |
| K-P15 | `rdn_attr` дефолт `cn`; користувач → `cn=<rdn>,ou=users,<vb>` | 3.4 | `config.go:251`; дефолт ✓; `rules.go:427` `UserDN` | `TestClassifyBase` (`profile_test.go:208`) | виконано | |
| K-P16 | `client_bind.dn/password[_file|_env]`; без нього — лише user bind | 3.4 | `config.go:314-318`; `rules.go:263`; `validate.go:645` | `TestClientBind`, `TestBind_Fixture` | виконано | + `password_hash` (DECISIONS 2026-10-18 «client_bind.password_hash and tls.key_type») |
| K-P17 | `user_bind.allow=true`; форми UPN, `DOMAIN\user`, sAMAccountName, віртуальний DN (`default_domain` не діє з ТЗ 1.2) | 3.4 | `config.go:328-329`; `rules.go:464` `NormalizeBindName` | `TestNormalizeBindName` (`profile_test.go:218-238`), `TestBind_Fixture` | виконано | Реальні DN відхиляються — DECISIONS 2026-10-18 «Real DNs in binds» |
| K-P18 | `user_bind.require_membership` | 3.4 | `config.go:330`; `vdir/bind.go:278` `requireMembership` (reason `not_member`) | `TestBind_Policies` (`vdir_test.go:661-677`), `TestSamba_UserBind` | виконано | |
| K-P19 | `anonymous_bind=false` | 3.4 | `config.go:254`; `vdir/bind.go:138` `anonymousBind`; `validate.go:661` warn | `TestBind_Fixture`, `TestDaemon_Ldapsearch` (anonymous → Invalid credentials), `TestAudit14_FP1_*` (пошук без bind → `strongAuthRequired`) | виконано | DECISIONS 2026-10-18 «Anonymous and unauthenticated binds» |
| K-P20 | `groups.<gname>` віртуальні групи | 3.4 | `config.go:255,335-347`; `profile/groups.go:69` | `TestGroups_Sources` | виконано | див. §4.4 |
| K-P21 | `nested_groups` (ad → IN_CHAIN; generic → рекурсія з `nested_depth=10`) | 3.4 | `config.go:256-257`; дефолт 10 ✓; `vdir/groups.go:219-296` | `TestGroups_App` (nested Staff), `TestGroups_Generic` | виконано | DECISIONS 2026-10-19 «Generic nested groups» |
| K-P22 | `honeytokens` []string + `honeytoken_template` | 3.4 | `config.go:258-260`; `profile/groups.go:102` | `TestHoneytokens`, `TestCompile_Stage5` | виконано | |
| K-P23 | `cache.mode` `none`/`ttl`/`replica` | 3.4 | `config.go:352-358`; дефолти ✓ (ttl 60s, 10000, stale true, 1h, 5m, 20%) | `TestTTL_SecondSearchFromCache`, `TestReplica_ServesWithoutUpstream` | виконано | |
| K-P24 | `limits.max_result_size=5000` | 3.4 | `config.go:363`; дефолт ✓; `directory.go:502` | `TestSearch_Limits` | виконано | |
| K-P25 | `limits.max_filter_depth=20`, `max_filter_len=4096`, `max_request_bytes=1MiB` | 3.4 | `config.go:364-366`; дефолти ✓; `directory.go:344` `ParseWithLimits`; `listener/message.go:52` | `TestParseWithLimits_Cases`, `TestProtocol_Edges/oversize` | виконано | |
| K-P26 | `limits.max_conns_per_ip=32` | 3.4 | `config.go:367`; дефолт ✓; `listener.go:586` `IPLimiter` | `TestLimits` | виконано | |
| K-P27 | `limits.idle_timeout=10m` | 3.4 | `config.go:368`; дефолт ✓; `listener/conn.go:365` | `TestTimeouts/idle` | виконано | |
| K-P28 | `ratelimit.*` перевизначення у профілі | 3.4 | як K-R12 | | виконано | |
| K-P29 | `shadow.filter`, `shadow.bases` → `shadow_diff`, клієнт бачить основні | 3.4 | `config.go:427-430`; `internal/record/shadow.go` | `TestShadow_Diff`, `TestShadow_DirectoryAnswerUnchanged`, `TestValidate_RecordShadow` | виконано | DECISIONS 2026-10-25 «Shadow execution» |
| K-P30 | `record.enabled`, `record.file` JSONL без паролів | 3.4 | `config.go:438-441`; `record/recorder.go`; `validate.go:542` | `TestRecorder_StartStopAndMode`, `TestIsSecretAttr`, `TestRedactFilter` (record) | виконано | DECISIONS 2026-10-25 «Recorder», «What a recording holds» |
| K-E1 | `events.schema` фіксовано `aldap.event.v1` | 3.4 | `config.go:446`; дефолт ✓; `events/record.go` `SchemaID` | `TestBus_WrapAndRing` | виконано | |
| K-E2 | `events.buffer_size=100000` кільцевий буфер | 3.4 | `config.go:447`; дефолт ✓; `bus.go:173` `store` | `TestBus_WrapAndRing` | виконано | |
| K-E3 | `events.hash_accounts` + `salt_file` → `sha256(salt‖account)` | 3.4 | `config.go:448-449`; `bus.go:131-139`; `validate.go:845` | `TestBus_FiltersHashingSubscriptions`, `TestValidate_Rules/events_salt` | виконано | |
| K-E4 | `events.include`/`exclude` | 3.4 | `config.go:450-451`; `bus.go:146` `Accepts`; `validate.go:848` | `TestBus_FiltersHashingSubscriptions`, `TestValidate_Rules/events_include_exclude` | виконано | |
| K-E5 | `[events.stdout]` `enabled`, `format=json` | 3.4 | `config.go:460-461`; `sinks.go:17` `WriterSink`; `configure.go:65` | `TestWriterSink_Lines`, `TestBusFromConfig_Cases` | виконано | |
| K-E6 | `[events.file]` `path`, `max_size_mb=100`, `max_files=10`, `compress=true` | 3.4 | `config.go:466-470`; дефолти ✓; `sinks.go:49,109` | `TestFileSink_Rotation` | виконано | |
| K-E7 | `[events.syslog]` `network=udp/tcp/unix`, `address`, `facility`, RFC5424 | 3.4 | `config.go:475-478`; `events/syslog.go:71` `Message` | `TestSyslogSink_Cases` (`sinks_test.go:140` формат `<PRI>1 …`) | виконано | |
| K-E8 | `[[events.webhook]]` `url`, `events`, `batch_size=100`, `batch_interval=2s`, `timeout=5s`, `retry.max=5`, `retry.backoff=1s..60s`, `hmac_secret[_file]` → `X-ALDAP-Signature: sha256=<hex>`, `headers`, `tls_ca_file`, `queue_size=10000`, `on_overflow=drop_oldest/block` | 3.4 | `config.go:483-497,507-509`; `defaults.go:167`; `webhook.go:21,94,107,147`; `bus.go:356` `offer` | `TestWebhookSink_Cases`, `TestBus_Overflow`, `TestBus_SinkBatching`, `TestValidate_Rules/events_webhook_*` | виконано | Backoff як `retry.backoff` + `retry.max_backoff`; + `name`, `headers_file`, `hmac_secret_env` |
| K-N1 | `notify.cooldown=10m` на (канал, тип, ключ) | 3.4 | `config.go:514`; дефолт ✓; `notify.go:259,349` | `TestCooldown_PerKeyAndExpiry` | виконано | DECISIONS 2026-10-23 «Cooldown key» |
| K-N2 | `notify.digest_interval=15m` під час атаки | 3.4 | `config.go:515`; дефолт ✓; `notify.go:231-300` | `TestScenario39_CooldownAndDigest` | виконано | DECISIONS 2026-10-23 «Digest semantics» |
| K-N3 | `channel.name`, `channel.type` telegram/virola/ntfy/email/webhook | 3.4 | `config.go:521-522`; `validate.go:943`; `notify.go:398` `build` | `TestValidate_Rules/notify_type`, `TestConfigure_KeepsDigestAndRejects` | виконано | |
| K-N4 | `channel.events` дефолт `[attack_start, attack_summary, attack_end, lock_account, upstream_down, upstream_up, cert_expiring, honeytoken, lockdown]` | 3.4 | `config.go:523`; `defaults.go:40` `DefaultChannelEvents` ✓; `lock_account`→alias `lock{target=account}` (`defaults.go:24`) | `TestMatches_LevelsAndAliases` | свідомо змінено (DECISIONS 2026-10-23 «`lock_account` in the default channel events») | Події `lock_account` не існує; alias вибирає `lock` за `data.target` |
| K-N5 | `channel.min_level` | 3.4 | `config.go:524`; `notify.go:481` | `TestMatches_LevelsAndAliases` | виконано | DECISIONS 2026-10-23 «min_level» (до всіх подій) |
| K-N6 | `channel.template_dir` | 3.4 | `config.go:525`; `template.go:142` `loadTemplates` | `TestTemplateDir_OverrideNotEscaped` | виконано | |
| K-N7 | telegram: `bot_token[_file]`, `chat_id`, `parse_mode=MarkdownV2`, `api_base` | 3.4 | `config.go:528-533`; дефолти ✓; `channels.go:196` | `TestTelegram_ParseModes`, `TestTelegram_RetryAfterAndExhausted` | виконано | |
| K-N8 | virola: `base_url`, `token[_file]` (Bearer), `room_id`/`user_id`, `POST /api/v1/rooms/{room_id}/messages` / `/users/{user_id}/messages` `{"content"}`, `path_template`, `tls_ca_file`, `tls_insecure_skip_verify` | 3.4 | `config.go:536-544`; `channels.go:246-270`; `validate.go:965-1001` | `TestVirola_Path`, `TestValidate_Rules/notify_virola_*` | виконано | DECISIONS 2026-10-23 «Virola message endpoint» |
| K-N9 | email: `smtp_host`, `smtp_port`, `tls=starttls/tls/none`, `username`, `password[_file]`, `from`, `to`, `subject_template` | 3.4 | `config.go:547-556`; `channels.go:325-470`; `validate.go:1003` | `TestEmail_Modes` (tls/starttls/none) | виконано | |
| K-N10 | webhook: `url`, `method=POST`, `headers`, `body_template`, `hmac_secret[_file]`, `timeout`, `retry.*` | 3.4 | `config.go:559-568`; `channels.go:279-320`; `validate.go:1128` | `TestWebhook_BodyTemplate`, `TestWebhook_HeadersFile`, `TestRetry_TransientAndPermanent` | виконано | |
| K-N11 | Шаблони отримують подію + `Hostname`, `Version` | 3.4 | `template.go:35` `Data{Record, Hostname, Version, Digest}` | `TestTemplateDir_OverrideNotEscaped` (`{{.Hostname}} v{{.Version}}`), `TestTemplates_EveryEventType` | виконано | |
| K-N12 | ntfy (шаблон вебхука): `server`, `topic`, `token[_file\|_env]` (необов'язковий, Bearer), `priority` 0–5; `POST {server}/` `{"topic","message","title","priority"}` | 12 | `config.go:554-557`; `channels.go:297-337`; `validate.go:1249` | `TestNtfy_Publish`, `TestNtfy_RetryAndPermanent`, `TestNtfy_Limits`, `TestNtfy_NoRedirect`, `TestValidate_Rules/notify_ntfy_*`, `TestValidate_ChannelsUnchanged` | виконано | DECISIONS 2026-12-08 «ntfy channel» |
| K-A1 | `api.enabled=false` (IPC завжди працює) | 3.4 | `config.go:612`; дефолт ✓; `cmd/aldap/control.go:345` | `TestStage7_IPCAndTCPWithoutToken` | виконано | |
| K-A2 | `api.listen=127.0.0.1:8636` | 3.4 | `config.go:613`; дефолт ✓ | `TestLoad_DefaultsAndTypes` | виконано | |
| K-A3 | `api.tls.cert/key` або `tls.builtin=true` обов'язково, якщо `listen` не loopback; інакше старт відхиляється | 3.4 | `config.go:625-627`; `validate.go:1177-1181`; `internal/api/api.go:440` `CheckTransport` | `TestValidate_Rules/api_tls_required`, `TestTransport_LoopbackOnlyWithoutTLS`, `TestServe_APIStartFailures` | виконано | DECISIONS 2026-10-23 «TLS rule checked twice» |
| K-A4 | `api.client_auth` `none/require` + `client_ca` | 3.4 | `config.go:615-616`; `validate.go:1147-1150`; `cmd/aldap/control.go:419-428` | `TestValidate_Rules/api_client_ca` | виконано | |
| K-A5 | `[[api.token]]` `name`, `token[_file]` (≥32 байти), `scopes`, `allow_cidrs` | 3.4 | `config.go:639-644`; `validate.go:1190-1204`; `auth.go:45,86,106` | `TestValidate_Rules/api_loopback_ok_token_short`, `api_token_scope`; `TestAuth_CIDRsRateLimitAndConfigure` | виконано | Мінімум 32 байти перевіряється лише для inline (файл — ні) |
| K-A6 | `api.rate_limit_rps=50` | 3.4 | `config.go:617`; дефолт ✓; `auth.go:138` `buckets.take` | `TestAuth_CIDRsRateLimitAndConfigure`, `TestBuckets_Bounded` | виконано | |
| K-A7 | `api.metrics.enabled=true`, `metrics.listen`, `/metrics` вимагає `status:read` або `metrics.public=true` | 3.4 | `config.go:632-634`; `api.go:309-318` | `TestMetrics_ScopeAndPublic` | виконано | |
| K-A8 | `api.cors` вимкнено | 3.4 | `config.go:619`; `validate.go:1142` (`true` → помилка) | `TestValidate_Rules/api_cors` | виконано | |

### 3.5 Валідація (`aldap check`)

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| V-01 | Ненульовий код і список помилок/попереджень | 3.5 | `cmd/aldap/check.go:107-151` (0 OK / 1 помилки / 2 usage), `:230-241` вивід | `TestRunCheck_Cases` (`check_test.go:66-81`), `TestRunCheck_JSON` | виконано | |
| V-02 | Синтаксис TOML, невідомі ключі (помилка), типи | 3.5 | `load.go:142-179` `decode` | `TestLoad_Errors`, `TestTypes_Parse` | виконано | |
| V-03 | Унікальність імен, портів, `virtual_base` | 3.5 | `validate.go:783` `validateProfilesCross` | `TestValidate_Rules/cross_*` | виконано | |
| V-04 | Парсинг усіх фільтрів (RFC 4515) і DN | 3.5 | `validate.go:694-716` `checkDN/checkFilter` → `ldapfilter.Parse/ParseDN` | `TestValidate_Rules/profile_bad_filter`, `profile_bad_base` | виконано | DECISIONS 2026-10-18 «Filter and DN syntax in check» |
| V-05 | Секрети: ≤1 джерела, файли існують і читаються, права ≤0640 (warn) | 3.5 | `validate.go:232` `checkSecret`; `secret.go:22` `MaxFileMode`, `:201` | `TestValidate_SecretFiles`, `TestResolver_Probe` | виконано | Відсутній файл офлайн — warn, при `run`/`--online` — помилка (DECISIONS 2026-10-18 «Offline aldap check and missing files») |
| V-06 | TLS: сертифікати читаються, строк дії, SAN містить listen-хости (warn) | 3.5 | `validate.go:319` `checkCertFile` | `TestValidate_SectionMethods` | частково | Тест на SAN-попередження для listen-хостів не знайдено (перевіряється лише в `TestParseSANs_Covers` з боку tlsutil) |
| V-07 | warn: `account.max_failures≥5`, `tls_insecure_skip_verify`, `transport=ldap` без StartTLS, inline-пароль | 3.5 | `validate.go:388,495,579,247` | `TestValidate_Rules/ratelimit_account_warn`, `upstream_insecure_warn`, `profile_plain_warn`, `upstream_inline_warn` | виконано | |
| V-08 | `--online`: з'єднання з кожним upstream, bind, RootDSE, тестовий пошук по кожному `bases`, аудит прав | 3.5 | `check.go:67`; `internal/upstream/check.go:37` `Check`, `:56` `checkServer` | `TestRunCheck_Online`, `TestCheck_Findings`, `TestSamba_CheckOnline` | виконано | DECISIONS 2026-10-18 «aldap check --online scope» |
| V-09 | `--profile <name> --as-client`: емуляція клієнтського запиту | 3.5 | `check.go:68-74`; `cmd/aldap/asclient.go`; `vdir/test.go:44` `Test` | `TestRunCheck_AsClient` | виконано | DECISIONS 2026-10-19 «aldap check --as-client» |

### 3.6 Hot reload

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| H-01 | `SIGHUP`, `POST /v1/reload`, `aldapctl reload` | 3.6 | `cmd/aldap/run.go:39,107`; `internal/api/handlers.go:358`; `cmd/aldapctl/main.go:166` | `TestServe_Signals`, `TestAdmin_ConfigReloadSyncTestLearn`, `TestCLI_Mutating` | виконано | |
| H-02 | Нова конфігурація валідується; при помилці стара лишається, `config_reload{ok=false}` | 3.6 | `run.go:126-147` `reload` | `TestServe_Signals`, `TestController_ApplyConfig` | виконано | |
| H-03 | Зміна `listen` відкриває/закриває listener'и без розриву решти | 3.6 | `cmd/aldap/sockets.go` (пул сокетів), `listener.go:233` `Reconfigure` | `TestStage12_ListenAddRemove`, `TestReconfigure_TransportChangeEndsOldConnections` | виконано | DECISIONS 2026-10-25 «Hot reload without dropping connections» |
| H-04 | Зміна правил атомарна: нові запити — нові правила, поточні завершуються за старими | 3.6 | `listener.go:106` `generation`, `:210` `acquire` | `TestReconfigure_InFlightKeepsOldHandler`, `TestStage12_ReloadDuringPagedSearch` | виконано | |
| H-05 | Стан rate limit не скидається | 3.6 | `cmd/aldap/daemon.go` `runtimeState` (процесний стан); `ids.go:175` `Reconfigure` | `TestStage12_ReloadKeepsRateLimitState` | виконано | |

## 4. §4 Віртуальний каталог

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| VD-01 | Дерево `<vb>` (organizationalUnit/domain) → `ou=users` → `cn=<rdn>`; `ou=groups` → `cn=<gname>` з `member` | 4.1 | `vdir/static.go:81` `containerEntry`; `directory.go:418` `containerEntries`; `rules.go:427-432` | `TestSearch_Static` (`vdir_test.go:209-221`), `TestSearch_Users` | виконано | DECISIONS 2026-10-18 «Container entries in Stage 4» |
| VD-02 | RootDSE: `namingContexts`=virtual_base, `supportedLDAPVersion=3`, `supportedControl`=paged (1.2.840.113556.1.4.319)+реальні, `supportedSASLMechanisms` порожньо, `vendorName=ALDAP` | 4.1 | `static.go:108` `rootDSE` | `TestSearch_Static` (`vdir_test.go:185-187`), `TestDaemon_Ldapsearch` (namingContexts, supportedControl) | виконано | `supportedSASLMechanisms` не публікується (порожній атрибут в LDAP ≡ відсутній); один профіль на listener → один `namingContexts` |
| VD-03 | `cn=Subschema` мінімальний набір objectClasses/attributeTypes | 4.1 | `static.go:178` `subschema` | `TestSearch_Static` (`:199-203`) | виконано | DECISIONS 2026-10-18 «Subschema OIDs» |
| VS-01 | Крок 1: валідація розміру запиту, глибини/довжини фільтра, base у межах, scope | 4.2 | `listener/message.go:52` (розмір); `directory.go:344-358` | `TestProtocol_Edges/oversize`, `TestParseWithLimits_Cases`, `TestSearch_Limits` | виконано | |
| VS-02 | Крок 2: класифікація base (RootDSE/vb/ou=users/ou=groups/одна група/один користувач за `rdn_attr`) | 4.2 | `rules.go:390` `ClassifyBase`; `directory.go:390` `entriesFor` | `TestClassifyBase`, `TestSearch_Users` (`:331` lookup одного користувача) | виконано | |
| VS-03 | Крок 3: AST → map client→upstream, computed/virtual memberOf пост-фактум, denied → FALSE + `recon`, AND filter, AND NOT exclude | 4.2 | `directory.go:561` `splitFilter`; `ldapfilter/ops.go:140` `Split`, `:191` `denyLeaves`; `groups.go:184` | `TestSplit_Cases`, `TestSearch_Users` (`vdir_test.go:299` `denied_terms`, 0 upstream queries) | виконано | DECISIONS 2026-10-18 «Denied filter terms», «Split() of mixed Or/Not»; подія для denied — у `search.data.denied_terms`, окремої `recon` на denied-атрибут немає (recon тільки за сигнатурами) |
| VS-04 | Крок 4: paged search по кожному `bases` лише потрібними атрибутами + `distinguishedName`,`objectGUID`,`memberOf`; паралельно `limits.upstream_parallel=4` | 4.2 | `directory.go:593` `upstreamAttrs`, `:705` `fetchUsers` (semaphore `UpstreamParallel`) | `TestSearch_MergeDedupeExclude`, `TestIntegration_PagedSearch` | виконано | `memberOf` з upstream не запитується — завжди віртуальний (DECISIONS 2026-10-19 «memberOf is always virtual») |
| VS-05 | Крок 5: дедуплікація за `objectGUID` (ad) / DN (generic); стабільний порядок за DN | 4.2 | `directory.go:766` `dedupeKey`; `:700` `sort.SliceStable` за DN | `TestSearch_MergeDedupeExclude` (`vdir_test.go:545`) | виконано | |
| VS-06 | Крок 6: map → computed → mask → objectclass.map → віртуальний DN; колізії RDN → суфікс `+objectGUID` і WARN; `memberOf` = віртуальні групи | 4.2 | `directory.go:779` `transform`, `:686-688` WARN, `groups.go:403` `virtualUserDN` | `TestSearch_RDNCollision` (`vdir_test.go:412-423`), `TestReplica_RDNCollisionStable`, `TestTransform_ComputedMaskObjectClass` | виконано | У replica-режимі колізії вирішуються над усією копією (DECISIONS 2026-10-19/23 «RDN collision suffix scope») |
| VS-07 | Крок 7: пост-фільтрація по computed/virtual memberOf | 4.2 | `directory.go:690-694` `matches(sc.post)`; `match.go:25` | `TestEntryMatches`, `TestGroups_App` (`stage5_test.go:106-117` `(memberOf=)`, негація) | виконано | Post-filter до маскування (DECISIONS 2026-10-19 «Post-filter before mask») |
| VS-08 | Крок 8: `sizeLimit` та `max_result_size` → `sizeLimitExceeded`; paged results до клієнта (opaque cookie, прив'язаний до з'єднання; злитий результат у пам'яті) | 4.2 | `directory.go:502` `sizeLimit`, `:873` `firstPage`, `:893` `nextPage` | `TestSearch_Limits`, `TestSearch_Paging` (`vdir_test.go:435-469`: cookie, невідомий cookie → unwillingToPerform, abandon) | виконано | DECISIONS 2026-10-18 «Paged results state» (≤8 курсорів на з'єднання) |
| VS-09 | Крок 9: подія `search` (profile, conn_id, base, scope, filter_norm, attrs_requested, attrs_denied, results, upstream_queries, duration_ms, cache_hit) | 4.2 | `directory.go:957` `emitSearch` | `TestSearch_Users` (`vdir_test.go:287-300`), `TestStage6_EventsValid` | виконано | + `denied_terms`, `result_code`, `honeytoken` |
| VB-01 | Anonymous → `invalidCredentials`, `bind_fail{reason=anonymous}` при `anonymous_bind=false` | 4.3 | `bind.go:138` `anonymousBind` | `TestBind_Fixture`, `TestDaemon_Ldapsearch` | виконано | |
| VB-02 | Client bind (DN == `client_bind.dn`): constant-time перевірка argon2id-хешу з конфігу; сесія з правами пошуку | 4.3 | `bind.go:161-168`; `rules.go:299` `VerifyClientPassword`; `argon2.go:89` `Verify` (`subtle.ConstantTimeCompare`) | `TestClientBind`, `TestArgon2_PHC`, `TestBind_Fixture` | виконано | SPEC згадує bcrypt/argon2id — реалізовано argon2id (§9) |
| VB-03 | User bind: UPN як є; `DOMAIN\user` і sAMAccountName → пошук за sAMAccountName (`AccountBases`) → bind реальним DN (ТЗ 1.2); віртуальний DN → пошук за `rdn_attr` → реальний DN | 4.3 | `rules.go` `NormalizeBindName`, `AccountBases`; `bind.go` `pinAccount`, `lookupUser` | `TestNormalizeBindName`, `TestAccountBases`, `TestBind_PinsAccount`, `TestBind_UPNConfusion`, `TestBind_Fixture`, `TestSamba_UserBind`, `TestSamba_UPNConfusion` | виконано | Аудит Stage 16, F2 |
| VB-04 | Перед upstream: rate limit (IP/акаунт), negative cache, lockdown, honeytoken | 4.3 | `bind.go:29-52` (`PreBind`), `:174-177` honeytoken | `TestBind_Policies`, `TestStage6_AccountLockAndNegativeCache`, `TestStage6_IPLockAndLockdown` | виконано | |
| VB-05 | Bind в upstream окремим bind-only пулом; після відповіді — повернення/закриття | 4.3 | `upstream.go:88` `s.bind = newPool(... plainDialer)`, `:513` `UserBind` | `TestUserBind_Cases`, `TestIntegration_UserBindReasons` | виконано | Без re-bind сервісним — DECISIONS 2026-10-18 «Bind-only pool reuse» |
| VB-06 | `require_membership`: після успіху пошук з `filter`; не пройшов → `invalidCredentials`, `bind_fail{reason=not_member}` | 4.3 | `bind.go:278` `requireMembership` (`:292` `not_member`) | `TestBind_Policies` (`vdir_test.go:661-677`) | виконано | |
| VB-07 | Мапінг AD data: 52e → invalid_password; 533 disabled; 775 locked_in_ad; 701 expired; 773 must_change → клієнту `invalidCredentials`, у подію справжня причина | 4.3 | `upstream/bindreason.go:32` `adData`, `:78` `ClassifyBindError`; `bind.go:216` `bindError` | `TestClassifyBindError_Cases` (`upstream_test.go:114-150`: усі коди), `TestBind_ADCodes` (testdir) | виконано | + 525/530/531/532 (DECISIONS 2026-10-18 «AD data codes beyond SPEC §4.3») |
| VB-07a | Відмова каталогу щодо з'єднання чи сервера (2, 7, 8, 13) → клієнту `unavailable`, `bind_fail{reason=upstream_error}`, ліміти й negative cache її не рахують, WARN з кодом LDAP без пароля; інші коди, крім 49 і помилок з'єднання, → `invalidCredentials` з тією самою подією | 4.3 | `upstream/bindreason.go` `DirectoryFault`; `vdir/bind.go` `bindError` | `TestBind_UpstreamBindErrors`, `TestUserBind_DirectoryFault`, `TestAudit14_A8_Bind_SigningRequired_Diagnostics` | виконано | DECISIONS 2026-12-14 «Unrecognized upstream bind errors» |
| VB-08 | `locked_in_ad` → подія рівня `medium` | 4.3 | `bind.go:78-81`; `bindreason.go:68` `Level` | `TestClassifyBindError_Cases` (`be.Level()=="medium"`), `TestIntegration_UserBindReasons` | виконано | |
| VB-09 | `constant_time_bind_fail`: невдалі відповіді не раніше p95 успішних | 4.3 | `ratelimit.go:742-755`; `bind.go:53-66` `Sleep(wait)` | `TestPolicy_ConstantTimeAndDisabled` | виконано | |
| VG-01 | Синтаксис групи: `description`, `objectclass` (groupOfNames/group/posixGroup), `gid_number`, `members.bases/filter/ad_groups/include/exclude` | 4.4 | `config.go:335-347`; `profile/groups.go:69`; `validate.go:736` | `TestValidate_Rules/profile_group_*`, `TestGroups_Sources` | виконано | Атрибути за objectclass — DECISIONS 2026-10-19 «Group entry attributes» |
| VG-02 | Членство = (bases+filter) ∪ ad_groups ∪ include − exclude, ∩ profile.filter | 4.4 | `vdir/groups.go:132` `groupMembers`, `:184` `profileFilter` | `TestGroups_Sources`, `TestGroups_App` | виконано | DECISIONS 2026-10-19 «include/exclude forms» |
| VG-03 | Дефолти `members.bases`=profile.bases, `members.filter`=profile.filter | 4.4 | `profile/groups.go:90-95`; `groups.go:184` | `TestGroups_App` (група «з усіма») | виконано | |
| VG-04 | `ad_groups` з nested за `profile.nested_groups` | 4.4 | `vdir/groups.go:219` `adGroupMembers` (IN_CHAIN / `walkGroup`) | `TestGroups_App` (nested Staff), `TestGroups_Generic` | виконано | |
| VG-05 | Ліниве обчислення, кеш за `cache` профілю; для `none` — `groups.ttl=60s` мінімум | 4.4 | `groups.go:60` `membership` (TTL = `cache.ttl`, дефолт 60s; `rules.go:108` мін. 1m) | `TestNone_MembershipTTL` | свідомо змінено (DECISIONS 2026-10-19 «Group membership TTL») | Ключа `groups.ttl` немає; використовується `cache.ttl` |
| VG-06 | `member` — віртуальні DN; `memberOf` — віртуальні DN груп | 4.4 | `groups.go:417` `groupEntry`; `directory.go:808` `set(memberOf)` | `TestGroups_App` (`stage5_test.go:100-103`) | виконано | |
| VG-07 | Пошук `(member=<dn>)` і `(memberOf=<dn>)` | 4.4 | `match.go:68` `equal` (DN-порівняння); `directory.go:628` `needMembership` | `TestGroups_App` (`:106-119`) | виконано | |
| HT-01 | `honeytokens` як користувачі з атрибутами з `honeytoken_template`, у пошуку і у групах (`honeytoken_in_groups=true`) | 4.5 | `profile/groups.go:102` `compileHoneytokens`; `directory.go:667-671`; `groups.go:168-172` | `TestHoneytokens`, `TestDaemon_App` (`stage5_test.go:184-185`) | виконано | DECISIONS 2026-10-19 «Honeytoken entries and filters» |
| HT-02 | Bind по них або search з однозначним фільтром (`sAMAccountName`/`mail`/`cn`=…) → `honeytoken{level=high}` + `lock_ip` на `honeytoken_lock=24h` | 4.5 | `honeytoken.go:66` `honeytokenHit` (LevelHigh, `LockIP`), `:84` `honeytokenTarget`; дефолт `ids.honeytoken.lock_duration=24h` | `TestHoneytokens`, `TestStage6_ReconHoneytokenAnomaly`, `TestSamba_ReconAndHoneytoken` | частково | Ключ називається `ids.honeytoken.lock_duration`, не `honeytoken_lock`; рядка DECISIONS про перейменування немає (функціонально відповідає) |
| HT-03 | `mode=honeypot` — увесь профіль пастка | 4.5 | `bind.go:156-161`; `directory.go:376-382` | `TestHoneypot`, `TestDaemon_HoneypotMock` | виконано | DECISIONS 2026-10-19 «Honeypot semantics» |
| MK-01 | Патерни `{first<N>}`, `{last<N>}`, `{domain}`, `***` | 4.6 | `profile/attrs.go:179` `CompileMask`, `:221` `Apply` | `TestMask` (`attrs_test.go:58-64`) | виконано | |
| MK-02 | Маскування після computed; фільтрація в upstream по оригіналу | 4.6 | `directory.go:690-695` (`matches` до `mask`), `:816` | `TestTransform_ComputedMaskObjectClass`, `TestDaemon_Ldapsearch` (`(telephoneNumber=*)`) | виконано | DECISIONS 2026-10-19 «Post-filter before mask» |

## 5. §5 Кеш, репліка, failover

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| CA-01 | `none`: кожен запит → upstream (крім membership TTL) | 5.1 | `cmd/aldap/cache.go`; `vdir/groups.go:60` | `TestNone_MembershipTTL` | виконано | |
| CA-02 | `ttl`: ключ (profile, normalized filter, bases, attrs, scope, base); `ttl=60s`; `max_entries=10000` | 5.1 | `cache/ttl.go:221` `Key` (base, scope, Normalize(), attrs, size); один TTL на профіль | `TestKey_Normalized`, `TestTTL_HitAndExpiry`, `TestTTL_MaxEntriesAndSweep`, `TestStage9_TTL` | виконано | DECISIONS 2026-10-23 «TTL cache layer and key», «max_entries unit» |
| CA-03 | `stale_while_down=true`: усі сервери down → протухлі записи до `stale_max=1h` з подією `stale_served` | 5.1 | `ttl.go:192-211`; `directory.go:1012` `emitStale` | `TestTTL_StaleWhileDown`, `TestStage9_StaleWhileDown` | виконано | DECISIONS 2026-10-23 «When a stale result is served» |
| CA-04 | `replica`: фоновий повний sync кожні `sync_interval=5m` з `sync_jitter=20%`; відповіді з пам'яті; невдача → остання копія + `replica_sync_failed`; `aldapctl sync` примусово | 5.1 | `cache/replica.go:109` `Sync`, `:176` `Run`, `:100` `Trigger`; `vdir/replica.go:37` `SyncReplica` | `TestReplica_SyncKeepsLastCopy`, `TestReplica_Jitter`, `TestReplica_RunAndTrigger`, `TestStage9_Replica`, `TestCLI_Mutating` (sync) | виконано | DECISIONS 2026-10-23 «Replica evaluation», «Replica events» |
| CA-05 | User bind завжди йде в upstream (паролі не кешуються) | 5.1 | `vdir/directory.go:124` `New` (окремий `up` для bind), `bind.go:201` `d.up.UserBind` | `TestCache_BindAlwaysUpstream`, `TestReplica_BindGoesUpstream` | виконано | DECISIONS 2026-10-23 «Binds and the cache» |
| FO-01 | Стан `up/down/unknown`, лічильники послідовних успіхів/невдач, остання помилка, p50/p95 | 5.2 | `upstream/server.go:39` `server`, `:87` `record`, `:133` `percentiles`, `:147` `status` | `TestServer_Record`, `TestEndpoints_StatusProfilesUpstreamsHealth` | виконано | |
| FO-02 | Запит на перший `up` (prefer_primary) або round-robin (`strategy=roundrobin`) | 5.2 | `upstream.go:212` `candidates`; `config.go:90` `strategy` | `TestCandidates_Strategies`, `TestIntegration_RoundRobin` | виконано | |
| FO-03 | Невдача операції = невдача health (fail-fast), повтор на наступному up лише для ідемпотентних; user bind повторюється лише при мережевій помилці | 5.2 | `upstream.go:242` `do` (`isConnError`, `retry`), `:278` `observe` (`requestCheck`), `:513` `UserBind` | `TestSearch_PagingAndFailover`, `TestUserBind_Cases`, `TestIntegration_UserBindReasons` | виконано | DECISIONS 2026-10-18 «Server failure classification» |
| FO-04 | Події `upstream_down/up` з `server`, `reason` | 5.2 | `upstream.go:290-300`; `cmd/aldap/daemon.go:269` `upstreamEvent` | `TestHealth_KindsAndEvents`, `TestIntegration_FailoverAndReturnToPrimary`, `TestSamba_Failover` | виконано | + `consecutive` |
| GR-01 | SIGTERM/`aldapctl stop`: закрити listener'и, дочекатись активних до `shutdown_timeout`, `unavailable` notice, скинути черги подій (webhook — до таймауту) | 5.3 | `run.go:39,84`; `listener.go:478` `Shutdown` (`:517` notice); `daemon.go:664` `stop` → `bus.Flush()` (`bus.go:311`) | `TestShutdown_Graceful`, `TestShutdown_WaitsForDrain`, `TestStage12_DrainActiveRequest`, `TestServe_Signals` | частково | `aldapctl stop` не реалізовано — LIMITATION DECISIONS 2026-10-25 «`aldapctl stop`»; SIGTERM-шлях виконано (DECISIONS 2026-10-25 «Graceful drain») |

## 6. §6 Події

### Конверт

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| EV-01 | JSONL, усі поля snake_case; обов'язкові `schema`, `ts`, `id`, `event`, `level`, `host` | 6 | `events/record.go:16` `Record` (json-теги); схема `required` (+`seq`) | `TestBus_WrapAndRing`, `TestSchema_EveryKindValidates` | виконано | Схема вимагає також `seq` |
| EV-02 | `schema=aldap.event.v1` | 6 | `record.go` `SchemaID`; `bus.go:121` `Wrap` | `TestBus_WrapAndRing` | виконано | |
| EV-03 | `ts` ISO-8601 UTC мс | 6 | `record.go:61` `newRecord` | `TestBus_WrapAndRing` (`2026-10-19T10:21:33.412Z`) | виконано | |
| EV-04 | `id` ULID | 6 | `events/ulid.go:16` `NewULID` | `TestNewULID_Format` | виконано | |
| EV-05 | `seq` монотонний у межах процесу | 6 | `bus.go:116` `Seq`, `:131` `b.seq.Add(1)` | `TestBus_WrapAndRing` (`bus_test.go:91,111`) | виконано | |
| EV-06 | `host` | 6 | `bus.go:113`, `Options.Host` (os.Hostname) | `TestBus_WrapAndRing` | виконано | |
| EV-07 | `profile`, `conn_id`, `client_ip`, `client_port`, `tls` | 6 | `event.go:57` `Event`; `listener/conn.go:252` `Conn.Event` | `TestDenied_Operations` (ConnID, ClientIP, TLS), `TestSchema_EveryKindValidates` | виконано | |
| EV-08 | `account`, `account_hash` (при `hash_accounts`) | 6 | `bus.go:132-135` | `TestBus_FiltersHashingSubscriptions` | виконано | |
| EV-09 | `reason`, `failures`, `upstream`, `upstream_server`, `duration_ms` | 6 | `record.go:24-34`; заповнюються у `vdir/bind.go`, `ratelimit.go:289` | `TestSchema_EveryKindValidates`, `TestBind_Fixture` | виконано | `failures` у конверті лише для `lock` |
| EV-10 | `data` — специфічні поля | 6 | `record.go:35` (`{}` коли порожньо) | `TestBus_WrapAndRing` | виконано | |

### Типи подій (код емітує → схема → SPEC)

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| ET-01 | `bind_ok` low `{bind_kind, upstream_dn}` | 6 | `vdir/bind.go:68-76` | `TestBind_Fixture`, `TestStage6_EventsValid` | виконано | |
| ET-02 | `bind_fail` low/medium `{reason, failures}` | 6 | `bind.go:77-93`: `reason` у конверті (схема вимагає enum), `data={bind_kind, form, ad_data}` | `TestBind_Fixture`, `TestSchema_EveryKindValidates` | частково | `failures` не емітується ні в конверті, ні в `data` для `bind_fail` (лічильник є лише у `lock`) |
| ET-03 | `bind_blocked` medium `{reason: ip_locked|account_locked|negative_cache|lockdown|rate_limited}` | 6 | `bind.go:39-46` | `TestBind_Policies`, `TestPolicy_NegativeCache` | виконано | |
| ET-04 | `lock` medium `{target, key, until, failures, source: ratelimit|ids|api|honeytoken}` | 6 | `ratelimit.go:289-299` | `TestPolicy_AccountLock`, `TestLocks_CreateListDeleteLockdown`, схема `allOf` для `lock` | виконано | + `source=tui` у схемі; + `reason` |
| ET-05 | `unlock` low `{target, key, source: expiry|api|tui}` | 6 | `ratelimit.go:333` `emitUnlock` | `TestLimiter_LockWithReason`, `TestLocks_CreateListDeleteLockdown` | виконано | |
| ET-06 | `attack_start/summary/end` medium/high `{kind, attack_id, ips[], accounts_count, failures, rate_per_min, first_seen, last_seen}` | 6 | `ids.go:481` `emitAttack` (усі 8 полів) | `TestEngine_Spray`, схема `allOf` (required `kind`, `attack_id`) | виконано | |
| ET-07 | `recon` medium `{signature, filter_norm, base, attrs}` | 6 | `ids/recon.go:30-31` | `TestEngine_Recon` | виконано | Схема не має `allOf` для `recon` (поля не required) |
| ET-08 | `anomaly` medium `{reason: new_ip|new_filter|new_base|new_attrs|rps_spike|fingerprint, observed, baseline}` | 6 | `ids/baseline.go:159-161` | `TestEngine_Baseline`, `TestEngine_IndicatorsAndNote` | виконано | Схема без `allOf` для `anomaly` |
| ET-09 | `honeytoken` high `{account, op: bind|search}` | 6 | `vdir/honeytoken.go:67-70` | `TestHoneytokens` | виконано | |
| ET-10 | `search` low `{base, scope, filter_norm, attrs_requested[], attrs_denied[], results, upstream_queries, cache_hit, denied_terms[]}` | 6 | `directory.go:957-980` | `TestSearch_Users`, схема `allOf` (required `base, scope, filter_norm, results`) | виконано | `attrs_requested/attrs_denied/denied_terms` лише коли непорожні; + `result_code`, `honeytoken` |
| ET-11 | `op_denied` medium `{op: add|modify|delete|modrdn|compare|extended, oid}` | 6 | `listener/conn.go:491-495` | `TestDenied_Operations` | виконано | |
| ET-12 | `session_summary` low `{binds_ok, binds_fail, searches, results_total, denied, duration_ms, bytes_in, bytes_out, fingerprint}` | 6 | `listener.go:432` `sessionSummary` (усі 9) | `TestConn_Helpers`/`TestBindSearch_Plain` (listener_test) | виконано | Схема без `allOf` |
| ET-13 | `rate_limited` low `{target, key, rps}` | 6 | `directory.go:289-291` `{target, key, op, reason}`; `listener.go:461` `{target:"conn", key, limit}`; `conn.go:444` oversize | `TestLimits`, `TestPolicy_BucketsLockdownTarpit` | частково | Поле `rps` не емітується (замість нього `reason`/`op`/`limit`); схема не фіксує `data` для `rate_limited` |
| ET-14 | `tarpit` low `{ip, conns}` | 6 | `ratelimit.go:590` | `TestPolicy_BucketsLockdownTarpit`, `TestStage6_Tarpit` | виконано | |
| ET-15 | `lockdown` high `{state: on|off, source}` | 6 | `ratelimit.go:400` | `TestLocks_CreateListDeleteLockdown`, `TestStage6_IPLockAndLockdown` | виконано | |
| ET-16 | `upstream_down` high / `upstream_up` medium `{server, reason, consecutive}` | 6 | `upstream.go:291-300` | `TestHealth_KindsAndEvents` | виконано | |
| ET-17 | `stale_served` / `replica_sync_failed` medium, `replica_synced` low `{age_s, entries}` | 6 | `directory.go:1012`; `cache/replica.go:128-136` | `TestTTL_StaleWhileDown` (vdir), `TestReplica_SyncKeepsLastCopy`, схема `allOf` ×3 | виконано | |
| ET-18 | `cert_expiring` medium / `cert_renewed` low `{subject, not_after, days_left}` | 6 | `tlsutil/manager.go:283` `certData`, `:219`, `:277` | `TestManager_BuiltinLifecycle`, `TestManager_ExternalExpiring` | виконано | Схема без `allOf` |
| ET-19 | `config_reload` low/high `{ok, errors[]}` | 6 | `cmd/aldap/run.go:131-147` | `TestServe_Signals`, `TestStage6_EventsValid` | виконано | |
| ET-20 | `insecure_config` medium `{what}` | 6 | `upstream.go:150,162` (`tls_insecure_skip_verify`, `plaintext_upstream`); `audit.go` (`service_account_admin`); `ids/masked.go:212` (`client_ip_masked`) | `TestHealth_KindsAndEvents`, `TestAudit_Cases`, `TestClientIPMasked_Detects` | виконано | Для inline-паролів і `transport=ldap` події немає — див. SEC-08 |
| ET-21 | `shadow_diff` low `{added[], removed[]}` (кількості + до 20 прикладів) | 6 | `record/shadow.go:107,` `run` (+`added_count`, `removed_count`, `results`, `shadow_results`, `result_code`) | `TestShadow_Diff`, `TestShadow_SamplesAndCodes`, схема `allOf` (`maxItems: 20`) | виконано | |
| ET-22 | `startup` / `shutdown` low `{version, profiles[]}` | 6 | `daemon.go:555` (`version`, `profiles`); `:681` shutdown — лише `{version}` | `TestServe_Signals`, `TestStage6_EventsValid` | частково | `shutdown` не містить `profiles[]` |
| ET-23 | Події в коді/схемі, яких немає у таблиці SPEC §6 | 6 | `api_call` (SPEC §7; `api.go:342`), у схемі є; `insecure_config{what=client_ip_masked}` (DECISIONS 2026-10-25 «Masked client addresses») | `TestAudit_APICall`, `TestEventKindsInSync` | виконано | Усі 30 kind'ів `config.EventKinds` = enum схеми (`TestEventKindsInSync`) |
| ER-01 | Паролі, токени, cookie — ніколи; значення `unicodePwd`/`userPassword` у фільтрі → `***` | 6 | `events/redact.go:12` `RedactFilter`, `bus.go:131` `redactData`; `vdir/directory.go:936` | `TestRedactFilter_Cases`, `TestRedactFilter` (vdir), `TestNoSecretsInOutput_Daemon` (`userpassword=***`) | виконано | |
| ER-02 | `seq` монотонний; `GET /v1/events?since=<seq>` | 6 | `bus.go:184` `Since`; `handlers.go:273` | `TestBus_WrapAndRing`, `TestEvents_SinceLimitTypes` | виконано | |
| ER-03 | Схема `docs/events.schema.json` (draft 2020-12); тест перевіряє всі події проти схеми | 6 | `docs/events.schema.json`; `internal/events/schematest` | `TestSchema_EveryKindValidates`, `TestSchema_RejectsInvalid`, `schematest.Check` у 12 тестових файлах (api, cache, ids, listener, ratelimit, record, vdir, cmd/aldap stage6/7/9/samba) | виконано | DECISIONS 2026-10-19 «Schema validation in tests» (власний валідатор підмножини JSON Schema) |

## 7. §7 API

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| API-01 | `GET /v1/status` status:read — версія, аптайм, профілі, upstream'и зі станами, лічильники | 7 | `api.go:132`; `handlers.go:99` `handleStatus`; `openapi.yaml:138` | `TestEndpoints_StatusProfilesUpstreamsHealth`, `TestScopes_EveryRoute`, `TestOpenAPIRoutes` | виконано | + `go_version`, `events_seq` |
| API-02 | `GET /v1/upstreams` status:read | 7 | `api.go:133`; `handlers.go:126`; `openapi.yaml:143` | те саме | виконано | |
| API-03 | `GET /v1/profiles` status:read, без секретів | 7 | `api.go:134`; `handlers.go:134`; `openapi.yaml:147` | `TestEndpoints_StatusProfilesUpstreamsHealth`, `TestNoSecretsInOutput_API` | виконано | |
| API-04 | `GET /v1/locks` locks:read | 7 | `api.go:135`; `handlers.go:157`; `openapi.yaml:151` | `TestLocks_CreateListDeleteLockdown` | виконано | |
| API-05 | `POST /v1/locks` locks:write `{target, key, duration, reason}` | 7 | `api.go:136`; `handlers.go:193`; `openapi.yaml:156` | `TestLocks_CreateListDeleteLockdown`, `TestAudit_APICall` | виконано | |
| API-06 | `DELETE /v1/locks/{target}/{key}` locks:write | 7 | `api.go:137`; `handlers.go:226`; `openapi.yaml:163` | `TestLocks_CreateListDeleteLockdown` | виконано | |
| API-07 | `GET /v1/indicators` locks:read, score/причини/first_seen/last_seen, `?format=json|stix-lite|plain` | 7 | `api.go:138`; `indicators.go:42`; `ids/indicators.go:112`; `openapi.yaml:170` | `TestIndicators_Formats` (`api_test.go:581-599`) | виконано | DECISIONS 2026-10-23 «Indicator score», «Indicator formats» |
| API-08 | `GET /v1/events` events:read `?since&limit=1000&types` | 7 | `api.go:139`; `handlers.go:273`; `openapi.yaml:187` | `TestEvents_SinceLimitTypes` | виконано | |
| API-09 | `GET /v1/events/stream` events:read SSE, `Last-Event-ID`=seq | 7 | `api.go:140`; `stream.go:16,112` `resumeFrom`; `openapi.yaml:197` | `TestStream_LastEventID`, `TestStream_SinceTypesErrorsAndGaps`, `TestStage7_SSEResume`, `TestSamba_WebhookAndSSE` | виконано | DECISIONS 2026-10-23 «SSE» |
| API-10 | `POST /v1/lockdown` locks:write `{state}` | 7 | `api.go:141`; `handlers.go:240`; `openapi.yaml:208` | `TestLocks_CreateListDeleteLockdown` | виконано | |
| API-11 | `GET /v1/config` admin, `***` замість секретів | 7 | `api.go:142`; `handlers.go:306`; `cmd/aldap/control.go:124`; `openapi.yaml:216` | `TestAdmin_ConfigReloadSyncTestLearn`, `TestNoSecretsInOutput_API` | виконано | Content-Type `application/toml` (не JSON) — узгоджено в OpenAPI; `headers` маскуються (DECISIONS 2026-10-25 «Secret headers») |
| API-12 | `PUT /v1/config` admin: повний TOML, валідація, атомарний запис `.tmp`+rename, reload, бекап `aldap.toml.bak.<ts>` | 7 | `api.go:143`; `handlers.go:317`; `control.go:211` `ApplyConfig`, `:261` `backup` (O_EXCL), `:297-315` tmp+fsync+rename | `TestStage7_PutConfig` (`stage7_test.go:265-308` бекап), `TestController_ApplyConfig`, `TestReadOnly_ConfigWrite` | виконано | + `?dry_run=true` (DECISIONS 2026-10-23 «Config validation over the API»); EROFS → 409 (DECISIONS 2026-10-25 «Read-only configuration») |
| API-13 | `POST /v1/reload` admin | 7 | `api.go:144`; `handlers.go:358`; `openapi.yaml:237` | `TestAdmin_ConfigReloadSyncTestLearn` | виконано | |
| API-14 | `POST /v1/profiles/{name}/sync` admin | 7 | `api.go:145`; `handlers.go:366`; `openapi.yaml:241` | `TestAdmin_ConfigReloadSyncTestLearn`, `TestStage9_Replica` | виконано | 404/409 `not_replica` (DECISIONS 2026-10-23 «Forced sync») |
| API-15 | `POST /v1/profiles/{name}/test` admin `{base, scope, filter, attrs}` → що побачить клієнт + `denied_terms`, `upstream_queries` | 7 | `api.go:146`; `handlers.go:429`; `vdir/test.go:44`; `openapi.yaml:263` | `TestAdmin_ConfigReloadSyncTestLearn`, `TestTestAndLocks` | виконано | `upstream_queries` — число (DECISIONS 2026-10-23 «OpenAPI corrections») |
| API-16 | `POST /v1/baseline/{profile}/learn` admin `{duration}` | 7 | `api.go:148`; `handlers.go:472`; `ids.go:182`; `openapi.yaml:272` | `TestAdmin_ConfigReloadSyncTestLearn` | виконано | Baseline-вікно процесне, не на профіль (DECISIONS 2026-10-23 «Endpoints before their stage») |
| API-17 | `GET /metrics` status:read / public | 7 | `api.go:131`; `handlers.go:66`; `api.go:309-318`; `openapi.yaml:133` (`x-scope`) | `TestMetrics_ScopeAndPublic` | виконано | |
| API-18 | `GET /healthz` 200 якщо живий; `/readyz` 200 якщо ≥1 upstream up для кожного proxy-профілю | 7 | `api.go:129-130`; `handlers.go:54-64`; `control.go:82` `Ready` | `TestEndpoints_StatusProfilesUpstreamsHealth`, `TestController_Views` | виконано | |
| API-19 | Автентифікація `Authorization: Bearer <token>`; IPC без токена зі scope admin | 7 | `api.go:298` `authorize`; `auth.go:75` `bearer`, `:86` `match` (constant-time) | `TestScopes_EveryRoute`, `TestIPC_NoTokenAdmin`, `TestStage7_IPCAndTCPWithoutToken` | виконано | DECISIONS 2026-10-23 «Token comparison» |
| API-20 | Усі відповіді `application/json`; помилки `{error, code}` | 7 | `api.go:395` `writeJSON`, `:406` `writeError` (`apiError{Error, Code}`) | `TestBackendError_Mapping` | частково | Винятки: `GET /v1/config` → `application/toml`, `/metrics` і `indicators?format=plain` → `text/plain` (задокументовано в OpenAPI, DECISIONS 2026-10-23 «OpenAPI corrections») |
| API-21 | Audit: кожен виклик зі scope locks:write/admin → `api_call{method, path, token_name, client_ip}` | 7 | `api.go:342` `audit` (+`status`; також для 401/403/429) | `TestAudit_APICall` (`api_test.go:307-345`), `TestStage7_ScopesAndAudit` | виконано | DECISIONS 2026-10-23 «Audit of refused calls» |
| API-22 | OpenAPI 3.1 у `docs/openapi.yaml` нормативний; код і тести звіряються | 7 | `docs/openapi.yaml`; `internal/api/openapi_test.go:77` | `TestOpenAPIRoutes` (двостороння звірка routes↔operations+scope) | виконано | |

## 8. §8 `aldapctl`

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| CT-01 | Підключення `--socket` (дефолт IPC) або `--url https://host:8636 --token-file` | 8 | `cmd/aldapctl/client.go:60` `newClient`, `:78` IPC, `:93` TCP (`http://` лише loopback) | `TestClient_Transport`, `TestClient_NoRedirect` | виконано | DECISIONS 2026-10-23 «aldapctl transport» |
| CT-02 | CLI `status`, `upstreams`, `profiles` | 8 | `main.go:158-160` | `TestCLI_Golden` (`cli_status.golden`, `cli_upstreams.golden`, `cli_profiles.golden`) | виконано | |
| CT-03 | `locks [--json]`, `unlock <ip|account>`, `lock <ip|account> --for 1h` | 8 | `main.go:161-163`; `cli.go:274` (`--for` обов'язковий) | `TestCLI_Golden` (locks), `TestCLI_Mutating`, `TestCLI_JSONOutput` | виконано | Підтвердження `[y/N]`/`--yes` (DECISIONS 2026-10-23 «aldapctl confirmations and exit codes») |
| CT-04 | `lockdown on|off` | 8 | `main.go:164`; `cli.go:297-301` | `TestCLI_Mutating` | виконано | |
| CT-05 | `events [--follow] [--types]` | 8 | `main.go:165`; `cli.go:368` `cmdEvents` | `TestCLI_Golden` (events), `TestContract_FollowEvents` | виконано | |
| CT-06 | `indicators` | 8 | `main.go:166`; `cli.go:424-438` (`--format table|json|stix-lite|plain`) | `TestCLI_Golden` (indicators) | виконано | |
| CT-07 | `reload` | 8 | `main.go:167` | `TestCLI_Mutating` | виконано | |
| CT-08 | `config get|set <file>` | 8 | `main.go:168-170` (+`config validate`) | `TestCLI_ConfigGetOut`, `TestCLI_Mutating` | виконано | |
| CT-09 | `test <profile> --base --filter --attrs` | 8 | `main.go:171`; `cli.go:575` `cmdTest` | `TestCLI_Golden` (test) | виконано | |
| CT-10 | `sync <profile>` | 8 | `main.go:172` | `TestCLI_Mutating` | виконано | |
| CT-11 | `baseline learn <profile> --for 24h` | 8 | `main.go:173`; `cli.go:645` | `TestCLI_Mutating` | виконано | |
| CT-12 | `record start|stop <profile>` | 8 | `main.go:174-175` | `TestStage11_AldapctlRecordReplay` | виконано | |
| CT-13 | `replay <file> --profile` | 8 | `main.go:176`; `replay.go:55` `cmdReplay`; `internal/record/compare.go` | `TestCLI_Golden` (replay), `TestStage11_AldapctlRecordReplay` | виконано | DECISIONS 2026-10-25 «Record format = replay format» |
| CT-14 | `bundle --out aldap-bundle.tgz`: конфіг без секретів, останні 10k подій, версії, health, `go version`, метрики | 8 | `bundle.go:27` (10000), `:116` `redactTOML`, `:180-219` (health, config, events, metrics), версії+`go_version` зі `/v1/status` | `TestNoSecretsInOutput_Bundle`, `TestBundle_Redact`, `TestStage10_Aldapctl` | виконано | DECISIONS 2026-10-23 «Support bundle» |
| CT-15 | `version` | 8 | `main.go:179` | `TestVersionLine_UsesLdflags` (aldapctl) | виконано | |
| CT-16 | `stop` (згаданий у §5.3) | 5.3/8 | відсутній у `commands` | немає | свідомо змінено (DECISIONS 2026-10-25 «`aldapctl stop`») | §8 команду не перелічує; зупинка через сигнал/service manager |
| TU-01 | TUI без аргументів; вкладки Status, Upstreams, Profiles, Locks, Events, Indicators, Config | 8 | `tui_keys.go:9-17` (7 вкладок §8 і `Users` із §23); `main.go:178` `tui` | `TestTUI_Navigation` (`tui_test.go:303`), `TestRunTUI_Interactive` | виконано | |
| TU-02 | Events — live-стрім з фільтром за типом/профілем/IP, пошук, пауза | 8 | `tui.go:263` `runStream`; фільтр/пошук/пауза у `tui.go` | `TestTUI_EventsFilterPauseSearch`, `TestTUI_StreamStartsFromBacklog` | виконано | |
| TU-03 | Locks — список, `u` unlock, `l` lock | 8 | `tui_keys.go:45-46` | `TestTUI_UnlockConfirm`, `TestTUI_LockInputAndActions` | виконано | |
| TU-04 | Config — перегляд, `$EDITOR`, валідувати, застосувати | 8 | `tui.go:238` `editorCmd`; `tui_keys.go:52-54` (`e`, `v`, `a`) | `TestTUI_ConfigEditValidateApply` | виконано | |
| TU-05 | Гарячі клавіші Bubble Tea, `?` довідка | 8 | `tui_keys.go`; `tui.go:574` `globalKey` | `TestTUI_HelpListsEveryKey` | виконано | |
| TU-06 | Усі дії підтверджуються (`y/n`) | 8 | `tui.go:382` `pending`, `:541` `confirmKey`; клавіші з «(confirm)» | `TestTUI_UnlockConfirm` (`Unlock account jdoe? [y/n]`), `TestTUI_LockInputAndActions` | виконано | |
| TU-07 | Кольори lipgloss, адаптивні до теми, без 256 кольорів | 8 | `tui.go:228-229` (`NO_COLOR`, `TERM=dumb`); 16 ANSI через `AdaptiveColor` | `TestTUI_NoColor`, `TestTUI_Fits80x24` | виконано | DECISIONS 2026-10-23 «TUI design» |

## 9. §9 Безпека

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| SEC-01 | Процес non-root (UID 65532), read-only FS, `cap_net_bind_service` або порти >1024, seccomp `deploy/seccomp.json` | 9 | `Dockerfile` `USER 65532:65532`; `docker-compose.yml` `read_only`, `cap_drop: [ALL]`, `seccomp:./deploy/seccomp.json`; `deploy/aldap.service` `AmbientCapabilities=CAP_NET_BIND_SERVICE`; `deploy/seccomp.json` | `TestSystemdUnitInSync` | виконано | Compose покладається на `cap_drop ALL` + порти; DHI static UID 65532 |
| SEC-02 | TLS мін. 1.2, шифри Go-дефолт без RC4/3DES; серверний сертифікат ECDSA P-256 (дефолт) або RSA-2048 (`tls.key_type`), 825 днів (CA — 10 років); ключі 0600 | 9 | `tlsutil/manager.go:121-125` (CipherSuites не задаються → Go-дефолт); `ca.go:36-37` (`CAValidity`, `ServerValidity`), `:45-46,81-83`, `:297` 0600 | `TestCA_GenerateLoad` (`tlsutil_test.go:81-86,153`), `TestParseKeyType_Cases` | виконано | |
| SEC-03 | client_bind у пам'яті як argon2id (t=3, m=64MiB, p=4), constant-time; `password_hash = "$argon2id$..."` як альтернатива | 9 | `profile/argon2.go:24` `DefaultArgon2{3, 64*1024, 4}`, `:89` `Verify`; `config.go:318` `password_hash`; `validate.go:649-657` | `TestArgon2_PHC`, `TestClientBind` | виконано | |
| SEC-04 | Паролі user bind — `[]byte`, обнуляються; не потрапляють у рядки логів/подій/panic traces (recover редагує) | 9 | `listener/conn.go:536` `wipe`, `:507` `handleBind`; `:355` recover друкує тип; `upstream/bindreason.go:56` `Error()` без пароля | `TestPanicRecovery`, `TestNoSecretsInOutput_Daemon`, `TestNoSecretsInOutput_Upstream` | виконано | go-ldap потребує `string` до GC — DECISIONS 2026-10-18 «Password memory» |
| SEC-05 | BER: ліміт `max_request_bytes`; відмова на вкладеність >64; fuzz фільтрів і DN | 9 | `listener/message.go:52` `readMessage`; `FuzzParseFilter`, `FuzzParseDN` (`ldapfilter/fuzz_test.go`), `FuzzParseMessage` (`listener/fuzz_test.go`); `make fuzz` | `TestProtocol_Edges/oversize`, fuzz-таргети | частково | Явного ліміту глибини BER (64) у `parseMessage`/`go-asn1-ber` немає; глибина обмежується лише для фільтрів (`max_filter_depth=20`) і загальним розміром пакета |
| SEC-06 | DoS: ліміти з'єднань на IP/глобально, idle timeout, read deadline на перший пакет 5s, ліміт одночасних пошуків на з'єднання 4 | 9 | `listener.go:29` `defaultFirstPacket=5s`, `:549/586` лімітери; `conn.go:362-366` deadlines; запити з'єднання обробляються послідовно (`conn.go:352` `serve`) | `TestTimeouts/first-packet`, `TestTimeouts/idle`, `TestLimits` | свідомо змінено (DECISIONS 2026-10-18 «Request concurrency») | Замість ліміту 4 паралельних пошуків — суворо послідовна обробка, Abandon ігнорується |
| SEC-07 | Негативні відповіді не розкривають існування акаунта/атрибута/бази (один код, вирівняний час) | 9 | `bind.go` → `invalidCredentials` для всіх причин; `directory.go:357` `noSuchObject`; denied terms → FALSE; `ratelimit.go:752` | `TestBind_Fixture`, `TestDaemon_Ldapsearch` (denied attribute/term без помилки), `TestPolicy_ConstantTimeAndDisabled` | виконано | |
| SEC-08 | Конфіг: невідомі ключі — помилка | 9 | як B-07 | `TestLoad_Errors` | виконано | |
| SEC-09 | `tls_insecure_skip_verify`, `transport=ldap` без TLS, inline-паролі → WARN при старті + `insecure_config` | 9 | WARN при старті: `cmd/aldap/daemon.go:214-215` логує всі попередження валідатора; подія `insecure_config`: лише `tls_insecure_skip_verify` і `ldap://` upstream без StartTLS (`upstream.go:148-165`), `service_account_admin`, `client_ip_masked` | `TestHealth_KindsAndEvents`, `TestValidate_Rules/*_warn` | частково | Для `profile.transport=ldap` (клієнтська сторона) та inline-паролів емітується лише WARN, події `insecure_config{what=…}` немає |
| SEC-10 | `govulncheck` у CI; `go.sum` закріплений; `-trimpath -buildvcs=false`; `CGO_ENABLED=0` | 9 | `.github/workflows/ci.yml:35` `make vuln`; `Makefile:8-9` `GOFLAGS`, `CGO_ENABLED=0` у `build`; `Dockerfile` `GOFLAGS=-trimpath`, `-buildvcs=false`, `CGO_ENABLED=0` | немає (CI) | виконано | Тести з `CGO_ENABLED=1` (`-race`) — DECISIONS 2026-10-18 «CGO in Makefile» |
| SEC-11 | SBOM (CycloneDX) і підпис образу/бінарників (`cosign`) у release-пайплайні | 9 | `.github/workflows/release.yml` (лише ручний запуск: anchore/sbom-action cyclonedx, `SHA256SUMS`, образ DHI — артефакти запуску, без підпису й публікації, §24.6); `build.sh` `sbom`/`sign` (підпис — лише з `PUSH=1`) | `TestReleaseWorkflowManual` | свідомо змінено (DECISIONS 2026-12-12 «No releases on GitHub») | Релізи не публікуються (SPEC §24.6, DECISIONS «No releases on GitHub»): підписувати в CI нічого; `build.sh` підписує лише образ, надісланий у реєстр |

## 10. §10 Збірка та розгортання

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| BD-01 | `make build` → `dist/aldap_<os>_<arch>`, `dist/aldapctl_<os>_<arch>` для linux/amd64, linux/arm64, windows/amd64 | 10.1 | `Makefile:14` `PLATFORMS`, `:36-45` `build` | `.github/workflows/ci.yml:62` `make build`; `TestVersionLine_UsesLdflags` | виконано | |
| BD-02 | `-ldflags "-s -w -X main.version -X main.commit -X main.date"` | 10.1 | `Makefile:8` `LDFLAGS`; `Dockerfile` `go build -ldflags …` | `TestVersionLine_UsesLdflags` (`cmd/aldap/main_test.go:41`, `cmd/aldapctl/main_test.go:9`) | виконано | |
| DK-01 | Multi-stage: build `dhi.io/golang:<GO_MINOR>-debian13-dev` (ARG `DHI_GOLANG_TAG`), `CGO_ENABLED=0` | 10.2 | `Dockerfile:7-21` | `TestDHITagsPinned` (`cmd/aldap/release_test.go:30`) | виконано | Теги закріплені: DECISIONS 2026-10-26 «DHI tags» |
| DK-02 | Runtime `dhi.io/static:<DHI_STATIC_TAG>`, non-root, `COPY --chown=65532:65532`, `HEALTHCHECK` через `aldap check --quick`, `VOLUME /etc/aldap /var/lib/aldap`, без `EXPOSE` | 10.2 | `Dockerfile:46-63` (`USER 65532`, `VOLUME [... /run/aldap]`, `HEALTHCHECK … check --quick`); `EXPOSE` відсутній | `TestDHITagsPinned` | виконано | HEALTHCHECK — офлайн-перевірка конфігу (LIMITATION DECISIONS 2026-10-18 «aldap check --quick as container HEALTHCHECK») |
| DK-03 | `build.sh --dhi` вимагає `docker login dhi.io`; `--plain` golang-alpine + scratch; `--windows`, `--linux`, `--all` | 10.2 | `build.sh:3-9,96-101` (підказка при невдалому pull), `:153-158` | `TestDHITagsPinned`; CI `docker-plain` (`ci.yml:72`), `docker-dhi` (`ci.yml:97-111`) | виконано | + `--podman` (DECISIONS 2026-10-25 «Rootless Podman») |
| DK-04 | Теги DHI як змінні `DHI_GOLANG_TAG`, `DHI_STATIC_TAG` з підказкою при невдачі pull | 10.2 | `build.sh:25-26,97-101` | `TestDHITagsPinned` | виконано | |
| CP-01 | compose: сервіс `aldap`, `read_only`, `tmpfs /tmp`, `cap_drop [ALL]`, `no-new-privileges`, `secrets`, volume для toml і CA, `healthcheck` | 10.3 | `docker-compose.yml:4-56` | немає | виконано | |
| CP-02 | Приклад з двома профілями | 10.3 | `docker-compose.yml:19-21` (порти `app` 636, `honeypot` 1389) + `aldap.toml.example` | `TestLoad_Example`, `TestRunCheck_Example` | виконано | |
| CP-03 | Опційно сервіс `samba-dc` для локального тестування | 10.3 | `deploy/samba-dc/compose.yml`, `deploy/quickstart/compose.bench.yml` (окремі файли, не в кореневому compose) | `make integration-samba`, `TestSamba_*` | виконано | Реалізовано як окремий compose-стек (DECISIONS 2026-10-26 «Samba AD bench») |
| SD-01 | `DynamicUser=yes` | 10.4 | `deploy/aldap.service:15` | `TestSystemdUnitInSync` (явно) | виконано | |
| SD-02 | `LoadCredential=ad_pass:/etc/aldap/secrets/ad_pass` → `bind_password_file=${CREDENTIALS_DIRECTORY}/ad_pass` | 10.4 | `aldap.service:18` (+ `app_bind`, `api_admin`) | `TestSystemdUnitInSync` (порівняння з шаблоном) | виконано | |
| SD-03 | `AmbientCapabilities=CAP_NET_BIND_SERVICE` | 10.4 | `aldap.service:44` | те саме | виконано | |
| SD-04 | `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes` | 10.4 | `aldap.service:28-30` | те саме | виконано | |
| SD-05 | `NoNewPrivileges=yes` | 10.4 | `aldap.service:43` | `TestSystemdUnitInSync` (явно) | виконано | |
| SD-06 | `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` | 10.4 | `aldap.service:46` | порівняння з шаблоном | виконано | |
| SD-07 | `SystemCallFilter=@system-service` | 10.4 | `aldap.service:53-54` | порівняння з шаблоном | виконано | |
| SD-08 | `RuntimeDirectory=aldap` (сокет), `StateDirectory=aldap` | 10.4 | `aldap.service:24,26` | порівняння з шаблоном | виконано | |
| SD-09 | `Restart=on-failure`, `ExecReload=/bin/kill -HUP $MAINPID` | 10.4 | `aldap.service:10-11` | `TestSystemdUnitInSync` (ExecReload явно) | виконано | `Type=notify` + sd_notify READY (DECISIONS 2026-10-25 «sd_notify», `TestSDNotify`) |
| WN-01 | `aldap.exe service install --config …` через `kardianos/service` | 10.5 | `cmd/aldap/service.go:62` `serviceConfig`, `:97` `runService` | `TestRunService_Actions`, `TestServiceConfig_Platforms`, `TestServiceRun` | виконано | DECISIONS 2026-10-25 «aldap service» |
| WN-02 | Лог у Event Log + файл | 10.5 | `cmd/aldap/syslog.go:10` `systemLogger`/`teeHandler`; `service.go:87` `defaultLogFile`, `:197` `serviceRun` | `TestSystemLog_WarningsAndErrors` | виконано | |
| WN-03 | IPC — named pipe з ACL «Administrators + SYSTEM» | 10.5 | `internal/api/ipc_windows.go:19` `pipeSDDL = D:P(A;;GA;;;SY)(A;;GA;;;BA)`, `:31` `winio.ListenPipe` | `TestListenIPC_Pipe` (windows-only), `make windows-ctl` (компіляція) | виконано | Не запускається в CI (LIMITATION, `docs/limitations.md`) |
| WN-04 | Не тестується у CI; best effort; ручний чекліст `docs/windows.md` | 10.5 | `docs/windows.md` (чекліст ACL, Event Log, service) | `make windows-ctl` у lint job | виконано | DECISIONS 2026-10-23 «aldapctl for Windows in CI» |

## 11. §11 Метрики

Реєстрація: `internal/metrics/metrics.go:46-71` (`New`). Тест експозиції всіх метрик: `TestMetrics_Exposition` (`metrics_test.go:12`).

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| M-01 | `connections_active{profile}` | 11 | reg `metrics.go:49`; спостереження `listener/listener.go:414,422` `Connection` | `TestMetrics_Exposition` | виконано | labels ✓ |
| M-02 | `binds_total{profile,result}` | 11 | reg `:50`; `vdir/bind.go:40,58,60` `Bind` (ok/fail/blocked) | те саме | виконано | |
| M-03 | `bind_duration_seconds{profile}` | 11 | reg `:51`; `vdir/bind.go` через `Bind` | те саме | виконано | |
| M-04 | `searches_total{profile,cache}` | 11 | reg `:52`; `vdir/directory.go:983` `Search` | те саме | виконано | Значення `cache`: replica/stale/hit/miss/local/none (DECISIONS 2026-10-23 «searches_total cache label») |
| M-05 | `search_results{profile}` histogram | 11 | reg `:53`; `directory.go:983` | те саме | виконано | |
| M-06 | `upstream_queries_total{upstream,server,op,result}` | 11 | reg `:55`; `upstream/upstream.go:256,263,267` `Upstream` | те саме | виконано | |
| M-07 | `upstream_latency_seconds{upstream,server,op}` | 11 | reg `:56`; `upstream.go` через `Upstream` | те саме | виконано | |
| M-08 | `upstream_up{upstream,server}` | 11 | reg `:57`; `upstream.go:287` `SetUpstreamUp` | те саме | виконано | |
| M-09 | `locks_active{target}` | 11 | reg `:58`; `ratelimit.go:470` `SetLocks` (у `Sweep`, періодично з `daemon.go:632`) | те саме | виконано | |
| M-10 | `attack_active{kind}` | 11 | reg `:59`; `ids.go:441,528` `SetAttack` | те саме | виконано | |
| M-11 | `events_total{event}` | 11 | reg `:60`; `events/bus.go:159` `Event` | те саме | виконано | |
| M-12 | `events_dropped_total{sink}` | 11 | reg `:61`; `bus.go:460` `Dropped`; `notify.go:189` (`sink=notify`) | те саме, `TestBus_Overflow` | виконано | |
| M-13 | `notify_total{channel,result}` | 11 | reg `:62`; `notify.go:256,261,324,331,532,536` | те саме | виконано | |
| M-14 | `cache_entries{profile}` | 11 | reg `:63`; `cmd/aldap/cache.go:95,98` `SetCache` | те саме (`SetCache` не викликається у тесті метрик, але викликається в `TestCacheSet_Fingerprint`) | виконано | |
| M-15 | `replica_age_seconds{profile}` | 11 | reg `:64`; `cmd/aldap/cache.go:98` | `TestCacheSet_Fingerprint` | виконано | |
| M-16 | `profile_cost{profile}` histogram upstream_queries на запит | 11 | reg `:54`; `directory.go:983` `Search(..., sc.queries)` | `TestMetrics_Exposition` | виконано | |
| M-17 | `cert_expiry_seconds{listener}` | 11 | reg `:65`; `tlsutil/manager.go:261` `SetCertExpiry(m.o.Profile, …)` | те саме | виконано | Мітка `listener` = ім'я профілю |
| M-18 | `build_info` | 11 | reg `:66-67` (labels version, commit, date) | те саме | виконано | |
| M-19 | Текстовий лог демона — про роботу процесу, `log_format=json` | 11 | `cmd/aldap/daemon.go:184-200` (slog text/json) | `TestDaemon_BuildErrors`/`TestNoSecretsInOutput_Daemon` (логи) | виконано | |

## 12. §12 Сумісність з клієнтами

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| CL-01 | `ldapsearch` з `-x`, `-ZZ`, `ldaps://`, `-E pr=100/noprompt` | 12 | — (інтеграційний) | `TestDaemon_Ldapsearch` (`cmd/aldap/daemon_test.go:305-356`: `-x`, `ldaps://`, `-ZZ`, `-E pr=5/noprompt`); CI встановлює `ldap-utils` | виконано | Розмір сторінки 5 замість 100 (функціонально те саме) |
| CL-02 | Python `ldap3` (simple bind, paged search, `memberOf`) | 12 | `testdata/ldap3_test.py` | `TestDaemon_Ldap3` (`stage5_test.go:272`; CI `pip install ldap3`) | виконано | DECISIONS 2026-10-18 «Python ldap3 compatibility test» |
| CL-03 | Go `go-ldap` як клієнт | 12 | — | `TestDaemon_App`, `TestDaemon_TLSTermination` (`SearchWithPaging`), усі listener-тести | виконано | |
| CL-04 | Застосунок — ручний чекліст `docs/app-stack.md`: Base DN, `userPrincipalName`, сервісний акаунт = `client_bind.dn`, порт 636 + свій CA | 12 | `docs/app-stack.md` (§«Client checklist»), `deploy/app-stack/` | `TestStage12b_AppAllowCIDRs` (stand-in клієнт) | частково | Не перевірено на реальному застосунку (LIMITATION DECISIONS 2026-10-26 «Application: own CA»; `docs/limitations.md`) |
| CL-05 | `objectClass=*` по `virtual_base` scope sub → `ou=users`, `ou=groups`, усі користувачі, усі групи | 12 | `directory.go:418` `containerEntries` | `TestSearch_Users` (`vdir_test.go:236`), `TestSearch_Static` | виконано | |

## 13. §13 Критерії приймання

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| AC-01 | `make ci` (lint, vet, vuln, licenses, unit, integration-inmem) зелений | 13.1 | `Makefile:123` `ci: lint vet vuln licenses windows-ctl test integration shellcheck`; `.github/workflows/ci.yml` jobs lint/test/build/docker-plain | CI на push/PR | виконано | Не запускалось під час аудиту (лише `go test -cover` 6 пакетів — зелено) |
| AC-02 | `make integration-samba` проти Samba AD DC: злиття bases, виключення computer, bind UPN/sAM, група member/memberOf, nested, paged, failover, lock після 3, негативний кеш, honeytoken, recon, webhook HMAC, SSE | 13.2 | `Makefile` `integration-samba`; `deploy/samba-dc/`; `.github/workflows/samba.yml` (nightly 03:41, PR на зміни bench) | `TestSamba_AppDirectory` (bases, computers, група, nested, paged), `TestSamba_UserBind`, `TestSamba_AccountLock` (lock 3, negative cache), `TestSamba_ReconAndHoneytoken`, `TestSamba_Failover`, `TestSamba_WebhookAndSSE`, `TestSamba_ProxyProtocol`, `TestSamba_CheckOnline` | виконано | Два незалежні DC, не репліки (LIMITATION DECISIONS 2026-10-26 «Samba bench: two independent DCs») |
| AC-03 | `aldap check --online` на тестовому стенді без помилок | 13.3 | `cmd/aldap/check.go` | `TestSamba_CheckOnline`, `TestRunCheck_Online` | виконано | |
| AC-04 | `docker build` з DHI проходить (у CI з секретом логіну або `--plain` fallback з явним повідомленням) | 13.4 | `.github/workflows/ci.yml:70-72` (`docker-plain`), `:97-111` (`docker-dhi` з `DHI_USERNAME/DHI_TOKEN`, інакше `::warning::`) | CI | виконано | Локально DHI недоступний (CLOSED DECISIONS 2026-10-26 «Local Docker build») |
| AC-05 | `aldapctl` TUI запускається, показує статус/locks/events, unlock працює | 13.5 | `cmd/aldapctl/tui*.go` | `TestRunTUI_Interactive`, `TestTUI_Navigation`, `TestTUI_UnlockConfirm`, `TestStage10_Aldapctl` | виконано | |
| AC-06 | Покриття unit ≥80% для `ldapfilter`, `vdir`, `ratelimit`, `ids`, `config`, `events` | 13.6 | Виміряно під час аудиту: ldapfilter 99.0%, vdir 95.0%, ratelimit 96.5%, ids 95.9%, config 90.7%, events 90.2% | `Makefile:64` — gate лише на загальне покриття `COVER_MIN=80` | частково | Фактичні значення вище порогів (також вище порогів TESTING.md 85–90%), але автоматичний gate у CI перевіряє тільки сукупне покриття, а не кожен пакет окремо |
| AC-07 | `docs/`: README (compose за 5 хвилин), `config.md` (усі ключі), `events.md`, `api.md` (з OpenAPI), `app-stack.md`, `windows.md`, `security.md`, `THIRD_PARTY_LICENSES.md` | 13.7 | `README.md` («Docker Compose (about 5 minutes)»), `docs/config.md` (генерується `RenderDocs`), `docs/events.md`, `docs/api.md`, `docs/openapi.yaml`, `docs/app-stack.md`, `docs/windows.md`, `docs/security.md`, `THIRD_PARTY_LICENSES.md` | `TestConfigDocsInSync`, `TestOpenAPIRoutes`; CI `git diff --exit-code THIRD_PARTY_LICENSES.md` | виконано | |
| AC-08 | Жоден тест/лог/подія не містить паролів (grep-тест по артефактах CI) | 13.8 | `TestNoSecretsInOutput_*` (8 тестів у config, api, notify, upstream, cmd/aldap, cmd/aldapctl); `.github/workflows/ci.yml:50` окремий прогін `-run TestNoSecretsInOutput -tags integration` | те саме | частково | Grep саме по артефактах CI (`artifacts/*.json`) не робиться; перевірка — у тестах над захопленими логами/подіями |

## 14. §14 Відкриті питання (статус за `docs/limitations.md`)

| ID | Вимога (коротко, укр.) | SPEC § | Реалізація (файл/функція) | Тест | Статус | Примітка |
|---|---|---|---|---|---|---|
| OQ-01 | Чи приймає застосунок власний CA / перемикач перевірки | 14 | `docs/app-stack.md` додає `ca.crt` у довіру (власне налаштування або OS store контейнера), заборона вимикати перевірку | немає | свідомо змінено (DECISIONS 2026-10-26 «Application: own CA») | LIMITATION: не перевірено на реальній інсталяції; `docs/limitations.md` «Not verified on real systems» |
| OQ-02 | Точні теги DHI (`golang`, `static`) | 14 | `Dockerfile:9-10`, `build.sh:25-26`: `1.26.11-debian13-dev`, `20250419-debian13` | `TestDHITagsPinned` | виконано | DECISIONS 2026-10-26 «DHI tags» (закрито), 2026-12-06 «Toolchain go1.26.11» |
| OQ-03 | Формат cookie paged results, який очікує застосунок | 14 | Стандартний opaque cookie (`directory.go:873`) | `TestSearch_Paging`, `TestDaemon_Ldapsearch` | свідомо змінено (DECISIONS 2026-10-26 «Release: open items») | LIMITATION: припущення не перевірено із застосунком (`docs/limitations.md`) |
| OQ-04 | `kardianos/service` на Windows Server 2012 R2 | 14 | `cmd/aldap/service.go` | `TestServiceConfig_Platforms` (без запуску на Windows) | свідомо змінено (DECISIONS 2026-10-25 «aldap service») | LIMITATION у `docs/limitations.md` «Windows»: не тестовано |

---

## Підсумок

Кількість рядків за статусами (усього 373):

| Статус | Кількість |
|---|---|
| виконано | 350 |
| частково | 14 |
| не виконано | 0 |
| свідомо змінено (з посиланням на DECISIONS) | 9 |

Рядки `частково`: D-10, K-I9, V-06, HT-02, GR-01, ET-02, ET-13, ET-22, API-20, SEC-05, SEC-09, CL-04, AC-06, AC-08.

Рядки `не виконано`: немає.

Рядки `свідомо змінено`: K-P2, K-N4, VG-05, CT-16, SEC-06, SEC-11, OQ-01, OQ-03, OQ-04, а також обґрунтовані DECISIONS відхилення, відзначені у примітках виконаних рядків (N-01 compare→compareFalse, K-U11 unknown→up без події, VS-04 memberOf завжди віртуальний, VB-05 без re-bind, API-16 baseline процесний, HT-03 honeypot semantics, DK-02 HEALTHCHECK офлайн).

Що саме бракує у «частково»:
- **D-10** — `prometheus/client_model` і прямий `golang.org/x/crypto` у `go.mod` без рядка DECISIONS (ліцензії допустимі).
- **K-I9** — рівень `low` для атак не присвоюється (лише medium/high).
- **V-06** — немає тесту на попередження «certificate does not cover listen host».
- **HT-02** — ключ `ids.honeytoken.lock_duration` замість `honeytoken_lock` без запису в DECISIONS.
- **GR-01** — `aldapctl stop` відсутній (LIMITATION задокументована), SIGTERM-шлях повний.
- **ET-02** — `bind_fail` без `failures`.
- **ET-13** — `rate_limited` без `rps`.
- **ET-22** — `shutdown` без `profiles[]`.
- **API-20** — не всі відповіді `application/json` (`/v1/config` TOML, `/metrics`, `indicators?format=plain` — задокументовано).
- **SEC-05** — немає явної відмови на вкладеність BER > 64.
- **SEC-09** — `insecure_config` не емітується для `profile.transport=ldap` та inline-паролів (лише WARN).
- **CL-04** — застосунок не перевірено на реальній інсталяції.
- **AC-06** — покриття фактично ≥90% у всіх шести пакетах, але CI-gate перевіряє лише сукупний поріг.
- **AC-08** — перевірка «без паролів» — тестами над захопленим виводом, а не grep по артефактах CI.

## Зайве в коді (є в коді/доках, немає у SPEC)

| Елемент | Де | Обґрунтування |
|---|---|---|
| Ключі `tls.auto_init`, `tls.key_type` | `config.go:45,51` | SPEC §3.4 згадує `auto_init` у описі `ca_dir`; `key_type` — §9; DECISIONS 2026-10-18 «client_bind.password_hash and tls.key_type» |
| Ключ `profile.*.client_bind.password_hash` | `config.go:318` | §9; DECISIONS 2026-10-18 (там само) |
| Ключ `upstream.*.failover.strategy` | `config.go:90` | §5.2 згадує `strategy=roundrobin` |
| Ключі `profile.*.limits.upstream_parallel`, `nested_depth`, `honeytoken_in_groups`, `honeytoken_template`, `cache.ttl/max_entries/stale_while_down/stale_max/sync_interval/sync_jitter`, `mock.file` | `config.go` | Згадані в тексті SPEC §3.4/§4.2/§4.5/§5.1 поза таблицями ключів |
| Ключі `profile.*.shadow.max_parallel`, `shadow.timeout`, `record.max_size_mb`, `record.max_files` | `config.go:429-430,440-441` | DECISIONS 2026-10-25 «Shadow execution», «Recording file» |
| Ключі `profile.*.proxy_protocol.{enabled,trusted_cidrs}`; `listen = "systemd:<name>"` | `config.go:238,274-275,270` | DECISIONS 2026-10-26 «PROXY protocol», «Socket activation» (рішення власника) |
| Секція `[ids.client_ip_masked]` (6 ключів) та `insecure_config{what=client_ip_masked}` | `config.go:171,181-186`; `ids/masked.go` | DECISIONS 2026-10-25 «Masked client addresses», 2026-10-26 «Known sources and client_ip_masked» |
| Ключі `events.webhook[].name`, `headers_file`, `hmac_secret_env`, `retry.max_backoff`; `notify.channel[].headers_file`, `*_env` форми | `config.go:483-497,562-566` | DECISIONS 2026-10-25 «Secret headers»; `_env` — загальна форма секретів §3.2 |
| Ключі `events.file.enabled`, `events.syslog.enabled`, `events.stdout.enabled` | `config.go:460-475` | Прапорці ввімкнення sink'ів (SPEC згадує `enabled` лише для stdout) |
| Ключ `api.metrics.listen` | `config.go:633` | SPEC §3.4 згадує |
| Подія `api_call` | `api.go:342`, схема | SPEC §7 (не в таблиці §6) |
| Поля подій `search.result_code/honeytoken`, `bind_fail.data.{bind_kind, form, ad_data}`, `lock.data.reason`, `unlock.source=tui`, `shadow_diff.{added_count,…}`, `api_call.status`, `rate_limited.{op, reason, limit}` | відповідні емітери | Розширення; схема дозволяє додаткові поля `data` |
| Ендпоінт `POST /v1/profiles/{name}/record`; `PUT /v1/config?dry_run=true` | `api.go:147`; `handlers.go:317` | DECISIONS 2026-10-23 «aldapctl record», 2026-10-25 «Recorder»; «Config validation over the API» |
| CLI `config validate`, `tui`, `help`; `aldap service start/stop/restart/status/run` | `cmd/aldapctl/main.go:170,178-180`; `cmd/aldap/service.go:137-141` | DECISIONS 2026-10-23 «Config validation over the API», 2026-10-25 «aldap service» |
| Метрика `aldap_events_dropped_total{sink="notify"}` | `notify.go:189` | DECISIONS 2026-10-23 «Notifier is process-wide and never blocks the bus» |
| `build.sh --podman`, `deploy/podman/*`, `deploy/quickstart/`, `deploy/app-stack/` | репозиторій | DECISIONS 2026-10-25 «Rootless Podman», 2026-10-26 «Quick starts» |
| Залежності `go-hclog`, `client_model`, прямий `x/crypto` | `go.mod` | див. D-10 |

---

## Додаток: 49 сценаріїв TESTING.md та sync-тести документації

Репо: модуль `aldap`, worktree чистий після аудиту (`git status` порожній). Кожен тест відкрито і перевірено, що саме він assert-ить.
Теги: **unit** = без тегу; **int** = `//go:build integration`; **samba** = `//go:build integration_samba`.
Файли: `A/` = `cmd/aldap/`, `<pkg>/` = `internal/<pkg>/`.

### Сценарії TESTING.md (1–49) — покриття 49 обов'язкових сценаріїв

| № | Сценарій (коротко) | Тест(и) (функція, файл, tag) | Статус | Що не покрито | Samba-тест (`A/samba_test.go`, samba) |
|---|---|---|---|---|---|
| 1 | Search virtual_base sub → ou=users/ou=groups, користувачі з 2 bases, групи, 0 computer | `TestDaemon_App` A/stage5_test.go int (3+20+2 entries, 20 users, 2 groups, 0 objectClass computer/user); `TestSearch_Users` vdir/vdir_test.go unit | повністю | — | `TestSamba_AppDirectory` (DN ou=users/ou=groups/app-users, 17 uid, `(objectClass=computer)`/`PC-OFFICE-01$` → 0) |
| 2 | `(sAMAccountName=jdoe)` → 1 запис, DN переписано, лише `attrs.allow`, `uid`←sAMAccountName | `TestSearch_Users` vdir unit (uid/cn/mail, forbidden attrs=nil, DN `cn=alice.adams,ou=users,…`); `TestDaemon_TLSTermination` A/daemon_test.go unit-tag (in-memory DC) | повністю | — | `TestSamba_AppDirectory` (`(uid=alice.adams)`, DN, UPN/cn/department, заборонені атрибути відсутні) |
| 3 | Атрибут поза allow → 0, success, `search{denied_terms}`, `recon` якщо сигнатура | `TestSearch_Users` vdir unit (Code 0, 0 entries, `denied_terms=[telephoneNumber]`, `upstream_queries=0`, upstream не викликано); `TestDaemon_TLSTermination`, `TestDaemon_Ldapsearch` | частково | подія `recon` для denied-терму не перевіряється жодним тестом (у `ids.Signatures` немає сигнатури «denied attr») | немає |
| 4 | Disabled не повертається; клієнтський `(userAccountControl:…803:=2)` → 0 | `TestSearch_Users` vdir unit (carol відсутня, lookup carol → 0); `TestDaemon_App` int (bind carol → invalidCredentials); `TestEntryMatches` vdir/match_test.go unit (лише matcher) | частково | in-memory немає end-to-end search з `(userAccountControl:1.2.840.113556.1.4.803:=2)` від клієнта (тільки unit matcher) | `TestSamba_AppDirectory` (цей фільтр → 0, `(uid=heidi.hill)` → 0) — повністю |
| 5 | Колізія RDN між bases → обидва з суфіксом, WARN | `TestSearch_RDNCollision` vdir unit (DN `cn=it+objectguid=…`, унікальний без суфікса); `TestReplica_RDNCollisionStable` vdir/stage9_test.go unit | частково | WARN-лог `virtual RDN collision` (directory.go:688) не assert-иться; колізія моделюється через `rdn_attr=department` в одному base, не між двома bases | немає |
| 6 | Computed `mail`, mask телефону, фільтр по computed через пост-фільтрацію | `TestTransform_ComputedMaskObjectClass` vdir/stage5_test.go unit (`n***@corp.local`, `***4567`, masked не матчить); `TestDaemon_App` int (`(mail=alice.adams@test.aldap)` → 1) | повністю | — | `TestSamba_AppDirectory` (computed mail frank.fox); mask/фільтр по computed — немає |
| 7 | `app-users` member з обох bases; `(memberOf=…)` ті самі; nested Directors∈Staff | `TestDaemon_App` int (20 member, memberOf 20, staff містить alice з Directors); `TestGroups_App` vdir/stage5_test.go unit (nested 16 vs direct 10) | повністю | — | `TestSamba_AppDirectory` (member=9, memberOf той самий, eve.evans Directors⊂Managers⊂Staff) — повністю |
| 8 | Paged 10 → 3 сторінки, cookie, порожній у кінці; чужий cookie → unwillingToPerform | `TestSearch_Paging` vdir unit (8/8/3, 2-а сторінка з пам'яті, порожній cookie, finished/bogus/evicted cookie → unwilling); `TestDaemon_App`, `TestDaemon_Ldapsearch` | частково | cookie **іншого з'єднання** явно не перевіряється (усі сторінки через той самий `listener.Conn`; є лише bogus/finished/evicted) | `TestSamba_AppDirectory` (17 у сторінках по 5 → 4 сторінки) |
| 9 | sizeLimit клієнта < результат → `sizeLimitExceeded` + часткові дані | `TestSearch_Limits` vdir unit (SizeLimit 3 → code 4, 3 entries; max_result_size; static) | повністю | — | немає |
| 10 | Add/Modify/Delete/ModDN/Compare/Extended(passwd) → відмова + `op_denied` | `TestDenied_Operations` listener/listener_test.go unit (усі 6 op, код, подія з `op`/`oid`, level medium); `TestDaemon_TLSTermination` (add, compare) | повністю | — (Compare → `compareFalse` за SPEC) | немає |
| 11 | Client bind вірний/невірний; anonymous → відмова | `TestBind_Fixture` vdir unit (client ok, wrong → invalid_password, 3 anonymous-варіанти → invalidCredentials/reason anonymous); `TestDaemon_Ldapsearch` | повністю | — | `TestSamba_*` (client bind ok у `client()`); невірний/anonymous — немає |
| 12 | 4 форми user bind → успіх; невірний → `invalidCredentials`, `reason=invalid_password` | `TestBind_Fixture` vdir unit (UPN, `TEST\`, sAM, virtual DN, wrong → reason, `ad_data=52e`, `form=upn`); `TestDaemon_TLSTermination` (4 форми end-to-end) | повністю | — | `TestSamba_UserBind` — повністю |
| 13 | Disabled/locked/must_change → клієнту invalidCredentials, в події справжній reason; `locked_in_ad` medium | `TestBind_Fixture` vdir unit (disabled/low, locked_in_ad/**medium**); `TestIntegration_UserBindReasons` upstream/integration_test.go int (533/775/773 → reasons) | частково | `must_change` перевіряється лише на рівні `upstream` (BindError), не на рівні vdir/клієнта (код + подія) | `TestSamba_UserBind` (disabled → invalidCredentials + `reason=disabled`); locked/must_change — немає |
| 14 | `require_membership`: не у фільтрі → відмова | `TestBind_Policies` vdir unit (dan.davis 3 форми → fail, reason not_member/unknown_account) | повністю | — | `TestSamba_UserBind` (outside.user → invalidCredentials + bind_fail) |
| 15 | Constant-time: 100 невдалих bind, медіани <10%, `-short` skip | `TestPolicy_ConstantTimeAndDisabled` ratelimit unit — лише детермінований розрахунок pad/delay | немає | немає статистичного тесту (100 bind, медіани, `testing.Short()` — жодного входження в репо) | немає |
| 16 | ldaps клієнт → upstream plain: працює + WARN `insecure_config{plaintext_upstream}` | `TestDaemon_TLSTermination` A/daemon_test.go (`"event":"insecure_config"`, `"what":"plaintext_upstream"`, `"level":"WARN"`) | повністю | — | n/a (Samba ldaps) |
| 17 | `ldap`+`starttls_required`, bind без StartTLS → `confidentialityRequired` | `TestDaemon_TLSTermination` (plain profile); `TestStartTLS_Flows` listener unit (bind і search → code 13, після StartTLS ok) | повністю | — | немає |
| 18 | Upstream ldaps з невірним CA → down, `/readyz` 503; `tls_insecure_skip_verify` → працює + `insecure_config` | `TestIntegration_TLS` upstream int (`ldaps_untrusted` → ErrUnavailable/tls; `ldaps_insecure_skip_verify` → ok + 1 insecure_config); `TestEndpoints_StatusProfilesUpstreamsHealth` api unit (`/readyz` 503 `not_ready` з фейковим backend) | частково | немає end-to-end: невірний CA у конфігу → всі сервери down → `/readyz` 503 на живому демоні | немає |
| 19 | mTLS `client_auth=require` → без сертифіката відхилено | `TestManager_ClientAuth` tlsutil unit (handshake через net.Pipe без cert → fail, з cert → ok; `request` без cert → ok) | частково | лише `tls.Config` рівня tlsutil; немає тесту listener/daemon, де з'єднання без client cert реально відхиляється | немає |
| 20 | Два upstream; стоп першого → `upstream_down`, запити на другий; підняти → назад (`prefer_primary`) | `TestIntegration_FailoverAndReturnToPrimary` upstream int (Server==dc2, 3 запити на dc2, `upstream_up`, назад dc1, all-down → ErrUnavailable) | повністю | — | `TestSamba_Failover` (docker stop/start dc1; skip без 2 серверів + COMPOSE) — повністю |
| 21 | `ttl`: другий запит не ходить в upstream; після TTL — ходить | `TestStage9_TTL` A/stage9_test.go int (лічильник searches, `cache_hit=true`, `upstream_queries=0`, інший запит → upstream, після TTL → upstream); `TestTTL_SecondSearchFromCache` vdir unit | повністю | — | немає (`cache.mode="none"`) |
| 22 | Усі down + `stale_while_down` → `stale_served`; без → `unavailable` | `TestStage9_StaleWhileDown` int (обидва варіанти, level medium, entries=1, schema check) | повністю | — | немає |
| 23 | `replica`: upstream off → search працює, user bind → `unavailable` | `TestStage9_Replica` int (19 entries без upstream-запитів, bind → code 52, `replica_sync_failed`) | повністю | — | немає |
| 24 | 3 невдачі → `lock{account}`; 4-та з ПРАВИЛЬНИМ паролем → `bind_blocked`, upstream не викликано; після `lock_duration` → успіх | `TestStage6_AccountLockAndNegativeCache` A/stage6_test.go int (lock source/failures=3, Binds лічильник не змінився, reason account_locked, unlock source=expiry, успіх) | повністю | — | `TestSamba_AccountLock` (badPwdCount=3, без AD lockout, unlock → успіх) — повністю |
| 25 | Негативний кеш: (акаунт,пароль) двічі → 2-й раз без upstream | `TestStage6_AccountLockAndNegativeCache` int (Binds +1 за 2 спроби, `bind_blocked{negative_cache}`); `TestPolicy_NegativeCache` ratelimit unit | повністю | — | `TestSamba_AccountLock` (badPwdCount +1 за 2 спроби) |
| 26 | 20 невдач з IP по різних акаунтах → `lock{ip}`; `allow_accounts` не лочаться; `allow_cidrs` не лімітуються | `TestStage6_IPLockAndLockdown` int (`ip.max_failures=8` → lock ip, bind/search з IP відхилені); `TestStage6_AccountLockAndNegativeCache` int (svc-monitor 5 невдач → без lock); `TestPolicy_IPLockAndAllowlists` ratelimit unit (192.168.1.9 50 невдач → без лімітів, fd00::1) | повністю | `allow_cidrs` лише unit (поріг 8 замість 20 — конфігурований) | немає |
| 27 | Spray 1 пароль × 6 акаунтів → `attack_start{spray}`; через quiet → `attack_end`; summary між | `TestStage6_SprayAndEnumeration` int (accounts_count≥5, summary і end за тим самим attack_id); `TestEngine_Spray` ids unit | повністю | — | немає |
| 28 | Enumeration 12 акаунтів → `attack_start{enumeration}` | `TestStage6_SprayAndEnumeration` int; `TestEngine_Enumeration` ids unit | повністю | — | немає |
| 29 | `(objectClass=*)` sub + `nTSecurityDescriptor` → `recon{sd_dump}` | `TestStage6_ReconHoneytokenAnomaly` int (sd_dump + root_dump, base, client_ip); `TestEngine_Recon` ids unit | повністю | — | `TestSamba_ReconAndHoneytoken` — повністю |
| 30 | Honeytoken bind → `honeytoken{high}` + `lock{ip,honeytoken}` 24h; search `(mail=<honey>)` → те саме | `TestStage6_ReconHoneytokenAnomaly` int (search op, level high, lock until ≥23h, bind op без upstream, lock 127.0.0.5); `TestDaemon_App` int | повністю | — | `TestSamba_ReconAndHoneytoken` (bind high + lock, правильний пароль з того IP → відмова, search op) — повністю (24h не перевіряється) |
| 31 | Baseline learn → bind з нового IP → `anomaly{new_ip}`; новий фільтр → `anomaly{new_filter}` | `TestStage6_ReconHoneytokenAnomaly` int (`learn_for=1s`, reason new_filter, new_ip observed=127.0.0.4); `TestEngine_Baseline` ids unit | повністю | — | немає |
| 32 | Lockdown on → bind поза `allow_cidrs` → `bind_blocked{lockdown}` без upstream; off → працює | `TestStage6_IPLockAndLockdown` int (Binds не змінився, reason lockdown, 127.0.0.2 ok, allow_accounts доходять, off → ok, ≥2 `lockdown` подій) | повністю | — | немає |
| 33 | Tarpit: attack-IP → відповідь ≥ `delay`, ≤ `max_conns` одночасно | `TestStage6_Tarpit` int (≥300ms, `tarpit` подія, 1 з 2 паралельних → unwilling) | повністю | — | немає |
| 34 | Кожна подія валідна за `events.schema.json` | `TestStage6_EventsValid` int (усі події демона); `schematest.Check/CheckEvents` у `TestStage7_*` (`served.events`), `TestStage9_StaleWhileDown/Replica`, listener fixture cleanup, vdir/ratelimit/cache/api/ids/record fixtures; `TestSchema_EveryKindValidates` schematest unit; `TestSamba_WebhookAndSSE` | частково | не валідуються події в `stage5/8/10/11/12/12b`, `daemon_test`; схема не має `additionalProperties:false` для `data` → зайві поля не ловляться (мутація 5) | `TestSamba_WebhookAndSSE` (усі події + webhook-батчі) |
| 35 | Webhook: батч 100/2с; HMAC; 500 → retry/backoff; переповнення → `events_dropped_total` + `drop_oldest` | `TestBus_SinkBatching` events unit (batch size/interval параметризовано, Dropped); `TestBus_Overflow` unit (drop_oldest зберігає найновіший; block); `TestWebhookSink_Cases` unit (HMAC verify, 5xx → 3 виклики, backoff 10/15ms, 4xx без retry); `TestLoad_DefaultsAndTypes` config unit (BatchSize=100, drop_oldest); `TestMetrics_Exposition` metrics unit (`aldap_events_dropped_total{sink="webhook"} 2`) | частково | немає in-memory end-to-end webhook (демон → HTTP приймач); default `batch_interval=2s` не assert-иться; зв'язок bus.Dropped → метрика не перевірено end-to-end | `TestSamba_WebhookAndSSE` (HMAC на кожному батчі, обидва bind_ok доставлені) |
| 36 | SSE: відключення на seq=N, `Last-Event-ID: N` → N+1… | `TestStage7_SSEResume` A/stage7_test.go int (seq locks[2],[3], next[0]>first[1]); `TestStream_LastEventID` api unit | повністю | — | `TestSamba_WebhookAndSSE` — повністю |
| 37 | Scopes: `events:read` на `POST /v1/locks` → 403; `admin` → 200 + `api_call` | `TestStage7_ScopesAndAudit` int (403, 201, api_call token_name/status/client_ip); `TestScopes_EveryRoute` api unit | повністю | — | немає |
| 38 | `PUT /v1/config` невалідний → 400, файл не змінено; валідний → бекап, reload, `config_reload{ok=true}` | `TestStage7_PutConfig` int (3 невалідні → 400 `invalid_config`, файл/бекапи незмінні, 0 reload; валідний → бекап 0600 = orig, файл оновлено, `config_reload ok=true`; rollback при start failure) | повністю | — | немає |
| 39 | Notify: `attack_start` → tg+virola+email по разу; повтор у cooldown — ні; digest раз на інтервал | `TestStage8_NotifyAttack` int (по 1 на кожен канал, digest tg+virola, Bearer/bot path, секрети не в логах); `TestScenario39_CooldownAndDigest` notify unit (cooldown count=1, digest по інтервалу на 3 канали, порожній digest не шлеться) | повністю | cooldown-повтор і email-digest — лише unit | немає |
| 40 | `aldapctl unlock` через IPC знімає lock; TCP без токена → 401 | `TestStage10_Aldapctl` A/stage10_test.go int (`unlock --yes` через `--socket` і `--token-file`); `TestStage7_IPCAndTCPWithoutToken` int (raw HTTP DELETE без токена → 401, через IPC → 204, `unlock{source=api}`); `TestCLI_*` aldapctl unit (fake 401) | частково | немає кейсу `aldapctl` по TCP **без токена** → 401 (перевірено лише raw HTTP і fake-сервер) | немає |
| 41 | `TestNoSecretsInOutput`: маркери `S3CR3T-*` → stdout/stderr/події/лог-файли/бандл = 0 | `TestNoSecretsInOutput_Daemon` A/daemon_test.go (5 маркерів у bind/filter/compare, `userpassword=***`); `_API`, `_Config`, `_Headers`×2, `_Notify`, `_Upstream`, `_Bundle` (aldapctl); `TestStage10_Aldapctl` (бандл); `TestStage7/8` (логи); cleanup `startSamba` | частково | немає перевірки **файлових** лог-синків (FileSink) на маркери; немає єдиного прогону «всіх сценаріїв» — покриття розподілене по пакетах | cleanup `startSamba` (6 секретів у виводі демона) |
| 42 | Fuzz 2 хв без panic: `ldapfilter.Parse`, `dn.Parse`, listener BER | `FuzzParseFilter`, `FuzzParseDN` ldapfilter/fuzz_test.go; `FuzzParseMessage` listener/fuzz_test.go; `make fuzz` (2m кожен), CI job `fuzz` | повністю | тривалість задається лише Makefile/CI, не тестом | n/a |
| 43 | Запит > `max_request_bytes` → з'єднання закрито, `rate_limited{oversize}` | `TestProtocol_Edges/oversize` listener unit (`MaxRequestBytes=512`, 2MiB SEQUENCE → protocolError, `rate_limited reason=oversize key=127.0.0.1`) | частково | **закриття з'єднання** після oversize явно не assert-иться (`closed()` викликається лише для indefinite-length) | немає |
| 44 | 40 з'єднань з IP при `max_conns_per_ip=32` → 33-тє відхилено | `TestLimits` listener unit (limit 2 → 3-тє закрито, `rate_limited{conn_limit_ip, limit=2}`, глобальний слот звільнено; global limit) | повністю | параметризовано (2 замість 32) — еквівалентно | немає |
| 45 | `aldap check`: `allow=["*"]` → помилка; inline-пароль → warn; `account.max_failures=5` → warn | `TestValidate_Rules` config unit (`profile_attrs_star` → error, `upstream_inline_warn`, `ratelimit_account_warn` max_failures=5 → warn); `TestRunCheck_NoSecretsInOutput` A/check_test.go unit (inline warning у виводі `aldap check`); `TestRunCheck_Cases` (формат ERROR) | частково | `*` і `max_failures=5` перевіряються лише через `config.Validate`, не через CLI `aldap check` | `TestSamba_CheckOnline` (`--online`, тільки exit 0 + імена серверів) |
| 46 | `ldapsearch -x -H ldaps:// -D … -b ou=users '(uid=*)' uid mail` → golden | `TestDaemon_Ldapsearch` A/daemon_test.go (skip без `ldapsearch`; substring `dn:`, `mail:`, `numEntries: 1`, paged 19, denied attr/term, root DSE, anonymous/wrong → Invalid credentials) | частково | немає golden-файлу (лише substring-перевірки); тест skip-ається без `ldapsearch`; у `testdata/` golden відсутній | немає |
| 47 | `ldapsearch -x -ZZ -H ldap://` StartTLS | `TestDaemon_Ldapsearch` (-ZZ → `dn: cn=bob.brown,…`) | повністю | skip без `ldapsearch` | немає |
| 48 | Python `ldap3` (Docker `python:3-slim`): bind UPN, paged 50, `memberOf` | `TestDaemon_Ldap3` A/stage5_test.go int (`testdata/ldap3_test.py`: python3+ldap3 або `docker run python:3-slim`; 20 entries, ≥4 pages, memberOf, namingContexts, paged control) | повністю | page size 5 (з 20 записів 50 не дало б пагінації); skip без python3/Docker | немає |
| 49 | Застосунок — ручний чекліст `docs/app-stack.md` | `docs/app-stack.md` існує; не автоматизується (за TESTING.md) | n/a | — | `TestSamba_AppDirectory` часткова автоматизація |

Підсумок: повністю 31; частково 16 (3,4,5,8,13,18,19,34,35,40,41,43,45,46 + 26/39 мають unit-only частини, але зараховані як повністю); немає 1 (15); n/a 1 (49).
Samba-покриття відповідає SPEC §13.2 (bases, computers, disabled, UPN/sAM/`DOMAIN\`/vDN bind, group member/memberOf, nested, paging, failover, lock після 3, negative cache, honeytoken, recon, webhook HMAC, SSE, proxy protocol, check --online). Не на Samba: 3,5,6(mask),9,10,11(відмови),13(locked/must_change),15–19,21–23,26–29,31–45.

### Sync-тести docs ↔ код — docs ↔ code sync-тести

### 2.1 Що перевіряє кожен тест

| Тест (файл) | code→docs | docs→code | Деталі / прогалини |
|---|---|---|---|
| `TestConfigDocsInSync` (config/config_test.go) | так | так | Порівнює **весь файл** `docs/config.md` байт-у-байт з `RenderDocs()` (таблиця Key/Type/Default/Description з reflect-обходу `Default()`, docgen.go): отже ключі, **типи, дефолти і doc-рядки** — обидва напрями. Плюс: кожен ключ має `doc`-тег, без дублікатів, 6 обов'язкових ключів присутні, у `secret` немає дефолту. `-update` перегенеровує. |
| `TestOpenAPIRoutes` (api/openapi_test.go) | так | так | Regex-парсер `paths:` (двопробільна розкладка, без YAML-залежності): порівнює множину `METHOD path scope` (x-scope або `security: []`→public, `ScopeMetrics`→`status:read`) з `Routes()`. **Не порівнює**: response codes, request/response schemas, параметри, `description`. `Route{Method,Path,Scope}` — більше нічого в коді немає. Перевірка дублікатів і `len≥19`. |
| `TestEventKinds_InSchema` (events/event_test.go) | частково | ні | Жорсткий список 14 з 30 констант проти `event.enum`; рівні. |
| `TestEventKindsInSync` (events/event_test.go) | так | так | `config.EventKinds` ↔ `event.enum` обидва напрями. Але `config.EventKinds` — окремий рукописний список, не константи `events.*`: нова константа без запису у `config.EventKinds` цим тестом не ловиться (ловиться `schematest.Check` лише якщо подія емітується у тесті, що валідує). |
| `TestSchema_EveryKindValidates`, `TestSchema_RejectsInvalid` (events/schematest) | — | — | Для кожного kind зі схеми будує мінімальну подію і валідує власним міні-валідатором `schematest.validate` (type/enum/const/required/format/if-then/additionalProperties/maxItems). 18 негативних кейсів. `enum≥25`. |
| `TestTemplateFuncsInSync` (notify/notify_test.go) | так | так | `funcs` map ↔ `config.NotifyTemplateFuncs` (slices.Equal) |
| `TestTemplateFuncsInSync` (profile/attrs_test.go) | так | так | `templateFuncs` ↔ `config.ProfileTemplateFuncs` (slices.Equal) |
| `TestSystemdUnitInSync` (A/service_test.go) | так | так | `systemdUnit` (шаблон у коді) == `deploy/aldap.service` з підстановкою ExecStart; 4 обов'язкові директиви. |
| `TestPodmanQuadlet` (A/service_test.go) | — | — | Лише `deploy/aldap.container`: hardening-ключі (`checkQuadletHardening`), `PublishPort` є, `HealthCmd` відсутній. Односторонній (файл сам по собі), не звіряє з кодом/Dockerfile/docs/podman.md. |
| `TestDHITagsPinned` (A/release_test.go) | — | — | `Dockerfile` ARG == `build.sh` default для `DHI_GOLANG_TAG`/`DHI_STATIC_TAG`; golang-тег == `go.mod toolchain`+`-debian13-dev`; теги не `latest`, містять цифру. Не перевіряє `.github/workflows` чи `docs/release.md`. |

### 2.2 events.schema.json vs SPEC §6

Схема: `additionalProperties:false` **лише на верхньому рівні** (1 входження); `data` = `{"type":"object"}` без обмежень, за винятком `if/then` для 11 kinds (bind_fail/bind_blocked — `reason` top-level; lock; attack_start/summary/end; search; op_denied; shadow_diff; stale_served; replica_synced; replica_sync_failed). Жоден `then.data` не має `additionalProperties:false`.

Розходження зі SPEC §6 (колонка `data`):

| event | SPEC §6 `data` | Схема | Статус |
|---|---|---|---|
| bind_ok | `{bind_kind, upstream_dn}` | без обмежень | немає |
| bind_fail | `{reason…, failures}` у data | `reason`/`failures` top-level (як у JSON-прикладі SPEC) + enum | SPEC внутрішньо суперечливий; схема = приклад |
| unlock | `{target, key, source: expiry\|api\|tui}` | без обмежень | немає |
| lock | `source: ratelimit\|ids\|api\|honeytoken` | + `tui` | схема ширша за SPEC |
| recon | `{signature, filter_norm, base, attrs}` | без обмежень | немає |
| anomaly | `{reason: new_ip…, observed, baseline}` | без обмежень; код кладе `reason` у top-level (тести `e.Reason=="new_ip"`), не в data | немає + розходження з SPEC |
| honeytoken | `{account, op}` | без обмежень | немає |
| session_summary | `{binds_ok,…,fingerprint}` | без обмежень | немає |
| rate_limited | `{target, key, rps}` | без обмежень; код використовує top-level `reason` + `data.limit/key/op` | немає |
| tarpit | `{ip, conns}` | без обмежень | немає |
| lockdown | `{state, source}` | без обмежень | немає |
| upstream_down/up | `{server, reason, consecutive}` | без обмежень | немає |
| stale_served/replica_* | `{age_s, entries}` | required age_s, entries ≥0 | ок |
| cert_expiring/renewed | `{subject, not_after, days_left}` | без обмежень | немає |
| config_reload | `{ok, errors[]}` | без обмежень | немає |
| insecure_config | `{what}` | без обмежень | немає |
| shadow_diff | `{added[], removed[]}` + кількості | required base/scope/filter_norm/added/removed/added_count/removed_count, maxItems 20 | схема суворіша — ок |
| startup/shutdown | `{version, profiles[]}` | без обмежень | немає |
| api_call | **відсутній у SPEC §6** | є в enum, без обмежень | SPEC розходиться зі схемою |
| search | як SPEC | required base/scope/filter_norm/results; усі поля типізовані | ок |
| op_denied | `{op, oid}` | required op, enum | ок |

Kinds, що **ніколи не емітуються/не спостерігаються у тестах**: **немає** — усі 30 констант зустрічаються як емітовані події хоча б в одному тесті (найслабше: `cert_expiring`/`cert_renewed` лише tlsutil unit; `shadow_diff` лише record; `anomaly` лише ids unit + stage6; `startup`/`shutdown` лише як literal у `daemon_test`). Але схемна валідація емітованих подій для `bind_ok, unlock, recon, anomaly, honeytoken, session_summary, rate_limited, tarpit, lockdown, upstream_*, cert_*, config_reload, insecure_config, startup, shutdown, api_call` перевіряє лише конверт — `data` будь-який.

### 2.3 Мутаційні перевірки (кожна відкочена `git checkout -- <file>`; `git status` порожній)

| # | Мутація | Запущений тест | Результат |
|---|---|---|---|
| 1 | `Audit14Bogus string \`toml:"audit14_bogus" doc:"x"\`` у `config.Server` (internal/config/config.go) | `go test ./internal/config -run TestConfigDocsInSync` | **caught** — `docs/config.md is stale` |
| 2 | `{Route{"GET","/v1/audit14bogus",ScopeStatusRead},…}` у `routeTable` (internal/api/api.go) | `go test ./internal/api -run TestOpenAPIRoutes` | **caught** — `route "GET /v1/audit14bogus status:read" is not in docs/openapi.yaml` |
| 3 | `x-scope: status:read` → `admin` для `GET /metrics` у docs/openapi.yaml | `go test -count=1 ./internal/api -run TestOpenAPIRoutes` | **caught** — обидва напрями: `"GET /metrics status:read" is not in docs` + `"GET /metrics admin" has no route` (єдиний тест, що читає openapi.yaml; cli_test згадує файл лише в коментарі) |
| 4 | Рядок `\| \`server.audit14_bogus\` \| string \| \| x \|` у docs/config.md | `go test -count=1 ./internal/config -run TestConfigDocsInSync` | **caught** — `docs/config.md is stale` |
| 5 | `op_denied` data += `"audit14": true` (internal/listener/conn.go:492) | `go test -count=1 -v ./internal/listener -run 'TestDenied_Operations$\|TestLDAPS$'`; `go test -count=1 -v -tags integration ./cmd/aldap -run TestStage6_EventsValid`; `go test ./internal/events/...` | **NOT caught** — усі PASS. Причина: у схемі `data` для op_denied (і всіх kinds) без `additionalProperties:false`. |
| 6 | `op_denied` data `"op"` → `"operation"` (прибрано required поле) | ті самі | **caught** — `TestDenied_Operations`, `TestLDAPS` (listener fixture cleanup `schematest.CheckEvents`: `$.data: missing required "op"`) і `TestStage6_EventsValid` FAIL |

### 2.4 Висновки Task 2
- `TestConfigDocsInSync`: двосторонній, включно з типами і дефолтами (повне порівняння рендера). Ловить і код→docs (мут. 1), і docs→код (мут. 4).
- `TestOpenAPIRoutes`: двосторонній за `method+path+scope` (мут. 2, 3); **не** звіряє response codes, схеми запитів/відповідей, параметри — їх дрейф не ловиться.
- `events.schema.json`: enum kinds синхронізовано двосторонньо (через `config.EventKinds`, не через константи `events.*`); `data`-контракти є лише для 11 з 30 kinds, без `additionalProperties:false` → зайві/перейменовані необов'язкові поля не ловляться (мут. 5); відсутність required-поля ловиться (мут. 6). SPEC §6 і схема розходяться по 17 kinds (див. 2.2) + `api_call` відсутній у SPEC.
- `TestTemplateFuncsInSync` ×2, `TestSystemdUnitInSync`: двосторонні. `TestPodmanQuadlet`, `TestDHITagsPinned`: односторонні перевірки артефактів (без звірки з docs).

## Stage 16 — `profile.<name>.sources` (SPEC 1.1)

Складено виконавцем етапу; незалежна перевірка місць застосування — `docs/AUDIT.md`, «Stage 16».

| Вимога | Код | Тести |
|---|---|---|
| Ключ `sources = [{ base, filter }]`, поєднання з `bases`, невідомі ключі — помилка, не з environment | `internal/config/config.go` (`ProfileSource`), `env.go` | `TestSources_Accepted`, `TestSources_UnknownKey`, `TestSources_NotFromEnvironment`, `TestConfigDocsInSync` |
| Валідація: DN, корінь, `base_dn`, повтори, вкладення з фільтром, ліміти фільтра, `shadow.bases`, `virtual_base`, попередження `require_membership` | `internal/config/validate.go` (`validateProfileSources`) | `TestSources_Rejected`, `TestSources_BaseOutsideBaseDN`, `TestSources_RequireMembershipWarning`, `TestProfileSource_Validate` |
| Ефективний фільтр в одному місці на AST; закрита відмова | `internal/profile/sources.go` (`Restrict`, `Outside`, `compileSources`) | `TestRestrict_Sources`, `TestRestrict_NoSource`, `TestRestrict_WithoutSources`, `TestOutside`, `TestCompile_Sources` |
| Пошук, читання за DN, scope base/one/sub, клієнтський фільтр не розширює | `internal/vdir/sources.go` (`scoped`), `directory.go` | `TestSources_Selection`, `TestSources_ClientCannotWiden`, `TestSources_Oracle`, `TestSources_NarrowOnly` |
| Bind за віртуальним DN, `require_membership` (UPN, `DOMAIN\user`, sAMAccountName) | `internal/vdir/bind.go` (`lookupUser`, `requireMembership`) | `TestSources_Bind`, `TestSamba_Sources` |
| Групи: `ad_groups`, `include`, generic walk, `members.bases` | `internal/vdir/groups.go` (`searchScoped`, `groupBaseMembers`) | `TestSources_Selection` (групи `ad`, `named`, `wide`, `pinpoint`), `TestSources_NarrowOnly`, `TestSamba_Sources` |
| Репліка й TTL-кеш; зміна `sources` скидає кеш | `internal/vdir/replica.go`, `cmd/aldap/cache.go` | `TestSources_Replica`, `TestSources_TTLCache`, `TestCacheFingerprint_Sources`, `TestSources_ReloadRefusedKeepsRunning` (integration) |
| Кожен запит під фільтрованим джерелом несе його фільтр | усі вище | `TestSources_EveryRequestFiltered` |
| Профілі без `sources`: запити байт-у-байт як до змін | — | `TestUpstreamRequestsGolden` (еталон записано на коді до змін) |
| Hot reload з поганими `sources` лишає робочу конфігурацію | `cmd/aldap/run.go` (`reload`) | `TestSources_ReloadRefusedKeepsRunning` (integration) |
| `check --online`, API, `aldapctl`, TUI: `base` і `filtered`, без тексту фільтра | `cmd/aldap/check.go`, `control.go`, `internal/api`, `cmd/aldapctl` | `TestProfileBases_Sources`, `TestSources_ProfilesViewHidesFilter`, `TestCLI_Golden/profiles`, `TestTUI_Navigation`, `TestOpenAPIRoutes` |

## Stage 25e — SPEC 2.0 §15–§24 (режим vault, вебконтейнери)

Складено субагентом зі свіжим контекстом за станом коду на коміті `269caef` (незакомічені зміни робочого дерева в `docs/THREAT_MODEL.md` і `docs/limitations.md` не враховано). Розділи §15–§19 перевірено на коміті `d35f436`; коміти `d35f436..269caef` змінили лише розгортання, лічильники входів вебу й документацію, тож у цих розділах повторно звірено тільки назви тестів. Після `269caef` рядки 16.1-1, 24.3-5 і 24.4-6 оновлено за комітами виправлень аудиту; регресійні тести знахідок E-1…E-42 перелічено в `docs/AUDIT.md`, «Stage 25e».

Метод: кожен розділ SPEC 2.0 §15–§24 розбито на вимоги, що перевіряються (ID — номер підрозділу й порядковий номер); для кожної знайдено код (файл, функція) і тести, тіло яких справді перевіряє вимогу. Усі 363 названих тестів звірено з функціями `Test*`/`Fuzz*` у файлах `*_test.go` — знайдено всі. Статуси: «виконано» — код є і тест його перевіряє; «частково · GAP» — код є, але тест не перевіряє вимогу або перевіряє лише її частину; «не виконано · GAP» — вимогу не виконано; «поза етапом» — вимога пізнішого етапу; «документація» — вимогу виконує названий документ. Рядки з позначкою GAP зібрано в «Прогалини».

### §15 Режими роботи і модулі

| ID | Вимога (коротко) | Код | Тест(и) | Статус |
|---|---|---|---|---|
| 15.1-1 | `server.mode`: `proxy` (дефолт), `vault` або `standalone`; невідоме значення — помилка | `internal/config/validate.go` (`(*Server).validate`), `defaults.go` | `TestValidate_StoreRules/mode_unknown`; `TestProxyModeNoStore` (дефолт `proxy`) | виконано |
| 15.1-2 | `proxy` без `[store]`: сховище не створюється й не відкривається, також після reload; додати `[store]` — лише перезапуском | `cmd/aldap/vault.go` (`openVault`, `openStore`), `run.go` (`reload`) | `TestProxyModeNoStore`, `TestStage23b_Panel_NoStore` | виконано |
| 15.1-3 | `vault` вимагає `[store]` | `internal/config/validate.go` (`validateStore`) | `TestValidate_StoreRules/vault_without_store` | виконано |
| 15.1-4 | `standalone`: власний каталог, вимагає `[store]` і `[directory.local]` | `internal/config/validate.go` (`validateStandalone`, `validateStore`), `cmd/aldap/vault.go` (`openDirectory`, `loadDirectory`), `internal/directory` | `TestValidate_StandaloneRules`, `TestValidate_StandaloneValid`, `TestStage26a_StandaloneDaemon` | частково (Stage 26a: каталог через API й `aldapctl dir`; профілі — Stage 26b) |
| 15.1-5 | `ALDAP_SERVER_MODE`; невідоме значення — помилка | `internal/config/env.go` (`applyEnv`) | `TestValidate_StoreEnv`, `TestValidate_StoreRules/mode_unknown` | виконано |
| 15.1-6 | `vault` вмикається лише явно: `[web]`, `[store]`, файли сховища режиму не змінюють | `defaults.go` (`Mode: "proxy"`); режим береться лише з `server.mode` | `TestValidate_WebAccepted` (з `[web]` лишається `proxy`), `TestStage21_CopyProxyMode` | виконано |
| 15.1-7 | `profile.<name>.auth`: `upstream` (дефолт) або `local`; `local` лише з `vault` і `cache.mode = "replica"` | `validate.go` (`validateProfileAuth`), `defaults.go` | `TestValidate_StoreRules/auth_*`, `TestValidate_StoreValid/vault_local` | виконано |
| 15.1-8 | Сумісність: конфігурація до 2.0 працює без змін; запити до upstream — golden без змін | — (еталон `internal/vdir/testdata/upstream_requests.golden` не змінювався після Stage 16) | `TestUpstreamRequestsGolden`, `TestProxyModeNoStore` | виконано |
| 15.2-1 | Проксі, віртуальний каталог, ліміти, IDS, події — у всіх складах | без змін ядра проксі | `TestProxyModeNoStore` (bind у `proxy`), `TestStage23b_PanelCalls_Proxy` (bind зі `[store]`), `TestOwnPassword_BindForms` | виконано |
| 15.2-2 | Панель з аварійним адміністратором — і в `proxy` без `[store]` (за наявності `[web]`) | `cmd/aldap/web.go` (`startWeb`), `internal/webapi/server.go` | `TestWeb_EmergencyLogin_NoStoreNoUpstream`, `TestStage23b_Panel_NoStore` | виконано |
| 15.2-3 | Адміністратори з каталогу й блокування ALDAP — лише зі `[store]` | `validate.go` (групи `[web.admin]` потребують `[store]`), `internal/webapi/panel.go` (`no_store`) | `TestValidate_DirectoryRules/admin_without_store`, `TestStage23b_Panel_NoStore`, `TestStage23b_DirectoryAdmins_Proxy` | виконано |
| 15.2-4 | Власні паролі, посилання, сторінка користувача, 2FA застосунків — лише у `vault` | `validate.go` (`validateProfileAuth`, роль `portal` лише у `vault`), `webapi/panel.go` (`not_vault`) | `TestStage23b_PanelCalls_Proxy`, `TestStage23c_Proxy`, `TestStage25a_Proxy`, `TestValidate_WebRules/portal_in_proxy` | виконано |
| 15.2-5 | `standalone` має все з `vault` і власний каталог; персональні дані за режимами (§27.1) | `cmd/aldap/own.go`, `cmd/aldap/vault.go` (`withStore`, `openVault`), `internal/web/core` (`OwnPasswords`) | `TestStage26b_OwnDirectoryCore` | частково: функції `vault` — виконано (26b); персональні дані — Stage 30 |
| 15.3-1 | Нові частини — окремі пакети з власними даними (розділи `blocks`, `admins`, `passwords`, `links`, `totp`, `settings`, `web_counters`, `privacy`, `notice_acks`, `privacy_log`, `data_requests`; `replica.db`) | `internal/{store,keyholder,dirstate,vault,totp,webapi,web}`; `internal/store/store.go` (`Bucket*`) | `TestMigrate_AddsBuckets`, `TestReplicaFile_CreatedAndSealed` | виконано |
| 15.3-2 | Ядро отримує частини через інтерфейси на стороні споживача | `internal/vdir/directory.go` (`Blocks`, `StoreState`), `vdir/local.go` (`OwnPasswords`), `webapi` (`Directory`, `Panel`, `Portal`, `CounterStore`), `api/store.go` (`Vault`) | — (архітектурна вимога; фейки в `internal/webapi/fakes_test.go`) | виконано |
| 15.3-3 | Вимкнена частина не відкриває портів, не реєструє маршрутів і фонових задач | `cmd/aldap/web.go` (`startWeb`: без `web.listen` немає listener), `vault.go` (`openVault` лише зі `[store]`) | `TestProxyModeNoStore`, `TestStage21_CopyProxyMode`, `TestStage23c_Proxy`, `TestStage25a_Proxy` | частково · GAP |
| 15.3-4 | Вебконтейнер (`cmd/aldap-web`, `internal/web/*`) не має доступу до сховища | `cmd/aldap-web/main.go` (лише `internal/web/*`, `internal/secret`) | `TestWebBinary_NoCorePackages` | виконано |
| 15.4-1 | `[store]` `dir`; `[store.key]` `half1_file`, `half2_file`; `[store.key.keyholder]` `url`, `id`, `key[_file]`, `fingerprint`, `timeout = "5s"` | `internal/config/config.go` (`Store`, `StoreKey`, `Keyholder`), `defaults.go` | `TestValidate_StoreRules`, `TestValidate_StoreValid`, `TestConfigDocsInSync` | частково · GAP |
| 15.4-2 | `[directory]`: `guard_percent = 20`, `guard_min_users = 20`, `respect_lockout = false` | `config.go` (`Directory`), `defaults.go` | `TestValidate_DirectoryValid` (дефолти 20/20/false), `TestValidate_DirectoryRules` | виконано |
| 15.4-3 | `[vault.hash]`, `[vault.policy]`, `[vault.link]`, `[vault.generator]` з дефолтами SPEC | `config.go` (`Vault*`), `defaults.go` | `TestValidate_VaultValid` (дефолти), `TestValidate_VaultRules` | виконано |
| 15.4-4 | `profile.<name>`: `auth`, `second_factor`, `totp_reuse_window`, `transition_until` | `config.go` (`Profile`), `validate.go` (`validateProfileSecondFactor`) | `TestValidate_VaultRules`, `TestValidate_VaultValid` (дефолти профілю) | виконано |
| 15.4-5 | `[web]` `listen`, `tls.*`; `[[web.client]]` `name`, `role`, `token[_file]`, `allow_cidrs` | `config.go` (`Web`, `WebClient`), `validate.go` (`validateWeb`) | `TestValidate_WebRules`, `TestValidate_WebAccepted` | виконано |
| 15.4-6 | `[web.admin]`: аварійний адміністратор, групи ролей, `session_idle = "15m"`, `session_max = "8h"`, `step_up_after = "10m"` | `config.go` (`WebAdmin`), `defaults.go` | `TestValidate_WebAccepted` (дефолти), `TestValidate_DirectoryRules`, `TestWebAdmin_Groups` | виконано |
| 15.4-7 | `[web.portal]`: `session_idle = "10m"`, `session_max = "1h"`, `org_name`, `support_contacts` | `config.go` (`WebPortal`), `defaults.go` | `TestValidate_VaultValid` (дефолти `[web.portal]`), `TestValidate_WebAccepted` | виконано |
| 15.4-8 | Нові чутливі ключі маскуються; вміст файлів половин ключа — секрет | `config.go` (`secret.Inline` для `key`, `token`, `emergency_*`) | `TestWeb_SecretsMasked`, `TestNoSecretsInOutput_Store`, `TestValidate_WebAccepted` (попередження inline) | виконано |
| 15.4-9 | `aldap-web`: власний TOML і `ALDAP_WEB_*` (`core_url`, `core_ca_file`, `token[_file]`, `listen`, `tls.*`, `trusted_proxies`, `allowed_hosts`, `base_url`); невідомі ключі — помилка | `internal/web/config.go` (`Config`, `Load`) | `TestLoad_File`, `TestLoad_EnvironmentOnly`, `TestLoad_Refused`, `TestWebConfigDocsInSync` | виконано |

### §16 Сховище і ключ

| ID | Вимога (коротко) | Код | Тест(и) | Статус |
|---|---|---|---|---|
| 16.1-1 | `store.dir` на локальному (не мережевому) диску; каталог 0700, файли 0600 | `internal/store/fs.go` (`checkDir`, `checkFileMode`, `networkFS`) | `TestOpen_Errors` (0644/0750 → `ErrPermissions`), `TestInit_Errors`, `TestReplicaFile_CreatedAndSealed`, `TestAudit25e_NetworkFS_Magics`, `TestAudit25e_NetworkFS_StatfsError` | виконано |
| 16.1-2 | Сховище монтується лише в контейнер ядра | `deploy/compose/proxy-admin.yml`, `vault.yml` | `TestComposeExamples_WebContainerHoldsNoCoreData` | виконано |
| 16.1-3 | `vault.db`, `replica.db` і в `standalone` `directory.db` у bbolt; один процес-власник; другий запуск — помилка старту; `directory.db` створюється й відкривається лише в `standalone`, чужий файл чи сховище іншого режиму — відмова | `internal/store/store.go` (`Open`, `openExclusive`, `ErrInUse`), `internal/store/directory.go` (`OpenDirectory`, `DirectoryExists`, `ErrOtherMode`, `ErrForeignDirectory`), `cmd/aldap/vault.go` (`openDirectory`) | `TestStore_SecondProcess`, `TestStore_FileHalvesAndBlocks`, `TestDirectory_NotOpenedByOpen`, `TestDirectory_Create`, `TestDirectory_Refusals`, `TestDirectory_OtherMode`, `TestNoDirectoryOutsideStandalone`, `TestStage26a_StandaloneOverAccountStore` | виконано |
| 16.1-4 | Кожне значення — AES-256-GCM під DEK з унікальним nonce; AAD = розділ ‖ ключ; перенесений запис не відкривається | `store.go` (`seal`, `unseal`, `recordAAD`), `directory.go` (`DirTx`) | `TestStore_MovedRecord`, `TestStore_AnotherStoreKey`, `TestReplicaFile_MovedRecordDoesNotOpen`, `TestDirectory_Sealed`, `TestDirectory_MovedRecordDoesNotOpen`, `TestRaw_NoValuesInFile` (сирі байти `directory.db` без ПІБ, пошти, логіна й назви групи) | виконано |
| 16.1-5 | Ключ запису акаунта — `objectGUID`; для `generic` — SHA-256 значення `id_attribute`, без нього — SHA-256 від DN у нижньому регістрі; зміна атрибута переносить записи (`store_keys_migrated`) | `internal/dirstate/blocks.go` (`AccountKey`, `IDKey`, `KeyScheme`), `cmd/aldap/keymove.go`, `internal/store/move.go` | `TestAccountKey`, `TestKeyScheme_Apply`, `TestMoveKeys_Cases`, `TestStage25f_IDAttributeMove`, `TestStage25f_IDAttributeLocal`, `TestValidate_IDAttribute` | виконано |
| 16.1-6 | Версія схеми; міграції лише додають; новіша схема старішим бінарником — помилка | `store.go` (`SchemaVersion`, `migrate`, `ErrNewerSchema`) | `TestOpen_Schema`, `TestMigrate_AddsBuckets`, `TestMigrate_AddsAdmins` | виконано |
| 16.1-7 | `aldapctl store backup --out`: копія всіх файлів (у `standalone` і `directory.db`) одного моменту без зупинки, тим самим ключем; без обох половин не відкривається; відновлення — заміна файлів | `internal/store/backup.go` (`Backup`, `beginAll`), `cmd/aldapctl/store.go` (`cmdStoreBackup`, `checkBackup`) | `TestBackup_UnderLoad`, `TestDirectory_Backup`, `TestDirectory_Rekey`, `TestStoreBackup`, `TestStoreBackup_Standalone`, `TestStage26a_StandaloneDaemon` | виконано |
| 16.1-8 | Пояснення: копія без обох половин марна; втрата половини — втрата сховища | `docs/vault.md` («Creating the store», «Backup and restore») | — | документація |
| 16.2-1 | KEK = HKDF-SHA256(half1 ‖ half2, salt = ідентифікатор сховища, info `aldap-kek-v1`); KEK розгортає DEK; контрольне значення відрізняє «не той ключ» від «пошкоджено» | `internal/store/key.go` (`kek`, `keyCheck`, `rewrap`, `open`) | `TestStore_WrongKeyVersusDamage`, `TestStore_ReadAfterRestart` | частково · GAP |
| 16.2-2 | Половина ≥ 32 випадкові байти (base64); `half1` — файл, `half2` — файл або Keyholder; обидва чи жоден — помилка | `store/key.go` (`ParseHalf`), `config/validate.go` (`validateStore`) | `TestParseHalf`, `TestInit_Errors`, `TestValidate_StoreRules/no_half2`, `TestValidate_StoreRules/both_half2` | виконано |
| 16.2-3 | `aldapctl store init --dir`: сховище й файли половин; наявне не перезаписує; виводить лише імена | `cmd/aldapctl/store.go` (`cmdStoreInit`), `store.Init` | `TestStoreInit_Rekey`, `TestInit_NoOverwrite` | виконано |
| 16.2-4 | Половини й DEK лише в пам'яті ядра; не потрапляють у логи, події, API, `bundle` | `cmd/aldap/vault.go` (`openVault`, `wipe`), `store.Close` | `TestNoSecretsInOutput_Store`, `TestNoSecretsInOutput_Bundle`, `TestAudit25e_SlotKey_WipedAfterUse` | виконано |
| 16.2-5 | `aldapctl store rekey`: DEK перегортається новим KEK, дані не перешифровуються | `store.go` (`Rekey`), `cmd/aldapctl/store.go` (`cmdStoreRekey`) | `TestRekey_KeepsData`, `TestStoreInit_Rekey`, `TestStoreRekey_KeyholderHalf` | виконано |
| 16.3-1 | Запит `POST <url>` з `{id, ts, nonce, sig}`; nonce — 16 байтів; `sig` = HMAC-SHA256 від `id\nts\nnonce\npath` | `internal/keyholder/keyholder.go` (`Sign`, `Fetch`) | `TestProtocolVectors`, `TestFetch_Release` | виконано |
| 16.3-2 | Відповідь `{ct, iv}`: ключ HKDF(key, nonce, `kh-resp-v1`), AES-256-GCM з aad `id\nts\nnonce` | `keyholder.go` (`Open`) | `TestProtocolVectors` (кожне пов'язане поле змінює результат) | виконано |
| 16.3-3 | Сертифікат звіряється за відбитком SHA-256 до запиту; сховище довіри ОС не використовується; розбіжність — відмова без запиту | `keyholder.go` (`connect`, `VerifyConnection`) | `TestFetch_WrongFingerprint`, `TestFetch_TLSFailure` | виконано |
| 16.3-4 | Розбіжність годинників понад 60 с сервер відхиляє; `aldap check --online` попереджає | `keyholder.go` (`MaxSkew`, `Probe`), `cmd/aldap/check.go` (`checkKeyholder`) | `TestFetch_ClockSkew` (лише `Probe`) | частково · GAP |
| 16.3-5 | Запит при старті й за `aldapctl store unlock`; повтор лише без відповіді, з наростаючою паузою; інша відповідь — без повторів, `store_locked{reason}` | `keyholder.go` (`Obtain`, `DefaultPolicy`), `cmd/aldap/vault.go` (`fetchAndUnlock`) | `TestFetch_Transport`, `TestFetch_Refused`, `TestObtain_PauseCapAndCancel`, `TestStore_KeyholderUnavailable`, `TestStore_KeyholderTransportRetry`, `TestAudit25e_Refusal_CutBodyIsFinal`, `TestAudit25e_UnlockCancelled_KeepsReason` | виконано |
| 16.3-6 | Поки половини немає: `auth = "local"` → bind `unavailable`; сторінка користувача — «недоступно»; профілі `upstream` і аварійний адміністратор працюють | `internal/vdir/local.go`, `internal/webapi/portal.go` (`store_locked`), `internal/web/portal/signin.go` | `TestStore_KeyholderUnavailable`, `TestLocal_Unavailable`, `TestPortal_SignIn`, `TestSignIn_CoreStates`, `TestCounters_Persist` | виконано |
| 16.3-7 | Отримана половина на диск не записується | `cmd/aldap/vault.go` (`fetchAndUnlock`) | `TestNoSecretsInOutput_Store` (немає ні в журналі, ні в копії файлів сховища) | виконано |

### §17 Копія каталогу, стан доступу, блокування

| ID | Вимога (коротко) | Код | Тест(и) | Статус |
|---|---|---|---|---|
| 17.1-1 | У `vault` копія профілю (`replica`) після кожної успішної синхронізації пишеться в `replica.db`; старт без upstream — копія з диска | `cmd/aldap/replicadisk.go` (`save`, `write`, `load`), `internal/dirstate/replica.go` (`SaveReplica`, `LoadReplica`) | `TestStage21_CopyFromDisk`, `TestReplicaRecord`, `TestReplica_Restore`, `TestOwnPassword_WithoutUpstream` | виконано |
| 17.1-2 | Вік копії — у `/v1/status`, панелі й метриці `aldap_replica_age_seconds{profile}` | `internal/api/handlers.go` (`handleStatus`), `internal/webapi/panel.go` (огляд), `internal/cache` | `TestStatus_Replicas`, `TestStage21_CopyFromDisk` (метрика), `TestStage23b_PanelCalls`, `TestOverview_States` | виконано |
| 17.1-3 | Копія зберігає службові поля (`objectGUID`, DN, `sAMAccountName`, UPN, `userAccountControl`, `accountExpires`); клієнтам — лише за правилами профілю | `internal/vdir/access.go` (`serviceFields`, `withServiceAttrs`), `dirstate/access.go` (`Account`) | `TestReplica_ServiceFieldsHidden`, `TestReplica_EncodeDecode` | виконано |
| 17.1-4 | Для `kind = "generic"` — відповідники службових полів (вимкнення, строк дії) з конфігурації upstream | `vdir/access.go` (`serviceFields`: лише `uid`, `mail`) | `TestLocal_GenericDirectory` | частково · GAP |
| 17.1-5 | Адміністративна вибірка (члени груп `[web.admin]` з вкладеними) синхронізується й зберігається у сховищі | `internal/dirstate/admins.go` (`Members`, `walk`, `SaveAdmins`), `cmd/aldap/admins.go` | `TestStage21_AdminSelection`, `TestAdmins_AD`, `TestAdmins_Generic`, `TestValidate_DirectoryRules/admin_without_store` | виконано |
| 17.2-1 | Доступ є, якщо акаунт у вибірці профілю, не вимкнений, строк не минув і немає блокування ALDAP | `internal/dirstate/access.go` (`Refusal`), `internal/vdir/access.go` (`accessCheck`) | `TestAccount_Refusal`, `TestLocal_AccessState`, `TestOwnPassword_AccessState` | виконано |
| 17.2-2 | Вимкнено (`ACCOUNTDISABLE`) → bind відхиляється (`reason=disabled`) після найближчої синхронізації | `dirstate/access.go` (`Disabled`) | `TestAccess_Disabled`, `TestOwnPassword_AccessState`, `TestSamba_AccessState` | виконано |
| 17.2-3 | Строк дії минув → `reason=expired`; між синхронізаціями — за годинником ALDAP | `dirstate/access.go` (`expiredAt`, `FileTime`) | `TestAccess_ExpiresBetweenSyncs`, `TestFileTime`, `TestSamba_AccessState` | виконано |
| 17.2-4 | Прибрано з вибірки профілю — як невідомий акаунт | `vdir/access.go` (`accessCheck`), `vdir/local.go` (`find`) | `TestAccess_OutsideCopy` | виконано |
| 17.2-5 | Тимчасове блокування каталогу не враховується (`respect_lockout = false`, дефолт) | `dirstate/access.go` (`Refusal`) | `TestAccess_Lockout`, `TestOwnPassword_AccessState`, `TestValidate_DirectoryValid` | виконано |
| 17.2-6 | Каталог недоступний — діє останній відомий стан, нікого не блокує | `vdir/access.go` (`accessActive`) | `TestLocal_UpstreamDown`, `TestOwnPassword_WithoutUpstream`, `TestAccess_OutsideCopy` (без копії) | виконано |
| 17.3-1 | Синхронізація, що прибирає чи вимикає понад `guard_percent` акаунтів при копії ≥ `guard_min_users`, утримується; копія лишається; `sync_held{profile, before, lost, percent}` | `internal/dirstate/guard.go` (`Compare`, `Holds`), `internal/cache/replica.go`, `cmd/aldap/replicadisk.go` (`guard`) | `TestGuard`, `TestReplica_Guard`, `TestStage21_Guard` | виконано |
| 17.3-2 | Роль `admin` у панелі чи `aldapctl sync review` бачить зміни, затверджує чи відхиляє; до рішення наступні синхронізації порівнюються з чинною копією | `cache/replica.go` (`HeldSnapshot`, `Decide`), `internal/api/sync.go`, `cmd/aldapctl`, `internal/web/admin/actions.go` | `TestReplica_Guard`, `TestReplica_HeldSupersededByGoodSync`, `TestHeld_Routes`, `TestContract_RealAPI` (`sync review`), `TestSync_Page`, `TestRoles_EveryAction` | виконано |
| 17.3-3 | Перша синхронізація (копії ще немає) запобіжником не обмежується | `dirstate/guard.go` (`Compare`) | `TestGuard`, `TestReplica_Guard`, `TestStage21_Guard` | виконано |
| 17.3-4 | Кінцеві дати: встановлення чи перенесення на раніше понад `guard_percent` акаунтів (за `guard_min_users`) — знімок застосовується, подія `sync_expiry_warning` (high, дефолтний канал); перенесення на пізніше не рахується | `dirstate/guard.go` (`CompareExpiry`, `Warns`), `cache/replica.go` (`expiryCheck`), `config/defaults.go` | `TestCompareExpiry_Cases`, `TestGuardWarns_Threshold`, `TestStage25f_Replica_ExpiryWarning`, `TestStage25f_ExpiryWarning`, `TestStage25f_DefaultChannel_SyncExpiryWarning` | виконано |
| 17.4-1 | Блокування ALDAP у сховищі: акаунт, причина (обов'язкова), хто, коли, необов'язковий строк | `internal/dirstate/blocks.go` (`Blocks.Set`, `Block`) | `TestBlocks_SetBlockedRemove`, `TestBlocks_SetValidation`, `TestBlocks_DamagedRecord` | виконано |
| 17.4-2 | Діє на всі профілі й сторінку користувача; сильніше за каталог; знімає лише `operator`/`admin` або настання строку | `dirstate/blocks.go` (`Blocked`, прибирання за строком), `internal/webapi/server.go` (`stillUser`) | `TestStore_FileHalvesAndBlocks`, `TestRoles_EveryAction`, `TestStage23c_UserPage` | виконано |
| 17.4-3 | Наслідок: bind → `invalidCredentials`, `bind_fail{reason=blocked_local}` | `internal/vdir/bind.go`, `vdir/local.go` | `TestBlocks_Bind`, `TestBlocks_LocalAuth`, `TestStore_KeyholderUnavailable` | виконано |
| 17.4-4 | Акаунт зникає з результатів пошуку і з `member` віртуальних груп | `internal/vdir/directory.go` (`Blocks`), `vdir/groups.go` | `TestBlocks_Search`, `TestBlocks_Replica`, `TestStore_FileHalvesAndBlocks` | виконано |
| 17.4-5 | Вебсесії заблокованого акаунта завершуються | `webapi/server.go` (`stillAdmin`, `stillUser`) | `TestPortal_Session`, `TestStage23b_DirectoryAdmins_Proxy`, `TestStage23c_UserPage` | виконано |
| 17.4-6 | Відкритий сеанс у застосунку ALDAP не завершує — описано | `docs/limitations.md` («An ALDAP block applies to the next bind») | — | документація |
| 17.4-7 | Працює в `proxy` і `vault` за наявності `[store]`; події `local_block_set`, `local_block_removed` | `dirstate/blocks.go`, `cmd/aldap/blocks.go` | `TestStage23b_PanelCalls_Proxy`, `TestBlocks_SetBlockedRemove` (події, `source`), `TestStore_FileHalvesAndBlocks` | виконано |
| 17.4-8 | Відмінність від Lock: Lock тимчасовий і в пам'яті, блокування ALDAP — рішення адміністратора у сховищі | `internal/ratelimit` (Lock), `internal/dirstate/blocks.go` | `TestStore_FileHalvesAndBlocks` (блокування переживає перезапуск) | виконано |

### §18 Власні паролі (`vault`)

| ID | Вимога (коротко) | Код | Тест(и) | Статус |
|---|---|---|---|---|
| 18.1-1 | Ідентифікатор нормалізується як у §4.3, акаунт шукається в копії каталогу; upstream не запитується | `internal/vdir/local.go` (`localBind`, `replicaData.find`) | `TestLocal_BindForms`, `TestLocal_ImplicitUPN`, `TestOwnPassword_BindForms`, `TestReplicaLookup_Names` | виконано |
| 18.1-2 | Перед перевіркою діють ліміти, negative cache, lockdown, honeytoken і стан доступу | `internal/vdir/bind.go` (`Bind`: `Guard.PreBind`, honeytoken до `localBind`) | `TestLocal_OneBudgetAcrossForms`, `TestLocal_AccessState`, `TestAudit25e_TransitionBurst_KeepsAccountLimit` | частково · GAP |
| 18.1-3 | Пароль звіряється з argon2id-хешем за сталий час; для невідомого акаунта — хеш-заглушка з тими самими параметрами | `internal/vault/hash.go` (`verify`, `dummy`), `vdir/local.go` (`localRefuse`) | `TestLocal_RefusalsCostOneHash`, `TestDummy_CostsLikeVerify`, `TestHasher_HashVerify`, `TestAudit25e_ReplicaLookup_CostIndependentOfSize` | виконано |
| 18.1-4 | `second_factor = "totp"` — перевірка за §19.3 | `vdir/local.go` (`localPassword`) | `TestLocal_TOTP`, `TestOwnPassword_TOTP` | виконано |
| 18.1-5 | Акаунт без власного пароля поза перехідним періодом — `invalidCredentials`, `bind_fail{reason=no_local_password}` | `vdir/local.go` (`localPassword`) | `TestLocal_Transition`, `TestStore_KeyholderUnavailable` (подія) | виконано |
| 18.1-6 | Одночасних обчислень хеша не більше `max_parallel`; решта — у черзі з обмеженням часу | `vault/hash.go` (`acquire`, `take`, `webShare`) | `TestHasher_Queue`, `TestAudit25e_WebShareOfHashing`, `TestAudit25e_WebShareOfOneSlot`, `TestAudit25e_TransitionBind_CountedWhenHashBusy` | виконано |
| 18.1-7 | Password Modify і будь-яка зміна пароля через LDAP — `unwillingToPerform`, `op_denied` | `internal/listener/conn.go` (`deny`) | `TestOwnPassword_PasswordModifyRefused`, `TestDenied_Operations` | виконано |
| 18.1-8 | Client bind не змінюється | `vdir/bind.go` (`IsClientBindDN` до `localBind`) | `TestOwnPassword_BindForms` (client bind у профілі `local`) | виконано |
| 18.2-1 | `transition_until` (RFC 3339) з конфігурації, далі змінює адміністратор у панелі; порожнє — періоду немає | `config/validate.go` (`validateProfileSecondFactor`), `vault/settings.go` (`SetTransition`, `ResetTransition`), `webapi/panel.go` (`handleTransitionReset`) | `TestValidate_VaultRules/transition_format`, `TestTransition_Settings`, `TestTransition_Form`, `TestStage23b_SettingsSurviveRestart` | виконано |
| 18.2-2 | До дати акаунт без пароля перевіряється в upstream (`bind_ok`, `via = directory`); з паролем — лише власним; після дати — лише власні | `vdir/local.go` (`inTransition`, `transitionBind`) | `TestLocal_Transition`, `TestDirectoryPasswordNeverStored` | виконано |
| 18.2-3 | У перехідний період вхід на сторінку паролем каталогу веде до встановлення власного; подія `self_enrolled` | `internal/webapi/portal.go`, `internal/web/portal/password.go` | `TestNewPassword_Transition`, `TestPortal_SetPassword`, `TestStage23c_UserPage` (`self_enrolled`) | виконано |
| 18.2-4 | Пароль каталогу ніде не зберігається | `vdir/local.go` (`transitionBind`) | `TestDirectoryPasswordNeverStored`, `TestStage23c_UserPage` | виконано |
| 18.2-5 | Панель показує для профілю дату й кількість акаунтів без власного пароля | `webapi/panel.go` (застосунки, огляд), `internal/web/admin/pages.go` | `TestApps_States`, `TestOverview_States`, `TestStage23b_SettingsSurviveRestart` | виконано |
| 18.2-6 | Upstream недоступний: без власного пароля увійти не можна, з власним — можна | `vdir/local.go` (`transitionBind`) | `TestLocal_UpstreamDown`, `TestOwnPassword_WithoutUpstream` | виконано |
| 18.3-1 | argon2id з `[vault.hash]` (64MiB/3/1); валідатор не приймає менше 19MiB/2/1; сіль 16 байтів; PHC | `vault/hash.go` (`hash`, `encodePHC`, `decodePHC`), `config/validate.go` | `TestHasher_HashVerify`, `TestDecodePHC_Refusals`, `TestValidate_VaultRules/memory_low`, `TestValidate_VaultValid`, `TestVaultSettings_AgreeWithVault` | виконано |
| 18.3-2 | Після успішного входу хеш зі старішими параметрами перераховується | `vault/passwords.go` (`rehash`) | `TestPassword_Rehash` | виконано |
| 18.3-3 | Історія останніх `history` хешів (дефолт 5); новий пароль не збігається з жодним | `vault/passwords.go` (`SetPassword`), `vault/policy.go` | `TestSetPassword_Policy` (`RuleHistory`), `TestValidate_VaultValid` (дефолт) | виконано |
| 18.3-4 | API ядра не має виклику, що повертає хеш | `internal/api/users.go`, `internal/webapi` | `TestNoSecretsInOutput_OwnPasswords`, `TestPortal_Answers`, `TestLinkCode_OnlyInCreation` | виконано |
| 18.4-1 | Політика з `[vault.policy]`, далі — з панелі у сховищі (пріоритет сховища); панель показує відмінність від конфігурації і дає скинути | `vault/settings.go` (`SetPolicyOverride`, `ResetPolicy`), `internal/web/admin/settings.go` | `TestPolicy_StoreOverride`, `TestPolicyOverride`, `TestSettings_Form`, `TestStage23b_SettingsSurviveRestart` | частково · GAP |
| 18.4-2 | `min_length` 15 (8–128; менше 15 — попередження в панелі й `aldap check`), `max_length` 128 | `vault/policy.go` (`Validate`), `config/validate.go` | `TestValidate_VaultRules/min_length_7`, `TestValidate_VaultValid/vault_short_min_length`, `TestSettings_States`, `TestSettings_Refused` | виконано |
| 18.4-3 | `require_upper/lower/digit/symbol` (символ — 32 знаки пунктуації ASCII; сторінка показує перелік), `ascii_only`, `deny_username` | `vault/policy.go` (`Check`, `classes`, `containsName`) | `TestPolicy_Rules`, `TestNewPage_Rules` (перелік символів) | виконано |
| 18.4-4 | `breached_file` або `breached_check = "off"`: у `vault` одне обов'язкове; `off` — попередження в панелі; файл — пароль або SHA-1 у рядку | `vault/policy.go` (`LoadBreached`, `Contains`), `config/validate.go` | `TestBreached`, `TestValidate_VaultRules/breached_required`, `TestValidate_VaultBreachedFile`, `TestSettings_States` | виконано |
| 18.4-5 | Примусової зміни за строком немає; політику перевіряє ядро, браузер лише підказує | `vault/policy.go` (`Check`), `internal/web/ui/static/aldap.js` | `TestSetPassword_Policy`, `TestLink_PolicyRefusal`, `TestStage25b_LiveRulesAgreeWithCore` | виконано |
| 18.5-1 | Посилання створюють `operator`, `admin`; для акаунта з роллю в панелі — лише `admin` (API-токен — `403`); чинний пароль діє, доки не встановлено новий | `vault/links.go` (`CreateLink`), `webapi/panel.go`, `api/users.go`, `cmd/aldap/users.go` | `TestRoles_EveryAction`, `TestUsers_LinkAndTOTPReset`, `TestUserCommands_LinkAndReset`, `TestLink_OneUse`, `TestStage25f_LinkForPanelRole`, `TestStage25f_LinkForPanelRole_Forbidden`, `TestStage25f_LinkButton_PanelRole` | виконано |
| 18.5-2 | Код — 60 випадкових бітів, `XXXX-XXXX-XXXX` (Crockford Base32, регістр і дефіси не враховуються); у сховищі лише HMAC-SHA256 ключем сховища; показ один раз | `vault/links.go` (`newCode`, `FormatCode`, `ParseCode`, `linkMAC`), `store.MAC` | `TestCode_FormatParse`, `FuzzParseCode`, `TestLink_BoundToStore`, `TestStore_MAC`, `TestLinkCode_OnlyInCreation`, `TestLink_ShownOnce` | виконано |
| 18.5-3 | Вигляд `<base_url>/set#<код>`; скрипт переносить код у поле й прибирає з адреси (`history.replaceState`); без скриптів — вручну | `cmd/aldap/users.go` (`portalLinkURL`: `/set-password#`), `internal/web/ui/static/aldap.js` | `TestScript_LinkCode`, `TestStage25c_LinkAddress`, `TestPortalLinkURL`, `TestStage25a_LinkToAppSignIn` | частково · GAP |
| 18.5-4 | Строк `vault.link.ttl` (30m, 5m–72h); одноразове; нове скасовує попереднє; після `max_attempts` (5) хибних кодів — скасовується | `vault/links.go` (`RedeemLink`, `revoke`, `SweepLinks`) | `TestLink_Lifetime`, `TestLink_OneUse`, `TestLink_Replace`, `TestLink_Attempts`, `TestLinkTTL_Settings`, `TestValidate_VaultRules/ttl_short` | виконано |
| 18.5-5 | Ім'я вводить людина; відповідь на хибну пару «ім'я, код» однакова для всіх причин | `vault/links.go` (`verifyLink`), `webapi/portal.go`, `web/portal/password.go` | `TestLink_RefusalsLookTheSame`, `TestPortal_Link`, `TestStage25a_SameAnswers` | виконано |
| 18.5-6 | Той самий механізм для 2FA адміністратора; призначення в посиланні; чуже призначення не діє | `vault/links.go` (`validPurpose`), `webapi/directory.go` (`enroll`) | `TestLink_Purpose`, `TestEnroll` | виконано |
| 18.5-7 | Події `password_link_created`, `password_link_used`, `password_link_revoked` | `vault/links.go` (`linkEvent`) | `TestLink_OneUse`, `TestLink_Lifetime`, `TestLink_Replace`, `TestSchema_EveryKindValidates` | виконано |
| 18.6-1 | Зміна пароля на сторінці: чинний пароль (і код 2FA) та новий; після встановлення чи зміни вебсесії завершуються; `password_set`, `password_changed` без пароля й хеша | `webapi/portal.go`, `internal/web/portal/password.go`, `vault/passwords.go` | `TestChange_Flow`, `TestChange_WithApp`, `TestPortal_ChangePassword`, `TestNewPassword_Sessions`, `TestNoSecretsInOutput_OwnPasswords` | виконано |
| 18.6-2 | Генератор лише в браузері (`crypto.getRandomValues`, відбір без зміщення); на сервер — лише з формою; вид і розміри — `[vault.generator]` або панель | `internal/web/ui/static/aldap.js` (`below`, `pick`), `vault/page.go` | `TestScript_Generator`, `TestStage23c_PageSettings`, `TestPage_Settings` | частково · GAP |
| 18.6-3 | `words`: 3–8 слів (дефолт 4) зі списку 7 776 слів (3–9 літер), велика перша літера, роздільник `- . _ + =`, дві цифри | `aldap.js`, `internal/web/portal/words.txt` | `TestWordList_Properties`, `TestScript_Generator`, `TestScript_GeneratedMatchesMockups` | виконано |
| 18.6-4 | `chars`: `length` (дефолт 20, ≥ `min_length`) без `l I O 0 1`, з кожним обов'язковим класом | `aldap.js` (`chars`) | `TestScript_Generator`, `TestScript_GeneratorBounds` | виконано |
| 18.6-5 | Згенерований пароль завжди проходить чинну політику; тест перебирає комбінації | `aldap.js`, `vault/policy.go` | `TestStage25b_GeneratorMeetsPolicy` (224 політики), `TestStage25b_GeneratedPasswordSignsIn` | виконано |

### §19 Код 2FA (TOTP)

| ID | Вимога (коротко) | Код | Тест(и) | Статус |
|---|---|---|---|---|
| 19.1-1 | RFC 6238: SHA-1, 6 цифр, крок 30 с, поточний крок ±1 | `internal/totp/totp.go` (`Code`, `Verify`) | `TestCode_RFC6238`, `TestVerify_Window`, `TestStep_Boundaries`, `TestVerify_NearEpoch` | виконано |
| 19.1-2 | Секрет — 160 бітів, у сховищі зашифрований | `totp.go` (`NewSecret`), `internal/vault/totp.go` (`EnrollTOTP`, `putTOTP`) | `TestNewSecret`, `TestTOTP_Enroll`, `TestNoSecretsInOutput_OwnPasswords` | виконано |
| 19.1-3 | Використаний крок для того самого акаунта вдруге не приймається (крім §19.3) | `vault/totp.go` (`CheckTOTP`) | `TestTOTP_StepUsedOnce`, `TestVerify_Refusals` | виконано |
| 19.1-4 | Хибні коди рахують ті самі лічильники, що й хибні паролі | `internal/webapi/counters.go`, `internal/vdir/bind.go` (`PostBind`) | `TestPortal_TwoSteps`, `TestAudit25e_CodeBurst_KeepsAccountLimit` | виконано |
| 19.2-1 | Код 2FA обов'язковий для кожного входу в панель; налаштування, що це вимикає, немає | `internal/webapi/admin.go` (`handleAdminLogin`), `webapi/directory.go` (`signInDirectory`) | `TestEmergencyLogin`, `TestDirectoryLogin`, `TestSignIn_RefusalsLookTheSame` | виконано |
| 19.2-2 | Аварійний адміністратор із файлів секретів `[web.admin]`; працює без `[store]` і без upstream | `webapi/admin.go` (`handleAdminLogin`), `cmd/aldap/web.go` (`startWeb`) | `TestEmergencyLogin`, `TestWeb_EmergencyLogin_NoStoreNoUpstream`, `TestCounters_Persist` | виконано |
| 19.2-3 | `aldapctl admin init --dir` створює файли (не перезаписує, виводить лише імена); `admin totp-show` — лише через IPC-сокет і з попередженням | `cmd/aldapctl/admin.go`, `internal/api/admin.go` | `TestAdminInit`, `TestAdminInit_Refusals`, `TestAdminInit_TOTPShow_Login`, `TestAdminTOTP_IPCOnly`, `TestAdminTOTPShow_NotConfigured` | виконано |
| 19.2-4 | Адміністратор із каталогу: роль за групами `admin/operator/viewer_group` (з вкладеними, найвища); пароль у `proxy` — каталогу, у `vault` — власний | `internal/dirstate/admins.go`, `webapi/directory.go` (`signInDirectory`) | `TestStage21_AdminSelection`, `TestWebAdmin_Groups`, `TestStage23b_DirectoryAdmins_Proxy`, `TestStage23b_DirectoryAdmins_Vault`, `TestDirectoryLogin` | виконано |
| 19.2-5 | Членства недостатньо: перший вхід — лише після підключення 2FA за посиланням від адміністратора ролі `admin` | `webapi/directory.go` (`enroll`, `handleEnrollStart`, `handleEnrollConfirm`) | `TestStage23b_DirectoryAdmins_Proxy`, `TestEnroll`, `TestConnect_Flow`, `TestRoles_EveryAction` | виконано |
| 19.3-1 | Пароль у bind = власний пароль + 6 цифр; без підключеного 2FA — `invalidCredentials`, `bind_fail{reason=totp_not_enrolled}` | `internal/vdir/local.go` (`localPassword`), `totp.SplitPassword` | `TestLocal_TOTP`, `TestOwnPassword_TOTP`, `TestSplitPassword`, `FuzzSplitPassword` | виконано |
| 19.3-2 | `totp_reuse_window` (дефолт `0s`): той самий рядок з тієї самої адреси приймається повторно у вікні; у пам'яті лише HMAC рядка | `vault/totp.go` (`CheckTOTPReuse`, `reuseCache`) | `TestTOTP_ReuseWindow`, `TestReuseCache_Bounded`, `TestLocal_TOTP` | виконано |
| 19.3-3 | Дефолт `second_factor = "none"` | `internal/config/defaults.go` | `TestValidate_VaultValid` (дефолти профілю) | виконано |
| 19.4-1 | Підключення 2FA користувачем після входу: QR і текст, посилання `otpauth://`, підтвердження паролем і чинним кодом | `internal/web/portal/app.go`, `internal/web/ui/qr.go`, `totp.KeyURI` | `TestApp_Start`, `TestApp_Confirm`, `TestApp_Refusals`, `TestQR_Image`, `TestKeyURI`, `TestPortal_TOTP`, `TestStage25c_AppCodeAndPassword` | виконано |
| 19.4-2 | Якщо 2FA підключено, вхід на сторінку вимагає код | `web/portal/signin.go` (`/sign-in/code`), `webapi/portal.go` | `TestCode_Flow`, `TestPortal_TwoSteps`, `TestStage25c_AppCodeAndPassword` | виконано |
| 19.4-3 | Скидає `operator` або `admin`; події `totp_enrolled`, `totp_reset` | `vault/totp.go` (`ResetTOTP`), `webapi/panel.go` (`handleUserTOTPReset`), `api/users.go` | `TestTOTP_Enroll` (обидві події), `TestRoles_EveryAction`, `TestUsers_LinkAndTOTPReset`, `TestUserCommands_LinkAndReset` | виконано |

### §20 Вебконтейнери: спільні вимоги

| ID | Вимога (коротко) | Код | Тест(и) | Статус |
|---|---|---|---|---|
| 20.1-1 | Бінарник і образ `aldap-web`; підкоманди `admin`, `portal`; без підкоманди — помилка; один процес — одна роль | `cmd/aldap-web/main.go`, `Dockerfile` (ціль вебконтейнера) | `TestRun_Commands`, `TestAdmin_ServesAndStops`, `TestPortal_ServesAndStops` | виконано |
| 20.1-2 | Вебконтейнер без файлів сховища, ключів і секретів каталогу; єдиний секрет — токен API ядра | `cmd/aldap-web`, `internal/web/core/client.go`, `deploy/compose/*.yml` | `TestWebBinary_NoCorePackages`, `TestAdmin_TokenOnlyToCore`, `TestComposeExamples_WebContainerHoldsNoCoreData` | виконано |
| 20.1-3 | Панель — для внутрішньої мережі; сторінка користувача може бути в інтернеті | `docs/web.md`, `deploy/compose/proxy-admin.yml`, `vault.yml` | `TestComposeExample_ProxyAdmin` (панель за замовчуванням на `127.0.0.1`) | документація (`docs/web.md`) |
| 20.2-1 | Окремий listener `[web] listen`, лише TLS (вбудований CA або зовнішній сертифікат) | `cmd/aldap/web.go` (`startWeb`), `internal/webapi/server.go` | `TestServe_TLSOnly`, `TestWeb_PlainHTTPRefused` | виконано |
| 20.2-2 | `aldap-web` довіряє лише вказаному CA | `internal/web/core/client.go` (`RootCAs`, TLS 1.3) | `TestNew_Options`, `TestClient_TokenStaysWithTheCore` | виконано |
| 20.2-3 | `[[web.client]]`: `name`, `role`, `token[_file]` ≥ 32 байти, `allow_cidrs` | `internal/config/validate.go` (`WebMinTokenBytes`) | `TestValidate_WebRules`, `TestValidate_WebAccepted` | виконано |
| 20.2-4 | Токен `portal` не відкриває викликів панелі і навпаки; адреса поза `allow_cidrs` — відмова | `internal/webapi/server.go`, `clients.go` | `TestClientAuth_EveryRoute`, `TestStage23c_TokenRoles` | виконано |
| 20.2-5 | Шляхи `/v1/web/admin/*`, `/v1/web/portal/*` описано в `docs/openapi.yaml` | `internal/webapi` (`Routes`), `docs/openapi.yaml` | `TestOpenAPIRoutes`, `TestRouteTable` | виконано |
| 20.2-6 | Адресу й User-Agent браузера передає вебконтейнер; ядро бере їх лише від автентифікованого клієнта | `internal/webapi/server.go` (`HeaderClientAddr`, `HeaderClientAgent`) | `TestRequestShape`, `TestClientAuth_EveryRoute`, `TestHandler_ClientAddress` | виконано |
| 20.2-7 | Сесії в ядрі (у пам'яті): 256 випадкових бітів, строк бездіяльності й повний строк з `[web.admin]`/`[web.portal]` | `internal/webapi/session.go` (`sessions`) | `TestSession_Identifier`, `TestSession_Lifetime`, `TestSession_Bounds`, `TestPortal_Session` | виконано |
| 20.2-8 | CSRF-токен видається із сесією й перевіряється на кожному виклику, що змінює стан | `internal/webapi/server.go`, `session.go` | `TestCSRF`, `TestActions_RequireSessionAndToken` | виконано |
| 20.2-9 | Лічильники невдалих входів вебу — у сховищі, окремо від LDAP; невдалий вхід на сторінку не блокує застосунки | `internal/webapi/counters.go` | `TestCounters_Persist`, `TestWeb_CountersSurviveRestart`, `TestAudit25e_StoredCounters_NoPlainNames` | виконано |
| 20.2-10 | Обмеження за акаунтом і за адресою; відповідь не розкриває, яке спрацювало | `internal/webapi/counters.go`, `admin.go`, `portal.go` | `TestLoginLimits`, `TestPortal_Limits`, `TestSignIn_RefusalsLookTheSame` | виконано |
| 20.2-11 | Чутливі дії — свіжий код 2FA після `step_up_after` (дефолт `10m`) | `internal/webapi/server.go`, `panel.go`; `internal/config/defaults.go` | `TestRolesAndStepUp`, `TestDirectoryStepUp`, `TestStepUp_EveryAction`, `TestValidate_WebAccepted` (дефолт) | виконано |
| 20.3-1 | Лише HTTPS: власний TLS або зворотний проксі | `internal/web/config.go`, `middleware.go` | `TestHandler_WithoutOwnTLS`, `TestValidate_Cases` | виконано |
| 20.3-2 | `trusted_proxies` — єдине джерело довіри до заголовків з адресою клієнта | `internal/web/middleware.go` (`ClientAddr`) | `TestHandler_ClientAddress` | виконано |
| 20.3-3 | PROXY protocol | `internal/web/proxyproto.go` | `TestServe_ProxyProtocol`, `TestServe_ProxyProtocolUntrustedPeer`, `TestAudit25e_ProxyProtocol_SilentPeerDoesNotHoldAccept` | виконано |
| 20.3-4 | `allowed_hosts` обов'язковий; інший `Host` — 400 | `internal/web/config.go`, `middleware.go` | `TestValidate_Cases`, `TestHandler_Host` | виконано |
| 20.3-5 | Заголовки: HSTS, CSP (точний рядок), `Referrer-Policy`, `nosniff`, COOP, `Cache-Control: no-store` | `internal/web/middleware.go` (`SecurityHeaders`) | `TestHandler_HeadersOnEveryAnswer`, `TestEveryAnswer_HeadersAndCookies` (панель і сторінка) | виконано |
| 20.3-6 | Cookie сесії: `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict` | `internal/web/cookies.go` | `TestCookies_Attributes`, `TestCookies_SessionAndTokens`, `TestEveryAnswer_HeadersAndCookies` | виконано |
| 20.3-7 | Нічого чутливого в `localStorage` і `sessionStorage` | `internal/web/ui/static/aldap.js` (не використовує) | — | частково · GAP |
| 20.3-8 | Форми — `POST` з CSRF-токеном і перевіркою `Origin` | `internal/web/middleware.go`, `cookies.go` (`CheckFormToken`) | `TestHandler_FormOrigin`, `TestActions_RequireSessionAndToken`, `TestSignIn_FormToken` | виконано |
| 20.3-9 | Немає вбудованих (inline) скриптів і стилів | шаблони `internal/web/*/templates`, `scripts/check-web-compat.sh` | `TestCheckNoInline_Cases`, `webtest.CheckNoInline` у тестах сторінок, `make web-compat` (CI) | виконано |
| 20.3-10 | Основні дії працюють без скриптів | форми `internal/web/admin`, `internal/web/portal` | `TestLink_Flow`, `TestChange_Flow`, `TestActions_Done` (HTTP-форми без скрипта) | виконано |
| 20.3-11 | Один файл скрипта лише покращує: код із посилання, генератор, показ пароля, жива перевірка, копіювання | `internal/web/ui/static/aldap.js` | `TestScript_LinkCode`, `TestScript_Generator`, `TestScript_Eye`, `TestScript_LiveRules`, `TestLink_ShownOnce` (кнопка копіювання) | виконано |
| 20.3-12 | `html/template`, ресурси через `embed`, без сторонніх ресурсів і CDN | `internal/web/ui/catalog.go` (`//go:embed`), `scripts/check-web-compat.sh` | `TestAssets_Served`, `TestRenderer_Assets`, `make web-compat` | виконано |
| 20.3-13 | Обмеження розміру тіла запиту (і заголовків) | `internal/web/middleware.go` (`http.MaxBytesReader`), `server.go` (`MaxHeaderBytes`) | `TestHandler_BodyLimit`, `TestServe_HeaderLimit` | виконано |
| 20.3-14 | Тайм-аути читання й запису | `internal/web/server.go` (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`) | — | частково · GAP |
| 20.3-15 | Ліміт з'єднань | `internal/web/server.go` (`limitListener`, `peerKey`) | `TestListen_ConnectionLimit`, `TestAudit25e_ConnectionLimit_PerPeer`, `TestAudit25e_ConnectionLimit_OnePeerCannotTakeAll` | виконано |
| 20.4-1 | Каталоги `en` і `uk` у файлах; жодного видимого рядка в коді й шаблонах | `internal/web/ui/locales/*.toml` | `TestTemplates_NoVisibleStrings`, `TestCatalogs_Ukrainian` | виконано |
| 20.4-2 | Тест: однаковий набір ключів у каталогах і жодного невикористаного | `internal/web/ui/catalog.go` (`LoadBundle`) | `TestCatalogs_Complete`, `TestCatalogs_KeysInUse` | виконано |
| 20.4-3 | Нова мова — новий файл каталогу | `internal/web/ui/catalog.go` (`Langs`) | — | частково · GAP |
| 20.4-4 | Вибір мови: cookie → `Accept-Language` (`uk`, `ru` → `uk`; інакше `en`); перемикач у меню | `internal/web/ui/lang.go` (`PickLang`) | `TestPickLang_Cases`, `TestPreferences`, `TestPrefs` | виконано |
| 20.4-5 | Тексти з макетів `docs/ui/mockups/` обома мовами | каталоги, шаблони | `TestPages_MatchMockups`, `TestSignIn_MatchesMockups`, `TestOverview_MatchesMockup`, `TestUsers_MatchesMockup`, `TestUser_MatchesMockup`, `TestUserActions_MatchMockup` | виконано |
| 20.4-6 | Терміни глосарію; слово «код» без уточнення не вживається | `internal/web/ui/locales/uk.toml` | лише збіг із макетами (20.4-5) | частково · GAP |
| 20.4-7 | Сторінка користувача не називає систем і продуктів; назва організації й контакти — з налаштувань | ключі `portal.*` у каталогах | `TestEveryAnswer_HeadersAndCookies` (лише «ALDAP»), `TestAccount_Page`, `TestPages_MatchMockups` | частково · GAP |
| 20.4-8 | Повідомлення про помилку: що сталося і що робити; без кодів і внутрішніх назв | `internal/web/admin`, `internal/web/portal` (сторінки помилок) | `TestError_Mapping`, `TestSignIn_CoreStates`, `TestPages_CoreFailures` | виконано |
| 20.5-1 | Еталон — макети; у продукті одна таблиця стилів із класами | `internal/web/ui/static/aldap.css` | `scripts/check-web-compat.sh` (один файл стилів і скрипта), mockup-тести 20.4-5 | виконано |
| 20.5-2 | Теми: системна (дефолт), світла, темна; cookie; атрибут теми на `<html>`; змінні CSS і `prefers-color-scheme` | `internal/web/ui/render.go`, `aldap.css` | `TestApplyPrefs_KnownValuesOnly`, `TestPreferences`, `TestPrefs`, `TestRenderer_Page` | виконано |
| 20.5-3 | Мова й тема — в одному меню «три крапки» (`<details>`), без скриптів, на кожній сторінці | `internal/web/admin/templates/_frame.html`, шаблони сторінки | `TestOverview_MatchesMockup` (меню закрите й відкрите), `TestPreferences`, `TestPrefs` | виконано |
| 20.5-4 | Адаптивність від 320 px | `aldap.css` (медіазапити) | — (скрипт у Chromium сесії, DECISIONS 2026-12-10) | частково · GAP |
| 20.5-5 | Доступність: `label`, видимий фокус, контраст ≥ 4.5:1, цілі ≥ 44 px, клавіатура | `aldap.css` (`:focus-visible`, `min-height: 44px`), шаблони | `TestOverview_SkipLink` (лише посилання пропуску) | частково · GAP |
| 20.6-1 | Підтримка Chrome/Edge 109+, Firefox 115+, Safari 16+ | `aldap.css`, `aldap.js` | — (BLOCKED; DECISIONS 2026-12-10 OPEN) | частково · GAP |
| 20.6-2 | Заборонені можливості CSS/JS; `scripts/check-web-compat.sh` у CI | `scripts/check-web-compat.sh` (`--self-test`), `.github/workflows/ci.yml` | `make web-compat`, `TestCheckNoInline_Cases` | виконано |
| 20.6-3 | Ручний чекліст для Chrome 109 і Firefox 115 | `docs/web.md` («Checklist») | — | документація (`docs/web.md`) |

### §21 Панель адміністратора (`aldap-web admin`)

| ID | Вимога (коротко) | Код | Тест(и) | Статус |
|---|---|---|---|---|
| 21.1-1 | `viewer` — перегляд усіх сторінок; змін не робить | `internal/webapi/server.go` (таблиця маршрутів, `MinRole`) | `TestRouteTable_SPEC211`, `TestRoles_EveryAction`, `TestPages_ReadOnly` | виконано |
| 21.1-2 | `operator`: зняти тимчасове блокування; блокування тут, посилання, скидання 2FA (чутливі) | `internal/webapi/server.go`, `panel.go` | `TestRouteTable_SPEC211`, `TestRoles_EveryAction`, `TestActions_Roles` | виконано |
| 21.1-3 | `admin`: знімок каталогу, налаштування, дата перехідного періоду, посилання 2FA адміністратора (чутливі) | `internal/webapi/server.go`, `panel.go`, `directory.go` | `TestRouteTable_SPEC211`, `TestRoles_EveryAction`, `TestEnroll` | виконано |
| 21.1-4 | Чутливі дії вимагають свіжого коду 2FA | `internal/webapi/server.go` (`Sensitive`) | `TestStepUp_EveryAction`, `TestStepUp_Flow`, `TestRolesAndStepUp` | виконано |
| 21.1-5 | Аварійний адміністратор має роль `admin` | `internal/webapi/admin.go` (`handleAdminLogin`) | `TestRoles_EveryAction` (роль `admin` у події), `TestEmergencyLogin` | виконано |
| 21.1-6 | Кожна дія, що змінює стан, — `admin_action{action, target, by, role, client_ip}` | `internal/webapi/panel.go` | `TestRoles_EveryAction`, `TestPanel_Requests` (`target`) | виконано |
| 21.2-1 | Одна форма: тип облікового запису, ім'я, пароль, код 2FA — усе разом | `internal/web/admin/signin.go`, `templates/signin.html` | `TestSignIn_Kinds`, `TestSignIn_Success`, `TestSignIn_MatchesMockups` | виконано |
| 21.2-2 | Відповідь на будь-яку помилку однакова | `internal/webapi/admin.go`, `directory.go`; `internal/web/admin/signin.go` | `TestSignIn_RefusalsLookTheSame`, `TestEmergencyLogin`, `TestDirectoryLogin` | виконано |
| 21.2-3 | Угорі показано чинний режим | `internal/web/admin/templates/_frame.html` (`top.mode`) | `TestSignIn_MatchesMockups` (макети `admin-sign-in-*`) | виконано |
| 21.2-4 | Над полем пароля — який пароль очікується (`vault`, `proxy`, аварійний) | `internal/web/admin/signin.go`, ключі `signin.password.*` | `TestSignIn_Kinds`, `TestSignIn_MatchesMockups` | виконано |
| 21.2-5 | У `vault` пароль каталогу для облікового запису каталогу не приймається | `internal/webapi/directory.go` (`signInDirectory`) | `TestStage23b_DirectoryAdmins_Vault` | виконано |
| 21.3-1 | Огляд: режим, сервери, копія, сховище, блокування, застосунки, події, банер утриманого знімка, попередження | `internal/web/admin/overview.go`, `internal/webapi/panel.go` (`handleOverview`) | `TestOverview_States`, `TestOverview_HeldBanner`, `TestOverview_Events`, `TestOverview_MatchesMockup` | виконано |
| 21.3-2 | Користувачі: пошук, фільтри, сторінкування на сервері, колонки | `internal/web/admin/users.go`, `internal/webapi/panel.go` (`handleUsers`) | `TestUsers_Query`, `TestUsers_States`, `TestUsers_BadInput`, `TestUsers_MatchesMockup` | виконано |
| 21.3-3 | Картка: доступ, блокування (причина обов'язкова), тимчасові блокування, посилання (один раз, строк, копіювання), 2FA, історія | `internal/web/admin/users.go`, `actions.go` | `TestUser_States`, `TestBlock_Form`, `TestLink_ShownOnce`, `TestUser_MatchesMockup`, `TestUserActions_MatchMockup` | виконано |
| 21.3-4 | Блокування: тимчасові (акаунти, адреси) і блокування тут | `internal/web/admin/pages.go`, `internal/webapi/panel.go` (`handleLocks`) | `TestLocks_States` | виконано |
| 21.3-5 | Події: буфер із фільтрами | `internal/web/admin/pages.go`, `internal/webapi/panel.go` (`handleEvents`) | `TestEvents_States`, `TestEventTexts_CoverSchema` | виконано |
| 21.3-6 | Застосунки: профілі без секретів, лише перегляд, крім дати перехідного періоду | `internal/web/admin/pages.go`, `actions.go` | `TestApps_States`, `TestTransition_Form` | виконано |
| 21.3-7 | Адміністратори: ролі за групами, стан 2FA, посилання для підключення 2FA | `internal/web/admin/pages.go`, `connect.go` | `TestAdmins_States`, `TestConnect_Flow`, `TestEnroll` | виконано |
| 21.3-8 | Налаштування: поля з поясненням; значення поза рекомендованими межами — з попередженням | `internal/web/admin/settings.go`, `templates/settings.html` | `TestSettings_States`, `TestSettings_Form`, `TestWebClient_Bounds` | виконано |
| 21.3-9 | У `proxy` сторінки, колонки й дії власних паролів не показуються | `internal/web/admin/*.go` (перевірка режиму) | `TestOverview_Proxy`, `TestUsers_Proxy`, `TestApps_Proxy`, `TestSettings_Proxy`, `TestActions_Proxy` | виконано |
| 21.3-10 | `standalone`: ролі, дії й сторінки власного каталогу, імпорту, персональних даних (останні й у `vault`) | — | — | поза етапом (Stage 26, 27, 30) |
| 21.3-11 | Нижній рядок після входу: `ALDAP <версія ядра>` і «Ліцензії»; інша версія `aldap-web` — поруч і попередження на «Огляді»; на сторінці входу рядка немає | `internal/web/admin/templates/_frame.html` (`foot`), `internal/web/admin/admin.go` (`panel`), `internal/webapi/admin.go` (`SessionInfo.Version`) | `TestFooter_Panel`, `TestFooter_EveryPanelTemplate`, `TestStage25f_TermsURL` (версія лише після входу) | виконано |
| 21.3-12 | Сторінка «Ліцензії»: сесія, будь-яка роль, перелік сторінки користувача, макет `admin-licenses.html` | `internal/web/admin/licenses.go`, `internal/web/ui/licenses.go`, `internal/web/ui/templates/licenses.html` | `TestLicenses_PanelPage`, `TestLicenses_MatchesMockup`, `TestLicenses_CoverWebBinary` | виконано |

### §22 Сторінка користувача (`aldap-web portal`)

| ID | Вимога (коротко) | Код | Тест(и) | Статус |
|---|---|---|---|---|
| 22.0-1 | Сторінка лише у `vault` (і `standalone`); у `proxy` її немає | `internal/webapi/portal.go` | `TestPortal_NotAvailable`, `TestStage25a_Proxy` | виконано |
| 22.1-1 | Вхід: ім'я, пароль із кнопкою показу; код 2FA — другим кроком і лише якщо 2FA підключено | `internal/web/portal/signin.go` | `TestSignIn_Page`, `TestScript_Eye`, `TestPortal_TwoSteps`, `TestCode_Flow` | виконано |
| 22.1-2 | Встановлення пароля: ім'я і код із посилання (підставлений або вручну), далі «Новий пароль» | `internal/web/portal/password.go` | `TestLink_Page`, `TestLink_Flow`, `TestScript_LinkCode`, `TestPortal_Link` | виконано |
| 22.1-3 | Новий пароль: правила з живою перевіркою, повний перелік символів, генератор двох видів, повтор | `internal/web/portal/password.go`, `aldap.js` | `TestNewPage_Rules`, `TestScript_LiveRules`, `TestScript_Generator`, `TestLink_TypedPassword` | виконано |
| 22.1-4 | Обліковий запис: стан доступу, пароль і зміна, 2FA і підключення, вихід | `internal/web/portal/account.go` | `TestAccount_Page`, `TestAccount_States`, `TestSignOut` | виконано |
| 22.1-5 | Підключення 2FA і зміна пароля — окремі кроки з підтвердженням чинним паролем | `internal/web/portal/app.go`, `password.go` | `TestApp_Start`, `TestApp_Confirm`, `TestChange_Flow`, `TestPortal_TOTP`, `TestPortal_ChangePassword` | виконано |
| 22.1-6 | Екрани персональних даних (повідомлення, запити, копія даних, зміни ваших даних) | `internal/web/portal/notice.go`, `requests.go`; `templates/notice.html`, `account.html`, `request_new.html`, `request.html` | `TestNotice_Public`, `TestNotice_AfterSignIn`, `TestRequests_MatchMockups`, `TestRequests_Account` | частково: повідомлення (30b), запити й зміни ваших даних (30c); копія даних — 30d |
| 22.1-7 | Нижній рядок: «Умови користування» за `web.portal.terms_url` (лише `https://`; TOML, `ALDAP_*`, «Налаштування» панелі; `rel="noopener noreferrer"`; без адреси посилання немає) і «Ліцензії»; версії немає | `internal/config/validate.go` (`CheckTermsURL`), `internal/vault/page.go`, `internal/web/portal/templates/_frame.html`, `internal/web/admin/settings.go` | `TestFooter_Terms`, `TestStage25f_TermsURL`, `TestStage25f_TermsURLConfig`, `TestSettings_TermsURL`, `TestPage_TermsURL`, `TestPages_MatchMockups` | виконано |
| 22.2-1 | Одне повідомлення про невдалий вхід для всіх причин, одна дія | `internal/webapi/portal.go`, `internal/web/portal/signin.go` | `TestPortal_SignIn`, `TestSignIn_RefusalsLookTheSame`, `TestStage25a_SameAnswers` | виконано |
| 22.2-2 | У перехідний період екран входу має підказку | `internal/web/portal/signin.go` | `TestSignIn_Transition` | виконано |
| 22.2-3 | Пароль каталогу без власного пароля → одразу «Новий пароль»; сесія дозволяє лише цю дію | `internal/webapi/portal.go`, `internal/web/portal/password.go` | `TestPortal_SetPassword`, `TestNewPassword_Transition`, `TestNewPassword_Sessions` | виконано |
| 22.2-4 | Після встановлення чи зміни пароля — повторний вхід | `internal/webapi/portal.go` (`EndSessions`) | `TestPortal_SetPassword`, `TestPortal_ChangePassword` | виконано |
| 22.2-5 | Акаунт без доступу не входить, не встановлює й не змінює пароль | `internal/webapi/portal.go` | `TestPortal_SignIn` (`no access`), `TestPortal_Link`, `TestPortal_Session` | виконано |
| 22.2-6 | Не видно, чи існує акаунт: ні з відповіді, ні з часу | `internal/webapi/portal.go` (вирівнювання часу) | `TestPortal_SignIn` (час відмови), `TestLink_RefusalsLookTheSame`, `TestStage25a_SameAnswers` | виконано |

### §23 Події, API, `aldapctl`, сповіщення

| ID | Вимога (коротко) | Код | Тест(и) | Статус |
|---|---|---|---|---|
| 23.1-1 | `store_locked` / `store_unlocked` `{reason}` | `cmd/aldap/vault.go` | `TestStore_KeyholderUnavailable` | виконано |
| 23.1-2 | `sync_held` / `sync_approved` / `sync_rejected` `{profile, before, lost, percent, by}` | `internal/cache/replica.go` | `TestReplica_Guard` | виконано |
| 23.1-3 | `local_block_set` / `local_block_removed` `{account, by, reason, until, source}` | `internal/dirstate/blocks.go` | `TestBlocks_SetBlockedRemove`, `TestBlocks_LockedStore` | виконано |
| 23.1-4 | `password_set` / `password_changed` `{account, via}` | `internal/vault/passwords.go` | `TestPassword_SetCheck`, `TestLink_OneUse` | виконано |
| 23.1-5 | `self_enrolled` `{account, profile}` | `cmd/aldap/webportal.go` | `TestStage23c_UserPage` | виконано |
| 23.1-6 | `password_link_created` / `_used` / `_revoked` `{account, purpose, by, expires, reason}` | `internal/vault/links.go` | `TestLink_OneUse`, `TestLink_Lifetime`, `TestLink_Replace` | виконано |
| 23.1-7 | `totp_enrolled` / `totp_reset` `{account, by}` | `internal/vault/totp.go` | `TestTOTP_Enroll` | виконано |
| 23.1-8 | `web_login_ok` / `web_login_fail` `{app, account, kind, reason}` | `internal/webapi/admin.go`, `portal.go` | `TestEmergencyLogin`, `TestPortal_SignIn`, `TestDirectoryLogin` | виконано |
| 23.1-9 | `web_blocked` `{app, target, key}` | `internal/webapi/admin.go`, `counters.go` | `TestLoginLimits`, `TestPortal_Limits`, `TestWeb_CountersSurviveRestart` | виконано |
| 23.1-10 | `admin_action` `{action, target, by, role}` | `internal/webapi/panel.go` | `TestRoles_EveryAction`, `TestPanel_Requests` | виконано |
| 23.1-11 | `settings_changed` `{keys[], by}` | `internal/webapi/panel.go` | `TestSettingsChanged`, `TestRoles_EveryAction` | виконано |
| 23.1-12 | Рівні подій за таблицею §23.1 | місця виклику `Emit` | рівень перевіряють лише `TestReplica_Guard`, `TestBlocks_SetBlockedRemove`, `TestLink_OneUse`, `TestTOTP_Enroll`, `TestStage23c_UserPage`, `TestSettingsChanged` | частково · GAP |
| 23.1-13 | Схема подій: нові види й поля в `docs/events.schema.json` | `internal/events/event.go`, `docs/events.schema.json` | `TestSchema_EveryKindValidates`, `TestSchema_RejectsInvalid`, `TestEventKinds_InSchema`, `TestEventKindsInSync` | виконано |
| 23.1-14 | `bind_fail.reason`: `blocked_local`, `no_local_password`, `store_locked` | `internal/upstream/bindreason.go`, `internal/vdir` | `TestStore_KeyholderUnavailable` | виконано |
| 23.1-15 | `bind_fail.reason`: `totp_not_enrolled`, `totp_invalid` | `internal/upstream/bindreason.go`, `internal/vdir` | `TestLocal_TOTP`, `TestOwnPassword_TOTP` | виконано |
| 23.1-16 | `bind_ok.data.via = local \| directory` | `internal/vdir/bind.go` | `TestLocal_BindForms`, `TestLocal_Transition` | виконано |
| 23.1-17 | Паролі, коди 2FA, коди посилань, секрети TOTP у події не потрапляють | `internal/events`, `internal/vault`, `internal/webapi` | `TestNoSecretsInOutput_OwnPasswords`, `TestNoSecretsInOutput_Web`, `TestSecondStep_NoSecretsInLogs` | виконано |
| 23.2-1 | `GET/POST /v1/blocks`, `DELETE /v1/blocks/{account}`; scopes `locks:read` / `locks:write` | `internal/api/api.go` | `TestBlocks_CreateListDelete`, `TestBlocks_Scope`, `TestBlocks_Errors` | виконано |
| 23.2-2 | `GET /v1/users`, `/v1/users/{account}` (admin) — без хешів і секретів | `internal/api/users.go` | `TestUsers_ListShow`, `TestUsers_Refusals`, `TestNoSecretsInOutput_OwnPasswords` | виконано |
| 23.2-3 | `POST /v1/users/{account}/link`, `DELETE /v1/users/{account}/totp` (admin) | `internal/api/users.go` | `TestUsers_LinkAndTOTPReset`, `TestUsers_Refusals` | виконано |
| 23.2-4 | `GET/POST /v1/sync/{profile}/held` (admin), `{decision: approve\|reject}` | `internal/api/api.go` | `TestHeld_Routes`, `TestHeld_IPCDecisionNamesCLI` | виконано |
| 23.2-5 | `GET /v1/store` (`status:read`, без ключів), `POST /v1/store/unlock` (admin) | `internal/api/api.go` | `TestStore_StatusUnlockBackup`, `TestNoSecretsInOutput_Store` | виконано |
| 23.2-6 | Scopes нових маршрутів; маршрути в `docs/openapi.yaml` | `internal/api/api.go`, `docs/openapi.yaml` | `TestScopes_EveryRoute`, `TestOpenAPIRoutes` | виконано |
| 23.2-7 | `/v1/status`: режим, стан сховища, вік копій | `internal/api` (`status`) | `TestStore_StatusUnlockBackup`, `TestStatus_Replicas` | виконано |
| 23.3-1 | `aldapctl store init\|status\|unlock\|backup\|rekey` | `cmd/aldapctl/store.go` | `TestStoreInit_Rekey`, `TestStoreBackup`, `TestStoreAndBlockCommands` | виконано |
| 23.3-2 | `aldapctl admin init\|totp-show` | `cmd/aldapctl/admin.go` | `TestAdminInit`, `TestAdminInit_TOTPShow_Login`, `TestAdminTOTPShow_NotConfigured` | виконано |
| 23.3-3 | `aldapctl user list\|show\|block\|unblock\|link\|totp-reset` | `cmd/aldapctl/users.go` | `TestUserCommands_ListShow`, `TestUserCommands_LinkAndReset`, `TestStoreAndBlockCommands` | виконано |
| 23.3-4 | `aldapctl sync review\|approve\|reject <profile>` | `cmd/aldapctl/cli.go` (`cmdSyncApprove`, `cmdSyncReject`) | `TestContract_RealAPI`, `TestHeld_IPCDecisionNamesCLI` | виконано |
| 23.3-5 | TUI: вкладка `Users` з тими самими діями | `cmd/aldapctl/tui.go` | `TestTUI_Users`, `TestTUI_UsersMatchCLI`, `TestTUI_UsersNotAvailable` | виконано |
| 23.3-6 | Посилання для встановлення пароля виводиться один раз | `cmd/aldapctl/users.go`, `tui.go` | `TestUserCommands_LinkAndReset`, `TestTUI_Users` | виконано |
| 23.4-1 | `channel.type = "ntfy"`: `server`, `topic`, `token[_file]`, `priority`; запит за документацією сервісу | `internal/notify/channels.go`, `internal/config/validate.go` | `TestNtfy_Publish`, `TestNtfy_RetryAndPermanent`, `TestNtfy_Limits`, `TestNtfy_NoRedirect`, `TestValidate_Rules` | виконано |
| 23.4-2 | `telegram`, `virola`, `ntfy` описано як шаблони вебхука | `docs/notify.md` | — | документація (`docs/notify.md`) |
| 23.4-3 | Чинні конфігурації каналів працюють без змін | `internal/config` | `TestValidate_ChannelsUnchanged` | виконано |
| 23.4-4 | Дефолтні події каналу + `store_locked`, `sync_held`, `local_block_set` | `internal/config/defaults.go` | `TestAudit14_A10_DefaultsMatchSpec` | виконано |

### §24 Розгортання

| ID | Вимога (коротко) | Код | Тест(и) | Статус |
|---|---|---|---|---|
| 24.1-1 | `aldap` (з `aldapctl`) і `aldap-web` — з одного `Dockerfile`; DHI: збірка у `-dev`, виконання у `static` | `Dockerfile`, `build.sh` | `TestBuildScript_PinsBaseDigests`, `TestDHITagsPinned`, `TestComposeExamples_Hardening` (два образи збірки) | виконано |
| 24.1-2 | Користувач 65532; оболонки в образі немає | `Dockerfile` (`USER 65532:65532`, база `static`) | — | частково · GAP |
| 24.1-3 | Базові образи релізної збірки закріплені за digest | `Dockerfile` (`*_DIGEST`), `build.sh` | `TestDockerfileBaseDigests`, `TestBuildScript_PinsBaseDigests` | виконано |
| 24.1-4 | Перевірка стану без оболонки: `aldap check --quick`, `aldap-web healthcheck` | `cmd/aldap/check.go`, `cmd/aldap-web/main.go` | `TestRunCheck_Cases` (`valid_quick`), `TestHealthcheck_Modes`, `TestComposeExamples_Hardening` | виконано |
| 24.2-1 | Три приклади: `proxy.yml`, `proxy-admin.yml`, `vault.yml` зі складом за таблицею | `deploy/compose/*.yml` | `TestComposeExamples_Three`, `TestComposeExample_Proxy`, `TestComposeExample_ProxyAdmin`, `TestComposeExample_Vault`, `TestComposeExample_WebConfig` | виконано |
| 24.2-2 | Кожен сервіс: `read_only`, `tmpfs`, `cap_drop: [ALL]`, `no-new-privileges`, `mem_limit`, `cpus`, `pids_limit`, `ulimits: core: 0`, `healthcheck` | `deploy/compose/*.yml` | `TestComposeExamples_Hardening`, `TestComposeHardening`, `TestAudit25e_ContainerLogs_Bounded` | виконано |
| 24.2-3 | Мережі: застосунки ↔ ядро; вебконтейнери ↔ ядро (окрема внутрішня) | `deploy/compose/*.yml` | `TestComposeExamples_WebContainerHoldsNoCoreData`, `TestAudit25e_WebAPI_ListensOnWebNetworkOnly`, `TestComposeExamples_Three` | виконано |
| 24.2-4 | Сховище — іменований том лише в ядрі | `deploy/compose/proxy-admin.yml`, `vault.yml` | `TestComposeExamples_WebContainerHoldsNoCoreData` | виконано |
| 24.2-5 | Панель публікується на внутрішній адресі | `deploy/compose/proxy-admin.yml`, `vault.yml` (`ALDAP_ADMIN_ADDR`, дефолт `127.0.0.1`) | `TestComposeExample_ProxyAdmin` | виконано |
| 24.2-6 | Секрети через `secrets:`, кожен лише потрібному контейнеру; у `environment:` секретів немає | `deploy/compose/*.yml` | `TestComposeHardening`, `TestComposeExample_Proxy`, `TestComposeExample_Vault`, `TestComposeExamples_WebContainerHoldsNoCoreData`, `TestAudit25e_SecretFiles_CreatedPrivate` | виконано |
| 24.2-7 | Опубліковані порти — 1024 і вище | `deploy/compose/*.yml` | `TestComposeHardening`, `TestComposeHostPorts_Parse` | виконано |
| 24.2-8 | Файли працюють без змін із `docker compose` і `podman compose` (rootless) | `deploy/compose/*.yml`; CI: `docker compose config -q` | — (Docker — вручну, TASKS 25d) | частково · GAP |
| 24.2-9 | `docs/podman.md`: запуск після перезавантаження, права на томи | `docs/podman.md` («Start after a reboot») | — | документація (`docs/podman.md`) |
| 24.2-10 | Keyholder: закоментований варіант у `vault.yml`; `docs/vault.md` пояснює заміну `half2_file` і секрет `key_file` | `deploy/compose/vault.yml`, `docs/vault.md` | `TestComposeExample_Vault` | виконано |
| 24.3-1 | `docs/vault.md`: режими, сховище, ключ, резервна копія, перехідний період | `docs/vault.md` | — | документація (`docs/vault.md`) |
| 24.3-2 | `docs/web.md`: вебконтейнери, заголовки, браузери, чекліст | `docs/web.md`, `docs/web-api.md` | — | документація (`docs/web.md`) |
| 24.3-3 | Оновлені `docs/config.md`, `docs/api.md`, `docs/events.md` | `docs/config.md`, `docs/api.md`, `docs/events.md`, `docs/openapi.yaml` | `TestConfigDocsInSync`, `TestOpenAPIRoutes` | документація (`docs/config.md`, `docs/api.md`, `docs/events.md`) |
| 24.3-4 | Оновлений `docs/limitations.md` | `docs/limitations.md` | — | документація (`docs/limitations.md`) |
| 24.3-5 | Оновлені `docs/security.md` і `docs/THREAT_MODEL.md` | `docs/security.md` («The `vault` mode and the web containers»), `docs/THREAT_MODEL.md` («Режим `vault` і вебконтейнери») | — | документація |
| 24.4-1 | `proxy` без `[store]` поводиться як до 2.0 | `internal/vdir`, `cmd/aldap` | `TestUpstreamRequestsGolden`, `TestProxyModeNoStore` | виконано |
| 24.4-2 | Зупинка upstream не заважає входу з власним паролем, також після перезапуску ядра | `internal/vdir/local.go`, `internal/dirstate` | `TestOwnPassword_WithoutUpstream`, `TestLocal_UpstreamDown` | виконано |
| 24.4-3 | Вебконтейнер без сесії адміністратора не виконує дій панелі; токен `portal` не відкриває викликів панелі | `internal/webapi/server.go` | `TestClientAuth_EveryRoute`, `TestRoles_EveryAction`, `TestStage23c_TokenRoles`, `TestActions_RequireSessionAndToken` | виконано |
| 24.4-4 | Лог, подія, відповідь API, артефакт CI — без паролів, кодів 2FA і посилань, секретів TOTP, половин ключа | усі пакети | `TestNoSecretsInOutput_OwnPasswords`, `TestNoSecretsInOutput_Store`, `TestNoSecretsInOutput_Web`, `TestNoSecretsInOutput_API`, `TestNoSecretsInOutput_Bundle` | частково · GAP |
| 24.4-5 | Обидві мови повні; макети й сторінки збігаються; перевірка сумісності зелена | `internal/web/ui/locales`, `scripts/check-web-compat.sh` | `TestCatalogs_Complete`, `TestPages_MatchMockups`, `TestOverview_MatchesMockup`, `make web-compat` | виконано |
| 24.4-6 | Незалежний аудит `vault` (Stage 25e) без відкритих знахідок High і вище | `docs/AUDIT.md` («Stage 25e»: High 2 і Medium 11 виправлено) | регресійні тести `TestAudit25e_*` | документація |
| 24.4-7 | Повний аудит версії 2.1 | — | — | поза етапом (Stage 33) |
| 24.5-1 | Відкрите питання: автоматичні браузерні тести на Chrome 109 і Firefox 115 | `docs/DECISIONS.md` (2026-12-07 OPEN «Browser test automation») | — | документація (`docs/DECISIONS.md`) |
| 24.6-1 | Релізи й образи не публікуються; встановлення — архів `main` → нова тека → `./build.sh --dhi` (Podman: `--podman --dhi`) → приклад compose | `docs/install.md`, `build.sh`, `README.md` («Install from a source archive») | `TestReleaseWorkflowManual` | виконано |
| 24.6-2 | Збірка без `.git`: версія з `VERSION`, коміт `none`; CI збирає з `git archive` у теці без `.git` | `Makefile`, `build.sh`, `.github/workflows/ci.yml` (jobs `build`, `docker-plain`) | CI `build` і `docker-plain` (перевірка відсутності `.git` і `commit none` у `version`) | виконано |
| 24.6-3 | `docs/install.md`: вимоги до хоста, номер коміту архіву, перше встановлення, оновлення, повернення до попередньої версії | `docs/install.md` | — | документація (`docs/install.md`) |
| 24.6-4 | `release.yml` лише вручну (`workflow_dispatch`), без кроку публікації; бінарники, SBOM, контрольні суми — артефакти запуску | `.github/workflows/release.yml` | `TestReleaseWorkflowManual`, `TestReleaseWorkflowManual_Detects`, `TestWorkflowsHardening` | виконано |

### Підсумок

| Розділ | виконано | частково · GAP | не виконано · GAP | поза етапом | документація | Усього |
|---|---|---|---|---|---|---|
| §15 | 22 | 2 | 0 | 2 | 0 | 26 |
| §16 | 17 | 2 | 0 | 0 | 1 | 20 |
| §17 | 21 | 1 | 0 | 0 | 1 | 23 |
| §18 | 31 | 4 | 0 | 0 | 0 | 35 |
| §19 | 15 | 0 | 0 | 0 | 0 | 15 |
| §20 | 35 | 8 | 0 | 0 | 2 | 45 |
| §21 | 22 | 0 | 0 | 1 | 0 | 23 |
| §22 | 13 | 0 | 0 | 1 | 0 | 14 |
| §23 | 32 | 1 | 0 | 0 | 1 | 34 |
| §24 | 18 | 3 | 0 | 1 | 9 | 31 |
| **Усього** | **226** | **21** | **0** | **5** | **14** | **266** |

### Прогалини

- GAP 15.3-3 — немає тесту, що без `[web] listen` ядро не відкриває порту для вебу.
- GAP 15.4-1 — дефолт `store.key.keyholder.timeout = "5s"` тест не перевіряє.
- GAP 16.2-1 — формулу KEK (HKDF, salt, info) не перевіряє тест-вектор; перевіряється лише поведінка.
- GAP 16.3-4 — попередження `aldap check --online` про розбіжність годинників тест не покриває (є лише `TestFetch_ClockSkew` для `Probe`).
- GAP 17.1-4 — для `kind = "generic"` немає ознак вимкнення й строку дії (OPEN, `docs/DECISIONS.md` 2026-12-09).
- GAP 18.1-2 — honeytoken, lockdown і negative cache для профілю `auth = "local"` окремо не тестуються.
- GAP 18.4-1 — панель не показує значення конфігурації поруч із чинним і не має кнопки скидання до нього.
- GAP 18.5-3 — SPEC §18.5 задає `<base_url>/set#<код>`, код і `docs/DECISIONS.md` 2026-12-10 — `/set-password#`; SPEC не оновлено.
- GAP 18.6-2 — відбір без зміщення (`below()` в `aldap.js`) тест не перевіряє.
- GAP 20.3-7 — відсутність `localStorage`/`sessionStorage` автоматично не перевіряється (у `aldap.js` їх немає).
- GAP 20.3-14 — тайм-аути `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout` задано, але тест їх не перевіряє.
- GAP 20.4-3 — мови перелічено в `ui.Langs`: новий файл каталогу без зміни коду не підхоплюється.
- GAP 20.4-6 — терміни глосарію й правило «код» з уточненням окремо не перевіряються, лише збіг із макетами.
- GAP 20.4-7 — тест шукає на сторінці користувача лише «ALDAP»; «LDAP», «каталог» та інші назви не перевіряються.
- GAP 20.5-4 — ширину 320 px перевіряє лише скрипт у Chromium сесії; автоматичного тесту немає.
- GAP 20.5-5 — `label`, контраст 4.5:1, цілі 44 px і роботу з клавіатури жоден тест не перевіряє.
- GAP 20.6-1 — Chrome 109, Firefox 115 і Safari 16 не перевірено: BLOCKED (`docs/DECISIONS.md` 2026-12-10, OPEN).
- GAP 23.1-12 — рівні `store_*`, `password_set`/`password_changed`, `totp_enrolled`, `web_*`, `admin_action` та інших подій тести не перевіряють.
- GAP 24.1-2 — користувача 65532 і відсутність оболонки в образах тест не перевіряє.
- GAP 24.2-8 — запуск через `podman compose` (rootless) не перевірено: BLOCKED у сесії (`docs/STATE.md`).
- GAP 24.4-4 — артефакти CI (`test-artifacts`) на секрети не перевіряються; решту покривають тести `TestNoSecretsInOutput*`.

## Stage 26 — SPEC §25 (власний каталог)

| ID | Вимога (коротко) | Код | Тест(и) | Статус |
|---|---|---|---|---|
| 25.4-1 | `memberOf` у режимах `nested` і `direct` (`directory.local.member_of`) | `internal/directory/snapshot.go` (`Snapshot`), `group.go` (`liveGroupsOf`); `internal/config` (`member_of`) | `TestSnapshot_Entries`, `TestValidate_StandaloneRules` | виконано (26b) |
| 25.7-1 | Профіль — погляд на власний каталог: `bases`/`sources` усередині `base_dn`; дефолтний фільтр `(objectClass=inetOrgPerson)`; `auth`, `cache.mode` без вибору, `rdn_attr` — `uid` | `internal/config/load.go` (`finalize`), `validate.go` (`validateOwnProfile`) | `TestValidate_StandaloneRules`, `TestValidate_StandaloneValid` | виконано (26b) |
| 25.7-2 | `virtual_base` обов'язковий, як в інших режимах | — | — | Stage 31 (`docs/DECISIONS.md` 2026-12-14): відмова без нього вже діє з 26b; тест 211 |
| 25.7-3 | Знімок у формі копії каталогу; пошук і bind із власним паролем одним шляхом із `vault` | `internal/vdir/own.go` (`Own`), `access.go` (`AccessOptions.Own`); `cmd/aldap/own.go` (`refreshOwn`) | `TestOwn_SearchAndMembership`, `TestOwn_Bind`, `TestOwn_Source`, `TestStage26b_OwnDirectoryProfile` | виконано (26b) |
| 25.7-4 | Зміна потрапляє у знімок до завершення виклику; перезапуск нічого не втрачає | `internal/directory` (`Options.OnChange`), `cmd/aldap/own.go` (`refreshOwn`, `ownExpiryLoop`) | `TestSnapshot_ChangeAndExpiry`, `TestStage26b_OwnDirectoryProfile` | виконано (26b) |
| 25.7-5 | Запис через LDAP — `unwillingToPerform`, `op_denied` | `internal/vdir` (без змін) | `TestStage26b_OwnDirectoryProfile` | виконано (26b) |
| 25.7-6 | Запобіжника синхронізації в `standalone` немає | `cmd/aldap/replicadisk.go` (`replicaOptions` лише у `vault`) | `TestStage26b_OwnDirectoryProfile` | виконано (26b) |
| 25.3-1 | Вимкнений, прострочений і заблокований тут акаунт: відмова bind, немає в пошуку й `member` | `internal/vdir/access.go` (`ownRefused`), `replica.go`; `internal/directory/snapshot.go` | `TestOwn_SearchAndMembership`, `TestOwn_Bind`, `TestStage26b_OwnDirectoryProfile`, `TestStage26b_OwnDirectoryCore` | виконано (26b) |
| 25.5-1 | Власні поля: назва, підписи `en`/`uk`, тип, кілька значень, обов'язкове, унікальне, найбільша довжина, персональні дані; назва вбудованого атрибута — відмова | `internal/directory/fields.go` (`CreateField`, `checkFieldName`, `checkDef`, `normalize`) | `TestFields_Types`, `TestFields_Rules`, `TestFields_StoredDefinitions` | виконано (26c) |
| 25.5-2 | Поле видно застосунку лише з `attrs.allow`; фільтр за прихованим полем нічого не знаходить | `internal/directory/snapshot.go` (`fieldAttrs`); `internal/vdir` (без змін) | `TestStage26c_PosixAndFields` | виконано (26c) |
| 25.5-3 | Зміна типу з наявними значеннями і видалення поля зі значеннями — лише з підтвердженням кількості записів | `internal/directory/fields.go` (`UpdateField`, `DeleteField`, `ConfirmError`); `internal/api/dirfields.go` (`409 confirm`); `cmd/aldapctl/dirfields.go` | `TestFields_Changes`, `TestFields_DeleteRestore`, `TestDir_Fields`, `TestDirCommands_Fields` | виконано (26c) |
| 25.5-4 | Людина змінює поле сама: властивість `self_service` поля користувачів; зміна на сторінці користувача з паролем і кодом 2FA | `internal/directory/fields.go`, `self.go` (`UpdateOwnFields`); `internal/webapi/portaldir.go`; `cmd/aldap/webportaldir.go`; `internal/web/portal/directory.go`; `internal/web/admin/fields.go` | `TestFields_SelfService` (directory, admin), `TestUpdateOwnFields`, `TestPortalSelf_Details`, `TestOwnEntry_Details`, `TestPortalRoutes_NoDirectoryChanges`, `TestStage27_SelfService` | виконано (27c) |
| 25.6-1 | `posixAccount`, `ldapPublicKey`, `posixGroup`: `uidNumber`, `gidNumber`, `homeDirectory`, `loginShell`, `gecos`, `sshPublicKey`, `memberUid` | `internal/directory/posix.go` (`posixUser`, `posixGroup`), `snapshot.go` | `TestPosix_Snapshot`, `TestStage26c_PosixAndFields` | виконано (26c) |
| 25.6-2 | Номери від `uid_min`/`gid_min`, ніколи не видаються вдруге, зокрема після перезапуску; ручний номер, зайнятий — відмова | `internal/directory/posix.go` (`allocate`, `check`, `retire`), `directory.go` (`assignNumbers`) | `TestNumbers_Sequence`, `TestNumbers_Concurrent`, `TestNumbers_Upgrade`, `TestLoad_DuplicateNumbers`, `TestStage26c_PosixAndFields` | виконано (26c) |
| 25.6-3 | `gidNumber` — номер `primary_group`; шаблони `home`, `shell` і значення для окремого акаунта | `internal/config` (`DirectoryPosix`); `internal/directory/posix.go`, `validate.go` (`checkPath`); `cmd/aldap/vault.go` (`checkDirectory`) | `TestValidate_StandaloneRules`, `TestPosix_UserFields`, `TestStage26c_PosixAndFields` | виконано (26c) |
| 25.6-4 | Ключ SSH: дозволені типи; RSA < 3072 біт, DSA, зіпсований рядок — відмова | `internal/directory/posix.go` (`normalizeSSHKeys`) | `TestSSHKeys` | виконано (26c) |
| 25.6-5 | Ключі додає адміністратор; людина — лише за `self_service_keys` з паролем і кодом 2FA | `internal/api/dir.go`; `cmd/aldapctl/dir.go`; `internal/directory/self.go` (`ChangeSSHKey`); `internal/webapi/portaldir.go`; `cmd/aldap/webportaldir.go`; `internal/web/portal/directory.go` | `TestChangeSSHKey`, `TestPortalSelf_Keys`, `TestPortalSelf_Guesses`, `TestOwnEntry_KeyNew`, `TestOwnEntry_KeyRemove`, `TestStage27_SelfService`, `TestStage27_SelfServiceKeysOff`, `TestPortalRoutes_NoDirectoryChanges` | виконано (26c, 27c) |
| 25.8-1 | Ті самі дії через API, `aldapctl dir` і вкладку `Users` у TUI (створення й редагування) | `internal/api/dir.go`, `dirdelete.go`; `cmd/aldapctl/dir.go`, `dirdelete.go`, `tui_dir.go` | `TestDirCommands`, `TestDirCommands_DeleteRestore`, `TestTUI_UsersNewAndEdit`, `TestTUI_UsersMatchCLI` | виконано (26d); панель — 25.8-2 |
| 25.8-2 | Ролі дій у панелі: перегляд — `viewer`; користувачі, членство, увімкнення, ключі SSH — `operator`; підрозділи, видалення й відновлення — `admin`; чутливі дії з кодом 2FA (TESTING 113) | `internal/webapi/server.go` (`MinRole`, `Sensitive`), `dir.go`, `dirgroups.go`; `internal/web/admin/dir.go`, `dir_user.go`, `dir_form.go`, `groups.go`, `groups_form.go`, `fields.go` | `TestRouteTable_SPEC258`, `TestDir_Roles`, `TestDirectory_RolesOfForms`, `TestDirectory_SensitiveNeedsCode`, `TestDirectory_ControlsByRole`, `TestStage27_PanelOverStandalone`, `TestStage27_GroupsAndFields`, `TestGroups_ControlsByRole` | виконано (27a, 27b) |
| 25.8-3 | Видалення й масові дії — код 2FA у підтвердженні, якщо остання перевірка старша за 5 хв (або `step_up_after`); відлік у верхньому рядку | `internal/webapi/dir.go` (`confirmUntil`), `admin.go`; `internal/web/admin/dir.go` (`startTimer`); `internal/web/ui/static/aldap.js` | `TestDir_ConfirmWindow`, `TestDirectory_Timer`, `TestGroups_DeleteNeedsCode`, `TestFields_Delete`, `TestStage27_PanelOverStandalone`, `TestStage27_GroupsAndFields` | виконано (27a, 27b) |
| 25.8-4 | Маршрути каталогу лише в `standalone`: у `proxy` і `vault` — 404 для будь-якої сесії (TESTING 114) | `internal/webapi/server.go` (`Route.Own`); `internal/web/admin/dir.go` | `TestDir_NotStandalone`, `TestDirectory_NotInOtherModes` | виконано (27a) |
| 25.8-5 | Сторінки «Каталог», форма й картка користувача; відхилена форма зберігає введене, помилка біля поля; зміна DN — попередження до виконання (TESTING 115, 116) | `internal/web/admin/dir.go`, `dir_form.go`, `dir_user.go`, `groups.go`, `groups_form.go`, `fields.go`, `templates/directory.html`, `dir_user*.html`, `dir_bulk.html`, `group*.html`, `field*.html` | `TestDirectory_FormKeepsInput`, `TestDirectory_DNChangeWarned`, `TestDirectory_BulkList`, `TestGroups_FormKeepsInput`, `TestGroups_DNChangeWarned`, `TestGroups_Members`, `TestFields_FormKeepsInput`, `TestFields_TypeConfirmed`, `TestFields_RestoreRefused`, `TestDirectory_MatchesMockups` | виконано (27a, 27b) |
| 25.8-6 | Підрозділ, що є базою пошуку профілю, не перейменовується, не переміщується й не видаляється; названо профілі | `internal/directory/ou.go` (`inUse`); `internal/webapi/dir.go` (`profiles`) | `TestOU_InUse`, `TestDir_OUInUse`, `TestDirectory_UnitInUse` | виконано (27a) |
| 25.9-5 | Масова дія в панелі завжди показує перелік і виконує саме його | `internal/directory/deletion.go` (`BulkInput.Always`); `internal/web/admin/dir.go` (`bulkCheck`, `bulkRun`) | `TestBulk_Always`, `TestDir_Bulk`, `TestDirectory_BulkList` | виконано (27a) |
| 25.9-1 | Видалення позначає запис: застосунки його не бачать, увійти не можна, запис зберігається цілим | `internal/directory/deletion.go` (`DeleteUser`, `DeleteGroup`, `mark`), `snapshot.go`, `group.go` (`liveGroupsOf`), `directory.go` (`live`) | `TestDelete_MarkAndRestore`, `TestDelete_PrimaryGroup`, `TestStage26d_DeleteRestore` | виконано (26d) |
| 25.9-2 | Відновлення одним кроком: запис, групи, власний пароль | `internal/directory/deletion.go` (`RestoreUser`, `RestoreGroup`); `internal/api/dirdelete.go` | `TestDelete_MarkAndRestore`, `TestDir_DeleteRestoreBulk`, `TestStage26d_DeleteRestore` | виконано (26d) |
| 25.9-3 | Остаточне видалення після `privacy.grace_days` | — | — | Stage 30 (`docs/DECISIONS.md` «Final deletion in `standalone`»): запис зберігається до відновлення |
| 25.9-4 | Дія над понад `privacy.mass_guard` акаунтів — лише після окремого підтвердження з переліком | `internal/directory/deletion.go` (`Bulk`, `bulkToken`, `bulkConfirmed`); `internal/api/dirdelete.go` (`409 confirm`); `cmd/aldapctl/dirdelete.go` (`confirmList`) | `TestBulk`, `TestDir_DeleteRestoreBulk`, `TestDirCommands_DeleteRestore`, `TestStage26d_DeleteRestore` | виконано (26d) |
| 29.4-1 | `[privacy]`: `controller_name`, `contact`, `grace_days`, `anonymise_after_days`, `copy_available_days`, `breach_log_days`, `postpone_max_days`, `mass_guard`, `change_notice_days`; значення у сховищі переважають файл конфігурації | `internal/config` (`Privacy`, `PrivacyRanges`, `CheckPrivacyText`); `internal/privacy` (`TermsOverride`); `internal/api/privacy.go` (`/v1/privacy/settings`); `internal/web/admin/settings.go` | `TestValidate_StandaloneRules`, `TestConfigDocsInSync`, `TestTerms_StoreOverridesConfig`, `TestTerms_Bounds`, `TestPrivacySettings_Form`, `TestWebClient_Bounds` | виконано (26d, 30b) |

## Stage 30 — SPEC §27 (персональні дані)

| ID | Вимога | Код | Тест | Статус |
|---|---|---|---|---|
| 27.1-1 | Розділ лише у `vault` і `standalone`; у `proxy` маршрутів немає (404), сховище не відкривається для нього | `cmd/aldap/privacy.go`; `internal/api/privacy.go` (`ErrNotVault`); `internal/webapi/server.go` (`Route.Privacy`) | `TestStage30b_Proxy`, `TestStage30b_Vault`, `TestPrivacy_RoutesOnlyWithTheSection`, `TestPrivacyCommands_NotVault` | виконано (30b) |
| 27.1-2 | Сторінки й дії розділу — лише `admin`; вивантаження щоразу з кодом 2FA | `internal/webapi/server.go` (`MinRole: admin`); `internal/webapi/privacy.go` (`checkCode`); `internal/web/admin/privacy.go` | `TestPrivacy_RouteRules`, `TestPrivacy_Console`, `TestPrivacy_Access`, `TestPrivacy_Menu` | виконано (30b) |
| 27.2-1 | Текст двома мовами з версіями; адміністратор редагує вступ, «Де зберігаються», «Передача за межі країни» (дефолт «Не передаються»); канали сповіщень поруч | `internal/privacy/notice.go` (`Texts`, `SetDraft`, `Publish`); `internal/web/admin/templates/notice.html` | `TestDraft_Validated`, `TestPublish_VersionsAndStale`, `TestPrivacyNotice_Draft`, `TestPrivacyNotice_MatchesMockup` | виконано (30b); дозвіл `console_edit` — Stage 32 |
| 27.2-2 | Автоматичні розділи з налаштувань: володілець і контакт, дані, джерело, мета й підстава, отримувачі, строки, права, зміни ваших даних | `internal/privacy/render.go`; `cmd/aldap/privacy.go` (`privacyBasis`, `ownFields`) | `TestRender_Sections`, `TestRender_Mockups`, `TestPeriods_Ukrainian`, `TestStage30b_Vault` | виконано (30b); назва застосунку для людей — Stage 32 |
| 27.2-3 | Без назви володільця повідомлення не публікується | `internal/privacy/notice.go` (`ErrNoController`); `internal/api/privacy.go` (`controller_required`) | `TestPublish_NoController`, `TestPrivacyCommands_NoController`, `TestPrivacyNotice_Publish`, `TestStage30b_Vault` | виконано (30b) |
| 27.2-4 | Ознайомлення — обов'язковий крок: після коду 2FA і перед обов'язковим паролем; у сценарії посилання — перед «Новий пароль»; нова версія — при наступному вході | `internal/webapi/portal.go` (`withNotice`), `privacy.go` (`StepNotice`, `handleLinkNotice`); `internal/web/portal/notice.go` | `TestPrivacy_NoticeStep`, `TestPrivacy_NoticeAfterCode`, `TestPrivacy_LinkFlow`, `TestNotice_AfterSignIn`, `TestNotice_StepsOrder`, `TestNotice_Link`, `TestStage30b_Notice` | виконано (30b) |
| 27.2-5 | Запис акаунта, версії й часу; вивантаження CSV по людині й по версії | `internal/privacy/notice.go` (`Acknowledge`, `AcksCSV`); `cmd/aldapctl/privacy.go` | `TestAcknowledge_Pending`, `TestAcksCSV`, `TestPrivacyNotice_Acknowledgements`, `TestPrivacyCommands` | виконано (30b); зберігання до знеособлення — 30e |
| 27.2-6 | `/notice` без входу; посилання в нижньому рядку, поки є чинна версія | `internal/web/portal/notice.go` (`noticePublicPage`); `templates/_frame.html` | `TestNotice_Public`, `TestStage30b_Notice` | виконано (30b) |
| 27.2-7 | Публікація — чутлива дія, `notice_published{version, by}`; зміна налаштувань позначає повідомлення застарілим | `internal/privacy/notice.go` (`Publish`, `stale`); `internal/events` (`NoticePublished`) | `TestPublish_VersionsAndStale`, `TestPrivacyNotice_States`, `TestStage30b_Notice` | виконано (30b) |
| 27.3-1 | Копія лише за запитом і рішенням адміністратора: «Сформувати» з кодом 2FA консолі, лише `admin`; самостійного вивантаження й екрана з даними на сторінці людини немає (TESTING 172) | `internal/privacy/copy.go` (`FormCopy`); `internal/webapi/privacyreq.go` (`handleCopyForm`); `internal/web/admin/privacyreq.go` (`copyForm`); `cmd/aldapctl/privacyreq.go` (`cmdPrivacyRequestCopy`) | `TestFormCopy`, `TestCopy_Console`, `TestRequests_Copy`, `TestPrivacyCopyCommands`, `TestStage30d_Standalone`, `TestStage30d_Vault` | виконано (30d) |
| 27.3-2 | Вміст: поля запису, групи, доступ, блокування з причиною, ключі SSH, запити, версії повідомлення, «Дії з вашими даними» без імені працівника, «Відомості про обробку»; без секретів і даних інших людей (TESTING 149, 168) | `internal/privacy/copydoc.go`; `cmd/aldap/privacycopy.go` (`copyData`, `ownCopyFields`, `vaultCopyFields`); `internal/vdir/access.go` (`ReplicaUserAttrs`) | `TestCopy_Mockups`, `TestCopy_Sections`, `TestStage30d_Standalone`, `TestStage30d_Vault` | виконано (30d); окремі паролі застосунків — Stage 32 |
| 27.3-3 | Один файл HTML без скриптів, стилів і зовнішніх ресурсів; мова — мова сторінки на час подання, для письмового запиту — обрана адміністратором (TESTING 168, 242) | `internal/privacy/copydoc.go`; `internal/webapi/privacyreq.go` (`writeCopy`: `attachment`, `sandbox`, `no-store`) | `TestCopy_Mockups`, `TestCopy_Console`, `TestRequests_Copy`, `TestStage30d_Standalone` | виконано (30d) |
| 27.3-4 | Копія зашифрована у сховищі `copy_available_days`; людина завантажує її один раз із паролем і кодом 2FA, якщо підключено; обірване завантаження — виконане; після завантаження чи строку копія видаляється (`data_deleted`); чужа й повторна — відмова (TESTING 138, 172) | `internal/privacy/copy.go` (`TakeCopy`, `PruneCopies`, `keptCopy`); `cmd/aldap/privacycopy.go` (`PortalCopy`); `cmd/aldap/privacylog.go` (щогодинне очищення); `internal/web/portal/requests.go` (`requestCopy`) | `TestTakeCopy_Once`, `TestPruneCopies`, `TestCopy_Portal`, `TestRequests_Copy`, `TestStage30d_Standalone` | виконано (30d) |
| 27.3-5 | Письмовий запит: копію завантажує адміністратор, щоразу з кодом 2FA і записом у журналі; копію запиту зі сторінки людини консоль не віддає (TESTING 167) | `internal/privacy/copy.go` (`ReadCopy`); `internal/webapi/privacyreq.go` (`handleCopyFile`); `internal/web/admin/privacyreq.go` (`copyFile`); `cmd/aldapctl/privacyreq.go` (`cmdPrivacyRequestDownload`) | `TestReadCopy_Letter`, `TestCopy_Console`, `TestRequests_Copy`, `TestPrivacyCopyCommands`, `TestStage30d_Standalone`, `TestStage30d_Vault` | виконано (30d) |
| 27.4-1 | Чотири типи; коментар до 1000 знаків обовʼязковий для трьох типів зі сторінки користувача, показується як текст; один відкритий запит кожного типу (TESTING 140, 163) | `internal/privacy/requests.go` (`CreateRequest`, `checkNew`); `internal/web/portal/requests.go`; `templates/request_new.html` | `TestCreateRequest_Rules`, `TestCreateRequest_OneOpenPerType`, `TestRequests_Send`, `TestRequests_Portal`, `TestStage30c_Standalone` | виконано (30c) |
| 27.4-2 | Строки за законом без налаштувань: розглянути (копія — 10 робочих днів, інші — 10 днів), виконати (раніша з +30 днів і того самого числа наступного місяця) (TESTING 164) | `internal/privacy/requests.go` (`Terms`) | `TestTerms_Law`, `TestCreateRequest_OneOpenPerType` | виконано (30c) |
| 27.4-3 | Сповіщення при поданні, за 2 робочі дні до строку розгляду і за 5 днів до строку виконання, кожне один раз, без персональних даних (TESTING 141) | `internal/privacy/requests.go` (`RemindRequests`); `cmd/aldap/privacylog.go` (`remindLoop`); `internal/events` (`DataRequestCreated`, `DataRequestReminder`); `internal/config/defaults.go` | `TestRemindRequests_Once`, `TestStage30c_Standalone`, `TestSchema_EveryKindValidates` | виконано (30c) |
| 27.4-4 | Рішення адміністратора: виконано або відмовлено з відповіддю, контактом і правом на скаргу; копію — лише відмова «не вдалося підтвердити»; імені працівника людина не бачить; закриття без відповіді — відмова (TESTING 141, 166) | `internal/privacy/requests.go` (`CloseRequest`); `internal/web/admin/privacyreq.go`; `internal/web/portal/requests.go` (`requestView`) | `TestCloseRequest_Rules`, `TestRequests_Close`, `TestRequests_View`, `TestRequests_MatchMockups`, `TestStage30c_Standalone` | виконано (30c); «Сформувати» копію — 30d (27.3-1) |
| 27.4-5 | Дата відповіді при поданні; банер «Є відповідь на ваш запит» до відкриття; листів немає; сторінка показує лише власні запити (TESTING 138, 165) | `internal/web/portal/requests.go`, `templates/account.html`, `request.html`; `cmd/aldap/privacylog.go` (`PortalRequest`) | `TestRequests_Account`, `TestRequests_View`, `TestRequests_Portal`, `TestRequests_AccountScope`, `TestStage30c_Standalone` | виконано (30c) |
| 27.4-6 | Письмовий запит для будь-якого акаунта, зокрема без доступу; обовʼязкова примітка; ті самі строки (TESTING 167) | `internal/privacy/requests.go` (`SourceLetter`); `internal/web/admin/privacyreq.go` (`letterRegister`); `cmd/aldapctl/privacyreq.go` | `TestCreateRequest_Rules`, `TestCreateRequest_LetterTime`, `TestRequests_Letter`, `TestPrivacyRequestCommands`, `TestStage30c_Standalone` | виконано (30c); копія для адміністратора — 30d (27.3-5) |
| 27.4-7 | Запит сам нічого не змінює; події без коментаря й відповіді (TESTING 140, 142) | `internal/privacy/requests.go`; `internal/events/event.go` | `TestCloseRequest_Rules`, `TestStage30c_Standalone` | виконано (30c) |
| 27.6-1 | Журнал: збирання (створення, перша поява в копії), зміна, перегляд картки, вивантаження, блокування й скидання 2FA — з роллю й метою; дія, що відповідає на запит, називає його; власні дії людини, списки, пошук і LDAP не пишуться (TESTING 149) | `internal/privacy/log.go`; `cmd/aldap/privacylog.go` (`recordData`, `historyEntries`, `attribute`, `roleOf`); `cmd/aldap/blocks.go`, `users.go`, `webpanel.go`, `vault.go` | `TestLog_EntriesAndChanges`, `TestLog_Collect`, `TestLog_ViewWindow`, `TestRequestAt`, `TestAcksCSV`, `TestStage30c_Standalone`, `TestStage30c_Vault` | виконано (30c); формування й завантаження копії — 30d (`TestFormCopy`, `TestReadCopy_Letter`, `TestStage30d_Standalone`); видалення й знеособлення — 30e |
| 27.6-2 | `proxy` з `[store]` — лише перегляди картки; без `[store]` нічого (TESTING 135) | `cmd/aldap/privacylog.go` (`recordData`); `internal/api/privacyreq.go` (`handlePrivacyLog`) | `TestStage30c_ProxyStore`, `TestProxyModeNoStore` | виконано (30c) |
| 27.6-3 | Повний запис бачить лише `admin` на картці користувача, по пʼять на сторінці; `viewer` і `operator` — `403` (TESTING 239) | `internal/webapi/server.go` (`users/{account}/log`, `MinRole: admin`); `internal/web/admin/privacyreq.go` (`cardLog`); `templates/_privacy.html` | `TestUserLog_MatchesMockup`, `TestUserLog_Pages`, `TestRequests_Access`, `TestRequests_Console` | виконано (30c) |
| 27.6-4 | Строк зберігання журналу — до кінця року плюс 12 місяців | — | — | 30e |
| 27.11-1 | «Зміни ваших даних» за `change_notice_days`: рядок на день і вид з однією з трьох фраз, без поля, значення й імені; власні дії людини не дають рядка; порожній стан з числом днів (TESTING 234) | `cmd/aldap/privacylog.go` (`PortalPrivacy`, `dataChanges`); `internal/web/portal/requests.go` (`privacy`); `templates/account.html` | `TestLog_EntriesAndChanges`, `TestRequests_Account`, `TestRequests_MatchMockups`, `TestStage30c_Standalone` | виконано (30c) |
