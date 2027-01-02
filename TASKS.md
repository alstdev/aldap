# TASKS.md — етапи реалізації ALDAP

Виконувати по порядку. Кожен етап має критерії приймання (КП). Позначати `[x]` після зеленого `make ci`.

Гілки (SPEC §24.7): етапи 26–54 зливаються в `develop`. `develop` потрапляє в `main` після аудитів: Stage 38 (етапи 26–37; версія 1.0.0 — після виправлень Stage 38q та перевірки Stage 38r), Stage 43 (блокування за адресою, довірені браузери, ключі доступу й підтвердження в застосунку), Stage 45 (SSO і весь код), Stage 49 (перегляд доступів, RADIUS і Wi-Fi), Stage 51 (`aldap-passwd`), Stage 54 (`aldap-keyholder` і зовнішній помічник) — щоразу за командою власника; між ними `main` отримує лише виправлення `proxy` і `vault`. Нумерація одна й наскрізна з 2026-12-31 (`docs/DECISIONS.md`, «One continuous numbering of the stages»). Етапи 41, 42, 46, 48 і 53: ТЗ ще не записано — не починати до узгодження з власником.

---

## Stage 0 — Каркас репозиторію
Читати: SPEC §2.2, §10; TESTING «CI», «Артефакти тестів».
- [x] `go mod init`, структура каталогів за `CLAUDE.md`, `Makefile`, `.golangci.yml`, `.github/workflows/ci.yml`, `LICENSE` (MIT), `CHANGELOG.md`, `docs/DECISIONS.md`.
- [x] `cmd/aldap version`, `cmd/aldapctl version` з ldflags.
- [x] `scripts/build.sh`, `Dockerfile` (DHI + plain), `docker-compose.yml`, `deploy/aldap.service`, `deploy/seccomp.json`.
- [x] `make licenses` → `THIRD_PARTY_LICENSES.md`; CI падає на ліцензіях поза allowlist.
- BLOCKED: `docker build --target plain` — у середовищі агента немає Docker daemon; перевіряється job `docker-plain` у CI.
- BLOCKED: `make vuln` локально — proxy середовища агента не пропускає `vuln.go.dev`; виконується в job `lint` у CI.
**КП:** `make ci` зелений на порожньому проєкті; `docker build --target plain` проходить; `shellcheck` чистий.

## Stage 1 — Конфіг і секрети
Читати: SPEC §3 (3.1–3.6, приклад 3.4 повністю); TESTING «Рівні».
- [x] `internal/config`: модель усіх секцій зі `SPEC.md §3`, `UnmarshalText` для duration, `include`, strict (невідомі ключі → помилка).
- [x] `internal/secret`: `X`/`X_file`/`X_env`, взаємовиключність, обрізання `\n`, перевірка прав файлу (warn).
- [x] Env-overlay `ALDAP_*` за схемою §3.3; мінімальний конфіг повністю з env.
- [x] `Validate()`: усі правила §3.5 (офлайн-частина). Повідомлення з шляхом до ключа (`profile.app.attrs.allow: '*' is not allowed`).
- [x] `aldap check` (офлайн), `--json` вивід.
- [x] `docs/config.md` генерується/перевіряється тестом `TestConfigDocsInSync`.
- [x] (закрито у Stage 2) синтаксис фільтрів/DN перевіряється парсерами RFC 4515/4514 з `internal/ldapfilter` через `Validator.ParseFilter/ParseDN`.
**КП:** unit-покриття `config` ≥ 85%; `aldap check` на `aldap.toml.example` — 0 помилок; тести на кожне правило валідації; тест «секрет у двох джерелах → помилка».

## Stage 2 — Парсер фільтрів і DN
Читати: SPEC §0, §4.2, §9, §12; TESTING «Рівні», «Безпека».
- [x] `internal/ldapfilter`: парсер RFC 4515 у AST (and/or/not/equality/substring/ge/le/present/approx/extensible з dnAttributes і matching rule OID), серіалізатор (канонічна нормалізація: lower-case атрибутів, стабільний порядок у and/or для `filter_norm`), escape/unescape, ліміти глибини/довжини.
- [x] Операції над AST: `Inject(and)`, `Exclude(not)`, `MapAttrs(map)`, `Walk`, `Split(executable, postfilter)` — відділити терми, які не можна виконати в upstream (computed/virtual memberOf/denied → `FALSE`).
- [x] DN: парсер/нормалізатор (RFC 4514), `IsUnder(base)`, `Rewrite(oldBase→newBase)`, RDN escape.
- [x] Fuzz-тести (`go test -fuzz`) для парсера фільтрів і DN; corpus у `testdata/fuzz`.
**КП:** покриття ≥ 90%; fuzz 2 хв без падінь; round-trip parse→serialize→parse ідентичний для corpus із 200 фільтрів (включно з AD bit-match `:1.2.840.113556.1.4.803:`).

## Stage 3 — Upstream, пул, failover
Читати: SPEC §2.1, §3.4 `[upstream.<name>]`, §5.2, §5.3; TESTING «In-memory тестовий каталог», «Failover, кеш».
- [x] `internal/upstream`: URL-парсинг `ldap://`/`ldaps://`, StartTLS, CA, SNI; пул з'єднань (сервісний bind) + окремий bind-only пул; таймаути.
- [x] Health-check (`rootdse`/`bind`/`search`), стани `up/down`, пороги, `prefer_primary`/`roundrobin`, події `upstream_down/up`.
- [x] Paged search (control 1.2.840.113556.1.4.319), referrals ігноруються (`kind=ad`), `generic` — follow вимкнено.
- [x] Мапінг кодів bind-помилок AD (52e/533/775/701/773) у `reason`.
- [x] Аудит сервісного акаунта (`audit_service_account`).
- [x] `aldap check --online`.
- [x] Абсолютні фільтри RFC 4526 ніколи не йдуть в upstream (`SerializeFilter`: false → порожній результат без запиту, true → `(objectClass=*)`).
- [x] `internal/testdir` за TESTING.md: два in-memory сервери, AD-схема з `testdata/ad.ldif`, paging, chain/bit-match, AD-коди bind, хуки (лічильники, затримка, Kill/Restart).
**КП:** інтеграційні тести на `internal/testdir` (два in-memory сервери): failover при зупинці першого, повернення на primary, paged по 2 сторінки, мапінг reason; покриття ≥ 80%. — виконано (`upstream` 92%, `testdir` 93%).

## Stage 4 — Listener і базовий проксі (без віртуалізації)
Читати: SPEC §3.4 `[server]`, `[tls]`, `[profile.<name>]`, §4.2, §4.3, §9, §12; TESTING «Транспорт», «Bind», «Сумісність».
- [x] `internal/listener` (власний BER-фронтенд на `go-asn1-ber`, див. DECISIONS; gldap лишається для testdir): `ldap`/`starttls`/`ldaps`/`ldap+starttls`, `starttls_required`, ліміти з'єднань (глобально/на IP), idle timeout, read deadline, `max_request_bytes`.
- [x] Маршрутизація → профіль; RootDSE; `cn=Subschema` мінімальний.
- [x] Bind: anonymous/client/user (нормалізація UPN/`DOMAIN\u`/sAM/virtual DN), прокидання в upstream, обнулення паролів у пам'яті.
- [x] Search прохідний: валідація base/scope, AND з `filter`, allowlist атрибутів, map, злиття кількох `bases`, дедуплікація по objectGUID/DN, sizeLimit, paged results до клієнта.
- [x] Усі write-операції/extended → `unwillingToPerform` + `op_denied`; Compare → `compareFalse` + `op_denied` (compare заборонено, бо дозволяє enumeration).
- [x] `internal/tlsutil`: вбудований CA (`gen-ca`), серверний сертифікат з SAN, auto-init, auto-renew, `cert_expiring`.
- [x] `aldap run` з graceful shutdown, SIGHUP reload (поки без hot-swap listener'ів допустимо повний перезапуск listener'ів).
- [x] (закрито у Stage 5) `mode = honeypot|mock` обслуговуються; Python `ldap3` — `TestDaemon_Ldap3`.
**КП:** e2e з `ldapsearch -x -ZZ`, `ldaps://`, `-E pr=100/noprompt` проти ALDAP→testdir; тест «запит з `telephoneNumber` поза allow → атрибут відсутній, пошук по ньому → 0 результатів без помилки»; TLS-термінація: клієнт ldaps, upstream ldap.

## Stage 5 — Віртуальний каталог
Читати: SPEC §4 (4.1–4.6), §3.4 `[profile.<name>]`; TESTING «Віртуальна база», «Bind».
- [x] `internal/vdir`: `virtual_base`, `ou=users`/`ou=groups`, переписування DN в обидва боки, `rdn_attr`, колізії RDN.
- [x] `attrs.computed` (шаблони + функції), `attrs.mask`, `objectclass.map`, пост-фільтрація по computed.
- [x] Віртуальні групи (§4.4): bases+filter ∪ ad_groups ∪ include − exclude ∩ profile.filter; `member`/`memberOf`; пошук по `(member=)`/`(memberOf=)`; `groupOfNames`/`group`/`posixGroup`.
- [x] Nested groups: AD через `LDAP_MATCHING_RULE_IN_CHAIN`, generic — рекурсія з лімітом.
- [x] Honeytokens (§4.5), `mode=honeypot`, `mode=mock` (TOML/CSV).
- [x] `user_bind.require_membership`.
- [x] `aldap check --profile X --as-client`, `POST /v1/profiles/{x}/test` (API пізніше, зараз — внутрішня функція `vdir.Directory.Test`).
- [x] Python `ldap3`-тест (перенесений зі Stage 4): `TestDaemon_Ldap3` — локальний `python3`+`ldap3` (CI), інакше Docker `python:3-slim`, інакше skip.
- OPEN: lock IP за honeytoken зберігається в `vdir.MemoryLocks` до появи rate limiter (Stage 6); пошуки з заблокованого IP не блокуються (DECISIONS).
**КП:** інтеграційні тести: сценарій застосунку (два bases, computer виключено, група `app-users` зі всіма, user bind UPN, `memberOf` у користувача); колізія RDN; computed mail; mask телефону; honeytoken bind → lock; покриття `vdir` ≥ 85%.

## Stage 6 — Події, rate limit, IDS
Читати: SPEC §3.4 `[ratelimit]`, `[ids]`, `[events]`, §6, §9, §11; TESTING «Rate limit / IDS», «Події, API, notify», «Безпека».
- [x] `internal/events`: шина, ULID, seq, кільцевий буфер, sinks stdout/file(ротація)/syslog/webhook(батчі, ретраї, HMAC, overflow policy), `hash_accounts`, редагування значень `unicodePwd`/`userPassword` у фільтрах; `docs/events.schema.json` + тест валідації кожної події.
- [x] `internal/ratelimit`: IP/акаунт token bucket + вікна невдач, lock/unlock з подіями, негативний кеш, затримки, `constant_time_bind_fail`, `lock_response`, allowlists, tarpit, lockdown (ручний/авто).
- [x] `internal/ids`: spray, stuffing, slow_brute, enumeration, recon-сигнатури, baseline/anomaly (learn), fingerprint (TLS ClientHello hash + LDAP first-packet), `attack_start/summary/end`, `session_summary`.
- [x] `/v1/indicators` модель (score = зважена сума спрацювань з decay).
- [x] Метрики `internal/metrics`.
- Закрито OPEN Stage 5: lock IP живе в `ratelimit.Limiter` (реалізує `vdir.Guard`), заблокований IP відсікається і на пошуку.
**КП:** тести: 3 невдачі → lock → 4-та не йде в upstream (mock upstream рахує виклики); негативний кеш; spray-детектор на 5 акаунтах з одним хешем; recon на `(objectClass=*)` від кореня; anomaly new_ip після learn; webhook отримує батч з валідним HMAC; overflow drop_oldest; покриття `ratelimit`,`ids`,`events` ≥ 85%; тест `TestNoSecretsInOutput`.

## Stage 7 — API, метрики, IPC
Читати: SPEC §3.4 `[api]`, §7, §11, `docs/openapi.yaml`; TESTING «Події, API, notify».
- [x] `internal/api`: усі ендпоїнти §7, OpenAPI `docs/openapi.yaml` + тест `TestOpenAPIRoutes`; токени/scopes/allow_cidrs; TLS обов'язковий поза loopback; IPC unix socket 0600 / named pipe (Windows: `go-winio`, ACL SYSTEM+Administrators; запуск на Windows — ручний чекліст `docs/windows.md`); SSE з `Last-Event-ID`; `PUT /v1/config` атомарно з бекапом; `api_call` події; `/healthz`, `/readyz`, `/metrics`.
- [x] `POST /v1/locks`, `DELETE`, `POST /v1/lockdown`, `/v1/indicators` формати `json|stix-lite|plain`.
**КП:** httptest-тести на кожен ендпоїнт і scope (403 без scope); SSE відновлення з seq; PUT config з помилкою не змінює файл; покриття ≥ 80%.

## Stage 8 — Notify
Читати: SPEC §3.4 `[notify]`, §6 (типи подій для шаблонів); TESTING «Події, API, notify».
- [x] `internal/notify`: telegram, virola (`POST /api/v1/rooms/{id}/messages`, Bearer — OPEN: шлях звірити з реальним Virola, DECISIONS), email (SMTP STARTTLS/TLS), custom webhook; шаблони, cooldown, digest під час атаки, ретраї.
**КП:** тести з httptest/smtp-mock: cooldown не шле дубль; digest агрегує; шаблони рендеряться для кожного типу події; помилка каналу → метрика + лог, не блокує шину.

## Stage 9 — Кеш і репліка
Читати: SPEC §5.1, §5.2; TESTING «Failover, кеш».
- [x] `internal/cache`: `ttl` (ключ, TTL, max_entries, stale_while_down), `replica` (повний sync, jitter, примусовий sync, `replica_age_seconds`), групи TTL для `none`.
**КП:** тест stale при всіх upstream down; replica відповідає при вимкненому upstream; user bind у replica йде в upstream; інвалідaція при reload профілю.

## Stage 10 — `aldapctl` CLI + TUI
Читати: SPEC §7, §8; TESTING «Рівні».
- [x] CLI-команди §8 через API-клієнт (IPC/TCP).
- [x] TUI (Bubble Tea): вкладки, live events, locks unlock/lock, config view/validate/apply, підтвердження, `?`.
- [x] `bundle`, `record start/stop`, `replay`, `baseline learn`. (`record start/stop` і формат `replay` — закрито у Stage 11.)
**КП:** `go test` з `teatest`/модельними тестами на навігацію та unlock; CLI golden-тести виводу; `aldapctl --help` повний.

## Stage 11 — Record/replay, shadow
Читати: SPEC §8 (`record`, `replay`), §4.2 (`shadow`); TESTING «Рівні».
- [x] `internal/record`: JSONL запис запитів (без паролів), replay проти профілю з порівнянням результатів (кількість, DN-набір) і звітом; `shadow.filter/bases` → `shadow_diff`.
- [x] Формат запису = формат replay (`record.Search`/`Read`/`Compare`, спільні з `aldapctl replay`); `POST /v1/profiles/{name}/record` і `aldapctl record start/stop` працюють (OPEN Stage 10 закрито).
- [x] Записи без паролів, токенів, cookie paged results; файл 0600, ліміт розміру з ротацією; shadow у фоні з `max_parallel`/`timeout`, не впливає на відповідь і її час (тести).
**КП:** replay на записаному corpus дає 0 diff до змін і n diff після зміни фільтра; shadow не впливає на відповідь клієнту.

## Stage 12 — Hot reload без розриву, graceful, служба
Читати: SPEC §3.6, §5.3, §10.4, §10.5; TESTING «Транспорт».
- [x] Hot-swap listener'ів (додати/прибрати порт без рестарту), атомарна заміна правил профілю, збереження стану rate limit.
- [x] Graceful drain з `unavailable` notice; `kardianos/service` (install/uninstall/start/stop), Windows named pipe ACL, Event Log. (Windows — лише cross-compile + ручний чекліст `docs/windows.md`; `aldapctl stop` — OPEN у DECISIONS.)
- [x] Rootless Podman (доручення власника): `build.sh --podman`, Quadlet `deploy/podman/aldap.container`, `docs/podman.md`, детектор `[ids.client_ip_masked]`. BLOCKED: перевірка на реальному хості з podman (у середовищі немає podman).
**КП:** тест: reload зі зміною `attrs.allow` під час активного paged search — поточний пошук завершується за старими правилами, наступний — за новими; тест drain з активним запитом.

## Stage 12b — Socket activation, PROXY protocol, сценарій застосунку
Читати: SPEC §3.4 `[profile.<name>]`, `[ratelimit]`, `[ids]`, §9; `docs/podman.md`; TESTING «Транспорт», «Rate limit / IDS».
- [x] systemd socket activation (доручення власника): успадковані сокети через `LISTEN_FDS`/`LISTEN_PID`/`LISTEN_FDNAMES` без нових залежностей; профіль прив'язується до сокета за іменем (`listen = ["systemd:app"]`); hot reload не закриває успадковані сокети. `deploy/podman/aldap-app.socket` + Quadlet з socket activation; у `docs/podman.md` — system-сервіс з `User=` для портів < 1024 з попередженням, що Podman позначає його як непідтримуваний.
- [x] PROXY protocol v1/v2 на вході, вимкнений за замовчуванням: `proxy_protocol = { enabled = true, trusted_cidrs = [...] }` на профілі; заголовок приймається лише від `trusted_cidrs`, від решти — розрив з'єднання і `insecure_config`; без `trusted_cidrs` конфіг невалідний; без нових залежностей. Документація з прикладом Traefik ≥ 3.5.2 (окремий entrypoint, TCP-роутер ``HostSNI(`*`)`` з TLS passthrough, `serversTransport` з `proxyProtocol` version 2 у file provider, посилання `@file`).
- [x] `client_ip_masked` не спрацьовує при socket activation і при довіреному PROXY protocol.
- [x] `ratelimit.allow_cidrs` звільняє лише від IP-лімітів (`ip.*`, tarpit, IP-lock), але не від `account.*` і не від IDS-детекторів по акаунтах; виправлення — у DECISIONS. (Було не так: `PreBind` пропускав заблокований акаунт з `allow_cidrs` — виправлено.)
- [x] `client_ip_masked` ігнорує адреси з `ratelimit.allow_cidrs` профілю (на додачу до `ids.client_ip_masked.ignore_cidrs`).
- [x] `docs/app-stack.md`: «Застосунок і ALDAP в одному стеку» — `ldaps://aldap:636` по внутрішній мережі, порт назовні не публікується, фіксована IP контейнера застосунку в `allow_cidrs`, `aldap` у `tls.san`, CA ALDAP у довірених застосунку.
- BLOCKED: перевірка socket activation і system-сервісу з `User=` на реальному хості з Podman/systemd (у середовищі їх немає; OPEN у DECISIONS).
**КП:** тести: профіль на успадкованому сокеті з `LISTEN_FDNAMES` обслуговує запити, reload (зміна правил і прибирання/повернення `systemd:<name>`) не закриває успадкований сокет; відсутній `systemd:<name>` → помилка старту/reload без змін; PROXY v1 і v2 від довіреної адреси — rate limit/IDS/події бачать IP із заголовка; підроблений заголовок від недовіреної адреси → розрив + `insecure_config`; `proxy_protocol.enabled` без `trusted_cidrs` → помилка валідації; сценарій застосунку: усі bind'и з однієї IP у `allow_cidrs`, перебір одного акаунта → lock акаунта (наступний bind не йде в upstream), інші акаунти працюють, IP не блокується, spray з цієї IP → `attack_start`; `client_ip_masked` мовчить для `allow_cidrs`, socket activation і довіреного PROXY, але спрацьовує для решти.

## Stage 13 — Samba AD інтеграція, DHI, реліз
Читати: SPEC §10, §13, §14; TESTING «Samba AD стенд», «CI», «Артефакти тестів».
- [x] `deploy/samba-dc/`: compose з Samba AD DC, LDIF-провізія (2 OU, CN=Users, 20 користувачів, 5 комп'ютерів, 3 групи з вкладеністю, 2 вимкнені акаунти), `make integration-samba` (`integration_samba` tag), другий DC для failover (`dc2` — незалежний DC з тим самим LDIF, не join: LIMITATION у DECISIONS, `docs/samba.md`). Паролі генерує `init.sh` у `deploy/samba-dc/secrets/` (git-ignored), LDAPS з власним CA, експорт у `testdata/samba-ca.pem`.
- [x] Повний прогін КП §13 SPEC проти Samba (`cmd/aldap/samba_test.go`): сценарій застосунку, bind UPN/sAMAccountName/DOMAIN\user/віртуальний DN, lock після 3 невдач без lockout в AD (`badPwdCount` = 3), негативний кеш, honeytoken, recon, PROXY protocol, failover dc1 → dc2 → dc1, webhook HMAC, SSE, `check --online`. CI: `.github/workflows/samba.yml` (nightly, ≤ 15 хв).
- [x] `build.sh --dhi` з перевіркою логіну, SBOM (syft), cosign-підпис (ключ або keyless після push, локально — `NO_SIGN=1`), DHI-теги закріплено (`TestDHITagsPinned`), GitHub Release workflow `.github/workflows/release.yml` з артефактами linux/windows + образ DHI у GHCR. BLOCKED: pull DHI-образів у середовищі агента (`dhi.io` недоступний) — перевіряє CI з `DHI_USERNAME`/`DHI_TOKEN`.
- [x] `docs/`: README (швидкий старт: Docker Compose, rootless Podman Quadlet, застосунок в одному стеку), app-stack.md, windows.md, security.md, api.md, events.md, samba.md, release.md, limitations.md. Перевірено з нуля: Compose (образ `plain` з цього Dockerfile, Samba-стенд), стек застосунку зі стенд-ін клієнтом, Quadlet — `quadlet -dryrun` (Podman 4.9.3). BLOCKED: реальний застосунок у стеку, Podman під systemd (немає systemd).
- [x] Усі OPEN у `docs/DECISIONS.md` закрито (CLOSED/DECIDED) або переведено в LIMITATION (`docs/limitations.md`).
**КП:** `make integration-samba` зелений; release workflow проходить у dry-run; README-сценарій відтворюється з нуля на чистій машині з Docker.

## Stage 14 — Аудит безпеки і відповідності ТЗ
Читати: усе (CLAUDE.md, SPEC.md повністю, TESTING.md, docs/DECISIONS.md, docs/security.md); обмеження «читай лише поточний Stage» не діє.
Метод: код вважається чужим і ворожим; кожна область перевіряється окремим субагентом зі свіжим контекстом; кожна знахідка підтверджується тестом, який падає до виправлення (без відтворення — «не підтверджено»); заборонено «виправляти» знахідку видаленням/послабленням тестів, лімітів, перевірок або правил CLAUDE.md.
- [x] А.1 Автентифікація: unauthenticated bind (DN + порожній пароль, RFC 4513 §5.1.2) ніколи не йде в upstream і не дає сесію; anonymous, пароль із пробілів/NUL, дуже довгий, не-UTF-8; client_bind constant-time/argon2id без витоку існування DN; один ключ rate limit/lock/негативного кешу для всіх форм акаунта (UPN/`DOMAIN\user`/sAM/віртуальний DN/регістр/юнікод-двійники/пробіли) — тест: 3 невдачі в різних формах → lock.
- [x] А.2 Ін'єкції: клієнтські значення у фільтрах до upstream (rdn_attr, віртуальний DN → реальний, require_membership, honeytoken) екрануються за RFC 4515/4514 (`*`, `(`, `)`, `\`, NUL); шаблони notify (telegram MarkdownV2, email subject/body CRLF, webhook body_template → JSON, virola content) не ламаються значеннями нападника; події JSONL/syslog не розриваються CRLF/керівними символами.
- [x] А.3 Протокол і DoS: BER (глибина, оголошена довжина > реальної, гігантські довжини, нескінченні SEQUENCE), max_request_bytes, first-packet deadline, idle timeout, max_conns_per_ip, глобальний ліміт; StartTLS — байти відкритим текстом між запитом і handshake відкидаються, повторний StartTLS, StartTLS на ldaps; PROXY protocol (підробка, по частинах, v2 TLV-сміття, відсутній від довіреного); paged cookie (прив'язка до з'єднання/профілю, не вгадується, межа пам'яті, чужа/стара → відмова); межі пам'яті (великий результат, replica, кільцевий буфер, черги webhook/notify); алгоритмічна складність (OR/вкладеність, пост-фільтрація, цикли nested groups, regex у шаблонах).
- [x] А.4 Обхід правил віртуального каталогу: base поза virtual_base, scope, аліаси, `(objectClass=*)` від кореня, `*`/`+`/`1.1`/`;binary`/`;range=`; атрибут поза allow у фільтрі → FALSE без витоку, у т.ч. всередині NOT (NOT(FALSE) не стає TRUE); computer/вимкнені/exclude_filter не прослизають через пошук, групи, bind з require_membership; compare/modify/add/delete/modrdn/extended (Password Modify, WhoAmI) — відмова; жоден шлях коду не формує write до upstream (grep + тест).
- [x] А.5 Rate limit і IDS: обхід через паралельні з'єднання, reload, різні профілі, PROXY-заголовок, IPv4-mapped IPv6; allow_cidrs звільняє лише від IP-лімітів; блок ALDAP раніше за lockout AD; lockdown/tarpit не можна використати проти легітимних клієнтів чужими руками.
- [x] А.6 TLS і секрети: мін. версія, перевірка сертифіката upstream, SNI, tls_insecure_skip_verify лише явно з WARN; права файлів CA/ключів/секретів/IPC/record/events; TestNoSecretsInOutput покриває логи, події, panic, bundle, GET /v1/config, record/replay, помилки валідації, метрики, notify, headers; обнулення секретів у пам'яті там, де заявлено.
- [x] А.7 API: кожен маршрут × кожен scope; токен у query string не приймається; allow_cidrs; без TLS поза loopback; PUT config не пише поза шляхом конфігу і не дозволяє include на довільні шляхи; SSE не вічне; розмір тіла обмежено.
- [x] А.8 Upstream: referrals не follow (SSRF); сервісний акаунт лише читання + аудит прав; LDAP signing / channel binding — задокументована поведінка проти DC з вимогою підпису (Windows Server 2025): ldaps працює, plain — коректна помилка, не мовчазний збій.
- [x] А.9 Ланцюг постачання і CI: govulncheck чистий, ліцензії за allowlist; GitHub Actions закріплені за повним SHA, `permissions:` мінімальні на кожному job, секрети недоступні з pull_request з форків; Dockerfile non-root/read-only/без shell, DHI за digest; seccomp достатній і не надмірний (тест запуску); reproducible build (-trimpath, без VCS), SBOM, підпис.
- [x] А.10 Конфіг і валідація: невідомі ключі → помилка; небезпечні комбінації → помилка/WARN за SPEC; include-glob не виходить за теку конфігу без явного дозволу.
- [x] Б. Відповідність ТЗ: `docs/TRACEABILITY.md` (кожна вимога SPEC → файл/функція → тест → статус); 49 сценаріїв TESTING.md → назва тесту або «немає»; `docs/config.md`, `docs/openapi.yaml`, `docs/events.schema.json` звірено з кодом в обох напрямках; КП §13 SPEC пункт за пунктом.
- [x] В. `docs/THREAT_MODEL.md` (активи, межі довіри, нападники, STRIDE по компонентах); `docs/AUDIT.md` (ID, серйозність, компонент, опис, відтворення — тест, виправлення — коміт або прийнятий ризик; розділ «Залишкові ризики» з ручним чеклістом для AD/Podman/Windows/застосунку); Critical/High виправлені окремими комітами `sec: <опис>` з регресійним тестом; Medium виправлені або прийняті; Low/Info перелічені.
- [x] Фінальний незалежний прохід: субагент зі свіжим контекстом отримав лише код і SPEC.md (без AUDIT.md); знайдено й виправлено FP-1 (Critical), FP-2, FP-6 (High), FP-7b (Medium); FP-8 прийнято з WARN; FP-9, FP-10 не підтверджено (`docs/AUDIT.md`, «Фінальний незалежний прохід»).
**КП:** CI зелений (локально; govulncheck/licenses/shellcheck — у GitHub CI на PR); BLOCKED: прогони fuzz і samba через `workflow_dispatch` потрібно запустити вручну (у сесії немає доступу до запуску workflow); коміт `stage-14: security audit`; PR у main з підсумком знахідок за серйозністю; PR не зливається агентом.

## Stage 15 — Очищення від персональних даних
Читати: ТЗ на очищення (етап 1), `CLAUDE.md`.
- [x] Шлях модуля без ідентифікатора облікового запису (`aldap`): `go.mod`, імпорти, `Makefile`, `.golangci.yml`, `scripts/licenses.tpl`, документація.
- [x] Образ не публікується: `release.yml` будує DHI-образ і SBOM без push; Compose використовує локальний `aldap/aldap:latest` з `pull_policy: never`; посилання на репозиторій прибрано (Dockerfile, podman-юніти, README, `docs/release.md`).
- [x] Назви робочих гілок, абсолютний шлях робочої машини, зазначення виконавця прибрано; тестове ім'я, що збігалося з іменем публічної особи, замінено на вигадане.
- [x] `scripts/check-privacy.sh`, `make privacy`, job `privacy` у CI (секрет `FORBIDDEN_TOKENS`), тести `TestCheckPrivacy_*`.
- [x] Новий репозиторій: один початковий коміт без історії, автор і комітер — службова адреса проєкту, без трейлерів.
**КП:** `make privacy` з `FORBIDDEN_TOKENS` — 0; `make test`, `make lint` зелені; `./build.sh --plain` збирає образ.

## Stage 16 — Фільтр окремого піддерева (`profile.<name>.sources`)
Читати: ТЗ етапу 2, `SPEC.md` §3.3, §4.2, §4.4, §5.1.
- [x] Golden-запис запитів до upstream для профілів без `sources` на коді до змін (`TestUpstreamRequestsGolden`, у т. ч. бази груп ширші за бази профілю й поза ними).
- [x] Конфіг: `sources = [{ base, filter }]`, валідація (DN, фільтр у межах лімітів профілю, без повторів і вкладень з фільтром, під `base_dn`, `shadow.bases`), попередження `require_membership`.
- [x] Ефективний фільтр в одному місці (`profile.Rules.Restrict`, `Outside`) на AST; `ErrNoSource` → відмова.
- [x] Застосування: пошук і читання, bind за віртуальним DN, `require_membership`, `ad_groups`, `include`, обхід generic-груп, `members.bases`, репліка, TTL-кеш, тестовий endpoint, `check --online`, API `/v1/profiles`, `aldapctl profiles`, TUI.
- [x] Тести: валідація, `Restrict`/`Compile`, сценарій Helpdesk (AD і generic, з `bases` і без), спроби обходу, оракул, інваріант «лише звуження» на згенерованих конфігах, reload із поганими `sources`, кеш, Samba AD (`TestSamba_Sources`).
- [x] Документація: `SPEC.md` 1.1, `docs/config.md`, `docs/app-stack.md`, приклади конфігів, `THREAT_MODEL`, `DECISIONS`, `TRACEABILITY`, незалежний аудит у `docs/AUDIT.md`.
- [x] Знахідки аудиту: F2 (bind `DOMAIN\user`/sAMAccountName за DN акаунта, `SPEC.md` 1.2), F1 (порівняння DN, `#hex`, групові бази) — з тестами, у т. ч. Samba (`TestSamba_UPNConfusion`).
- [x] Другий незалежний прохід: V1 (один бюджет невдач для UPN поза піддеревами), V2 (İ/ı у порівнянні DN), V3 (розміщення записів за написанням бази каталогом), V4 (mock: `:dn:`, OID, пробіли) — з регресійними тестами й мутаційною перевіркою.
- [x] Третій незалежний прохід: W1 (база фільтрованого джерела, якої каталог не знаходить чи не показує, — відмова пошуку), W2 (mock: `(attr:=v)` на DN-атрибутах і `objectCategory`, значення під усіма іменами атрибута) — з регресійними тестами й мутаційною перевіркою.
**КП:** `make ci` і `make integration-samba` зелені; golden без змін на коді з `sources`; аудит без відкритих знахідок.

## Stage 17 — Режими, власні паролі, вебконтейнери
Читати: `SPEC.md` §15–§24, `docs/DECISIONS.md` (рядки 2026-12-07), `docs/ui/README.md`.
- [x] `SPEC.md`: §15–§24, оновлені §0–§2. `CLAUDE.md`: заборони, стек, структура. `TESTING.md`: сценарії 50–97. `docs/DECISIONS.md`.
- [x] Макети `docs/ui/mockups/` (англійською й українською) і `docs/ui/README.md`.
- [x] Спільні правила в `.claude/rules/`.
**КП:** лише документація; `make privacy` — 0.

## Stage 18 — Відповідність спільним правилам
Читати: `.claude/rules/security.md`, `testing.md`, `containers.md`, `licensing.md`; `SPEC.md` §24.1–§24.2.
- [x] CI: Dependabot — щотижня, кожна екосистема, зокрема GitHub Actions; мінорні й патч-оновлення групами, оновлення безпеки окремо.
- [x] CI: сканування секретів на кожному pull request, зокрема лише з документацією (повна історія; закріплений образ або бінарник із перевіреною контрольною сумою); негативний тест на підкладеному тестовому секреті.
- [x] CI: `timeout-minutes` у кожній job; `concurrency` з `cancel-in-progress` для pull request; `persist-credentials: false` у кожному checkout, що не пушить.
- [x] CI: легкий шлях для змін лише в документації (сканування секретів, `make privacy`, перевірки документації) без пропуску обов'язкових перевірок статусу.
- [x] Compose і приклади: `mem_limit`, `cpus`, `pids_limit`, `ulimits: core: 0`; опубліковані порти 1024 і вище; у `environment:` немає секретів.
- [x] `docs/podman.md`: запуск після перезавантаження (`loginctl enable-linger`, `podman-restart.service`), права на томи (`podman unshare chown`), делегування cgroup для лімітів.
- [x] Образи: базові образи релізної збірки закріплені за digest через аргументи збірки. BLOCKED: збірка DHI-образу в сесії (потрібен доступ до `dhi.io`); шлях `--plain` перевірено.
- [x] Версія і `CHANGELOG.md`.
**КП:** `make ci`, `make privacy` зелені; golden без змін; pull request лише з документацією проходить легким шляхом; сканування секретів падає на тестовому секреті.

## Stage 19 — Нейтральні приклади і шаблони сповіщень
Читати: `SPEC.md` §12, §23.4; `docs/DECISIONS.md` «Neutral examples», «Notify templates».
- [x] Профіль-приклад `app` замість назви конкретного продукту: `SPEC.md`, `aldap.toml.example`, `docs/`, `deploy/`, `testdata/`, тести. Приклад стеку — `deploy/app-stack` і `docs/app-stack.md`, podman-юніти `aldap-app.*`.
- [x] Назва продукту лишається лише як значення `channel.type` і в описі цього шаблону сповіщень.
- [x] `channel.type = "ntfy"` за офіційною документацією сервісу (формат запиту перевірити, не вигадувати); тести з підставним сервером.
- [x] Документація: `telegram`, `virola`, `ntfy` — шаблони вебхука; чинні конфігурації працюють без змін (тест).
- [x] Версія і `CHANGELOG.md`.
**КП:** `make ci` зелений; golden без змін; пошук назви продукту в репозиторії знаходить лише шаблон сповіщень, його тести й опис.

## Stage 20 — Сховище, ключ, режими, блокування ALDAP
Читати: `SPEC.md` §15, §16, §17.4, §23; `TESTING.md` 50–62; `.claude/rules/security.md`, `architecture.md`, `licensing.md`.
- [x] `server.mode`, `ALDAP_SERVER_MODE`, `profile.<name>.auth` (локальний bind — у Stage 22), валідація.
- [x] `internal/store`: файли, шифрування записів, заголовок, контрольне значення ключа, версія схеми, заборона другого процесу.
- [x] Ключ із двох половин; `aldapctl store init|status|backup|rekey`.
- [x] `internal/keyholder`: клієнт (§16.3) з підставним сервером у тестах; `aldapctl store unlock`; стан «сховище закрите».
- [x] Блокування ALDAP: сховище, bind, пошук, віртуальні групи; `/v1/blocks`; `aldapctl user block|unblock`; події.
- [x] `TestProxyModeNoStore`; golden без змін; `TestNoSecretsInOutput` розширено на половини ключа.
- [x] Залежність `go.etcd.io/bbolt`: ліцензія, `THIRD_PARTY_LICENSES.md`, `docs/DECISIONS.md`.
- [x] Документація: `docs/vault.md` (початок), `docs/config.md`, `docs/events.md`, `docs/api.md`, OpenAPI, схема подій.
**КП:** `make ci` зелений; покриття `internal/store` і `internal/keyholder` ≥ 85%; сценарії 50–62.

## Stage 21 — Копія каталогу на диску, стан доступу, запобіжник
Читати: `SPEC.md` §5.1, §17.1–§17.3; `TESTING.md` 63–70.
- [x] Запис копії профілю в `replica.db` і завантаження при старті без upstream; службові поля акаунта; вік копії в `/v1/status` і метриці.
- [x] Стан доступу: вимкнено, строк минув, поза вибіркою; тимчасове блокування каталогу не враховується.
- [x] Запобіжник: утримання знімка, перегляд, затвердження й відхилення (`/v1/sync/{profile}/held`, `aldapctl sync review|approve|reject`), події.
- [x] Адміністративна вибірка груп `[web.admin]`.
- [x] Samba AD: вимкнений акаунт і акаунт зі строком дії.
**КП:** `make ci` і `make integration-samba` зелені; сценарії 63–70.

## Stage 22 — Власні паролі
Читати: `SPEC.md` §18, §19.1, §19.3; `TESTING.md` 71–82.
- [x] `internal/vault`: argon2id, обмеження паралельності, хеш-заглушка, перерахунок параметрів, історія.
- [x] Bind у профілі `auth = "local"`; нові причини `bind_fail`; вирівняний час відповіді.
- [x] Перехідний період: `transition_until`, перевірка в upstream для акаунтів без пароля, `TestDirectoryPasswordNeverStored`.
- [x] Політика паролів: конфігурація, зберігання у сховищі, пріоритет, перелік витоків.
- [x] Посилання для встановлення пароля: створення, перевірка, скасування, ліміт спроб; `/v1/users/*`; `aldapctl user link`.
- [x] `internal/totp` і `second_factor = "totp"` з `totp_reuse_window`.
- [x] Fuzz: розбір рядка «пароль і код», розбір коду посилання.
**КП:** `make ci` зелений; покриття `internal/vault` і `internal/totp` ≥ 85%; сценарії 71–82; зупинка upstream не заважає входу з власним паролем; bind із власним паролем у сценаріях 63 і 66 (перенесено зі Stage 21).

## Stage 23 — API ядра для вебу, адміністратори
Читати: `SPEC.md` §19.2, §19.4, §20.2, §21.1, §23; `TESTING.md` 83–90.
Етап поділено на 23a–23d (`docs/DECISIONS.md`): кожна частина — окремий pull request і версія.
**КП:** `make ci` зелений; сценарії 83–90; токен ролі `portal` не відкриває жодного виклику консолі (тест перебирає всі маршрути).

### Stage 23a — listener, сесії, аварійний адміністратор
- [x] Listener `[web]`, `[[web.client]]` з ролями, TLS.
- [x] Сесії, CSRF-токени, лічильники входів у сховищі, підвищення довіри для чутливих дій.
- [x] Вхід аварійного адміністратора (файли секретів); `aldapctl admin init|totp-show`.
- [x] Події `web_login_ok`, `web_login_fail`, `web_blocked`; виклики в `docs/openapi.yaml`; `TestOpenAPIRoutes`.
**КП:** `make ci` зелений; сценарії 83, 85, 88; 84 (строки, ідентифікатор) і 86 (аварійний адміністратор); покриття `internal/webapi` ≥ 85%.

### Stage 23b — адміністратори з каталогу, виклики консолі
- [x] Вхід адміністратора з каталогу (групи, ролі, 2FA за посиланням).
- [x] Виклики консолі за §21; `docs/openapi.yaml`; `TestOpenAPIRoutes`.
- [x] Налаштування консолі у сховищі (політика паролів, строк дії посилань, перехідний період); події `settings_changed`, `admin_action`.
**КП:** `make ci` зелений; сценарії 86 (каталог), 87, 89; 90 для викликів консолі.

### Stage 23c — виклики сторінки користувача
- [x] `[web.portal]`; виклики сторінки користувача за §22; завершення сесій після зміни пароля і блокування.
- [x] Налаштування сторінки користувача в консолі: генератор, назва організації, контакти підтримки.
**КП:** `make ci` зелений; сценарії 83 і 84 повністю, 90 повністю; токен ролі `portal` не відкриває жодного виклику консолі (тест перебирає всі маршрути).

### Stage 23d — вкладка `Users` у TUI
- [x] Вкладка `Users` у TUI.
**КП:** `make ci` зелений; дії вкладки збігаються з `aldapctl user`.

## Stage 24 — Вебконтейнер і консоль адміністратора
Читати: `SPEC.md` §20, §21; `docs/ui/README.md`, `docs/ui/mockups/*/admin-*.html`; `.claude/rules/coding.md` (вебінтерфейси), `texts.md`, `containers.md`; `TESTING.md` 91–97.
Поділено на 24a–24d (`docs/DECISIONS.md`, 2026-12-10): 24a — каркас, вхід, огляд; 24b — сторінки перегляду; 24c — дії; 24d — образ, compose, чекліст браузерів.
- [x] `cmd/aldap-web`: конфігурація, підкоманди, `healthcheck`, заголовки, cookie, `allowed_hosts`, `trusted_proxies`, ліміти. (24a)
- [x] `internal/web/ui`: таблиця стилів за макетами, меню мови й теми (`<details>`), каталоги `en` і `uk`, тест повноти каталогів. (24a)
- [x] `scripts/check-web-compat.sh` і job у CI. (24a; крок job `lint`)
- [x] Сторінки консолі за §21.3 і макетами; у `proxy` приховано все, що стосується власних паролів. (24a: вхід, підключення 2FA, огляд; 24b: користувачі, картка, блокування, події, застосунки, адміністратори, налаштування; 24c: дії, утримане оновлення, форма налаштувань)
- [x] Тести обробників: заголовки, CSRF, ролі, чутливі дії, відсутність вбудованих скриптів і стилів. (24a–24c)
- [x] Образ `aldap-web`; `deploy/compose/proxy-admin.yml`; `docs/web.md` з ручним чеклістом браузерів. (24d)
  - BLOCKED: чекліст у Chrome 109 і Firefox 115 — збірки цих версій недоступні із сесії (хости архівів браузерів заблоковано). Чекліст пройдено скриптом у поточному Chromium сесії (обидві мови, ширини 1280, 360 і 320). Потрібно: власник проходить чекліст `docs/web.md` у цих версіях або дозволяє сесії їх завантажити.
**КП:** `make ci` зелений; сторінки збігаються з макетами за виглядом і текстами обома мовами; чекліст пройдено на Chrome 109 і Firefox 115 або позначено `BLOCKED`.

## Stage 25 — Сторінка користувача, генератор, розгортання
Читати: `SPEC.md` §18.6, §22, §24; `docs/ui/mockups/*/portal-*.html`; `TESTING.md` 91–97.
Поділено на 25a–25d (`docs/DECISIONS.md`, 2026-12-10): 25a — каркас і екрани, що мають макети; 25b — скрипт, список слів, сторінка ліцензій; 25c — код 2FA під час входу, зміна пароля, підключення 2FA з QR, адреса сторінки в посиланні; 25d — приклади compose і документи.
- [x] Екрани за §22.1 і макетами; правила §22.2. (25a: вхід, встановлення пароля за посиланням, новий пароль, обліковий запис, вихід; сценарії 94, 95 і 97 для сторінки користувача. 25c: код 2FA під час входу, зміна пароля, підключення 2FA)
- [x] Скрипт: код із посилання, генератор двох видів, показ пароля, жива перевірка правил. Усе працює і без скрипта. (25b)
- [x] Власний список слів генератора (рішення власника замість списку EFF, `docs/DECISIONS.md`): 7 776 слів, тест властивостей списку; сторінка ліцензій. (25b)
- [x] QR для підключення 2FA: `rsc.io/qr`, перевірка ліцензії. (25c)
- [x] `deploy/compose/proxy.yml`, `vault.yml`; варіант із Keyholder; `docs/vault.md`, `docs/web.md`, `README`. (25d; запуск прикладів перевірено з Docker. BLOCKED: `podman compose` і справжній Keyholder — немає в сесії)
- [x] Версія і `CHANGELOG.md`. (у кожній частині; 25a — 0.15.0, 25b — 0.16.0, 25c — 0.17.0, 25d — 0.18.0)
**КП:** `make ci` зелений; три приклади compose проходять `docker compose config` і запускаються; шлях «посилання → новий пароль → вхід у застосунок» покрито тестом.

## Stage 25e — Аудит безпеки режиму `vault`
Читати: `SPEC.md` §15–§24, `TESTING.md` 50–97, `docs/THREAT_MODEL.md`, `docs/AUDIT.md`, `docs/security.md`, `docs/vault.md`, `docs/web.md`, `docs/web-api.md`, `docs/limitations.md`, `docs/DECISIONS.md` (рядки від 2026-12-07), `.claude/rules/security.md`, `containers.md`, `testing.md`; обмеження «читай лише поточний Stage» не діє.
Виконує окрема сесія, яка не брала участі в етапах 18–25. Метод: код вважається чужим і ворожим; кожна область перевіряється окремо зі свіжим контекстом; кожна знахідка підтверджується тестом, що падає до виправлення. Виправлення — лише за знахідками; нові функції не додаються. Знахідка, виправлення якої змінює поведінку, описану в SPEC, або торкається понад одного пакета, — питання власникові з варіантами до коду.
- [x] В.1 Сховище і ключ: шифрування записів і AAD, заголовок і контрольне значення, версія схеми, другий процес, права файлів, резервна копія і `rekey`; половини ключа й DEK лише в пам'яті; поведінка при пошкодженому файлі. (E-8…E-13)
- [x] В.2 Keyholder: перевірка відбитка до надсилання запиту, підпис і розбір відповіді, повтори, сховище закрите; зловмисний або підмінений сервер; розбіжність годинників. (E-14…E-16)
- [x] В.3 Копія каталогу і стан доступу: запис на диск, старт без upstream, вимкнення, строк дії, вибірка, запобіжник синхронізації (обхід малими кроками, перша синхронізація), адміністративна вибірка. (E-17…E-20; OPEN: обрізана синхронізація в `proxy`, кінцеві дати наперед)
- [x] В.4 Власні паролі: bind із власним паролем (нормалізація ідентифікатора, хеш-заглушка, час відповіді, черга хешування як DoS), перехідний період (пароль каталогу ніде не зберігається), політика й перелік витоків, історія. (E-21…E-24, E-42, V4-5, V4-8; OPEN: E-21, E-22, V4-8)
- [x] В.5 Посилання для встановлення пароля і 2FA: ентропія і зберігання коду, одноразовість, строк, ліміт спроб, призначення, витік через журнали, заголовок `Referer` і історію браузера; TOTP (повтор, вікно, лічильники), `totp_reuse_window`. (E-25, E-26)
- [x] В.6 API ядра для вебу: токени ролей і `allow_cidrs`, кожен маршрут × кожна роль, сесії (ентропія, строки, завершення після зміни пароля і блокування), CSRF і перевірка походження форми після рішення про `Referrer-Policy`, підвищення довіри для чутливих дій, лічильники входів. (E-1, E-2, E-27, E-41)
- [x] В.7 Вебконтейнер: заголовки і CSP, cookie, `allowed_hosts`, `trusted_proxies` і PROXY protocol, ліміти тіла й часу, вбудовані ресурси, відсутність вбудованих скриптів і стилів, скрипт сторінки (код із посилання, генератор, копіювання), шаблони без небезпечного виводу. (E-28…E-31, E-40)
- [x] В.8 Консоль адміністратора: вхід (аварійний і з каталогу, 2FA за посиланням), ролі й кожна дія, налаштування у сховищі, відсутність хешів і секретів у відповідях, приховування функцій `vault` у `proxy`. (E-32, E-33)
- [x] В.9 Сторінка користувача: перелік акаунтів через відповіді й час, перебір, підключення 2FA, зміна пароля, акаунт без доступу, вихід. (E-4…E-7; власний прохід — E-3, E-39)
- [x] В.10 Розгортання: `deploy/compose/proxy.yml`, `proxy-admin.yml`, `vault.yml` (мережі, секрети лише потрібним контейнерам, жодних секретів у `environment:`, обмеження, порти), образи, варіант із Keyholder. Пункти з `BLOCKED` етапу 25d (`podman compose`, справжній Keyholder) — оцінити ризик і записати ручну перевірку. (E-34…E-38. BLOCKED: `podman compose` і справжній Keyholder — ризик оцінено, ручний чекліст у `docs/AUDIT.md`)
- [x] В.11 Ланцюг постачання: нові залежності етапів 18–25 (`go.etcd.io/bbolt`, `rsc.io/qr`, `golang.org/x/crypto` та інші) — ліцензії, `govulncheck`, закріплення. (`govulncheck` — у CI і в сесії з базою `storage.googleapis.com/go-vulndb`; E-43 — toolchain go1.26.12)
- [x] В.12 Режим `proxy` не змінився: golden, `TestProxyModeNoStore`, порівняння з поведінкою версії до 2.0.
- [x] Модель загроз (`docs/THREAT_MODEL.md`): викрадений вебконтейнер кожної ролі, викрадений файл сховища, викрадена одна половина ключа, адміністратор нижчої ролі, нападник у мережі між вебконтейнером і ядром, перебір на сторінці користувача, перехоплене посилання для встановлення пароля.
- [x] `docs/AUDIT.md`: розділ «Stage 25e» (метод, знахідки за серйозністю, виправлення з тестами, залишкові ризики, ручний чекліст). `docs/TRACEABILITY.md` для §15–§24. `docs/limitations.md`.
- [x] Висновок для власника: чи можна виставляти сторінку користувача в інтернет і за яких умов (налаштування, мережа, зворотний проксі). (`docs/AUDIT.md`, «Висновок»: так, за восьми умов)
- [x] Якщо змінено код: версія і `CHANGELOG.md`. (0.18.1)
**КП:** `make ci` і `make integration-samba` зелені; жодної відкритої знахідки рівня High і вище; кожна знахідка закрита виправленням із тестом або записана як `LIMITATION` з обґрунтуванням; висновок щодо інтернету записано в `docs/AUDIT.md`.

## Stage 25f — Рішення за аудитом `vault`, встановлення з архіву, нижній рядок вебу
Читати: `SPEC.md` §3 (рядок `id_attribute`), §5.1, §15.4, §16.1, §17.1, §17.3, §18.1, §18.5, §21.1, §21.3, §22.1, §23.1, §24.6; `TESTING.md` 151–162; `docs/DECISIONS.md` (рядки 2026-12-11 і 2026-12-12); `docs/AUDIT.md` (E-17, E-21, E-22, В.3, В.5, В.8, V4-8); `docs/limitations.md`; `docs/release.md`; `docs/ui/README.md`; `docs/ui/mockups/*/admin-overview.html`, `portal-licenses.html`.
Рішення власника від 2026-12-12 закривають шість відкритих пунктів аудиту 25e. Кожне виправлення має тест, що падає до нього. Записи цих пунктів у `docs/limitations.md` прибираються, у `docs/AUDIT.md` пункти позначаються «закрито в 25f». Нові функції, крім названих тут, не додаються.
- [x] E-17: синхронізація копії, обрізана лімітом розміру каталогу, — невдача в обох режимах (§5.1). Рішення власника дозволяє цю зміну режиму `proxy` (правило 8 `CLAUDE.md`); запити до каталогу не змінюються, golden-файли теж.
- [x] В.3: попередження про кінцеві дати (§17.3): подія `sync_expiry_warning`, сповіщення; знімок не утримується.
- [x] В.5, В.8: посилання для акаунта з роллю в консолі — лише роль `admin` (§18.5, §21.1): у консолі кнопки немає, API відповідає `403`; `aldapctl user link` — так само.
- [x] E-21: відмови без власного пароля, без 2FA і з блокуванням ALDAP — як невідоме ім'я, ключ зі станом акаунта (§18.1). `TestUpstreamRequestsGolden` і `TestProxyModeNoStore` без змін.
- [x] E-22: bind під іншим ім'ям заблокованого акаунта — рахунок за поданим іменем і адресою, затримка невідомого імені, без хешу (§18.1).
- [x] V4-8: `[[upstream]] id_attribute` (§3, §16.1, §17.1): ключ записів, перенесення ключів із подією `store_keys_migrated`, попередження в `aldap check` і на «Огляді», акаунт без атрибута не має доступу.
- [x] Встановлення з архіву вихідного коду (§24.6): `docs/install.md` (англійською, як інші документи); розділ `README` «Releases» замінено на «Install from a source archive»; збірка `make build` і `build.sh` у теці без `.git` проходить; job CI збирає бінарники й образ `--plain` з розпакованого `git archive HEAD` у порожній теці. Крок перевірки номера коміту (`unzip -z` архіву з GitHub) перевірити на справжньому архіві; якщо коментаря з комітом немає — крок прибрати й записати в `docs/DECISIONS.md`.
- [x] `release.yml`: лише `workflow_dispatch`, без кроку публікації релізу; `docs/release.md` переписано (релізів немає, що робить ручний запуск); `docs/TRACEABILITY.md` і `TESTING.md` «CI» — відповідно.
- [x] Нижній рядок консолі (§21.3): `ALDAP <версія ядра>` і «Ліцензії» на кожній сторінці після входу; версія `aldap-web`, якщо інша, і попередження на «Огляді»; сторінка ліцензій консолі за макетом `admin-licenses.html` (сесія потрібна, будь-яка роль; перелік і тексти — спільні зі сторінкою користувача, один код).
- [x] Нижній рядок сторінки користувача (§22.1): «Умови користування» за `web.portal.terms_url` (TOML, `ALDAP_*`, «Налаштування» консолі; лише `https://`, інакше помилка конфігурації або форми), посилання з `rel="noopener noreferrer"`; без адреси посилання немає. Версії немає.
- [x] Новий макет `admin-licenses.html` (обидві мови; показано власникові 2026-12-12): рамка `admin-overview.html` без поточного пункту меню; вміст `portal-licenses.html` без «Назад», ширина до 640 px, вступ «…з яких складається ця консоль…» / «…this panel is made of…»; нижній рядок на всю ширину під меню й вмістом — `ALDAP 0.19.0` і «Ліцензії» (`aria-current="page"`), 14 px, колір `--muted`, межа зверху `--line`. Рядок у `docs/ui/README.md`.
- [x] Макети: той самий нижній рядок консолі в усіх макетах `admin-*` після входу, «Умови користування» в нижньому рядку макетів `portal-*` (з прикладом адреси); обидві мови; тести порівняння з макетами зелені. Тексти: `Licences` / «Ліцензії», `Terms of use` / «Умови користування».
- [x] Документація: `docs/config.md`, `docs/events.md`, `docs/cache.md`, `docs/vault.md`, `docs/web.md`, `docs/limitations.md`, `docs/AUDIT.md`, OpenAPI (якщо змінено виклики).
- [x] Версія 0.19.0 і `CHANGELOG.md`. (0.19.0)
**КП:** `make ci` і `make integration-samba` зелені; сценарії 151–162; шість рядків OPEN від 2026-12-11 закрито кодом із тестами; збірка з архіву без `.git` у CI зелена; `release.yml` без автоматичних тригерів.

## Stage 26 — `standalone`: власний каталог
Читати: `SPEC.md` §25, §28.1, §29; `TESTING.md` 98–112; `docs/DECISIONS.md` (рядки 2026-12-10 «Standalone», рядки 2026-12-12 «Stage 26»); `.claude/rules/architecture.md`, `security.md`.
Поділено на 26a–26d (`docs/DECISIONS.md`, 2026-12-12): 26a — конфігурація режиму, `directory.db`, модель каталогу, API і `aldapctl dir` для підрозділів, користувачів і груп, подія `dir_changed`; 26b — знімок для профілів, пошук, `memberOf`, bind із власним паролем, стан доступу, функції `vault` у `standalone`; 26c — власні поля, поля для Linux, ключі SSH; 26d — позначка на видалення й відновлення, масові дії, вкладка `Users` у TUI, `docs/standalone.md`. Кожна частина — окремий PR у `develop` і мінорна версія.
- [x] `server.mode = "standalone"`, `[directory.local]`, `[directory.posix]`, валідація (зокрема заборона `[[upstream]]` для профілів). (26a: режим, `base_dn`, `unique_mail`, заборона `[[upstream]]` — виконано; 26b: `member_of`, профілі — виконано; 26c: `[directory.posix]` — виконано; 26d: `[privacy]` лише `grace_days` і `mass_guard` — виконано)
- [x] `internal/directory`: `directory.db`, підрозділи, користувачі, групи з вкладеністю, власні поля, `entryUUID`, номери `uidNumber`/`gidNumber` без повторної видачі, історія змін запису. (26a: усе, крім полів і номерів — виконано; 26b: `memberOf` — виконано; 26c: поля, номери — виконано)
- [x] `directory.db` шифрується так само, як інші файли сховища (рішення власника 2026-12-12): той самий формат, шифрування кожного значення наявним шаром `internal/store`, права 0600, файл створюється лише в `standalone`; `aldapctl store backup` копіює його узгоджено з рештою файлів, відновлення повертає каталог повністю. Тести, що падають без шифрування: сирі байти файлу не містять ПІБ, пошти, логіна, назви групи (і значення власного поля — з 26c); запис, перенесений в інший розділ чи під інший ключ, не розшифровується; резервна копія без обох половин ключа не відкривається. (26a)
- [x] Знімок каталогу для профілів у формі копії каталогу; пошук, `memberOf`, bind із власним паролем, стан доступу (вимкнено, строк дії, блокування тут). (26b; `virtual_base` поки обов'язковий — OPEN у `docs/DECISIONS.md` 2026-12-13)
- [x] Поля для Linux і ключі SSH: класи, шаблони, перевірка ключів. (26c; `posixGroup` справжніх груп через профіль — OPEN у `docs/DECISIONS.md` 2026-12-13)
- [x] Позначка на видалення й відновлення; підтвердження масових дій. Остаточне видалення — у Stage 30 (§27.5). (26d)
- [x] API `/v1/dir/*`, `aldapctl dir`, вкладка `Users` у TUI, події `dir_changed`. (26a: підрозділи, користувачі, групи, подія — виконано; 26c: поля — виконано; 26d: видалення, відновлення, масові дії, TUI — виконано)
- [x] `TestNoDirectoryOutsideStandalone`; golden і тести `vault` без змін; `TestNoSecretsInOutput` розширено. (26a–26d)
- [x] Документація: `docs/standalone.md` (початок), `docs/config.md`, `docs/api.md`, `docs/events.md`, OpenAPI, схема подій. Версія і `CHANGELOG.md`. (у кожній частині; 26a — 0.20.0, 26b — 0.21.0, 26c — 0.22.0, 26d — 0.23.0, виконано)
**КП:** `make ci` зелений; покриття `internal/directory` ≥ 85%; сценарії 98–112; інтеграційний тест: клієнт LDAP отримує користувачів, групи й `memberOf` з власного каталогу і входить із власним паролем.

## Stage 27 — `standalone`: сторінки консолі
Читати: `SPEC.md` §25.8, §21, §20; `docs/ui/README.md`, `docs/ui/mockups/*/admin-*.html`; `.claude/rules/coding.md` (вебінтерфейси), `texts.md`; `TESTING.md` 113–117.
Поділено на 27a–27c (`docs/DECISIONS.md`, 2026-12-13): 27a — «Каталог», форма й картка користувача, масові дії; 27b — «Групи» і «Поля»; 27c — самообслуговування на сторінці користувача. Кожна частина — окремий PR у `develop` і мінорна версія.
- [x] Макети нових сторінок англійською й українською в `docs/ui/mockups/` у стилі наявних: «Каталог», форма користувача, «Групи», «Поля». Скриншоти — власникові до початку коду. (показано й схвалено 2026-12-12; додатково — код 2FA і відлік, 2026-12-13)
- [x] Виклики консолі в API ядра для вебу; ролі й чутливі дії за §25.8. (27a: підрозділи, користувачі, членство, ключі, видалення й відновлення, масові дії, вікно коду 2FA; 27b: групи, члени груп, власні поля — виконано)
- [x] Сторінки за макетами; у `proxy` і `vault` їх немає (маршрути — 404). (27a: «Каталог», форма й картка користувача, підтвердження масових дій; 27b: «Групи», «Поля» — виконано)
- [x] Самообслуговування на сторінці користувача (рішення власника 2026-12-12): макет показати власникові до коду; ключі SSH (`[directory.posix] self_service_keys`, §25.6) і власні поля з властивістю «Людина змінює сама» (§25.5) з підтвердженням паролем і кодом 2FA, якщо його підключено. Ключ і властивість додаються разом зі сторінкою. (27c; макет схвалено 2026-12-12 — виконано)
- [x] Каталоги `en` і `uk`; перевірка сумісності браузерів. (у кожній частині; 27a, 27b, 27c — виконано)
- [x] Версія і `CHANGELOG.md`. (у кожній частині; 27a — 0.24.0, 27b — 0.25.0, 27c — 0.26.0)
**КП:** `make ci` зелений; сторінки збігаються з макетами обома мовами; сценарії 113–117.

## Stage 28 — Перенесення, зміна пароля через LDAP, NT-хеш
Читати: `SPEC.md` §26, §18; `TESTING.md` 118–130; `docs/DECISIONS.md` (рядки 2026-12-10 «Migration», «LDAP password change», «NT hash»).
Поділено на 28a–28e (`docs/DECISIONS.md`, 2026-12-13): 28a — імпорт LDIF і CSV, імпортовані хеші, `aldapctl dir import` і `dir apply`; 28b — імпорт із сервера LDAP і AD, збереження пароля під час входу, примусова зміна пароля; 28c — зміна пароля через LDAP і NT-хеш; 28d — сторінка «Імпорт» консолі: перевірка файлу чи сервера, звіт, підтвердження, імпорт; 28e — розділ «Паролі перенесених користувачів» у звіті, стани перенесених користувачів, NT-хеші в «Налаштуваннях». Кожна частина — окремий PR у `develop` і мінорна версія. Макети показано й схвалено 2026-12-13.
- [x] `internal/migrate`: імпорт LDIF і CSV, сухий прогін, `--apply`, `--update`, `dir apply`.
- [x] Імпорт з LDAP і AD: `[migration]`, мапінг, дерево, групи з вкладеністю, повторний запуск без дублікатів.
- [x] Збереження пароля під час входу до `capture_until`; позначка «потрібна зміна»; `TestDirectoryPasswordNeverStored` у `vault` без змін.
- [x] Імпортовані хеші дозволених схем і їх заміна після входу; відмова від слабких схем у звіті.
- [x] Зміна власного пароля через LDAP (`ldap_password_change`): Password Modify і заміна `userPassword`; fuzz розбору запиту.
- [x] `[vault.nt_hash]`: обчислення, зберігання, видалення при виході з групи й вимкненні; попередження в `aldap check`.
- [x] Сторінка консолі «Імпорт» (макет — власникові до коду). (28d: перевірка, звіт, підтвердження, імпорт; 28e: розділ «Паролі перенесених користувачів» з останнім днем збереження паролів, стани перенесених користувачів у списку й на картці, NT-хеші в «Налаштуваннях»)
- [x] Samba AD: імпорт зі стенда і збереження пароля під час входу (`TestSamba_Migration`).
- [x] Залежності для перевірки хешів: ліцензії, `THIRD_PARTY_LICENSES.md`. Версія і `CHANGELOG.md`. (у кожній частині; 28a — 0.27.0, 28b — 0.28.0, 28c — 0.29.0, 28d — 0.30.0, 28e — 0.31.0)
**КП:** `make ci` і `make integration-samba` зелені; покриття `internal/migrate` ≥ 85%; сценарії 118–130.

## Stage 29 — `standalone`: розгортання і сервери Linux
Читати: `SPEC.md` §29.6, §24, §25.6; `TESTING.md` 131–134; `.claude/rules/containers.md`.
Поділено на 29a–29c (`docs/DECISIONS.md`, 2026-12-13): 29a — `deploy/compose/standalone.yml`, його конфігурації, тести й перший старт у `docs/web.md`; 29b — підключення застосунку й сервера Linux у `docs/standalone.md`, перевірка входу на сервер Linux у контейнері; 29c — тест відновлення під навантаженням, навантажувальний тест, `docs/limitations.md`, `docs/THREAT_MODEL.md`. Кожна частина — окремий PR у `develop`; версія підвищується в частині, що змінює те, що доходить до користувачів.
- [x] `deploy/compose/standalone.yml` за вимогами §24.2; `docker compose config` і запуск. (29a — 0.32.0; запуск у сесії з образами `plain`: усі сервіси здорові, bind застосунку, вхід у консоль)
- [x] `docs/standalone.md`: підключення застосунку, підключення сервера Linux (приклад налаштувань клієнта каталогу й ключів SSH; перевірити за офіційною документацією, не вигадувати), перенесення, резервна копія. (29b: підключення застосунку й сервера Linux — 0.32.1; 29c: перенесення й резервна копія в контейнерах, обидві процедури виконано з прикладом `standalone.yml`)
- [x] Тест відновлення: резервна копія під навантаженням → новий екземпляр → каталог і паролі на місці. (29c — `TestStage29_RestoreUnderLoad`)
- [x] Перевірка входу на сервер Linux із власного каталогу в контейнері; якщо в сесії неможливо — `BLOCKED` з точним переліком кроків для власника. (29b — `make integration-linux`, `TestLinux_Server`: Ubuntu 24.04 LTS, SSSD і OpenSSH у контейнері; вхід ключем і паролем, відмова вимкненому, вилученому з групи, чужому й ключу з кешу SSSD)
- [x] Навантажувальний тест: 10 000 користувачів, 1 000 груп; результат у `docs/standalone.md`. (29c — `make integration-load`, `TestLoad_TenThousand`; виправлено base-пошук `vdir.Own`, `GOMEMLIMIT` у прикладі)
- [x] `docs/limitations.md`, `docs/THREAT_MODEL.md`. Версія і `CHANGELOG.md`. (29c — 0.32.2)
**КП:** `make ci` зелений; сценарії 131–134; чотири приклади compose проходять `docker compose config`.

## Stage 30 — Персональні дані
Читати: `SPEC.md` §27, §22, §29.1–§29.4; `docs/legal.md`; `TESTING.md` 135–150, 163–172, 234–242; `.claude/rules/texts.md`, `security.md`.
Поділено на 30a–30f (`docs/DECISIONS.md`, 2026-12-14): 30a — рішення, ТЗ і документи, макети, без коду; 30b — `internal/privacy`, повідомлення з версіями й ознайомленням, `/notice`; 30c — журнал дій з персональними даними, блоки сторінки облікового запису, запити; 30d — копія даних; 30e — строки, заплановане й остаточне видалення; 30f — реєстр, інциденти з даними, «Відповідність», `aldapctl privacy`, `docs/privacy.md`. Кожна частина — окремий PR у `develop`; 30a версії не підвищує, 30b–30f — мінорна версія кожна. Обсяг — мінімум закону (`docs/DECISIONS.md` «Personal data: the minimum of the law»).
- [x] Формат копії даних (§27.3): один файл HTML без скриптів, стилів і зовнішніх ресурсів; без нових залежностей. (30a)
- [x] Макети англійською й українською: повідомлення як обов'язковий крок і без входу, блоки «Запити щодо даних» і «Зміни ваших даних», банер «Є відповідь на ваш запит», подання запиту, відповідь і відмова, завантаження копії, сам файл копії; консоль адміністратора — «Персональні дані» з розділами «Запити», «Заплановане видалення», «Інциденти з даними», «Повідомлення», «Відповідність», письмовий запит, «Сформувати копію», налаштування, журнал дій на картці. (30a; `docs/ui/README.md`; показано власникові до коду)
- [x] Звірити статті `docs/legal.md` з офіційними текстами; OPEN «Articles of the personal data law» закрито: норми України звірено 2026-12-14, рядки GDPR позначено ⁉️. (30a)
- [x] `internal/privacy`: повідомлення з версіями, автоматичними розділами й текстом адміністратора (вступ, «Де зберігаються», «Передача за межі країни»); ознайомлення як обов'язковий крок після входу й у сценарії посилання; записи про ознайомлення та їх вивантаження з кодом 2FA; `/notice`; посилання в нижньому рядку сторінки користувача; пункт меню «Персональні дані» для `admin`; ключі `[privacy]` §29.4. (30b)
- [x] Журнал дій з персональними даними (§27.6, зокрема `proxy` з `[store]`); блоки «Запити щодо даних» і «Зміни ваших даних» (§27.11); запити: чотири типи, один відкритий кожного типу, строки за законом, сповіщення, банер відповіді, письмовий запит, закриття. (30c)
- [x] Копія даних лише за запитом: «Сформувати» з кодом 2FA, один файл HTML, зашифроване зберігання, одне завантаження з паролем і 2FA, видалення після завантаження чи строку. (30d)
- [x] Строки, строк на помилку, заплановане видалення, «Відкласти», утримання масового видалення, події; остаточне видалення з переписуванням файлу сховища. Тест: кожна фонова задача, що видаляє дані людей, пише подію; задача без події — помилка тесту. (30e)
- [x] Реєстр обробки; інциденти з даними з відліком 72 годин; сторінка «Відповідність»; `aldapctl privacy`; `docs/privacy.md`. (30f)
- [x] Кожна дія консолі з 30b–30f — і в CLI (`aldapctl privacy`) у тому самому PR (§29.9, заборона 17); TUI прибрано в Stage 33.
- [x] Версія і `CHANGELOG.md` — у кожній частині 30b–30f.
**КП:** `make ci` зелений; покриття `internal/privacy` ≥ 85%; сценарії 135–150, 163–172, 234–242; у `proxy` без `[store]` нових маршрутів і файлів немає; людині не надсилається жоден лист.

## Stage 31 — Узгодження консолі й CLI; правки після розгортання `vault` 0.19
Читати: `SPEC.md` §8, §9 (обмін ключами TLS), §21, §29.2, §29.3, §29.9, §3 (`disabled_filter`), §17.2, §25.6, §25.7, §16.1 (копії за розкладом), §24.2 (tmpfs), §32 (правки); `TESTING.md` 186–193, 209–213, 221–233, 243–244; `docs/DECISIONS.md` (рядки 2026-12-14 і 2026-12-15); `CLAUDE.md` (заборона 17); `.claude/rules/*`.
Великий етап: сесія ділить на PR сама (пункт 9 «Робочого циклу»); застосунки в консолі й дозволи (§32.11) — окремим PR.
Поділено на 31a–31g (`docs/DECISIONS.md`, 2026-12-15; поділ старої 31e на 31e і 31f — рішення власника 2026-12-15): 31a — оновлення залежностей і дій CI, рішення власника за планом етапу; 31b — макети англійською й українською всіх нових і змінених сторінок етапу, «консоль адміністратора» в українських документах (§32.8), без коду; 31c — без змін сторінок: `docs/parity.md`, `TestParityMatrix`, `aldapctl settings get|set`, обмін ключами TLS, `gidNumber`, `disabled_filter`, `virtual_base`, копії за розкладом, тека сокета й Podman, причини недоступності й відмова каталогу службовому обліковому запису в ядрі (§32.4); 31d — один 2FA, пароль консолі, пароль адміністратора без застосунків, сторінки до входу, шапка сторінки користувача (§32.1, §32.2, §32.5–§32.8); 31e — вимкнені акаунти й сліди діяльності, «Втратили доступ», таблиці «Адміністраторів» за ролями, «Огляд» і «Перевірити зараз», сторінки входу, коли каталог відмовляє службовому обліковому запису, п'ять дій консолі (ручне блокування, lockdown, індикатори, навчання базової лінії, примусова синхронізація), кінець збереження паролів під час перенесення в CLI (§32.3, §32.4); 31f — застосунки й люди, технічні логіни, перевірка профілю в консолі, `user_fields`, `dateOfBirth` (§32.9, §32.10, §25.3); 31g — застосунки в консолі й дозволи (§32.11). Кожна частина — окремий PR у `develop`; 31a — патч-версія, 31b версії не підвищує, 31c–31g — мінорна версія кожна; макети власникові на погодження не показуються (`docs/DECISIONS.md`, «Mockups are not shown to the owner»). Наступну частину сесія починає лише за командою власника.
- [x] Першим PR: оновлення залежностей і дій CI (changelog кожного оновлення проти того, що використовує ALDAP); Dependabot — `target-branch: develop` (`docs/DECISIONS.md` 2026-12-15). (31a)
- [x] `docs/parity.md`: матриця «дія адміністратора × API / консоль / CLI / TUI», складена з коду; кожен виняток — з причиною (§29.9); стовпець TUI — без вимоги до Stage 36. (31c)
- [x] `TestParityMatrix`: дія без рядка матриці або рядок без дії в коді — помилка; так само для винятків; консоль і CLI — однаково, TUI — лише звіт. (31c)
- [x] Закрити прогалини консолі й CLI за матрицею: у CLI немає `aldapctl settings get|set`; у консолі — те, що є лише в CLI й не є винятком. Прогалини TUI — Stage 36. 31c: `aldapctl settings`, `settings set`, `user link-revoke` (API `/v1/settings`, `DELETE /v1/users/{account}/link`). 31d: адміністратори консолі (`GET /v1/admins`, `aldapctl admins`). 31e: у консолі ручне блокування, lockdown, індикатори, навчання базової лінії, примусова синхронізація; у CLI `aldapctl dir capture` (`/v1/dir/import/capture`). 31f: у консолі перевірка профілю (`/apps/test`). 31g: у CLI перехідний період застосунку (`aldapctl app transition`, §32.11) (рішення власника 2026-12-15, `docs/DECISIONS.md`, «Console gaps of the parity matrix», «Split of 31e»).
- [x] Нові й змінені сторінки консолі й сторінки користувача йдуть за наявним дизайном; макети 31b (`docs/ui/mockups/stage-31/`) остаточні, на погодження власникові не показуються (рішення власника 2026-12-15, заборона 16).
- [x] Обмін ключами TLS (§9): тест, що жоден `tls.Config` ядра, вебу, `aldapctl`, клієнтів upstream і Keyholder не задає `CurvePreferences`; обмін ключами кожного з'єднання (клієнти, upstream) — у події чи метриці й на «Огляді» консолі. Якщо стандартна бібліотека цього не дає — рядок OPEN у `docs/DECISIONS.md`. (31c: тест, метрики й `session_summary`; 31e: «Огляд» консолі)
- [x] `gidNumber` віртуальної групи `posixGroup` з однієї групи власного каталогу (§25.6); `docs/standalone.md` замість ручного номера. (31c)
- [x] `[[upstream]] disabled_filter` для `kind = "generic"` (§3, §17.2): `vault` — за копією, `proxy` — під час bind; попередження `aldap check` і «Огляду» консолі. (31c; 31e: попередження «Огляду»)
- [x] `virtual_base` обов'язковий у `standalone` (§25.7): тест 211, якщо його ще немає; `docs/standalone.md`. (31c)
- [x] Резервні копії за розкладом (§16.1, `[store.backup]`): запис і ротація, події, час останньої копії в консолі, TUI і `aldapctl`, попередження; приклади `vault.yml` і `standalone.yml` з увімкненими копіями; пункт «Відповідності» позначається автоматично; строк зберігання копій — у повідомленні про обробку даних і реєстрі (§27); `docs/vault.md`, `docs/standalone.md`. (31c; 31e: час останньої копії на «Огляді» консолі)
- [x] Тека сокета під Podman (§24.2): `/run/aldap` без `uid=`/`gid=` і без теки, відкритої на запис усім, — іменований том у Compose, власний механізм Podman у Quadlet і `docs/podman.md`; перевірка на Podman 4.9.3 у CI (раннер `ubuntu-24.04`) на кожному PR і щоночі; `docs/limitations.md`, `docs/podman.md`. (31c)
- [x] Один 2FA на людину (§32.1): одна модель, походження `link`/`self`, вхід акаунта з роллю на сторінку лише з кодом, перехід старих даних. (31d)
- [x] Окремий пароль консолі адміністратора (§32.2), без перехідного періоду; кроки оновлення. (31d)
- [x] Вимкнені акаунти й сліди діяльності (§32.3): синхронізація, `include_disabled`, позначка діяльності, «Втратили доступ», таблиці «Адміністраторів» за ролями. (31e)
- [x] Причина недоступності каталогу і зупинка bind службового облікового запису після відмови облікових даних (§32.4); `aldap check` по контролерах; відмова каталогу службовому обліковому запису — ніхто не входить, вхід за копією лише з `on_service_refusal = "use_copy"` у `[directory]` чи профілі; мережева недоступність у `vault` — за копією. (31c — ядро, API, CLI, TUI, події; 31e — «Перевірити зараз», «Огляд» із причиною, сторінки входу консолі й «тимчасово недоступно» сторінки користувача)
- [x] Пароль адміністратора без застосунків (§32.5); сторінки до входу без режиму (§32.6); шапка, підпис і нижній рядок сторінки користувача (§32.7); назва «консоль адміністратора» (§32.8). (31d; зміна підпису шапки в консолі — 31g, група дозволів `portal` §32.11)
- [x] Застосунки й люди в консолі: колонка й картка, сторінка застосунку, технічні логіни (§32.9); поля людини `user_fields` (§32.10); `dateOfBirth` (§25.3), зокрема `aldapctl dir field adopt dateOfBirth` для власного поля з такою назвою. (31f)
- [x] Окремим PR: застосунки в консолі й дозволи на редагування, закріплене сповіщення, технічний пароль застосунку (§32.11). (31g)
- [x] Документація (`docs/api.md`, `docs/config.md`, `docs/vault.md`, `docs/standalone.md`, OpenAPI), версія і `CHANGELOG.md`. (31c–31g)
**КП:** `make ci` зелений; сценарії 186–193, 209–213, 221–233, 243–244; `TestParityMatrix` зелений; кожен виняток має причину.

## Stage 32 — Окремі паролі для застосунків
Читати: `SPEC.md` §31 (зокрема §31.8–§31.11), §18, §19.3, §22, §27.2, §27.3, §27.6, §27.7, §29.4, §29.9, §32.11; `TESTING.md` 214–220, 245–255; `docs/DECISIONS.md` (рядки 2026-12-14 «Per-application passwords», «Stage numbers 32–37»; 2026-12-18 «Breached password lists by link», «Password age», «Expired passwords, must change and the expiry API», «Change-password link with the name after `#`», «Cloudflare in front of the user page»); `docs/AUDIT.md` («Висновок: чи може сторінка користувача дивитися в інтернет»); `CLAUDE.md` (заборони 16, 17); `.claude/rules/*`.
Наявна поведінка не змінюється: дефолт профілю — основний пароль; сховище лише доповнюється.
Поділено на 32a–32f (`docs/DECISIONS.md`, 2026-12-18, «Splitting Stage 32»): 32a — ядро окремих паролів: сховище, ключі профілю й `aldap check`, bind, події, копія даних і реєстр, видалення разом з обліковим записом (§31.1–§31.3, §31.6, §31.7); 32b — керування: API, сторінка користувача «Паролі застосунків», консоль, CLI, TUI, відкликання під час скидання пароля, макети (§31.4, §31.5); 32c — списки зламаних паролів за посиланням (§31.8); 32d — строк дії паролів, банер, перелік і плитка, атрибути `shadow*` (§31.9 без «треба змінити»); 32e — «треба змінити», звірка пароля зі списком зламаних після входу, загальна подія для каналів, API `passwords:read` (§31.9); 32f — посилання з іменем після `#`, тест у Chromium, документація §31.10, §31.11. Кожна частина — окремий PR у `develop` з мінорною версією.
- [x] Макети англійською й українською, якщо сесії вони потрібні (заборона 16; власникові на погодження не показуються): «Паролі застосунків» на сторінці користувача — перелік, задати, згенерувати (показ один раз), відкликати, час останнього входу; у консолі — окремі паролі акаунта з відкликанням. (32b)
- [x] Сховище (§31.6): записи окремих паролів під ключем акаунта й імені профілю; міграція лише додає. (32a)
- [x] Профіль (§31.2): `password`, `app_password`, `title`; перевірки `aldap check`. (32a)
- [x] Bind (§31.3): `per_profile`, `main_or_per_profile` (два обчислення хешу), 2FA за `second_factor`, ліміти й події як для основного пароля. (32a)
- [x] Сторінка користувача (§31.4) і керування (§31.5): API, консоль, TUI, CLI (паритет §29.9); відкликання під час скидання пароля адміністратором; блокування, вимкнення, видалення акаунта. (32b)
- [x] Персональні дані (§31.7): копія даних і реєстр; видалення разом з обліковим записом. (32a)
- [x] Список зламаних паролів за посиланням (§31.8): `breached_urls`, завантаження лише HTTPS із перевіркою сертифіката, заборона внутрішніх адрес (зокрема після переспрямування й розв'язання імені), розклад, збережена копія в теці стану, старт без мережі, межі 256 МіБ, `breached_max_entries`; консоль (група `policy`), CLI, API; події без повного посилання. (32c)
- [x] Строк дії паролів (§31.9): `max_age`, `console_max_age`, `profile.<name>.app_password_max_age` (дефолт — вимкнено), `expire_warning`; увімкнення не прострочує наявні паролі раніше за `expire_warning`; банер, перелік і плитка в консолі; атрибути `shadow*`; після строку — лише зміна. (32d)
- [x] «Треба змінити» (§31.9): «Вимагати зміну» (консоль, CLI); звірка пароля зі списком зламаних після кожного вдалого входу (`breached_on_sign_in`, дефолт `"warn"`: позначка, банер, плитка, загальна подія `breached_passwords_found` для каналів); API `passwords:read` із записом у журнал дій з персональними даними й реєстр обробки. (32e)
- [x] Посилання з іменем після `#` (§31.10): підстановка в поле входу, перевірка значення, прибирання з адресного рядка, `autocomplete`; тест у справжньому браузері (Chromium), зокрема через переспрямування `/password` → вхід. (32f; посилання `aldap-passwd` — у Stage 50)
- [x] Документація: формат посилання §31.10; приклади джерел списку з ліцензіями (§31.8); абзац «Не рекомендовано» про сторонні проксі, що розшифровують трафік (§31.11) у `docs/vault.md` і `docs/standalone.md`; NIST SP 800-63B-4 про строк дії. (32c, 32d, 32f)
- [x] Документація (`docs/vault.md`, `docs/standalone.md`, `docs/config.md`, `docs/api.md`, OpenAPI, `docs/parity.md`, `docs/events.schema.json`), версія — мінорне підвищення, `CHANGELOG.md`. (32a–32f)
**КП:** `make ci` зелений; сценарії 214–220, 245–255, 258; golden і поведінка профілів з `password = "main"` без змін; без нових ключів строку дії паролів не змінюється нічого; `TestNoSecretsInOutput` охоплює окремі паролі й посилання на списки; `TestParityMatrix` зелений.

## Stage 33 — Прибрати TUI; CLI отримує дії консолі
Читати: `SPEC.md` §33.1, §33.2, §29.9, §8, §2.2; `TESTING.md` 259–264; `docs/parity.md`; `CLAUDE.md` (заборона 17); `docs/DECISIONS.md` (рядки 2026-12-19 «TUI removed», «Stage order 33–48», «Access to the server and the IPC socket», «The CLI gets the actions of the console»).
Нових можливостей для людей етап не додає; поведінка ядра, консолі й сторінки користувача не змінюється.
Поділено на 33a–33b (`docs/DECISIONS.md`, 2026-12-19, «Splitting Stage 33»): 33a — вилучення TUI, поле секрету на `golang.org/x/term`, матриця без стовпця TUI, «Хто має доступ до сервера» (§33.1); 33b — дії консолі в CLI й маршрути API для них (§33.2). Кожна частина — окремий PR у `develop` з мінорною версією.
- [x] Вилучити TUI (§33.1): команда `tui`, її файли й тести в `cmd/aldapctl`; `aldapctl` без команди показує довідку. (33a)
- [x] Поле секрету без відлуння — `golang.org/x/term` (ліцензію перевірити `go-licenses report`, рядок у `THIRD_PARTY_LICENSES.md`); залежності `charmbracelet` і непрямі, що стали зайвими, прибрати (`go mod tidy`); тест, що їх немає. (33a)
- [x] `docs/parity.md` без стовпця TUI; `TestParityMatrix` звіряє API, консоль і CLI. (33a)
- [x] CLI отримує дії консолі (§33.2): `aldapctl app add|set|password|delete|export`, `aldapctl admin link|link-revoke` (лише IPC-сокет), `aldapctl licenses`; рядки матриці без винятку. (33b; «Відкликати посилання» в консолі — Stage 34)
- [x] Документація: `docs/aldapctl.md`, `docs/standalone.md`, `docs/podman.md`, `docs/api.md`, OpenAPI, `README`; `docs/security.md` — розділ «Хто має доступ до сервера»; рядок у `docs/THREAT_MODEL.md`. (33a — згадки TUI, розділ і рядок; 33b — нові команди й маршрути)
- [x] Версія — мінорне підвищення, `CHANGELOG.md`. (33a — 0.49.0, 33b — 0.50.0)
**КП:** `make ci` зелений; сценарії 259–264; у `go.mod` немає `charmbracelet`; golden `proxy` без змін; `TestParityMatrix` зелений.

## Stage 34 — Консоль уміє все: дозвіл сервера, чернетки, захист сесії
Читати: `SPEC.md` §33.3–§33.10, §36.5, §20, §21, §27.6, §29.9, §32.11; `TESTING.md` 265–287, 342; `CLAUDE.md` (заборони 8, 10, 11, 12, 15, 17, 18); `.claude/rules/security.md`; `docs/THREAT_MODEL.md`; `docs/DECISIONS.md` (рядки 2026-12-19 «The console does everything: three levels», «Server permission: a request with a code», «Critical changes are approved on the server», «Drafts of the console», «Secrets in the console», «Console session bound to the address and to a browser key», «Server-only actions», «Decoys in the console»).
Режим `proxy` без `[store]` і сторінка користувача не змінюються. Нові сторінки — за наявним дизайном (заборона 16). Поділ на частини сесія обирає сама (робочий цикл, пункт 9); порядок: спершу захист сесії, потім запити й дозвіл, чернетки, критичні зміни, решта дій.
Поділено на 34a–34f (`docs/DECISIONS.md`, 2026-12-20, «Splitting Stage 34»): 34a — захист сесії консолі (§33.7); 34b — запити, дозвіл сервера, рівні й сторінки перегляду рівня 3 (§33.3, §33.4); 34c — чернетки й значення консолі (§33.6, §33.9); 34d — критичні зміни (§33.5); 34e — решта дій (§33.3, §33.8); 34f — сторінки налаштувань і підказки (§33.10). Кожна частина — окремий PR у `develop` з мінорною версією. Пояснення режимів підтвердження (сценарій 343) перенесено в Stage 37 (`docs/DECISIONS.md`, 2026-12-20, «Explanation of the approval modes in Stage 37»).
- [x] Захист сесії консолі (§33.7): адреса; ключ сесії в браузері, продовження лише підписом, заміна cookie; підпис дії для запиту й застосування; перевірка в ядрі; сторінка входу без JavaScript пояснює вимогу; перевірка на браузерах §20.6 і запис у ручному чеклісті. 34a: усе, крім підпису дії на сторінках (перевірку в ядрі зроблено; сторінки — разом із запитом у 34b і чернеткою в 34c); поточний Chromium — `make browser`. 34b: підпис дії на формах запиту (`form[data-sign]`), `TestBrowser_ConsolePermitRequest`. 34c: підпис застосування чернетки над її гешем, зокрема зі сторінки свіжого коду 2FA. Браузери §20.6 — за баг-трекерами браузерів, без ручної перевірки (`docs/DECISIONS.md`, «Non-extractable key in IndexedDB on the supported browsers», DECIDED 2026-12-20): ключ ECDSA, який не можна експортувати, зберігається в IndexedDB у Firefox від 93, у Safari від 11 і в Chrome від 65. Приватні вікна й Safari 16 не перевірено: якщо ключ не зберігся, вхід відмовляє з поясненням; кроки 14 і 15 ручного чекліста `docs/web.md`. Firefox і WebKit для Playwright у сесії не встановлюються (їхній хост заблоковано).
- [x] Запити й дозвіл сервера (§33.4): види `session` і `change`, коди, ліміти, строк; `aldapctl request list|show|approve|reject|revoke` лише через IPC-сокет; прив'язка дозволу до сесії, адреси й ключа; `permit_max`. (34b: усе для виду `session`; 34d: вид `change`)
- [x] Рівні (§33.3): рівень кожної дії й кожного ключа конфігурації в коді й у `docs/parity.md`; сторінки рівня 3 — перегляд конфігурації з походженням ключів, токени API, приманки; без дозволу — жодного сліду цих даних, зокрема рядків секретів і приманок на сторінці застосунку; перевірка застосунку без дозволу не позначає приманку й здіймає тривогу. (34b: рівень кожної дії в `webapi.Routes` і стовпці «Рівень» `docs/parity.md`, `TestParityMatrix`; «Конфігурація сервісу» з походженням ключів, що охоплює й токени, приманки й мережі; сторінка й перевірка застосунку. 34d: клас і критичність кожного ключа (`config.ConsoleKey`). 34f: без дозволу ключ рівня 3 — лише назва й підказка, без значення й походження, однаково для заданого й незаданого (§33.10; `docs/DECISIONS.md`, «Keys of level 3 by name without the permission»))
- [x] Чернетка (§33.6): сховище (міграція лише додає), автозбереження, незалежність від дозволу й сесії, перевірка, версія конфігурації, видалення зі свіжим кодом 2FA; `aldapctl draft list|show|delete`. (34c; `TestBrowser_ConsoleDraft`)
- [x] Значення консолі для будь-якого ключа поза ключами запуску (§33.6, §33.9): походження `console`, «Повернути значення файлу», `aldapctl console values|reset`; `console_read_only` вимикає всі значення, не видаляючи. (34c; критичні зміни відхиляються до 34d)
- [x] Критичні зміни (§33.5): один список у коді; застосування лише підтвердженим запитом `change` з точною різницею; заміна секрету без показу значення. (34d; список переглянуто — `docs/DECISIONS.md`, OPEN; `TestStage34d_*`, `TestChange_*`, `TestDraft_Change*`)
- [x] Решта дій (§33.3, §33.8): перезавантаження конфігурації, «Зробити копію сховища зараз», запис запитів застосунку, архів діагностики й файл запису (журнал дій з персональними даними), «Повторити отримання ключа сховища». (34e; також скасування посилання адміністратора й `aldapctl store backup-now`; `TestStage34e_*`, `TestService_*`, `TestRecord_*`, `TestRecording_*`, `TestDiagnostics_Download`)
- [x] Сторінки налаштувань (§33.10): усі ключі розділу зі значенням, походженням і підказкою; підказки `en` і `uk` для кожного ключа з тестом; пояснення режимів підтвердження до «Зрозуміло» окремо для кожного адміністратора. (34f: «Конфігурація сервісу» і сторінка застосунку — усі ключі, «Не задано» для порожніх (`Config.ViewAll`, `Profile.AllSettings`); «Налаштування» — походження під кожним полем (`origins`); 449 підказок у `[keyhint]` обома мовами, `TestKeyHints_Complete`, `TestView_AllKeys`, `TestProfile_AllSettings`, `TestSettings_Origins`, `TestSettingOrigins`, `TestConfigPage_Hints`. Пояснення режимів підтвердження — Stage 37)
- [x] Події (§33.8) у `docs/events.schema.json`; сповіщення без персональних даних. (34a: `web_session_ended`; 34b: `server_request`, `admin_action` `config_view`; 34c: `config_changed`, `admin_action` `draft_delete`, `draft_review`; 34d: `server_request` вид `change`, дія `invalidated`; 34e: `admin_action` `config_reload`, `store_backup`, `store_unlock`, `admin_link_revoke`, `record_start`, `record_stop`, `record_download`, `record_replay`, `diagnostics_download`; 34f: нових подій немає)
- [x] `TestNoSecretsInOutput` охоплює сторінки й відповіді рівня 3, чернетки, `request show`. (34b: перегляд конфігурації, сторінка застосунку, відповіді IPC-сокета — `TestStage34b_ServerPermission`; 34c: чернетка у вебі й `aldapctl draft`, значення консолі — `TestStage34c_Draft`, `TestDraftCommands`; 34d: різниця запиту `change` у вебі, `request show` і подіях — `TestStage34d_Change`, `TestRequestCommands_Change`; 34e: архів діагностики консолі — `TestNoSecretsInOutput_ConsoleBundle`, `TestStage34e_Diagnostics`; 34f: усі ключі конфігурації й застосунку — `TestView_AllKeys`, `TestProfile_AllSettings`, `TestAppPage_Level3`)
- [x] `docs/THREAT_MODEL.md`: украдена сесія, захоплений вебконтейнер, шкідлива програма в браузері адміністратора — що стримує і що лишається (§33.7); `docs/security.md`, `docs/web.md`, `docs/web-api.md`, `docs/aldapctl.md`, `docs/config.md`, `docs/parity.md`, OpenAPI.
- [x] Версія — мінорне підвищення в кожній частині, `CHANGELOG.md`. (34a — 0.51.0, 34b — 0.52.0, 34c — 0.53.0, 34d — 0.54.0, 34e — 0.55.0, 34f — 0.56.0)
**КП:** `make ci` зелений; сценарії 265–287, 342; `make browser` — сценарії ключа сесії й чернетки; golden і `TestProxyModeNoStore` без змін; `TestParityMatrix` зелений, винятки — лише §33.9 і сторінки самої консолі; `TestNoSecretsInOutput` зелений.

## Stage 35 — Блокування за неактивність і в межах застосунку
Читати: `SPEC.md` §34, §38, §9 (`[ratelimit]`), §10, §6, §27.6, §31.9, §32.3, §27.7, §29.9, §32.11; `TESTING.md` 288–296, 344–349, 354–357; `docs/app-stack.md`; `CLAUDE.md` (заборони 5, 8); `docs/DECISIONS.md` (рядки 2026-12-19 «Lock for inactivity», 2026-12-20 «Lock scope per application», 2026-12-21 «Sign-in history for support and security», «Own sign-ins on the user page»).
Лише `vault` і `standalone`; без нових ключів не змінюється нічого. Нові сторінки й елементи — за наявним дизайном (заборона 16).
Поділено на 35a–35f (`docs/DECISIONS.md`, 2026-12-21, «Splitting Stage 35»): 35a — три лічильники облікового запису й місце блокування в подіях, консолі й CLI (§38.1, §38.4); 35b — адреса в межах застосунку, зняття блокування в одному застосунку, сторінка користувача (§38.2, §38.3); 35c — блокування за неактивність у ядрі (§34.1, §34.2); 35d — попередження, повернення доступу, консоль, CLI, сторінка користувача, `GET /v1/inactivity` (§34.3–§34.5); 35e — історія входів у сховищі, відбори в API і CLI (§38.5); 35f — історія входів у консолі й вивантаження (§38.5). Кожна частина — окремий PR у `develop` з мінорною версією.
- [x] Ключі (§34.1, §34.3, §34.4): `[vault.policy] inactive_lock_after`, `app_inactive_after`, `inactive_warning`; `profile.<name>.inactive_after`, `inactive_warning`, `inactive_restore`; перевірки `aldap check`; місце в дозволах консолі (§34.5). 35c: ключі й перевірки; 35d: ключі в «Налаштуваннях», на сторінці застосунку, в `aldapctl settings set` і `app set`.
- [x] Блокування облікового запису й зняття доступу до застосунку за позначкою діяльності (§34.1, §34.2); винятки для технічних логінів, службового облікового запису й аварійного адміністратора; відлік після ввімкнення. 35c: відмова до перевірки пароля без звернення до каталогу (`bind_blocked`); правило застосунку `mode = "proxy"` потребує копії каталогу; події `account_inactive_locked`, `app_access_inactive`; сховище — схема 14.
- [x] Попередження (§34.3): банер, перелік і плитка, стани в API для зовнішньої системи сповіщень. 35d: `GET /v1/inactivity`, право `inactivity:read`; `inactive_warning = "off"` — без попередження.
- [x] Повернення доступу (§34.4): консоль, CLI, сторінка користувача з кодом 2FA. 35d: також `POST /v1/users/{account}/restore-access`; обліковий запис із роллю консолі повертає лише адміністратор.
- [x] Події, фільтр і перелік у консолі, CLI (§34.5); реєстр обробки й копія даних. 35d: події `account_inactive_restored`, `app_access_restored`; `aldapctl inactivity`.
- [x] Документація (`docs/vault.md`, `docs/standalone.md`, `docs/config.md`, `docs/api.md`, OpenAPI, `docs/parity.md`, `docs/events.schema.json`, `docs/privacy.md`), версія — мінорне підвищення, `CHANGELOG.md`. 35c–35d: версії 0.59.0, 0.60.0.
- [x] Лічильники облікового запису (§38.1): у застосунку, усього, у каталозі; ключі `account_total.*`, `account_directory.*`; попередження `aldap check` переходить на `account_directory.max_failures`. 35a: блокування лічильника каталогу — 35 хв (довше за вікно спостереження каталогу); сторінка користувача входить у лічильники «усього» й «у каталозі», консоль — ні.
- [x] Адреса (§38.2): різні облікові записи в одному застосунку, новий дефолт; блокування лише в застосунку. 35b: вхід у вебі рахує кожне ім'я з адреси один раз.
- [x] Події, консоль, CLI, сторінка користувача (§38.3); сумісність наявних файлів (§38.4); `docs/app-stack.md`, `docs/security.md`, `docs/config.md`, `docs/TRACEABILITY.md` (G-05, K-R4, V-07). 35b: зняття одного блокування (застосунок, усі, каталог) в API, консолі й CLI; сторінка користувача показує блокування; фікстура порога блокування каталогу (сценарій 346).
- [x] Історія входів (§38.5): зберігання у сховищі `privacy.signin_history_days` (міграція лише додає), розділ «Входи» на картці користувача, відбори на «Подіях», ті самі відбори в `aldapctl events` і `GET /v1/events`, вивантаження лише для `admin`, записи в журналі дій з персональними даними, реєстр обробки; `docs/privacy.md`, `docs/api.md`, OpenAPI, `docs/aldapctl.md`, `docs/parity.md`. (35e: зберігання, строк і прохід видалення, відбори API і CLI, запис у журналі за відбором людини, реєстр, знеособлення — виконано; 35f: розділ «Входи», відбори на «Подіях» з посиланнями з рядка, вивантаження CSV для `admin` зі свіжим кодом 2FA, `after` у внутрішньому виклику консолі — виконано; версії 0.61.0, 0.62.0)
**КП:** `make ci` зелений; сценарії 288–296, 344–349, 354–357; golden і `TestProxyModeNoStore` без змін; `TestParityMatrix` зелений.

## Stage 36 — 2FA для `proxy` і паролів каталогу у `vault`
Читати: `SPEC.md` §35, §4.3, §15.1, §18.1, §18.2, §18.4, §18.5, §19, §22, §24.1, §27.3, §27.7, §31.2, §31.9, §32.3, §38.5; `TESTING.md` 297–309, 393–404; `CLAUDE.md` (заборони 8, 9, 11, 15, 19); `docs/DECISIONS.md` (рядки 2026-12-19 «2FA for directory passwords», «Separator of the password and the code», «Enrolling 2FA without an ALDAP password», «User page in `proxy`»; 2026-12-21 «User page with the directory password in vault», «History in the copy of data» (DECIDED), «Web health check behind a reverse proxy»).
Профілі без нових ключів не змінюються; `proxy` без `[store]` не змінюється зовсім. Нові сторінки — за наявним дизайном (заборона 16).
Поділено на 36a–36f (`docs/DECISIONS.md`, 2026-12-21, «Splitting Stage 36»): 36a — роздільник `@` для власних паролів, перевірка стану вебконтейнера, «Ваші входи» в копії даних (§35.3, §24.1, §27.3); 36b — `second_factor` для `auth = "upstream"`, bind, роздільник для паролів каталогу, підказка про застосунок, що повторює вхід (§35.1–§35.3); 36c — посилання «підключити 2FA» у `vault` і `proxy`, скидання й стан 2FA в `proxy` (§35.4); 36d — сторінка користувача в `proxy`, один екран входу паролем каталогу, вікно самопідключення (§35.4, §35.5); 36e — розділ персональних даних у `proxy` і облік втрати доступу (§27.1, §27.5, §32.3, §35.5); 36f — сторінка користувача `vault` паролем каталогу, підсумкова документація (§35.7). Кожна частина — окремий PR у `develop` з мінорною версією.
- [x] `second_factor = "totp"` для профілів `auth = "upstream"` (§35.1): перевірки валідації, зокрема `totp_reuse_window` і клієнт сторінки користувача. (36b)
- [x] Bind (§35.2): код перевіряється до звернення в каталог; один bind у каталозі на вхід; крок коду використано лише після вдалого bind; причини відмов. (36b)
- [x] Роздільник `@` (§35.3): власні паролі — обидва прочитання, правило паролів, «треба змінити» для наявних; паролі каталогу — одне прочитання. (36a — власні паролі, 36b — паролі каталогу)
- [x] Підключення 2FA (§35.4): посилання «підключити 2FA» для людини (консоль і CLI), вікно самопідключення, вхід на сторінку користувача паролем каталогу, повторне підключення після скидання. (36c — посилання, скидання; 36d — вікно і вхід паролем каталогу)
- [x] Сторінка користувача в `proxy` (§35.5): вхід на одному екрані, 2FA, розділ персональних даних (§27.1); переклади `en` і `uk`. (36d — вхід і 2FA, 36e — розділ персональних даних і облік втрати доступу)
- [x] `TestDirectoryPasswordNeverStored` — нові шляхи; `TestNoSecretsInOutput`. (36b — bind, 36c — посилання, 36d — сторінка користувача)
- [x] Підказка про застосунок, що повторює вхід (§35.1); події (§35.6) у `docs/events.schema.json`. (36b — підказка й `totp_replayed`, 36c — походження в `totp_enrolled` і `totp_reset`, призначення `totp` посилання, 36d — вікно, `totp_self_enrolled`)
- [x] Сторінка користувача `vault` паролем каталогу (§35.7): `[web.portal] password = "aldap" | "directory"`; персонал — лише власний пароль ALDAP; власний пароль лише пропонується; перехідний період для застосунків, зокрема `per_profile`; прибирання власного пароля адміністратором (консоль і CLI); попередження про ризик; переклади `en` і `uk`. (36f)
- [x] Історія входів у копії даних (§27.3, §38.5): розділ «Ваші входи» — лише записи людини за строк зберігання; переклади `en` і `uk`. (36a)
- [x] Перевірка стану вебконтейнера за зворотним проксі (§24.1, 36a): ім'я з власного сертифіката `[tls] cert`, звірка сертифіката, `base_url` не впливає; тест, що падає до виправлення; рядок у `docs/web.md`, яке ім'я має бути в сертифікаті.
- [x] Реєстр обробки; `docs/vault.md`, `docs/web.md`, `docs/config.md`, `docs/api.md`, OpenAPI, `docs/parity.md`, `docs/privacy.md`, `docs/events.md`, `docs/THREAT_MODEL.md`; версія — мінорне підвищення, `CHANGELOG.md`. (36a–36f; реєстр — 36e)
**КП:** `make ci` зелений; сценарії 297–309, 393–404; golden і `TestProxyModeNoStore` без змін; `TestDirectoryPasswordNeverStored` і `TestParityMatrix` зелені.

## Stage 37 — Підтвердження входу
Читати: `SPEC.md` §36, §39.1, §39.2, §39.10, §33.7, §33.10, §35, §9, §19, §22, §23.4, §27.2, §27.3, §27.7, §27.8, §29.9, §31.9; `TESTING.md` 310–324, 343, 350–351, 358–366; `docs/legal.md`; `CLAUDE.md` (заборони 5, 9, 11, 15, 19, 20); `docs/DECISIONS.md` (рядки 2026-12-21 «User page session protection», «Trusted browsers: learning mode», «Trusted system», «Legal check of browser keys»; 2026-12-19 «Sign-in approval», «Who approves a sign-in», «Approval link», «ALDAP sends nothing to people», «Approval fatigue»).
Профілі без нових значень `second_factor` не змінюються. Нові сторінки й елементи — за наявним дизайном (заборона 16).
Етап поділено на 37a–37e (`docs/DECISIONS.md`, 2026-12-22); кожна частина — окремий PR у `develop` і мінорна версія:
- 37a (0.69.0) — захист сесії сторінки користувача (§36.6); сценарій 358 і частина 359 про пароль застосунку;
- 37b (0.70.0) — довірені браузери, режим «Навчання» (§39.2), інформування й право (§39.10); 360–363;
- 37c (0.71.0) — підтвердження входу «після» (§36.1–§36.4), консоль і CLI; 310–313, 315–320, 322–324, частина 359 про підтвердження;
- 37d (0.72.0) — режим «наперед» (§36.5), пояснення режимів (§33.10); 343, 350, 351, частина 359 про вікно;
- 37e (0.73.0) — API підтверджень, `identify_by`, `pairing`, `docs/trusted-system.md` (§36.3, §36.7); 314, 321, 364–366; завершення етапу.
- [x] Значення `approve` і `totp_or_approve` (§36.1): утримання відповіді bind, строк, повтор протягом 30 секунд, `approve_by`, `approve_timeout`, розпізнавання коду для паролів каталогу.
- [x] Захист від «втоми» (§36.2): ліміти, пауза, «Це не я», межа одночасних очікувань, скасування за розривом з'єднання.
- [x] Сторінка користувача (§36.3): «Запити на вхід», оновлення списку, сповіщення браузера з відкритої сторінки, посилання `/approve#…`, перелік підключених систем.
- [x] API (§36.3): права `approvals:read` і `approvals:decide`, `GET /v1/approvals`, рішення; `admin` та IPC рішень не приймають; консоль і CLI — перегляд і скасування.
- [x] Події (§36.4) у `docs/events.schema.json`; сповіщення адміністраторам без персональних даних.
- [x] Персональні дані (§36.4): реєстр обробки, повідомлення про обробку, копія даних.
- [x] `docs/web.md`, `docs/web-api.md`, `docs/api.md`, OpenAPI, `docs/config.md`, `docs/parity.md`, `docs/privacy.md`, `docs/THREAT_MODEL.md`; версія — мінорне підвищення, `CHANGELOG.md`.
- [x] Режими «після» і «наперед» (§36.5): `approve_mode`, `approve_ahead`, вікно для одного застосунку, входи у вікно на сторінці користувача, «Це не я», відмова без вікна з записом «Була спроба входу».
- [x] Пояснення режимів підтвердження на сторінці налаштувань застосунку (§33.10, перенесено зі Stage 34): «Зрозуміло» окремо для кожного облікового запису адміністратора, підказка й «Як це працює» біля `approve_mode`.
- [x] Захист сесії сторінки користувача (§36.6): заміна cookie; підпис ключа й та сама адреса для дій другого фактора.
- [x] Режим «Навчання» довірених браузерів (§39.2): секція `[trusted_browsers]`, дефолт `"learn"` для сторінки користувача й консолі, ключ лише після входу з паролем і 2FA, ліміт і строк простою; `"on"` до Stage 40 — помилка валідації.
- [x] Інформування й право (§39.10): сталий рядок у повідомленні про обробку даних, запис браузера лише після ознайомлення, пункт «Відповідності», рядок під формою входу консолі, реєстр обробки, копія даних; `docs/legal.md` — ст. 5(3) Директиви 2002/58/EC і WP29 Opinion 04/2012 (⁉️ там, де офіційний текст не прочитано) і звірена редакція Закону № 2297-VI (37b: офіційні сайти із сесії не відкриваються, звірено вебпошуком, ⁉️).
- [x] Довірена система (§36.7): `identify_by` токена, прив'язка `pairing` на сторінці користувача, `docs/trusted-system.md` без назв продуктів.
**КП:** `make ci` зелений; сценарії 310–324, 343, 350–351, 358–366; golden `proxy` без змін; `TestParityMatrix` і `TestNoSecretsInOutput` зелені.

## Stage 37f — Вигляд і тексти сторінки користувача
Читати: `SPEC.md` §40, §20.3–§20.6, §21.2, §22, §32.6, §32.7, §32.11, §33.10, §35.4, §35.5, §35.7, §31.10; `docs/portal-look.md` повністю; `docs/ui/README.md`; `TESTING.md` 405–418, 420–426; `CLAUDE.md` (заборони 9, 12, 15, 16, 17); `docs/DECISIONS.md` (рядки 2026-12-22 «Look of the user page», «Two styles of the user page», «The wall of `glass`», «Limits of the settings of the look», «Names of passwords», «Hint under the user name»).
Окрема сесія після 37e і до аудиту Stage 38: аудит перевіряє вже новий вигляд. Логіка входу, порядок полів і вигляд консолі не змінюються. Етап поділено на три PR (пункт 9 «Робочого циклу»), кожен — своя мінорна версія:
- 37f-1 (0.74.0) — одна розмітка полів, стиль `plain` на всіх сторінках, `style` (лише `plain`), `color`, `background`, налаштування сторінки користувача в `proxy`, `golang.org/x/crypto`; 405 (вигляд), 406–410.
- 37f-2 (0.75.0) — назви паролів, підказки під паролем і під іменем, вхід у консоль; 405 (підказки), 411–418. Зливається після того, як власник переглянув знімки сторінок.
- 37f-3 (0.76.0) — стиль `glass`, перевірки `check-web-compat.sh`, ручний чекліст; 420–426; завершення етапу.
- [x] Вигляд за `docs/portal-look.md` (стиль `plain`) на всіх сторінках користувача: вхід (пароль, код 2FA, помилка, недоступний каталог, перехідний період), обліковий запис, новий пароль, посилання, підключення застосунку-автентифікатора (QR), паролі застосунків, запити щодо даних, повідомлення про обробку, ключі SSH, «Запити на вхід», підключені системи, сторінки помилок. Правила стилів — лише під класом сторінки користувача.
- [x] Вхід, обидва кроки: шапка посередині, картка на шнурку; решта сторінок без шнурка (§40.2).
- [x] Одна розмітка полів для обох стилів («Fields» у `docs/portal-look.md`): зміна розмітки — у першому PR, щоб `glass` її вже не чіпав.
- [x] `[web.portal] style`, `color` і `background` (§40.3): перевірка значень, атрибути сторінки, обидві теми; зразки в консолі; CLI; тест контрасту всіх пар.
- [x] Група `portal` консолі й CLI у `proxy` зі сторінкою користувача (§40.6).
- [x] Стиль `glass` (§40.2, §40.3; розділ «Glass» у `docs/portal-look.md`) на тих самих сторінках: тло, скло, поля з назвою всередині, суцільна картка без розмиття, менша прозорість і більший контраст; тест контрасту з прозорістю. Розмиття — лише значеннями в самому правилі, не через змінну CSS.
- [x] `scripts/check-web-compat.sh`: `backdrop-filter` без `-webkit-` поруч і `backdrop-filter` зі змінною CSS — знахідки; випадки в `--self-test`.
- [x] Ручний чекліст у `docs/web.md`: `glass` у Safari на iPhone і Mac (зокрема 18), у Firefox, у Chrome 109 і на слабкому комп'ютері (прокручування без ривків). Те, чого сесія не може перевірити сама, — у звіті сесії.
- [x] Назви паролів (§40.4): одна назва для кожного пароля в каталогах `en` і `uk` сторінки користувача й консолі; `directory_password_name`; підказка під паролем за станом ядра; плашку перехідного періоду прибрано; текст застосунку каже, який ще пароль він приймає від людини зараз.
- [x] Підказка під іменем (§40.5): `username_hint`, `username_hint_text`, постійне попередження біля свого тексту, звірка з іменами копії каталогу з підтвердженням у консолі й CLI, попередження «Огляду» для тексту з файлу; приклад імені прибрано зі сторінки користувача і входу в консоль.
- [x] Підказки входу в консоль — §21.2.
- [x] Макети `docs/ui/mockups/{en,uk}/portal-*` приведено до стилю `plain`: вони мають розмітку продукту і його таблицю стилів.
- [x] Макети `portal-*` і `admin-sign-in*` приведено до нових текстів; сторінки без макета звіряються з `docs/portal-look.md`.
- [x] Залежності: `golang.org/x/crypto` — чинний випуск (у `main` його пропонує PR Dependabot; переноситься власним комітом), ліцензію перевірено, `THIRD_PARTY_LICENSES.md`.
- [x] Рядок про посилання на сесії в `.claude/rules/coding.md` лишається записаним словами, `scripts/check-privacy.sh` не змінюється (рішення власника 2026-12-22, `docs/DECISIONS.md`).
- [x] `docs/config.md`, `docs/web.md`, `docs/vault.md`, `docs/standalone.md`, `docs/parity.md`, `docs/THREAT_MODEL.md` (сторінка до входу не показує вигляд імен), `docs/TRACEABILITY.md`; версія — мінорне підвищення, `CHANGELOG.md`.
**КП:** `make ci` зелений; сценарії 405–418, 420–426; `make browser`; кожну сторінку переглянуто в справжньому браузері в обох стилях: 390 і 1440 px, світла й темна теми, обидві мови, знімки — у звіті сесії; сторінки консолі, крім входу й назв паролів, без змін; golden `proxy` без змін; `TestParityMatrix` і `TestNoSecretsInOutput` зелені.

## Stage 37g — Назва Insigno, знак і встановлення сторінки користувача
Читати: `SPEC.md` §41, §40.1, §40.2, §40.4, §40.6, §20.3–§20.6, §21.2, §30.3, §32.6, §32.7, §32.11, §33.3, §33.5, §29.9; `docs/brand.md` повністю; `docs/portal-look.md` (розділи про кольори кнопок); `docs/ui/README.md`; `TESTING.md` 413, 414, 427–440; `CLAUDE.md` (заборони 8, 12, 16, 17); `docs/DECISIONS.md` (рядки 2026-12-23 «Name for people», «Names of passwords (Stage 37g)», «Mark and lettering», «Icons of the tab», «Install as an application», «Scope of the rename»).
Окрема сесія після 37f і до аудиту Stage 38: аудит перевіряє вже нову назву. Логіка входу, порядок полів, сеанси й golden `proxy` не змінюються. Етап поділено на три PR (пункт 9 «Робочого циклу»), кожен — своя мінорна версія:
- 37g-1 (0.77.0) — назва Insigno, «пароль Insigno», запис у застосунку-автентифікаторі, документи, перевірка старих назв; 413, 414, 427–431.
- 37g-2 (0.78.0) — напис і знак, шапки сторінки користувача й консолі, іконки вкладки; 432–436.
- 37g-3 (0.79.0) — встановлення сторінки користувача як застосунку; 437–440; завершення етапу.
- [x] Назва (§41.1): Insigno в каталогах `en` і `uk` сторінки користувача й консолі, у текстах повідомлення про обробку даних і реєстру обробки, у шаблонах сповіщень, у повідомленнях командного рядка й журналів; консоль — «Insigno ALDAP» на вході, у шапці й у нижньому рядку. Імена, які читають програми або набирає адміністратор, не змінюються.
- [x] «Пароль Insigno» (§40.4): назва в усіх текстах сторінки користувача й консолі замість описів і «пароля сторінки користувача»; підказки на вході для `vault`, перехідного періоду й `standalone`; тексти під застосунками; крок 3 `aldap-passwd` (§30.3).
- [x] Запис у застосунку-автентифікаторі для нових підключень — «Insigno»; показна назва служби — Insigno (§41.1).
- [x] Напис і знак (§41.2, §41.3; `docs/brand.md`): одна вбудована частина шаблону на кожен малюнок; вхід сторінки користувача — напис у картці, без знака; решта сторінок до входу — напис у шапці; після входу — знак і напис; консоль — напис у два рядки, знак лише після входу; обидва стилі, обидві теми, `forced-colors`.
- [x] Іконки вкладки (§41.4): файли з `docs/brand.md` у вбудованих ресурсах вебконтейнера, окремі набори сторінки користувача й консолі; порожню іконку прибрано; політика без змін.
- [x] Встановлення як застосунку (§41.5): `[web.portal] install`, опис застосунку без входу, рядок на сторінці облікового запису, `manifest-src 'self'` лише з `install = true`; налаштування в консолі й у CLI (`docs/parity.md`); без фонової програми браузера.
- [x] Документи: Insigno в `README.md` (перший рядок називає технічну назву `aldap`; опис приведено до чинного стану), `SPEC.md`, `TESTING.md`, `CLAUDE.md`, чинних `docs/*.md`, заголовку `docs/openapi.yaml`, невиконаних етапах `TASKS.md`; історія — без змін (§41.1). Файл за файлом, із переглядом кожної зміни; ключі, команди й імена з §41.1 лишаються.
- [x] Тест старих назв (§41.6) і додавання `docs/brand.md` до переліку документів, які читає код (`scripts/changes.sh`), якщо тест звіряє малюнки з документом.
- [x] Макети `docs/ui/mockups/{en,uk}`: назва, напис, знак, «пароль Insigno», рядок встановлення.
- [x] `docs/config.md`, `docs/web.md` (ручний чекліст: встановлення на iPhone, Android і комп'ютері; назви пунктів меню iPhone українською; чи має встановлений застосунок окрему пам'ять браузера), `docs/vault.md`, `docs/standalone.md`, `docs/notify.md`, `docs/parity.md`, `docs/THREAT_MODEL.md` (назва продукту на сторінці до входу; вікно без рядка адреси); версія — мінорне підвищення, `CHANGELOG.md` (зокрема нова тема сповіщень).
**КП:** `make ci` зелений; сценарії 413, 414, 427–440; `make browser`; кожну сторінку користувача й консолі переглянуто в справжньому браузері: 390 і 1440 px, світла й темна теми, обидві мови, обидва стилі сторінки користувача, знімки — у звіті сесії; golden `proxy` без змін; заголовки сторінок без `install` ті самі, що до етапу; `TestParityMatrix` і `TestNoSecretsInOutput` зелені.

## Stage 38 — Аудит безпеки перед версією 1.0
Читати: `SPEC.md` §15–§29, §31–§36, §38, §39.2, §39.10, §24.8, §40, §41, `docs/THREAT_MODEL.md`, `docs/AUDIT.md`, `.claude/rules/audit.md`, `security.md`, `data.md`, `containers.md`, `architecture.md`, `docs/DECISIONS.md` (рядки 2026-12-14 «Critical request controls», «Shared-rule gaps»; 2026-12-19 «Stage order 33–48»; 2026-12-22 «Audits run in the session», «Audit reports outside the public repository»; 2026-12-23 «Purpose, limits and quality of the audit», «A safeguard of the service stops the audit», «Console session of the scan»).
Незалежна перевірка етапів 26–37, 37f і 37g: власний код проєкту, який працює з персональними даними людей (`SPEC.md` §24.8, «Що перевіряється і навіщо», «Межі»). Порядок — `SPEC.md` §24.8: сесія аудиту в цьому репозиторії нічого не комітить і не пушить, звіт зберігає там, де сказав власник; знахідки виправляє окрема сесія (**Stage 38b**), а позначки тут ставить повторний аудит (**Stage 38c**). Після виправлення всіх знахідок `develop` зливається в `main` з версією 1.0.0 і тегом `v1.0.0` за командою власника (SPEC §24.7).
- [x] Незалежний перегляд: сховище і ключ, bind із паролем Insigno, перехідний період, посилання, 2FA, API для вебу, сесії, заголовки, консоль, сторінка користувача.
- [x] Незалежний перегляд `standalone`: власний каталог, керування й ролі, імпорт, збереження пароля під час входу, імпортовані хеші, зміна пароля через LDAP, NT-хеш, ключі SSH.
- [x] Незалежний перегляд персональних даних: копія даних, запити, видалення й знеособлення, журнал дій з персональними даними.
- [x] Копія даних за запитом і інциденти (Stage 30): доступ лише з ролями, підміна ідентифікатора, видалення копії.
- [x] Узгодження клієнтів (Stage 31, Stage 33): дії запису в CLI — ролі, чутливі дії, журнал; винятки `docs/parity.md`; обмін ключами TLS; резервні копії за розкладом (тека, права, ротація); після вилучення TUI не лишилося коду й залежностей без користувачів.
- [x] Правки Stage 31 (§32): один 2FA і походження секрету, пароль консолі, вимкнені й сліди діяльності, зупинка bind службового облікового запису, дозволи консолі й технічні паролі застосунків.
- [x] Окремі паролі для застосунків (Stage 32): сталий час у `main_or_per_profile`, показ згенерованого пароля один раз, відкликання, підміна профілю чи акаунта в запитах сторінки користувача; завантаження списків зламаних паролів (внутрішні адреси, переспрямування, розв'язання імені); строк дії й «треба змінити»; посилання з іменем після `#`.
- [x] Консоль із дозволом сервера (Stage 34): обхід рівня 3 без дозволу (кожна сторінка й кожен виклик API); дозвіл чужої сесії; запит `change` і точність різниці; чернетка — підміна, чужа чернетка, секрети; ключ сесії, заміна cookie, адреса; команди лише IPC; значення консолі для ключів запуску.
- [x] Перелік усього, що показує консоль на кожному рівні: для кожного пункту — потрібен для роботи чи допомагає нападникові; зайве прибрати або підняти рівень.
- [x] Блокування за неактивність (Stage 35): обхід блокування, відновлення без 2FA, блокування службових записів.
- [x] 2FA для паролів каталогу (Stage 36): пароль каталогу ніде не лишається; хибний код не доходить до каталогу; один bind на вхід; вікно самопідключення; сторінка користувача в `proxy` — що вона відкриває з інтернету; `[web.portal] password = "directory"` — вхід персоналу паролем каталогу, видача окремих паролів застосунків без пароля Insigno, історія входів у копії даних (лише своя).
- [x] Блокування в межах застосунку (Stage 35): обхід лічильника «усього» через різні форми імені й застосунки; блокування людини в каталозі раніше за Insigno.
- [x] Історія входів (Stage 35): доступ ролей, записи в журналі дій з персональними даними, вивантаження.
- [x] Сторінка користувача (Stage 37): заміна cookie, підпис і адреса для дій другого фактора; «Навчання» довірених браузерів — що зберігається, чи створюється ключ до ознайомлення; довірена система — підміна людини, прив'язка `pairing`.
- [x] Підтвердження входу (Stage 37): вікно «наперед» — відкриття без 2FA, чужим токеном, для іншого застосунку; підтвердження без 2FA, чужий запит, рішення токена поза `approve_by`, рішення від `admin` чи IPC, підміна акаунта в API, завал запитами, вичерпання ядра утриманими bind.
- [x] Повторна перевірка Stage 25e і 25f: кожна знахідка закрита, її тест на місці й падає без виправлення; зміни у `vault` після 25e переглянуто так само, як нові.
- [x] Модель загроз: викрадений вебконтейнер, викрадена сесія консолі, викрадений файл сховища, викрадена одна половина ключа, адміністратор нижчої ролі, перебір на сторінці користувача, зловмисне джерело перенесення, зловмисний файл імпорту, людина, що читає чужі дані через «Мої дані».
- [x] Критичні службові поля запиту: прогнати клієнтів, що їх надсилають; `unavailableCriticalExtension` або записана причина; зміна відповідей `proxy` — спершу в `main`.
- [x] Прогалини спільних правил: `ldap3` з файлу блокування з `--require-hashes`; коментарі версій дій `# vX.Y.Z`; закріплений `golangci-lint`; `MPL-2.0` прибрати з `ALLOWED_LICENSES` (зроблено в 33b).
- [x] Вигляд і тексти (Stage 37f): свій текст підказки — екранування, довжина; звірка з іменами каталогу не розкриває імен ролям без права їх бачити; сторінка до входу не відрізняє наявний акаунт від ненаявного; значення стилю, кольору й фону лише зі списку.
- [x] ZAP (§24.8): завантажити й запустити першим кроком; консоль — кожна роль, сторінка користувача; `[web.portal]` у тестовій копії має довші `session_idle` і `session_max`; сесію консолі до кінця сканування тримає справжній браузер, а скрипт передає ZAP чинне cookie; сторінки входу — окремим проходом без сесії; ліміти й блокування — на копії зі звичайними налаштуваннями; перелік сторінок і викликів, до яких скан дійшов і не дійшов.
- [x] Знахідки віддавати власникові після кожної частини. Захисний фільтр сервісу спрацював або модель сесії змінено — зупинка й попередження (§24.8); у звіті — перелік кроків «не перевірено».
- [x] OWASP ASVS 5.0.0 рівня 2 повністю: виконано (з тестом чи місцем у коді), не виконано, не стосується (з причиною).
- [x] Перевірка коду окремим агентом без пояснень автора.
- [x] Вимоги `data.md`: журнали дій лише з дописуванням і ланцюжком хешів, хеш поза застосунком, строки зберігання; у журналах немає значень секретів; відновлення з копії в порожнє середовище перевірено; дані, видалені до відновлення, видаляються знову. Прогалина — питання власникові, а не мовчазне виправлення.
- [x] Вимоги `containers.md`: скан робочого образу перед випуском, закріплений за digest сканер.
- [x] Вимоги `security.md`: службові облікові записи з найменшими правами; тест доступу до чужих даних для кожного виклику, що читає, змінює чи видаляє запис.
- [x] Звіт (§24.8): перший рядок — вердикт; далі те, що блокує; подробиці наприкінці; у чат власникові — вердикт і те, що блокує. Нагадування про перевірку на злам людиною перед запуском із персональними даними.
- [ ] Stage 38b: виправлення звичайними PR, кожне з тестом, що падає без нього.
- [x] `docs/AUDIT.md` — дата, перевірений коміт і вердикт; `docs/TRACEABILITY.md`, `docs/limitations.md`, ручний чекліст.
- [ ] Після злиття `develop` у `main` як 1.0.0: нагадати власникові ввімкнути стандартне налаштування CodeQL (Settings → Advanced Security).
**КП:** `SPEC.md` §24.4 і §29.7; кроків «не перевірено» немає; кожну підтверджену знахідку виправлено або відкладено записаним рішенням власника; після нього — злиття `develop` у `main` за командою власника.

## Stage 38b — Виправлення знахідок аудиту Stage 38
Читати: `SPEC.md` §24.8, §42 і розділи, яких стосується знахідка; `TESTING.md` 443–469; `CLAUDE.md`; `.claude/rules/security.md`, `testing.md`, `data.md`; `docs/DECISIONS.md` (рядки 2026-12-23 зі «Stage 38b» у назві; 2026-12-24 «Where audit reports are kept», «Audit rules of 2026-12-24»); `.claude/rules/audit.md`; пакет своєї частини.
Аудит Stage 38 проведено 2026-12-23. Знахідки названо тут лише номерами: описи, місця в коді й тести, що падають, — у пакеті частини. Пакети лежать разом зі звітом аудиту, поза цим репозиторієм; де саме — власник каже сесії в її завданні. Цей репозиторій того місця не називає (§24.8). Усе зливається в `develop`; `main` до версії 1.0 не змінюється.
Правила для кожної частини:
- Пакет не комітиться; його зміст не переказується в PR, комітах, issue й журналах. Опис PR каже, що стало правильно, без способу атаки (§24.8).
- Кожна знахідка: тест із пакета поставлено на місце й він падає → виправлення → тест проходить. Для знахідки без тесту в пакеті тест пишеться. Тест потрапляє в репозиторій лише разом із виправленням.
- Знахідка не відтворюється або виправлення суперечить ТЗ — зупинка й питання власникові; виправленою її не позначати.
- Зміна ТЗ, потрібна для виправлення, — у тому самому PR. Відкласти знахідку може лише власник (§24.8, «Якість»).
- Захисний фільтр сервісу спрацював або модель сесії змінено — зупинка й попередження, як у §24.8.
- Частини йдуть по черзі, в одній сесії (рішення власника 2026-12-24); повторний аудит — окремий етап в окремій сесії (Stage 38c); поділ частини на PR сесія обирає сама (пункт 9 «Робочого циклу»). Кожен PR із кодом підвищує версію; `CHANGELOG.md` називає зміну поведінки без опису вади.
- [x] **38b-0** (2): S1-1, A-1. Зміну відповідей LDAP назвати в `CHANGELOG.md` і `docs/limitations.md`. (0.80.0)
- [x] **38b-1a**, консоль: права й рівні (15): S1-2, C1-1, C1-2, C1-4, C1-5, C1-6, C1-7, C1-8, C1-9, C1-11, C1-13, C1-16, C1-17, A-2, V2-5; довідкові C1-12, C1-18, V3-7. Рішення §42.8. (0.81.0)
- [x] **38b-1b**, консоль: що бачать ролі (4): C1-3, C1-10, C1-14, C1-15. Рішення §42.1, §42.2, §42.3 (налаштування), §42.11. Сторінки — за наявним дизайном консолі (заборона 16); `docs/parity.md`. Поділ на PR:
  - [x] що бачать ролі й рівні: §42.1, §42.11 (сценарії 443–445) (0.82.0);
  - [x] тривоги й місце на диску: §42.2 (сценарії 446, 447) (0.83.0);
  - [x] журнал значень налаштувань: §42.3 (сценарій 448) (0.84.0).
- [x] **38b-2**, паролі, сеанси, 2FA (14): S1-3, S1-4, S1-7, V1-6, V1-14, V2-2, V2-3, V2-4, P1-3, P1-5, P1-8, P2-1, P2-2, P2-4; довідкова P1-9. Рішення §42.5. (0.85.0)
- [x] **38b-3**, ліміти, блокування, каталог (14; два PR: ліміти — 0.86.0, блокування й каталог — 0.87.0): V1-1, V1-2, V1-3, V1-9, V1-10, V1-11, V1-12, V3-3, V3-5, P1-1, P1-4, P1-7, C2-12, C2-14; довідкова P1-6. Рішення §42.6, §42.7.
- [x] **38b-4**, імпорт і персональні дані (13): S1-5, S1-6, S1-8, S1-9, S2-1, S2-2, S2-3, S2-4, S2-5, S2-6, S2-7, S2-8, S2-9; довідкова S1-10. Рішення §42.3 (картки людей, строк, повідомлення про обробку даних, копія даних), §42.4. Поділ на PR:
  - [x] **38b-4a**, імпорт: S1-5, S1-6, S1-8, S1-9, S1-10 (0.88.0);
  - [x] **38b-4b**, історія входів і події: S2-2, S2-3, S2-4, S2-6, S2-8, S2-9 (0.89.0);
  - [x] **38b-4c**, журнал дій з персональними даними: S2-5, S2-7, §42.4 (сценарії 452, 453) (0.90.0);
  - [x] **38b-4d**, журнал значень для карток людей: §42.3 (сценарії 449–451) (0.91.0);
  - [x] **38b-4e**, видалені й заблоковані люди після відновлення з копії: S2-1, §42.12 (сценарії 461, 462) (0.92.0).
- [x] **38b-5**, сервер, збірка, документи (21): V1-4, V1-5, V1-13, V1-15, V3-6, C2-1, C2-2, C2-3, C2-4, C2-5, C2-6, C2-7, C2-8, C2-9, C2-10, C2-11, C2-13, A-3, A-4, A-5, A-6; довідкові V1-7, V1-8, V2-6. Рішення §42.9, §42.10. Документи, яких бракує за ASVS (перелік у пакеті); `docs/THREAT_MODEL.md`. Поділ на PR:
  - [x] **38b-5a**, сервер: V1-4, V1-5, V1-7, V1-8, V1-13, C2-1, C2-2, C2-3, C2-5, C2-6, A-3, A-5 (0.93.0);
  - [x] **38b-5b**, з'єднання без шифрування і Windows: A-6 (§42.9, сценарій 458), V1-15, C2-13 (§42.10, сценарій 459) (0.94.0);
  - [x] **38b-5c**, збірка, приклади й документи: V2-6, V3-6, C2-4, C2-7, C2-8, C2-9, C2-10, C2-11, A-4, документи за ASVS (0.95.0).
- [x] **38b-7**, вимоги ASVS рівня 2 за рішеннями власника 2026-12-24 на питання, які лишила частина 38b-5 (`SPEC.md` §42.13–§42.15). Пакета ця частина не має: вимоги — у ТЗ. Номера 38b-6 немає: так раніше звався повторний аудит (Stage 38c). Поділ на PR:
  - [x] **38b-7a**, слова організації в паролях: §42.13 (сценарії 463–465); ключі `deny_org_words`, `deny_words` у консолі й `aldapctl` (0.96.0);
  - [x] **38b-7b**, блок «Де відкрито» на сторінці користувача й у консолі: §42.14 (сценарії 466–468); виняток у `docs/parity.md` (0.97.0);
  - [x] **38b-7c**, `includeSubDomains`: §42.15 (сценарій 469); `docs/web.md`, `docs/install.md` (0.98.0).
**КП:** `make ci` зелений після кожної частини; кожна знахідка частини має тест, що падає без виправлення; сценарії 443–469 своєї частини; `TestParityMatrix`, `TestNoSecretsInOutput`, golden `proxy` — зелені (зміни відповідей `proxy` названо в `CHANGELOG.md`); далі — повторний аудит (Stage 38c).

## Stage 38c — Повторний аудит після виправлень Stage 38b
Читати: рядок «Читати» Stage 38; `SPEC.md` §24.8, §42; `TESTING.md` 443–469; `docs/operations.md`; `docs/DECISIONS.md` (рядки 2026-12-23 зі «Stage 38b» у назві; рядки 2026-12-24 зі «Stage 38b» у назві, «Where audit reports are kept», «Audit rules of 2026-12-24», «The re-audit is a stage of its own (Stage 38c)», «Part 38b-7 of Stage 38b» і рядки з «: the answer» у назві); звіт, тести, плани ZAP і матриця ASVS аудиту Stage 38 — там, де сказав власник.
Порядок — `SPEC.md` §24.8, «Повторний аудит». Виконує сесія, яка не писала виправлень, на коміті після Stage 38b. Виправлень сесія не робить: нова чи невиправлена знахідка — у звіт, її виправляє окрема сесія.
- [x] План Stage 38 пройдено знову: тест кожної знахідки є в репозиторії, проходить і падає без виправлення.
- [x] Виправлення переглядає окремий агент — на іншій моделі, якщо сесія її пропонує.
- [x] ZAP — ті самі проходи, з оновленими додатками.
- [x] Рішення §42 — сценарії 443–469.
- [x] ASVS — усі вимоги, що були невиконані чи виконані частково, і ті, яких торкнулися зміни Stage 38b.
- [x] Рівні знахідок — наново за п'ятьма рівнями.
- [x] Кроки «не перевірено» аудиту Stage 38 — перевірено або ручний чекліст власника (робочий образ, Safari і Firefox, справжні каталог і Keyholder, Podman із systemd, Windows).
- [x] Новий звіт зі станом кожної знахідки сесія зберігає там, де сказав власник. У цьому репозиторії — лише запис у `docs/AUDIT.md` (дата, перевірений коміт, вердикт), позначки Stage 38 і `docs/STATE.md`.
**КП:** новий звіт каже «МОЖНА ЗАПУСКАТИ» і немає жодної відкритої знахідки без рішення власника (§24.8, «Якість версії 1.0»); запис у `docs/AUDIT.md`; далі злиття `develop` у `main` як 1.0.0 за командою власника (§24.7).
Результат 2026-12-25 (`98c6c6c`, 0.98.0): кроки етапу виконано; вердикт повторного аудиту — «НЕ МОЖНА» (`docs/AUDIT.md`). КП не виконано: знахідки виправляє Stage 38d, після нього — новий повторний аудит, Stage 38e.

## Stage 38d — Виправлення знахідок повторного аудиту
Читати: `SPEC.md` §43, §42, §24.8 і розділи, яких стосується знахідка; `TESTING.md` 443–486; `CLAUDE.md`; `.claude/rules/security.md`, `testing.md`, `data.md`, `audit.md`; `docs/DECISIONS.md` (рядки 2026-12-25); пакет своєї частини.
Повторний аудит Stage 38c проведено 2026-12-25 на `98c6c6c`. Знахідки названо тут лише номерами N1–N55: що це, місця в коді й тести — у пакеті частини. Пакети лежать разом зі звітом аудиту, поза цим репозиторієм; де саме — власник каже сесії в її завданні. Цей репозиторій того місця не називає (§24.8). Усе зливається в `develop`; `main` до версії 1.0 не змінюється.
Правила для кожної частини — ті самі, що в Stage 38b («Правила для кожної частини»); номер N можна назвати в PR, назву знахідки зі звіту — ні. Частини йдуть по черзі, в одній сесії; поділ частини на PR сесія обирає сама (пункт 9 «Робочого циклу»). Повторний аудит — окремий етап в окремій сесії (Stage 38e).
Поділ на PR (2026-12-25), версії 0.99.0–0.107.0: 38d-1; 38d-2a (N9, N10, N13, N15–N18; §43.1, §43.2); 38d-2b (N7, N8, N11, N12, N14; §43.7); 38d-3a (N19–N23, N25–N27, N34; §43.8, §43.9, §43.11); 38d-3b (N24, N28–N33; §43.12); 38d-4a (N36–N38; §43.6); 38d-4b (N35, N39–N44); 38d-5a (N45–N49; §43.3, §43.5); 38d-5b (N50–N55; §43.4, §43.10, документи за ASVS).
- [x] **38d-1**, закритий доступ лишається закритим (6): N1–N6, зокрема три високі. Перевірити разом: відновлення з копії, зміна `id_attribute`, замкнене сховище, `standalone` і `vault`.
- [x] **38d-2**, паролі, коди, ліміти, імпорт (12): N7–N18. Рішення §43.1, §43.2, §43.7 (сценарії 470–472, 476–478, 506). Поділ на PR:
  - [x] **38d-2a**, паролі, коди 2FA, імпорт: N9, N10, N13, N15–N18; §43.1, §43.2 (сценарії 470–472) (0.100.0);
  - [x] **38d-2b**, ліміти й адреси: N7, N8, N11, N12, N14; §43.7 (сценарії 476–478, 506) (0.101.0).
- [x] **38d-3**, консоль і API (16): N19–N34. Рішення §43.8, §43.9, §43.11, §43.12 (сценарії 479–481, 505). Поділ на PR:
  - [x] **38d-3a**, ролі, сеанс, відмови API: N19–N23, N25–N27, N34; §43.8, §43.9, §43.11 (сценарії 479–481) (0.102.0);
  - [x] **38d-3b**, чернетка й старт: N24, N28–N33; попередження про пароль Insigno в застосунку — рішення власника від 2026-12-25, не знахідка аудиту: §43.12 (сценарій 505) (0.103.0).
- [x] **38d-4**, журнали й персональні дані (10): N35–N44. Рішення §43.6 (сценарії 482–484). Поділ на PR:
  - [x] **38d-4a**, ланцюжки й печатки всіх журналів: N36–N38; §43.6 (сценарії 482–484) (0.104.0);
  - [x] **38d-4b**, персональні дані в журналах: N35, N39–N44 (0.105.0).
- [x] **38d-5**, сервер, мережа, збірка, документи (11): N45–N55. Рішення §43.3, §43.4, §43.5 (сценарії 473–475, 485). Документи за ASVS 11.1.1, 11.1.2, 14.2.4, 16.1.1: за яким стандартом складено політику ключів і хто за неї відповідає; повний перелік хешів, солей і ключів; клас дати народження; журнали вебконтейнерів і файли запису. Прийняті відступи §43.10 — у `docs/limitations.md` (сценарій 486). Поділ на PR:
  - [x] **38d-5a**, сервер і середовище: N45–N49; §43.3, §43.5 (сценарії 473–475) (0.106.0);
  - [x] **38d-5b**, збірка й документи: N50–N55; §43.4, §43.10, документи за ASVS (сценарії 485, 486) (0.107.0).
**КП:** `make ci` зелений після кожної частини; кожна знахідка має тест, що падає без виправлення; сценарії 470–486, 505, 506; `TestParityMatrix`, `TestNoSecretsInOutput`, golden `proxy` — зелені; зміни поведінки (набори шифрів, допуск коду 2FA, види символів, вихід вебконтейнерів) названо в `CHANGELOG.md` з діями під час оновлення; далі — повторний аудит (Stage 38e).

## Stage 38e — Повторний аудит після виправлень Stage 38d
Читати: рядок «Читати» Stage 38; `SPEC.md` §24.8, §42, §43; `TESTING.md` 443–486; `docs/operations.md`; `docs/DECISIONS.md` (рядки 2026-12-23 — 2026-12-25); попередні звіти, тести, плани ZAP, матриця ASVS і таблиця номерів N — там, де сказав власник.
Порядок — `SPEC.md` §24.8, «Повторний аудит». Виконує сесія, яка не писала виправлень, на коміті після Stage 38d. Виправлень сесія не робить: нова чи невиправлена знахідка — у звіт.
- [x] План Stage 38 пройдено знову: тест кожної знахідки обох попередніх звітів є в репозиторії, проходить і падає без виправлення.
- [x] Виправлення переглядає окремий агент — на іншій моделі, якщо сесія її пропонує.
- [x] ZAP — ті самі проходи, з оновленими додатками.
- [x] Рішення §42 і §43 — сценарії 443–486, 505, 506.
- [x] ASVS — усі вимоги, що були невиконані чи виконані частково, і ті, яких торкнулися зміни Stage 38d; прийняті відступи — за §43.10, із датою.
- [x] Рівні знахідок — за п'ятьма рівнями; кожна з N1–N55 має стан.
- [x] Кроки, яких сесія виконати не може, — у ручному чеклісті власника (робочий образ, Safari і Firefox, справжні каталог і Keyholder, Podman із systemd, Windows).
- [x] Новий звіт сесія зберігає там, де сказав власник. У цьому репозиторії — лише запис у `docs/AUDIT.md` (дата, перевірений коміт, вердикт), позначки цього етапу і `docs/STATE.md`.
**КП:** новий звіт каже «МОЖНА ЗАПУСКАТИ» і немає жодної відкритої знахідки без рішення власника (§24.8, «Якість версії 1.0»); запис у `docs/AUDIT.md`; далі злиття `develop` у `main` як 1.0.0 за командою власника (§24.7).
Результат 2026-12-26 (`333a460`, 0.107.0): кроки етапу виконано, одну перевірку не завершено (спрацював захисний фільтр сервісу, `SPEC.md` §24.8; рішення власника — продовжувати без неї); вердикт — «НЕ МОЖНА» (`docs/AUDIT.md`). КП не виконано: знахідки виправляє окремий етап після рішень власника, після нього — новий повторний аудит.

## Stage 38f — Виправлення знахідок Stage 38e
Читати: `SPEC.md` §45, §24.8, §42, §43 і розділи, яких стосується знахідка; `TESTING.md` 443–508; `CLAUDE.md`; `.claude/rules/security.md`, `testing.md`, `data.md`, `audit.md`; `docs/DECISIONS.md` (рядки 2026-12-26); пакет своєї частини й рішення до пакетів.
Повторний аудит Stage 38e проведено 2026-12-26 на `333a460`. Знахідки названо тут лише номерами N56–N86: що це, місця в коді, тести й рішення — у пакеті частини. Пакети лежать разом зі звітом аудиту, поза цим репозиторієм; де саме — власник каже сесії в її завданні. Цей репозиторій того місця не називає (§24.8). Усе зливається в `develop`; `main` до версії 1.0 не змінюється.
Правила для кожної частини — ті самі, що в Stage 38b («Правила для кожної частини»); номер N можна назвати в PR, назву знахідки зі звіту — ні. Частини йдуть по черзі, в одній сесії, від 38f-0; поділ частини на PR сесія обирає сама (пункт 9 «Робочого циклу»). Вимогу `SPEC.md` і сценарій `TESTING.md`, які уточнює виправлення, вносить той самий PR (§45.3). Низькі й довідкові знахідки до етапу не входять (§45.2).
- [x] **38f-0**, документи не запускають тестів дарма (не знахідка; §45.4; сценарії 507, 508). Один PR, він раз проходить повний CI; версія не змінюється. Після нього записи етапу йдуть легким шляхом:
  - таблиця «Шлях пароля каталогу на сторінку» (п'ять рядків) — у `docs/vault.md`, «User page», англійською; у `docs/AUDIT.md` — посилання на неї; `TestStage38d_WaysOfDirectoryPasswords` читає нове місце й перевіряє ті самі п'ять шляхів;
  - `docs/AUDIT.md` вилучено з `read_by_code`; тест падає, коли до переліку потрапляє документ-запис; правило з причиною — у `docs/DECISIONS.md`;
  - PR лише з документів, серед яких є документ із `read_by_code`, запускає тести, що звіряють документи з кодом, і «privacy, secrets, docs»; перелік документів і їхніх тестів — в одному місці.
- [x] **38f-1** (0.108.0), N56 — окремий малий PR. Якщо сесію зупиняє захисний фільтр сервісу, вона зупиняє лише цей PR, пише власникові одним рядком і переходить до наступної частини.
- [x] **38f-2** (0.109.0–0.111.0), закритий доступ лишається закритим (6): N57–N62. Перевірити разом: `proxy` зі сховищем, `vault`, `standalone`, замкнене сховище, відновлення з копії. Поділ на PR:
  - [x] **38f-2a** (0.109.0): N59, N60, перша частина N61 — `id_attribute` у `proxy` зі сховищем, імена зі знаками, що з'єднують частини DN;
  - [x] **38f-2b** (0.110.0): N57, решта N61 — колишні ключі, перейменовані записи;
  - [x] **38f-2c** (0.111.0): N58, N62 — спільні ключі двох каталогів, перелік закритих доступів.
- [x] **38f-3** (0.112.0), API, перечитування, замкнений старт (8): N63–N70.
- [x] **38f-4** (0.113.0), власний каталог і перенесення (7): N71–N77.
- [x] **38f-5** (0.114.0), обсяги, журнали, сповіщення (9): N78–N86. Один PR.
**КП:** `make ci` зелений після кожної частини; кожна знахідка має тест, що падає без виправлення; `scripts/changes.sh docs/AUDIT.md TASKS.md docs/STATE.md` дає `docs_only=true`, а `scripts/changes.sh docs/vault.md` — `docs_only=false`; `TestDocsReadByCodeListed`, `TestParityMatrix`, `TestNoSecretsInOutput`, golden `proxy` — зелені; зміни поведінки названо в `CHANGELOG.md` з діями під час оновлення; далі — Stage 38g.

## Stage 38g — Перевірка виправлень Stage 38f
Читати: `SPEC.md` §45, §24.8; `TASKS.md` Stage 38f; `.claude/rules/audit.md`, `security.md`; `docs/THREAT_MODEL.md`; звіт Stage 38e, пакети, рішення й план перевірки — там, де сказав власник.
Виконує сесія, яка не писала виправлень, на коміті після Stage 38f. Обсяг менший за §24.8 — одноразове рішення власника (§45.1). Виправлень сесія не робить.
- [x] Кожна з N56–N86: тест є в репозиторії, проходить і падає без виправлення.
- [x] Різницю коду від `333a460` переглядає окремий агент — на іншій моделі, якщо сесія її пропонує: чи закрито причину, а не лише відтворений випадок; чи не зламано сусідній шлях того самого коду.
- [x] Чотири додаткові перевірки входу — за планом перевірки.
- [x] Набори тестів, сканери, `govulncheck`, скан секретів — на перевіреному коміті. ZAP — лише проходи по сторінках і викликах, яких торкнулися виправлення.
- [x] Вимоги ASVS, яких торкнулися виправлення; відкладене — за §45.2, із датою.
- [x] Звіт із вердиктом і станом кожної знахідки — там, де сказав власник; у цьому репозиторії — лише запис у `docs/AUDIT.md`, позначки етапу й `docs/STATE.md`. Ручний чекліст власника — у звіті.
Результат 2026-12-27 (`f3deff0`, 0.114.0): кроки етапу виконано; вердикт — «НЕ МОЖНА» (`docs/AUDIT.md`). N58 виправлено не до кінця; решту з N56–N86 виправлено. КП не виконано: далі — виправлення N58 окремим PR і перевірка лише цього виправлення сесією, яка його не писала, або письмове рішення власника прийняти ризик.
Рішення власника 2026-12-27: N58 і знахідки цієї перевірки виправляє Stage 38h, перевіряє Stage 38i (SPEC §47.1).
**КП:** вердикт «МОЖНА ЗАПУСКАТИ»: немає невиправленої N56–N86, незробленої перевірки й нової критичної чи високої вади в самих виправленнях; далі злиття `develop` у `main` як 1.0.0 за командою власника (§24.7).

## Stage 38h — Виправлення після Stage 38g; персональні дані, події й одержувачі даних
Читати: `SPEC.md` §47, §27.1–§27.8, §38.5, §42.2, §42.3, §43.6, §43.10, §45.3, §16.1, §3.4, §6, §22.1, §33.5; `TESTING.md` 589–612; `CLAUDE.md` (заборони 2, 5, 8, 11, 12, 14, 15, 17, 22); `.claude/rules/security.md`, `data.md`, `texts.md`; `docs/THREAT_MODEL.md`; `docs/DECISIONS.md` (рядки 2026-12-27); звіт Stage 38g, пакет, номери й рішення — там, де сказав власник.
Знахідки названо лише номерами (§24.8). Частини й порядок — нижче; кожна частина — окремий PR. Нові сторінки — за наявним дизайном (заборона 16).
- [x] **38h-1** (0.115.0), знахідки: N58 до кінця, N87, N88 — за пакетом; тест кожної падає без виправлення. Вимоги, які уточнює виправлення, вносить той самий PR (§45.3).
- [x] **38h-2** (0.116.0), події (§47.6): усі події «Подій» у сховищі під одним ланцюжком; строк і дефолт 365; межі обсягу (N89, N90) з тестом росту; журнал контейнера без даних людей, `[events.stdout]` вимкнено за замовчуванням; `[events.file]` за добою і строком; черги приймачів у байтах (N91); попередження про пересилання; N108; `proxy` без `[store]` без змін.
- [x] **38h-3** (0.117.0), одержувачі й країна (§47.5): `data_location`, `transfer_basis`, перелік країн; закриття одержувача без місця для застосунків, приймачів подій і токенів API; тривога, «Огляд», позначка, `aldap check`, журнал сервера, подія; форми консолі, CLI, API (`TestParityMatrix`); `proxy`, де розділ персональних даних не діє, — лише попередження.
- [x] **38h-4** (0.118.0), повідомлення (§47.2–§47.4, §47.7): поле юридичної адреси, обов'язковий контакт, умова публікації; «Прочитано», «Правила користування»; `/notice` лише після входу; друк чинної версії; розділ «Автоматичні рішення», історія входів, одержувачі з країнами, мета; хто не прочитав; рядки «Відповідності» (§27.8); тест повноти; `make browser` — нові й змінені сторінки.
- [x] **38h-5** (без зміни версії), документи: `docs/legal.md` (§47.8), `docs/operations.md` (технічний журнал, порядок оновлення), `docs/limitations.md`, `docs/THREAT_MODEL.md`, `docs/config.md`, `docs/events.schema.json`, `docs/api.md`, OpenAPI, `docs/parity.md`; `CHANGELOG.md` — першим рядком дія під час оновлення (§47.5); версія — мінорне підвищення в кожній частині, що змінює поведінку.
**КП:** `make ci` зелений у кожній частині; сценарії 589–612; golden `proxy` без змін; `TestParityMatrix`, `TestNoSecretsInOutput`, `TestProxyModeNoStore` зелені; далі — Stage 38i.

## Stage 38i — Перевірка змін Stage 38h
Читати: `SPEC.md` §47, §24.8, §45.1; `TASKS.md` Stage 38h; `.claude/rules/audit.md`, `security.md`, `data.md`; `docs/THREAT_MODEL.md`; звіт Stage 38g, пакет Stage 38h і план перевірки — там, де сказав власник.
Виконує сесія, яка не писала Stage 38h, на коміті після нього. Обсяг менший за §24.8 — рішення власника (§47.1). Виправлень сесія не робить.
- [x] N58, N87–N91, N108: тест є в репозиторії, проходить і падає без виправлення.
- [x] Різницю коду від коміту, перевіреного Stage 38g, переглядає окремий агент — на іншій моделі, якщо сесія її пропонує: чи закрито причину, а не лише відтворений випадок; чи не зламано сусідній шлях.
- [x] Одержувач без місця (§47.5): обхід для кожного виду одержувача; однаковість відповіді й часу з «немає доступу» — вимірюванням; чинне встановлення після оновлення.
- [x] Події (§47.6): що зберігається й що ні; ріст сховища й пам'яті під повінню; журнал контейнера без даних людей; ланцюжок і строк.
- [x] Повідомлення (§47.2–§47.4, §47.7): `/notice` без входу; публікація без обов'язкових значень; доступ до переліку тих, хто не прочитав, і до друку за ролями.
- [x] Набори тестів, сканери, `govulncheck`, скан секретів — на перевіреному коміті. ZAP — лише проходи по сторінках і викликах, яких торкнулися зміни.
- [x] Вимоги ASVS, яких торкнулися зміни; відкладене — за §45.2, із датою.
- [x] Звіт із вердиктом — там, де сказав власник; у цьому репозиторії — лише запис у `docs/AUDIT.md`, позначки етапу й `docs/STATE.md`. Ручний чекліст власника — у звіті.
Результат 2026-12-28 (`aaacdb7`, 0.118.0): кроки етапу виконано; вердикт — «НЕ МОЖНА» (`docs/AUDIT.md`). N58, N87, N88, N90, N91 і N108 виправлено; N89 — не до кінця. Нових критичних і високих вад немає; нові знахідки — N109–N126: п'ять середніх (N109–N113), решта низькі й довідкові. КП не виконано: далі — виправлення N89 окремим PR і перевірка лише цього виправлення сесією, яка його не писала, або письмове рішення власника прийняти ризик. Строк середніх визначає власник: §45.2 дозволяє відкласти лише низькі й довідкові.
Рішення власника 2026-12-29 (`SPEC.md` §48): N89 і N109–N126 виправляє Stage 38j, перевіряє Stage 38k; версія 1.0.0 — після його вердикту.
**КП:** вердикт «МОЖНА ЗАПУСКАТИ»: немає невиправленої знахідки Stage 38h, незробленої перевірки й нової критичної чи високої вади; далі злиття `develop` у `main` як 1.0.0 за командою власника (§24.7).

## Stage 38j — Виправлення після Stage 38i
Читати: `SPEC.md` §48, §45.3, §47, §16.1, §3.4, §6, §38.5, §43.6; `TESTING.md` 589–612, 628–630; `CLAUDE.md` (заборони 2, 5, 8, 11, 12, 14, 15, 17, 22); `.claude/rules/security.md`, `data.md`, `texts.md`; `docs/THREAT_MODEL.md`; `docs/DECISIONS.md` (рядки 2026-12-29); звіт Stage 38i, пакет, номери й рішення — там, де сказав власник.
Знахідки названо лише номерами (§24.8). Лише виправлення: нових можливостей немає (§48.1). Частини й порядок — нижче; кожна частина — окремий PR з повним CI. Тест кожної знахідки падає без виправлення й знахідки не називає.
- [x] **38j-1** (0.118.1), ключі записів: N113, N114, N115.
- [x] **38j-2** (0.119.0), події, межі й детектори: N89 до кінця, N110, N111 (пороги — налаштування, §48.3), N118, N125.
- [x] **38j-3** (0.119.1), одержувачі даних і час відповіді: N109, N116, N117, N121, N123 і вхід через LDAP у N126.
- [x] **38j-4** (0.119.2), повідомлення, журнал і час відповіді: N112, N119, N120, N122, N126 (сторінка користувача, консоль і перенесення паролів).
- [x] **38j-5** (без зміни версії), документи: N124; `docs/config.md`, `docs/limitations.md`, `docs/operations.md`, `docs/THREAT_MODEL.md`, `docs/TRACEABILITY.md`, `docs/events.schema.json`, `docs/api.md`, OpenAPI, `docs/parity.md` — де виправлення їх змінило; `CHANGELOG.md` — дія під час оновлення, якщо вона є (§45.3).
Вимоги й сценарії, які уточнює виправлення, вносить той самий PR (§45.3). Версія: патч у кожній частині, що змінює поведінку; частина з новими ключами конфігурації — мінорне підвищення.
Не робити: нових можливостей, сторінок і викликів; перейменувань і переробок поза виправленнями; N92–N107 (§45.2); ослаблення чи пропуску тестів (заборона 5).
**КП:** `make ci` зелений у кожній частині; сценарії 628–630; golden `proxy` без змін; `TestParityMatrix`, `TestNoSecretsInOutput`, `TestProxyModeNoStore` зелені; далі — Stage 38k.

## Stage 38k — Перевірка змін Stage 38j
Читати: `SPEC.md` §48, §24.8, §45.1, §47; `TASKS.md` Stage 38j; `.claude/rules/audit.md`, `security.md`, `data.md`; `docs/THREAT_MODEL.md`; звіт Stage 38i, пакет Stage 38j і план перевірки — там, де сказав власник.
Виконує сесія, яка не писала Stage 38j, на коміті після нього. Обсяг менший за §24.8 — рішення власника (§48.1). Виправлень сесія не робить.
- [x] N89, N109–N126: тест є в репозиторії, проходить і падає без виправлення; знахідка в документі — документ виправлено.
- [x] Різницю коду від коміту, перевіреного Stage 38i, переглядає окремий агент — на іншій моделі, якщо сесія її пропонує: чи закрито причину, а не лише відтворений випадок; чи не зламано сусідній шлях; чи немає змін поза виправленнями (§48.1).
- [x] Час відповідей, яких торкнулися виправлення, — вимірюванням, із каталогом, що відповідає із затримкою.
- [x] Чинне встановлення після оновлення: порядок із `docs/operations.md` проходить без обхідних кроків.
- [x] Тести, видалені, пропущені чи ослаблені від коміту, перевіреного Stage 38i.
- [x] Набори тестів, сканери, `govulncheck`, скан секретів — на перевіреному коміті. ZAP — лише проходи по сторінках і викликах, яких торкнулися зміни.
- [x] Вимоги ASVS, яких торкнулися зміни.
- [x] Звіт із вердиктом — там, де сказав власник; у цьому репозиторії — лише запис у `docs/AUDIT.md`, позначки етапу й `docs/STATE.md`. Ручний чекліст власника — у звіті.
Результат 2026-12-29 (`e29ef3e`, 0.119.2): кроки етапу виконано; вердикт — «НЕ МОЖНА» (`docs/AUDIT.md`). N89 і N109–N126 виправлено; у N113 лишився випадок із власним номером, N127, — середня, блокує за §48.2. Нових критичних і високих вад немає; решта нових знахідок — N128–N137, низькі й довідкові, строк — за §48.2. КП не виконано: далі — рішення власника про N127, окремий малий PR із виправленням і перевірка лише цього виправлення сесією, яка його не писала (§48.2).
N127 виправлено 2026-12-29 у версії 0.119.3 окремим PR; перевірку виправлення й те, що після неї, записано в `docs/AUDIT.md`. Повторної перевірки немає за рішенням власника.
Рішення власника 2026-12-30: до версії 1.0 — ще Stage 38m і Stage 38n (`SPEC.md` §49.1); виправлення N127 перевіряє Stage 38n разом зі змінами Stage 38m.
**КП:** вердикт «МОЖНА ЗАПУСКАТИ» за §48.2; далі — Stage 38m.

## Stage 38m — Заголовки проти пошуковиків і сторонніх сайтів; журнал вебконтейнера
Читати: `SPEC.md` §49, §20.3, §47.6, §45.3; `TESTING.md` 650–655; `CLAUDE.md` (заборони 2, 5, 8, 11, 12, 22); `.claude/rules/security.md`, `texts.md`; `docs/web.md`, `docs/THREAT_MODEL.md`; `docs/DECISIONS.md` (рядки 2026-12-30).
Номера 38l немає: літеру легко сплутати з одиницею. Лише те, що названо нижче (§49.1): нових сторінок, викликів і налаштувань немає. Один PR з повним CI.
- [x] Заголовки §20.3 на кожній відповіді обох ролей: `X-Robots-Tag`, `Cross-Origin-Resource-Policy`, `Permissions-Policy`; адреса `/robots.txt` відповідає як невідома. Чинні заголовки, cookie й політика вмісту не змінюються.
- [x] Назви функцій у `Permissions-Policy` — за §20.3. Назву, якої не розпізнає Chromium із `make browser`, етап у заголовок не додає й записує це в `docs/DECISIONS.md`.
- [x] Тест заголовків перебирає маршрути обох ролей, файли, переходи, помилки, невідому адресу й відповідь на чужий `Host`; має перелік адрес із послабленням, зараз порожній (§49.3); заголовків `Access-Control-*` немає в жодній відповіді.
- [x] `make browser`: консоль браузера не має попереджень і помилок про ці заголовки на сторінках обох ролей; встановлення застосунку (`install = true`), генератор, показ і копіювання пароля, читання коду з посилання працюють, як раніше; сторінка іншого джерела не завантажує файлів Insigno.
- [x] Рядки журналу вебконтейнера на шляху без сеансу — щонайбільше раз на хвилину для свого виду, з полем `suppressed` (§49.4); тест називає кожен такий рядок.
- [x] `docs/web.md`, `docs/security.md`, `docs/limitations.md`, `docs/THREAT_MODEL.md`, `docs/TRACEABILITY.md`; версія — патч, `CHANGELOG.md`.
Не робити: `robots.txt`; CAPTCHA; правил за `User-Agent`; заголовків `Access-Control-*`; пасток і блокування адрес (§44.11, Stage 39); N128–N137 (§45.2); ослаблення чи пропуску тестів (заборона 5).
**КП:** `make ci` зелений; сценарії 650–655; `make browser` зелений; golden `proxy` без змін; `TestNoSecretsInOutput` і `TestProxyModeNoStore` зелені; далі — Stage 38n. — виконано (версія 0.119.4).

## Stage 38n — Перевірка виправлення N127 і змін Stage 38m
Читати: `SPEC.md` §49, §24.8, §45.1, §48.2, §16.1, §20.3, §47.6; `TASKS.md` Stage 38k і Stage 38m; `.claude/rules/audit.md`, `security.md`, `data.md`; `docs/THREAT_MODEL.md`; звіт Stage 38k, записи про N127 і план перевірки — там, де сказав власник.
Виконує сесія, яка не писала ні виправлення N127, ні Stage 38m, на коміті після Stage 38m. Обсяг менший за §24.8 — рішення власника (§49.1). Виправлень сесія не робить.
- [x] N127: тест є в репозиторії, проходить і падає без виправлення; закрито кожен випадок зі звіту Stage 38k і з перевірки виправлення; закрито причину, а не лише відтворені випадки.
- [x] Різницю коду від коміту, перевіреного Stage 38k, переглядає окремий агент — на іншій моделі, якщо сесія її пропонує: чи не зламано сусідній шлях; чи немає змін поза виправленням N127 і Stage 38m (§49.1).
- [x] Чинне встановлення після оновлення: порядок із `docs/operations.md` проходить без обхідних кроків; записи людей лишаються за своїми власниками.
- [x] Заголовки §20.3 — на кожній відповіді обох ролей, у справжньому браузері й запитами без браузера; сторінки, встановлений застосунок і форми працюють, як до змін.
- [x] Журнал вебконтейнера під потоком запитів без сеансу: рядків не більше, ніж дозволяє §49.4; рядка поза обмеженням на шляху без сеансу немає.
- [x] Тести, видалені, пропущені чи ослаблені від коміту, перевіреного Stage 38k.
- [x] Набори тестів, Samba AD, сканери, `govulncheck`, скан секретів — на перевіреному коміті. ZAP — лише проходи по сторінках, яких торкнулися зміни.
- [x] Вимоги ASVS, яких торкнулися зміни.
- [x] Звіт із вердиктом — там, де сказав власник; у цьому репозиторії — лише запис у `docs/AUDIT.md`, позначки етапу й `docs/STATE.md`. Ручний чекліст власника — у звіті.
Результат 2026-12-30 (`e7d105a`, 0.119.4): кроки етапу виконано; вердикт — «НЕ МОЖНА» (`docs/AUDIT.md`). Блокують три знахідки за §49.2: N138 і N139 — середні, залишок N127; N144 — низька, але вимогу §49.4 через неї не виконано дослівно. Нових критичних і високих вад немає; решта нових знахідок — N140–N143 і N145–N147, низькі й довідкові, строк — за §49.2. КП не виконано: далі — рішення власника про N138, N139 і N144, окремий малий PR із виправленням і перевірка лише цього виправлення сесією, яка його не писала (§49.2).
**КП:** вердикт «МОЖНА ЗАПУСКАТИ» за §49.2. Не досягнуто; далі — Stage 38o і Stage 38p (`SPEC.md` §50.1).

## Stage 38o — Людину впізнає лише ключ; оновлення з 0.19.3
Читати: `SPEC.md` §50, §16.1, §17.2–§17.4, §18.2, §32.1–§32.4, §32.11, §35.2, §42.2, §45.2, §47.5, §49.4; `TESTING.md` 669–692; `CLAUDE.md` (заборони 5, 8, 9, 12, 14, 15, 17, 19, 21); `.claude/rules/security.md`, `architecture.md`, `data.md`; `docs/THREAT_MODEL.md`, `docs/limitations.md`; `docs/DECISIONS.md` (рядки 2026-12-31); звіт Stage 38n, перегляд правил і модель — там, де сказав власник.
Частини йдуть по черзі, в одній сесії; кожна — окремий PR. Правила §50.2 і §50.3 уже перевірено моделлю: якщо під час роботи знайдеться випадок, якого вони не закривають, спершу змінюється правило й модель, потім код, і про це сказано у звіті етапу. Діру не закриває виняток для одного випадку.
- [x] **38o-1**, назви (§32.8, `docs/glossary.md`): «адмінпанель» / admin panel і решта словника в інтерфейсі, CLI, журналі, документації й макетах; `TestCatalogs_Glossary`.
- [x] **38o-2**, правило налаштувань (§32.11, §33.5): що записано у файлі, вирішує файл; чого там немає — адмінпанель; критичне — з підтвердженням на сервері, як і було. `require_membership` типово `true`: у застосунок входить той, кого він бачить.
- [x] **38o-3**, оновлення з 0.19.3 (§50.6): сховище, створене й наповнене справжньою програмою 0.19.3 з AD, у тестах; кожен рядок таблиці §50.6 — на справжньому оновленні; решта змін за `CHANGELOG.md` від 0.20.0 — прочитано повністю, пропущене додано в таблицю; `docs/update-from-0.19.md`, посилання з `docs/install.md` і `docs/operations.md`; попередження `aldap check`.
- [x] **38o-4**, ключ (§50.2, правила 1–4 і 6; §50.4; §50.5): `entryUUID` для `generic`, `id_attribute` — помилка з поясненням; запис без ключа для застосунків не існує; один ключ у двох місцях; механізм §50.4 видалено разом із тестами, що перевіряли лише його; позначка форми ключів. Збіг блокування за DN у цьому PR ще лишається.
- [x] **38o-5**, пароль каталогу й імена (§50.2, правила 5 і 7): запис прочитано й звірено за ключем перед bind у кожному місці, де людину взято з копії; відповідь каталогу про ім'я — лише для лімітів; дія над блокуванням за іменем. Golden `proxy` без змін.
- [x] **38o-6**, запис із чужим іменем (§50.3), запобіжник, вибірка адміністраторів і видалення (§50.2, правила 8–10): відмова, тривога, рішення в адмінпанелі й CLI; збіг блокування за DN замінено; модель §50.7 у тестах; N144–N147.
- [x] Реальні каталоги: перевірка на OpenLDAP і 389 Directory Server у сесії, коли їх можна запустити; FreeIPA — ручний чекліст. `docs/upstream.md`: яке право читання `entryUUID` дати на кожному з них; у 389 Directory Server ідентифікатор старих записів створює окреме завдання додатка.
- [x] `docs/config.md`, `docs/vault.md`, `docs/events.md`, `docs/events.schema.json`, `docs/limitations.md`, `docs/THREAT_MODEL.md`, `docs/trusted-system.md`, `docs/privacy.md`, `docs/parity.md`, OpenAPI, `docs/TRACEABILITY.md`; тексти `en` і `uk`; версія — мінорне підвищення, `CHANGELOG.md`.
Не робити: перенесення записів між ключами; здогад про каталог за назвою, сервером чи `base_dn`; нові ключі конфігурації для вибору ідентифікатора; послаблення, пропуск чи видалення тесту безпеки, який перевіряє щось крім механізму §50.4 (заборона 5; перелік видалених тестів — в описі PR).
**КП:** `make ci` і `make integration-samba` зелені; сценарії 669–692; модель на п'ять кроків без порушень, і без кожного з правил вона падає; `make browser` — рішення в адмінпанелі; `TestParityMatrix`, `TestNoSecretsInOutput` і golden `proxy` зелені. — виконано (версії 0.119.5–0.124.0); FreeIPA не перевірено: ручний чекліст у `docs/upstream.md`.

## Stage 38p — Перевірка Stage 38o
Читати: `SPEC.md` §50, §24.8, §45.1, §48.2; `TASKS.md` Stage 38n і Stage 38o; `.claude/rules/audit.md`, `security.md`, `data.md`; `docs/THREAT_MODEL.md`; звіт Stage 38n, перегляд правил і план перевірки — там, де сказав власник.
Виконує сесія, яка не писала Stage 38o, на коміті після нього. Обсяг — зміни від коміту, перевіреного Stage 38n (§50.1). Виправлень сесія не робить.
- [x] N138–N147 і N148–N153: тест є, проходить і падає без виправлення; закрито причину, а не лише відтворений випадок.
- [x] Правила §50.2 і §50.3 — на запущеному ядрі, а не лише в моделі: зміни каталогів, перейменування, запис, створений знову, повторений і схований ідентифікатор; перезапуск, перечитування, відновлення; AD і `generic`; застосунок із копією і без неї.
- [x] Модель: чи викликає вона код продукту; чи падає без кожного правила; яких дій у ній немає.
- [x] Різницю коду переглядає окремий агент — на іншій моделі, якщо сесія її пропонує. Окремо — видалене: чи не зникла разом із механізмом §50.4 якась відмова, зокрема для AD.
- [x] Правило §32.11 (сценарії 693–698): чи є налаштування, яке адмінпанель змінює всупереч файлу без дозволу або підтвердження, і значення, що не діє, про яке ніде не сказано. Перевірити кожне сховище значень: налаштування, сторінка застосунку, перехідний період, рівень 3, створені застосунки.
- [x] Оновлення сховища справжньої 0.19.3 за `docs/update-from-0.19.md`, крок за кроком, без обхідних дій: хто входив — входить, хто не входив — не входить; повернення на 0.19.3 з копії.
- [x] Набори тестів, Samba AD, сканери, `govulncheck`, скан секретів; ZAP — лише змінені сторінки; вимоги ASVS, яких торкнулися зміни; видалені й ослаблені тести.
- [x] Звіт із вердиктом — там, де сказав власник; у цьому репозиторії — лише запис у `docs/AUDIT.md`, позначки етапу й `docs/STATE.md`. Ручний чекліст власника — у звіті.
Результат 2027-01-02 (`7bd7071`, 0.124.0): кроки етапу виконано; вердикт — «НЕ МОЖНА» (`docs/AUDIT.md`). Критичних і високих вад немає. Блокують десять нових знахідок за §50.8: N154–N156 — середні; N157–N160, N164, N170 і N171 — низькі, але через кожну правило §50.2, §50.3 чи §50.6 виконано не до кінця. N138–N147, N149, N150 і N153 закрито; N148, N151 і N152 — частково. Для N171 спершу змінюється правило §50.3 і модель, потім код. Решта нових — N161–N163, N165, N166 (низькі) і N167–N169, N172 (довідкові), строк — за §50.8. Недоступне в сесії власник дозволив винести в ручний чекліст: Active Directory на Windows Server, FreeIPA, образ DHI, Insigno на Windows, Firefox і Safari.
**КП:** вердикт «МОЖНА ЗАПУСКАТИ» за §50.8; далі злиття `develop` у `main` як 1.0.0 за командою власника (§24.7). Не досягнуто; рішення власника 2027-01-02 — виправити всі десять знахідок: далі Stage 38q і Stage 38r (`SPEC.md` §51.1).

## Stage 38q — Виправлення після перевірки Stage 38p
Читати: `SPEC.md` §51, §50, §4.3, §17.3, §18.1, §18.2, §27.5, §42.2, §45.2; `TESTING.md` 700–718; `CLAUDE.md` (заборони 5, 8, 9, 14, 15, 17, 19, 21); `.claude/rules/security.md`, `architecture.md`, `data.md`; `docs/update-from-0.19.md`, `docs/install.md`, `docs/limitations.md`, `docs/upstream.md`; `docs/DECISIONS.md` (рядки 2027-01-02); звіт Stage 38p — там, де сказав власник.
Частини йдуть по черзі, в одній сесії; кожна — окремий PR. Правила вже змінено в §50 (§51.1): у кожній частині спершу модель і тести, потім код. Виправляється правило, а не відтворений випадок (§51.3).
- [ ] **38q-1**, один сервер, одна мить (§50.2, правило 13; §50.3; §50.7): нові дії моделі — сервер відстав, запис у сховище не вдався, перезапуск без копії, запис поза `base_dn`, застосунок без копії; без правила 13 модель падає. Перелік місць, де ядро питає каталог про інший запис, — один у коді. Відповідь зараховується лише від сервера, який сам показує новий запис під цим іменем (N171). Попередника шукають в усіх частинах і під час входу (N159). Стан «чекає» й пам'ять про ім'я — однією дією сховища; хто має чекати, не входить і після відмови запису й перезапуску (N160). Вибірка адміністраторів читає імена для `generic` (N155).
- [ ] **38q-2**, імена (§50.2, правило 12; §4.3): одна функція «ім'я → запис» для кожного шляху; `логін@домен` без явного `userPrincipalName`; `uPNSuffixes` з перевіркою стану й рядок `aldap check --online`; матриця форм і шляхів; порівняння із самим каталогом на Samba AD (N154). Golden `proxy` без `[store]` без змін.
- [ ] **38q-3**, ключ двічі й наявність запису (§50.2, правила 6 і 9): збіг серед копій і вибірки адміністраторів разом, із перечитуванням обох DN на одному сервері (N158); збіг записано у сховищі й знімає його лише повне читання (N170); запис, знайдений за ключем у будь-якій частині каталогу, є в каталозі — для блокування, видалення й ознаки «лише посилання» (N157).
- [ ] **38q-4**, інструкція оновлення (§50.6): `docs/update-from-0.19.md` і `docs/install.md` змінюють лише названі рядки файлів розгортання, також у поверненні; перевірка кроку ззовні контейнера; чотири нові рядки таблиці, кожен перевірено на справжньому оновленні; перевірка оновлення починається з розгортання з власними портами, адресами й часовим поясом; Compose і Podman (N156, N164).
- [ ] N172: тести для значущих умов коду, якого торкнувся етап. `golang.org/x/text` у `tools/go.mod` — до виправленої версії.
- [ ] `docs/vault.md`, `docs/upstream.md`, `docs/limitations.md`, `docs/privacy.md`, `docs/events.md`, `docs/THREAT_MODEL.md`, `docs/TRACEABILITY.md`; тексти `en` і `uk`; версія за SemVer, `CHANGELOG.md`.
Не робити: виняток для одного відтвореного випадку; нові ключі конфігурації; зміни поза десятьма знахідками, N172 і `tools/go.mod` (N161–N163 і N165–N169 — за §45.2); послаблення, пропуск чи видалення тесту безпеки (заборона 5).
**КП:** `make ci` і `make integration-samba` зелені; сценарії 700–718; модель на шість кроків без порушень, і без кожного з правил вона падає; оновлення сховища справжньої 0.19.3 за інструкцією з власними значеннями розгортання — хто входив, входить, хто не входив, не входить; `TestParityMatrix`, `TestNoSecretsInOutput` і golden `proxy` зелені.

## Stage 38r — Перевірка Stage 38q
Читати: `SPEC.md` §51, §50, §24.8, §45.1, §48.2; `TASKS.md` Stage 38p і Stage 38q; `.claude/rules/audit.md`, `security.md`, `data.md`; `docs/THREAT_MODEL.md`; звіт Stage 38p і план перевірки — там, де сказав власник.
Виконує сесія, яка не писала Stage 38q, на коміті після нього. Обсяг — зміни від коміту, перевіреного Stage 38p (§51.1). Виправлень сесія не робить.
- [ ] N154–N160, N164, N170, N171: тест є, проходить і падає без виправлення; закрито правило, а не лише відтворений випадок (§51.3). Тести знахідок Stage 38p проходять.
- [ ] Імена: кожна форма на кожному шляху на запущеному ядрі із Samba AD; порівняння із самим каталогом; перевага явного `userPrincipalName`; люди іншого домену й поза `bases` не входять.
- [ ] Правило 13 на запущеному ядрі з двома серверами каталогу, один із яких відстав, — для кожного місця з переліку коду; `primary` і `roundrobin`; AD і `generic`.
- [ ] Модель: нові дії є; без правила 13 і без кожного з решти правил падає; яких дій у ній немає.
- [ ] Запис стану, збіг ключа після перезапуску, запис поза `base_dn`: перезапуск, перечитування, відновлення зі старої копії, відмова запису; `vault` і `proxy` зі сховищем.
- [ ] Різницю коду переглядає окремий агент — на іншій моделі, якщо сесія її пропонує. Окремо — сусідні шляхи того самого коду й чи не зникла якась відмова.
- [ ] Оновлення сховища справжньої 0.19.3 за `docs/update-from-0.19.md`, крок за кроком, без обхідних дій, з розгортання з власними портами й адресами: хто входив — входить, хто не входив — не входить; перевірка ззовні контейнера; повернення на 0.19.3 з копії.
- [ ] Набори тестів, Samba AD, сканери, `govulncheck`, скан секретів; ZAP — лише змінені сторінки; вимоги ASVS, яких торкнулися зміни; видалені й ослаблені тести; навмисні поломки умов, які додав чи змінив Stage 38q.
- [ ] Звіт із вердиктом — там, де сказав власник; у цьому репозиторії — лише запис у `docs/AUDIT.md`, позначки етапу й `docs/STATE.md`. Ручний чекліст власника — у звіті.
**КП:** вердикт «МОЖНА ЗАПУСКАТИ» за §51.4; далі злиття `develop` у `main` як 1.0.0 за командою власника (§24.7).

## Stage 39 — Блокування за адресою
Читати: `SPEC.md` §44, §2.2, §7, §20, §22, §27.2–§27.7, §29.9, §31.8, §33.5, §36.3, §38.5, §42.1, §42.2, §47.5, §47.6, §47.8; `TESTING.md` 487–504, 613–623, 656–668; `CLAUDE.md` (заборони 5, 8, 10, 11, 12, 14, 16, 17, 18); `.claude/rules/security.md`, `licensing.md`, `data.md`; `docs/THREAT_MODEL.md`; `docs/DECISIONS.md` (рядки 2026-12-25 «Blocking by country» і наступні: номери етапів у їхніх назвах — колишні).
Починається після версії 1.0. Без секції `[geo]` нічого не змінюється. Нові сторінки — за наявним дизайном (заборона 16).
- [ ] `internal/geo`: читання MMDB, перевірки бази, атомарна заміна, повернення попередньої; завантаження за зразком переліків зламаних паролів (§44.2); fuzz на пошкоджених файлах. Тестова база — власна, з адрес RFC 5737 і RFC 3849; справжньої бази в репозиторії немає.
- [ ] Рішення «пустити чи відмовити» (§44.4): одна функція для всіх входів; LDAP, сторінка користувача, адмінпанель, API.
- [ ] Налаштування (§44.1, §44.3): режим недоступний без бази; кого зміна відріже; захист від власного зачинення; `aldapctl geo`.
- [ ] Винятки (§44.5): запит на сторінці користувача, рішення в адмінпанелі й CLI, строки, скасування, сеанси.
- [ ] Сторінка «Вхід звідси закрито»; контакти лише після входу (§44.8).
- [ ] Події, тривоги, країна в історії входів (§44.6); фільтр ролей (§42.1).
- [ ] Персональні дані (§44.7): реєстр обробки, повідомлення, копія даних, строки, знеособлення; `docs/legal.md`.
- [ ] `docs/geo.md`, `docs/config.md`, `docs/events.schema.json`, `docs/api.md`, OpenAPI, `docs/parity.md`, `docs/limitations.md`, `docs/THREAT_MODEL.md`, `docs/operations.md` (куди звертається ядро), `THIRD_PARTY_LICENSES.md`, згадка джерела бази в «Ліцензіях»; версія — мінорне підвищення, `CHANGELOG.md`.
- [ ] Переліки адрес (§44.9): `[geo.flags]`, типові джерела, завантаження й перевірки переліку, відмова до пароля, позначка в подіях і відбір за нею; fuzz розбору форматів. Перед першим PR — умови кожного типового джерела в офіційному джерелі; джерело без дозволу на таке використання — питання власникові (`docs/DECISIONS.md`, OPEN).
- [ ] Власні джерела (§44.10): `[[geo.source]]`, формати, секрет в адресі, початкова дія `"mark"`, перехід на `"refuse"` як критична зміна з попереднім показом, захист від власного зачинення; сторінка джерел і `aldapctl geo sources`.
- [ ] Заявлена країна застосунку проти країни його адреси (§47.5): попередження.
- [ ] Пастки (§44.11): вбудований перелік за групами, `traps_off`, `traps_add`, збіг адрес; тест «жодна пастка не дорівнює адресі застосунку»; повідомлення ядру у фоні з межею черги; перелік пасток від ядра.
- [ ] Автоматичне блокування (§44.11): сходинки й пам'ять повторів, наші адреси, запит зі сторінки іншого сайту, запобіжник, режими джерел, підбір як джерело, IPv6 за `/64`; у `proxy` без `[store]` — лише в пам'яті.
- [ ] Сторінки «Автоматичне блокування» й «Пастки», `aldapctl geo blocks` і `aldapctl geo traps`; події `geo_auto_*` і тривоги; клас записів із межею в `docs/limitations.md`; автоматичне блокування в повідомленні й реєстрі обробки.
**КП:** `make ci` зелений; сценарії 487–504, 613–623 і 656–668; `make browser` — відмова, запит, рішення, вхід за винятком, сторінка джерел, автоматичне блокування й пастки; golden `proxy` без змін; `TestParityMatrix` і `TestNoSecretsInOutput` зелені.

## Stage 40 — Довірені браузери
Читати: `SPEC.md` §39, §36.6, §36.7, §33.5, §33.7, §18.5, §20, §22, §27.2, §27.7, §29.9, §30; `TESTING.md` 367–392; `CLAUDE.md` (заборони 10, 11, 12, 15, 17, 18, 19, 20); `.claude/rules/security.md`; `docs/THREAT_MODEL.md`; `docs/trusted-system.md`; `docs/DECISIONS.md` (рядки 2026-12-21 «Trusted browsers», «Trusted browsers: adding a browser», «Trusted browsers: who removes a browser», «Trusted browsers: turning on», «Trusted browsers and 2FA», «Trusted browsers: `aldap-passwd` and a foreign computer»).
«Навчання» вже працює з етапу 37. Без `"on"` нічого не змінюється; вхід застосунків через LDAP і RADIUS не змінюється зовсім. Нові сторінки — за наявним дизайном (заборона 16).
- [ ] Значення `"on"` для `portal` і `console` (§39.2, §39.3): вхід із підписом довіреного браузера; сторінка користувача — без 2FA, адмінпанель — із 2FA; сторінка входу без JavaScript пояснює вимогу. У `"on"` тимчасовий ключ сесії дій другого фактора не підписує (§36.6).
- [ ] Додавання браузера (§39.4): запит із трьома цифрами й QR-кодом, підтвердження з доданого браузера, запрошення, посилання від ІТ, `add_by`, право `browsers:decide`; `aldapctl admin browser-link` лише через IPC-сокет.
- [ ] Ліміт, простій, «Це не я / Втрачено», розблокування й видалення лише оператором чи адміністратором (§39.5); «Мої браузери».
- [ ] Чужий комп'ютер (§39.7): сесія гостя з обмеженнями.
- [ ] Копія профілю (§39.8): контрольне значення, подія, сповіщення.
- [ ] Увімкнення (§39.9): кандидати з «Навчання», підтвердження під час першого входу, перехідне вікно, підрахунок перед увімкненням в адмінпанелі.
- [ ] `passwd = "on"` (§39.6) — у складі `aldap-passwd` (Stage 50), якщо він ще не реалізований: тут лише підтвердження на сторінці користувача й перевірка в ядрі, з тестом на підробленому клієнті.
- [ ] Стан «Навчання» в адмінпанелі (§39.2): скільки людей мають записаний браузер, чому решта ні, усі умови запису в одному місці.
- [ ] Персональні дані (§39.10): реєстр обробки, копія даних, знеособлення; `docs/legal.md`.
- [ ] Події (§39.11) у `docs/events.schema.json`; адмінпанель і CLI — ті самі дії; `TestNoSecretsInOutput`.
- [ ] `docs/THREAT_MODEL.md` (межі §39.11), `docs/security.md`, `docs/web.md`, `docs/web-api.md`, `docs/api.md`, OpenAPI, `docs/config.md`, `docs/parity.md`, `docs/trusted-system.md`, `docs/privacy.md`; версія — мінорне підвищення, `CHANGELOG.md`.
- [ ] «Більше не користуюся» (§39.5, рішення 2026-12-27): друга дія біля браузера, без тривоги, з подією; сценарій 624.
**КП:** `make ci` зелений; сценарії 367–392; `make browser` — вхід із довіреного браузера, додавання, сесія гостя; golden `proxy` без змін; `TestParityMatrix` і `TestNoSecretsInOutput` зелені.

## Stage 41 — Ключі доступу (passkeys) і коди відновлення 2FA
ТЗ ще не записано — не починати до узгодження з власником.

## Stage 42 — Підтвердження в застосунку й вхід за QR-кодом
ТЗ ще не записано — не починати до узгодження з власником.

## Stage 43 — Аудит входу: блокування за адресою, довірені браузери, ключі доступу, підтвердження в застосунку
Читати: `SPEC.md` §44, §39, §36, §35; §24.8; ТЗ Stage 41 і Stage 42, коли їх записано; `docs/THREAT_MODEL.md`, `docs/AUDIT.md`, `.claude/rules/audit.md`, `security.md`, `data.md`.
Порядок — `SPEC.md` §24.8 (як у Stage 38). ZAP: той самий скрипт входу має ще й ключ довіреного браузера (§39). Один спільний аудит етапів 39–42 — рішення власника (`docs/DECISIONS.md` 2026-12-31).
Незалежна перевірка; виконує окрема сесія, не та, що писала етапи 39–42.
- [ ] Переліки адрес і власні джерела (§44.9, §44.10): підроблений і завеликий перелік, переспрямування, джерело з ключем, обхід ознаки, зачинення всіх чужим переліком.
- [ ] Блокування за країною: обхід через заголовки з адресою клієнта, IPv6 і внутрішні адреси; підмінена чи пошкоджена база; ім'я людини з винятком — чи видно його за відповіддю або часом; запит на виняток від чужого імені, схвалення власного; сеанс після скасування; зачинення адміністратора; контакти до входу.
- [ ] Довірені браузери: вхід без підпису чи з чужим підписом; додавання браузера без доданого (перебір трьох цифр, чужий запит, запрошення); видалення чи розблокування людиною; сесія гостя — вихід за обмеження; увімкнення — хто став довіреним без підтвердження; перехідне вікно; `aldap-passwd` — адреса повернення й повторне використання підтвердження; обхід через вимкнення налаштування без запиту `change`.
- [ ] Виправлення — окрема сесія, кожне з тестом, що падає без нього.
- [ ] `docs/AUDIT.md` (§24.8), `docs/TRACEABILITY.md`, `docs/limitations.md`.
**КП:** новий звіт каже «МОЖНА ЗАПУСКАТИ»: блокерів за §24.8 немає; після нього — злиття `develop` у `main` за командою власника.

## Stage 44 — SSO: OpenID Connect і SAML
Читати: `SPEC.md` §46, §2.2, §20, §22, §27.2, §27.7, §29.9, §31, §32.9, §32.11, §33.5, §34, §35.4, §36.5, §36.6, §38.5, §40, §42.14, §43.8, §43.10, §43.12; `TESTING.md` 509–548, 626; `SPEC.md` §47.2, §47.5; `CLAUDE.md` (заборони 2, 8, 9, 10, 11, 12, 15, 16, 17, 18, 19); `.claude/rules/security.md`, `licensing.md`, `data.md`; `docs/THREAT_MODEL.md`; `docs/DECISIONS.md` (рядки 2026-12-26 зі «Stage 39» у назві).
Починається після аудиту Stage 43. Без `[sso] enabled = true` нічого не змінюється. Нові сторінки — за наявним дизайном (заборона 16) і §46.9. Частини йдуть по черзі, в одній сесії; кожна — окремий PR.
Перед першим PR: ліцензії всіх залежностей обох бібліотек (`go-licenses`), `govulncheck`, чинні випуски, чи бібліотеки й далі розвиваються. Copyleft або покинута бібліотека — зупинка й питання власникові.
- [ ] **44a**, сеанс і повторне підтвердження (§46.2, §46.3): значення за умови `[sso]`, межі, попередження; підтвердження паролем і кодом на 10 хвилин; година для дій другого фактора.
- [ ] **44b**, застосунок із двома способами входу (§46.5, §46.6): `[sso]`, `[profile.<name>.sso]`, застосунок без `listen`; форма в адмінпанелі, CLI, API; типовий доступ «нікому»; вибір паролів для застосунку, створеного в адмінпанелі; значок; постійний ідентифікатор людини.
- [ ] **44c**, OpenID Connect у ядрі (§46.7): `internal/sso`, ключі, коди, токени, відкликання, ліміти, події; тести з готовим клієнтом і fuzz.
- [ ] **44d**, сторінка користувача (§46.4, §46.9): розділ «Застосунки», вхід із застосунку, без 2FA, немає доступу, перехід без скриптів; `make browser`.
- [ ] Підпис довіреного браузера — другий фактор для входу в застосунки (§46.4).
- [ ] **44e**, вихід, втрата доступу, персональні дані (§46.10–§46.12): вимога вийти, «Ще відкрито», перелік застосунків людини; історія входів; повідомлення, реєстр, копія даних, знеособлення; `docs/sso.md`, `docs/config.md`, `docs/api.md`, `docs/web-api.md`, OpenAPI, `docs/events.schema.json`, `docs/parity.md`, `docs/limitations.md`, `docs/THREAT_MODEL.md`, `docs/privacy.md`, `docs/legal.md`, `docs/operations.md` (куди звертається ядро; ключі й сертифікати), `THIRD_PARTY_LICENSES.md`.
- [ ] **44f**, SAML (§46.8, §46.13): запит, відповідь, вихід, ключ на застосунок, `idp_initiated`; тести зі сторонньою реалізацією застосунку, яка в продукт не входить; fuzz; приклад Zimbra в `docs/sso.md` із чеклістом тестового домену.
- [ ] Рішення 2026-12-27 (§46.12, §47.2, §47.5): сторінки згоди перед першим відкриттям застосунку немає; застосунок SSO — одержувач даних із місцем; форма й повідомлення кажуть, що застосунок сам бачить IP-адресу людини; відступи 7.3.1, 7.6.2 і 10.7.1 — у §43.10; сценарій 626.
Не робити: конструктор входу, вхід за кодом пристрою, самостійну реєстрацію застосунків, запит атрибутів SAML, вхід в адмінпанель через SSO, посилання на зміну пароля AD (етап 50).
**КП:** `make ci` зелений; сценарії 509–548; OpenID Conformance Suite (профілі Basic OP і Config OP, вихід) без помилок або `BLOCKED` з причиною, коли його не можна запустити в сесії; `make browser` — вхід із плитки й із застосунку, без 2FA, немає доступу, вихід; golden `proxy` без змін; `TestParityMatrix` і `TestNoSecretsInOutput` зелені; версія — мінорне підвищення, `CHANGELOG.md`.

## Stage 45 — Аудит SSO і всього коду
Читати: `SPEC.md` §46, §45, §24.8; рядок «Читати» Stage 38; `docs/THREAT_MODEL.md`, `docs/AUDIT.md`, `.claude/rules/audit.md`, `security.md`, `data.md`; попередні звіти — там, де сказав власник.
Порядок і обсяг — `SPEC.md` §24.8, як у Stage 38: увесь код, а не лише SSO (§45.1). Виконує окрема сесія, не та, що писала Stage 44. ZAP — ще й проходи по адресах постачальника входу.
- [ ] OpenID Connect: чужий або повторний код; чужий застосунок із чужим кодом чи refresh token; адреса повернення з відмінністю в один знак; PKCE відсутній, `plain`, хибний; підміна алгоритму й ключа; `prompt`, `max_age`; відкликання після кінця сеансу.
- [ ] SAML: змінене, перенесене й повторне твердження, кілька тверджень у відповіді, коментарі в імені, чужа адреса відповіді, SHA-1, DTD, великий документ; відповідь без запиту.
- [ ] Хто входить: немає доступу, немає 2FA, заблокований, вимкнений, перейменований; логін чи пошта, що перейшли до іншої людини; поле, яке людина змінює сама; схожі назви груп.
- [ ] Сеанс і вихід: довгий сеанс на чужому комп'ютері; дії без повторного підтвердження; чужий запит на вихід; застосунок, що не відповідає; перехід на чужий сайт зі сторінок Insigno.
- [ ] Адмінпанель: хто додає застосунок, бачить секрет, вмикає `idp_initiated`, знімає вимогу 2FA; завантажена картинка; запит ядра до адреси застосунку (внутрішні адреси, перехід).
- [ ] OpenID Conformance Suite; чекліст за опублікованими вразливостями продуктів і бібліотек цього виду.
- [ ] Решта коду — план Stage 38; низькі, довідкові й частково виконані вимоги, відкладені за §45.2, — стан кожної.
**КП:** звіт там, де сказав власник; запис у `docs/AUDIT.md`; виправлення, разом із відкладеними за §45.2, — окремий етап не пізніше 2027-06-30; далі злиття `develop` у `main` за командою власника (§24.7).

## Stage 46 — Перегляд доступів
ТЗ ще не записано — не починати до узгодження з власником.

## Stage 47 — RADIUS
Читати: `SPEC.md` §37, §35, §36, §26.5, §28.2, §33.3, §33.5, §27.7, §29.9; `TESTING.md` 325–341, 352–353; `CLAUDE.md` (заборони 2, 5, 6, 8, 9, 15, 17, 18, 19); `.claude/rules/security.md`, `licensing.md`; `docs/DECISIONS.md` (рядки «RADIUS transport», 2026-12-20 «RADIUS method of network equipment», 2026-12-19 «RADIUS: modes and methods», «RADIUS: own implementation», «RADIUS reply»).
Без секції `[radius]` нічого не змінюється.
- [ ] Відомості про пристрої (§37.6) — вихідні дані, перевірки на пристрої немає; ручний чекліст першого підключення в `docs/radius.md`; попередження `aldap check` для клієнта з `approve_mode = "after"`.
- [ ] Пакет `internal/radius` (§37.7): розбір і складання пакета, Message-Authenticator, виявлення повторів, ліміти; fuzz.
- [ ] Транспорт і клієнти (§37.2): RadSec, UDP лише явно, `[[radius.client]]`, перевірки валідації й попередження.
- [ ] PAP (§37.3): пароль Insigno і bind у каталозі, код у паролі; `proxy` — лише PAP.
- [ ] MS-CHAPv2 (§37.3): NT-хеш, лише група; другий фактор — підтвердження входу; відмови з причинами.
- [ ] Відповідь (§37.4): `[[radius.reply]]`, словник атрибутів, відмова без групи.
- [ ] Захист і події (§37.5); `TestNoSecretsInOutput`.
- [ ] Адмінпанель і CLI (§37.8): клієнти, стан, останні входи; рівень 3 і критичні зміни для секретів клієнтів.
- [ ] Тести сумісності з `radclient` (лише в тестах; у продукт і образ не входить).
- [ ] Реєстр обробки; `docs/radius.md` з обмеженнями (§37.8), `docs/config.md`, `docs/api.md`, OpenAPI, `docs/parity.md`, `docs/events.schema.json`, `docs/THREAT_MODEL.md`, приклад compose; версія — мінорне підвищення, `CHANGELOG.md`.
- [ ] Персональні дані (§37.5, §47.5, §47.8): назва точки доступу й порт не зберігаються; клієнт RADIUS — одержувач даних із місцем; сценарій 625.
**КП:** `make ci` зелений; сценарії 325–341, 352–353; golden `proxy` без змін; `TestParityMatrix` і `TestNoSecretsInOutput` зелені.

## Stage 48 — Wi-Fi: вхід у мережу
ТЗ ще не записано — не починати до узгодження з власником.

## Stage 49 — Аудит перегляду доступів, RADIUS і Wi-Fi
Читати: `SPEC.md` §37, §36, §35, §26.5; §24.8; ТЗ Stage 46 і Stage 48, коли їх записано; `docs/THREAT_MODEL.md`, `docs/AUDIT.md`, `.claude/rules/audit.md`, `security.md`, `data.md`.
Порядок — `SPEC.md` §24.8 (як у Stage 38). Один спільний аудит етапів 46–48 — рішення власника (`docs/DECISIONS.md` 2026-12-31).
Незалежна перевірка; виконує окрема сесія, не та, що писала етапи 46–48.
- [ ] Розбір пакета й Message-Authenticator: підроблена відповідь і підроблений запит, повтори, завеликі й обрізані пакети, невідомі атрибути.
- [ ] RadSec і UDP: клієнт без сертифіката, чужий сертифікат, запит із невідомої адреси, слабкий секрет.
- [ ] MS-CHAPv2 і NT-хеш: хто його має, де він лежить, що не потрапляє в журнали; вхід не члена групи; обхід підтвердження входу.
- [ ] PAP: код у паролі, один bind у каталозі, ліміти й блокування — ті самі, що для bind.
- [ ] Відповідь: права без групи, підміна групи, порядок збігів.
- [ ] Виправлення — окрема сесія, кожне з тестом, що падає без нього.
- [ ] `docs/AUDIT.md` (§24.8), `docs/TRACEABILITY.md`, `docs/limitations.md`.
**КП:** новий звіт каже «МОЖНА ЗАПУСКАТИ»: блокерів за §24.8 немає; після нього — злиття `develop` у `main` за командою власника.

## Stage 50 — `aldap-passwd`: зміна пароля в AD
Читати: `SPEC.md` §30, §31.10, §3 (коди помилок AD), §19.4, §20, §22; `TESTING.md` 194–208, 256, 419; `CLAUDE.md` (заборони 1, 6); `.claude/rules/*`.
Окрема програма й окремий контейнер; ядро в каталог не пише. Нові сторінки — за наявним дизайном (заборона 16).
- [ ] Стенд Samba спершу: зміна чинного й простроченого пароля, «треба змінити»; службовий обліковий запис без прав; які коди AD повертає без правильного пароля; атрибут дати закінчення пароля. Результати — у `docs/DECISIONS.md`; правило показу стану (§30.3) — за ними.
- [ ] Макети англійською й українською: вхід; «пароль прострочено»; «2FA не підключено» з кроками; 2FA-код; новий пароль; екран підтвердження (§30.3); «пароль змінено»; спільна відмова.
- [ ] `cmd/aldap-passwd`, `internal/adpasswd`: сценарій §30.3, зміна через `unicodePwd`, спільна відмова з однаковою затримкою, ліміти нижчі за поріг блокування AD, назви паролів — §40.4; екран підтвердження перед зміною, повторне надсилання й обірваний зв'язок (§30.3).
- [ ] Ядро: виклик API перевірки 2FA-коду для клієнта `aldap-passwd` (окремий клієнт, обмеження частоти, подія), події `ad_password_changed`, `ad_password_change_failed`, сповіщення; код `532` → `bind_fail{reason=password_expired}` (§3). Відповідь клієнтам LDAP не змінюється, golden без змін.
- [ ] Посилання `<адреса>/#login=<ім'я>` (§30.3, §31.10): та сама підстановка імені, що на сторінці користувача; тест у справжньому браузері.
- [ ] Образ `aldap-passwd` на DHI static (як інші: не root, лише читання, `cap_drop: ALL`), приклад compose з окремою мережею, `docs/passwd.md`.
- [ ] Версія — мінорне підвищення, `CHANGELOG.md`.
- [ ] Підтвердження на сторінці користувача, коли `[trusted_browsers] passwd = "on"` (§39.6); сценарій 387.
- [ ] Персональні дані (§30.4, §47.6): події програми зберігає ядро за спільним строком; повідомлення, реєстр і копія даних називають зміну пароля каталогу; сценарій 627.
**КП:** `make ci` і `make integration-samba` зелені; сценарії 194–208, 256, 419; `TestNoSecretsInOutput` охоплює `aldap-passwd`; у коді немає скидання пароля (`replace` атрибута `unicodePwd`) — тест.

## Stage 51 — Аудит безпеки `aldap-passwd`
Читати: `SPEC.md` §30; `TESTING.md` 194–208; `docs/passwd.md`; `docs/AUDIT.md`; `SPEC.md` §24.8; `.claude/rules/audit.md`, `security.md`, `containers.md`.
Порядок — `SPEC.md` §24.8: звіт лише власникові, виправлення — окрема сесія.
Незалежна перевірка лише `aldap-passwd` і нового виклику ядра; нових функцій етап не додає. Виконує окрема сесія, не та, що писала Stage 50.
- [ ] Модель загроз: перехоплена сесія; захоплений контейнер `aldap-passwd`; викрадений секрет службового облікового запису; підбір паролів і блокування людей в AD; розкриття стану облікового запису; перше підключення 2FA зловмисником; підміна контролера домену.
- [ ] Однаковість відмов: текст, код, заголовки і розподіл часу для кожної причини — вимірюванням.
- [ ] Права службового облікового запису: без нього скидання неможливе; програма не має шляху до `replace` атрибута `unicodePwd`.
- [ ] Виклик 2FA в ядрі: лише клієнт `aldap-passwd`, лише «так/ні», ліміти, журнал.
- [ ] Образ, мережа, TLS до контролерів домену, журнали без паролів; `govulncheck`, ліцензії.
- [ ] `docs/AUDIT.md`: розділ «aldap-passwd» — дата, перевірений коміт і вердикт.
- [ ] Блокери (§24.8) знято до закриття етапу: виправленням із повторним аудитом або письмовим прийняттям ризику власником; середні й нижчі знахідки виправлено або вони мають строк виправлення.
- [ ] Версія — патч, якщо змінено код; `CHANGELOG.md`.
**КП:** `make ci` зелений; блокерів за §24.8 немає; у `docs/AUDIT.md` — дата, перевірений коміт і вердикт; після нього — злиття `develop` у `main` за командою власника.

## Stage 52 — `aldap-keyholder`: власний сервер Keyholder
Читати: `SPEC.md` §16.3, §16.4, §15.3 (пакети `khproto`, `khserver`), §24.1–§24.2; `TESTING.md` 173–185; `docs/vault.md` «Second half from a Keyholder»; `internal/keyholder`; `.claude/rules/security.md`, `containers.md`.
Реалізація пишеться заново за §16.3–§16.4; чужий код не копіюється. Залежностей поза стандартною бібліотекою не додається.
- [ ] `internal/khproto`: підпис, перевірка, AAD, ключ відповіді, запечатування й відкриття; клієнт `internal/keyholder` переходить на нього без зміни поведінки; тестові значення `TESTING.md` 183.
- [ ] `internal/khserver` і `cmd/aldap-keyholder`: змінні й перевірки §16.4, однаковий `404` і затримка, кеш nonce на томі, ліміт видач, межі з'єднань і тайм-аути, сповіщення, `generate`, перевірка стану.
- [ ] `internal/keyholder/khtest` — тонка обгортка над `khserver` або вилучається, якщо `khserver` закриває всі її випадки (тести клієнта не втрачаються).
- [ ] Образ `aldap-keyholder` на DHI static: не root, файлова система лише для читання, `cap_drop: ALL`, `no-new-privileges`, без дампів пам'яті, ліміти ресурсів; `build.sh` і `Makefile` збирають його окремою ціллю; приклад `deploy/compose/keyholder.yml` для іншого хоста; CI збирає образ `--plain`.
- [ ] Інтеграційний тест Insigno ↔ `aldap-keyholder` по TLS (під тегом `integration`): відкриття сховища, чужий відбиток, недоступний сервер. Знімає BLOCKED «справжній Keyholder» аудиту 25e у `docs/AUDIT.md`.
- [ ] Документація: `docs/keyholder.md` (англійською, без назв інших продуктів): встановлення на іншому хості, змінні, `generate`, слот для Insigno, відкликання, сповіщення, відбиток, оновлення; `docs/vault.md` посилається на нього; `README`; `docs/config.md` не змінюється (змінні `KH_*` — не конфігурація ядра).
- [ ] Версія — мінорне підвищення, `CHANGELOG.md`.
**КП:** `make ci` зелений; сценарії 173–185; `TestNoSecretsInOutput` охоплює `aldap-keyholder`; чинний файл змінних іншої реалізації протоколу працює без змін; клієнт Insigno без змін поведінки; аудит — Stage 54.

## Stage 53 — Зовнішній помічник (робоча назва `ithelper`)
Окремий сервіс на незалежному хості, який зберігає печатки журналів і резервні копії сховища поза сервером Insigno. ТЗ ще не записано — не починати до узгодження з власником (`docs/DECISIONS.md`, 2026-12-27). До того печатки пишуться в `privacy.seal_dir`, резервні копії — у `store.backup.dir` (SPEC §47.6). Аудит — разом із `aldap-keyholder`, Stage 54.

## Stage 54 — Аудит безпеки `aldap-keyholder`
Читати: `SPEC.md` §16.3, §16.4; `TESTING.md` 173–185; `docs/keyholder.md`; `docs/AUDIT.md`; `SPEC.md` §24.8; `.claude/rules/audit.md`, `security.md`, `containers.md`.
Порядок — `SPEC.md` §24.8: звіт лише власникові, виправлення — окрема сесія.
Незалежна перевірка лише `aldap-keyholder` і клієнта протоколу в Insigno; нових функцій етап не додає. Виконує окрема сесія, не та, що писала Stage 52.
Разом із ним перевіряється зовнішній помічник (Stage 53), коли його реалізовано: один аудит на обидва сервіси (рішення власника 2026-12-27).
- [ ] Модель загроз: атакувальник у мережі між Insigno і Keyholder; вкрадений хост Insigno (файл сховища й перша половина ключа); вкрадений хост Keyholder; повтор перехопленого запиту; вимірювання часу відповіді; перевантаження з'єднаннями; підміна сертифіката; витік через журнал, сповіщення, вивід `generate`, дамп пам'яті.
- [ ] Протокол: кожне поле зв'язане підписом і AAD; повтор nonce, зокрема одночасний і після перезапуску; розбіжність годинника; порівняння сталого часу; межі тіла.
- [ ] Однаковість відмов: тіло, заголовки, код і розподіл часу для кожної причини — вимірюванням, не лише читанням коду.
- [ ] Межі з'єднань і тайм-аути: повільний клієнт, багато адрес, незавершене рукостискання.
- [ ] Конфігурація: `*_FILE`, неправильні слоти, права файлів, збереження сертифіката й кешу nonce на томі.
- [ ] Образ і контейнер: не root, лише читання, без оболонки, `cap_drop: ALL`, без дампів пам'яті, базові образи закріплені за digest.
- [ ] Клієнт Insigno: відбиток перевіряється до надсилання, відповідь іншого сервера відхиляється, отримана половина на диск не записується.
- [ ] `govulncheck`, ліцензії; fuzz розбору запиту (2 хв, як `make fuzz`).
- [ ] `docs/AUDIT.md`: розділ «aldap-keyholder» — дата, перевірений коміт і вердикт, висновок, за яких умов Keyholder можна ставити в іншій мережі.
- [ ] Блокери (§24.8) знято до закриття етапу: виправленням із повторним аудитом або письмовим прийняттям ризику власником; середні й нижчі знахідки виправлено або вони мають строк виправлення.
- [ ] Версія — патч, якщо змінено код; `CHANGELOG.md`.
**КП:** `make ci` зелений; блокерів за §24.8 немає; у `docs/AUDIT.md` — дата, перевірений коміт і вердикт; після нього — злиття `develop` у `main` за командою власника.

## Без номера
Перевірка входу для зворотного проксі та її аудит, SCIM, роль адмінпанелі «ІТ-безпека»: ТЗ не узгоджено — не починати. Номер етап дістає, коли власник погодить ТЗ.

## Щорічний аудит безпеки (без номера)
Порядок — `SPEC.md` §24.8. Не пізніше 12 місяців після останнього аудиту всього продукту, доки продукт у вжитку. Окрема сесія за командою власника; обсяг — як у Stage 38; ASVS — вимоги, яких торкнулися зміни від останнього перевіреного коміту, і всі невиконані. Де попередні звіти й куди класти новий, власник каже в завданні сесії.

---

## Позначки
- `BLOCKED: <причина>` — поруч із пунктом, якщо не можна виконати в поточному середовищі.
- `OPEN: <питання>` — рішення зафіксоване в `docs/DECISIONS.md`.
