# Management API, IPC and metrics

Contract: [`openapi.yaml`](openapi.yaml) (normative; `TestOpenAPIRoutes` checks that the routes of
`internal/api` and the file match in both directions, scopes included). Implementation: `internal/api`,
wiring in `cmd/aldap/control.go`.

## Listeners

| Listener | When | Authentication |
|---|---|---|
| IPC `[server].ipc_socket` | always (unix socket; Windows named pipe, see below) | none, acts with scope `admin`; unix file mode `0600`, Windows ACL SYSTEM + Administrators |
| API `[api].listen` | `[api].enabled = true` | `Authorization: Bearer <token>` |
| Metrics `[api.metrics].listen` | `metrics.enabled` and a separate address | `status:read`, or none with `metrics.public = true` |

- **TLS beyond loopback is mandatory.** `aldap check` refuses a non-loopback `listen` without `tls.builtin`
  or `tls.cert/key`, and at start the daemon checks the *bound* address again (`api.CheckTransport`):
  `0.0.0.0`, `::` or a host name that resolves elsewhere without TLS → the daemon does not start.
- `tls.builtin = true` issues the API certificate from the built-in CA (`[tls].ca_dir`), kept in memory;
  `client_auth = "require"` + `client_ca` enables mTLS (needs TLS).
- The IPC socket is bound under a temporary name, set to `0600` and renamed into place, so it is never
  reachable with wider permissions. A stale socket of a crashed process is replaced; a live one or a
  regular file at the path is a start error.
- **Windows:** `ipc_socket` is a named pipe (`\\.\pipe\aldap` by default, `github.com/Microsoft/go-winio`).
  Its DACL grants access to SYSTEM and Administrators only (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`), remote
  clients are rejected (`FILE_PIPE_REJECT_REMOTE_CLIENTS`), a pipe already served by another process is a
  start error, a path outside `\\.\pipe\` is a start error. Clients need an elevated shell. Manual
  checklist: `docs/windows.md` (not covered by CI, SPEC §10.5).

## Tokens and scopes

`[[api.token]]`: `name`, `token` / `token_file` / `token_env` (≥ 32 bytes), `scopes`, `allow_cidrs`.

- Scopes: `events:read`, `locks:read`, `locks:write`, `status:read`, `dir:read`, `dir:write`, `admin`;
  **`admin` implies every scope**. `dir:write` does not include `dir:read`: a token that changes the own
  directory and reads it back has both. With `dir:write` alone every change answers only which entry it
  is («Own directory» below).
- A scope is not a role of the admin panel: it opens everything it names, `events:read` every event, the ones
  about the server included. A token is for a system or for an administrator of the server; a person whose
  role in the admin panel is lower than `admin` works in the admin panel (SPEC §42.1).
- Comparison is constant-time: the presented token is hashed (SHA-256) and compared with every
  configured token hash with `crypto/subtle`, without an early exit. Token values are not kept in memory.
- Answers: no or unknown token → `401` + `WWW-Authenticate: Bearer`; source outside `allow_cidrs` →
  `403 forbidden_source`; missing scope → `403 insufficient_scope`.
- A call that goes on is held to the same checks until it ends: a wait of `GET /v1/approvals`, the stream
  of events, the download of a copy of the store and the check of the logs give nothing more to a token that
  was removed or lost its place (`data_location`), its scope or its address meanwhile.
- `rate_limit_rps` is a token bucket per client address, for IPv6 per `/64` network (`429` + `Retry-After: 1`); `0` disables it.
  The IPC socket is not limited.
- Every served call to a `locks:write`, `admin`, `dir:read` or `dir:write` endpoint emits
  `api_call{method, path, token_name, client_ip, status}` (level `medium` for status ≥ 400). IPC calls
  carry `token_name = "ipc"`, `client_ip = "local"`.
- Every refusal by the token, its rights, its address or `rate_limit_rps`, on reads too, is the event
  `api_denied{reason, method, path, token_name, count, since}` (level `medium`) in place of
  `api_call` (SPEC §43.9). `reason`: `unauthorized`, `forbidden_source`, `insufficient_scope`,
  `ipc_only`, `system_only` or `rate_limited`. `path` is the path of the endpoint, without names of
  people. `token_name` is absent without a token and with an unknown one: no part of it is kept. The
  refusals of one address (for IPv6 its `/64` network), one reason and one token within a minute are
  one event with their number, sent when the minute ends; the log has the first one at once.
- **The place of the data** (SPEC §47.5): where the personal data section works, a token with any scope
  besides `status:read` needs `data_location`. Without it every call of the token answers `403 forbidden`,
  also one that `status:read` opens.
- **Accounts with a role in the admin panel** (SPEC §43.11): a token without the scope `admin` has the
  limits of the role `operator`. `POST /v1/blocks`, `DELETE /v1/blocks/{account}` and
  `POST /v1/locks` for such an account, and removing a block or a lock an administrator set, are
  `403 insufficient_scope` with the events `admin_denied` and `api_denied`. The IPC socket acts as
  `admin`. A block set before version 0.102.0 has no mark of who set it and is removed with the scope
  `admin`.
- Calls with the scope `ipc` in `docs/openapi.yaml` are served on the IPC socket only: over TCP
  every token, `admin` included, gets `403 ipc_only`. Each served call emits `api_call`.
- Tokens, scopes, CIDRs, the rate limit and the metrics settings follow a reload. A reload also reads
  the files of the certificate, of its key and of `client_ca` again, and `[tls]` `min_version` and
  `legacy_ciphers`: new connections get them (the log says «certificate loaded again»); a pair that does not fit leaves the
  previous one in force and is an error in the log. Another `listen`, path in `tls`, `client_auth`,
  `metrics.listen` or `ipc_socket` takes effect after a restart (a warning is logged).

## Endpoints

All answers are JSON except `GET /v1/config` (`application/toml`), `/metrics` (Prometheus text),
`/v1/indicators?format=plain` (`text/plain`) and the SSE stream. Errors: `{"error": "...", "code": "..."}`.

| Endpoint | Source of the data |
|---|---|
| `GET /v1/status`, `/v1/upstreams`, `/v1/profiles` | current daemon (profiles without secrets), `Limiter`, `ids.Engine`, `Bus.Seq`; `alerts` of the status are the states in which the server cannot work as it should (SPEC §42.2), the same as on «Overview» of the admin panel |
| `POST /v1/upstreams/{name}/check` (`admin`) | checks every server of the upstream at once with the service account (SPEC §32.4, «Check now»): `202`; `404` unknown upstream; a second check within 10 seconds does nothing |
| `GET /v1/approvals`, `POST /v1/approvals/{id}/cancel` (`admin`) | the requests of people to confirm their own sign-ins that wait (`approve.Queue`), and the end of one: `204`, the sign-in is refused; `404 not_found` when it does not wait, `404 no_store` without a store. No call approves a request with the scope `admin` or over the IPC socket (SPEC §36.3) |
| `GET /v1/approvals` (`approvals:read`) | the requests of the people the trusted system can name (`docs/trusted-system.md`): `id`, `person` (as `identify_by` of the token says), `profile`, `title`, `client_ip`, `requested`, `expires`, `decide` (the application takes the answer from this system) and the `fields` of the token (`login`, `name`, `mail`). `wait` (0–30, seconds) holds the answer until the list changes: with `If-None-Match` until it differs from that `ETag`, without it until it is not empty. `304` when nothing changed, `503 too_many_streams` over `api.max_streams`. The token is checked again before every answer |
| `POST /v1/approvals/{id}/approve`, `POST /v1/approvals/{id}/deny` (`approvals:decide`) | the answer of the person: `{"person": "…"}`, for a denial also `"not_me": true`. `204`; `403 application_refuses` when `approve_by` of the application does not name the token, `403 wrong_person` for another person than the one of the request, both with the event `approval_refused`; `404 not_found` when the request does not wait. The scope `admin` and the IPC socket do not open the call |
| `POST /v1/approval-windows` (`approvals:decide`) | `{"profile", "person", "open"}` opens sign-in ahead to an application with `approve_mode = "ahead"` (`200` with `until`) or closes it (`204`); refused as an answer, `409 approvals_paused` while the approvals of the account are paused |
| `POST /v1/pairings` (`approvals:read`) | `{"code"}` connects the system to the person who got the code on the user page (`identify_by = "pairing"`): `200` with `person` and the `fields` of the token. `403 invalid_code` for a code that is unknown, used, expired or made for another system, `409 no_pairing` for a token without `pairing` |
| `GET/POST /v1/locks`, `DELETE /v1/locks/{target}/{key}` | `ratelimit.Limiter` (`source = api`, optional `reason`) |
| `POST /v1/lockdown` | `Limiter.SetLockdown(…, "api")` |
| `GET /v1/indicators` | `ids.Engine.Indicators` + active locks |
| `GET /v1/events` | with `after`: `Bus.Since(after)`, then `types` filter and `limit` (≤ 10000); without it the newest events from `signin.History.Find`, or the buffer from its start; a selection of sign-ins from `signin.History.Find` or `signin.Recent` |
| `GET /v1/events/stream` | `Bus.Subscribe` + `Bus.Since(Last-Event-ID)` |
| `GET/PUT /v1/config`, `POST /v1/reload` | the configuration file and the serve loop |
| `POST /v1/profiles/{name}/test` | `vdir.Directory.Test` (same pipeline as `aldap check --as-client`) |
| `GET /v1/profiles/{name}` (`admin`) | the page of an application (SPEC §32.9): `title`, every key with where its value comes from (`file`, `environment`, `default`, `console`; secrets and decoy accounts `"***"`), the selection (searches, sources, groups, conditions, whether disabled accounts are left out), the rules of the fields (`from`, `computed`, `mask`; never values), the technical login and `people` (absent without a copy); `404` unknown profile |
| `GET /v1/profiles/{name}/users` (`admin`) | a page of the people of the copy (`q` at most 256 bytes, `page`, `per_page` 1–200, default 50) with access, block, how each is included (`subtree`, `source`, `group`, `filter`, with `via_dn`) and the fields of `[web.admin] user_fields`; `409 not_replica` without a copy |
| `GET /v1/apps/logins` (`admin`) | the technical logins (`client_bind`) of the profiles: DN, `origin` (`file`, `environment`), `last_login`, `failures_day`, `failures_by_address` (address, count, the last one; at most 100, the latest first) and `since` (the start of the service: the record is kept in memory); the password is never returned |
| `GET /v1/users`, `GET /v1/users/{account}` | accounts of the directory copies (in `standalone` of the whole own directory) with access state, block, Insigno password, 2FA, `link` and `totp_link` (no hash, secret or code); `admin`; `404 not_vault` in `proxy` without a profile that checks a 2FA code (`auth = "upstream"`, `second_factor = "totp"`), `503 store_locked` (docs/vault.md) |
| `POST /v1/users/{account}/link` | `vault.CreateLink`: `201` with the code and, with `[web.portal] base_url`, the link as a full address (`url`), shown once (`Cache-Control: no-store`); `400` for an account no `auth = "local"` profile serves |
| `DELETE /v1/users/{account}/link` | `vault.RevokeLink`: `204`; `404` when the account has no valid link |
| `POST /v1/users/{account}/totp-link` | a link for connecting 2FA to an account that signs in with the password of the directory and a code (SPEC §35.4), in `proxy` too: `201` as for a password link, with `purpose` `totp`; a new link replaces the valid one. `400` for an account that does not sign in to the user page with the password of the directory: of no profile that checks a code before it while `[web.portal] password` is `aldap`, or with an Insigno password; `403` for an account with a role in the admin panel; `409` while 2FA is connected |
| `DELETE /v1/users/{account}/totp-link` | cancels that link: `204`; `404` when the account has no valid one |
| `DELETE /v1/users/{account}/totp` | `vault.ResetTOTP`: `204`; `404` when the account has no 2FA; `403` for an account with a role in the admin panel (only the role `admin` resets it in the admin panel, SPEC §32.1) |
| `DELETE /v1/users/{account}/password` | `vault.RemovePassword` (SPEC §35.7): the person signs in to the user page with the password of the directory and a 2FA code again; the web sessions of the account end, the passwords of applications stay: `204`; `400` unless `[web.portal] password` is `directory`, `403` for an account with a role in the admin panel, `404` when the account has no Insigno password; event `password_removed` |
| `GET /v1/users/{account}/app-passwords` | the passwords of applications of the account (SPEC §31.5): `profile`, `title`, `kind` (`generated`, `own`), `set`, `last` (absent before the first sign-in) and `unused` (the profile no longer takes them or is gone); never a password or a hash; also for an account that left the copies |
| `DELETE /v1/users/{account}/app-passwords` | revokes every password of applications of the account: `200` with `revoked` (how many, `0` without any); `app_password_revoked` for each |
| `DELETE /v1/users/{account}/app-passwords/{profile}` | revokes one: `204`; `404` when the account has none for the profile |
| `POST /v1/users/{account}/require-change` | asks for a new password before its next use (SPEC §31.9), body `{"kind": "main"\|"console"\|"app", "profile": …}` (`profile` for `app` only): applications, the user page and the admin panel accept the password only to change it. `204`; repeating it changes nothing; event `password_must_change` with `cause` `admin` and `by`. `400` for a kind and a profile that do not go together, `404` when the account has no such password, `404 not_vault` outside `server.mode = "vault"` or `"standalone"` |
| `POST /v1/users/{account}/restore-access` | gives back an account locked for inactivity (SPEC §34.4), body `{}`, or with `{"profile": …}` its access to that application: `204`; the time of inactivity counts again from now; event `account_inactive_restored` or `app_access_restored` with `by` (the token, `ipc` over the socket) and `source` (`api`, `cli`). `404` when it is not locked for inactivity, `404 not_vault` outside `server.mode = "vault"` or `"standalone"` |
| `GET /v1/breached` | the lists of breached passwords (SPEC §31.8): `off`, `entries` (in force, every source together without repeats), `refresh`, `max_entries`, `file` (`entries`, `size` of `breached_file`), `sources` (per link of `breached_urls`: `index`, `host`, `last_success`, `last_attempt`, `entries`, `size`, `error`), `updating`, `stale`; never a link, only its host; `404 not_vault` in proxy mode |
| `POST /v1/breached/update` | downloads every list by link now: `202` with the state; `404` without a link. A download already running takes the request |
| `GET /v1/passwords/expiry` | the age of passwords (SPEC §31.9): `on` (a limit is set for some kind), `expiring` and `expired` (every account, whatever the filter) and `passwords`, the earliest end first: `account`, `id` (the identifier of the account in the directory, when it has one), `kind` (`main`, `console`, `app`), `profile` (for `app`), `state` (`date`, `never`, `must_change`, `expired`) and `date`; never a password or a hash. `must_change` counts the passwords that must be changed before their next use (asked for by an administrator or found in the list of breached passwords), every account. Without `account` and `within` the list holds the passwords whose age ends within `expire_warning` or ended and those that must be changed; `within` (a duration, 0s–87600h) sets that period; `account` gives every password of one account of the copies, a limit or not (`404` for another one); `kind` keeps one kind. `admin`; `400` for a query that is not valid, `404 not_vault` in proxy mode, `503 store_locked` |
| `GET /v1/inactivity` | the lock for inactivity (SPEC §34.3): `on` (a rule is in force), `soon` and `locked` (every account, whatever the filter) and `entries`, the locks first, then the earliest coming lock: `account`, `id` (the identifier of the account in the directory, when it has one), `kind` (`account`, `app`), `profile` (for `app`), `state` (`inactive_soon`, `inactive_locked`), `date` and `restore` (`self`, `admin`, for `app`). Query: `account` (every coming lock of it), `kind`, `state`, `profile`, `within` (a duration up to `87600h`; default: the warning period of each rule). Scope `admin` or `inactivity:read` (with `allow_cidrs`, for an external notification system). `400` for a value that is not valid, `404 not_vault` outside `server.mode = "vault"` or `"standalone"`, `503` while a copy of the directory is not in force or the store is locked |
| `GET /v1/admins` | the administrators of the admin panel from the directory (the selection of `[web.admin]` groups) with role, access, block, 2FA and its origin, when the admin panel password was set and the valid admin panel link (no hash, secret or code); `admin`; `404 no_store` without `[store]`, `503 store_locked` |
| `POST /v1/admins/{account}/link`, `DELETE /v1/admins/{account}/link` (IPC socket only) | the link an administrator from the directory signs in to the admin panel with the first time (SPEC §33.2): `POST` `201` with the code, once (`Cache-Control: no-store`), and replaces the valid link; `DELETE` `204`, `404` without a valid link. A token, also of scope `admin`, gets `403 ipc_only`. `404` for an account without a role in the admin panel; the events `password_link_created` and `password_link_revoked` name `ipc` |
| `GET /v1/admins/lost` | the accounts that lost their role and keep traces of activity (SPEC §32.3, docs/vault.md «Disabled accounts and lost access»): account, key, the role and the group it had, the state in the directory (`active`, `disabled`, `expired`, `gone`, absent until asked), since when, when the directory was asked and when its data are deleted; the latest first; before them, with `waiting`, the accounts whose loss of the role is not confirmed (SPEC §50.2); `admin` |
| `POST /v1/admins/lost` | confirms the loss of the role of accounts with `waiting`: `{"keys": [...]}` → `{"confirmed": ["name"]}`; their admin panel password and link are deleted; `404 not_waiting` when none waits, `503 store_locked`; `admin` |
| `GET/PUT /v1/settings` (`admin`) | the values of the Settings page of the admin panel kept in the store — password policy (with the age of passwords: `max_age_s`, `console_max_age_s`, `expire_warning_s`, shown with their bounds in `policy.age`; and `breached_on_sign_in`, `warn` or `off`, shown with the value of the file in `policy.breached` as `configured_on_sign_in` and `on_sign_in` — `must_change` is set only in the file, and while the file sets it a change is `400`), generator, link lifetime, user page (in `proxy` too, when it has one), `[privacy]` — the same set and the same checks as `GET/PUT /v1/web/admin/settings` (SPEC §29.9). `PUT` takes the full set of stored values (an absent value goes back to the configuration), checks everything before writing anything and emits `settings_changed` with the names of the changed keys, never the values. A stored value of a key that the file or the environment gives applies only while its group is in `[web.admin] console_edit` (SPEC §32.11, docs/web-api.md «Permissions of the admin panel»); a change of a key that is not the admin panel's to decide answers `403 not_allowed` and names the setting; `closed` names these keys with what gives them; `400 bad_request`, `404 no_store` without `[store]`, `404 not_vault` for values of `vault` mode in `proxy`, `503 store_locked` |
| `PUT /v1/profiles/{name}/transition`, `DELETE /v1/profiles/{name}/transition` (`admin`) | the end of the transition period kept in the store, as `PUT`/`DELETE /v1/web/admin/apps/{profile}/transition` (`{"until": RFC 3339}`); it applies while the file has no `transition_until`, or over it with `profile.<name>.console = "edit"` (SPEC §32.11): `403 not_allowed` otherwise, and for an end later than the one in force without that permission; `404` unknown profile, `409 not_vault` |
| `POST /v1/profiles` (`admin`) | creates an application of the admin panel (SPEC §32.11, §33.2), as `POST /v1/web/admin/apps`: `{"name", "title", "listen", "base", "group", "filter", "attrs", "second_factor", "bind_dn"}`; the same checks, the configuration merged with the file passes the checks of `aldap check` before anything is stored. `201` with the technical login and password, shown once (`Cache-Control: no-store`); `403 not_allowed` without `[web.admin] console_apps = true` or with `console_read_only = true`, naming the key; `409 exists` for a name in use; `400 bad_request`; `404 no_store` without `[store]`; `503 store_locked` |
| `PATCH /v1/profiles/{name}` (`admin`) | changes only the fields given (`AppPatch`): of an application of the admin panel its values, of an application of the file with `profile.<name>.console = "edit"` the title, the group, the 2FA code and, with `auth = "local"`, the passwords; `reset` returns the values of the admin panel over an application of the file to the file first. The change is made under one lock, so two clients do not overwrite each other. `204`; `400` for an empty body, a value the application cannot take or a field the admin panel does not change; `403 not_allowed`, `404` unknown application |
| `DELETE /v1/profiles/{name}` (`admin`) | deletes an application of the admin panel with its technical password: `204`; `403 not_allowed`, `404` |
| `POST /v1/profiles/{name}/password` (`admin`) | a new technical password of an application of the admin panel; the old one stops at once. `200` with the password, shown once (`Cache-Control: no-store`); `400` for an application of the file |
| `GET /v1/profiles/{name}/toml` (`admin`) | the table `[profile.<name>]` of an application of the admin panel, to move it into the configuration file (docs/aldapctl.md); never the password or its hash |
| `POST /v1/profiles/{name}/sync` | asks the replica of the profile for a sync now: `202`; `404` unknown profile, `409 not_replica` without `cache.mode = replica`; the outcome is `replica_synced` / `replica_sync_failed` (`docs/cache.md`) |
| `POST /v1/profiles/{name}/record` | `{"state": "on"\|"off"}` starts or stops the recorder of the profile (`internal/record`, docs/record.md); `404` unknown profile, `409 no_record_file` without `record.file`, `500` when the file cannot be opened (symbolic link, not a regular file, no permission) |
| `POST /v1/baseline/{profile}/learn` | `ids.Engine.Learn` (the baseline window is process-wide) |
| `GET /v1/blocks`, `POST /v1/blocks`, `DELETE /v1/blocks/{account}` | Insigno blocks (`internal/dirstate`, docs/vault.md): `404 no_store` without `[store]`, `503 store_locked` while the store is locked, `409 exists` (already blocked), `409 ambiguous` (the name matches several entries), `409 by_key` (nobody who has the name now is blocked; the message lists the keys of the blocks that show it), `404 not_found`, `503 unavailable` (the directory cannot be asked) |
| `GET /v1/sync/{profile}/held`, `POST /v1/sync/{profile}/held` (`admin`) | the snapshot held by the sync guard and the decision on it (`{"decision": "approve"\|"reject", "id"}`, docs/vault.md): `404 not_held`, `409 held_changed` (a newer snapshot replaced the reviewed one), `404` unknown profile, `409 not_replica` |
| `GET /v1/store` | state of the store (`mode`, `configured`, `state` = `none`/`locked`/`unlocked`, `reason`, `half2` = `file`/`keyholder`, `schema`, `blocks`, `admins`); never a key |
| `POST /v1/store/unlock` (`admin`) | one more request for the second key half (`503 unavailable` with the reason when it fails) |
| `GET /v1/store/backup` (`admin`) | `application/x-tar` with a copy of `vault.db`, `replica.db` and, in `standalone`, `directory.db`, all taken at one moment (`Cache-Control: no-store`). One copy is downloaded at a time (`409 backup_running`) and within an hour; `503 unavailable` when it failed before its first byte. Emits `store_backup_downloaded{by, bytes, complete}` |
| `POST /v1/store/backup` (`admin`) | a copy into `[store.backup] dir` at once, as the scheduled copies, with `keep` applied → `file` (the name of the copy, never a path), `taken`, `bytes`; `409 no_backup_dir` without the directory, `409 backup_recent` when the newest copy is younger than a minute, `503 unavailable` when the copy failed; `store_backup_done` or `store_backup_failed` |
| `GET/POST /v1/dir/ous`, `GET/PATCH/DELETE /v1/dir/ous/{id}`, `GET/POST /v1/dir/users`, `GET/PATCH/DELETE /v1/dir/users/{id}`, `POST /v1/dir/users/{id}/restore`, `POST /v1/dir/users/bulk`, `GET/POST /v1/dir/groups`, `GET/PATCH/DELETE /v1/dir/groups/{id}`, `POST /v1/dir/groups/{id}/restore`, `GET/POST /v1/dir/fields`, `GET/PATCH/DELETE /v1/dir/fields/{name}`, `POST /v1/dir/fields/{name}/restore`, `POST /v1/dir/import` (`dir:read` / `dir:write`), `PUT/DELETE /v1/dir/import/capture` (`admin`) | the own directory of `server.mode = standalone` (`internal/directory`, [below](#own-directory)); `404 not_standalone` in other modes |
| `GET /v1/dir/users/{id}/changes` (`admin`) | the data of a user before and after its changes (SPEC §42.3), the newest first: `days`, `uid`, `entries` (`id`, `at`, `by`, `field`, `from`, `to`, `secret`) and `more`; `before` and `limit` (1–500, 100 by default) select a page. A password and a 2FA secret have `secret: true` and no value, an SSH key is its fingerprint, `groups` names the group added (`to`) or removed (`from`). The view is recorded in the log of actions with personal data before the answer: `503 unavailable` when it cannot be. `404 not_standalone` in other modes |
| `GET/PUT /v1/privacy/notice`, `POST /v1/privacy/notice/publish`, `GET /v1/privacy/acknowledgements`, `GET/PUT /v1/privacy/settings` (`admin`) | the privacy notice, its versions and the records of acknowledgement, the stored values of `[privacy]` (`internal/privacy`, [below](#privacy)); `404 not_vault` where the section does not work |
| `GET/POST /v1/privacy/requests`, `GET/POST /v1/privacy/requests/{id}`, `GET/POST /v1/privacy/requests/{id}/copy` (`admin`) | the data requests of people and the copies of data ([below](#privacy)); `404 not_vault` where the section does not work |
| `GET /v1/privacy/planned`, `POST /v1/privacy/planned/{id}/postpone`, `POST /v1/privacy/planned/held/confirm` (`admin`) | the planned deletion: the steps of the next seven days, postponements and the held pass ([below](#privacy)); `404 not_vault` where the section does not work |
| `GET/POST /v1/privacy/breaches`, `GET/PATCH /v1/privacy/breaches/{id}`, `GET /v1/privacy/register?lang=en\|uk`, `GET /v1/privacy/compliance`, `POST /v1/privacy/compliance/backup` (`admin`) | the journal of data breaches, the register of processing and the compliance page ([below](#privacy)); `404 not_vault` where the section does not work |
| `GET /v1/privacy/recipients` (`admin`) | who gets data of people and in which country, and who gets none and why ([below](#privacy)); `404 not_vault` where the section does not work |
| `GET /v1/privacy/log?account=NAME` (`admin`) | the log of actions with personal data of one person ([below](#privacy)); with any `[store]`, `proxy` included |
| `GET /v1/privacy/log/seals`, `POST /v1/privacy/log/verify` (`admin`) | the seals of the logs and the check of all of them ([below](#privacy)); with any `[store]` or with `[events.file]`, `proxy` included; else `404 no_store` |
| `GET /v1/admin/totp` (IPC socket only) | name, 2FA secret and `otpauth` URI of the emergency administrator of the admin panel for `aldapctl admin totp-show` (`Cache-Control: no-store`); `404` when none is configured (docs/web-api.md) |
| `GET /v1/requests`, `GET /v1/requests/{code}`, `POST /v1/requests/{code}/approve`, `.../reject`, `.../revoke`, `POST /v1/requests/revoke-all` (IPC socket only) | the requests of the admin panel for the permission of the server (SPEC §33.4) for `aldapctl request`: the list gives the first two characters of each code, the other calls take the full code; `approve {"for": "30m"}` up to `[web.admin] permit_max` (`400` beyond it), `409 answered` for a request with an answer; `revoke-all` answers how many ended. `404` without the web API. The events `server_request` name `ipc` (docs/web-api.md «Permission of the server») |
| `GET /v1/drafts`, `GET /v1/drafts/{account}`, `DELETE /v1/drafts/{account}`, `GET /v1/console/values`, `POST /v1/console/values/reset` (IPC socket only) | the drafts of the admin panel and the values of the admin panel for keys of the configuration (SPEC §32.11, §33.6, §33.9) for `aldapctl draft` and `aldapctl console`: the list gives the account, the number of changes and the times; a draft and the values never carry the value of a secret (`secret: true`); a value has `applies`, `level3` when it was set with the permission of the server, and `given` (`file` or `environment`) when the key is set there too; `reset {"keys": [...]}` or `{"all": true}` returns keys to the value of the file, also with `console_read_only`, and answers `{"keys"}`; `"check": true` resets nothing and names in `closes` (`kind`, `name`, `problem`, `key`) the recipients of data that would get none after it, with `confirm` for exactly this reset; without that `confirm` such a reset answers `409 confirm` with the same fields and changes nothing; `404 no_store` without `[store]`, `409 ambiguous` for a name several drafts share |
| `GET /v1/config/changes` (IPC socket only) | the log of values (SPEC §42.3) for `aldapctl config changes`: the values of settings before and after the changes made in the admin panel, the newest first, with `days`, `entries` and `more`; `key` selects a key or a section, `before` and `limit` (1–500, 100 by default) a page; a secret has `secret: true` and no value; `404 no_store` without `[store]` |
| `GET /metrics` | `metrics.Handler` |
| `GET /healthz`, `/readyz` | process alive; every `proxy` profile has an upstream server `up`, in `standalone` the store is unlocked |

### Locks

`POST /v1/locks {"target": "ip"|"account", "key": "...", "duration": "1h", "reason": "..."}` → `201` with the
lock. IP keys are stored canonically (`::ffff:192.0.2.7` → `192.0.2.7`), accounts under the key binds are counted under (`ratelimit.AccountKey`: lower-case, realm of a UPN and domain of `DOMAIN\user` removed — `Alice@corp.local`, `CORP\alice` and `alice` are one lock, for `POST` and `DELETE` alike); `duration`
defaults to `15m`, at most `8760h`. An existing lock that lasts longer is kept. `DELETE` → `204` or `404`.

Every lock has `scope`: `app` (an account or an address locked in the application named by `profile`),
`all` (every application and the user page; locks by hand and by the detectors) or `directory` (every
application that checks the directory password). `DELETE` without a query removes every lock of the key, in
every scope; `?scope=app&profile=<name>`, `?scope=all` or `?scope=directory` removes that one lock (`400`
for any other combination, `404` when no such lock is active).

### Blocks

`POST /v1/blocks {"account": "...", "reason": "...", "until": "2026-12-31T00:00:00Z"}` → `201` with the
block; `until` is optional (`null` = until removed) and must lie in the future; `reason` is required,
at most 500 characters. The block names the account that the directory finds for `account`
(`sAMAccountName`/`uid`, UPN/`mail`, `DOMAIN\user` or a DN under the profile subtrees of an upstream).
`DELETE /v1/blocks/{account}` takes the account name or the DN the person has now, or the block key →
`204`; `409 by_key` names the keys to choose from when only the block shows the name (docs/vault.md
«Insigno blocks»). `by` is the
token name (`ipc` over the IPC socket), `source` is `api` (`cli` over IPC). `source` `restore` is a
block made after the backup the store was restored from (docs/privacy.md «Deleted and blocked people
after a restore»): `reason` is empty, and `account` too until a copy of the directory knows the
account; it is then removed by its `key`.

### Own directory

SPEC §25, §29.2; docs/standalone.md. `{id}` is the `entryUUID` of the entry.

- `GET /v1/dir/ous` returns every unit, sorted by DN. The lists of users and groups take `?q=`
  (part of the login, the names or the mail of a user; of the name or the description of a group;
  case ignored; at most 256 characters), `?uid=` / `?cn=` (exact, case ignored), `?parent=` (the
  `entryUUID` of a unit; present and empty = the root), `?limit=` (default and at most 1000) and
  `?offset=`, `?deleted=` (`false` by default: entries not marked for deletion; `true`: only
  marked ones; `any`: both). Every list answers `{"items": […], "total": N}`.
- Every change answers `id`, `dn` and `version` of the entry (`name` and `version` of a custom field).
  A token that also has `dir:read`, `admin` or the IPC socket gets the whole entry; the card of a user is
  then an entry of the log of actions with personal data, as when it is read, and when that cannot be
  written the answer is the short one.
- `POST` creates (`201`); `PATCH` sends only the fields it changes, an empty value
  clears an optional field, a body that names no field is `400 bad_request`; `"version"` in the body, or `?version=` for `DELETE`, refuses the call
  with `409 changed` when the entry was changed in between. A unit is deleted only when empty
  (`409 not_empty`); a move into its own subtree or a group cycle is `409 cycle`. A unit that is the
  search base of a profile, or holds one, is not renamed, moved or deleted (`409 in_use`, the
  message names the profiles): change the bases of the profiles first.
- A refusal of a value names it: `400 invalid` or `409 exists` with `"field"`. The texts never
  repeat a value of an entry.
- While the store is locked or the file could not be read: `503 unavailable`.
- `by` in the history and in `dir_changed` is the token name, `ipc` over the IPC socket.
- Users carry `uidNumber`, `homeDirectory` and `loginShell` (empty = the template of
  `[directory.posix]`), `sshPublicKey` (a list) and `fields` (`{"name": ["value", …]}`); groups
  carry `gidNumber` and `fields`. A number sent on create or change is set by hand; a number in use
  or given before is `409 exists`. `fields` in a `PATCH` changes only the fields it names; an empty
  list clears one (docs/standalone.md).
- Custom fields: `GET /v1/dir/fields?kind=user|group` lists the definitions with the number of
  entries that have a value (`entries`), deleted ones included (`deleted`); `{name}` is the field
  name, case ignored. `POST` creates (`201`); `PATCH` changes `labels`, `type`, `multi`,
  `required`, `unique`, `max_length`, `personal`, `self_service` (the user changes the value on the
  user page; fields of users only); `DELETE` answers `204` when the field is removed
  and `200` with the definition when it is marked deleted; `POST …/restore` restores a marked one.
- A change the values in the directory do not allow is `409 conflict` with `"field"` and the
  number of entries in the text. A change that needs a confirmation is `409 confirm` with
  `"count"`; the same call with `"confirm": <count>` in the body (`?confirm=<count>` for `DELETE`)
  runs it. A count that no longer matches is asked again.
- Deletion (SPEC §25.9): `DELETE /v1/dir/users/{id}` and `DELETE /v1/dir/groups/{id}` mark the
  entry for deletion (`"deleted"` of the entry is the time); `?version=` works as for a change.
  A marked entry is read by its `{id}` and listed with `?deleted=true|any`; it is not changed and
  not added as a member (`409 deleted`). `POST …/{id}/restore` brings it back (`409 not_deleted`
  when it is not marked). The group `directory.posix.primary_group` is not marked
  (`409 conflict`). References to marked entries carry `"deleted": true`.
- Mass actions: `POST /v1/dir/users/bulk` with `{"action": "disable"|"delete", "ids": […]}` (1 to
  1000 `entryUUID`s of users) answers `{"action", "changed": […], "unchanged": […]}`; users already
  marked, or already disabled for `disable`, are `unchanged`. When more users than
  `privacy.mass_guard` would change, nothing changes and the answer is `409 confirm` with
  `"count"`, `"items"` (the users that would change) and `"confirm"`; the same call with
  `"confirm": <value>` in the body runs it within 15 minutes. The value holds for these users in
  their current versions only: a change of any of them, of the list or a restart of aldap asks
  again. All changes of one call are written at once.
- Import (SPEC §26.1, docs/standalone.md «Import from files»): `POST /v1/dir/import?format=ldif|csv`
  with the file as the body (at most 10 MiB, `413 too_large` above), or `format=ldap` with no body
  for the server of `[migration]` (SPEC §26.2, docs/standalone.md «Import from a server»):
  `409 no_source` without `migration.url`, `400 bad_request` with a body or `unit`,
  `502 source_unavailable` when the server does not answer, refuses the reader or returns more
  than 100,000 entries or 256 MiB; `422 too_many` when the import would make more than 10,000
  units or 10,000 groups of the column `groups`. `update=true` changes existing entries that differ; `unit=<entryUUID>` puts every entry into that unit. Without `apply=true` it
  is a check: `{"report": …, "applied": false, "confirm": …, "expires": …}` and nothing changes.
  `apply=true&confirm=<value>` with the same file and options imports exactly the checked entries in
  one transaction and answers `{"report": …, "applied": true}` with `passwords.stored` and
  `passwords.failed`. A confirmation that is missing, of another file or options, or expired is
  `409 confirm`; a directory that changed so that the report differs is `409 changed`; both carry
  the new check. A file that does not parse is `400 format` with `"line"`. The report lists the
  counts per kind, `skipped` (with `line`, `reason`, `field`), `not_moved` (attribute, number of
  entries, reason), `state` (users read, how many of them have an attribute that says whether they
  are disabled, how many are disabled, how many have an end of access; not for a CSV file), `passwords` (moved, kept, without, `unsafe` by scheme with the accounts),
  `updated` (with the fields), `created` and `notes`; an updated or created group has the new
  members in `added`, a user `state` (`active`, `disabled`, `expired`) when it is new or changes.
  `matched` names accounts already here. Those the file names by the login alone: `same_login`
  (left as it is) or, with `update=true`, `linked` (gets the identifier of the source, and the
  password when it has none). Those linked to the entry of the file before, without an own password,
  for which the file has a hash: `password_left` (not moved) or, with `update=true`, `password_moved`. `roles` names who gets (`role_gained`) or loses (`role_lost`) a role
  of the admin panel, `field` is its group. Password hashes are never in an answer.
- End of keeping passwords at sign-in (SPEC §26.3): `PUT /v1/dir/import/capture {"until": "2026-12-31T23:59:59Z"}`
  sets it in place of `migration.capture_until`, `DELETE` returns to the configuration: `204`;
  `400 bad_request` without `until`, `409 no_source` without `migration.url`. An end later than the
  one in force is `409 change_required` (SPEC §42.8): set `migration.capture_until` in the file or in
  a draft of the admin panel, confirmed on the server.
- Who has a role in the admin panel (SPEC §21.1): a token without the scope `admin` gets `403
  role_protected` for a change of the groups of `[web.admin]`, of the groups nested in them or of an
  entry with a role; event `admin_denied`.
- The date of birth (SPEC §43.11): a token without the scope `admin` gets the same `403
  role_protected` for a change of `dateOfBirth`, an import included; the same date sent back is no
  change.

### Privacy

SPEC §27; `server.mode` = `vault`, `standalone`, or `proxy` with a profile that checks a 2FA code
before the password of the directory (SPEC §35.5), except the log, which any `[store]` keeps. The
data is in `vault.db` (buckets `privacy`, `notice_acks`, `privacy_log`, `data_requests`,
`data_copies` and `planned_deletion`).

- `GET /v1/privacy/notice` answers the state of the notice: `draft` (the texts of the administrator:
  `intro`, `where`, `abroad`, each with `uk` and `en`), `current` (the version in force: `version`,
  `published`, `by`; absent before the first one), `next` (the number of the next version), `stale`
  and `reasons` (why the version in force no longer matches the settings or the draft),
  `missing` (the settings the notice needs and does not have: `controller_name`,
  `controller_address`, `contact`), `read` and `people` (how many people acknowledged the version in
  force, out of how many; `-1` when unknown) and `preview` (the next version per language).
- `PUT /v1/privacy/notice` saves the draft (each text at most 4000 characters, no control
  characters except line breaks; `400 bad_request` otherwise) and answers the state.
- `POST /v1/privacy/notice/publish` with `{"version": <next>}` publishes the next version and
  answers it (`201`). `409 notice_changed`: another version was published since `next` was read;
  `409 unchanged`: nothing changed since the version in force; `409 notice_incomplete`: the name of
  the data controller (`privacy.controller_name` or the name of the organisation), its registered
  address (`privacy.controller_address`) or the contact (`privacy.contact`) is not set, and the
  message names what is missing. Versions are never changed or deleted.
- `GET /v1/privacy/notice/file?lang=uk|en` answers the version in force as `text/html`, a complete
  document to print or to keep; `404 no_notice` before the first version.
- `GET /v1/privacy/notice/unread` answers `text/csv` with `account` and `name` of the people who can
  sign in to the user page and have not read the version in force (`Cache-Control: no-store`); `404
  no_notice` before the first version. The export is in the log of actions with personal data.
- `GET /v1/privacy/acknowledgements?version=N` or `?account=NAME` (one of them, `400 bad_request`
  otherwise) answers `text/csv` with `account`, `version`, `acknowledged_at` per record
  (`Cache-Control: no-store`); `404 not_found` for an unknown version or account.
- `GET /v1/privacy/settings` answers `configured` (the values of the configuration file), `stored`
  (the values kept in `vault.db`), `effective` (the values in force) and `ranges` (the bounds of
  every number). `PUT /v1/privacy/settings` takes the full set of stored values
  (`controller_name`, `controller_address`, `contact`, `days` keyed as in `[privacy]`); a key that is absent falls back to
  the configuration file, an empty body removes every stored value. A value out of its bounds is
  `400 bad_request`. A change is the event `settings_changed` with the names of the keys.
- `GET /v1/privacy/requests?state=open|closed` (default `open`) answers `items` and the counts
  `open` and `closed`. Open requests are ordered by the term to consider, closed ones newest
  first. A request has `id`, `account`, `name` and `dir_id` while the account is known, `type`
  (`copy`, `rectify`, `erase`, `object`), `source` (`page` or `letter`), `note`, `comment`,
  `lang`, `created`, `registered_by`, `consider` and `due` (dates), and once closed `closed`,
  `outcome` (`done` or `refused`), `answer`, `closed_by`, `seen`; `reminded` lists the terms
  reminded of. The list has none of the texts (`note`, `comment`, `answer`): it is no entry of the
  log of actions with personal data, one request is. The terms: a copy is considered within 10 working days (Monday–Friday), the other
  types within 10 days; every request is fulfilled by the earlier of 30 days and the same day of
  the next month.
- `POST /v1/privacy/requests` with `account`, `type`, `note` (required, at most 256 characters,
  one line), `received` (`YYYY-MM-DD`, not later than today; today when absent) and `comment` (at
  most 1000 characters) registers a written request (`201`). The account may be one without
  access; `404 not_found` for a name no copy or directory holds; `409 request_open` while a
  request of the same type of the person waits for an answer. A written request is sent at noon of
  the day of receipt, or at the time of registration when that is earlier.
- `GET /v1/privacy/requests/{id}` answers one request; `POST /v1/privacy/requests/{id}` with
  `outcome` and `answer` (at most 2000 characters) closes it. A request sent from the user page
  needs the answer, which the person reads there; a refused copy keeps no answer, and a copy is
  not closed as `done` until the copy exists. `409 request_closed` for a closed request. A request
  changes nothing by itself: the change is made on the card of the user.
- `POST /v1/privacy/requests/{id}/copy` with `lang` (`en` or `uk`) forms the copy of data of an
  open request for a copy, closes the request as `done` and answers it with `copy` (`ready`),
  `copy_until` and `copy_lang`. The copy holds the record of the person, the access of the
  account, the requests, the acknowledgements of the notice, the log and the facts of the
  processing (the notice in force, or the notice the settings make while none is published);
  password hashes, 2FA secrets and NT hashes are never in it. The copy is kept sealed in
  `data_copies` for `privacy.copy_available_days` and the forming is written to the log
  (`export`/`copy`). `400 bad_request` for another language or a request of another type,
  `409 request_closed` for a closed request.
- `GET /v1/privacy/requests/{id}/copy` answers the copy of a written request as `text/html`
  (`Content-Disposition: attachment`, `Content-Security-Policy: sandbox`,
  `Cache-Control: no-store`); every download is written to the log (`export`/`copy_download`).
  The copy of a request sent from the user page is downloaded there only, once, by the person.
  `404 no_copy` when the request has no copy to download: none was formed, it was downloaded,
  its term ended, or it belongs to the user page. `copy` of a request becomes `downloaded` or
  `expired`; an expired copy is deleted within an hour (`data_deleted`).
- `GET /v1/privacy/log?account=NAME&offset=0&limit=50` (`limit` 1–500) answers `account`,
  `total` and `entries`, the newest first: `t` (the time), `a` (the action: `collect`, `change`,
  `view`, `export`, `delete`, `restrict`, `link`, `request`, `postpone`), `w` (the changed fields, what
  was viewed: `signin_history`, `log`, `request`, or the kind of an export, a collection, a link or a
  deletion: `secrets`, `anonymise`), `by` (the employee or the token; empty for the service), `role`, `p` (the purpose:
  `records`, `account` or `request`) and `r` (the request an action answers: `id`, `type`,
  `created`). The log is kept in `vault.db` (bucket `privacy_log`); in `standalone` the history of
  the own directory is read into it, without the actions of the person. An action answers a
  request when it was taken while a request of the matching type of the person was open: a change
  a request to correct data, a deletion or a restriction a request to delete data. `404 not_found`
  for an unknown account, `503 store_locked` while the store is locked. A view of the card by the
  same employee is written once in ten minutes.
- `GET /v1/privacy/log/seals` answers the seals of the logs: `state` (absent while the seals are
  written, `not_set` or `unavailable`), `last` (the time of the last seal) and `check`, the last
  check. `POST /v1/privacy/log/verify` checks every log now and answers the check: `checked`, `ok`,
  `logs` (each with `log`, `records`, `unfinished`: the sign-ins of the current hour, which still
  count, `lost`: the records it says were never written, `noted`: the records that match only by a
  note of an anonymisation, a deletion or a change of keys, and `noted_at`: when the last of these
  notes was written), `unchecked` (the logs that could not be read), `entries` (records of the log of
  actions), `removed` (those of accounts that left without traces), `history` (changes of the own
  directory), `seals` (`not_set` or `unavailable` when they were not compared), `seal_days` (their
  number), `last_seal` and `mismatches`: `log` (`actions`, `directory`, `signin_history`, `values`,
  `card_values`, `events`, `seals`), `reason` (docs/privacy.md «Seals and the check»), `number` (with
  `to`, one of them), `time`, `action`, `account` and `seal` (the time of the seal that does not
  match). The time of a seal is RFC 3339 in UTC, or a day for a seal of a former version. The check
  reads every record: the answer may take minutes, up to ten.
- `GET /v1/privacy/planned` answers the planned deletion (SPEC §27.5): `items`, the steps due
  within seven days or overdue, each with `id` (the account key), `account`, `name`, `dir_id`,
  `cause` (`access`: the access was lost; `marked`: the user is marked for deletion), `since`,
  `step` (`secrets` or `anonymise`), `days` and `rule` (`grace_days` or `anonymise_after_days`),
  `due`, `at` (the pass that runs it), `waits` (`true`: the directory does not tell whether the
  account is gone, see below) and `postponed` (`until`, `reason`, `by`, `at`); `held`, the
  pass held over `mass_guard` accounts (`count`, `token`, `at`, `items`: the steps of its list
  still due); `next` (the next pass), `postpone_max_days` and `mass_guard`. The terms are those of
  the published notice, or of the settings while none is published.
- The core checks the accounts every hour and runs a pass once a day at 03:00 local time, and at
  start after a missed pass. In `standalone` an account loses access when it is disabled or marked
  for deletion; in `vault` when it is disabled in the directory, its term ended or it left the
  copies of all profiles, and only while the copies of every profile were synced within a day; a
  block here or a temporary lockout starts no count. A loss of access first found after a complete
  check counts from no earlier than that check. While an entry of a copy without an identifier has
  the login, the UPN or the DN of an account, or the identifier of the account stands in two
  directories, nobody knows whether the account is gone: no count starts for it, and the steps
  already planned wait (`waits`). After `grace_days` the pass deletes the Insigno
  password with its history, the 2FA secret, the NT hash, the links and the sign-in counters; a user
  marked for deletion is anonymised instead. After `anonymise_after_days` the account is
  anonymised: the block here (in `vault` and `proxy` only once no directory has the entry with the
  key any more; while one does not answer, the account waits for the next pass), the records of
  acknowledgement, a copy of data not downloaded yet
  and, in `standalone`, the entry of the own directory go; the entry keeps its `entryUUID`, the
  year it closed and its numbers, which are not given again. Anonymisation waits while a request
  of the person is open. The log, closed requests and the history of the own directory are kept until the end of the
  year of the record plus 12 months; the history names its authors by `entryUUID`. After a pass
  that deleted anything the store files are rewritten. Every step emits `data_deleted` or
  `data_anonymised` with the kind, the count and the rule, and is written to the log of the
  person (`delete`/`secrets`, `delete`/`anonymise`). A day before a pass with steps the core
  emits `deletion_planned{count, at}`.
- `POST /v1/privacy/planned/{id}/postpone` with `days` (1 to `postpone_max_days`) and `reason` (at
  most 1000 characters) puts off the next step from the later of its term and now and answers the
  step; it can be repeated. A postponed step leaves the held list. `400 bad_request` for the days
  or the reason, `404 not_found` when the account has no step. Emits `deletion_postponed`.
- A pass whose steps touch more than `mass_guard` accounts runs none of them and emits
  `deletion_held{count}` once per list. `POST /v1/privacy/planned/held/confirm` with the `token`
  of the list runs its steps still due at once and answers `secrets`, `anonymised` and `skipped`;
  `409 held_changed` when the list changed or was run since it was read. Every pass, a held one too,
  checks the access of an account again right before its step: an account that got the access back
  keeps everything. `503 copies_stale` when the copies of the directory are not current: nothing is
  deleted.
- `GET /v1/privacy/breaches` answers the journal of data breaches (SPEC §27.10), the latest
  learned first: `items`, each with `id`, the facts, `created`, `created_by`, `updated`,
  `updated_by` and, when closed, `closed`, `closed_by` and `summary`. The facts are `what` (at most
  4000 characters), `found` (when the controller learned of it, not later than now), `data` and
  `whose` (one line of at most 1000 characters each), `people` (0 to 100,000,000, an estimate when
  unknown), `effects`, `measures`, `authority` and `subjects` (`undecided`, `notified` or
  `not_notified`) and `why`. `POST` records a breach with the facts: `what` and `found` are
  required, the decisions are `undecided` when left out. `PATCH
  /v1/privacy/breaches/{id}` changes the fields given; with `summary` it also closes an open
  breach in the same write. A closed breach is still corrected; `409 breach_closed` for a summary
  of a closed one, and nothing is changed. The events `breach_created`, `breach_updated` and
  `breach_closed` carry the id and who, never the content. The 72-hour countdown runs from
  `found`; with less than 24 hours of it left the core emits `breach_reminder` once for an open
  breach (checked every hour). A record is deleted `breach_log_days` after it is closed.
- `GET /v1/privacy/register?lang=en|uk` answers the register of processing activities (GDPR
  Art. 30) as `text/markdown` (attachment `register-<lang>.md`): the controller and the contact,
  the purposes and the legal basis, the categories of people and data, the recipients and the
  transfer abroad, the terms, the log of actions with personal data with the procedure of keeping
  it, the administrators with their roles (the emergency administrator included) and the security
  measures. It is made from the inputs of the notice (the published version, or the settings
  while none is published), the configuration and the list of administrators. Every export is recorded with its time, who and a fingerprint
  that does not depend on the language.
- `GET /v1/privacy/recipients` answers the recipients of data of people (SPEC §47.5; docs/privacy.md
  «Recipients and countries»): `items`, each with `kind` (`app`, `events`,
  `token`, `hosting`), `name`, `title` of an application, `path` (its table of the configuration),
  `data_location`, `transfer_basis`, `problem` (`no_place`, `unknown_place`, `refused_country`,
  `no_basis`; absent when the recipient gets data), `key` (the key of its place; of a closed one the
  key to set), `console` (set in the admin panel), `form` and `edit` (where the admin panel sets it) and `refused` (what
  it was refused since it is closed or since the start). `unread`: the store is locked, so the recipients set
  in the admin panel are not among them.
- `GET /v1/privacy/compliance` answers the compliance page (SPEC §27.8): `items` in their order,
  each with `id` and `state` (`done`, `action`, or `unmarked` for the backup). `controller` lists
  in `missing` what is not set (`controller_name`, `contact`); `notice` gives `published` and the
  `reasons` why the published notice is out of date; `terms` gives the terms in days;
  `breached_list` is the check of passwords against known leaks (absent in `proxy`, where nobody has
  an Insigno password); `register` gives `exported` and
  needs an action when the register changed since or was never exported; `requests` counts the
  open requests whose term is near or has ended, by term (`term` `consider`, two working days
  before, or `fulfill`, five days before; `count`, `date`, `late`); `backup` gives
  `marked`; `breaches` counts in `overdue` the open breaches whose countdown has ended. The page
  blocks nothing. `POST /v1/privacy/compliance/backup` records that the administrator made sure
  the store is backed up and encrypted and answers the mark (`at`, `by`); the mark does not expire.

### Events and SSE

`GET /v1/events?after=<seq>&limit=1000&types=a,b` returns the records with `seq > after` from the ring
buffer (`[events].buffer_size`). Without `after` the answer holds the newest `limit` events, oldest
first, from the store, so a restart changes nothing in it; the events of one hour joined in one record
carry `data.count` and `data.last`. A record that is in the buffer too has its `seq`, so a client goes on
with `after`; an older one has `0`. Without `[store]`, while the store is locked, with
`privacy.signin_history_days = 0`, with `bundle=true` and when `types` names a kind that is not kept
(`search`, `session_summary`, `shadow_diff`) the answer is the buffer from its start. The header `ALDAP-Events-Source` says
`history` or `buffer`. With `bundle=true` the records are for a diagnostic file: everybody
they are about or name, by a hash with `hash_accounts` too, gets an entry `export` of the log of
actions with personal data first, and without those entries the answer is `503 unavailable`; not with
a selection of sign-ins.

A selection of sign-ins (SPEC §38.5) takes any of `account`, `address` (an IP address or a network,
`192.0.2.0/24`), `app` (the profile), `result` (`ok`, `fail`, `blocked`, `lock`, `unlock`), `since`
and `until` (RFC 3339, or a duration back from now: `30m`, `24h`, `7d`; at most ten years), with
`types` (sign-in types only) and `limit`. It answers from the sign-in history in the store, or from
the buffer without one (no `[store]`, the store locked, `privacy.signin_history_days = 0`); the
header `ALDAP-Events-Source` says `history` or `buffer`. The answer holds the newest `limit` records,
oldest first; the records of the history have `seq` `0`, and the successes of one hour joined in one
record, like the refusals of the limits, carry `data.count` and `data.last`; `data.others` = `true`
marks a record without a name that joins refusals under many names. A selection by a person takes every name of the account
and is an entry of the log of actions with personal data (`docs/vault.md`, «Sign-in history»).
`after` does not go with a selection; a number in `since` is refused with a hint to `after`; `since`
must be before `until`.

`GET /v1/events/stream` sends every record as

```
id: <seq>
event: <type>
data: <aldap.event.v1 JSON>

```

and a `: ping` comment every 15 s. A client that reconnects with `Last-Event-ID: N` (or `?after=N`) gets
`N+1…` from the ring buffer first, then live records, without gaps or duplicates. When the client lags and
its queue overflows, the missing records are read back from the ring buffer by `seq`. Records older than
the buffer are lost; compare the first `id` with `N+1` to detect that.

The stream lasts as long as its token opens it: a reload that removes or replaces the token, takes
`events:read` from it or closes it to the address of the client ends the stream at once, with no event
after that. A client that connects again is refused like any other.

### Indicators

`?format=json` (default) — `[{target, key, score, reasons, hits, first_seen, last_seen, locked}]`;
`?format=stix-lite` — a STIX 2.1 bundle of `indicator` objects only (deterministic ids per key, `pattern`
`[ipv4-addr:value = '…']` / `[ipv6-addr:…]` / `[user-account:account_login = '…']`,
`confidence = min(100, score)`, `x_aldap_*` extensions); `?format=plain` — tab-separated
`target key score reasons locked` lines after a `#` header. `min_score` filters.

### Configuration

- `GET /v1/config` — the effective configuration (file, includes, `ALDAP_*`, defaults) as TOML; every
  inline secret that is set is `"***"`, an unset one is `""` (so the rendering loads back). A body whose
  inline secret is still the placeholder `"***"` is refused (`400 invalid_config`, "masked placeholder"):
  give the secret or move it to `*_file` / `*_env` before `PUT`. Every value of a `headers` table
  (`[[events.webhook]]`, `[[notify.channel]]`) is `"***"` too, names stay; a `headers` value equal to
  `"***"` is refused the same way — keep credentials in `headers_file`, which is rendered as its path.
- `PUT /v1/config?dry_run=true` — step 1 below only: `{"ok": true, "dry_run": true}` or `400`; no backup,
  no write, no reload (`aldapctl config validate`).
- `PUT /v1/config` (TOML body, ≤ 4 MiB):
  1. the body is loaded and validated in memory as if it were the file (includes and environment
     apply, strict file checks) → `400 invalid_config`, **the file is not touched**;
  2. the current file is copied to `aldap.toml.bak.<UTC ts>` (same mode, never overwritten — a suffix
     `.1`, `.2` … is added; backups are not pruned);
  3. the new file is written atomically (temporary file in the same directory, `fsync`, rename);
  4. reload; when it fails (e.g. a port in use) the previous file is restored atomically and the
     previous configuration keeps serving → `500`, the error names the cause.
  The answer is `{"ok": true, "backup": "<path>"}`. Requests are serialized. `409 no_config_file` when the
  configuration comes from the environment only; `409 config_read_only` when the file or its
  directory cannot be written (e.g. a container mount with `:ro`, `docs/podman.md`): view and
  `dry_run` validation still work, edits go through the host file and a reload.
- `POST /v1/reload` — same as `SIGHUP`; `400 invalid_config` keeps the running configuration.
