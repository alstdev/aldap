# internal/events — event bus and sinks (Stage 6)

Implements SPEC §6 (`aldap.event.v1`) and §3.4 `[events]`.

## Producers

Packages emit `events.Event` values to an `events.Sink` (consumer-side
interface, Stage 4). The daemon's sink is the process-wide `runtimeState`
(`cmd/aldap/daemon.go`): every event goes to the bus and to the indicator
scoring of `internal/ids` (`Engine.Note`). Producers never see the envelope.

## Envelope (`events.Record`)

`Bus.Wrap` turns an `Event` into a `Record`:

| field | source |
|---|---|
| `schema` | fixed `aldap.event.v1` |
| `ts` | bus clock, UTC, millisecond precision |
| `id` | ULID (`events.NewULID`: 48-bit Unix ms + 80 random bits, Crockford base32) |
| `seq` | process-wide counter, monotonic; `GET /v1/events?after=<seq>`; `0` in the records of the sign-in history (`docs/vault.md`) |
| `host` | `os.Hostname()` (override: `Options.Host`) |
| `profile`, `conn_id`, `client_ip`, `client_port`, `tls`, `account`, `reason`, `failures`, `upstream`, `upstream_server`, `duration_ms` | the event fields; omitted when unset |
| `account_hash` | `hex(sha256(salt ‖ account))` when `hash_accounts = true`; `account` is then dropped, and the names in `data` are hidden ([below](#names-with-hash_accounts)) |
| `truncated` | `true` when the record was cut to 64 KiB: long texts and lists are shorter than they were, or `data` is empty; omitted otherwise |
| `data` | copied from the event (`{}` when empty) |

`data.filter_norm` / `data.filter` are passed through `events.RedactFilter`,
which replaces the values of `userPassword` and `unicodePwd` terms with
`***` (the virtual directory redacts them first; the bus is the second line).

The salt comes from `events.salt_file`; without it a random salt is drawn at
start (WARN: hashes change at every restart). The bus is created once per
process and survives `SIGHUP`: `seq` keeps counting, the ring buffer keeps
its history, only the sinks are rebuilt (`Bus.Configure`).

### Names with `hash_accounts`

With `hash_accounts = true` no event names the person it is about:

- a name in `data` (`account`, `key` of a lock of an account, `target` of an action on an account)
  becomes the same hash as `account_hash`, so the records of one person still belong together;
- `upstream_dn` is dropped;
- a DN keeps its place in the tree (`dc`, `ou`, `o`, `c`, `l`, `st`) and a filter its attributes; every
  other value is `?` (`base`, `filter_norm`, `observed`, `added`, `removed`, `denied_terms`). The
  field decides, not the look of the value: a DN with a parenthesis is still a DN, and a text that
  is no filter in the field of a filter is `?` whole;
- an address of the API that names an account (`path`) has the hash in its place.

The names of the administrators and tokens who did something (`by`), of applications, units of the
own directory and settings stay. A record in the memory of the process also has the key of the account
(`Record.Key`), which no sink writes; the sign-ins of the emergency administrator have a mark there
that they are of no account of the directory.

## Chain of the file

Every line of `[events.file]` ends with one field more than the record has, `chain`:

| field | meaning |
|---|---|
| `n` | the number of the line; it goes on through rotations and restarts |
| `prev` | SHA-256 of the line before, without its line feed (`""` in the first one) |
| `first` | in the first line of a new file only: the number of the oldest line still kept |
| `old` | in the first line of a new file only: the number of the last line deleted because it was past the term |
| `lost` | how many records before this line were never written |

The other sinks do not have it. The core writes the line and its link outside the path of a sign-in,
and seals the end of the chain once an hour (`docs/privacy.md` «Seals and the check»);
`aldapctl log verify --file` checks files taken from the server. Only the core rotates the file:
`logrotate` and the like break the chain. A core that starts finds the end of the chain in the file or
in the last rotated one; a last line without an end counts as lost.

## Bus

- `Emit` never blocks producers: the record is stored in the ring buffer
  (`buffer_size`, default 100 000) and offered to every sink queue and
  subscription. The buffer takes at most 2 KiB for each record of that number: a longer one
  pushes out more than one old record.
- `include` / `exclude` filter by event type before anything else.
- `Since(seq, max)` / `Last(n)` read the ring buffer (API).
- `Subscribe(n)` returns a channel for in-process consumers (SSE, notify);
  a lagging consumer loses records (counted in `Subscription.Dropped`).
- `Flush()` is a barrier: it returns once every record emitted before the
  call has been written (or dropped) by every sink; the daemon flushes on
  stop so the last events reach the files.
- `Dropped()` reports the per-sink drop counters; they are also published as
  `aldap_events_dropped_total{sink}`.

## Sinks

Each sink runs in its own goroutine behind a bounded queue
(`queue_size`, default 10 000) and receives batches
(`batch_size` / `batch_interval`). `on_overflow = drop_oldest` (default)
discards the oldest queued record; `block` makes `Emit` wait. When the process stops, `block` no
longer waits either (`docs/service.md`, «Stop»).

| sink | config | notes |
|---|---|---|
| stdout | `[events.stdout]` `enabled`, `format = json` | one JSON object per line on the process stdout; with `[store]` off unless `enabled = true` |
| file | `[events.file]` `path`, `max_size_mb`, `max_files`, `compress` | append, 0600; rotation by size to `path.1[.gz] … path.<max_files>[.gz]`, gzip when `compress`; with `[store]` also a new file for every day (UTC), and the files older than `privacy.signin_history_days` are deleted (`data_deleted{kind=events_file}`) |
| syslog | `[events.syslog]` `network = tls|udp|tcp|unix`, `address`, `facility`, `tls_ca_file`, `allow_plaintext` | RFC 5424: `<PRI>1 ts host aldap pid <event> - <json>`; severity warning/notice/info for high/medium/low; `tls`: RFC 5425, the length before each message, the certificate checked for the name in `address`; newline framing on `tcp` and `unix`; one reconnect per failed write |
| webhook | `[[events.webhook]]` `url`, `events`, `batch_size` (100), `batch_interval` (2s), `timeout` (5s), `retry.max/backoff/max_backoff`, `hmac_secret[_file|_env]`, `headers` (values render `***`), `headers_file` (TOML table of headers for credentials), `tls_ca_file`, `queue_size`, `on_overflow` | POST of a JSON array; `X-ALDAP-Signature: sha256=<hex HMAC of the body>`; retries on network errors, 429 and 5xx with doubling backoff; other 4xx drop the batch |

### Connections without encryption

`http://` of a webhook and syslog over `udp` or `tcp` to another host are refused by `aldap check` and
at the start (SPEC §42.9); the message names the key and the line to add. With
`allow_plaintext = true` in the table of the sink they work, and the core

- logs a warning at every start,
- emits `insecure_config{what=plaintext_sink, key}` at the start and after a reload,
- shows the setting in «Weaker settings» of the overview of the admin panel.

This host needs no permission: a loopback address (`127.0.0.0/8`, `::1`, `localhost`) and a unix
socket. The same rule holds for notification channels (`docs/notify.md`). Values of the admin panel kept
from before the permission was needed do not apply after an update, while the other values do; the
admin panel says so on every page.

## Schema test

`docs/events.schema.json` (JSON Schema 2020-12) is checked by
`internal/events/schematest`, a small validator covering the constructs the
file uses (`type`, `const`, `enum`, `pattern`, `format: date-time`,
`required`, `properties`, `additionalProperties`, `items`, `allOf`,
`if/then`). Package tests of every producer (`listener`, `vdir`,
`ratelimit`, `ids`, `upstream` through the daemon) call
`schematest.CheckEvents` / `schematest.Check` on what they emitted; the
end-to-end test `TestStage6_EventsValid` validates everything the daemon
wrote (TESTING.md 34).

## Metrics

`aldap_events_total{event}` and `aldap_events_dropped_total{sink}`
(`internal/metrics`, served by `/metrics` from Stage 7).

## `shadow_diff`

Emitted by the shadow rules of a profile (docs/record.md) when the shadow answer differs from the one
the client got: `data.base`, `scope`, `filter_norm` (password-like values `***`), `added` / `removed`
(at most 20 DNs each: only the shadow answer has them / only the client answer has them),
`added_count`, `removed_count`, `results`, `shadow_results`, `result_code`, `shadow_result_code`;
`duration_ms` is the shadow search time; the connection fields are those of the client search.

## Store and Insigno block events

SPEC §23.4 (docs/vault.md).

| `event` | level | `data` |
|---|---|---|
| `store_locked` | high | `reason`: `keyholder_connect`, `keyholder_tls`, `keyholder_fingerprint`, `keyholder_refused`, `keyholder_clock_skew`, `keyholder_response`, `keyholder_url`, `invalid_half`, `half1_unreadable`, `wrong_key`; emitted once per reason |
| `store_unlocked` | low | `reason`: `unlocked` |
| `local_block_set`, `local_block_removed` | medium | `by`, `reason`, `until` (RFC 3339 or `null`), `source` (`api`, `cli`, `expiry`, `panel`) |
| `sync_held` | high | `profile`, `before`, `lost`, `percent`: a sync was held by the sync guard (docs/vault.md); emitted when a hold starts or its numbers change |
| `sync_approved`, `sync_rejected` | medium | `profile`, `before`, `lost`, `percent`, `by` |
| `sync_expiry_warning` | high | `profile`, `before`, `changed`, `percent`, `earliest` (RFC 3339): an applied sync set an end date, or moved one earlier, for more than `directory.guard_percent` of at least `directory.guard_min_users` accounts; the sync is not held, `earliest` is the nearest new date |
| `account_held` | medium | `upstream`, `reason`, `accounts`: accounts nobody signs in with until an administrator looks at them. `name_held`: an account has a name that belonged to another entry of the directory and waits for a decision (SPEC §50.3); the account is in the envelope, one event for each. `key_repeated`: an identifier stands in two places (SPEC §50.2); `upstream` names the directories, `accounts` is the number of identifiers (docs/vault.md, «Record keys») |
| `account_admitted` | medium | `upstream`, `as` (`same`: the same person; `other`: another one), `by`: an administrator decided about an account that waited; the account is in the envelope |
| `store_keys_migrated` | medium | is not sent any more. The name stays, so that a channel or a webhook that lists it starts |
| `store_backup_done` | low | `file` (the name of the copy in `[store.backup] dir`), `bytes`, `keep` (how many copies `[store.backup] keep` keeps): a scheduled copy, or one asked for at once (`aldapctl store backup-now`, the admin panel), was written, checked and renamed (SPEC §16.1, §33.3) |
| `store_backup_failed` | high | `reason`: `dir` (the directory of copies is missing or not a directory), `write` (the copy was not written or did not pass the check; nothing is left of it), `rotate` (the copy was made, an older one was not removed). The copies already there stay |
| `store_backup_downloaded` | medium | `by` (the name of the API token; `local` on the IPC socket), `bytes`, `complete` (false: the copy broke off): a copy of the store was taken through the API (`GET /v1/store/backup`, `aldapctl store backup`); `client_ip` is the address of the caller |
| `privacy_seal_failed` | medium | `reason`: `not_set` (no `[privacy] seal_dir`) or `unavailable` (the directory cannot be read or written): the logs get no seals; once a day while it lasts. Sign-ins go on (`docs/privacy.md`) |
| `log_mismatch` | high | `log`: `actions` (the log of actions with personal data), `directory` (the history of the own directory), `signin_history` (the sign-in history), `values` and `card_values` (the values of the settings and of the cards of people), `events` (the file of `[events.file]`) or `seals` (the file of the seals); `reason`: `changed`, `missing`, `extra`, `seal`, `short`, `early`, `damaged`, `ahead`, `gone` or `unreadable` (`docs/privacy.md` «Seals and the check»); `number` of the record and the time of the `seal` when known: a check found a record that does not match. The event names nobody; who and when are in the admin panel and in `aldapctl log verify` |
| `log_records_lost` | medium | `log`: as in `log_mismatch`, without `directory` and `seals`; `count`: how many records of the log were never written since the last such event; at most once an hour for each log. The next record of the log names them too. Sign-ins go on |
| `log_unchecked` | medium | `log`: as in `log_mismatch`: a check could not read this log, so nothing is known of it; the other logs were checked and the seals go on. Sent by every such check, once a day or on request; the reason is in the log of the program |
| `privacy_log_mismatch` | high | the same as `log_mismatch`, for the logs `actions`, `directory` and `seals` only, beside it; `log`: `actions` (the log of actions with personal data), `directory` (the history of the own directory) or `seals` (the file of the seals); `reason`: `changed`, `missing`, `extra`, `seal`, `short`, `early`, `damaged`, `ahead`, `gone` or `unreadable`; `number` and `seal` as there |
| `ended_access_repeated` | high | `deleted`, `disabled`, `expired` (the end date of the access was set again), `blocked`: the store was restored from an older backup, and the access of so many people was closed again by the list of deleted and blocked people (SPEC §42.12, `docs/privacy.md`). The event names nobody |
| `ended_access_failed` | high | `reason`: `unavailable` (the list cannot be read or written), `damaged` (it has lines this server did not write; they do not count), `missing` (the list was gone; it begins again with what the store knows) or `other` (it is another list than the store knows, put back or replaced; everything it says was repeated); once a day while it lasts. Sign-ins go on |
| `disk_low` | medium | `volume`: what the server keeps on the volume: `store`, `backup` (`[store.backup] dir`), `seals` (`[privacy] seal_dir`) or `events` (`[events.file]`); directories on one volume have one event, with the first of them; `free_percent`: the free space is below `server.disk_free_warn_percent` (SPEC §42.2). Checked every minute, on Linux |
| `disk_ok` | low | `volume`, `free_percent`: the volume of a `disk_low` has enough free space again |
| `breached_list_updated` | low | `source_host` (the host of the link, never the link: it may carry a token), `entries` (the entries the copy gives, after `breached_max_entries`): a list of `[vault.policy] breached_urls` was downloaded, checked and replaced the previous copy (SPEC §31.8). A list the server confirms unchanged (HTTP 304) sends nothing |
| `breached_list_failed` | high | `source_host`, `reason`: `address` (an address of the internal network, in the link, a redirect or the answer of the name lookup), `redirect` (to another scheme than `https`, or more than three), `tls` (the certificate is not trusted), `status` (the server answered with an error), `too_large` (more than 256 MiB, alone or with the other lists), `format` (not in the format of `breached_file`, or a page), `shrunk` (less than half of the entries of the stored copy), `damaged` (the stored copy cannot be read, or is not what was downloaded: it is downloaded again whole), `timeout`, `network`, `store` (the copy was not written). The previous copy stays in force; the download is tried again after an hour |
| `breached_list_missing` | medium | `sources`: the number of links. The check of passwords is on and there is no list yet: new passwords are accepted without it. Sent once, at the start or when the last list is gone; the admin panel shows an alert until a list is here |
| `technical_login_failed` | medium | `profile`, `count`; the address is `client_ip` of the envelope: wrong passwords of the technical login (`client_bind`) from an address the login signs in from (SPEC §43.7, [security.md](security.md)). The address is not closed. The first event is sent at `account.max_failures` wrong passwords, the next ones at most once per `account.window`, each with the number since the one before |

The blocked account is the envelope field `account` (hashed to `account_hash` with
`hash_accounts = true`).

`bind_fail` reasons added with the store: `blocked_local` (an Insigno block), `store_locked` (an
`auth = "local"` profile while the store is locked), `no_local_password` (an `auth = "local"`
profile, the account has no Insigno password). `blocked_local` and `no_local_password` count against the
client address, not against the account; `store_locked` is not counted, like `upstream_error`.

`bind_blocked` reasons of the lock for inactivity (SPEC §34): `account_inactive` (the account is
locked whole) and `app_inactive` (its access to this application was taken away). The password is
not checked and does not go to the directory; the attempt counts against the client address, not
against the account, like `blocked_local`.

`recipient_closed` (`bind_blocked` and `search_denied`) refuses everybody in an application whose settings
do not say where it keeps the data of people (SPEC §47.5, docs/privacy.md «Recipients and countries»).
The password is not checked and does not go to the directory; the attempt does not count against the
account or the address.

`no_id` refuses a person whose entry has no identifier of its own, or the identifier of another entry
(docs/vault.md, «Record keys»). The client gets the answer for an unknown name, and the attempt counts
like one.

`name_held` refuses an account with a name that belonged to another entry of the directory, until an
administrator decides whether it is the same person (docs/vault.md, «A name of another account»). The
password is sent nowhere; the client gets the answer for an unknown name, and the attempt counts like one.

`entry_gone` refuses a person whom a copy of the directory or the list of administrators knows, and whose
entry the directory does not find by its identifier when the password is to be checked there: it was
deleted, or it left `base_dn` and the subtrees of the applications (docs/vault.md, «Whose password the
directory checks»). The password is sent nowhere; the client gets the answer for a wrong password, and the
attempt counts like one for an unknown name. A password typed with a link for 2FA, or to confirm an action
on the user page, has the reason `invalid_credentials` in this case too.

`service_refused` refuses a bind or a search while the directory refuses the service account of the
upstream (SPEC §32.4, docs/upstream.md): the client gets `unavailable`, the bind is not counted
against the account or the address. It applies to `auth = "local"` profiles too, unless
`on_service_refusal = "use_copy"` (docs/vault.md).

`upstream_down` carries the cause beside `server`, `reason` and `consecutive`: `state` (`down`, or
`refused` when the server answered the bind of the service account with anything but success),
`class` (`dns`, `connect_refused`, `timeout`, `connect`, `tls`, `service_bind`, `stronger_auth`,
`error`), and for an answer `reason_code` (the LDAP result) and `ad_data` (the Active Directory data
code). `upstream_service_bind_suspended` (high, `{server, reason_code, ad_data}`) says that the
binds of the service account stopped after a refusal of its credentials. Neither carries a DN or a
password.

`bind_fail` reasons of the access state in vault mode (docs/vault.md): `unknown_account`,
`disabled`, `expired`, `locked_in_ad`, the same reasons a directory refusal gives; the refusal comes
from the copy when the event has no `ad_data`.

## Own directory events

SPEC §25.8, §29.1 (docs/standalone.md).

| `event` | level | `data` |
|---|---|---|
| `dir_changed` | low | `kind` (`ou`, `user`, `group`, `field` for a definition of a custom field), `action` (`create`, `update`, `move`, `rename`, `enable`, `disable`, `delete`, `restore`), `target` (the DN after the change; the DN before it for `delete`; the name of a custom field), `fields` (the names of the changed fields or properties of a definition, never their values), `by` (the token name, `ipc`, or `aldap` for the default tree of the first start and the numbers given on a start). For a user or a group `delete` marks it for deletion and `restore` brings it back; a mass action sends one event per user it changes |
| `dir_import` | medium | `format` (`ldif`, `csv`, `ldap` for the server of `[migration]`), `by` (the token name or `ipc`), `created`, `updated`, `unchanged`, `skipped` (the numbers of units, users and groups together), `passwords` (the number of password hashes kept). Sent once per applied import, after the `dir_changed` of every entry it changed; a check sends nothing |

A change that changes nothing sends no event. The schema also lists `field` for `kind` and
`restore` for `action`, which the own directory does not send yet.

`store_locked`, `local_block_set`, `sync_held`, `sync_expiry_warning`, `account_held`,
`store_backup_failed`, `ended_access_repeated`, `ended_access_failed`, `breached_list_failed` and
`upstream_service_bind_suspended` are in the default `events` of `[[notify.channel]]`.

## Own-password events

SPEC §18, §19 (docs/vault.md). None of them carries a password, a hash, a code or a secret; the
account is the envelope field `account`.

| `event` | level | `data` |
|---|---|---|
| `password_set` | low | `via`: `link`, `self_enroll` |
| `password_changed` | low | `via`: `change` (the user page), `ldap` (Password Modify or a replace of `userPassword`, SPEC §26.4) |
| `password_captured` | medium | `via`: `ldap` (a bind of an application; `profile` names its profile), `web` (the user page). A password the directory the account was moved from accepted, kept as its Insigno password until `migration.capture_until` (SPEC §26.3) |
| `password_link_created` | medium | `purpose` (`password`; `console`: an admin panel link, SPEC §32.1; `totp`: a link for connecting 2FA, SPEC §35.4), `by` (`ipc` for an admin panel link of `aldapctl admin link`, SPEC §33.2), `expires` (RFC 3339) |
| `password_link_used` | low | `purpose`, `by` (who created the link), `expires` |
| `password_link_revoked` | low; medium for `attempts` | `purpose`, `by`, `expires`, `reason`: `replaced`, `attempts`, `expired`, `revoked`, `upgrade` (a link for the 2FA of the admin panel made before one 2FA per account), `role` (an admin panel link of an account that lost its role in the admin panel) |
| `totp_enrolled` | low | `by`; `origin`: `link` (an admin panel link), `self` (the user page), `user_link` (a link for connecting 2FA, SPEC §35.4) or `window` (the person, while `[web.portal] self_enroll_until` was open) |
| `totp_reset` | medium | `by`; `origin`: how the 2FA that ended was connected |
| `totp_merged` | low | `kept`: `link`; `both`: the account had an app of the admin panel and one of the user page. At an upgrade the record of the 2FA of the admin panel became the one record of the account, connected with a link (SPEC §32.1) |
| `console_password_set` | medium | `by`: the administrator who created the admin panel link (`ipc` for a link of `aldapctl admin link`), or the account itself on the page «Your admin panel sign-in» (SPEC §32.2) |
| `console_password_removed` | medium | `reason`: `role` — the account left the role groups of `[web.admin]`; a role given again needs a new admin panel link (SPEC §32.2) |
| `self_enrolled` | medium | `profile`: the profile whose transition period let the account sign in to the user page with the password of the directory and set its own; with `[web.portal] password = "directory"` (SPEC §35.7) the first profile of the account with Insigno passwords |
| `password_removed` | medium | `by`: the administrator who removed the Insigno password of the account; the person signs in to the user page with the password of the directory again (SPEC §35.7) |
| `totp_self_enrolled` | medium | `profile`: the application that checks a code before the password of the directory; with `[web.portal] password = "directory"` the first one of the account. A person connected an authenticator app after a sign-in with that password alone, in the window of `[web.portal] self_enroll_until`; sent next to `totp_enrolled`, with the address of the browser in `client_ip`. In the default events of a channel of `[notify]` (SPEC §35.6) |
| `app_password_set` | low | `kind`: `generated` (made by Insigno and shown once) or `own` (chosen by the person); envelope `profile`: the application (SPEC §31) |
| `app_password_revoked` | medium | `by`: who revoked the password of the application; envelope `profile` |
| `password_breached` | medium | `kind`: `main`, `console` or `app` (envelope `profile`): a sign-in that was accepted found the password in the list of breached passwords; once per password, a new password clears the mark (SPEC §31.9). Never the password or its hash. Not for channels of `[notify]` |
| `password_must_change` | medium | `kind`, `cause`: `admin` (with `by`, «Require a change» in the admin panel, `aldapctl user require-change` or the API), `breached` (`breached_on_sign_in = "must_change"`) or `separator` (a password that ends with `@`, the separator of the 2FA code, was used in a profile with 2FA); the password must be changed before its next use. Not for channels of `[notify]` |
| `breached_passwords_found` | medium | `count`: passwords newly found in the list of breached passwords; no account. The first one is sent at once, the others of the hour in one event at its end. The only one of the three for channels of `[notify]` |
| `account_inactive_locked` | medium | `after`: the limit in force (`2160h`); envelope `account`. The account had no action for longer than `[vault.policy] inactive_lock_after`: every application and the user page refuse it (SPEC §34, docs/vault.md) |
| `app_access_inactive` | medium | `after`: the limit in force; envelope `account`, `profile`. The account did not sign in to the application for longer than its limit: binds in that profile are refused |
| `account_inactive_restored` | medium | `by`, `source` (`panel`, `api`, `cli`); envelope `account`. The account locked for inactivity was given back; the time counts again from now (SPEC §34.4) |
| `app_access_restored` | medium | `by`, `source` (`panel`, `api`, `cli`, `portal`: the person with a 2FA code); envelope `account`, `profile`. The access to the application was given back |

A refused change of the own password over LDAP sends `op_denied` with `data.op` (`password_modify`,
`modify`) and `data.reason`: `totp` (a profile with 2FA, an account with a role in the admin panel or with
2FA connected), `no_tls`, `service_account`, `not_bound`,
`other_account`, `no_access`, `no_password` (no Insigno password yet), `no_new_password`,
`other_password` (another password was set after the connection was opened), `password_expired`,
`must_change`, `wrong_password` (the old password of Password Modify), `rate_limited` (the account or the address is
locked for binds), `policy`, `app_password` (a profile with `password = "per_profile"`: the password
of an application changes on the user page).

`bind_ok` of an `auth = "local"` profile has `data.via`: `local` (Insigno password) or `directory`
(transition period). With `password` other than `"main"` (SPEC §31), `bind_ok` and `bind_fail` carry
`data.password`: `main` (the Insigno password of the account) or `app` (the password of the
application); a `bind_fail` of `main_or_per_profile` where neither matched has none.

`bind_fail` reasons of `auth = "local"` profiles: `totp_not_enrolled`, `totp_invalid`, `totp_neighbor`, `busy` (no
free hash slot in time; the client sees LDAP `busy`) and `store_error` (a record cannot be read;
`unavailable`). `busy` and `store_error` are service failures and count against nobody;
`totp_invalid` counts like a wrong password; `totp_neighbor` (the right code of the 30 seconds before or
after, which `[totp] tolerance = 0` refuses: often a clock of the server or of the phone that is not
exact) counts against nobody; `totp_not_enrolled` and `no_local_password` follow
docs/vault.md. In a profile with `auth = "upstream"` and `second_factor` `totp` or `totp_or_approve` (SPEC §35.2) the
reasons of the code are `totp_not_enrolled`, `totp_invalid`, `totp_neighbor` and `totp_replayed` (the code was used
already): the directory got nothing; `totp_not_enrolled` and `totp_replayed` count for the address
only. `no_app_password`: a profile with `password = "per_profile"`, the account has no
password of the application yet; it counts like `no_local_password`.
`password_expired`: the password is past its age (`[vault.policy] max_age`,
`profile.<name>.app_password_max_age`; docs/vault.md, «Password age»), with `data.password`. It does
not lock the account, so an application that keeps sending the old password does not keep the
person from changing it on the user page. `must_change`, also with `data.password`: the password must
be changed before its next use (`password_must_change`); it does not lock the account either.

## Confirmation events

SPEC §36.4 (docs/vault.md, «Confirmation of sign-ins by the person»). The account, the application and
the address of the sign-in are the envelope fields `account`, `profile` and `client_ip`.

| `event` | level | `data` |
|---|---|---|
| `approval_requested` | low | `id`: a sign-in with the right password waits for the person |
| `approval_decided` | low; medium for `denied`, high for `not_me` | `id`; `decision`: `approved`, `denied`, `not_me` («This was not me»), `timeout` or `canceled`; `by`: `portal` (the user page), `api:<name>` (a trusted system, `docs/trusted-system.md`) or `admin` (a request canceled in the admin panel, with `aldapctl` or over the API); absent when nobody decided: the term ended, the application closed the connection or the service stopped |
| `approval_paused` | high | `until` (RFC 3339), `cause`: `unanswered` or `denied`. The requests of the account stopped: its sign-ins that need a confirmation are refused until then |
| `approval_window_opened` | low | `until` (RFC 3339), `by`: `portal` or `api:<name>`. The person opened sign-in to an application with `approve_mode = "ahead"`; opened again, the time starts anew |
| `approval_window_used` | low | none: the application let the person in because its sign-in was open |
| `approval_window_closed` | low | `reason`: `expired` (the time ended), `person` (the person closed it) or `not_me` («This was not me» about a sign-in to the application) |
| `approval_refused` | medium | `id` (the request; absent for sign-in opened ahead), `by`: `api:<name>`, `cause`: `application` (the application does not name the system in `approve_by`) or `person` (the person the system named is not the one of the request, or is not known). The answer was not taken; the account is that of the request |
| `system_connected` | low | `system` (the name of the API token): the person connected a trusted system with the code of the user page (`identify_by = "pairing"`) |
| `system_disconnected` | low | `system`, `reason`: `person` (disconnected on the user page), `totp` (the 2FA it was connected with is no longer in force) or `removed` (the system left the configuration) |

A restart of the service closes every open sign-in without an event. `approval_decided` with `not_me`
also reports «This was not me» about a sign-in to an application with `approve_mode = "ahead"`; its `id`
is then the one of the entry in the list of the user page.

A confirmed sign-in is a `bind_ok` with `data.approval`: `given`, `repeated` when an approval of the
last 30 seconds covers it, or `window` when the person had opened the sign-in. A refused one is a `bind_fail` with one of the reasons
`approve_not_enrolled` (counts for the address), `approve_busy`, `approve_paused`, `approve_timeout`,
`approve_denied`, `approve_canceled` and `approve_window_closed` (count for nobody; after «This was not me» the failure counts
for the address).

## Web sign-in events

SPEC §20.2, §23.1 (docs/web-api.md). The address is the one of the person's browser as the web
container reports it (envelope field `client_ip`); the account is the envelope field `account`. No
password, 2FA code, session identifier or token is ever part of an event.

| `event` | level | `data` |
|---|---|---|
| `web_login_ok` | low | `app` (`admin`, `portal`), `kind` (`emergency`, `directory`, `user`) |
| `web_login_fail` | medium | `app`, `kind`; envelope `reason`: `invalid_credentials`, `totp_invalid`, `totp_neighbor` (the right 2FA code of the 30 seconds before or after, refused with `[totp] tolerance = 0`; not counted as a failure), `totp_replayed` (user page: the code typed with the password of the directory was used already), `console_role` (user page in `vault`: a person with a role in the admin panel typed the password of the directory; such people sign in with their Insigno password only, SPEC §35.7), `blocked`, `unavailable` (this kind of account cannot sign in here, or the directory or the store could not be asked), `step_up_invalid` (a wrong code for a sensitive action), `totp_not_enrolled` (an administrator from the directory without the 2FA of the admin panel; user page: an account that signs in with the password of the directory has no 2FA and the window of `[web.portal] self_enroll_until` is closed to it), `no_access` (disabled or expired in the directory, or blocked here), `no_id` (the entry of the name has no identifier of its own, `docs/vault.md` «Record keys»), `name_held` (the name of the account belonged to another entry of the directory, and no administrator decided yet whether it is the same person, `docs/vault.md` «A name of another account»), `entry_gone` (the directory has no entry with the identifier of the person any more, so the password was sent nowhere, `docs/vault.md` «Whose password the directory checks»), `link_invalid` (a wrong name or code of a link: for connecting the 2FA of the admin panel, or for setting a password on the user page), `no_local_password` (user page: the account has no Insigno password and no transition period runs), `no_console_password` (admin panel in `vault` and `standalone`: the administrator has no admin panel password yet), `totp_required` (user page: the password was right, but an account with a role in the admin panel has no 2FA connected with a link; not counted as a failure), `service_refused` (the directory refuses the service account of Insigno: on the user page for every name, in the admin panel in `vault` and `standalone` after a right admin panel password and code; not counted as a failure), `no_session_key` (admin panel: the browser sent no key of the session; not counted as a failure) |
| `web_blocked` | medium | `app`, `target` (`ip`, `account`), `key` (for `ip`: the address; an IPv6 address as its `/64` network; for `account`: `name/key` — the account name and the account key — when the typed name denotes an account, otherwise the name as typed), `until` (RFC 3339) |

A sign-in to the user page with 2FA emits `web_login_ok` after the code, not after the password.
Checks inside a session of the page (the current password, a 2FA code) that fail emit
`web_login_fail` too.

`account` of `web_login_fail` is the name as typed into the form. Failed sign-ins of the web
applications are counted apart from the LDAP limits of one application: `web_blocked` does not
stop a bind. A wrong password on the user page also counts against the account counters of all
applications and of the directory (`account_total`, `account_directory`, docs/security.md); a lock
of those comes as a `lock` event with `scope = "all"` or `"directory"` and closes the page too.

| `event` | level | `data` |
|---|---|---|
| `web_session_ended` | high; low for `proof_expired` and `ended_by_user` | `app` (`admin`, `portal`), `kind` (`directory`, `emergency`; `user` on the user page), for `ended_by_user` also `count`; envelope `reason`: `address_changed` (admin panel only: a call from another address than at sign-in; IPv6: another `/64` network), `proof_failed` (a wrong signature, or the signature of another key), `old_cookie` (a replaced cookie was used after 30 seconds), `proof_expired` (console only: no signature of the key of the browser for `[web.admin] session_proof`: a closed laptop or a page that was not open), `ended_by_user` (the person ended `count` other sessions on the page of the own account, SPEC §42.14; `client_ip` is the address the person did it from) |
| `browser_learned` | low | `place` (`portal`, `console`): a sign-in with the password and a 2FA code recorded a new browser of the account in the mode `learn` of `[trusted_browsers]`. Further sign-ins from it are no events. The event names neither the browser nor its key |
| `browser_removed` | low | `place`; envelope `reason`: `idle` (no sign-in from the browser for `trusted_browsers.idle`) |

A session of the admin panel is kept with a key of the browser (SPEC §33.7). The core ends the
session with `web_session_ended` and the account and address in the envelope; the server
permission of the session (Stage 34) ends with it. Channels of `[notify]` get the event at level
`high` only: `proof_expired` and `ended_by_user` stay in the log.

A session of the user page (SPEC §36.6) ends with `old_cookie` when a cookie that a later page replaced
is used after 30 seconds, and with `proof_failed` when an action comes with a signature the key of the
browser did not make. Both mean that somebody else may have had the cookie.

| `event` | level | `data` |
|---|---|---|
| `config_changed` | medium | `origin` (`console`: the admin panel applied values; `file`: values of the admin panel were removed and the value of the file applies again), `keys` (the keys; the values before and after are in the log of values only: «Changes of settings» of the admin panel, `aldapctl config changes`), `by` (the administrator, `ipc` on the IPC socket) |
| `recipient_blocked` | high | `kind` (`app`, `events`, `token`), `name` (the profile, the receiver of events, the token), `reason` (`no_place`: `data_location` is not set; `unknown_place`: it is neither `own` nor the code of a country; `refused_country`: data goes to the country on no ground; `no_basis`: the country needs `transfer_basis`), `key` (the key to set), `refused` (what was refused since the event before; for a receiver of events also those of its queue, which are not sent). The recipient gets no data of people until the key is set (SPEC §47.5) |
| `recipient_changed` | medium | `kind` (also `hosting`: the provider of the servers), `name`, `by` (the administrator or the token; absent for a change of the configuration file). The place or the ground of the recipient changed; the values are in the log of values only |
| `server_request` | high for `approved`; low for `expired`; medium otherwise | `action` (`created`, `approved`, `rejected`, `revoked`, `expired`, `invalidated`), `kind` (`session`, `change`), `by` (the administrator who asked for `created`, `ipc` for an answer on the IPC socket; absent for `expired` and for a request of the kind `change` that a change of its draft made invalid). `invalidated`: the draft of a request of the kind `change` changed, or applying it was refused |

`recipient_blocked` comes at a start and after a reload for every recipient that was not closed for this
cause before, then once an hour for those that were refused something in that hour. A receiver that is
closed gets no event of its queue either; a receiver taken out of the settings gets its queue. The log of the
server repeats every hour all closed recipients with the number of refusals.

`config_changed` follows a draft of the admin panel that was applied (`origin` `console`) and
«Return to the value of the file» or `aldapctl console reset` (`origin` `file`) (SPEC §33.6). The
envelope names the account and the address of the session; the reset on the IPC socket has no
address; after a failed reload `to` is absent. A secret is named by its key only. Channels of
`[notify]` get the origin and the names of the keys.

A request of the admin panel for the permission of the server (SPEC §33.4) names in the
envelope the account and the address of the session that asked, never the code. `expired` follows
a request without an answer past 10 minutes and a permission that ended with its time or its
session; the core finds both at its next call or its sweep, so the event can come up to a minute
late.

## Refused calls of the API

SPEC §43.9 (docs/api.md, docs/web-api.md).

| `event` | level | `data` |
|---|---|---|
| `api_denied` | medium | `reason`, `method`, `path`, `token_name`, `count`, `since`: calls of the API, or of the API for the web containers, refused for the token, its rights or its address, reads included |

- `reason`: `unauthorized` (no token or an unknown one), `recipient_closed` (the token reads data of people
  and has no place, docs/privacy.md «Recipients and countries»), `forbidden_source` (the token is not for this
  address), `insufficient_scope`, `ipc_only`, `system_only` (only a trusted system makes the call),
  `rate_limited` or `wrong_role` (the token of the other web container).
- `path` is the path of the endpoint, or the prefix of the application for a web container: it names
  nobody. `token_name` is absent without a token and with an unknown one, of which no part is kept.
- The refusals of one address (IPv6: its `/64` network), one reason and one token within a minute are one
  event with `count`, sent when the minute that began at `since` ends. The log of the service has the
  first of them at once.
- A refused call has no `api_call`: until version 0.101.0 it was `api_call` with the status `401`, `403`
  or `429`.

## Admin panel events

SPEC §21.1, §21.7 (docs/web-api.md). The address is the one of the administrator's browser
(envelope field `client_ip`).

| `event` | level | `data` |
|---|---|---|
| `admin_action` | medium | `action`, `target`, `by` (the administrator), `role` (`viewer`, `operator`, `admin`) |
| `admin_denied` | medium; high for `console_role` | `action`, `target`, `by` (the administrator, or the name of the API token), `role`. A refusal by the role (SPEC §21.1): `action` is the method and the path of the call, the action itself (`block`, `lock`, `link_create`, `totp_reset`, `require_change` and others) when the account decides, `dir_bulk` with the action of a mass action, `birth_date` for the date of birth, or `console_role` for a change of who has a role in the admin panel |
| `settings_changed` | medium | `keys` (names of the changed values), `by` |

`action` is one of `block`, `unblock`, `link_create`, `link_revoke`, `totp_reset`,
`totp_link_create` and `totp_link_revoke` (the link for connecting the 2FA of an account made or
canceled, SPEC §35.4), `password_remove` (the Insigno password of an account removed, SPEC §35.7),
`app_password_revoke` (passwords of applications of an account revoked in the admin panel; the
event `app_password_revoked` names each), `require_change` (a new password of an account asked
for before its next use; the event `password_must_change` names the kind), `unlock`, `transition_set`, `transition_reset`, `admin_link_create`, `settings_change`, `sync_approve`,
`sync_reject`, `name_same` and `name_other` (whether an account with a name that belonged to another
entry of the directory is the same person, SPEC §50.3), `role_loss_confirm` (the loss of a role of
the admin panel confirmed, which a reading of the role groups that was not complete left open, SPEC
§50.2), and for the own directory (`server.mode = standalone`) `dir_create`, `dir_update`,
`dir_delete`, `dir_restore`, `dir_bulk`, `dir_import`, `dir_capture_set`, `dir_capture_reset`,
and for personal data (`server.mode = vault` or `standalone`) `notice_draft` (the draft of the data
processing notice saved), `acks_export` (the records of acknowledgement exported),
`unread_export` (the people who have not read the notice in force exported),
`request_register` (a written data request registered), `request_close` (a data request
closed), `copy_form` (a copy of data formed), `copy_download` (the copy of data of a written
request downloaded), `deletion_postpone` (a step of the planned deletion postponed),
`deletion_confirm` (a held deletion confirmed), `breach_create`, `breach_update` and
`breach_close` (a record of a data breach made, changed or closed), `register_export` (the
register of processing downloaded), `signin_export` (the selected sign-ins downloaded; `target`
is the account of the selection, empty without one), `log_verify` (the log of actions with personal
data checked) and `backup_mark` (the backup of the store marked), and
for the protection and the servers `upstream_check` (the directory servers checked at once),
`lock` (an address or an account locked by hand), `lockdown_on` and `lockdown_off` (the
protection mode turned on or off), `sync_start` (a sync of the copy of a profile started),
`baseline_learn` (the usual activity learned again) and `app_test` (a test search of an
application run in the admin panel; `target` is the profile), `config_view` (the configuration in
force viewed with the permission of the server; `target` is empty, or `changes` for the log of
values), `draft_delete` (a draft of
the admin panel deleted: the own one in the admin panel with an empty `target`, any one with `aldapctl
draft delete` with `target` naming its account) and `draft_review` (the keys that changed in force
since they entered the draft taken as its new base; `target` is empty), and for the permissions of the admin panel
(SPEC §32.11) `app_create`, `app_update`, `app_delete` (an application of the admin panel created,
changed or deleted), `app_password` (its technical password reissued), `app_edit` (the values of
the admin panel over an application of the file set; `target` is the profile), `notice_close` (the
notice of the values that do not apply closed; `target` is empty) and `notice_reset` (the values of
that notice set in two places removed from the admin panel; `target` is empty), and for the lists of breached
passwords (SPEC §31.8) `breached_update` (the lists by link downloaded now; `target` is empty),
and for the service (SPEC §33.3) `config_reload` (the configuration file read again; `target` is
empty), `store_backup` (a copy of the store made at once; `target` is the name of the copy),
`store_unlock` (the second key half of the store asked for once more, whatever the result;
`target` is empty), `admin_link_revoke` (the admin panel link of an administrator canceled; `target`
is the account), `record_start` and `record_stop` (the recording of the requests of an
application started or stopped; `target` is the profile), `record_download` (a file of the
recording downloaded) and `record_replay` (a file of the recording replayed against its
application), both with `target` `<profile> <index>` (0 is the file being written), and
`diagnostics_download` (the diagnostic bundle downloaded; `target` is empty), and for the
lock for inactivity (SPEC §34.4) `restore_access` (an account or its access to an application
given back; `target` is the account, or `<account>@<profile>` for an application).
`target` is the account, `ip:<address>` or
`account:<name>` of a lock, the profile, the changed keys, the time of learning of
`baseline_learn` (`24h0m0s`), empty for `upstream_check`, `lockdown_on` and `lockdown_off`, the DN of a unit, user or group, for
`dir_bulk` the action and the number of users (`disable 3 users`), for `dir_import` the format
and the numbers of created and updated entries (`ldif: 3 created, 1 updated`), for
`dir_capture_set` the last day of keeping passwords at sign-in (RFC 3339) and for
`dir_capture_reset` `migration.capture_until`, for `notice_draft` and `unread_export` `notice`, for `acks_export`
`version <n>` or the user name, for `request_register`, `request_close`, `copy_form` and
`copy_download` the id of the request, for `deletion_postpone` the account key, for
`breach_create`, `breach_update` and `breach_close` the id of the breach and for
`register_export` the language. `admin_action`
follows every change made in the admin panel, next to the event of the change itself
(`local_block_set`, `password_link_created`, `sync_approved`, `dir_changed`, `dir_import` and
others).
`settings_changed` carries names such as `vault.policy.min_length` and `vault.link.ttl`, never a
value.
Personal data settings appear as `privacy.controller_name`, `privacy.controller_address`,
`privacy.contact` and
`privacy.<term>` (`privacy.grace_days` and the other numbers of `[privacy]`).

## Personal data events

SPEC §27.2 (`server.mode = vault` or `standalone`).

| `event` | level | `data` |
|---|---|---|
| `notice_published` | medium | `version` (the number of the published data processing notice), `by` (the administrator or the token name) |
| `notice_acknowledged` | low | `account` (the user name), `version`. Sent once per account and version, when the person presses «I have read it» after the sign-in or in the password link flow |
| `data_request_created` | medium | `type` (`copy`, `rectify`, `erase`, `object`), `source` (`page` or `letter`) |
| `data_request_reminder` | medium | `type`, `term` (`consider` or `fulfill`), `date` (the term, `YYYY-MM-DD`). Two working days before the term to consider and five days before the term to fulfill, once each |
| `data_request_closed` | medium | `type`, `outcome` (`done` or `refused`), `by` (the employee or the token) |
| `data_copy_prepared` | medium | `account` (the user name), `by` (the administrator or the token who formed the copy of data) |
| `data_copy_downloaded` | medium | `account`, `by` (the person, or the administrator who downloads the copy of a written request) |
| `data_deleted` | medium | `kind`, `count`, `rule`. `kind`: `copy` (a copy of data), `secrets` (the Insigno password with its history and NT hash, the 2FA secret, the password links and the sign-in counters of an account), `log` (entries of the log of actions with personal data), `requests` (closed data requests), `history` (records of the history of the own directory), `group` (a group marked for deletion), `nt_hash` (NT hashes), `breaches` (records of closed data breaches), `accounts` (accounts without traces of activity that left every copy of the directory and the selection of administrators: their records are deleted by the same sync, without a grace period), `signin_history` (events in the store, the sign-in history among them), `events_file` (files of `[events.file]`), `browsers` (trusted browsers without sign-ins), `change_values` (records of the log of values). `rule`: `downloaded` (the person downloaded the copy), `copy_available_days` (the copy was not downloaded in time), `grace_days` (the grace period after the loss of access, or after a mark for deletion, ended), `retention` (the end of the year of the record plus 12 months passed), `nt_hash` (the account left the group of `[vault.nt_hash]`, or the setting was turned off), `breach_log_days` (a data breach was closed longer ago than `privacy.breach_log_days`), `left_selection` (the account left every copy and the selection: removed from the groups or filters, disabled in the directory or past its end), `signin_history_days` (an event in the store or a file of events is older than `privacy.signin_history_days`, or the term is `0`), `browser_idle` (a trusted browser had no sign-in for `trusted_browsers.idle`), `change_values_days` (a record of the log of values is older than `privacy.change_values_days`, or the term is `0`) |
| `data_anonymised` | medium | `kind` (`account`), `count`, `rule`: `anonymise_after_days` (the term after the loss of access ended) or `grace_days` (a user marked for deletion, after the grace period) |
| `deletion_postponed` | medium | `account` (the user name), `by` (the administrator or the token), `until` (the planned deletion is not run before this time) |
| `deletion_held` | high | `count`: a pass of deletion touches more accounts than `privacy.mass_guard` and waits for the confirmation of an administrator. Sent once per held list |
| `deletion_planned` | medium | `count` (accounts the next pass of deletion touches), `at` (when the pass runs). Sent once, about 24 hours before the pass |
| `breach_created` | high | `id` (the record of the data breach), `by` (the administrator or the token) |
| `breach_updated` | medium | `id`, `by`: a record of a data breach was changed |
| `breach_closed` | medium | `id`, `by`: a data breach was closed with a summary |
| `breach_reminder` | high | `id`, `ends` (when the 72-hour countdown ends). Sent once, when less than 24 hours of the countdown of an open breach are left; checked every hour |

No event carries the text of the notice, the content of a record of a data breach, the content of a copy of data, the account of a request, its comment, note or answer; the events of a copy and of a postponed deletion name the account; the events of deletion and anonymisation carry counts only.
