# Notifications (`internal/notify`)

`[notify]` turns events of the bus into messages for people (SPEC §12). Machine consumers (SIEM) use
`[events]` sinks instead.

Channel types:

- `webhook`: an HTTP request to any URL with a body from a template;
- webhook templates, ready-made requests for one service each: `telegram` (Telegram Bot API), `virola`
  (Virola Web API) and `ntfy` (ntfy publishing API); they need only the address, the destination and a
  token;
- `email`: SMTP.

Configurations written for earlier releases keep working without changes
(`TestValidate_ChannelsUnchanged`, `TestStage8_NotifyAttack`).

## No personal data

A message leaves the organisation through a third-party service (a messenger, a push server, a mail
provider), so it carries no personal data (SPEC §3.4): no account name or account hash, no client address
or port, no connection id, no DN, no name of a person (an administrator included) and no text typed by a
person. It tells what happened, where and how much; the details are in the admin panel and in the event log.

Before any template runs, the record passes `scrub` (`internal/notify/privacy.go`):

- `.Account`, `.AccountHash`, `.ClientIP`, `.ClientPort` and `.ConnID` are empty;
- `.Reason` is kept only when it is a code (`invalid_password`, `upstream_error`);
- `.Data` keeps only the keys listed for the event type below, and only single values (a list or a map is
  dropped); every other type keeps no data;
- the addresses of an attack (`data.ips`) become their number, `data.sources_count`.
- `config_changed` keeps the names of the keys (`data.keys`, at most 32, each only when it has the form of a
  key); the difference and the values stay in the event log.

| Event | Data kept |
|---|---|
| `attack_start`, `attack_summary`, `attack_end` | `kind`, `attack_id`, `accounts_count`, `failures`, `rate_per_min`, `first_seen`, `last_seen`, `sources_count` |
| `lock` | `target` (`account` or `ip`), `scope` (`app`, `all`, `directory`), `profile` (with `scope = "app"`), `until`, `source`, `failures` |
| `unlock` | `target`, `scope`, `profile`, `source` |
| `lockdown` | `state`, `source` |
| `upstream_down`, `upstream_up` | `server`, `state`, `reason`, `consecutive`, `class`, `reason_code`, `ad_data` |
| `upstream_service_bind_suspended` | `server`, `reason_code`, `ad_data` |
| `cert_expiring` | `days_left`, `not_after` |
| `cert_renewed` | `not_after` |
| `honeytoken` | `op`; never `by`, the administrator whose test from the admin panel hit the trap |
| `store_locked`, `store_unlocked` | `reason` |
| `local_block_set` | `until`, `source` |
| `local_block_removed` | `source` |
| `account_held` | `upstream`, `reason`, `accounts` |
| `account_admitted` | `upstream`, `as` |
| `sync_held`, `sync_approved`, `sync_rejected` | `profile`, `before`, `lost`, `percent` |
| `sync_expiry_warning` | `profile`, `before`, `changed`, `percent`, `earliest` |
| `store_keys_migrated` | `upstream`, `moved`, `left` |
| `replica_synced`, `replica_sync_failed`, `stale_served` | `age_s`, `entries` |
| `op_denied` | `op` |
| `config_reload` | `ok` |
| `store_backup_done` | `bytes`, `keep` |
| `store_backup_downloaded` | `bytes`, `complete` |
| `store_backup_failed` | `reason` (`dir`, `write`, `rotate`) |
| `privacy_seal_failed` | `reason` (`not_set`, `unavailable`) |
| `log_mismatch`, `privacy_log_mismatch` | `log`, `reason`, `number`, `seal` (its time) |
| `log_records_lost` | `log`, `count` |
| `log_unchecked` | `log` |
| `ended_access_repeated` | `deleted`, `disabled`, `expired`, `blocked` |
| `ended_access_failed` | `reason` (`unavailable`, `damaged`, `missing`) |
| `disk_low`, `disk_ok` | `volume`, `free_percent` |
| `breached_list_updated` | `source_host`, `entries` |
| `breached_list_failed` | `source_host`, `reason` |
| `breached_list_missing` | `sources` |
| `technical_login_failed` | `profile`, `count`; the address is in the event log and the admin panel |
| `breached_passwords_found` | `count` |
| `totp_self_enrolled` | `profile` (the application); who connected the app is in the event log and the admin panel |
| `dir_changed` | `kind`, `action` |
| `dir_import` | `format`, `created`, `updated`, `unchanged`, `skipped`, `passwords` |
| `notice_published` | `version` |
| `data_request_created` | `type`, `source` |
| `data_request_reminder` | `type`, `term`, `date` |
| `data_request_closed` | `type`, `outcome` |
| `data_deleted`, `data_anonymised` | `kind`, `count`, `rule` |
| `deletion_held` | `count` |
| `deletion_planned` | `count`, `at` |
| `breach_created`, `breach_updated`, `breach_closed` | `id` |
| `breach_reminder` | `id`, `ends` |
| `web_session_ended` | `app`, `kind`; the reason is the code at the top level |
| `browser_learned`, `browser_removed` | `place` |
| `approval_decided` | `decision`; never the identifier, which opens the request on the user page |
| `approval_paused` | `cause`, `until` |
| `approval_refused` | `cause`; never the identifier or `by` |
| `system_connected`, `system_disconnected` | `system` (the name of the API token) |
| `server_request` | `action`, `kind`; never `by` or the code |
| `config_changed` | `origin`, `keys` (the names, at most 32); never `by` or a value |
| `recipient_blocked` | `kind`, `name`, `reason`, `key`, `refused` |
| `recipient_changed` | `kind`, `name`; never the place, the ground or `by` |

A channel gets `web_session_ended` only at level `high`, whatever its `min_level`, for the admin panel and for
the user page (`app`): an admin panel session that
ended for want of a signature (`proof_expired`, level `low`) and the sessions a person ended themselves
(`ended_by_user`, level `low`) stay in the event log (SPEC §33.7, §42.14).

A channel gets `approval_decided` only at level `high`, that is «This was not me» (SPEC §36.2); the other
answers are everyday sign-ins and stay in the event log. Channels are for administrators: a system that
tells people about their requests reads them over the API ([trusted-system.md](trusted-system.md)).

Events that exist only to name a person, `password_breached` and `password_must_change` (SPEC §31.9),
are refused in `events` of a channel: `aldap check` reports an error. A channel learns about breached
passwords from `breached_passwords_found`, which counts them: the first one is sent at once, the others of
the hour in one message at its end (`cmd/aldap/signin.go`). `cooldown` never holds one back. The names are in the admin panel (the overview tile and the filter of the
list of passwords) and in the event log.

The same holds for the templates of `template_dir`, `subject_template`, `body_template` and the default
webhook body: none of them can reach the removed fields (`TestNotify_NoPersonalData`). The event log and
the `[events]` sinks keep the whole event; they are the organisation's own record, not notifications.

## Flow

```
Bus.Emit ──▶ Subscription (4096, drops when lagging) ──▶ Notifier.Handle
                                                        │ match: events, min_level
                                                        │ attack active? → channel digest
                                                        │ cooldown (channel, event, key)
                                                        ▼ render template
                                              channel queue (256) ──▶ worker ──▶ send + retries
```

- The notifier is process-wide (`runtimeState`): cooldowns and a pending digest survive a reload; a reload
  replaces the channels, queued messages of the old ones are still delivered.
- **Nothing blocks the bus.** The subscription drops records when the notifier lags
  (`aldap_events_dropped_total{sink="notify"}` + WARN); every channel has its own bounded queue and worker,
  so a hanging channel never delays the others.
- At shutdown the queues get up to 10 s to drain.

## Channel selection

| Key | Meaning |
|---|---|
| `events` | event types (SPEC §6); `lock_account` / `lock_ip` select `lock` events by `data.target`, `lock` selects both; an unknown name is a configuration error |
| `min_level` | `low` < `medium` < `high`; applies to every event |

## Cooldown

A message with the same (channel, event type, key) as one delivered less than `cooldown` ago is not sent
(`aldap_notify_total{result="cooldown"}`). The key:

| Event | Key |
|---|---|
| `attack_*` | `data.attack_id` |
| `lock` / `unlock` | `data.target` + `data.key` + `data.scope` + `data.profile` |
| `upstream_down` / `upstream_up` | upstream + `data.server` |
| `cert_expiring` / `cert_renewed` | profile + `data.subject` |
| `honeytoken` | `data.account` + client IP |
| `lockdown` | `data.state` |
| `disk_low` / `disk_ok` | `data.volume` |
| `recipient_blocked` | `data.kind` + `data.name` + `data.reason` |
| `data_request_created`, `data_request_reminder`, `data_request_closed`, `breach_created`, `breach_reminder`, `breach_closed`, `config_changed`, `recipient_changed`, `settings_changed`, `server_request`, `notice_published`, `dir_import`, `ended_access_repeated`, `breached_passwords_found` | none: each one is sent |
| other | profile, client IP, account (or hash), reason, upstream, and the values of `data` that say what the event is about: `log` and `reason` of `log_mismatch`, `ok` of `config_reload`, `profile` of `sync_held` and so on |

Every type of event has its key in `internal/notify/cooldown.go`; a test refuses a type without one. An
event that the core sends once, such as the reminder of a term, is never held back: it would not come
again. The key is computed from the whole event and is kept only in memory; it never reaches a message.

## Digest during an attack

- An attack is active from `attack_start` (or a first `attack_summary`) until its `attack_end`.
  An attack without records for `max(1h, 4 × digest_interval)` is considered over, so a lost `attack_end`
  cannot keep the channels in digest mode.
- While any attack is active, `attack_start` and `attack_end` are sent at once (cooldown applies); every
  other matching event (summaries, binds, locks, …) is folded into the channel's digest
  (`result="digested"`).
- The digest is sent every `digest_interval` (the first one an interval after the attack began); an empty
  digest is not sent. When the last attack ends, the pending digest is sent before `attack_end`.
- Content: number of events per type, number of distinct source addresses, number of accounts, the latest
  summary per attack (without personal data).

## Templates

Built-in templates (`internal/notify/templates/*.tmpl`, Go `text/template`) exist for `attack_start`,
`attack_summary`, `attack_end`, `lock`, `unlock`, `honeytoken`, `lockdown`, `upstream_down`, `upstream_up`,
`cert_expiring`, `digest`, `subject` (email subject, ntfy title) and `default` (every other event).

`template_dir` overrides them per file name (`<event>.tmpl`, `digest.tmpl`, `default.tmpl`,
`subject.tmpl`). A template receives the event record without personal data (SPEC §6: `.Event`, `.Level`,
`.TS`, `.Profile`, `.Reason`, `.Upstream`, `.UpstreamServer`, `.Data`, …; `.Account`, `.AccountHash`,
`.ClientIP` and `.ConnID` exist but are always empty) plus `.Hostname`, `.Version` and, for digests,
`.Digest` (`From`, `To`, `Total`, `Counts`, `Sources`, `Accounts`, `Attacks`; `IPs` exists but is always
empty).

Functions: `get .Data "key"` (empty when missing), `join list ", "`, `json v`, `md v` (Telegram MarkdownV2
escape), `html v`, `upper`, `lower`, `default "-" v`.

- **Telegram:** built-in text is escaped for `parse_mode` (`MarkdownV2` — default, `HTML`, `none`) and cut to
  3000 characters before escaping; text of a `template_dir` file is sent as rendered (escape with `md` /
  `html` yourself), cut to 4000 characters.
- **Virola:** plain text, cut to 4000 characters.
- **ntfy:** plain text, cut to 4000 bytes (ntfy turns a longer message into an attachment); the title is
  `subject.tmpl` (the email subject), cut to 250 bytes. Cuts fall on character boundaries.
- **Email:** `subject_template` (default `[Insigno] <level> <event> on <host>`, folded to one line, RFC 2047),
  body as UTF-8 quoted-printable.
- **Webhook:** `body_template` must render valid JSON (otherwise the message fails); without it the body is
  the record without personal data (`aldap.event.v1`) or, for digests, `{"event":"digest", "counts":…,
  "sources":…, "accounts":…}`. A consumer that needs whole events uses `[[events.webhook]]`.

## Channels

| Type | Request |
|---|---|
| telegram | `POST {api_base}/bot<token>/sendMessage` `{"chat_id","text","parse_mode"}`; `retry_after` of a 429 is honoured |
| virola | `POST {base_url}/api/v1/rooms/{room_id}/messages` or `/api/v1/users/{user_id}/messages` (`path_template` overrides the path, e.g. `/api/v1/rooms/{room_id}/text-messages`; the id placeholder is required), `Authorization: Bearer <token>`, `{"content": "…"}`; `tls_ca_file`, `tls_insecure_skip_verify` (warned) |
| ntfy | `POST {server}/` `{"topic","message","title","priority"}` (JSON publishing; `priority` only when 1–5 is set); `Authorization: Bearer <token>` when `token`, `token_file` or `token_env` is set (access tokens `tk_…` of the ntfy server); `topic` is 1–64 letters, digits, `-` or `_`; `server` without credentials, query or fragment; the system CA store verifies the server |
| email | `tls = "tls"` (implicit TLS), `"starttls"` (STARTTLS mandatory, refused when not offered), `"none"` (this host only, another one needs `allow_plaintext = true`; AUTH PLAIN is refused unless the server is loopback) |
| webhook | `method` (`POST`/`PUT`/`PATCH`), `headers` (values render `***`), `headers_file` (TOML table of headers for credentials, merged with `headers`), `X-ALDAP-Signature: sha256=<hmac>` with `hmac_secret` (as `[[events.webhook]]`) |

- `timeout` and `retry` apply to every channel (`timeout` per SMTP command for email). `retry.max` counts the
  attempts after the first; the backoff doubles from `retry.backoff` up to `retry.max_backoff`; a delay
  requested by the server wins but is capped by `max_backoff`.
- Transient: network errors, HTTP 429/5xx (a `Retry-After` is honoured), SMTP 4xx. Permanent (no retry): other HTTP 4xx, SMTP 5xx,
  Telegram `ok=false`.
- HTTP channels do not follow redirects and use TLS ≥ 1.2.
- An `http://` address and `tls = "none"` of another host are refused without `allow_plaintext = true` in the
  table of the channel; with it they are warned about (`docs/events.md`, «Connections without encryption»).

## Failures and metrics

`aldap_notify_total{channel,result}` with `result` = `ok`, `error` (after the retries, also a template
error), `cooldown`, `digested`, `dropped` (queue full). Every failure is logged as WARN with the channel,
type and event — never the token, password or the Telegram URL (it contains the bot token); errors of the
HTTP client are stripped of the URL. `TestNoSecretsInOutput_Notify` and `TestStage8_NotifyAttack` check it.
