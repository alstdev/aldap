# Configuration keys

Generated from the `internal/config` model; `TestConfigDocsInSync` fails when this file is stale.
Regenerate with `go test ./internal/config -run TestConfigDocsInSync -update`.
See `aldap.toml.example` for a complete annotated example and SPEC.md §3 for semantics.

Precedence (highest first): `ALDAP_*` environment variables, secret files, `aldap.toml` with includes, built-in defaults.
Environment variable names are `ALDAP_` + the key path in upper case with `.` and `-` replaced by `_`; lists are comma separated. Tables with free-form keys (`attrs.map`, `groups`, `headers`) and arrays of tables cannot be set from the environment.

| Key | Type | Default | Description |
|---|---|---|---|
| `server` | table |  | Process-wide settings. |
| `server.mode` | string | `"proxy"` | proxy (passwords are checked by the upstream only), vault (Insigno passwords, needs [store]) or standalone (Insigno is the directory: users and groups live in the store, no upstream; needs [store] and [directory.local]); vault and standalone only when set explicitly. Changing it needs a restart. |
| `server.log_level` | string | `"info"` | Log verbosity: debug, info, warn, error. |
| `server.log_format` | string | `"text"` | Log output format: text or json. |
| `server.ipc_socket` | string | `"/run/aldap/aldap.sock"` | Local control channel for aldapctl without a token (unix socket 0600, named pipe on Windows). |
| `server.shutdown_timeout` | duration | `30s` | Graceful drain timeout on stop or reload. |
| `server.max_connections` | int | `1024` | Global limit of concurrent client connections. |
| `server.disk_free_warn_percent` | int | `10` | Free space, in percent, below which a volume of the store, of its copies or of the event file raises an alert and the event disk_low (1-50). Checked every minute; Linux only. |
| `server.include` | []string | `[]` | Glob patterns of additional TOML files (profiles, upstreams) in the directory of this file or below it, each a regular file of at most 4 MiB. Duplicate names are an error. |
| `store` | table |  | Encrypted store of Insigno's own data (blocks; Insigno passwords in vault mode). Without store.dir nothing is created or opened. |
| `store.dir` | string |  | Store directory on a local disk (not a network share), mode 0700, files 0600; created by aldapctl store init. Required in vault and standalone modes; empty = no store. Changing it needs a restart. |
| `store.key` | table |  | The two halves of the store key. |
| `store.key.half1_file` | string |  | Secret file with the first key half (base64, at least 32 bytes). |
| `store.key.half2_file` | string |  | Secret file with the second key half; exactly one of half2_file and [store.key.keyholder]. Switching between them takes a reload; the half must be the same. |
| `store.key.keyholder` | table |  | The second key half from a Keyholder service on another host. |
| `store.key.keyholder.url` | string |  | https://host:port/path of the Keyholder service; the path is part of the signed request. |
| `store.key.keyholder.id` | string |  | Slot identifier given to Keyholder (4-64 letters, digits, - or _). |
| `store.key.keyholder.key` | secret |  | Slot key (hex or base64, at least 32 bytes), inline (warned); it is never sent. |
| `store.key.keyholder.key_file` | string |  | File holding the slot key. |
| `store.key.keyholder.key_env` | string |  | Environment variable holding the slot key. |
| `store.key.keyholder.fingerprint` | string |  | SHA-256 fingerprint of the Keyholder certificate (64 hex digits, colons allowed); no CA is used. |
| `store.key.keyholder.timeout` | duration | `5s` | Timeout of one request to Keyholder. |
| `store.backup` | table |  | Scheduled copies of the store; a change of the section needs a restart. |
| `store.backup.dir` | string |  | Directory the copies are written to: its own mounted directory, not the store directory. Empty (default) = no scheduled copies. |
| `store.backup.every` | duration | `24h0m0s` | Interval between two copies; at least 1h. |
| `store.backup.keep` | int | `14` | Copies kept (1-365): older copies of Insigno in dir are removed, other files never. |
| `tls` | table |  | Global TLS defaults for listeners; a profile may override any key. |
| `tls.mode` | string | `"builtin-ca"` | builtin-ca (certificates issued by the built-in CA) or external (cert and key given). |
| `tls.ca_dir` | string | `"/var/lib/aldap/ca"` | Directory of the built-in CA (ca.crt, ca.key 0600). |
| `tls.auto_init` | bool | `true` | Create the built-in CA on first start when missing. |
| `tls.cert` | string |  | Server certificate path for mode = external; a file of at most 4MiB, like key. |
| `tls.key` | string |  | Server private key path for mode = external (path is not a secret, content is). |
| `tls.auto_renew_before` | duration | `720h0m0s` | Reissue the built-in server certificate this long before expiry. |
| `tls.expiry_alert_before` | duration | `336h0m0s` | Emit cert_expiring this long before expiry. |
| `tls.san` | []string | `[]` | Additional DNS names or IPs for the server certificate. |
| `tls.key_type` | string | `"ecdsa-p256"` | Key type of certificates issued by the built-in CA: ecdsa-p256 or rsa-2048. |
| `tls.min_version` | string | `"1.2"` | Minimum TLS version: 1.2 or 1.3. |
| `tls.legacy_ciphers` | bool | `false` | Also accept AES-CBC with TLS 1.2 on the LDAP listeners and the API, for an old application that knows nothing newer; aldap check warns while it is true. The pages never accept it. |
| `tls.client_auth` | string | `"none"` | Client certificates: none, request or require (mTLS). |
| `tls.client_ca` | string |  | CA bundle used to verify client certificates, at most 4MiB. |
| `ratelimit` | table |  | Global rate limiting and locking; a profile may override any key. |
| `ratelimit.enabled` | bool | `true` | Enable rate limiting and locks. |
| `ratelimit.negative_cache_ttl` | duration | `1m0s` | Remember a failed (account, password hash) pair this long and do not retry it upstream. |
| `ratelimit.constant_time_bind_fail` | bool | `true` | Answer every failed bind at one moment, whatever the name is (anti-enumeration): the pause is counted from the usual time of a refusal, and the answer comes no sooner than the p95 latency of successful binds. |
| `ratelimit.lock_response` | string | `"invalidCredentials"` | LDAP result for locked clients: invalidCredentials or busy. |
| `ratelimit.allow_cidrs` | []string | `[]` | Source networks exempt from limits. |
| `ratelimit.allow_accounts` | []string | `[]` | Accounts exempt from locking. |
| `ratelimit.ip` | table |  | Per-source-IP limits. |
| `ratelimit.ip.max_failures` | int | `100` | Different accounts (unknown names included) with a wrong password from one IP in one application within window that lock the IP in that application. Repeated wrong passwords of one account do not count again. |
| `ratelimit.ip.web_max_failures` | int | `20` | Different accounts (unknown names included) with a wrong password from one IP on the user page or in the admin panel within ip.window that close that page to the IP for ip.lock_duration. Applications use max_failures. |
| `ratelimit.ip.window` | duration | `5m0s` | Failure counting window. |
| `ratelimit.ip.lock_duration` | duration | `15m0s` | How long a locked IP stays locked in the application. |
| `ratelimit.ip.bind_rps` | int | `10` | Sustained binds per second (token bucket). |
| `ratelimit.ip.bind_burst` | int | `20` | Bind burst size. |
| `ratelimit.ip.search_rps` | int | `50` | Sustained searches per second. |
| `ratelimit.ip.search_burst` | int | `100` | Search burst size. |
| `ratelimit.account` | table |  | Per-account limits in one application (profile). |
| `ratelimit.account.max_failures` | int | `3` | Wrong passwords of one account in one application within window that lock sign-in to that application only. |
| `ratelimit.account.window` | duration | `10m0s` | Failure counting window. |
| `ratelimit.account.lock_duration` | duration | `15m0s` | How long sign-in to the application stays locked for the account. |
| `ratelimit.account_total` | table |  | Per-account limits in all applications together, the user page included; global only. |
| `ratelimit.account_total.max_failures` | int | `10` | Wrong passwords of one account in all applications together, the user page included, within window that lock sign-in everywhere. |
| `ratelimit.account_total.window` | duration | `10m0s` | Failure counting window. |
| `ratelimit.account_total.lock_duration` | duration | `15m0s` | How long sign-in stays locked everywhere for the account. |
| `ratelimit.account_directory` | table |  | Per-account limits of wrong directory passwords in all auth = upstream profiles together; global only. |
| `ratelimit.account_directory.max_failures` | int | `4` | Wrong directory passwords of one account in all auth = upstream profiles together within window that lock every such profile. Keep it below the lockout threshold of the directory. |
| `ratelimit.account_directory.window` | duration | `35m0s` | Failure counting window. |
| `ratelimit.account_directory.lock_duration` | duration | `35m0s` | How long the auth = upstream profiles stay locked for the account. Keep it longer than the lockout observation window of the directory (default 30m plus 5m for clock differences). |
| `ratelimit.delay` | table |  | Progressive delay after failures. |
| `ratelimit.delay.base` | duration | `250ms` | Delay after the first failure; doubles on each next failure. |
| `ratelimit.delay.max` | duration | `4s` | Upper bound of the delay. |
| `ratelimit.tarpit` | table |  | Tarpit for sources in attack state. |
| `ratelimit.tarpit.enabled` | bool | `false` | Hold connections from attacking sources and answer slowly. |
| `ratelimit.tarpit.delay` | duration | `30s` | Response delay for tarpitted connections. |
| `ratelimit.tarpit.max_conns` | int | `64` | Maximum tarpitted connections held at once. |
| `ratelimit.lockdown` | table |  | Lockdown mode. |
| `ratelimit.lockdown.auto` | bool | `false` | Enter lockdown automatically on a high level attack_start. |
| `ratelimit.lockdown.allow_cidrs` | []string | `[]` | Source networks still served during lockdown. |
| `ratelimit.lockdown.allow_accounts` | []string | `[]` | Accounts still served during lockdown. |
| `ids` | table |  | Intrusion detection: detectors and their thresholds. |
| `ids.summary_interval` | duration | `5m0s` | Interval of attack_summary events during an attack. |
| `ids.quiet_period` | duration | `15m0s` | Silence after which attack_end is emitted. |
| `ids.spray` | table |  | Password spray detector. |
| `ids.spray.enabled` | bool | `true` | Enable the detector. |
| `ids.spray.window` | duration | `10m0s` | Observation window. |
| `ids.spray.min_accounts` | int | `5` | Distinct accounts tried from one source that trigger the detector. |
| `ids.spray.same_password_hash` | bool | `true` | Require the same password hash across accounts. |
| `ids.stuffing` | table |  | Credential stuffing detector. |
| `ids.stuffing.enabled` | bool | `true` | Enable the detector. |
| `ids.stuffing.window` | duration | `5m0s` | Observation window. |
| `ids.stuffing.min_pairs` | int | `20` | Distinct (account, password) pairs from one IP that trigger the detector, together with min_failures and min_failure_percent. |
| `ids.stuffing.min_failures` | int | `5` | Refused pairs among them that the detector needs (at least 1). |
| `ids.stuffing.min_failure_percent` | int | `30` | Share of refused pairs among all pairs of the window that the detector needs, in percent (1-100). |
| `ids.slow_brute` | table |  | Slow brute force detector. |
| `ids.slow_brute.enabled` | bool | `true` | Enable the detector. |
| `ids.slow_brute.window` | duration | `6h0m0s` | Observation window. |
| `ids.slow_brute.min_failures` | int | `30` | Failures within window that trigger the detector. |
| `ids.slow_brute.max_rate_per_min` | int | `2` | Upper rate (per minute) still counted as slow. |
| `ids.enumeration` | table |  | Account enumeration detector. |
| `ids.enumeration.enabled` | bool | `true` | Enable the detector. |
| `ids.enumeration.min_accounts` | int | `10` | Consecutive distinct accounts without a success that trigger the detector. |
| `ids.recon` | table |  | Reconnaissance search signatures. |
| `ids.recon.enabled` | bool | `true` | Enable the detector. |
| `ids.anomaly` | table |  | Baseline and anomaly detector. |
| `ids.anomaly.enabled` | bool | `true` | Enable the detector. |
| `ids.anomaly.learn_for` | duration | `24h0m0s` | Baseline learning period after start. |
| `ids.honeytoken` | table |  | Honeytoken detector. |
| `ids.honeytoken.enabled` | bool | `true` | Enable the detector. |
| `ids.honeytoken.lock_duration` | duration | `24h0m0s` | Lock duration applied to a source that touches a honeytoken. |
| `ids.fingerprint` | table |  | TLS and LDAP client fingerprint detector. |
| `ids.fingerprint.enabled` | bool | `false` | Enable the detector. |
| `ids.client_ip_masked` | table |  | Detector of a proxy or container network that replaces client addresses with its own (insecure_config what=client_ip_masked). |
| `ids.client_ip_masked.enabled` | bool | `true` | Enable the detector. |
| `ids.client_ip_masked.window` | duration | `10m0s` | Observation window. |
| `ids.client_ip_masked.min_requests` | int | `50` | Binds and searches within window needed before the share is judged. |
| `ids.client_ip_masked.min_share_percent` | int | `90` | Share (percent) of the binds and searches from one private address that triggers the detector. |
| `ids.client_ip_masked.min_accounts` | int | `3` | Distinct accounts seen from that address that trigger the detector. |
| `ids.client_ip_masked.ignore_cidrs` | []string | `[]` | Sources never reported, e.g. an application server that binds on behalf of its users. |
| `events` | table |  | Audit event stream and sinks. |
| `events.schema` | string | `"aldap.event.v1"` | Event schema identifier, informational (aldap.event.v1). |
| `events.buffer_size` | int | `100000` | In-memory ring buffer size, in events. It takes at most 2 KiB for each of them: a longer event pushes out more than one. |
| `events.hash_accounts` | bool | `false` | Replace the names of people in events with sha256(salt \|\| name); other values that may name a person are masked. |
| `events.salt_file` | string |  | File holding the hashing salt. |
| `events.include` | []string | `[]` | Event types to keep; empty keeps all. |
| `events.exclude` | []string | `[]` | Event types to drop. |
| `events.stdout` | table |  | Standard output sink. |
| `events.stdout.enabled` | bool | `true` | Enable the sink. Events name people and their addresses, and the output usually goes to the log of the container: with [store], which keeps the events, the default is false. |
| `events.stdout.format` | string | `"json"` | Output format: json. |
| `events.stdout.data_location` | string |  | Where the reader of the output keeps the data of people it gets: "own" (the servers of the organization) or the code of its country (ISO 3166-1, two capital letters, e.g. "DE"). Required where the personal data section works (vault, standalone, and proxy with 2FA of people): without it no event is written. |
| `events.stdout.transfer_basis` | string |  | Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe. |
| `events.file` | table |  | File sink with rotation. |
| `events.file.enabled` | bool | `false` | Enable the sink. |
| `events.file.path` | string |  | Output file. |
| `events.file.max_size_mb` | int | `100` | Rotate after this size. |
| `events.file.max_files` | int | `10` | Rotated files to keep. Only the core rotates the file: a file another program moves or cuts breaks its chain (docs/events.md). |
| `events.file.compress` | bool | `true` | Compress rotated files. |
| `events.syslog` | table |  | Syslog sink (RFC 5424). |
| `events.syslog.enabled` | bool | `false` | Enable the sink. |
| `events.syslog.network` | string | `"udp"` | tls (RFC 5425), udp, tcp or unix. udp and tcp are not encrypted: another host than this one is refused without allow_plaintext. |
| `events.syslog.address` | string |  | Syslog server: host:port, or the path of the socket for unix. |
| `events.syslog.facility` | string | `"auth"` | Syslog facility. |
| `events.syslog.tls_ca_file` | string |  | network = tls: CA bundle used to verify the server, at most 4MiB; empty uses the system roots. |
| `events.syslog.allow_plaintext` | bool | `false` | Send events to another host without encryption (warned, reported as insecure_config). |
| `events.syslog.data_location` | string |  | Where the syslog server keeps the data of people it gets: "own" (the servers of the organization) or the code of its country (ISO 3166-1, two capital letters, e.g. "DE"). Required where the personal data section works (vault, standalone, and proxy with 2FA of people): without it no event is sent. |
| `events.syslog.transfer_basis` | string |  | Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe. |
| `events.webhook[]` | array of tables |  | Webhook sinks ([[events.webhook]]). |
| `events.webhook[].name` | string |  | Unique sink name. |
| `events.webhook[].url` | string |  | Destination URL: https://, or http:// on this host. |
| `events.webhook[].events` | []string | `[]` | Event types delivered; empty delivers all. |
| `events.webhook[].batch_size` | int | `100` | Events per request. |
| `events.webhook[].batch_interval` | duration | `2s` | Maximum wait before a partial batch is sent. |
| `events.webhook[].timeout` | duration | `5s` | Request timeout. |
| `events.webhook[].retry` | table |  | Retry policy. |
| `events.webhook[].retry.max` | int | `5` | Maximum attempts. |
| `events.webhook[].retry.backoff` | duration | `1s` | Initial backoff. |
| `events.webhook[].retry.max_backoff` | duration | `1m0s` | Backoff upper bound. |
| `events.webhook[].hmac_secret` | secret |  | HMAC key for X-ALDAP-Signature, inline (warned). |
| `events.webhook[].hmac_secret_file` | string |  | File holding the HMAC key. |
| `events.webhook[].hmac_secret_env` | string |  | Environment variable holding the HMAC key. |
| `events.webhook[].headers` | table of secret | `{}` | Extra request headers; values render "***". Credentials belong in headers_file. |
| `events.webhook[].headers_file` | string |  | File with a TOML table of extra request headers (credentials such as Authorization); merged with headers, a name in both is an error. |
| `events.webhook[].tls_ca_file` | string |  | CA bundle used to verify the destination, at most 4MiB. |
| `events.webhook[].allow_plaintext` | bool | `false` | Accept an http:// url of another host (warned, reported as insecure_config). |
| `events.webhook[].queue_size` | int | `10000` | Pending events kept when the destination is slow. |
| `events.webhook[].on_overflow` | string | `"drop_oldest"` | drop_oldest or block when the queue is full; while the process stops nothing waits. |
| `events.webhook[].data_location` | string |  | Where the destination keeps the data of people it gets: "own" (the servers of the organization) or the code of its country (ISO 3166-1, two capital letters, e.g. "DE"). Required where the personal data section works (vault, standalone, and proxy with 2FA of people): without it no event is sent. |
| `events.webhook[].transfer_basis` | string |  | Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe. |
| `notify` | table |  | Human notifications. |
| `notify.cooldown` | duration | `10m0s` | Minimum interval between notifications with the same (channel, event type, key). |
| `notify.digest_interval` | duration | `15m0s` | During an attack send a digest at this interval instead of single messages. |
| `notify.channel[]` | array of tables |  | Channels ([[notify.channel]]). |
| `notify.channel[].name` | string |  | Unique channel name. |
| `notify.channel[].type` | string |  | telegram, virola or ntfy (webhook templates), email or webhook. |
| `notify.channel[].events` | []string | `["attack_start", "attack_summary", "attack_end", "lock_account", "upstream_down", "upstream_up", "upstream_service_bind_suspended", "cert_expiring", "honeytoken", "lockdown", "store_locked", "local_block_set", "sync_held", "sync_expiry_warning", "store_backup_failed", "ended_access_repeated", "ended_access_failed", "breached_list_failed", "breached_passwords_found", "data_request_created", "data_request_reminder", "deletion_held", "deletion_planned", "breach_created", "breach_reminder", "web_session_ended", "approval_decided", "approval_paused", "config_changed", "totp_self_enrolled", "recipient_blocked"]` | Event types delivered; lock_account and lock_ip select lock events by target. |
| `notify.channel[].min_level` | string | `"low"` | Minimum event level delivered: low, medium or high. |
| `notify.channel[].template_dir` | string |  | Directory overriding the built-in message templates: at most 500 files *.tmpl of at most 64KiB each. |
| `notify.channel[].allow_plaintext` | bool | `false` | Accept an http:// address or tls = none of another host (warned, reported as insecure_config). |
| `notify.channel[].bot_token` | secret |  | telegram: bot token, inline (warned). |
| `notify.channel[].bot_token_file` | string |  | telegram: file holding the bot token. |
| `notify.channel[].bot_token_env` | string |  | telegram: environment variable holding the bot token. |
| `notify.channel[].chat_id` | string |  | telegram: chat id. |
| `notify.channel[].parse_mode` | string | `"MarkdownV2"` | telegram: MarkdownV2, HTML or none. |
| `notify.channel[].api_base` | string | `"https://api.telegram.org"` | telegram: API base URL. |
| `notify.channel[].base_url` | string |  | virola: server base URL. |
| `notify.channel[].token` | secret |  | virola, ntfy: access token sent as Authorization: Bearer, inline (warned); required for virola, optional for ntfy. |
| `notify.channel[].token_file` | string |  | virola, ntfy: file holding the access token. |
| `notify.channel[].token_env` | string |  | virola, ntfy: environment variable holding the access token. |
| `notify.channel[].room_id` | int | `0` | virola: destination room id. |
| `notify.channel[].user_id` | int | `0` | virola: destination user id. |
| `notify.channel[].path_template` | string |  | virola: request path under base_url; {room_id} or {user_id} is substituted. Empty: /api/v1/rooms/{room_id}/messages or /api/v1/users/{user_id}/messages (Virola Web API). |
| `notify.channel[].tls_ca_file` | string |  | virola: CA bundle used to verify the server, at most 4MiB. |
| `notify.channel[].tls_insecure_skip_verify` | bool | `false` | virola: disable certificate verification (warned). |
| `notify.channel[].server` | string |  | ntfy: server URL; messages are published as JSON to its root. |
| `notify.channel[].topic` | string |  | ntfy: topic name (letters, digits, - and _, up to 64). |
| `notify.channel[].priority` | int | `0` | ntfy: message priority 1 (min) to 5 (max); 0: the server default. |
| `notify.channel[].smtp_host` | string |  | email: SMTP host. |
| `notify.channel[].smtp_port` | int | `587` | email: SMTP port. |
| `notify.channel[].tls` | string | `"starttls"` | email: starttls, tls or none (this host only without allow_plaintext). |
| `notify.channel[].username` | string |  | email: SMTP user. |
| `notify.channel[].password` | secret |  | email: SMTP password, inline (warned). |
| `notify.channel[].password_file` | string |  | email: file holding the SMTP password. |
| `notify.channel[].password_env` | string |  | email: environment variable holding the SMTP password. |
| `notify.channel[].from` | string |  | email: sender address. |
| `notify.channel[].to` | []string | `[]` | email: recipients. |
| `notify.channel[].subject_template` | string |  | email: subject template. |
| `notify.channel[].url` | string |  | webhook: destination URL: https://, or http:// on this host. |
| `notify.channel[].method` | string | `"POST"` | webhook: HTTP method. |
| `notify.channel[].headers` | table of secret | `{}` | webhook: extra request headers; values render "***". Credentials belong in headers_file. |
| `notify.channel[].headers_file` | string |  | webhook: file with a TOML table of extra request headers (credentials such as Authorization); merged with headers, a name in both is an error. |
| `notify.channel[].body_template` | string |  | webhook: Go text/template producing the request body. |
| `notify.channel[].hmac_secret` | secret |  | webhook: HMAC key, inline (warned). |
| `notify.channel[].hmac_secret_file` | string |  | webhook: file holding the HMAC key. |
| `notify.channel[].hmac_secret_env` | string |  | webhook: environment variable holding the HMAC key. |
| `notify.channel[].timeout` | duration | `5s` | Request timeout (every channel; SMTP: per command). |
| `notify.channel[].retry` | table |  | Retry policy (every channel); max counts the attempts after the first. |
| `notify.channel[].retry.max` | int | `3` | Maximum attempts. |
| `notify.channel[].retry.backoff` | duration | `1s` | Initial backoff. |
| `notify.channel[].retry.max_backoff` | duration | `30s` | Backoff upper bound. |
| `api` | table |  | Management HTTP API. |
| `api.enabled` | bool | `false` | Enable the HTTP API (the IPC socket for aldapctl always works). |
| `api.listen` | string | `"127.0.0.1:8636"` | Listen address. |
| `api.tls` | table |  | TLS; mandatory when listen is not loopback. |
| `api.tls.builtin` | bool | `false` | Issue the API certificate from the built-in CA. |
| `api.tls.cert` | string |  | Certificate path. |
| `api.tls.key` | string |  | Private key path. |
| `api.client_auth` | string | `"none"` | mTLS: none or require. |
| `api.client_ca` | string |  | CA bundle used to verify client certificates, at most 4MiB. |
| `api.rate_limit_rps` | int | `50` | Requests per second per client. |
| `api.max_streams` | int | `64` | Maximum open SSE event streams (/v1/events/stream) at once. |
| `api.metrics` | table |  | Prometheus metrics. |
| `api.metrics.enabled` | bool | `true` | Expose /metrics. |
| `api.metrics.listen` | string |  | Separate listen address; default the API address. |
| `api.metrics.public` | bool | `false` | Serve /metrics without a token. |
| `api.cors` | bool | `false` | CORS is disabled and cannot be enabled. |
| `api.token[]` | array of tables |  | Bearer tokens ([[api.token]]). |
| `api.token[].name` | string |  | Unique token name. |
| `api.token[].token` | secret |  | Token value (at least 32 bytes), inline (warned). |
| `api.token[].token_file` | string |  | File holding the token. |
| `api.token[].token_env` | string |  | Environment variable holding the token. |
| `api.token[].scopes` | []string | `[]` | Granted scopes: events:read, locks:read, locks:write, status:read, dir:read, dir:write (the own directory of server.mode = standalone), passwords:read (the age of passwords for an external notification system; needs allow_cidrs), inactivity:read (the lock for inactivity for an external notification system; needs allow_cidrs), approvals:read (the requests of people to confirm sign-ins; needs allow_cidrs), approvals:decide (passes the answer of the person on, for the applications that name the token in approve_by; needs allow_cidrs, not together with admin), admin. |
| `api.token[].allow_cidrs` | []string | `[]` | Source networks allowed to use the token. |
| `api.token[].identify_by` | string |  | With approvals:read or approvals:decide: how the system names a person. id (the default): the constant identifier of the account (objectGUID, the value of id_attribute, entryUUID). pairing: the same identifier, after the person connected the system with a code of the user page. login, mail: values that change and may be given to somebody else later; only when the system knows nothing better. |
| `api.token[].fields` | []string | `[]` | With approvals:read or approvals:decide: what a request tells about the person besides identify_by: login, name, mail; empty: nothing more. |
| `api.token[].data_location` | string |  | Where the system that uses the token keeps the data of people it gets (not needed for a token with the scope status:read alone): "own" (the servers of the organization) or the code of its country (ISO 3166-1, two capital letters, e.g. "DE"). Required where the personal data section works (vault, standalone, and proxy with 2FA of people): without it the token opens no call. |
| `api.token[].transfer_basis` | string |  | Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe. |
| `directory` | table |  | Directory copy on disk, access state and the sync guard (server.mode = vault); the own directory (server.mode = standalone). |
| `directory.guard_percent` | int | `20` | A sync that removes or disables more than this percentage of the accounts of the current copy is held for review (0-100; 100 never holds). |
| `directory.guard_min_users` | int | `20` | The guard applies only when the current copy has at least this many accounts. |
| `directory.respect_lockout` | bool | `false` | Refuse accounts that the directory has temporarily locked out (lockoutTime set at the last sync). Off: password guessing against the directory does not block Insigno passwords. |
| `directory.on_service_refusal` | string | `"stop"` | While the directory answers the bind of the service account of an upstream with anything but success: stop (nobody signs in through that upstream; only the emergency administrator signs in to the admin panel) or use_copy (server.mode = vault: the profiles with auth = local, the user page and the admin panel keep working from the copy). A network failure is not a refusal: the copy is used then anyway. |
| `directory.local` | table |  | Own directory (server.mode = standalone): organizational units, users and groups kept in the store. |
| `directory.local.base_dn` | string |  | Root of the own directory, e.g. dc=example,dc=org; required in server.mode = standalone. Entries are kept relative to it, so changing it moves the whole tree. |
| `directory.local.unique_mail` | bool | `true` | Two users cannot have the same mail address (case is ignored). |
| `directory.local.member_of` | string | `"nested"` | memberOf of users and groups: nested (the direct groups and the groups they are members of) or direct (the direct groups only). |
| `directory.local.ldap_password_change` | bool | `false` | An account may change its Insigno password over LDAP: Password Modify (RFC 3062) or a replace of userPassword in its own entry, over TLS only, with the password policy and history. Profiles with second_factor = totp refuse it, and so do accounts with a role in the admin panel or with 2FA connected; every other LDAP write stays refused. |
| `directory.posix` | table |  | Linux fields of the own directory (server.mode = standalone): uidNumber, gidNumber, home directory, shell and SSH keys. |
| `directory.posix.enabled` | bool | `true` | Users get posixAccount (and ldapPublicKey when they have SSH keys), groups posixGroup. |
| `directory.posix.uid_min` | int | `10000` | First uidNumber given automatically (1000-2147483647). A number is never given twice, even after its entry is gone. |
| `directory.posix.gid_min` | int | `10000` | First gidNumber given automatically (1000-2147483647). A number is never given twice, even after its entry is gone. |
| `directory.posix.primary_group` | string | `"users"` | Name (cn) of the group whose gidNumber every user gets. Without such a group users get no Linux fields. |
| `directory.posix.home` | string | `"/home/{uid}"` | homeDirectory of a user unless set for the account: an absolute path in which {uid} stands for the login. |
| `directory.posix.shell` | string | `"/bin/bash"` | loginShell of a user unless set for the account: an absolute path. |
| `directory.posix.self_service_keys` | bool | `false` | A user adds and removes the own SSH keys on the user page, confirming with the password and the 2FA code when it is connected. Otherwise only administrators change keys. |
| `vault` | table |  | Insigno passwords (server.mode = vault): hash costs, password policy, links for setting a password. |
| `vault.hash` | table |  | Costs of the argon2id hash of an Insigno password. |
| `vault.hash.memory` | size | `64MiB` | Memory of one hash computation (19MiB-1GiB). A hash stored with other costs is recomputed after the next sign-in. |
| `vault.hash.time` | int | `3` | Passes over the memory (2-16). |
| `vault.hash.threads` | int | `1` | Threads of one hash computation (1-16). |
| `vault.hash.max_parallel` | int | `4` | Hash computations at the same time (1-64): the memory in use is at most memory x max_parallel; the user page takes at most half of them (at least one). Further binds wait up to 5 s and are then answered busy. |
| `vault.policy` | table |  | Password policy: the starting values; values changed in the admin panel are kept in the store and take precedence. |
| `vault.policy.min_length` | int | `15` | Least number of characters (8-128); below 15 the configuration check warns. |
| `vault.policy.max_length` | int | `128` | Largest number of characters (min_length-1024). |
| `vault.policy.require_upper` | bool | `false` | At least one upper-case letter. |
| `vault.policy.require_lower` | bool | `false` | At least one lower-case letter. |
| `vault.policy.require_digit` | bool | `false` | At least one digit. |
| `vault.policy.require_symbol` | bool | `false` | At least one of the 32 ASCII punctuation characters. |
| `vault.policy.ascii_only` | bool | `true` | Only printable ASCII characters (0x20-0x7E). Off: any UTF-8 text, compared byte for byte as the client sends it. |
| `vault.policy.deny_username` | bool | `true` | The password must not contain the user's name (account name, the part of the UPN or mail before @; names shorter than 3 characters are not looked for), ignoring case. |
| `vault.policy.deny_org_words` | bool | `true` | The password must not contain a word of the organization, ignoring case. The core collects the words itself: insigno and aldap; the words of [web.portal] org_name and [privacy] controller_name; the parts of the host of [web.portal] base_url and of the domain of the person's UPN and mail; the dc= parts of the root of the directory; the names of the profiles and their title. A word is 4-64 letters and digits; the last part of a host, of a domain and of the root (org, com, local) is not taken. Off: the admin panel and the configuration check warn. |
| `vault.policy.deny_words` | []string | `[]` | More words a password must not contain, ignoring case: a city, the names of products and projects, abbreviations (at most 200). A word is 4-64 letters and digits. With ascii_only a word in Cyrillic letters matches nothing: add it in Latin letters. |
| `vault.policy.history` | int | `5` | A new password must differ from this many last ones (0-24; 0 = no check). |
| `vault.policy.breached_file` | string |  | List of breached passwords a new password must not be in: one password or one SHA-1 (40 hex digits, optionally followed by :count) per line, at most 256MiB; held in memory. In vault and standalone mode this, breached_urls or breached_check = "off" is required. |
| `vault.policy.breached_check` | string |  | "off" states that new passwords are not compared with a list of breached ones; empty with breached_file or breached_urls. |
| `vault.policy.breached_urls` | []string | `[]` | Links (https://, at most 16) to lists of breached passwords in the format of breached_file; the core downloads them, refreshes them every breached_refresh and keeps the last good copy of each in the store directory. With breached_file or instead of it. A link never appears in the log, the events or the errors: only its host. |
| `vault.policy.breached_refresh` | duration | `168h0m0s` | How often the lists of breached_urls are downloaded again (1h-8760h); a failed download is tried again after an hour. |
| `vault.policy.breached_max_entries` | int | `0` | Take only the first N entries of every list of breached_urls (0 = all); lists usually begin with the most frequent passwords. breached_file is always read whole. |
| `vault.policy.breached_ca_file` | string |  | PEM file of the certificate authorities that sign the servers of breached_urls, at most 4MiB; empty: the system ones. Certificate verification cannot be turned off. |
| `vault.policy.breached_allow_private` | bool | `false` | Allow breached_urls to reach internal addresses (loopback, private, link-local, shared, reserved, cloud metadata). Only in this file, never from the admin panel; the configuration check warns. |
| `vault.policy.max_age` | duration | `0s` | Age after which the Insigno password is no longer accepted (24h-87600h; 0s = no limit, the default). NIST SP 800-63B-4 asks not to require periodic changes, only a change on evidence of compromise; the configuration check warns about a limit. |
| `vault.policy.console_max_age` | duration | `0s` | Age after which a password of the admin panel is no longer accepted (24h-87600h; 0s = no limit, the default); after it the admin panel lets the administrator in only to change it. |
| `vault.policy.expire_warning` | duration | `336h0m0s` | How long before the end of the age the user page, the admin panel and the attributes shadow* warn (24h-2160h). A limit turned on or shortened ends no password earlier than this after the change. |
| `vault.policy.breached_on_sign_in` | string | `"warn"` | What a successful sign-in with a password of the list of breached passwords does: warn (default: the password is marked once, the person sees a banner and the admin panel shows it, the sign-in is accepted), must_change (the password must be changed before anything else; only from this file, and the admin panel cannot change it then) or off (no check). The admin panel sets warn or off (group policy). |
| `vault.policy.inactive_lock_after` | duration | `0s` | Lock the account in Insigno (every application and the user page) after this long without any action of the person (24h-87600h; 0s = off, the default; server.mode = vault or standalone). Nothing is written to the directory. An operator or administrator gives access back. |
| `vault.policy.app_inactive_after` | duration | `0s` | Take away access to one application after this long without a sign-in to it (24h-87600h; 0s = off, the default; server.mode = vault or standalone). profile.<name>.inactive_after overrides it for one application. A profile with mode = proxy under the rule needs cache.mode = replica or inactive_after = off. |
| `vault.policy.inactive_warning` | string |  | How long before a lock for inactivity the person and the admin panel are warned (24h-2160h; empty = 336h) or off (no warning, only the event). A limit turned on or shortened locks nobody earlier than this after the change. |
| `vault.link` | table |  | Links for setting a password and for connecting 2FA. |
| `vault.link.ttl` | duration | `30m0s` | How long a link for setting a password or connecting 2FA is valid (5m-72h). |
| `vault.link.max_attempts` | int | `5` | Wrong codes after which a link is revoked (1-20). |
| `vault.generator` | table |  | Password generator of the user page: the starting values; values changed in the admin panel are kept in the store and take precedence. |
| `vault.generator.kind` | string | `"words"` | Kind offered first: words (words of a list, a separator, two digits) or chars (random characters). |
| `vault.generator.words` | int | `4` | Number of words of a words password (3-8). |
| `vault.generator.length` | int | `20` | Number of characters of a chars password (8-128); the page uses at least the min_length in force. |
| `vault.nt_hash` | table |  | NT hash of the Insigno passwords of the members of one group. |
| `vault.nt_hash.enabled` | bool | `false` | Keep the NT hash of the Insigno password of the members of group, sealed in the store, whenever a password is set, changed or kept. It is equivalent to the password; nothing reads it yet and the configuration check warns. Off deletes every NT hash. |
| `vault.nt_hash.group` | string |  | DN of the group whose members (nested groups included) get an NT hash; required with enabled. It lies under the base_dn of exactly one upstream (vault) or under directory.local.base_dn (standalone). An account that leaves the group loses its NT hash at the next read of the members. |
| `totp` | table |  | 2FA codes, wherever one is checked: the user page, the admin panel, applications and the connection of 2FA. |
| `totp.tolerance` | int | `0` | How many neighboring 30-second steps before and after the current one a 2FA code is accepted for: 0 (a code works only while the app shows it; the clocks of the server and the phones must be exact) or 1 (the configuration check warns). A right code of a neighboring step that is not accepted does not count as a failed attempt. |
| `web` | table |  | Admin panel and user page. |
| `web.listen` | string |  | Listen address of the API for the web containers (admin panel, user page); empty: off. Served over TLS only. |
| `web.tls` | table |  | TLS of the listener; mandatory with listen. |
| `web.tls.builtin` | bool | `false` | Issue the certificate from the built-in CA; the web container trusts that CA. |
| `web.tls.cert` | string |  | Certificate path. |
| `web.tls.key` | string |  | Private key path. |
| `web.client[]` | array of tables |  | Web containers allowed to call the API ([[web.client]]). |
| `web.client[].name` | string |  | Unique client name. |
| `web.client[].role` | string |  | admin (admin panel) or portal (user page: vault and standalone modes, and proxy mode with a profile that checks a 2FA code before the password of the directory); a token opens the calls of its role only. |
| `web.client[].token` | secret |  | Token value (at least 32 bytes), inline (warned). |
| `web.client[].token_file` | string |  | File holding the token. |
| `web.client[].allow_cidrs` | []string | `[]` | Source networks the web container calls from; empty: any source with the token. |
| `web.admin` | table |  | Admin panel: administrators and their sessions. |
| `web.admin.upstream` | string |  | Upstream whose groups select the administrators; may be omitted when only one upstream is configured. |
| `web.admin.admin_group` | string |  | DN of the directory group whose members (nested included) have the admin role; needs [store]. |
| `web.admin.operator_group` | string |  | DN of the group of the operator role; needs [store]. |
| `web.admin.viewer_group` | string |  | DN of the group of the viewer role; needs [store]. |
| `web.admin.user_fields` | []string | `["displayName", "mail"]` | Attributes of a person the admin panel shows, read from the directory copies only: the first two under the user name in the list of users, all of them on the card. An attribute no copy keeps is not shown (aldap check warns). Passwords and their hashes are never shown. |
| `web.admin.include_disabled` | bool | `false` | Keep in the selection of administrators the members of the role groups that are disabled in the directory or whose end has passed. Default false: the selection neither reads nor keeps them. |
| `web.admin.console_apps` | bool | `false` | The admin panel may create applications; they are kept in the store and apply only while this is true (needs [store]). |
| `web.admin.console_edit` | []string | `[]` | Groups of settings in which the admin panel may also change the keys this file sets: portal (organization name, header subtitle, IT contacts, rules of use), policy (password rules), generator (password generator), link (lifetime of links), privacy (data controller, contact, terms of keeping data). A key this file does not set the admin panel changes without it; a key of a group not listed here that this file sets keeps the value of this file. |
| `web.admin.console_read_only` | bool | `false` | The admin panel only shows: it overrides console_apps, console_edit and profile.<name>.console, and no value saved in the admin panel applies, whether this file sets the key or not. |
| `web.admin.console_listen` | []string | `[]` | Addresses (host:port) an application created in the admin panel may listen on; each serves one application. Ports of the file are not offered. |
| `web.admin.emergency_user` | string |  | Name of the emergency administrator (role admin); works without [store] and without the directory. Set together with the password hash and the 2FA secret. |
| `web.admin.emergency_password_hash` | secret |  | argon2id hash ($argon2id$...) of the emergency administrator's password, inline (warned). Rendered as *** like a secret. |
| `web.admin.emergency_password_hash_file` | string |  | File holding the hash (aldapctl admin init creates it). |
| `web.admin.emergency_totp_secret` | secret |  | 2FA secret of the emergency administrator (base32, at least 160 bits), inline (warned). The code is required at every sign-in. |
| `web.admin.emergency_totp_secret_file` | string |  | File holding the 2FA secret (aldapctl admin init creates it). |
| `web.admin.session_idle` | duration | `15m0s` | An admin panel session ends after this time without a call (1m-1h). |
| `web.admin.session_max` | duration | `8h0m0s` | An admin panel session ends this long after the sign-in, whatever the activity (up to 24h). |
| `web.admin.step_up_after` | duration | `10m0s` | A sensitive action asks for a fresh 2FA code when the last check is older than this (1m-1h). |
| `web.admin.session_proof` | duration | `5m0s` | An admin panel session ends when its browser has not signed a challenge of the core with the key created at sign-in for this long (1m-15m); the page signs at half of it. Set in the file only. |
| `web.admin.permit_max` | duration | `1h0m0s` | Longest a permission of the server approved with aldapctl request approve lasts for one admin panel session (1m-1h); it ends earlier with the session. Set in the file only. |
| `web.portal` | table |  | User page: sessions and the texts shown to users. |
| `web.portal.session_idle` | duration | `10m0s` | A session of the user page ends after this time without a call (1m-1h). |
| `web.portal.session_max` | duration | `1h0m0s` | A session of the user page ends this long after the sign-in, whatever the activity (up to 24h). |
| `web.portal.org_name` | string |  | Name of the organization shown on the user page (at most 128 characters). |
| `web.portal.support_contacts` | string |  | Whom a user asks for help, shown on the user page (at most 512 characters; line breaks allowed). |
| `web.portal.base_url` | string |  | Address of the user page as people open it: https://host or https://host:port. When set, a created link for setting a password or connecting 2FA is given as a full address; without it, as its code alone. |
| `web.portal.terms_url` | string |  | Address of the rules of use, linked at the bottom of the user page (https:// only, at most 2048 characters). Without it the page has no such link. |
| `web.portal.password` | string | `"aldap"` | Password people sign in to the user page with: aldap (their Insigno password; the directory password opens the page in a transition period only) or directory (a person without an Insigno password signs in with the directory password and a 2FA code, and an Insigno password is optional). directory needs server.mode = vault. |
| `web.portal.self_enroll_until` | string |  | End of the window (RFC 3339, e.g. 2027-03-01T00:00:00Z) in which a person who signs in to the user page with the password of the directory and a 2FA code (a profile that checks a code before that password, or web.portal.password = directory) connects 2FA after signing in to the user page with that password alone. Empty: 2FA is connected with a link only. |
| `web.portal.self_enroll_cidrs` | []string | `[]` | Networks the browsers of these people come from; required with self_enroll_until, never every address. |
| `web.portal.style` | string | `"plain"` | Look of the user page: plain (flat cards on a soft background) or glass (cards of frosted glass on a wall of the chosen color). |
| `web.portal.color` | string | `"blue"` | Color of the user page: blue, pine, grass, graphite, ocean, violet, plum, copper, amber, olive, night, azure or coffee. |
| `web.portal.background` | string | `"soft"` | Background of the user page, drawn in its color: soft, dawn, halo, aurora, sunset, diagonal, pearl, deep or flat. It has an effect with the style plain only. |
| `web.portal.directory_password_name` | string | `"work"` | What the user page and the admin panel call the password of the directory: work (work password), computer (computer password), mail (work email password), computer_mail (computer or work email password), remote_desktop (remote desktop password), vpn (VPN password) or wifi (work Wi-Fi password). No effect with server.mode = standalone. |
| `web.portal.username_hint` | string |  | Hint under the user name on the user page: computer (the same as for the work computer), support (the name IT support gave), apps (the same as in other work applications), none, or custom (username_hint_text). Empty: computer when every [[upstream]] has kind = ad, otherwise support. |
| `web.portal.username_hint_text` | table |  | Own hint under the user name, by language; both languages, only with username_hint = custom. Everybody sees it before the sign-in, programs that guess names included: better not to show what a user name looks like. |
| `web.portal.username_hint_text.uk` | string |  | Ukrainian hint (one line, at most 128 characters). |
| `web.portal.username_hint_text.en` | string |  | English hint (one line, at most 128 characters). |
| `web.portal.subtitle` | table |  | Line under the name of the organization in the header of the user page, by language; a language without one gets the line of the mode. |
| `web.portal.subtitle.uk` | string |  | Ukrainian line (at most 128 characters). |
| `web.portal.subtitle.en` | string |  | English line (at most 128 characters). |
| `web.portal.install` | bool | `false` | Offer a signed-in person to install the user page as an application of a phone or a computer: it opens from its own icon in a window of its own. The sign-in and the sessions are the same. |
| `privacy` | table |  | Personal data (server.mode = vault or standalone, or proxy with a profile that checks a 2FA code before the password of the directory): the controller and the contact of the data processing notice, the terms of keeping and deleting data and the guard of mass actions. An administrator may change them in the admin panel; a value kept in the store takes precedence. |
| `privacy.controller_name` | string |  | Name of the organization that processes the data of people, shown in the data processing notice (at most 128 characters). Empty: the organization name of the user page. |
| `privacy.controller_address` | string |  | Legal address of that organization, shown in the data processing notice (at most 256 characters). No version of the notice is published without a name, an address and a contact; a published one stays in force. |
| `privacy.contact` | string |  | E-mail address (recommended) or phone for the requests and questions of people about their data, shown in the notice (at most 256 characters). No version of the notice is published without it. |
| `privacy.grace_days` | int | `30` | Days (7-90) an account that lost access, and a user or group marked for deletion, keep all their data and can be restored whole. |
| `privacy.anonymise_after_days` | int | `1095` | Days (90-3650) after an account lost access before everything that identifies the person is deleted from it. |
| `privacy.copy_available_days` | int | `7` | Days (1-30) a prepared copy of data stays available to the person. |
| `privacy.breach_log_days` | int | `1095` | Days (365-3650) the records of a closed data breach are kept. |
| `privacy.postpone_max_days` | int | `30` | Days (1-90) an administrator may postpone a planned deletion at a time. |
| `privacy.mass_guard` | int | `20` | An action or a pass of deletion that disables, marks for deletion or deletes more accounts than this at once (1-1000) runs only after a separate confirmation of the list. |
| `privacy.change_notice_days` | int | `7` | Days (1-90) the user page shows a line about a change of the person's data. |
| `privacy.signin_history_days` | int | `365` | Days (1-365) the store keeps the events: the sign-in history (sign-ins, refusals, locks and their removal) and every other event the page of events shows. Less than 365 is a weaker setting. 0: no events are kept and those kept go at the next pass of deletion. With change_values_days and seal_dir, the only key of [privacy] that proxy takes without such a profile; it needs [store] there, and without [store] only the buffer of events in memory exists. |
| `privacy.change_values_days` | int | `90` | Days (0-3650, not more than anonymise_after_days) the store keeps the log of values: the value of a setting before and after a change in the admin panel and, in standalone, the data of a user before and after a change, with who changed it and when; a secret is only named. Only administrators read it. The privacy notice of standalone names this term. 0: no log is kept and the log kept goes at the next pass of deletion. In proxy mode it needs [store]. |
| `privacy.hosting` | table |  | The company that hosts the server or its backup copies abroad. |
| `privacy.hosting.data_location` | string |  | Country (ISO 3166-1, two capital letters) of the company that hosts the server or its backup copies, when it is not the country of the organization: the data processing notice and the register name the country, never the company or an address. Empty or "own": the data stays in the country of the organization. |
| `privacy.hosting.transfer_basis` | string |  | Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe. |
| `privacy.seal_dir` | string |  | Directory of the seals of the logs and of the list of deleted, disabled and blocked people: its own mounted volume, not the store directory and not that of its copies; Insigno does not create it. Once an hour, when a log has a new record, and when it stops, the core adds a line to the file of the seals with the number and the hash of the last record of every log: the actions with personal data, the own directory, the sign-in history, the log of values and [events.file]; the list keeps the keys of the records of the people, without names, so that a store restored from an older backup lets none of them in again. Nothing is taken out of either file. Keep a copy of the volume away from the server. Empty (default) = neither, which is an alert for the administrators when there is a store. It needs [store] or [events.file]; without [store] there are only the seals of the file of events. |
| `trusted_browsers` | table |  | Trusted browsers (needs [store]): the browsers people sign in from to the user page and the admin panel. In the mode learn a sign-in with the password and a 2FA code records the browser and the day; the sign-in itself does not change. |
| `trusted_browsers.portal` | string | `"learn"` | Browsers of the user page: off (none is recorded) or learn (a sign-in with the password and a 2FA code records the browser, once the person has read a data processing notice that names it). |
| `trusted_browsers.console` | string | `"learn"` | Browsers of the admin panel: off or learn, as above; the line under the sign-in form tells about it. The emergency administrator is not recorded. |
| `trusted_browsers.max_per_account` | int | `5` | Most browsers (1-20) recorded for an account on the user page and, apart, in the admin panel; further ones sign in as before and are not recorded. |
| `trusted_browsers.idle` | duration | `2160h0m0s` | A recorded browser without sign-ins for this long is forgotten; whole days, 168h-8760h. The data processing notice names it: people read the notice again after it changes. |
| `approve` | table |  | Confirmation of sign-ins by the person (profiles with second_factor = approve or totp_or_approve; needs [store] and the user page): how long a request waits and when requests of an account stop. |
| `approve.timeout` | duration | `30s` | How long a sign-in waits for the person to confirm it (10s-5m); it must be shorter than the application waits for an answer. profile.<name>.approve_timeout sets it for one application. |
| `approve.unanswered_limit` | int | `5` | Requests of an account in a row without an answer (1-100) after which its sign-ins that need a confirmation are refused for pause. |
| `approve.denied_limit` | int | `3` | Denied requests of an account in a row (1-100) with the same effect. |
| `approve.pause` | duration | `15m0s` | How long the requests of an account stop (1m-24h); the administrators get a notification. |
| `migration` | table |  | Directory server the own directory is moved from (server.mode = standalone): it is only read, for the import and for keeping passwords at sign-in. |
| `migration.url` | string |  | Server to move from: ldaps://host:636, or ldap://host:389 upgraded with StartTLS (required). Empty: no import from a server and no keeping of passwords. |
| `migration.kind` | string | `"generic"` | ad (Active Directory) or generic. |
| `migration.tls_ca_file` | string |  | CA bundle used to verify the certificate of the server (default: system roots), at most 4MiB. |
| `migration.tls_server_name` | string |  | Expected certificate name when it differs from the host. |
| `migration.bind_dn` | string |  | Account that reads the server; it needs no right to change it. |
| `migration.bind_password` | secret |  | Password of bind_dn, inline (warned). |
| `migration.bind_password_file` | string |  | File holding the password of bind_dn. |
| `migration.bind_password_env` | string |  | Environment variable holding the password of bind_dn. |
| `migration.base_dn` | string |  | Subtree of the server that is moved; required with url. |
| `migration.user_filter` | string |  | LDAP filter of the users to move; empty: by kind. |
| `migration.group_filter` | string |  | LDAP filter of the groups to move; empty: by kind. |
| `migration.keep_tree` | bool | `true` | Repeat the units of the server under base_dn; false puts every user and group into target_ou. |
| `migration.target_ou` | string |  | DN of a unit of the own directory that every user and group goes into; required with keep_tree = false. |
| `migration.map` | table of string | `{}` | source_attribute = "field": an attribute of the server moved into a field of the own directory, built-in or custom. |
| `migration.capture_until` | string |  | RFC 3339 time. Until then a moved user without an Insigno password is checked by the server at sign-in, and a password it accepts becomes the Insigno password. Empty: never. |
| `upstream.<name>` | table |  | Upstream LDAP directories, one table per name. |
| `upstream.<name>.servers` | []string | `[]` | Server URLs in priority order: ldap://host:389 or ldaps://host:636. |
| `upstream.<name>.kind` | string | `"ad"` | ad (Active Directory specifics enabled) or generic. |
| `upstream.<name>.starttls` | bool | `false` | Upgrade ldap:// connections with StartTLS. |
| `upstream.<name>.starttls_required` | bool | `false` | Refuse to work when StartTLS cannot be negotiated. |
| `upstream.<name>.tls_ca_file` | string |  | CA bundle used to verify the upstream certificate, at most 4MiB. |
| `upstream.<name>.tls_insecure_skip_verify` | bool | `false` | Disable certificate verification. Logged as a warning on every start and reported as insecure_config. |
| `upstream.<name>.tls_server_name` | string |  | SNI and expected certificate name when it differs from the host. |
| `upstream.<name>.bind_dn` | string |  | Service account DN used for searches (read-only). |
| `upstream.<name>.bind_password` | secret |  | Service account password, inline (warned). |
| `upstream.<name>.bind_password_file` | string |  | File holding the service account password. |
| `upstream.<name>.bind_password_env` | string |  | Environment variable holding the service account password. |
| `upstream.<name>.base_dn` | string |  | Directory root, used for RootDSE and to validate profile bases. |
| `upstream.<name>.health_interval` | duration | `10s` | Interval between health checks. |
| `upstream.<name>.health_check` | string | `"rootdse"` | Health check kind: rootdse, bind or search. |
| `upstream.<name>.page_size` | int | `500` | Page size for the paged results control. |
| `upstream.<name>.audit_service_account` | bool | `true` | kind = ad: on start, warn and emit insecure_config when the service account is in an administrative group. kind = generic: not checked. |
| `upstream.<name>.id_attribute` | string |  | kind = generic only: attribute with a stable unique value per account (entryUUID, nsUniqueId, ipaUniqueID) that keys the records of the account in the store (server.mode = vault, and proxy with [store]). No value may repeat in any generic directory. Empty: keyed by DN; refused in vault mode for two generic directories with the same or nested bases. |
| `upstream.<name>.disabled_filter` | string |  | kind = generic only: RFC 4515 filter that marks a disabled account, such as (nsAccountLock=TRUE) or (pwdAccountLockedTime=*). A matching account is refused with reason disabled: in vault mode by the directory copy after the next sync, in proxy mode at the bind. Empty: not checked. |
| `upstream.<name>.failover` | table |  | Failover thresholds and strategy. |
| `upstream.<name>.failover.fail_threshold` | int | `3` | Consecutive failures that mark a server down. |
| `upstream.<name>.failover.recover_threshold` | int | `2` | Consecutive successes that mark a server up. |
| `upstream.<name>.failover.prefer_primary` | bool | `true` | Return to the first healthy server in the list. |
| `upstream.<name>.failover.strategy` | string | `"primary"` | Server selection: primary or roundrobin. |
| `upstream.<name>.pool` | table |  | Connection pool. |
| `upstream.<name>.pool.size` | int | `4` | Connections per server. |
| `upstream.<name>.pool.max_idle` | duration | `5m0s` | Close idle connections after this long. |
| `upstream.<name>.timeouts` | table |  | Operation timeouts. |
| `upstream.<name>.timeouts.connect` | duration | `5s` | TCP and TLS connect timeout. |
| `upstream.<name>.timeouts.bind` | duration | `5s` | Bind timeout. |
| `upstream.<name>.timeouts.search` | duration | `30s` | Search timeout. |
| `profile.<name>` | table |  | Client-facing profiles, one table per name. |
| `profile.<name>.title` | string |  | Name of the application for people in the admin panel; without it the name of the profile. |
| `profile.<name>.data_location` | string |  | Where the application keeps the data of people it gets: "own" (the servers of the organization) or the code of its country (ISO 3166-1, two capital letters, e.g. "DE"). Required where the personal data section works (vault, standalone, and proxy with 2FA of people): without it the application answers as if nobody had access to it. |
| `profile.<name>.transfer_basis` | string |  | Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe. |
| `profile.<name>.listen` | []string | `[]` | Listen addresses, e.g. ":636" or "10.0.0.5:636", or "systemd:<name>" for the sockets systemd passes with that FileDescriptorName= (socket activation). |
| `profile.<name>.proxy_protocol` | table |  | PROXY protocol v1/v2 header from a trusted proxy in front of the listeners (client address from the header). |
| `profile.<name>.proxy_protocol.enabled` | bool | `false` | Accept a PROXY protocol v1 or v2 header from trusted_cidrs; the header's source address becomes the client address. |
| `profile.<name>.proxy_protocol.trusted_cidrs` | []string | `[]` | Proxy addresses whose header is accepted (required when enabled). A connection from elsewhere that sends a header is closed and reported as insecure_config. |
| `profile.<name>.transport` | string | `"ldaps"` | ldaps, ldap, starttls or ldap+starttls (plain allowed, StartTLS optional). |
| `profile.<name>.starttls_required` | bool | `false` | Reject binds without TLS with confidentialityRequired. |
| `profile.<name>.tls` | table |  | Overrides of [tls] for this profile. |
| `profile.<name>.tls.mode` | string | `inherit` | See tls.mode. |
| `profile.<name>.tls.ca_dir` | string | `inherit` | See tls.ca_dir. |
| `profile.<name>.tls.auto_init` | bool | `inherit` | See tls.auto_init. |
| `profile.<name>.tls.cert` | string | `inherit` | See tls.cert. |
| `profile.<name>.tls.key` | string | `inherit` | See tls.key. |
| `profile.<name>.tls.auto_renew_before` | duration | `inherit` | See tls.auto_renew_before. |
| `profile.<name>.tls.expiry_alert_before` | duration | `inherit` | See tls.expiry_alert_before. |
| `profile.<name>.tls.san` | []string | `inherit` | See tls.san. |
| `profile.<name>.tls.key_type` | string | `inherit` | See tls.key_type. |
| `profile.<name>.tls.min_version` | string | `inherit` | See tls.min_version. |
| `profile.<name>.tls.legacy_ciphers` | bool | `inherit` | See tls.legacy_ciphers; only for the listeners of this profile. |
| `profile.<name>.tls.client_auth` | string | `inherit` | See tls.client_auth. |
| `profile.<name>.tls.client_ca` | string | `inherit` | See tls.client_ca. |
| `profile.<name>.upstream` | string |  | Name of the upstream to use; not set in server.mode = standalone (the profile reads the own directory). |
| `profile.<name>.mode` | string | `"proxy"` | proxy, honeypot (every request is a honeytoken hit) or mock (answers from mock.file, no upstream). |
| `profile.<name>.auth` | string | `"upstream"` | Who checks user passwords: upstream (the directory) or local (Insigno passwords; needs server.mode = vault or standalone, cache.mode = replica and mode = proxy). In standalone local is the only value and the default. |
| `profile.<name>.on_service_refusal` | string |  | While the directory refuses the service account of the upstream of the profile: stop or use_copy (needs server.mode = vault and auth = local). Empty: as [directory] on_service_refusal. |
| `profile.<name>.include_disabled` | bool | `false` | Keep in the copy of the profile the accounts that are disabled in the directory or whose end has passed (needs server.mode = vault). Default false: the copy neither reads nor keeps them, and the application does not see them. |
| `profile.<name>.console` | string | `"read"` | read or edit: with edit the admin panel changes the title, the directory group, the second factor and the end of the transition period of the application, also those this file sets. With read a key this file sets keeps the value of this file; for one it does not set, the value of the admin panel applies. Default read. |
| `profile.<name>.password` | string | `"main"` | Which passwords a bind accepts (needs auth = local): main (the Insigno password), per_profile (only the password of this application; the Insigno password is refused) or main_or_per_profile (either; every bind computes two hashes). Default main. A value set in the admin panel takes precedence while console = "edit". |
| `profile.<name>.app_password` | string | `"generated"` | Who sets the password of the application: generated (the core draws 24 random characters and shows them once) or own (the person chooses one under [vault.policy], different from the Insigno password). Default generated. A value set in the admin panel takes precedence while console = "edit". |
| `profile.<name>.app_password_max_age` | duration | `0s` | Age after which a password of this application is no longer accepted (24h-87600h; 0s = no limit, the default; needs password = per_profile or main_or_per_profile). A value set in the admin panel takes precedence while console = "edit". |
| `profile.<name>.inactive_after` | string |  | Take away access to this application after this long without a sign-in to it (24h-87600h) or off (no rule for this application; server.mode = vault or standalone, mode = proxy). Empty: [vault.policy] app_inactive_after. A limit in force needs cache.mode = replica: the copy lists who has access. The lock of the whole account still applies. A value set in the admin panel takes precedence while console = "edit". |
| `profile.<name>.inactive_warning` | string |  | How long before access to this application is taken away for inactivity the person and the admin panel are warned (24h-2160h) or off. Empty: [vault.policy] inactive_warning. A value set in the admin panel takes precedence while console = "edit". |
| `profile.<name>.inactive_restore` | string |  | Who gives access to this application back after it was taken away for inactivity: self (the person on the user page with a 2FA code; without 2FA, an operator or administrator) or admin (an operator or administrator only). Empty: self. A value set in the admin panel takes precedence while console = "edit". |
| `profile.<name>.second_factor` | string | `"none"` | none, totp, approve or totp_or_approve. totp: the bind password is the password followed by the six digits of the 2FA code, with or without the sign @ between them; with auth = upstream the code is checked before the directory sees the password. approve: after the right password the sign-in waits until the person confirms it where approve_by says. totp_or_approve: a password with a code is taken at once, one without waits for the person; with auth = upstream the code is told only by the sign @ before it. With totp an account without 2FA is refused; a confirmation needs 2FA, or a system of approve_by that knows the person. With auth = upstream this needs [store], cache.mode = replica and a [[web.client]] with role = portal, where people connect 2FA. |
| `profile.<name>.approve_mode` | string | `"after"` | With second_factor = approve or totp_or_approve: after or ahead. after: every sign-in asks the person and waits for the answer. ahead: the person opens sign-in to this application beforehand, where approve_by says; for approve_ahead every sign-in with the right password gets in at once, and without an open sign-in it is refused. ahead is for applications that wait for an answer only a few seconds. |
| `profile.<name>.approve_by` | []string | `["portal"]` | With second_factor = approve or totp_or_approve: where the answer of the person is taken from. portal is the user page; api:<name> is a trusted system with the API token of that name, which needs the scope approvals:decide. Several values: any of them. |
| `profile.<name>.approve_ahead` | duration | `2m0s` | With approve_mode = ahead: how long a sign-in the person opened stays open (30s-15m); the person can close it earlier. |
| `profile.<name>.approve_timeout` | duration | `0s` | With second_factor = approve or totp_or_approve: how long a sign-in to this application waits for the person (10s-5m). 0s: [approve] timeout. Not with approve_mode = ahead, where nothing waits. |
| `profile.<name>.totp_reuse_window` | duration | `0s` | With second_factor = totp or totp_or_approve: how long the same password and code is accepted again from the same client address, for applications that repeat the bind with stored credentials (0s-24h; auth = local only). 0s: every bind needs a fresh code. |
| `profile.<name>.transition_until` | string |  | End of the transition period (RFC 3339, e.g. 2027-03-01T00:00:00Z; needs auth = local): until then an account without an Insigno password is checked by the directory. Empty: no transition period. A date set in the admin panel takes precedence while console = "edit". |
| `profile.<name>.mock` | table |  | Mock mode source. |
| `profile.<name>.mock.file` | string |  | TOML or CSV file with the entries served in mock mode, at most 16MiB. |
| `profile.<name>.virtual_base` | string |  | DN the client sees; all DNs are rewritten under it and bases outside it get noSuchObject. |
| `profile.<name>.bases` | []string | `[]` | Real upstream subtrees searched for users. |
| `profile.<name>.sources[]` | array of tables |  | Real upstream subtrees, each with an optional filter of its own AND-ed to filter: a source narrows the selection, never widens it. A bases entry is a source without a filter; bases and sources combine. Not settable from the environment. |
| `profile.<name>.sources[].base` | string |  | Real upstream subtree (required); must not overlap another source or base when either has a filter. |
| `profile.<name>.sources[].filter` | string |  | Filter of this source in upstream attribute names, AND-ed to profile filter (and exclude_filter) for this subtree only; empty = profile filter alone. |
| `profile.<name>.filter` | string |  | Mandatory filter AND-ed to every client filter. Default for kind = ad selects enabled person accounts (with include_disabled = true, all person accounts); in server.mode = standalone (objectClass=inetOrgPerson). |
| `profile.<name>.exclude_filter` | string |  | Optional filter NOT-ed to every client filter. |
| `profile.<name>.attrs` | table |  | Attribute policy. |
| `profile.<name>.attrs.allow` | []string | `[]` | Attributes returned to clients. "*" is rejected; operational attributes only when listed. |
| `profile.<name>.attrs.map` | table of string | `{}` | client_name = "upstream_name" renames. |
| `profile.<name>.attrs.computed` | table of string | `{}` | name = "go-template" computed attributes. |
| `profile.<name>.attrs.mask` | table of string | `{}` | name = "pattern" masking, e.g. "***{last4}". |
| `profile.<name>.objectclass` | table |  | Object class rewriting. |
| `profile.<name>.objectclass.map` | table of string | `{}` | upstream_class = "client_class" renames. |
| `profile.<name>.rdn_attr` | string | `"cn"` | Attribute used as RDN in virtual user DNs; uid by default with server.mode = standalone. Choose one that does not repeat, such as sAMAccountName or uid: a DN that several people have names none of them. |
| `profile.<name>.client_bind` | table |  | Local service login of the application; without it only user binds are possible. |
| `profile.<name>.client_bind.dn` | string |  | Local service DN of the application. |
| `profile.<name>.client_bind.password` | secret |  | Service password, inline (warned). |
| `profile.<name>.client_bind.password_file` | string |  | File holding the service password. |
| `profile.<name>.client_bind.password_env` | string |  | Environment variable holding the service password. |
| `profile.<name>.client_bind.password_hash` | secret |  | argon2id hash ($argon2id$...) of the service password; alternative to the password forms. Rendered as *** like a secret. |
| `profile.<name>.user_bind` | table |  | User bind policy. |
| `profile.<name>.user_bind.allow` | bool | `true` | Forward user binds to the upstream. |
| `profile.<name>.user_bind.default_domain` | string |  | Deprecated, no effect: a domain-qualified or bare name is looked up by sAMAccountName (uid) and bound with the DN of that account. |
| `profile.<name>.user_bind.require_membership` | bool | `true` | Only accounts the profile serves (bases, sources, filter, exclude_filter) may bind; false = every account whose password the directory accepts. |
| `profile.<name>.anonymous_bind` | bool | `false` | Allow anonymous bind. |
| `profile.<name>.groups.<name>` | table |  | Virtual groups, one table per group name. |
| `profile.<name>.groups.<name>.description` | string |  | Group description attribute. |
| `profile.<name>.groups.<name>.objectclass` | string | `"groupOfNames"` | groupOfNames, group or posixGroup. |
| `profile.<name>.groups.<name>.gid_number` | int | `0` | gidNumber for posixGroup; in server.mode = standalone a posixGroup with exactly one group of the own directory in members.ad_groups takes the number of that group, and the key is an error there. |
| `profile.<name>.groups.<name>.members` | table |  | Membership sources. |
| `profile.<name>.groups.<name>.members.bases` | []string | `[]` | Subtrees searched; default profile.bases. |
| `profile.<name>.groups.<name>.members.filter` | string |  | Filter; default profile.filter. |
| `profile.<name>.groups.<name>.members.ad_groups` | []string | `[]` | Upstream group DNs whose members are included. |
| `profile.<name>.groups.<name>.members.include` | []string | `[]` | Accounts always included. |
| `profile.<name>.groups.<name>.members.exclude` | []string | `[]` | Accounts always excluded. |
| `profile.<name>.nested_groups` | bool | `false` | Transitive memberOf. |
| `profile.<name>.nested_depth` | int | `10` | Recursion limit for nested groups on generic upstreams. |
| `profile.<name>.honeytokens` | []string | `[]` | Trap accounts returned as ordinary users. |
| `profile.<name>.honeytoken_in_groups` | bool | `true` | List honeytokens as members of virtual groups. |
| `profile.<name>.honeytoken_template` | table of string | `{}` | Attribute templates for honeytoken entries. |
| `profile.<name>.cache` | table |  | Cache mode. |
| `profile.<name>.cache.mode` | string | `"none"` | none, ttl or replica; in server.mode = standalone replica is the only value and the default. |
| `profile.<name>.cache.ttl` | duration | `1m0s` | Entry lifetime in ttl mode. |
| `profile.<name>.cache.max_entries` | int | `10000` | Maximum cached entries. |
| `profile.<name>.cache.stale_while_down` | bool | `true` | Serve stale entries while every upstream is down. |
| `profile.<name>.cache.stale_max` | duration | `1h0m0s` | Maximum age of stale entries served. |
| `profile.<name>.cache.sync_interval` | duration | `5m0s` | Full sync interval in replica mode. |
| `profile.<name>.cache.sync_jitter` | percent | `20%` | Random jitter applied to sync_interval. |
| `profile.<name>.limits` | table |  | Request and connection limits. |
| `profile.<name>.limits.max_result_size` | int | `5000` | Maximum entries returned per search. |
| `profile.<name>.limits.max_filter_depth` | int | `20` | Maximum filter nesting depth. |
| `profile.<name>.limits.max_filter_len` | int | `4096` | Maximum filter length in bytes. |
| `profile.<name>.limits.max_request_bytes` | size | `1MiB` | Maximum size of one LDAP request. |
| `profile.<name>.limits.max_conns_per_ip` | int | `32` | Concurrent connections per source IP. |
| `profile.<name>.limits.idle_timeout` | duration | `10m0s` | Close idle client connections after this long. |
| `profile.<name>.limits.upstream_parallel` | int | `4` | Parallel upstream searches per client request. |
| `profile.<name>.ratelimit` | table |  | Overrides of [ratelimit] for this profile; unset keys inherit. |
| `profile.<name>.ratelimit.enabled` | bool | `inherit` | See ratelimit.enabled. |
| `profile.<name>.ratelimit.negative_cache_ttl` | duration | `inherit` | See ratelimit.negative_cache_ttl. |
| `profile.<name>.ratelimit.constant_time_bind_fail` | bool | `inherit` | See ratelimit.constant_time_bind_fail. |
| `profile.<name>.ratelimit.lock_response` | string | `inherit` | See ratelimit.lock_response. |
| `profile.<name>.ratelimit.allow_cidrs` | []string | `inherit` | See ratelimit.allow_cidrs. |
| `profile.<name>.ratelimit.allow_accounts` | []string | `inherit` | See ratelimit.allow_accounts. |
| `profile.<name>.ratelimit.ip` | table |  | See ratelimit.ip. |
| `profile.<name>.ratelimit.ip.max_failures` | int | `inherit` | See ratelimit.ip.max_failures. |
| `profile.<name>.ratelimit.ip.window` | duration | `inherit` | See ratelimit.ip.window. |
| `profile.<name>.ratelimit.ip.lock_duration` | duration | `inherit` | See ratelimit.ip.lock_duration. |
| `profile.<name>.ratelimit.ip.bind_rps` | int | `inherit` | See ratelimit.ip.bind_rps. |
| `profile.<name>.ratelimit.ip.bind_burst` | int | `inherit` | See ratelimit.ip.bind_burst. |
| `profile.<name>.ratelimit.ip.search_rps` | int | `inherit` | See ratelimit.ip.search_rps. |
| `profile.<name>.ratelimit.ip.search_burst` | int | `inherit` | See ratelimit.ip.search_burst. |
| `profile.<name>.ratelimit.account` | table |  | See ratelimit.account. |
| `profile.<name>.ratelimit.account.max_failures` | int | `inherit` | See ratelimit.account.max_failures. |
| `profile.<name>.ratelimit.account.window` | duration | `inherit` | See ratelimit.account.window. |
| `profile.<name>.ratelimit.account.lock_duration` | duration | `inherit` | See ratelimit.account.lock_duration. |
| `profile.<name>.ratelimit.delay` | table |  | See ratelimit.delay. |
| `profile.<name>.ratelimit.delay.base` | duration | `inherit` | See ratelimit.delay.base. |
| `profile.<name>.ratelimit.delay.max` | duration | `inherit` | See ratelimit.delay.max. |
| `profile.<name>.ratelimit.tarpit` | table |  | See ratelimit.tarpit. |
| `profile.<name>.ratelimit.tarpit.enabled` | bool | `inherit` | See ratelimit.tarpit.enabled. |
| `profile.<name>.ratelimit.tarpit.delay` | duration | `inherit` | See ratelimit.tarpit.delay. |
| `profile.<name>.ratelimit.tarpit.max_conns` | int | `inherit` | See ratelimit.tarpit.max_conns. |
| `profile.<name>.ratelimit.lockdown` | table |  | See ratelimit.lockdown. |
| `profile.<name>.ratelimit.lockdown.auto` | bool | `inherit` | See ratelimit.lockdown.auto. |
| `profile.<name>.ratelimit.lockdown.allow_cidrs` | []string | `inherit` | See ratelimit.lockdown.allow_cidrs. |
| `profile.<name>.ratelimit.lockdown.allow_accounts` | []string | `inherit` | See ratelimit.lockdown.allow_accounts. |
| `profile.<name>.shadow` | table |  | Shadow rules evaluated in parallel; differences are reported as shadow_diff. |
| `profile.<name>.shadow.filter` | string |  | Shadow filter evaluated alongside the main one (replaces filter for the shadow search). |
| `profile.<name>.shadow.bases` | []string | `[]` | Shadow bases evaluated alongside the main ones (replace bases for the shadow search; sources and their filters stay). |
| `profile.<name>.shadow.max_parallel` | int | `4` | Shadow searches running at once; a search arriving when all are busy is not shadowed. |
| `profile.<name>.shadow.timeout` | duration | `10s` | Upper bound of one shadow search; a shadow search that times out is not reported. |
| `profile.<name>.record` | table |  | Request recording for replay. |
| `profile.<name>.record.enabled` | bool | `false` | Record client searches from the start (never passwords, bind data or paging cookies) as JSON lines in the replay format; aldapctl record start/stop switches it at run time. |
| `profile.<name>.record.file` | string |  | Output file (mode 0600); required to record. |
| `profile.<name>.record.max_size_mb` | int | `100` | Rotate the file when it would exceed this size. |
| `profile.<name>.record.max_files` | int | `5` | Rotated files kept (file.1 … file.N); the oldest is removed. |
