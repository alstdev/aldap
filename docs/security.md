# internal/ratelimit and internal/ids — rate limiting and intrusion detection (Stage 6)

Implements SPEC §3.4 `[ratelimit]` / `[ids]`, §9 and the lock/attack events
of §6. State is in memory only and survives `SIGHUP` (the `Limiter` and the
`Engine` are created once per process; profiles get a new `Policy` on
reload).

## Where the gates sit (`internal/vdir`)

`vdir.Guard` (implemented by `*ratelimit.Policy`) and `vdir.Observer`
(implemented by `*ids.Engine`) are consumer-side interfaces of the virtual
directory.

Bind (`Directory.Bind`):

1. `Guard.PreBind(ip, account, pwHash)` — before any upstream work. The
   account key is the normalized bare account (`user@domain`, `DOMAIN\user`
   and `user` count as one; client-bind DNs as themselves). A refusal is a
   `bind_blocked{reason}` event answered with `lock_response`
   (`invalidCredentials` or `busy`); the detectors still see the attempt.
2. The bind pipeline of Stage 5.
3. `Guard.PostBind(...)` records the outcome and returns the delay to apply
   (progressive delay, constant-time padding); `Observer.Bind` feeds the
   detectors.

Search (`Directory.Search`): `Guard.PreSearch(ip, boundAccount)` before any
work. A refusal is `unwillingToPerform` (or `busy` for rate limits) and a
`rate_limited{reason, op=search}` event — a locked IP cannot search on an
existing session either (closes the Stage 5 OPEN item). After the first
page `Observer.Search` receives the base kind, filter and attributes.

Honeytoken hits (`honeytokenHit`) call `Guard.LockIP(ip, now+lock_duration,
"honeytoken")`; the limiter records the lock and emits the `lock` event.

## ratelimit.Limiter / Policy

| mechanism | behaviour |
|---|---|
| IP failures | sliding window `ip.window` per address and profile; it counts the **different accounts** with a wrong password from the address in that profile (repeated wrong passwords of one account count once, SPEC §38.2). `ip.max_failures` (default 100) → lock for `ip.lock_duration` in that profile only, `lock{target=ip, scope=app, profile, source=ratelimit, failures}`; the same address keeps working in the other profiles. Locks by hand and by the detectors stay `scope=all` |
| IP failures on the pages | the user page and the admin panel each count the different accounts with a wrong password from one address: `ip.web_max_failures` (default 20, global only) within `ip.window` closes that page to the address for `ip.lock_duration` (SPEC §42.6). `aldap check` warns when it is higher than `ip.max_failures` |
| technical login of an application (`client_bind`) | wrong passwords are counted per address and application, never for the login itself: `account.max_failures` within `account.window` close the address in that application for `ip.lock_duration` (`lock{target=ip, scope=app, profile}`); the login keeps working from every other address (SPEC §42.7). Addresses of `allow_cidrs` are not closed, nor is an address the login has signed in from in the last 90 days when its password has 20 characters or more: there the wrong passwords are refused and one alert counts them (SPEC §43.7, [app-stack.md](app-stack.md)). In every other application and on the pages the name is unknown. A lock of the login by hand holds from every address. The admin panel, `aldapctl app logins` and `GET /v1/apps/logins` name the addresses with refused sign-ins of the last day; `aldap check` and the start warn about a password shorter than 20 characters |
| account failures in one application | `account.window` / `account.max_failures` (default 3) count the wrong passwords of an account in one profile → `lock{target=account, scope=app, profile}`; the lock closes that profile only. A profile may override the keys in `[profile.<name>.ratelimit.account]`; `allow_accounts` never lock |
| account failures in all applications | `account_total.*` (default 10 in 10 min, lock 15 min, global only) count the wrong passwords of an account in every profile and on the user page → `lock{scope=all}`; the lock closes every profile and the user page |
| account failures in the directory | `account_directory.*` (default 4, window and lock 35 min, global only) count the wrong directory passwords (`invalid_password`, `locked_in_ad` from the directory, profiles with `auth = "upstream"`, transition and capture sign-ins, the directory sign-in of the user page and the admin panel) and the passwords sent to a directory that did not answer (`upstream_error` after the password was sent) → `lock{scope=directory}`; the lock closes every sign-in that checks the directory password, **below the directory lockout** (`aldap check` warns at 5 or more). A directory forgets wrong passwords only some time after the last one (commonly 30 min), so failures less than `window` apart count in a row, however slow, until the directory accepts a right password of the account. The window and the lock last longer than that reset plus a margin, so the directory never counts 5 wrong passwords (`aldap check` warns below 30 min). A directory that is down, or answers `busy` or `unavailable`, counts nothing |
| attempts in flight | an attempt takes a place in the counters of its account before the password is checked, on the pages and in the applications alike, and gives it back once its outcome is counted: attempts sent at once cannot go past a budget |
| scopes | a refused bind names the scope that refused it: `bind_blocked{reason=account_locked, scope, profile}`. A success clears the counter of its application only; the counters of all applications and of the directory end with their window, and a password the directory accepted ends the run of failures of the directory counter. Escalation of repeated locks (doubling, at most 24 h) runs per counter |
| lock expiry | lazily on the next check or by `Sweep` (daemon ticker, 1 s) → `unlock{source=expiry}`; a lock consumes the failure window, counting restarts after expiry |
| manual unlock | `Unlock(target, key, source)` (API, admin panel, CLI) → one `unlock{scope, source=api|panel}` per lock; removes every lock of the key and clears the windows and the delay. `UnlockScope` with a scope (and the profile for `app`) removes that one lock and the counter behind it; the other locks stay |
| negative cache | `(profile, account, sha256(salt‖password))` after a failure whose reason cannot change with a retry (`invalid_password`, `unknown_account`, `disabled`, `locked_in_ad`, `expired`, `must_change`, `not_member`) for `negative_cache_ttl`; the pair is answered `invalidCredentials` without upstream (`bind_blocked{negative_cache}`); `upstream_error` is never cached |
| token buckets | per IP: `ip.bind_rps`/`bind_burst`, `ip.search_rps`/`search_burst` → `busy` + `bind_blocked{rate_limited}` / `rate_limited` |
| progressive delay | per source IP: `delay.base × 2^(n−1)` up to `delay.max` after each failure, reset on success |
| constant-time failure | `constant_time_bind_fail`: every failed bind with a name of one form is answered at one moment, whatever the name is and why it was refused. The pause of the progressive delay is counted from the usual time of a refusal: the requests to the directory of its longest path (each as long as p95 of the last 128 checks of passwords or of the last 128 searches for names, the longer of the two, kept over a reload; the bind and the read of a health check until somebody signs in), the hashes of an own password, one check of the password of the technical login. The answer comes no sooner than p95 of the last 256 successful binds. A refusal that took longer gets the whole pause after it |
| refusals of the pages | the user page and the admin panel answer every refused sign-in no sooner than the longest check they may make now takes: a hash, or the directory by its measured time (the transition period, the password of the directory with a code, passwords taken over from another server, the admin panel in `proxy`), from the first sign-in after the start |
| `allow_cidrs` | service sources (an application server binding for its users): no limit keyed by the address — no IP lock (also manual or honeytoken), no `ip.*` token bucket, no progressive delay, no tarpit. Account locks, the negative cache, lockdown and every detector still apply: a brute force on one account through the application server locks that account (Stage 12b) |
| lockdown | `SetLockdown(on, source)` → `lockdown{state, source}`; while on, only `lockdown.allow_cidrs` and `lockdown.allow_accounts` are served, everything else is refused without upstream (`bind_blocked{lockdown}`, searches `unwillingToPerform`); `lockdown.auto` enters it on a high-level `attack_start`; it stays on until switched off |
| tarpit | sources marked by the detectors (`SetAttack`) wait `tarpit.delay` before every answer while `tarpit.enabled`; at most `tarpit.max_conns` are held, further requests are refused at once; `tarpit{ip, conns}` |

Passwords never enter the limiter: `HashPassword` returns
`hex(sha256(processSalt ‖ password))`, the only form that is stored (negative
cache) or shared (spray detection).

Every table is bounded (`MaxEntries`, default 100 000); the tarpit slot
counter and the lockdown flag are global.

## ids.Engine

Bind detectors run over the recent attempts of one source IP:

| detector | fires when | event |
|---|---|---|
| `spray` | within `spray.window` one password hash was tried against ≥ `min_accounts` accounts (`same_password_hash = false`: any passwords) | `attack_start{kind=spray}` |
| `stuffing` | within `stuffing.window` ≥ `min_pairs` distinct (account, password) pairs with at least `min_pairs/2` distinct passwords, of which ≥ `min_failures` and ≥ `min_failure_percent` percent are refused (a pair that opened the account in the window is not) | `attack_start{kind=stuffing}` |
| `slow_brute` | within `slow_brute.window` ≥ `min_failures` failures at ≤ `max_rate_per_min` | `attack_start{kind=slow_brute}` |
| `enumeration` | ≥ `enumeration.min_accounts` distinct accounts without a success in between | `attack_start{kind=enumeration}` |

One attack per kind is active at a time; sources that fire later join it
(`ips[]`). `attack_summary` is emitted every `summary_interval`,
`attack_end` after `quiet_period` without detections (the histories of the
involved sources are reset so the same data does not restart it). Level is
`high` when the attack has ≥ 3 sources, ≥ 3× the threshold of failures or
accounts, or ≥ 60 failures per minute; `medium` otherwise. `OnAttack` /
`OnAttackEnd` callbacks mark the sources for the tarpit and drive
`lockdown.auto`.

The history of all addresses has one bound (60 000 attempts and names). When it is full, the longest
histories give up their oldest part, down to what the detectors need; then the sources of the active
attacks keep a quarter of the bound together, and of the others only the address stays: the attack goes
on while they are refused. The address of the present bind keeps its history, so a flood of one attack
does not hide another from a new address.

Recon signatures (`ids.Signatures`), one `recon{signature, filter_norm,
base, attrs}` per match, the same signature from one source at most once a
minute:

| signature | match |
|---|---|
| `root_dump` | `(objectClass=*)` with `scope = sub` from the root DSE or `virtual_base` |
| `sd_dump` | `nTSecurityDescriptor` requested or filtered |
| `sid_history` | `sIDHistory` |
| `trusts` | `trustPartner`, `trustedDomain`, `trustDirection` |
| `msds_attrs` | any `msDS-*` attribute |
| `admin_count` | `adminCount` |
| `spn_sweep` | `servicePrincipalName` requested with a broad subtree filter or filtered on |
| `base_outside` | a base outside the virtual tree |

Baseline / anomaly: per profile the engine learns for `anomaly.learn_for`
after start (or `Learn(d)` — `aldapctl baseline learn`, Stage 10) the set of
source IPs (binds and searches), filter shapes (`ids.FilterShape`: values
replaced by `?`), bases, requested attribute sets, per-second search rates
and — with `fingerprint.enabled` — client fingerprints. Afterwards a value
outside the baseline is reported once as `anomaly{reason, observed,
baseline}` with reason `new_ip`, `new_filter`, `new_base`, `new_attrs`,
`rps_spike` (more than `max(2 × p95, 10)` searches in one second, at most
once a minute) or `fingerprint`.

Fingerprints come from `internal/listener`: the TLS ClientHello hash
(versions, cipher suites, curves, point formats, signature schemes, ALPN —
`listener.HelloFingerprint`) combined with the LDAP first packet (operation,
LDAP version for binds, number of controls, size bucket), e.g.
`tls:9f1c…|ldap:0/3/0/4`. The same string appears in `session_summary`.

Indicators (`Engine.Indicators(minScore)`, `/v1/indicators` in Stage 7):
every source IP and account carries a score, the sum of weighted hits with
an exponential decay (half-life 1 h): honeytoken 100, `attack_start` high
80 / medium 50, lock 30, recon 20, anomaly 10, refused operation 2, failed
bind 1. Locks, honeytoken hits and refused operations are scored from the
event stream (`Engine.Note`), the rest from the detectors.

Masked client addresses (`[ids.client_ip_masked]`, Stage 12): binds and
searches are counted per source in ten buckets over `window`. Once a bucket
width (`window/10`), from `Tick`, the window is judged: with at least
`min_requests` requests, the top source holding at least
`min_share_percent` of them and at least `min_accounts` distinct accounts,
and that source a private (RFC 1918, `fc00::/7`), shared (`100.64.0.0/10`)
or link-local address — loopback excluded — not in `ignore_cidrs`, the
engine logs a WARN and emits `insecure_config{what=client_ip_masked,
share_percent, requests, requests_total, accounts, window}` with the address
in `client_ip`, once per window and address. It means a NAT, proxy or
container network (podman-compose, a custom Podman network, rootlesskit)
replaces client addresses: per-IP limits, `allow_cidrs` and every
source-based detector are blind (`docs/podman.md`). Requests whose address
is known not to be masked are not counted at all (`KnownSource`, Stage 12b):
connections on sockets inherited from systemd, addresses taken from a
trusted PROXY protocol header (`docs/proxy-protocol.md`) and addresses in
the profile's `ratelimit.allow_cidrs`. Tables are bounded
(4096 sources and 64 accounts per source and bucket; further sources only
count towards the total).

## session_summary (`internal/listener`)

Every connection ends with `session_summary{binds_ok, binds_fail, searches,
results_total, denied, duration_ms, bytes_in, bytes_out, fingerprint}`.

## Metrics (`internal/metrics`)

`aldap_locks_active{target}` (refreshed by `Sweep`),
`aldap_attack_active{kind}`, `aldap_binds_total{profile,result=ok|fail|blocked}`,
`aldap_bind_duration_seconds`, `aldap_searches_total{profile,cache}` (`docs/cache.md`),
`aldap_search_results`, `aldap_profile_cost`,
`aldap_connections_active{profile}`,
`aldap_upstream_queries_total{upstream,server,op,result}`,
`aldap_upstream_latency_seconds`, `aldap_upstream_up`,
`aldap_upstream_service_refused{upstream,server}` (1 while the server refuses
the service account, SPEC §32.4),
`aldap_cert_expiry_seconds{listener}`,
`aldap_tls_key_exchange_total{profile,group}` and
`aldap_upstream_tls_key_exchange_total{upstream,server,group}` (the TLS key
exchange group of each client and upstream handshake, `none` for TLS 1.2
without (EC)DHE; no `tls.Config` sets `CurvePreferences`, so Go's default
list with the post-quantum hybrids first applies), `aldap_events_total`,
`aldap_events_dropped_total`, `aldap_build_info`. The registry is served by
`/metrics` from Stage 7.

## Management API (`internal/api`)

See [`api.md`](api.md). Security-relevant points: constant-time token check over SHA-256 hashes, no
token values kept in memory; `admin` implies all scopes; `allow_cidrs` per token; per-client rate limit;
TLS mandatory beyond loopback (validated in the configuration and on the bound address at start); IPC
socket `0600`, never reachable with wider permissions; `api_call` for every `locks:write`/`admin` call,
`api_denied` for every call refused for its token, its rights or its address; `GET /v1/config` masks inline secrets; `PUT /v1/config` never leaves a half-written
file (atomic rename) and keeps a backup of the previous one.

## Who has access to the server

- `aldapctl` over the IPC socket works without a password or a token. The socket (`0600`; on
  Windows the pipe ACL of SYSTEM and Administrators) is open only to the account the core runs
  under, in a container the account that runs the container on the host. That account already reads
  the configuration, the secret files and the store, so a password on the socket would stop nobody
  who can reach it, and a CLI that needed the store would be unusable exactly when the store is
  locked.
- The log names an action over the socket `ipc` (`api_call` with `token_name` `ipc`), not a person.
  The person is recorded on the server itself:
  - people sign in to the server with their own named accounts and SSH keys, never with a shared
    account;
  - the container and `aldapctl` are run with `sudo -u <account of the server>`, which writes the
    person to the system log of the host;
  - nobody works in a shell of the account of the server.
- Day-to-day work belongs in the admin panel: its administrators are named, sign in with 2FA, and
  the log names them.
- A call over TCP is named in the log by the name of its token. Each system gets its own token with
  the narrowest scope and `allow_cidrs` (docs/api.md).

## The `vault` mode and the web containers (Stages 18–25, audited in Stage 25e)

The threat model is in [`THREAT_MODEL.md`](THREAT_MODEL.md), «Режим `vault` і вебконтейнери»; the
findings of the audit and their tests are in [`AUDIT.md`](AUDIT.md), «Stage 25e»; what stays open is in
[`limitations.md`](limitations.md).

- **Local binds (`auth = "local"`)** pass the same `Guard.PreBind` as upstream binds. An unknown name,
  and a refusal before the password check, costs one placeholder argon2id computation, with the costs
  of the slowest stored hash while they exceed the costs in force, so that it takes as long as a wrong
  password; the exceptions are in `limitations.md`. Wrong Insigno passwords enter the negative cache.
- **The hash queue** runs at most `vault.hash.max_parallel` computations at once; the calls of the API
  for web containers take at most half of them (at least one), so a flood of sign-ins on the pages
  leaves room for the binds of applications.
- **Sign-ins of the admin panel and the user page** are limited by the core, not by the web containers: per
  address (IPv4 as itself, IPv6 by its `/64`; 20 different accounts with a failure in 5 minutes by
  default, each name counted once) and per account
  (name and account key; 3 failures in 10 minutes), with a 15-minute lock. Every check of a password,
  a 2FA code or a link code reserves its place in both counters before it runs, so parallel requests
  cannot pass the limit. A full table of counters drops the counters that can no longer lock first and
  keeps counting new targets. The counters are kept in the store under a MAC of their id, so a copy of
  `vault.db` shows neither the names nor the addresses. Details: [`web-api.md`](web-api.md).
- **Password links** give one answer to every wrong pair of name and code, and every refusal costs the
  same work, a write to the store, whether or not the name has a live link.
- **Sessions** of the admin panel and the user page share one table of 10 000 in the core. One account holds
  at most 8 sessions of an app, and 8 more that wait for the second step of the sign-in; a new session
  ends the oldest.
- **People see and end their own sessions** (SPEC §42.14; ASVS 5.0.0, 7.5.2): «Where you are signed in» on
  the account page of the admin panel and of the user page. Ending another session needs a fresh 2FA code in
  the admin panel, the password and a 2FA code on the user page. A session is named by random bytes, not by its
  cookie; an unknown name and that of somebody else's session get one answer.
- **A session of the admin panel is bound to its browser** (SPEC §33.7, Stage 34): to the address at sign-in
  (IPv6: its `/64`) and to an ECDSA P-256 key the page created and cannot export. The session lives
  only while the browser signs one-time challenges of the core with that key, at least every
  `[web.admin] session_proof`; each signature replaces the session cookie. A call from another
  address, a wrong signature or the late use of a replaced cookie ends the session with
  `web_session_ended` of level `high` and a notification. The core checks everything; the web
  container passes the signature on. A cookie taken out of the browser thus stops working at the
  next signature at the latest. What this does not cover is in [`THREAT_MODEL.md`](THREAT_MODEL.md),
  «3.9 Викрадено сесію адмінпанелі».
- **The user page replaces its session cookie with every page** (SPEC §36.6, Stage 37). The previous
  cookie works for 30 seconds more and extends nothing; its use after that ends the session with
  `web_session_ended` of level `high` and a notification, so a copied cookie and the browser of the
  person cannot both go on. An action that acts as a second factor (a password for an application)
  is signed by an ECDSA P-256 key the browser cannot export, over a one-time challenge of the core,
  and is taken only from the address of the sign-in (IPv6: its `/64`). The page itself is not bound
  to an address. What this does not cover is in [`THREAT_MODEL.md`](THREAT_MODEL.md), «3.15 Викрадено
  сесію сторінки користувача».
- **Trusted browsers are only counted yet** (SPEC §39.2, Stage 37). In the mode `learn` the core records
  the browser of a sign-in with the password and a 2FA code, and the browser keeps its key for the next
  sign-in. This opens nothing and refuses nothing: the password and the code are asked as before, also
  from a recorded browser, and there is no «remember this browser» without the protection. During the
  learning mode the sign-in does not prove that the browser holds the private key; a record therefore
  says only that somebody with the password and the code sent this public key. The value `on` is refused
  until the protection exists. The key, its thumbprint and the kind of the browser are in no event and
  no log.
- **Level 3 of the admin panel opens with the permission of the server only** (SPEC §33.3, §33.4, Stage
  34): the admin panel asks with a request signed by the key of the browser, and the server
  administrator answers it with `aldapctl request approve <code>` on the IPC socket. No token, role
  or setting replaces this; the core takes the full code of 8 characters only and keeps requests and
  permissions in memory. The permission belongs to one session, lasts at most `[web.admin]
  permit_max` (1 h) and ends with the session, a change of address, a refused signature, `revoke`
  and a restart. Without it the admin panel does not show that secrets, files of secrets and trap
  accounts exist; with it a secret still shows only that it is set. Every step is `server_request`.
- **The draft of the admin panel keeps what was typed, not the right to apply it** (SPEC §33.6, §33.9,
  Stage 34). Saving needs a session of the role `admin` only; applying needs the permission of the
  server, a fresh 2FA code and the signature of the key of the browser over the digest of the
  draft, so a draft changed after the page was shown is refused. The keys of the start are never
  set from the admin panel.
- **A critical change is approved on the server** (SPEC §33.5, Stage 34). The keys that decide
  where the directory is and how it is reached, what an application gives and how a person signs
  in, the channels of events and notifications, TLS, the permissions of the admin panel and the keys
  of the vault are one list in the code (`internal/config`, `criticalKeys`). A draft with such a
  key applies only by a request of the kind `change`: the browser signs the digest of the draft,
  the core keeps the exact difference (the value in force and the value after for every key), and
  `aldapctl request approve` on the IPC socket applies exactly it, once. A change of the draft
  makes the request invalid; neither the permission of the session nor a token replaces it. A
  secret appears in the difference as «set» or «replaced» only; a secret inside a value shows as
  `***`, and `***` is never taken for a secret. The digest the admin panel sees without the
  permission is made with a random salt kept in the core, so it reveals no value.
  The value of a secret typed into a draft never comes back: not to the admin panel, not to
  `aldapctl draft show`, not to an event. `console_read_only = true` switches off every value of
  the admin panel without deleting it, and `aldapctl console reset` on the IPC socket removes them.
- **Files that leave the server through the admin panel are of level 3** (SPEC §33.3, §33.8, Stage
  34). A file of the recording of requests and the diagnostic bundle need the permission of the
  server and a fresh 2FA code. The core reads only a regular file of the recording, never a link,
  and cuts it at its last whole line; the admin panel picks a file by its number and never sends a
  path. The bundle is masked by the rules of `aldapctl bundle` (`internal/diag`). Before either is
  sent, every person it names gets an export entry of the log of actions with personal data; a
  replay is a view of the people it shows. Both come as an attachment under `Content-Security-Policy:
  sandbox`, `no-store` and `nosniff`. Reading the configuration file again and a copy of the store
  at once need a fresh 2FA code; a failure names no path of the server.
- **The web container** accepts at most 256 connections, 64 from one address outside `trusted_proxies`
  (IPv6: one `/64`); a PROXY protocol header is read on the goroutine of its own connection; every
  request, `OPTIONS *` included, passes the Host check and gets the security headers of
  [`web.md`](web.md).
- **What no page needs is forbidden**, on every answer of both web containers: search engines leave the pages
  out, a page of another site loads no file and reads no answer, and the camera, the microphone, the position,
  payments, USB, the serial port, HID, MIDI and the recording of the screen are off. No header `Access-Control-*`
  is sent. An address that needs less than that is named in the specification and in the list of the test; there
  is none.
- **A flood of requests does not fill the log of a web container:** a line that anybody can cause without signing
  in is written at most once a minute for its text, and the next one says how many were left out ([`web.md`](web.md),
  «Log of the container»). A test names every line of the code, so a new one has a limit or a reason to need none.
