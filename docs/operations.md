# Connections, keys, data, logs and updates

What an installation of Insigno talks to, how people and programs sign in, which keys it holds, how
sensitive its data is, and what the people who run it keep in order. The other documents describe each
part in full.

## Connections

### Into Insigno

| Who connects | Where | Protection |
|---|---|---|
| Applications and servers | `[[profile]] listen` | LDAPS, or StartTLS with `transport = "starttls"`; `ldap` and `ldap+starttls` accept a password in clear and `aldap check` warns |
| Web containers | `web.listen` | TLS only; a token of 32 bytes or more for each container and its `allow_cidrs` |
| `aldapctl`, trusted systems, monitoring | `api.listen` | a token with scopes and `allow_cidrs`; TLS is required outside this host |
| `aldapctl` on the server | `server.ipc_socket` | a socket of the account of the server, `0600` |
| Monitoring | `api.metrics.listen` | the token of `status:read`, unless `api.metrics.public = true` |
| Browsers | `listen` of the web container | HTTPS by the container itself or by a reverse proxy of `trusted_proxies` |

### Out of Insigno

| Where | Why | Setting | Protection |
|---|---|---|---|
| Directory servers | sign-ins, searches, the copy of the directory | `[upstream.<name>] servers` | LDAPS or StartTLS with a verified certificate; `ldap://` without StartTLS sends passwords in clear, and `aldap check` warns |
| Keyholder | the second half of the key of the store | `[store.key.keyholder]` | HTTPS; the certificate is checked against `fingerprint`, the request is signed |
| Syslog | events | `[events.syslog]` | TLS; without it only this host, or `allow_plaintext = true` |
| Webhooks | events, notifications | `[[events.webhook]]`, `[[notify.channel]]` | HTTPS, as above; the body is signed when `hmac_secret` is set |
| Mail server | notifications | `[[notify.channel]]` with `type = "email"` | StartTLS or TLS, as above |
| Lists of breached passwords | password policy | `[vault.policy] breached_urls` | HTTPS only; addresses of the internal network are refused ([vault.md](vault.md)) |
| The directory people are moved from | import | `[migration]` | LDAPS or StartTLS with a verified certificate |
| The core, from a web container | every page | the address of the core in the file of the container | TLS with the CA of the core; no other connection is made, and the container cannot make one ([web.md](web.md) «Outgoing connections») |

Nothing else is contacted: there is no telemetry and no check for updates. Every address comes from the
settings, never from a request of a person. The host firewall allows these connections and closes the
others; the web containers need none but the core ([web.md](web.md) «Outgoing connections»).

The core is not limited like the web containers, because one of its connections usually goes to the internet:
the lists of breached passwords, over HTTPS to the hosts of `breached_urls` (port 443 unless the link names
another) or to the proxy of the variable `HTTPS_PROXY`. A rule of the firewall for the server of Insigno has
to allow them. When it does not, the core keeps the last good copy and the admin panel shows an alert once the
copy is out of date; sign-ins go on. For a server without a way out use `breached_file`
([vault.md](vault.md) «Lists of breached passwords by link»).

## Ways to sign in

| Way | What is checked | Second factor | What limits wrong attempts |
|---|---|---|---|
| Person in an application (LDAP) | the password of the directory (`auth = "upstream"`) or the Insigno password (`auth = "local"`) | by `second_factor` of the application | `ratelimit.account`, `account_total`, `account_directory`, `ip` |
| Person in an application with a password of its own | that password; it opens this application only and changes nothing | by `second_factor` | the same |
| Technical login of an application | the password of `client_bind` | none | the address in that application; an address the login signs in from stays open when the password has 20 characters or more, and an alert counts the wrong ones |
| User page | the Insigno password, or the password of the directory where it is allowed ([vault.md](vault.md)) | the code, once the person has 2FA; with the password of the directory always, except in the window of `self_enroll_until` and in the transition period | the account limits above and `ratelimit.ip.web_max_failures` |
| Admin panel, a person of the directory | the password of the admin panel, or in `proxy` that of the directory | always, connected with an admin panel link | the same; the session is tied to a key of the browser |
| Admin panel, the emergency administrator | a password of its own | always | the same |
| One-time link | the name and the code of the link | the code of an account that has 2FA | `vault.link.max_attempts`, the page limits |
| API | a token with its scopes and `allow_cidrs` | none | `api.rate_limit_rps` |
| `aldapctl` on the server | the account of the server, by the rights of the socket | that of the server itself | none |

A person changes the Insigno password, 2FA and the passwords of applications on the user page: with the
current password and, where 2FA is connected, a code, or with a one-time link. Over LDAP only the Insigno
password can be changed: in `standalone`, when `directory.local.ldap_password_change` allows it, over a
connection signed in with that password, and never in an application that asks for a code.

## Keys and certificates

The rules follow NIST SP 800-57 Part 1 Revision 5 (Recommendation for Key Management). The administrator of
the server answers for the keys and for this list; the list is looked through with every version that adds
or changes a key, and at the yearly audit.

- One key has one use: a key of this list protects only what its row names. Keys of different uses are made
  apart or derived with a label of their own.
- A private key belongs to one process: the core, or the web container whose page it serves. The key of the
  store belongs to the core alone. A shared secret (a token, the
  secret of a webhook, the slot of a Keyholder) belongs to exactly two sides: every web container, script
  and receiver gets its own.

| Key | Algorithm | Where | Lifetime and change |
|---|---|---|---|
| Halves of the key of the store | 32 random bytes each; HKDF-SHA-256 | secret file; secret file or Keyholder | `aldapctl store rekey`: once a year, and at once when a half may have been read or a person who had access leaves |
| Data key of the store | AES-256-GCM, 32 random bytes; seals every value of the store | in `vault.db`, wrapped by the key above | lives as long as the store: a re-key wraps it anew and does not change it |
| Key of names and links in the store: codes of links, names in the log of actions, counters, technical sign-ins | HMAC-SHA-256, derived from the data key | not stored | with the data key |
| CA of Insigno | ECDSA P-256 (`tls.key_type`: or RSA 2048), SHA-256 | `tls.ca_dir/ca.key`, `0600` | 10 years; a new CA is given to every application |
| Certificates of the listeners, issued by that CA | as the CA | `tls.ca_dir` | 825 days; issued again `tls.auto_renew_before` (30 days) before the end |
| Certificates of the organisation (`tls.mode = "external"`, the pages) | chosen by the organisation: ECDSA P-256 or RSA 2048 and more | files of the settings | renewed by the organisation; `cert_expiring` warns `tls.expiry_alert_before` (14 days) ahead |
| Tokens of the API and of the web containers | 32 random bytes; compared as SHA-256 | secret files | once a year, and at once after a leak; a replaced token stops working after a reload |
| Secret of a webhook | HMAC-SHA-256 | secret file | with the receiver, once a year |
| Slot key of a Keyholder | HMAC-SHA-256, answer AES-256-GCM | secret file | by the rules of the Keyholder |
| CA certificates Insigno trusts: of applications and API clients (`tls.client_ca`, `api.client_ca`), of the servers it connects to (every `tls_ca_file`, `vault.policy.breached_ca_file`), of the core in the web containers (`core_ca_file`) | chosen by the organisation; public, no secret | files of the settings | with the CA they come from; whoever can change such a file decides whom Insigno trusts |
| 2FA secrets of people | HMAC-SHA-1 of RFC 6238, 20 random bytes | in the store, sealed | until a reset: when a phone is lost, changed or may have been read |
| Passwords of people and of applications for one person | argon2id, 16 random bytes of salt for each | in the store, sealed | until a change |
| Passwords moved from another directory (`standalone`) | as they came: salted SHA-1, SHA-256, SHA-512 (`{SSHA…}`), SHA-crypt, bcrypt, argon2 | in the store, sealed | until the first sign-in, which replaces them by argon2id |
| Passwords of the service accounts of applications | argon2id: a hash in the settings, or one made in memory from a secret file | settings or secret file | with the application |
| Emergency administrator: password and 2FA secret | argon2id; HMAC-SHA-1 of RFC 6238 | secret files | `aldapctl admin init` makes them anew: after every use, and when a person who knew them leaves |
| NT hash, only when switched on | MD4 | in the store, sealed | with the password ([vault.md](vault.md) «NT hash») |
| Key of a browser | ECDSA P-256, not exportable | in the browser; the public half in the core | a session, or a trusted browser until `trusted_browsers.idle` |
| Sessions, forms, one-time challenges | 32 random bytes; kept as SHA-256 | memory of the core | `session_idle`, `session_max` |
| Keys of one start: confirmation of a mass action, the codes accepted within `totp_reuse_window`, wrong passwords in the counters | HMAC-SHA-256 or SHA-256 with 32 random bytes | memory of the core | until the process stops |
| Code of a one-time link | 60 random bits; kept as HMAC-SHA-256 | in the store | `[vault.link] ttl`, one use, `max_attempts` wrong codes |
| Salt of the names in events (`events.hash_accounts`) | SHA-256 | `events.salt_file`; without it random until a restart | kept: a new salt breaks the tie to older events. A hash with a salt that is known tells who is meant |
| Chains and seals of the logs | SHA-256, no key | in the store, in the file of events, `privacy.seal_dir` | the term of the log |

- Random values come from the operating system (`crypto/rand`).
- TLS is 1.2 or 1.3 (`tls.min_version`). With TLS 1.2 Insigno takes and offers only suites with ECDHE and
  AES-GCM or ChaCha20-Poly1305. AES-CBC stays in two places: in connections to directory servers, because a
  domain controller on Windows Server 2012 R2 may offer nothing newer (`aldap check --online` names the suite
  of each server), and on the LDAP listeners and the API with `tls.legacy_ciphers = true`, for an old
  application; the admin panel and `aldap check` warn while it is on.
- SHA-256 without a key also names things: the content of a file, a certificate, a DN, a version of the
  settings. It protects nothing there.
- SHA-1 stays only in the codes of authenticator applications and in the comparison with lists of
  breached passwords and with imported hashes; MD4 only in the NT hash. None of them protects a
  password set in Insigno.
- The yearly changes are a recommendation: nothing stops working after a year.
- A key is made by Insigno (`aldapctl store init`, the first start) or with a generator of the operating
  system, is kept in a file only its account reads, and never goes to a log, a mail or a repository.
  When a key is replaced, the old one is destroyed together with the backups it opens.
- An algorithm that is no longer safe is replaced by an update of Insigno. Every record of the store names
  the version of its format, so records of an old and a new algorithm can stand side by side during a move.
- **After a leak of the store together with both halves** a re-key is not enough, because the data key
  stays the same. Create a new store, let people set their passwords and connect 2FA again, and
  replace the passwords of the service accounts.

## Classes of data

| Class | What | Rules |
|---|---|---|
| **Secret** | passwords and their hashes, 2FA secrets, NT hashes, keys, tokens, codes of links, session cookies, passwords in secret files | never in a log, an event, an answer of the API, a copy of data or a diagnostic file; sealed in the store; answers are `no-store` |
| **Personal, restricted** | the sign-in history, addresses, browsers, the log of actions, requests and data breaches, values before and after a change | the sign-in history for every role of the admin panel that helps people, the rest for the role `admin` ([privacy.md](privacy.md)); views and exports are recorded; a term for each |
| **Personal** | name, login, mail, date of birth, groups, fields of the directory | every role of the admin panel; only the role `admin` changes the date of birth; applications get only the attributes of their profile |
| **Internal** | settings, addresses of servers, events without personal data, states and counters | administrators; part of it opens only with the permission of the server |
| **Open** | the look of the sign-in page, the CA certificate | shown without a sign-in |

The terms are in [privacy.md](privacy.md) «Terms and planned deletion». The store and its copies hold
every class: a copy is protected like the store, and its key halves are kept apart from it.

## Logs

| Log | Holds | Term | Who reads it |
|---|---|---|---|
| Log of the core, the output of its container (`server.log_level`, `server.log_format`: text or JSON lines) | starts, stops and reloads, states of the directories, certificates, the store and its copies, weaker settings, errors and warnings. With `[store]` no names of people, no DNs of theirs and no addresses of clients: they are in the events, and `conn_id` finds the event of a line. In `proxy` without `[store]` the lines keep them, because there is no other place | set by the system that collects it (journald, the engine of the containers): 90 days are enough to look into a case | administrators of the server |
| Log of a web container (`aldap-web`: JSON lines on the error output) | starts; refused requests and calls the core did not answer, without the address of the browser and what stands after `?`; no password, code or content of a form. A line that anybody can cause without signing in comes at most once a minute, and the next one says in `suppressed` how many were left out ([web.md](web.md) «Log of the container») | set by the engine of the containers, as above | administrators of the server |
| Recording of the searches of an application (`[profile.<name>.record]`, off by default) | the searches: base, filter, attributes, the DNs of the answers; names and mail addresses can stand in a filter, passwords are replaced by `***` ([record.md](record.md)) | `max_files` files of `max_size_mb`; made for a check, deleted by hand after it | the account of the server (`0600`) |
| `[events.file]` | events with names and addresses | with `[store]` a file for every day, deleted after `privacy.signin_history_days`; at most `max_files` files of `max_size_mb`. Without `[store]` only that bound: a term in days is kept by the system that collects them | the account of the server (`0600`) |
| `[events.stdout]`, `[events.syslog]`, `[[events.webhook]]` | the same events | set by the receiver | by the rules of the receiver |
| Events in the store, the sign-in history among them | sign-ins, refusals, locks, attacks, actions of administrators, changes of passwords, 2FA and settings, events of the server ([vault.md](vault.md) «Sign-in history») | `privacy.signin_history_days` (365) | the admin panel, every view of a person recorded |
| Log of actions with personal data | who saw, changed, exported or deleted what | until the end of the year after the year of the record | the role `admin` |
| Changes of settings | values before and after | `privacy.change_values_days` (90) | the role `admin` with the permission of the server |

- Send the events to another system (`[events.syslog]` with `network = "tls"`, or a webhook): whoever
  controls the server can delete a file on it.
- A receiver with a longer term than the ones above keeps personal data longer than the notice says:
  set its term to match, or switch on `[events] hash_accounts`.

**Clocks.** Every time in an event is UTC. Codes of authenticator applications, one-time links, the
Keyholder (60 seconds), certificates, seals and the order of the logs of several servers depend on the
clock: every server of Insigno, the directory servers and the Keyholder take the time from the same
source (`chrony`, `systemd-timesyncd`, the time service of the domain), and the monitoring watches the
difference.

## Heavy operations

Each has a bound, so that one caller cannot take the server from the others.

| Operation | What it takes | Bound |
|---|---|---|
| Check or creation of a password | `vault.hash.memory` (64 MiB) and a processor core for about 0.1 s | `vault.hash.max_parallel`; the user page takes at most half; a wait of 5 s, then `busy` |
| Search with `memberOf`, nested groups, a wide filter | requests to the directory and memory for the answer | `limits.max_filter_depth`, `max_filter_len`, `max_result_size`, `upstream_parallel`; `ratelimit.ip.search_rps`; the cache of the profile |
| Copy of the directory | reading it whole | one at a time for a profile, by its interval |
| Import of a file or from a server | memory for the entries, one transaction | 10 MiB and 100,000 entries, one import at a time; from a server 256 MiB |
| Change in `standalone` | building the copies of the profiles anew | changes run one after another ([standalone.md](standalone.md) «Load») |
| Lists of breached passwords | memory for the entries | 256 MiB together |
| Copy of the store, export of the history, diagnostic file | disk and time | one copy at a time; a term for the download |
| Confirmation of a sign-in by a person | a connection held until the answer | the term of the answer and the number of open requests ([vault.md](vault.md) «Confirmation of sign-ins by the person») |
| Event streams | a connection each | `api.max_streams` |

The process as a whole is bounded by `mem_limit` of a container, `MemoryMax=` of systemd and
`GOMEMLIMIT` below them ([service.md](service.md), [podman.md](podman.md)).

## The order of an update

The steps with their commands are in [update-from-0.19.md](update-from-0.19.md) for 0.19.3, and in
[install.md](install.md) «Update» for every later version. Their order matters: whoever gets data
of people without a place gets nothing after the update
([privacy.md](privacy.md) «Recipients and countries»), so what will close is known before the restart.

1. A copy of the store and the halves of its key.
2. The new images beside the old ones; the section of the new version in `CHANGELOG.md`.
3. **`aldap check` of the new version on the settings in force, while the old version runs.** It exits with 1
   and names every application, receiver of events and token that gets no data after the update.
4. The new keys in the configuration file, then the check again, until it names no recipient but the
   applications created in the admin panel (step 6). A place may also be set after the restart, in the admin panel or with
   `aldapctl`: it counts like one of the file, and until then the recipient is closed. The old version does not
   know these keys: it goes on with the settings it has, but refuses a reload and would not start again, so the
   restart follows at once.
5. The restart with the new images.
6. The places of the applications created in the admin panel, which the old version has no field for: in the form
   of the application, or `aldapctl app set <name> --data-location own`. Until then nobody signs in to them, so do
   the update when nobody needs them.
7. `aldap check` exits with 0; «Overview», «Compliance» and `aldapctl privacy recipients` show no closed
   recipient.

**What the check reads.** The configuration file and its secret files, and over the socket `server.ipc_socket` of
the core that runs: the applications created in the admin panel and the values set there. It changes nothing. Only the
running core can open its store, so the check has to reach that socket: in containers it runs with the volumes of
the container of the core, by the same account. When it cannot reach the socket, or the store is locked, it
warns «the recipients of data set in the admin panel were not checked», and the exit code speaks of the file alone:
then look the applications up in the admin panel. `aldap check --quick`, the health
check of the containers, does not ask the core.

## Updates and known vulnerabilities

- CI looks for known vulnerabilities of the Go modules every night (`govulncheck`) and before every
  merge; Dependabot proposes updates every week, and security updates apart from them. `build.sh` scans the
  finished image before it is offered for use ([release.md](release.md)).
- Terms, counted from the day a fixed version of the dependency exists:

| Severity | A version of Insigno with the fix comes out within |
|---|---|
| critical, or already used in attacks | 15 days |
| high | 30 days |
| medium | 90 days |
| low | the next version |

- Without known vulnerabilities a dependency is updated with the next version, at the latest before
  the yearly audit.
- An image is built when a version is installed: the build takes the current base image with its
  fixes. No rebuild by the calendar is required.
- When to install a version is decided by the one who runs the server. Advice, not a duty: a version
  that fixes a critical or high vulnerability is installed as soon as it is out.
- When a fixed version does not exist, the vulnerable function is switched off or closed by the
  network, and the decision is written down with a date to look at it again.
