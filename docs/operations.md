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
to allow them. When it does not, the core keeps the last good copy and the console shows an alert once the
copy is out of date; sign-ins go on. For a server without a way out use `breached_file`
([vault.md](vault.md) «Lists of breached passwords by link»).

## Ways to sign in

| Way | What is checked | Second factor | What limits wrong attempts |
|---|---|---|---|
| Person in an application (LDAP) | the password of the directory (`auth = "upstream"`) or the Insigno password (`auth = "local"`) | by `second_factor` of the application | `ratelimit.account`, `account_total`, `account_directory`, `ip` |
| Person in an application with a password of its own | that password; it opens this application only and changes nothing | by `second_factor` | the same |
| Technical login of an application | the password of `client_bind` | none | the address in that application; an address the login signs in from stays open when the password has 20 characters or more, and an alert counts the wrong ones |
| User page | the Insigno password, or the password of the directory where it is allowed ([vault.md](vault.md)) | the code, once the person has 2FA; with the password of the directory always, except in the window of `self_enroll_until` and in the transition period | the account limits above and `ratelimit.ip.web_max_failures` |
| Admin console, a person of the directory | the password of the console, or in `proxy` that of the directory | always, connected with a console link | the same; the session is tied to a key of the browser |
| Admin console, the emergency administrator | a password of its own | always | the same |
| One-time link | the name and the code of the link | the code of an account that has 2FA | `vault.link.max_attempts`, the page limits |
| API | a token with its scopes and `allow_cidrs` | none | `api.rate_limit_rps` |
| `aldapctl` on the server | the account of the server, by the rights of the socket | that of the server itself | none |

A person changes the Insigno password, 2FA and the passwords of applications on the user page: with the
current password and, where 2FA is connected, a code, or with a one-time link. Over LDAP only the Insigno
password can be changed: in `standalone`, when `directory.local.ldap_password_change` allows it, over a
connection signed in with that password, and never in an application that asks for a code.

## Keys and certificates

| Key | Algorithm | Where | Lifetime and change |
|---|---|---|---|
| Halves of the key of the store | 32 random bytes each; HKDF-SHA-256 | secret file; secret file or Keyholder | `aldapctl store rekey`: once a year, and at once when a half may have been read or a person who had access leaves |
| Data key of the store | AES-256-GCM, 32 random bytes | in `vault.db`, wrapped by the key above | lives as long as the store: a re-key wraps it anew and does not change it |
| Key of names and links in the store | HMAC-SHA-256, derived from the data key | not stored | with the data key |
| CA of Insigno | ECDSA P-256 (`tls.key_type`: or RSA 2048), SHA-256 | `tls.ca_dir/ca.key`, `0600` | 10 years; a new CA is given to every application |
| Certificates of the listeners, issued by that CA | as the CA | `tls.ca_dir` | 825 days; issued again `tls.auto_renew_before` (30 days) before the end |
| Certificates of the organisation (`tls.mode = "external"`, the pages) | chosen by the organisation: ECDSA P-256 or RSA 2048 and more | files of the settings | renewed by the organisation; `cert_expiring` warns `tls.expiry_alert_before` (14 days) ahead |
| Tokens of the API and of the web containers | 32 random bytes; compared as SHA-256 | secret files | once a year, and at once after a leak; a replaced token stops working after a reload |
| Secret of a webhook | HMAC-SHA-256 | secret file | with the receiver, once a year |
| Slot key of a Keyholder | HMAC-SHA-256, answer AES-256-GCM | secret file | by the rules of the Keyholder |
| 2FA secrets of people | HMAC-SHA-1 of RFC 6238, 20 random bytes | in the store, sealed | until a reset |
| Passwords of people | argon2id, a salt for each | in the store, sealed | until a change |
| NT hash, only when switched on | MD4 | in the store, sealed | with the password ([vault.md](vault.md) «NT hash») |
| Key of a browser | ECDSA P-256, not exportable | in the browser; the public half in the core | a session, or a trusted browser until `trusted_browsers.idle` |
| Sessions, forms, one-time challenges | 32 random bytes; kept as SHA-256 | memory of the core | `session_idle`, `session_max` |
| Code of a one-time link | 60 random bits; kept as HMAC-SHA-256 | in the store | `[vault.link] ttl`, one use, `max_attempts` wrong codes |
| Chains and seals of the logs | SHA-256 | in the store, in the file of events, `privacy.seal_dir` | the term of the log |

- Random values come from the operating system (`crypto/rand`).
- TLS is 1.2 or 1.3 (`tls.min_version`). With TLS 1.2 Insigno takes and offers only suites with ECDHE and
  AES-GCM or ChaCha20-Poly1305. AES-CBC stays in two places: in connections to directory servers, because a
  domain controller on Windows Server 2012 R2 may offer nothing newer (`aldap check --online` names the suite
  of each server), and on the LDAP listeners and the API with `tls.legacy_ciphers = true`, for an old
  application; the console and `aldap check` warn while it is on.
- SHA-1 stays only in the codes of authenticator applications and in the comparison with lists of
  breached passwords and with imported hashes; MD4 only in the NT hash. None of them protects a stored
  password of Insigno.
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
| **Personal, restricted** | date of birth, the sign-in history, addresses, browsers, the log of actions, requests and data breaches, values before and after a change | the sign-in history for every role of the console that helps people, the rest for the role `admin` ([privacy.md](privacy.md)); views and exports are recorded; a term for each |
| **Personal** | name, login, mail, groups, fields of the directory | the roles of the console; applications get only the attributes of their profile |
| **Internal** | settings, addresses of servers, events without personal data, states and counters | administrators; part of it opens only with the permission of the server |
| **Open** | the look of the sign-in page, the CA certificate | shown without a sign-in |

The terms are in [privacy.md](privacy.md) «Terms and planned deletion». The store and its copies hold
every class: a copy is protected like the store, and its key halves are kept apart from it.

## Logs

| Log | Holds | Term | Who reads it |
|---|---|---|---|
| Log of the process (`[log]`) | starts, errors, warnings; names and addresses where an error needs them | set by the system that collects it (journald, the engine of the containers): 90 days are enough to look into a case | administrators of the server |
| `[events.file]` | events with names and addresses | `max_files` files of `max_size_mb`; a term in days is kept by the system that collects them | the account of the server (`0600`) |
| `[events.stdout]`, `[events.syslog]`, `[[events.webhook]]` | the same events | set by the receiver | by the rules of the receiver |
| Sign-in history in the store | sign-ins, refusals, locks | `privacy.signin_history_days` (90) | the console, every view of a person recorded |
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
