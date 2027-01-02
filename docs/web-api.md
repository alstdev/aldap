# API of the core for the web containers

SPEC §19.2, §19.4, §20.2, §21.1, §23. The admin panel and the user page run in separate
web containers that hold no key, no store and no directory connection: everything they do is a call
to this API. Sessions, sign-in limits and every permission check live in the core.

This document covers the listener, the client tokens, sessions, the sign-in of administrators, the
calls of the admin panel and the calls of the user page. Every call with its fields is in
`docs/openapi.yaml` under `/v1/web/`.

## Listener

```toml
[web]
listen = "192.0.2.5:8637" # the address the web containers call, not every address of the host

[web.tls]
builtin = true            # certificate from the built-in CA of [tls]; or cert + key

[[web.client]]
name = "panel"
role = "admin"            # admin: the admin panel; portal: the user page
token_file = "/run/secrets/aldap_web_panel_token"
allow_cidrs = ["192.0.2.10/32"]
```

- The listener is separate from `[api]` and from the IPC socket, and it speaks TLS only: a
  configuration with `listen` and without `[web.tls]` does not load.
- Without `listen` there is no web API. With `listen` and without a `[[web.client]]` the listener
  answers `401` to everything (a warning is logged).
- `[[web.client]]`: `name`, `role`, `token` / `token_file` / `token_env` (at least 32 bytes),
  `allow_cidrs`. Names and tokens are unique. A client with `role = "portal"` needs
  `server.mode = "vault"`; in `proxy` it is a configuration error.
- Clients, the emergency administrator, the session lifetimes and the sign-in limits follow a
  reload, and so do the files of the certificate and its key: they are read again, and new connections
  get them. Another `listen` or path in `[web.tls]` takes effect after a restart (a warning is logged).

## Requests

| Header | Meaning |
|---|---|
| `Authorization: Bearer <token>` | token of the `[[web.client]]` |
| `X-Aldap-Client-Addr` | address of the person's browser, required on every call; limits and events use it |
| `X-Aldap-Client-Proxy` | `1` when that address is one of the reverse proxies of the web container and the address of the person is not known: people share its limits, it opens no window of `self_enroll_cidrs` and is not remembered as the network of a person; the alert `proxy_address` names it |
| `X-Aldap-Client-Agent` | the browser and its system for the list of sessions, optional: two codes, `firefox/linux`. Codes: `chrome`, `edge`, `firefox`, `opera`, `safari`, `samsung` and `android`, `chromeos`, `ios`, `linux`, `macos`, `windows`; anything else, a whole `User-Agent` included, is read as `other` |
| `X-Aldap-Web-Egress` | which new outgoing connections of the web container go to the port of the core only: `tcp_udp`, `tcp`, or `none` when they are not limited; `GET /v1/status`, `aldapctl status` and the overview of the admin panel show it. Another word is dropped |
| `X-Aldap-Session` | session identifier, on calls that need a session |
| `X-Aldap-Csrf` | CSRF token of the session, on every call that is not `GET` or `HEAD` |

Bodies are one JSON object (`Content-Type: application/json`, at most 64 KiB, unknown fields
refused). Answers are JSON with `Cache-Control: no-store`; errors are `{"error", "code"}`.

An answer to a call that checked a 2FA code of the admin panel has the header `X-Aldap-Session` with the
new identifier of the session (SPEC §43.8): the web container puts it into the cookie in place of the
former one, whatever the status of the answer is. See «Sessions».

A call without a valid token, from a source outside `allow_cidrs` or with the token of the other role is
the event `api_denied` (level `medium`): `reason` (`unauthorized`, `forbidden_source`, `wrong_role`),
`method`, the prefix of the application as `path` (a path can hold the name of a person), `token_name`
(absent without a valid token), `client_ip`, `count` and `since`. The refusals of one source, an IPv6
source as its `/64` network, with one reason and one client within a minute are one event, sent when
the minute ends; the log has the first one at once.

A request is decided in this order; the first rule that fails answers:

| Check | Answer |
|---|---|
| token of a configured client (constant-time comparison with every token) | `401 unauthorized` |
| source address inside `allow_cidrs` of the client | `403 forbidden_source` |
| path under `/v1/web/admin/` or `/v1/web/portal/` | `404 not_found` |
| the role of the client matches the path (`admin` ↔ `/v1/web/admin/`, `portal` ↔ `/v1/web/portal/`) | `403 wrong_role` |
| the call exists; the calls of the own directory exist only in `server.mode = "standalone"` | `404 not_found`, `405 method_not_allowed` |
| `X-Aldap-Client-Addr` is an IP address | `400 bad_request` |
| a live session of the same application | `401 session_required` |
| CSRF token of that session | `403 csrf_failed` |
| the step of the session (user page) | `403 wrong_step` |
| role of the administrator | `403 forbidden` |
| a sensitive action within `step_up_after` of the last 2FA check | `403 step_up_required` |
| a deletion or a mass action of the own directory: a 2FA check within the confirmation window, or a code in the body | `403 code_required`, `403 invalid_code` |

A token of one role opens no call of the other: the role is checked before the call is looked up.

## Sessions

- A sign-in answers with `session` and `csrf`: 32 random bytes each, from the system's
  cryptographic source. This answer is the only place they appear; the core keeps their SHA-256.
- `[web.admin] session_idle` (15 m; 1 m–1 h) ends a session without calls; `session_max` (8 h; up
  to 24 h) ends it regardless of activity. Every call with the session counts as activity, except
  `session/challenge` and `session/proof`.
- The sessions of the user page have their own lifetimes: `[web.portal] session_idle` (10 m) and
  `session_max` (1 h), within the same bounds. A reload applies new lifetimes to the sessions
  that exist.
- `step_up_after` (10 m; 1 m–1 h): a sensitive action later than this after the last 2FA check
  needs `POST /v1/web/admin/step-up` with a fresh code. A wrong code counts as a failed sign-in.
- **Every accepted 2FA code gives the admin panel session a new identifier** (SPEC §43.8), in the answer
  header `X-Aldap-Session`; the CSRF token, the key of the browser, the permission of the server and the
  terms stay. The former identifier is served for 10 seconds more, for calls already on the way, without
  the confirmation: a sensitive action with it is `403 step_up_required`. After that it ends the session
  like every replaced cookie.
- The terms keep to NIST SP 800-63B-4 for AAL2 (a session of at most 24 hours, at most one hour
  without activity): `session_max` and `session_idle` do not go above these values, and the defaults
  are shorter. After either term the person signs in anew with all factors; the shorter way NIST
  allows after inactivity (one factor) is not used.
- Sessions live in memory: a restart of aldap ends all of them. Replacing the token of a web
  container does not end them. At most 8 sessions per account
  (the oldest is replaced) and 10000 in total.
- The CSRF token belongs to one session. The web container checks its own token for the sign-in
  form, where no session exists yet.

### Key of the browser

A session of the admin panel is bound to the browser (SPEC §33.7). The session of the user page is not:
see «Session of the user page».

- The sign-in carries `key`: the public half of an ECDSA P-256 key the page created, the
  uncompressed point (65 bytes) in base64url without padding. Without a valid key the answer is
  `400 no_session_key` and `web_login_fail` with that reason; it is not counted as a failure. The
  core keeps the key and the address of the browser (`X-Aldap-Client-Addr`; IPv6 as its `/64`
  network) with the session.
- Every call of the session from another address ends it: `401 session_required` and
  `web_session_ended` with the reason `address_changed`.
- `POST /v1/web/admin/session/challenge` gives a one-time `challenge` (60 seconds, at most four
  open per session), the thumbprint `key` of the public key by which the page finds its key, and
  `proof_in`: the seconds before the session needs a signature (0: now). With `action` and `digest`
  the challenge confirms an action instead (a request to the server, the application of a draft).
- `POST /v1/web/admin/session/proof` takes the challenge and its `signature`: ECDSA with SHA-256
  over `aldap console proof\n` and the challenge, `r` and `s` of 32 bytes each in base64url. The
  answer is the new `session` identifier and `proof_in` (half of `session_proof`); the CSRF token
  does not change. The previous identifier stays in force until the new one is first used (an
  answer lost on the way), then works for 30 seconds and never extends the session; its use after
  that ends the session (`old_cookie`). A proof with the previous identifier is `409 old_cookie`; a
  used, expired or unknown challenge is `403 challenge_invalid`. A wrong signature or a signature
  of another key ends the session (`proof_failed`).
- A session without a valid signature for `[web.admin] session_proof` (5 m; 1 m–15 m, set in the
  file only) ends at its next call (`proof_expired`, an event of level `low`).
- An action that needs the signature of the browser carries `challenge` and `signature` over
  `aldap console action\n`, the challenge, the name of the action and the digest, each on its own
  line. A missing signature, or one for another action or digest, refuses the action; a signature
  the key did not make ends the session.
- `GET /v1/web/admin/session` carries `proof_in`.

## Sign-in of an administrator

`POST /v1/web/admin/login` takes `kind`, `username`, `password`, `code` and `key` at once.
`GET /v1/web/admin/info` tells the sign-in page which kinds of account can sign in and what an
administrator from the directory signs in with (`password`: `console` in `vault` and `standalone`,
`directory` in `proxy`). The session (`GET /v1/web/admin/session`) carries the mode.

Every refusal — unknown name, wrong password, wrong or reused code, locked name or address, a kind
of account that cannot sign in — is the same `401 invalid_credentials` with the same text, and it
takes as long as a password check. `503 busy` means that too many sign-ins are being checked at
once; it counts against nobody.

### Emergency administrator

```toml
[web.admin]
emergency_user = "rescue"
emergency_password_hash_file = "/run/secrets/web_admin_password_hash"
emergency_totp_secret_file = "/run/secrets/web_admin_totp_secret"
```

- Works in both modes, without `[store]` and while every upstream is down. Its role is `admin`.
- The three keys are set together or not at all. The hash is an argon2id PHC string; the secret is
  base32 of at least 160 bits. 2FA cannot be turned off.
- `aldapctl admin init --dir DIR` creates both files (`0600`, never overwritten) and prints their
  names and the keys above. The password is asked twice without echo on a terminal, or read as one
  line from standard input; it has at least 12 characters.
- `aldapctl admin totp-show` prints the secret and its `otpauth` URI for an authenticator
  application. It works on the host of aldap over the IPC socket only (`GET /v1/admin/totp`
  answers `403 ipc_only` to every token), prints a warning first, and every call emits `api_call`.
- A code is accepted once. Changing the name, the hash or the secret ends the sessions of the
  emergency administrator at the next reload; a sign-in checked against the old values while
  the reload happens is refused.

### Administrators from the directory

```toml
[web.admin]
upstream = "ad"           # may be omitted with one upstream
admin_group = "CN=Insigno Admins,OU=Groups,DC=example,DC=org"
operator_group = "CN=Insigno Operators,OU=Groups,DC=example,DC=org"
viewer_group = "CN=Insigno Viewers,OU=Groups,DC=example,DC=org"
```

- Needs `[store]`: the members of the groups (nested ones included) are kept there, so the list
  survives a restart and an unreachable directory. The highest role of an account wins.
- A sign-in (`kind = "directory"`) is checked in this order: the account has a role; the directory
  has not disabled or expired it and it is not blocked here; an authenticator app is connected with
  an admin panel link; the password; the code. Without such an app the password is not looked at:
  membership in a group alone opens nothing.
- The password: in `proxy` mode one bind to the directory of `[web.admin]` (the password is used
  for this bind and kept nowhere); in `vault` and `standalone` mode the admin panel password, which an
  admin panel link sets (SPEC §32.2). The Insigno password of the account and the password of the
  directory do not open the admin panel there, and the sign-in needs no directory. An account without an
  admin panel password is refused like any other refusal (`web_login_fail` with reason
  `no_console_password`), after the same work as a wrong password.
- An account has one authenticator app: connected with an admin panel link (`origin` `link`), on the
  user page (`self`), with a link for connecting 2FA (`user_link`) or in the window of `self_enroll_until` (`window`). Only one connected with an
  admin panel link opens the admin panel. An admin panel link replaces an
  app connected on the user page, and the user page then asks for the code of the new one. The
  store kept two apart before: at the first unlock after the upgrade the app of the admin panel becomes
  the one app of the account (`totp_merged`), and the user page says so once.
- The name is taken as `user`, `user@realm`, `DOMAIN\user` or the DN. Failed sign-ins are counted
  for the account the name denotes, whatever its spelling.
- An unreachable directory (in `proxy` mode) or a locked store refuses the sign-in like any other
  refusal and is not counted against the account (`web_login_fail` with reason `unavailable`).
- The role and the access are read again on every call: an account that lost its role, was
  disabled or expired in the directory, or was blocked here loses its sessions with the next call;
  a changed role applies from the next call.

An admin panel link (SPEC §32.1):

1. An administrator with the `admin` role (the emergency one, the first time) creates a link:
   `POST /v1/web/admin/admins/{account}/link`. The code is in this answer only; a new link
   replaces the previous one. The lifetime is that of every link (`[vault] link_ttl`, or the value
   stored in the admin panel). The admin panel shows it as the address of its page `/connect` with the code
   after `#`. On the host of aldap, `aldapctl admin link` creates one over the IPC socket
   (`POST /v1/admins/{account}/link`) and `aldapctl admin link-revoke` revokes it; a token, also of
   scope `admin`, gets `403 ipc_only`, so no token creates a sign-in to the admin panel (docs/api.md).
2. `POST /v1/web/admin/link/check` with `username` and `link` checks the pair without using it up
   and answers the steps: `password` (the link sets the admin panel password: `vault` and
   `standalone`), `code` (an app connected with a link exists) and `min_length` of the admin panel
   password.
3. `vault` and `standalone`: `POST /v1/web/admin/link/password` with `password` (and `code` of the
   connected app when `code` was answered) sets the admin panel password. It differs from the Insigno
   password of the account and keeps its own history; the rules are those of the password policy
   with a least length of 16. A refused password is `400 policy` and keeps the link. With a
   connected app the link is used up here (`done: true`).
4. Otherwise `POST /v1/web/admin/link/app/start` answers with a new secret and its `otpauth` URI
   (in `vault` and `standalone` only after the admin panel password, `409 link_step` before). The
   secret waits in memory for 15 minutes; the link stays valid.
5. `POST /v1/web/admin/link/app/confirm` with a `code` of that secret connects the app and uses
   the link up. A wrong code is `403 invalid_code` and keeps the link. In `proxy` mode the new app
   replaces the one connected before.

When the link is used up, every web session of the account ends, in the admin panel and in the user
page. The calls need no session. Every wrong pair of name and link is the same
`403 invalid_link`, and every refusal counts as a failed sign-in of that name and address.

The admin panel sign-in of the signed-in account of the directory:

- `GET /v1/web/admin/account`: whether the admin panel asks for an admin panel password, when it was set, how
  the app was connected, the least length, and `sessions` («Own sessions» below). The emergency
  administrator gets the sessions only.
- `POST /v1/web/admin/account/password` with `current`, `code` and `password` changes the admin panel
  password (`vault` and `standalone`). A wrong current password or code is
  `403 invalid_credentials` and counts as a failed sign-in; a refused new password is
  `400 policy`. Every web session of the account ends, this one included. Event
  `console_password_set`.
- An admin panel password past its age (`[vault.policy] console_max_age`, SPEC §31.9) or one that must
  be changed still signs in, but the session has `"step": "set_password"` and `cause` (`expired`,
  `admin`: an administrator asked for a change, `breached`: found in the list of breached
  passwords) in the answer of the sign-in and of `GET session`: it makes only `GET session`, `GET account`, `POST account/password` and
  `POST logout`; any other call is `403 wrong_step`. The change of the password ends the session
  as above.
- An account that loses its role loses its admin panel password and its admin panel link at the next
  sync of the selection (`console_password_removed`); a role given again needs a new admin panel link.

#### Own sessions

A person sees and ends the own sessions of the same application, in the admin panel and on the user page
(SPEC §42.14):

- `sessions` in the answer of `GET /v1/web/admin/account` and `GET /v1/web/portal/account`: each
  signed-in session with `address` (of the last action), `browser` and `system` (codes of
  `X-Aldap-Client-Agent`), `created` and `seen`. The session of the call comes first with `current`;
  every other one has an `id`: 16 random bytes that open nothing and have nothing to do with its
  cookie. An unfinished sign-in is not listed. The list lives in the memory of the core.
- `POST /v1/web/admin/account/sessions/end` (any role, a fresh 2FA code) and
  `POST /v1/web/portal/sessions/end` (`current`, the password the person signs in to the page with, and
  `code` when 2FA is connected) take `session` with an `id` or `others: true`. `others` closes the
  unfinished sign-ins too. The answer is `204`.
- On the user page a wrong password or code is `403 invalid_credentials` and counts as a failed
  sign-in. When there is nothing to end, because the session has ended, the `id` is unknown or it
  belongs to somebody else, the answer is the same `204` and nothing is checked; so a form sent twice is
  no error.
- One event `web_session_ended` with the reason `ended_by_user` and `count` for each action. The next
  call with an ended session is `401 session_required`; the signature of its key does not bring it
  back.

The list of administrators (`GET /v1/web/admin/admins`, role admin; `GET /v1/admins` with the
scope `admin`, `aldapctl admins`) gives for each account the role, the access, the app and its
origin, when the admin panel password was set and the valid admin panel link. Only the role `admin`
resets the authenticator app of an account with a role (`DELETE /v1/users/{account}/totp` of an
API token included: `403`).

## Calls of the admin panel

All paths are under `/v1/web/admin/`. `{account}` is the account name, the UPN, `DOMAIN\user` or
the DN, percent-encoded. A sensitive action needs a 2FA check not older than `step_up_after`.

What the roles below `admin` see (SPEC §42.1): people and what concerns them, never the server. The
core composes their answers from a list of allowed fields for each call (`roleViews` in
`internal/webapi/rolefilter.go`); a field that is not on the list is left out, and a call without a
list is refused.

- `viewer` and `operator`: the accounts, their sign-ins, blocks and locks, the requests to confirm a
  sign-in, the age of passwords, the lock for inactivity, the names of the applications of a person
  and, in `standalone`, the entries of the own directory with the history of their changes.
- `GET overview` has the counts about people only.
- An account with a role in the admin panel has `"restricted": true` in place of `panel_role`; the state of
  its 2FA and of its passwords and its links are left out of the card, the list, the filters
  `no_password` and `no_totp`, the counts of the overview, `GET passwords/expiry` and the events
  (SPEC §43.11).
- The reason of a refused sign-in: `refused` stands for a reason the role does not see. For `viewer`
  these are all the reasons about the 2FA code and the confirmation of the sign-in, so that none of
  them tells who has no 2FA; for both roles also those about the 2FA and the passwords of an account
  with a role in the admin panel.
- The technical login of an application is in no event, sign-in or lock.
- The weak points of a person — 2FA not connected (`totp`, `no_totp`, the filter `no_totp`), a
  password found in the list of breached passwords or breaking the rules — are for `operator` and
  above; the selection of breached passwords (`GET passwords/expiry?breached=1`) is `403` for
  `viewer`. The filter `moved_no_password` is for `admin`.
- `GET events` and `GET sign-ins` give the events about people only (every type of event is marked
  as about people, about their weak points or about the server in `internal/events/subject.go`),
  with the values of their line in `detail` and without `data`. A type the role does not see is
  left out of `types`; when none is left, the answer is `403`.
- `alerts` of `GET session` and of the answers to a sign-in and to `POST step-up` are the alerts that
  hold now (SPEC §42.2). The role `admin` gets what each is about; the roles below it get `cause` and
  `since` only, one of each cause with the earliest time, and nothing of `log_seal`,
  `ended_access`, `breached_list`, `technical_login`, `proxy_address`, `account_records`,
  `directory_names`, `privacy_term` and `recipients_closed`: the log of actions with personal data, the
  list of deleted and blocked people, the check of passwords, the addresses of applications and proxies,
  the records of accounts, the names of the own directory, the data requests, the data breaches and the
  recipients of data are for `admin`.
- A refusal has `error`, `code` and the fields a form needs, no more.

What `admin` sees without the permission of the server (SPEC §33.3): every value of the key of
level 3 is left out of `overview`, `session`, `users/{account}`, `events`, `sign-ins`, `locks` and
`indicators`; an account or a sign of a trap reads as an ordinary refusal of the detector (`ids`);
the source of `GET dir/import` has `"hidden": true` in place of its address, bases and filters.

| Call | Role | Sensitive |
|---|---|---|
| `GET overview` | viewer | `experimental` is `true` for the role `admin` when the core runs on Windows (SPEC §42.10) |
| `GET users` (`q`, `filter`, `page`, `per_page`), `GET users/{account}` | viewer | |
| `GET users/{account}/log` (`page`) | admin | |
| `POST users/{account}/block`, `DELETE users/{account}/block` | operator | yes |
| `POST users/{account}/link`, `DELETE users/{account}/link` | operator | yes |
| `DELETE users/{account}/totp` | operator | yes |
| `DELETE users/{account}/password` | admin | yes |
| `POST users/{account}/totp-link`, `DELETE users/{account}/totp-link` | operator | yes |
| `DELETE users/{account}/app-passwords`, `DELETE users/{account}/app-passwords/{profile}` | operator | yes |
| `POST users/{account}/require-change` | operator | yes |
| `POST users/{account}/restore-access` | operator | yes |
| `GET held-names` | admin | |
| `POST held-names` | admin | yes |
| `GET locks` | viewer | |
| `POST locks` | operator | yes |
| `DELETE locks/{target}/{key}` | operator | |
| `GET guard`, `GET indicators` | admin | |
| `POST lockdown` | admin | yes |
| `POST baseline/learn` | admin | yes |
| `GET blocks` | viewer | |
| `GET events` (`after`, `limit`, `types`, `tail`) | viewer | |
| `GET sign-ins` (`account`, `address`, `app`, `result`, `since`, `until`, `limit`) | viewer | |
| `POST sign-ins/export` | admin | a 2FA code every time |
| `GET app-names` | viewer | |
| `GET apps`, `GET apps/{profile}`, `GET logins` | admin | |
| `POST apps/{profile}/test` | admin | |
| `PUT apps/{profile}/transition`, `DELETE apps/{profile}/transition` | admin | yes |
| `GET console/app-form`, `GET apps/{profile}/toml` | admin | |
| `POST apps`, `PUT apps/{profile}`, `DELETE apps/{profile}`, `POST apps/{profile}/password` | admin | yes |
| `PUT apps/{profile}/console` | admin | yes |
| `POST console/notice/close`, `POST console/notice/reset` | admin | |
| `POST apps/{profile}/sync` | operator | |
| `GET admins`, `GET admins/lost` | admin | |
| `POST admins/lost` | admin | yes |
| `POST admins/{account}/link`, `DELETE admins/{account}/link` | admin | yes |
| `POST reload`, `POST store/backup` | admin | yes |
| `POST store/unlock` | admin, permission of the server | |
| `GET apps/{profile}/record`, `POST apps/{profile}/record`, `POST apps/{profile}/replay` | admin, permission of the server | |
| `GET apps/{profile}/record/{index}`, `GET diagnostics` | admin, permission of the server | yes |
| `GET settings` | admin | |
| `PUT settings` | admin | yes |
| `GET sync/{profile}/held` | admin | |
| `POST sync/{profile}/held` | admin | yes |
| `GET privacy/notice`, `PUT privacy/notice`, `GET privacy/notice/current` (`lang`), `GET privacy/notice/file` (`lang`), `GET privacy/notice/unread` (`page`, `per_page`) | admin | |
| `POST privacy/notice/publish`, `POST privacy/notice/unread`, `POST privacy/acknowledgements` | admin | a 2FA code every time |
| `GET privacy/requests` (`state`), `GET privacy/requests/{id}`, `POST privacy/requests`, `POST privacy/requests/{id}/close` | admin | |
| `POST privacy/requests/{id}/copy`, `POST privacy/requests/{id}/copy/file` | admin | a 2FA code every time |
| `GET privacy/planned`, `POST privacy/planned/{id}/postpone` | admin | |
| `POST privacy/planned/held/confirm` | admin | a 2FA code every time |
| `GET privacy/breaches`, `POST privacy/breaches`, `GET privacy/breaches/{id}`, `PATCH privacy/breaches/{id}`, `POST privacy/breaches/{id}/close` | admin | |
| `POST privacy/register` | admin | a 2FA code every time |
| `GET privacy/recipients` | admin | |
| `GET privacy/compliance`, `POST privacy/compliance/backup` | admin | |
| `GET log-check`, `POST log-check` | admin | |
| `POST upstreams/check` | admin | |
| `GET breached` | admin | |
| `POST breached/update` | admin | |
| `GET passwords/expiry` | viewer | |
| `GET inactivity` | viewer | |

- The accounts come from the directory copies (`cache.mode = "replica"`), so the list and the card
  work without the directory. `filter` is `all`, `blocked`, `disabled` (the access state of the
  copy is not `ok`), `no_password` (profiles with Insigno passwords), `locked` (a temporary lock) or
  `no_totp` (an application of the account asks for a 2FA code and the account has not connected 2FA;
  `404` when no application asks for one).
  A page holds 50 accounts unless `per_page` (at most 200) says otherwise.
- The answer of `GET users` has `counts`: for every filter, how many accounts match the search
  text (`no_password` only with Insigno passwords, `no_totp` only where an application asks for a 2FA
  code). An account has `locked_until` while a temporary
  lock holds and, on the returned page and in the card, `password_set` — when its Insigno password was
  set. The card has `checked`: when the newest directory copy with the account was synced.
- `last_login` and `last_failure` of an account and the history of its card are read from the
  event buffer (`[events] buffer_size`): they reach as far back as the buffer does.
- `GET locks` and `DELETE locks/{target}/{key}` are the temporary locks of LDAP. The locks of the
  web sign-in are not listed and end by themselves. `DELETE` takes the `scope` and `profile` of
  `DELETE /v1/locks/{target}/{key}` (`docs/api.md`): without them it removes every lock of the
  key, with them one lock; another combination is `400` before the core is asked.
- `POST locks {"target": "ip"|"account", "key", "duration", "reason"}` locks an address or an
  account by hand (`source = panel`): `duration` a positive duration up to `8760h`, `15m` without
  it; `reason` at most 512 bytes → `201` with the lock. An account with a role in the admin panel is
  locked by the role `admin` only, and a lock it set by hand has `"admin_only": true`: for an operator
  `DELETE` of it is `403 forbidden` (SPEC §43.11). `GET guard` gives the protection mode
  (`lockdown`, `source`), whether the detector of unusual activity is on (`anomaly`) and, while it
  learns, `learning_until`; `POST lockdown {"state": "on"|"off"}` → `204`. `GET indicators` lists
  the suspicious addresses and accounts with their score, reasons, first and last time and
  whether they are locked. `POST baseline/learn {"duration"}` learns the usual activity again for
  the whole process (default `24h`, at most `720h`) → `200` with `until`.
- `POST apps/{profile}/sync` asks the copy of the profile for a sync now → `204`; `409
  not_replica` without `cache.mode = "replica"`. The outcome is `replica_synced` or
  `replica_sync_failed`.
- `GET apps/{profile}` is the page of an application as `GET /v1/profiles/{name}` gives it, with
  the fields of `GET apps`; `GET logins` lists the technical logins as `GET /v1/apps/logins`.
- `POST apps/{profile}/test` runs a test search as `POST /v1/profiles/{name}/test` and records
  `admin_action` `app_test`; a targeted decoy entry is reported as `"***"`.
- `GET users` and `GET users/{account}` add `apps` (the applications of the account and how it is
  included) and `fields` (`[web.admin] user_fields`, read from the copies); the list has them for
  the accounts of the returned page only.
- `GET admins/lost` lists the accounts that lost their role and have traces of activity
  (docs/vault.md «Disabled accounts and lost access»), the latest first; before them, with
  `waiting`, those whose loss of the role is not confirmed: the role groups were not read in full.
  `POST admins/lost` with `{"keys": [...]}` confirms the loss → `{"confirmed": ["name"]}`; it
  records `admin_action` `role_loss_confirm` for each, `404 not_waiting` when none waits.
- `POST upstreams/check` checks every directory server at once with the service account (SPEC
  §32.4); a second check of the same upstream within 10 seconds does nothing → `204`.
- `GET breached` is the state of the lists of breached passwords as `GET /v1/breached` gives it
  (SPEC §31.8): a list is named by its position and host, never by its link; `GET overview`
  carries the same state as `breached`. `POST breached/update` downloads every list by link now,
  as `POST /v1/breached/update` → `202` with the state; `404 not_found` without a link; `403
  not_allowed` while `[web.admin] console_read_only = true`; it records `admin_action`
  `breached_update`. Both answer `409 not_vault` outside `server.mode = "vault"` or
  `"standalone"`. The links themselves are settings of the group `policy` (`GET settings`, `PUT
  settings`): a link is shown as `https://<host>/…`, and a line left in that form keeps the link in
  force at its position.
- `GET passwords/expiry` (`account`, `kind`, `within`) is the age of passwords as
  `GET /v1/passwords/expiry` gives it (SPEC §31.9): `on`, the counts `expiring` and `expired` of
  every account, and per password the account, `kind` (`main`, `console`, `app` with `profile`),
  `state` (`date`, `never`, `expired`) and `date`; never a password or a hash. `400` for a value
  of the query that is not valid, `409 not_vault` outside `server.mode = "vault"` or
  `"standalone"`, `503 store_locked` while the store is locked. While a limit is set, `GET
  overview` has `password_age` with the two counts. The list also holds the passwords that must
  be changed (`state` `must_change`, count `must_change`); `breached` counts the passwords found in
  the list of breached passwords, and `breached=1` lists only them, whatever their age, each with
  `"breached": true`. `GET overview` has `password_marks` with `must_change` and `breached`.
- `POST users/{account}/require-change` with `{"kind": "main"|"console"|"app", "profile": …}`
  asks for a new password before its next use, as `POST /v1/users/{account}/require-change`
  (SPEC §31.9): `204`; `400` for a kind and a profile that do not go together, `404` when the
  account has no such password, `403 forbidden` for the role operator on an account with a role
  in the admin panel. The card (`GET users/{account}`) marks each password: `password` and each entry
  of `app_passwords` have `breached` and `required` (`admin`, `breached` or `separator`), and
  `console_password` has the same marks for the admin panel password.
- `DELETE users/{account}/password` removes the Insigno password, as `DELETE
  /v1/users/{account}/password` (SPEC §35.7): `204`; `400` unless the user page takes the password of
  the directory, `403 forbidden` for an account with a role in the admin panel, `404` when the account
  has no Insigno password. The card has `password_removable` where it is possible. Event
  `password_removed`; every web session of the account ends.
- `GET inactivity` (`account`, `kind`, `state`, `profile`, `within`) is the lock for inactivity as
  `GET /v1/inactivity` gives it (SPEC §34.3); `409 not_vault` outside `server.mode = "vault"` or
  `"standalone"`. `GET overview` has `inactivity` with `soon` and `locked` while a rule is in
  force or something is locked. `filter` of `GET users` takes `inactive` (the account or, with
  `app`, its access to the application locked for inactivity); each row has `inactive_account`
  and `inactive_apps`, and the card has `inactivity` (the locks and the coming locks).
- `POST users/{account}/restore-access` with `{"profile": …}` (empty for the whole account) gives
  the access back, as `POST /v1/users/{account}/restore-access` (SPEC §34.4), with `source`
  `panel`: `204`; `404` when it is not locked, `403 forbidden` for the role operator on a whole
  account with a role in the admin panel. The settings of the group `policy` carry
  `inactive_lock_after_s`, `app_inactive_after_s` and `inactive_warning_s`; the admin panel values of
  an application of the file carry `inactive_after`, `inactive_warning` and `inactive_restore`.
- `GET held-names` lists the accounts with a name that belonged to another entry of the directory, and
  `POST held-names` decides about them, as `GET` and `POST /v1/held-names` do (SPEC §50.3), with
  `source` `panel`: `404 not_held` when nobody named waits any more. The list of users, the card and the
  list of administrators carry `held`: the account signs in nowhere until the decision.
- `GET events` returns records oldest first, with `seq > after`; `tail=true` returns the newest
  `limit` records.
- `GET sign-ins` answers a selection of sign-ins (SPEC §38.5) with the parameters of `GET /v1/events`
  (docs/api.md «Events and SSE»), `limit` 1–1000 (200 by default): `{"source": "history"|"buffer",
  "records": [...]}`, the newest records oldest first. A selection by a person is an entry `view`
  of the log of actions with personal data; `503 unavailable` when it cannot be written, as for
  every reading of the data of a person (docs/privacy.md). `POST sign-ins/export` takes the same selection in the
  body (`account`, `address`, `app`, `result`, `since`, `until`) with `code`, a fresh 2FA code: at
  most 10000 records, `Cache-Control: no-store`, `403 invalid_code` for a code that is not
  accepted (counted like a failed sign-in). Every person in the answer gets an entry `export` of
  the log; emits `admin_action` with `signin_export` and the account of the selection.
- The card (`GET users/{account}`) has `sign_ins`, the newest 20 sign-ins of the account oldest
  first, and `sign_ins_from` (`history` or `buffer`), where they were read.
- No answer carries a password hash or a 2FA secret. The code of a link is only in the answer of
  the call that creates it.
- Every change of state emits `admin_action` with the action, its target, the account and the
  role of the administrator and the address of the browser.

Refusals of these calls:

| Code | Status | Meaning |
|---|---|---|
| `not_found`, `not_held` | 404 | no such account, profile, lock, link or held snapshot |
| `no_store` | 409 | the action needs `[store]` |
| `not_vault` | 409 | the action needs Insigno passwords: `server.mode = "vault"` or `"standalone"` |
| `not_standalone` | 404 | the filter `moved_no_password` of `GET users` outside `server.mode = "standalone"` |
| `exists`, `ambiguous`, `held_changed`, `not_replica` | 409 | the state does not allow the action |
| `no_notice` | 404 | no version of the notice is published |
| `notice_changed`, `unchanged`, `notice_incomplete` | 409 | another version was published meanwhile; nothing changed since the version in force; the name, the registered address or the contact of the data controller is not set |
| `invalid_code` | 403 | the 2FA code of a publication or an export was not accepted |
| `not_allowed` | 403 | the configuration file does not let the admin panel make this change (SPEC §32.11); the message names the setting |
| `bad_request` | 400 | a value is missing or out of bounds |
| `store_locked`, `unavailable` | 503 | the store is locked or the directory does not answer |

### Settings

`GET settings` shows, for each value, what the configuration says, what is stored and what is in
force; `origins` names, by the key of the configuration, where each value in force comes from:
`console` for a value stored in a group the admin panel may change, else `file` or `environment`; a
key that is not in it has its default. `PUT settings` replaces the whole stored set: a value that is absent from the request goes
back to the configuration. Everything is checked before anything is written.

| Value | Request field | Mode |
|---|---|---|
| password policy (`min_length`, `max_length`, `require_upper`, `require_lower`, `require_digit`, `require_symbol`, `ascii_only`, `deny_username`, `deny_org_words`, `deny_words`, `history`) | `policy` | `vault` |
| lifetime of new links, seconds (5 minutes to 72 hours) | `link_ttl_s` | both, with `[store]` |
| end of the transition period of a profile | `PUT`/`DELETE apps/{profile}/transition` | `vault` |
| user page: password generator (`kind`, `words`, `length`), name of the organization (`org_name`), the line under it by language (`subtitle_uk`, `subtitle_en`), support contacts (`support_contacts`), address of the rules of use (`terms_url`), the password that opens the page (`password`: `aldap` or `directory`, absent outside `vault`; SPEC §35.7), its look (`style`, `color`, `background`; SPEC §40.3), what the texts call the password of the directory (`directory_password_name`, absent in `standalone`; SPEC §40.4), the hint under the user name (`username_hint` with the own text `username_hint_uk`, `username_hint_en`; SPEC §40.5), the offer to install it as an application (`install`; SPEC §41.5) | `page` | `vault`, `standalone`, `proxy` with a user page; in `proxy` without the generator |
| personal data: name of the data controller (`controller_name`), its registered address (`controller_address`), contact for questions about personal data (`contact`), the terms in days and `mass_guard` (`days`, keyed as in `[privacy]`) | `privacy` | `vault`, `standalone`, `proxy` with the personal data section |

- Stored values are kept in the store and survive a restart. The admin panel decides a key that neither
  the configuration file nor the environment gives; a key of the file only while its group is in
  `[web.admin] console_edit`; a key of the environment never; and nothing with `console_read_only`
  (SPEC §32.11). The groups are `portal` (organization name, subtitle, contacts,
  rules of use, the password of the page, its look, the name of the password of the directory, the
  hint under the user name and the offer to install the page), `policy`, `generator`, `link` and `privacy`.
  `editable` lists the groups with a key the admin panel decides, and `closed` the keys of these
  groups it does not, each with `file` or `environment`. A `PUT settings` that changes a value
  of a closed key answers `403 not_allowed` and names the setting; the stored values of the other
  closed keys are kept as they are.
- A change emits `settings_changed` with the names of the changed values (`vault.policy.<name>`,
  `vault.link.ttl`, `vault.generator.<name>`, `web.portal.org_name`, `web.portal.subtitle.uk`,
  `web.portal.subtitle.en`, `web.portal.support_contacts`, `web.portal.terms_url`,
  `web.portal.password`, `web.portal.style`, `web.portal.color`, `web.portal.background`,
  `web.portal.directory_password_name`, `web.portal.username_hint`,
  `web.portal.username_hint_text.uk`, `web.portal.username_hint_text.en`, `web.portal.install`) and the administrator; the values themselves are not in the event.
- The texts of the page are plain text: `org_name`, `subtitle_uk` and `subtitle_en` at most 128
  characters on one line,
  `support_contacts` at most 512 characters, line breaks allowed. An empty stored text hides the
  text of the configuration. `terms_url` is an `https://` address with a host and no user name, at
  most 2048 characters, without spaces; anything else answers `400`. An empty stored address removes
  the link of the configuration.
- `username_hint_uk` and `username_hint_en` go with `username_hint = "custom"` only, and then both are
  needed: one line, at most 128 characters; anything else answers `400`. Everybody sees the text
  before the sign-in, so its words are compared with the user names, UPNs and mail addresses of the
  directory copy. A match answers `409 confirm` with `names`, and nothing is stored; the same request
  with these names in `confirm_names` stores the text. The names are in no log and no event. Without a
  copy there is no check.
- `policy.warnings` names the values in force that are weaker than recommended (`min_length`
  below 15, `breached_check = "off"`, and `max_age` or `console_max_age` while that limit is on:
  NIST SP 800-63B-4 advises against regular changes).
- `policy.age` is the age of passwords in seconds (SPEC §31.9): the values of the configuration
  (`configured_max_s`, `configured_console_max_s`, `configured_warning_s`), those in force
  (`max_s`, `console_max_s`, `warning_s`) and the bounds (`min_max_s`–`max_max_s` for a limit, 0
  for none; `min_warning_s`–`max_warning_s`). The stored values are `max_age_s`,
  `console_max_age_s` and `expire_warning_s` of `policy`; a value out of bounds is `400` that
  names the key.

### Permissions of the admin panel

SPEC §32.11; docs/config.md `[web.admin]`. What the configuration file gives, the file decides; what
it does not give, the admin panel decides. Each key is looked at alone. In detail, the stronger first:

| Where the key is set | Who decides |
|---|---|
| `console_read_only = true` in the file | the file and the environment; the admin panel changes nothing |
| a variable `ALDAP_*` | the environment; the admin panel shows the value, at level 3 too |
| applied with the permission of the server (SPEC §33) | the admin panel, over the file too |
| the file, with the group in `console_edit` or `profile.<name>.console = "edit"` | the admin panel; the file while nothing is saved there |
| the file | the file |
| the admin panel only | the admin panel |
| nowhere | the default |

To close a key to the admin panel, write it in the file, an empty or a default value included.
Critical keys (the directory, TLS, the API and its tokens, the receivers of events, the applications of
the file) change only with a confirmation on the server («Draft of the admin panel» below); creating
applications needs `console_apps`. `GET session` has `console`: `apps` (`console_apps`),
`groups` (`console_edit`), `read_only` (`console_read_only`) and, while an administrator has not
closed it, `notice`.

- `notice.items` lists the values kept in the store that do not apply, each with its `kind`
  (`group`, `twice`: set by the file or the environment too, which decides; `unknown`: a key there is no more, or only the file sets; `transition`, `edit`, `app`, `app_name`, `app_listen`, `invalid`, `locked`: the store is locked, and nothing the admin panel holds applies until it opens, SPEC §33.6; `plaintext`: the values for the sinks of events and the notification channels alone, SPEC §42.9; `api_address`: an address of the API the core could not open at its start; `api_closed`: the API is not open on TCP, SPEC §33.6), the group or the
  application, `key` — the setting of the configuration file that lets it apply (with
  `read_only`, the setting to remove) — and `value`, what to add to the list `key` names.
  `POST console/notice/close {"fingerprint"}` closes the notice for this set only (`204`); a set
  that changed meanwhile answers `400 bad_request`, and a new value that does not apply opens the
  notice again. The values themselves are kept: they apply again once the permission is set.
- An item with `twice` is set in two places with two values, and `origin` (`file` or `environment`)
  decides; `keys` names the keys, and for the end of a transition period `file` and `stored` are both
  dates. `POST console/notice/reset {"fingerprint"}` removes the values of these items from the
  store (`204`, `admin_action` `notice_reset`); the old values stay in the log of values. Keys the admin
  panel decides over the file are in `twice` of `GET overview`.
- `GET apps` and `GET apps/{profile}` give each application `origin` (`file` or `console`) and
  `editable`; an application of the admin panel that does not apply has `not_applied`. The page has
  `console`: for an application of the file the values of the file (`file`), those set here
  (`stored`), `group_fixed` and `secret_in_file`; for an application of the admin panel the
  application itself (`app`) and the addresses it may take (`listen`).
- `POST apps` creates an application of the admin panel while `console_apps = true`: `name` (Latin
  lowercase letters, digits and hyphens, at most 32, not a name of the file), `title`, `listen`
  (one free address of `console_listen`; no other port is accepted), `base`, `group`, `filter`,
  `attrs` (1 to 64 attributes, never `*`), `second_factor` (with passwords of the directory the
  configuration file needs a client of the user page, SPEC §35.1; the application then gets
  `cache.mode = "replica"`) and
  `bind_dn` of its technical login. The values are checked together with the configuration file
  as `aldap check` does before anything is written; a refusal is `400` with `field` naming the
  value (`config` when the file and the values fail together), a taken name `409 exists`. The
  answer `201` has the technical password: 36 characters, given once; only its argon2id hash is
  kept, in the store. `GET console/app-form` gives the free addresses and whether a 2FA code may
  be asked for.
- `PUT apps/{profile}` changes an application of the admin panel (the name and the password stay),
  `POST apps/{profile}/password` reissues its password (the old one stops at once) and
  `DELETE apps/{profile}` deletes it with its password (`204`). A password set in the
  configuration file is never reissued: `400`. `GET apps/{profile}/toml` gives the application of
  the admin panel as a table of the configuration file (`name`, `toml`), without a password.
- `repeated_codes` of `GET apps/{profile}` (`refusals`, `people`, `last`) counts the sign-ins refused
  for a used 2FA code within 10 minutes after a successful one of the same person from the same
  address, as far back as the event buffer reaches; absent when there are none.
- `PUT apps/{profile}/console` sets `title`, `group` and `second_factor` over an application of
  the file while `profile.<name>.console = "edit"`; without it these keys are critical and change
  through the draft. A value saved there earlier applies for a key the file does not give, except
  the group. The request is the whole set, an absent value
  returns to the file and a value equal to that of the file is not kept. The group is refused
  (`400`, `field` `group`) when the filter of the file names several groups or one inside OR or
  NOT. For an application with `auth = "local"` (`passwords` in `console` of `GET
  apps/{profile}`) it also sets `password` (`main`, `per_profile`, `main_or_per_profile`),
  `app_password` (`generated`, `own`) and `app_password_max_age_s` (0 for no limit, SPEC §31.9);
  for any other application these values are `400` with `field` `password`.
- These calls never change the permissions of the admin panel, `[store]`, `[[upstream]]`, TLS, paths
  of files or ports outside `console_listen`. Other keys of the configuration are changed through
  the draft of the admin panel with the permission of the server («Draft of the admin panel» below); the
  keys of the start never are (SPEC §33.9).
- Every change emits `admin_action` (`app_create`, `app_update`, `app_delete`, `app_password`,
  `app_edit`, `notice_close`); the configuration is applied again at once.

### Permission of the server

SPEC §33.3, §33.4. Every call of the admin panel has a level, written in the code (`webapi.Routes`) and
in the column «Level» of `docs/parity.md`: 1 — a session (views and the daily actions of the roles);
2 — a fresh 2FA code (`step_up_after`) or the confirmation of a mass action; 3 — the permission of
the server for the session, role `admin`. A call of level 3 without it is `403 permit_required`.

- `POST requests {"kind": "session", "challenge", "signature"}` asks for the permission. The
  signature is over a challenge asked with `action` `request` and `digest` `session`; without it
  the answer is `403 action_unsigned`. A request of the session that waits for an answer is given
  again, no second one is made. The answer is `permit`: `state` (`none`, `pending`, `rejected`,
  `active`), `code` while the request waits or after it was rejected, `expires`, `until` and
  `store`.
- The code has 8 characters of `ABCDEFGHJKMNPQRSTUVWXYZ23456789` (no `I`, `L`, `O`, `0`, `1`),
  every character equally likely. A request without an answer disappears after 10 minutes; at
  most 3 wait per account and 20 in all (`429 too_many_requests`).
- The server administrator answers on the IPC socket only (`aldapctl request`, docs/aldapctl.md);
  no token opens these calls, `admin` included. Approval takes the full code only.
- `GET session` of the role `admin` carries `permit`. The permission lasts until `[web.admin]
  permit_max` (1 h; 1 m–1 h, set in the file only) or less (`--for`); it ends with the sign-out,
  the end of the session, a call from another address, a refused signature of the key, `revoke`
  and a restart of the core. A new request while the permission is in force replaces it once
  approved.
- Without `[store]` (`store` false) the permission opens the views and the actions that keep
  nothing; the admin panel says why.
- `GET config` (level 3) gives every key of the configuration, set or not (SPEC §33.10), with
  `pattern` (the key as docs/config.md names it, `profile.<name>.cache.ttl`; the key of its hint),
  `value` (JSON text) and `origin` (`file`, `environment`, `console`; absent for a default), and
  the findings of `aldap check` (`errors`, `warnings`). `empty: true` marks a key with no value in
  force: an empty text or list, a key of a table the file does not have, an empty array of tables
  or table of names (one key for the whole of it). A secret has `secret: true` and no value, and
  `empty: true` when it is not set; the names of the variables and the paths of the files that
  hold secrets are shown. Each view is `admin_action` `config_view`.
- `GET config/changes?key=<key>&before=<id>&limit=<n>` (level 3) gives the log of values (SPEC
  §42.3): `days` (the term, `privacy.change_values_days`; `0`: none are written), `entries`, the
  newest first — `id`, `time`, `key`, `from`, `to`, `secret`, `origin`, `by`, `ip` — and `more`.
  `key` takes a key or a section with the keys under it; `before` is the `id` of the last record of
  the page before. A secret has no value; equal `from` and `to` mean that a part that is not shown
  changed. Each view is `admin_action` `config_view` with the target `changes`. `404 no_store`
  without `[store]`.
- The page of an application (`GET apps/{profile}`) lists every key of the profile, set or not,
  each with `pattern` and `empty` as above. Without the permission a key of level 3 (secrets, the
  variables and files that hold them, other paths of files, the trap accounts) has its `key`,
  `pattern`, `level3` and `hidden: true` only, the same whether it is set or not: no value and no
  origin. A secret never has a value, with the permission too.
- The test of an application (`POST apps/{profile}/test`) without the permission does not tell a
  decoy entry from another (`honeytoken` absent): the trap raises the same alarm as in the work of
  the application, with `by` naming the administrator. With the permission the decoy entry is
  reported and the test raises no alarm; the test is `admin_action` `app_test` either way.
- Every creation, approval, rejection, revocation and end is `server_request` (docs/events.md).

### Service, recording and diagnostics

SPEC §33.3, §33.8. The admin panel does what `aldapctl reload`, `store backup-now`, `record`, `replay`
and `bundle` do; every call is `admin_action` (docs/events.md).

- `POST reload` reads the configuration file again → `204`. A file with errors changes nothing:
  `409 invalid_config`, with no detail of the file; `aldap check` on the server names the errors.
- `POST store/backup` writes a copy of the store into `[store.backup] dir` at once, as the
  scheduled copies, and removes the oldest past `keep` → `200` with `file` (the name of the copy,
  never a path), `taken` and `bytes`. `409 no_backup_dir` without `[store.backup] dir`; `409
  backup_recent` within a minute of the newest copy; `503 backup_failed` when the
  copy failed, with no path (the event `store_backup_failed` names the reason).
- `DELETE admins/{account}/link` cancels the admin panel link of an administrator that is not used
  yet → `204`; `404` without one.
- `POST store/unlock` asks for the second key half of the store once more → `200` with the state
  of the store (`GET /v1/store` of docs/api.md): a half that does not come leaves it `locked`, and
  the answer is still `200`. Every call is `admin_action` `store_unlock`.
- `GET apps/{profile}/record` gives `on` (the recording runs), `file` (`record.file` is set) and
  `files`: the files of the recording that exist, each with `index` (0 is the file being written,
  `i` the i-th older one), `bytes` and `modified`; never a path. `POST apps/{profile}/record
  {"state": "on"|"off"}` starts or stops it → `204`; `409 no_record_file` without `record.file`.
- `GET apps/{profile}/record/{index}` gives a file of the recording as it is (`application/x-ndjson`,
  an attachment), cut at the end of its last whole line. Only a regular file is read, never a link.
  Each person whose DN the file holds gets an `export` entry of the log of actions with personal
  data before the file is sent: the account of the directory copy of the profile with that DN,
  else the account named by the first part of a DN under the base of the users of the profile; a
  DN of a group or a DN no account has is not logged.
- `POST apps/{profile}/replay {"index"}` replays a file of the recording against its application:
  at most 500 searches, each a quiet test of the administrator. The answer has `total`, `same`
  (searches answered as recorded), `more` (the file holds more searches), `hidden` (differences
  past the first 50) and `diffs`: the line, the search, the result codes and numbers of entries
  recorded and now (or `refused` when the search could not run now), and at most five DNs missing and five extra, with their counts. The people of
  the DNs shown get a `view` entry of the log. `409 recording_invalid`: the file does not parse.
- `GET diagnostics` gives the diagnostic bundle of `aldapctl bundle` (`application/gzip`,
  `aldap-bundle.tgz`): the configuration without secrets, the last 10000 events with the secret
  fields masked, the versions, the health, the upstream servers, the profiles and the metrics,
  with `manifest.json` (`transport` `console`) naming the parts left out. Everybody the events are
  about gets an `export` entry of the log of actions with personal data before the bundle is sent:
  the account a record belongs to, the accounts it names (`account`, `target`, `user`, `by`,
  `other_account`, `unknown_account`, `accounts`), also by a hash (`events.hash_accounts`). A name
  that denotes several accounts logs each of them; a name of no account is logged under its keyed
  hash, except in `by`.

### Draft of the admin panel

SPEC §33.6, §33.9. Everything an administrator of the role `admin` types for the configuration is
kept by the core as the draft of that account, in the store (bucket `console_config`). One account
has one draft of at most 256 keys; the emergency administrator has one too. The draft does not
depend on the permission or the session: it survives the end of the permission, the sign-out, a
restart of the core and a rejected request.

- `GET guides` names the explanations of the admin panel the administrator closed, `POST
  guides/{name}/seen` closes one for this administrator only (SPEC §33.10; `approve_mode`). Role
  `admin`. The mark is kept beside the drafts and goes with the role in the admin panel.
- `GET config/key?key=<key>` (level 3) gives one key: `type`, `value` (JSON text; absent for a
  secret), `origin`, `secret`, `critical` and `restart`. A key of the start (`[store]`,
  `server.mode`, the IPC socket, `server.include`, the listener and TLS of the web, the link to
  the web containers, the emergency administrator, `console_read_only`, `permit_max`,
  `session_proof`) and a group of `console_edit` are `400`: the admin panel never sets the first and
  sets the second on «Settings». `GET config` names in `edit` the key the admin panel changes: the key
  itself, or the whole array of tables it belongs to.
- `PUT draft {"key", "value"}` puts a key into the draft; `value` is JSON text of at most 64 KiB
  of the type of the key. `{"key", "remove": true}` returns a value of the admin panel to the value of
  the file; `{"key", "drop": true}` takes the key out of the draft. Saving needs neither the permission
  of the server nor a fresh code (level 1), so «Save» after the permission ended keeps what was
  typed. A key of the start, a key unknown to the file or a table the file does not have is `400`
  with `field` `key`. A value that fails the checks is kept: the checks are those of `aldap
  check` over the configuration with the draft on top.
- `GET draft` without the permission gives `exists`, `changes`, `started`, `changed`, `digest` and
  `request` only. With it the answer adds `entries` (each key with the value typed, the value in force, its
  origin and the marks `secret`, `critical`, `restart`, `diverged`), `errors`, `stale` (the
  configuration changed since the draft started) and `critical`. A secret has neither value, and
  a secret inside a value, such as the token of a channel in an array of tables, shows as `***`;
  `***` typed for a secret is refused. The digest is made with a random salt the core keeps with
  the draft, so it tells nothing of the values.
- `diverged` marks a key whose value in force changed since it entered the draft; such a draft is
  not applied (`409 draft_diverged`) and nothing is overwritten. `POST draft/review` (level 3)
  takes the values in force as the new base of the draft once the administrator has seen them.
- `POST draft/apply {"digest", "challenge", "signature"}` (level 3, fresh 2FA code) applies the
  draft the page showed. The signature of the key of the browser is over a challenge asked with
  `action` `apply` and the digest of the draft; without it the answer is `403 action_unsigned`.
  The core refuses a draft that changed since the page (`409 draft_changed`), with keys that
  diverged, with findings of the checks (`409 draft_invalid`), with a critical change (`409
  change_required`: such a draft is applied by a request of the kind `change`, below) and with
  `console_read_only = true` (`403 not_allowed`). The values go to the store, the configuration is applied again and the draft is
  removed; when the reload fails the previous values and the draft are put back. The answer names
  the keys and, in `restart`, those that apply after a restart of the core. A value equal to the
  value of the file is not kept.
- `POST requests {"kind": "change", "digest", "challenge", "signature"}` (level 1, role `admin`)
  asks to apply the own draft on the server (SPEC §33.5); any draft that applies but for its
  critical changes can be asked for, and a draft with a critical change applies only so. The
  signature is over a challenge asked with `action` `change` and the digest of the draft; without
  it the answer is `403 action_unsigned`. No permission of the server is needed. The core keeps
  the exact difference the draft makes (every key with the value in force and the value after);
  `aldapctl request show` shows it and `request approve` applies exactly it, once, with no other
  check of the admin panel. Saving, deleting or applying the draft, a new request of the session and
  a draft that no longer gives the same difference make the request `invalid`. Refusals: no draft
  (`404`), `409 draft_changed`, `draft_diverged`, `draft_invalid`, `no_store`, `403 not_allowed`
  with `console_read_only = true`, and the limits of the requests (`429 too_many_requests`). The
  answer and `request` of `GET draft` give `state` (`pending`, `approved`, `rejected`,
  `invalid`), `code` and `expires`; an answer stays visible for 10 minutes.
- `DELETE draft` removes the own draft (level 2: a fresh 2FA code). `POST config/reset {"key"}`
  (level 3, fresh 2FA code) is «Return to the value of the file»: it removes the value of the admin panel
  and applies the configuration again. For a critical key it is `409 change_required`: a draft with
  `remove` carries the return, and the server confirms it.
- Values of the admin panel apply over the file in the order: the file, the values of this draft,
  the values of «Settings» and of the applications. With `console_read_only = true` none of them
  applies and none is removed. A value of a key that the environment gives, or of a named table that
  the file no longer has, does not apply.
- Applying and returning a value emit `config_changed` with the names of the keys
  (docs/events.md) and write the values before and after into the log of values
  (`GET config/changes`); deleting and reviewing the draft emit `admin_action` `draft_delete` and
  `draft_review`. The server administrator sees
  and removes the drafts of every account and the values of the admin panel with `aldapctl draft` and
  `aldapctl console` (docs/aldapctl.md).
- Without `[store]` every call of the draft answers `409 no_store`; the permission still opens
  the view of the configuration.

### Privacy notice

SPEC §27.1, §27.2; docs/api.md «Privacy». The calls exist in `server.mode = "vault"`,
`"standalone"`, and `"proxy"` with a profile that checks a 2FA code before the password of the
directory (SPEC §27.1; `404 not_found` otherwise); `GET session` of the admin panel has
`"privacy": true` there.

- `GET privacy/notice` answers the state of the notice as `GET /v1/privacy/notice` of the core.
  `PUT privacy/notice` saves the draft (`intro`, `where`, `abroad`, each with `uk` and `en`); a
  draft changes nothing people see until it is published.
- With `[web.admin] console_read_only = true` the state has `fixed`: the texts are
  only shown, `PUT privacy/notice` answers `403 not_allowed`, and the next version gets the
  default texts, so publishing still works; `saved` holds the texts kept earlier, which do not
  apply.
- `POST privacy/notice/publish` with `{"version": <next>, "code": "<2FA code>"}` publishes the
  next version (`201`). The number protects against a second click: once a version is
  published, the same request is `409 notice_changed`. `409 notice_incomplete` while a setting of
  `missing` is not set.
- `GET privacy/notice/current` answers the version in force (`version`, `published`, `doc`) for the
  page to print, `GET privacy/notice/file` the same version as an HTML file; `404 no_notice` before
  the first version.
- `GET privacy/notice/unread` lists the people who can sign in to the user page and have not read the
  version in force: `items` (`account`, `name`), `total`, `page`, `per_page`, `version`, `outside`
  (people with access who cannot sign in there and need the printed version) and `url` (the address
  of the user page to send). `POST privacy/notice/unread` with `"code"` answers the whole list as CSV.
- `POST privacy/acknowledgements` with `{"version": N}` or `{"account": "NAME"}` and `"code"`
  answers the records as CSV (`Content-Disposition: attachment`, `Cache-Control: no-store`).
- A saved draft and an export emit `admin_action` with the action `notice_draft`,
  `acks_export` or `unread_export`; a publication emits `notice_published` with the version and the administrator.

### Data requests and the log

SPEC §27.4, §27.6; docs/api.md «Privacy». The requests exist where the notice does; the log exists
with any `[store]`, `proxy` included, where it holds the views of the card only.

- `GET users/{account}/log?page=N` answers a page of five entries of the log of the person, the
  newest first, with `total` (`404 not_found` for an unknown account, `503 store_locked` while the
  store is locked). The card of a user (`GET users/{account}`) and of a user of the own directory
  write a view of the administrator; a second view by the same administrator within ten minutes
  is not written again.
- `GET privacy/requests?state=open|closed` answers the requests of the state, without their texts
  (`note`, `comment`, `answer`), and the count of both; `GET privacy/requests/{id}` one request with
  them, which is a `view` entry of the log.
- `POST privacy/requests` with `account`, `type`, `note`, `received` and `comment` registers a
  written request (`201`); `404 not_found` for a name no copy or directory holds,
  `409 request_open` while a request of the type of the person waits for an answer.
- `POST privacy/requests/{id}/close` with `outcome` (`done` or `refused`) and `answer` closes the
  request; `409 request_closed` when it is closed already, `400 bad_request` without the answer a
  request from the user page needs. A request for a copy is only refused here until the copy
  exists.
- `POST privacy/requests/{id}/copy` with `lang` (`en` or `uk`) and `code` forms the copy of data
  of an open request for a copy and closes the request as `done` (docs/api.md «Privacy»): the
  answer is the request with `copy`, `copy_until` and `copy_lang`. `403 invalid_code` for a code
  that is not accepted, `409 request_closed` for a closed request.
- `POST privacy/requests/{id}/copy/file` with `code` answers the copy of a written request as a
  file (`Content-Disposition: attachment`, `Content-Security-Policy: sandbox`,
  `Cache-Control: no-store`); it can be downloaded again until the term ends, and every download
  is written to the log. `404 no_copy` when there is no copy to download, a copy of a request
  from the user page included.
- A registration and a closing emit `admin_action` with the action `request_register` or
  `request_close` and the id of the request, next to `data_request_created` or
  `data_request_closed`. Forming a copy emits `admin_action` with `copy_form` next to
  `data_copy_prepared`; a download, `copy_download` next to `data_copy_downloaded`.
- `GET privacy/planned` answers the planned deletion as `GET /v1/privacy/planned` of the core
  (docs/api.md «Privacy»).
- `POST privacy/planned/{id}/postpone` with `days` and `reason` puts off the next step of an
  account; `400 bad_request` for the days or the reason, `404 not_found` when the account has no
  step. Emits `admin_action` with `deletion_postpone` and the account key next to
  `deletion_postponed`.
- `POST privacy/planned/held/confirm` with `token` and `code` runs the held pass: `403
  invalid_code` for a code that is not accepted (counted like a failed sign-in), `409
  held_changed` when the list changed or was run, `503 copies_stale` while the copies of the
  directory are not current. Emits `admin_action` with `deletion_confirm`.
- `GET privacy/breaches`, `GET privacy/breaches/{id}` and `POST privacy/breaches` answer and
  record data breaches as `/v1/privacy/breaches` of the core (docs/api.md «Privacy»). `PATCH
  privacy/breaches/{id}` changes the fields given and refuses `summary` (`400 bad_request`): a
  breach is closed with `POST privacy/breaches/{id}/close` and its `summary`; `409
  breach_closed` for a closed breach. The actions emit `admin_action` with `breach_create`,
  `breach_update` or `breach_close` and the id of the breach, next to the events of the core.
- `POST privacy/register` with `lang` (`en` or `uk`) and `code` answers the register of
  processing as `text/markdown` (attachment `register-<lang>.md`, `Cache-Control: no-store`):
  `400 bad_request` for another language, `403 invalid_code` for a code that is not accepted
  (counted like a failed sign-in). Emits `admin_action` with `register_export` and the language.
- `GET privacy/recipients` answers the recipients of data of people as `GET /v1/privacy/recipients`.
- `GET privacy/compliance` answers the compliance page as `GET /v1/privacy/compliance`; `POST
  privacy/compliance/backup` marks the backup and emits `admin_action` with `backup_mark`.
- `GET log-check` and `POST log-check` answer as `GET /v1/privacy/log/seals` and `POST
  /v1/privacy/log/verify` (docs/api.md «Privacy»), with any `[store]` or with `[events.file]`,
  `proxy` included. The check emits `admin_action` with `log_verify`. The alert `log_seal` of `GET session` is for the role
  `admin` only.

### Own directory

In `server.mode = "standalone"` the admin panel manages the own directory (`SPEC.md` §25.8). In `proxy`
and `vault` these calls do not exist: every one answers `404 not_found`, whatever the session.
`{id}` is an entryUUID.

| Call | Role | Check |
|---|---|---|
| `GET dir/info`, `GET dir/ous`, `GET dir/entries` (`parent`, `show`, `page`, `per_page`), `GET dir/users/{id}`, `GET dir/groups` (`q`, `name`, `show`, `page`, `per_page`), `GET dir/groups/{id}` (`page`), `GET dir/fields` (`kind`), `GET dir/fields/{name}` | viewer | |
| `GET dir/import` | admin | |
| `GET dir/users/{id}/changes` (`before`, `limit`) | admin | |
| `POST dir/users`, `PATCH dir/users/{id}`, `POST dir/users/{id}/groups`, `POST dir/groups/{id}/members` | operator | sensitive |
| `POST dir/bulk/check` | operator; admin for `delete` | |
| `POST dir/bulk` | operator; admin for `delete` | confirmation |
| `POST dir/ous`, `PATCH dir/ous/{id}`, `POST dir/users/{id}/restore`, `POST dir/groups`, `PATCH dir/groups/{id}`, `POST dir/groups/{id}/restore`, `POST dir/fields`, `PATCH dir/fields/{name}`, `POST dir/fields/{name}/restore` | admin | sensitive |
| `POST dir/ous/{id}/delete`, `POST dir/users/{id}/delete`, `POST dir/groups/{id}/delete`, `POST dir/fields/{name}/delete` | admin | confirmation |
| `POST dir/import/check` (`format`, `unit`, `update`, `name`), `GET dir/import/check/{id}` | admin | |
| `POST dir/import` | admin | confirmation |
| `PUT dir/import/capture` (`until`), `DELETE dir/import/capture` | admin | sensitive |

- A call marked «confirmation» needs a 2FA check not older than the confirmation window: five
  minutes, or `step_up_after` when it is shorter. Past the window the body carries `code`; without
  it the answer is `403 code_required`. A wrong code is `403 invalid_code` and counts as a failed
  sign-in, like a wrong code of `POST step-up`; a right one starts the window again. While the
  window holds, `GET session` has `confirm_until`, the time it ends.
- `GET dir/entries` lists the users of a unit, then its groups, one page at a time. `show` is
  `all`, `users`, `groups` or `marked` (marked for deletion); `counts` has the number of each.
- `GET dir/users/{id}` adds to the user the groups that hold it through other groups (`nested`),
  the number of `directory.posix.primary_group` (`primary_gid`) and, unless the user is marked for
  deletion, the state of the account as `GET users/{account}` gives it (`account`).
- `GET dir/users/{id}` names the direct groups in `group_info` with their descriptions.
- `GET dir/users/{id}/changes?before=<id>&limit=<n>` gives the data of the user before and after its
  changes, as `GET /v1/dir/users/{id}/changes` ([api.md](api.md)). It needs no permission of the
  server: the values are not of level 3. Each view is an entry of the log of actions with personal
  data (`view`, `change_values`), written before the answer.
- `GET dir/groups` lists the groups of the whole directory whose name or description holds `q`
  (`name` is one exact name), sorted by name; `show` is `all` or `marked`, and `counts` has the
  number of each. `GET dir/groups/{id}` adds the groups it is a direct member of (`member_of`), one
  page of its direct members, their numbers by kind (`users`, `groups`) and the number of users it
  holds through member groups (`nested_users`).
- `POST dir/groups/{id}/members` adds `add`, the account of a user, the name of a group or the DN
  of either, or removes `remove`, an entryUUID. A name nobody has is `400 unknown`; a name of a
  user and of a group both is `400 ambiguous`; a member already in is `409 exists`; a group put
  inside itself is `409 cycle`.
- `PATCH dir/fields/{name}` with a new type of a field that has values answers `409 confirm` with
  `count`, the number of entries with a value; the same call with `confirm` equal to that number
  changes the type. A value that does not fit, a «required» field some entries lack and a «unique»
  field some entries share are `409 conflict` with `field` and `count`, the number of entries in
  the way. `POST dir/fields/{name}/delete` takes `confirm` the same way when the field has values,
  and `POST dir/fields/{name}/restore` is `409 conflict` when «required» or «unique» no longer
  holds.
- A mass action (`disable` or `delete`, at most 200 users) is always confirmed:
  `POST dir/bulk/check` answers the users it would change, those already in that state and
  `confirm`; `POST dir/bulk` with that `confirm` runs it. When the list changed in between, nothing
  runs and `409 confirm` carries the new list in `check`.
- The Import page (`SPEC.md` §26.1, §26.2): `GET dir/import` gives the server of `[migration]`
  (`source`, without the password of the reader) and `max_bytes`. `POST dir/import/check` takes the
  file as `application/octet-stream` (no body with `format=ldap`), checks it as `POST
  /v1/dir/import` does and keeps the file and the check for the session, in place of its earlier
  one, until the confirmation expires; the core keeps the checks of four sessions at once
  (`503 busy`). The answer `id` names the check in `GET dir/import/check/{id}`, which returns it
  again, and in `POST dir/import` with `confirm`, which imports it. Another session does not see
  the check (`409 expired`). A check that changes nothing has no `confirm` and is not imported.
  When the directory changed since the check, nothing changes and `409 changed` carries the new
  check in `import`. Each list of the report holds at most 500 items, the unsafe passwords at most
  500 accounts in all, and `added` of a group at most 100 names (`added_more` counts the others);
  `omitted` counts what each leaves out.
- The passwords of moved users (`SPEC.md` §26.3): `GET dir/import` counts the users moved from
  another directory (`passwords`: `moved`, `own`, `without`, `must_change`); `source` has
  `capture_until`, the end of keeping passwords at sign-in in force, and `capture_stored` when it
  was set in the admin panel. `PUT dir/import/capture` keeps `until` in the store, in place of
  `capture_until` of `[migration]`; a past one ends the keeping at once. `DELETE dir/import/capture`
  returns to `capture_until`. An end later than the one in force is `409 change_required` (SPEC
  §42.8): the draft carries it as `migration.capture_until`, and once confirmed it replaces the end
  kept in the store. Without a server in `[migration]` both answer `409 no_source`. Both
  answer what `GET dir/import` does. `GET users` with `filter=moved_no_password` lists the moved
  users without a password; `counts` has that filter in `standalone` only. `GET users/{account}`
  adds `password` (`via`, `imported`, `must_change`) for an Insigno password, `moved`, and for a moved
  user without a password while the keeping runs, `capture_until`. `GET settings` adds `nt_hash`:
  whether `[vault.nt_hash]` is on, its group and the number of accounts with an NT hash.
- Below the role `admin`, a change of the groups of `[web.admin]`, of the groups nested in them or of
  an entry with a role in the admin panel, and a change of the date of birth, is `403 role_protected`
  with the event `admin_denied` (SPEC §21.1, §25.3).
- A refused value is named in `field` (`uid`, `mail`, `ou`, `parent`, `member` and others).
  `409 in_use` refuses to rename, move or delete a unit that is, or holds, the search base of a
  profile; `profiles` lists the names of these profiles.
- Every change emits `admin_action` (`dir_create`, `dir_update`, `dir_delete`, `dir_restore`,
  `dir_bulk`) next to `dir_changed`; an import emits `admin_action` `dir_import` next to
  `dir_import`; the last day of keeping passwords emits `admin_action` `dir_capture_set` or
  `dir_capture_reset`.

| Code | Status | Meaning |
|---|---|---|
| `invalid` | 400 | a value is refused; `field` names it |
| `low_number` | 400 | a `uidNumber` or `gidNumber` below `uid_min` or `gid_min`: only the role `admin` sets it |
| `unknown`, `ambiguous` | 400 | no user or group has the name of a member, or a user and a group both have it |
| `exists`, `changed`, `conflict`, `cycle`, `deleted`, `not_deleted`, `not_empty`, `in_use`, `confirm`, `expired`, `no_source` | 409 | the state does not allow the change |
| `empty`, `format` | 400 | the file is empty, or it does not parse; `line` is its line |
| `too_large` | 413 | the file is larger than `max_bytes` |
| `too_many` | 422 | the import would make more than 10,000 units, or 10,000 groups of the column `groups` |
| `source_unavailable` | 502 | the server of `[migration]` did not answer, refused the reader or returned too much |
| `busy` | 503 | the core keeps as many checks as it can: try again in a few minutes |
| `code_required`, `invalid_code` | 403 | a 2FA code is needed, or it was not accepted |

## User page

SPEC §18.2, §18.5, §18.6, §19.4, §22, §35.5. The page exists in `server.mode = "vault"`,
`"standalone"`, and `"proxy"` with a profile that has a `second_factor` besides the password of the
directory; its calls are under `/v1/web/portal/` and need the token of a `[[web.client]]` with `role = "portal"`.

```toml
[web.portal]
session_idle = "10m"
session_max = "1h"
org_name = "Example Org"
support_contacts = "Help desk: room 12"

[vault.generator]
kind = "words"            # words or chars: the kind offered first
words = 4                 # 3-8
length = 20               # 8-128
```

The users of the page are the accounts of the copies of the profiles with `auth = "local"` and of
those with the password of the directory and a second factor (`auth = "upstream"` with
`second_factor`, also in `proxy`). A
name of the sign-in form is the account name, `DOMAIN\name` or the UPN.

| Call | Session | Purpose |
|---|---|---|
| `GET info` | none | texts, password policy in force, generator, whether a transition period runs, `standalone`, `own_passwords` (whether people have Insigno passwords here; in `proxy` `false`, without the policy and the generator), `directory_code` (people sign in with the password of the directory and a code: the form asks for the name, the password and the code at once), `self_enroll` (the window of `self_enroll_until` is open) and `subtitle` (`[web.portal] subtitle` by language) |
| `POST login` | none | first step: name and password, and `code` where the form asks for it at once (`directory_code`) |
| `POST login/code` | step `totp` | second step: the 2FA code |
| `POST login/totp/start`, `POST login/totp/confirm` | step `connect_app` | a new 2FA secret, once, and its first code: `204`, and every session of the account on the page ends (SPEC §35.4); only from the address of the sign-in (`409 address_changed`) |
| `GET session`, `POST logout` | any step | the session of the caller |
| `POST link/check` | none | checks the name and the code of a link, without using it up; `code`: the account has a role in the admin panel and an app connected with a link, so `link/password` asks for its code |
| `POST link/password` | none | sets the Insigno password with a link (and a `code` when `link/check` answered `code`; `403 invalid_code` for a wrong one) |
| `POST totp-link/check` | none | checks the name and the code of a link for connecting 2FA (SPEC §35.4), without using it up; `notice` as in `link/check` |
| `POST totp-link/start` | none | the password of the directory, one bind: answers with the account, the 2FA secret and its `otpauth` URI, once |
| `POST totp-link/confirm` | none | the first code of that secret connects 2FA and uses the link up: `204` |
| `POST password/set` | step `set_password` | the first Insigno password in the transition period (with `current`, the password of the directory), or the new password of an account whose password must be changed; only from the address of the sign-in (`409 address_changed`) |
| `GET account` | signed in | access state, password, 2FA and its origin (`totp_origin`), `console` (a role in the admin panel), `merged` (show once that the app of the admin panel became the one app); while a limit of the age is set, `password_expires` and `password_age` (`ok`, `expiring`, `expired`) of the Insigno password and `password_expires` and `age` of each password of an application (SPEC §31.9); with `personal_data` of the session also `privacy`: the requests of the person, whether an answer waits to be opened, the changes of the data in the last `change_days` days (day and kind) |
| `POST password/change` | signed in | current password, 2FA code when connected, new password |
| `POST totp/start`, `POST totp/confirm` | signed in | connects 2FA; `403` for an account with a role in the admin panel, whose app is connected with an admin panel link only |
| `POST totp/merged` | signed in | closes the notice of `merged` |
| `POST keys`, `POST keys/remove` | signed in | adds or removes an own SSH key (`standalone`) |
| `POST session/challenge` | signed in | a one-time `challenge` for the actions the browser signs, the thumbprint `key` of its key and `expires`; `409 no_session_key`, `409 address_changed` («Session of the user page») |
| `GET approvals`, `POST approvals/answer`, `POST approvals/window`, `POST approvals/not-me` | signed in with a 2FA code | the own sign-ins to applications that wait for a confirmation, and the answer to one, signed by the browser («Requests to confirm a sign-in») |
| `POST systems/code`, `POST systems/disconnect` | signed in | makes the code that connects a trusted system, with a 2FA code and the signature of the browser; ends a connection («Connected systems») |
| `POST app-passwords/generate`, `POST app-passwords/set`, `POST app-passwords/revoke` | signed in | makes, keeps or revokes the password of an application of the person (`vault`, `standalone`); the first two need the signature of the browser |
| `POST sessions/end` | signed in | ends another session of the person, or all the others («Own sessions») |
| `POST restore-access` | signed in | gives the access of the person to an application locked for inactivity back with a 2FA code, body `{"profile", "code"}` (SPEC §34.4): `204`; `403 restore_by_admin` (the application is given back by IT, or 2FA was connected after the access was taken away; `restore` of the lock is then `admin`), `403 no_totp` (2FA is not connected), `403 invalid_code` (counted like a wrong code), `404` when it is not locked. `GET account` has `inactivity` with each lock and coming lock |
| `POST details` | signed in | changes the fields the person changes (`standalone`) |
| `GET notice` | step `notice` or signed in | the notice in force (`?lang=uk|en`); `404 no_notice` before the first version |
| `POST notice` | step `notice` | records that the person read the version (`{"version": N}`) and opens the next step |
| `POST link/notice/text` | none | the notice in force with the name and the code of a link (`purpose` as below, `lang`); a wrong pair is `403 invalid_link` like at the first step of the link |
| `POST link/notice` | none | the same with the name and the code of a link; `purpose` `totp` for a link for connecting 2FA, `password` or none for a password link |
| `POST requests` | signed in | sends a data request (`type`, `comment`, `lang`); `409 request_open` while a request of the type waits for an answer |
| `GET requests/{id}` | signed in | one request of the person; opening an answer marks it as seen. A request of another person is `404 not_found` |
| `POST requests/{id}/copy` | signed in | downloads the copy of data of the request once: current `password` (in `proxy` the password of the directory: one bind after the code, `503 directory_unavailable` when the directory does not answer, and the copy stays) and the 2FA `code` when connected; `403 invalid_credentials` for a wrong one (counted as a failed sign-in), `404 no_copy` when there is no copy to download |

### Session of the user page

SPEC §36.6. The core does all of it; the web container passes the cookie and the signature on.

- `GET session` extends the session and answers with `new_session`: the web container gives it to
  the browser in place of the old cookie, the CSRF token stays. It is the only call that extends a
  session; the web container makes it once for a page, all other calls of the page use the cookie the
  browser came with.
- The old identifier works until the new one is first used, then for 30 seconds more. In that time it
  extends nothing and gets no `new_session`. Its use after that ends the session: `401
  session_required` and `web_session_ended` with `old_cookie`. New identifiers that were given out and
  not used yet are at most four; when a page asked for more of them at once, the answer has no
  `new_session` and the old identifier stays good.
- `login` takes `key`, the public half of a key of the browser in the form of the admin panel («Key of the
  browser»); it is optional. A malformed one is `400 no_session_key` and is not counted as a failure.
  The core keeps it with the address of the sign-in (IPv6: its `/64` network); `login/code` keeps both.
- `POST session/challenge` (body `{}`) gives a one-time challenge for a page with such an action:
  10 minutes, at most 16 for a session. The browser signs `aldap page action\n`, the challenge, the
  name of the action and its object, each on its own line; `app-passwords/generate` and
  `app-passwords/set` are the action `app_password` with the profile as the object.
- The refusals of a signed action, all before the password and the code are looked at: `409
  no_session_key` (the session has no key), `409 address_changed` (another address than at the
  sign-in; the session goes on), `403 action_unsigned` (no signature), `403 challenge_invalid` (used,
  expired or of another session). A signature the key did not make ends the session: `401
  session_required` and `web_session_ended` with `proof_failed`.

### Trusted browsers

SPEC §39.2, for both apps; only the mode `learn` exists yet.

- `GET info` has `browser_days`, the days a browser without sign-ins is kept, while browsers of this
  app are recorded: the mode is `learn`, the section of personal data works and, in the admin panel, accounts
  of the directory sign in. The sign-in page keeps the key of the browser and, in the admin panel, tells
  about it. Absent, it creates a key for each sign-in.
- `trusted` of a session (`login`, `login/code`, `session`, `notice`) says that its key is the key of a
  recorded browser: `key`, the thumbprint by which the page finds it, and `until`. The page keeps the
  key until then and sends its public half at the next `login`.
- The core records the browser of a session once the password and a 2FA code were checked, when the
  sign-in had a `key` and, on the user page, the person had read a version of the notice that names the
  browsers. Everything else — no code, no key, over `max_per_account`, a failure of the store — gives a
  session without `trusted` and no other difference.

### Requests to confirm a sign-in

SPEC §36.1–§36.3, for the applications with `second_factor = "approve"` or `"totp_or_approve"`.

- `GET approvals`: `coded`, `requests` (`id`, `title` of the application, `client_ip`, `requested`,
  `expires`; oldest first) and `paused_until` while the sign-ins of the account are refused without a
  request. `404 not_found` when no application of the person asks for it. `GET account` has the number
  of requests as `approvals`.
- Only a session that passed a code of the 2FA in force sees and answers requests. Every other one,
  also a session from before a reset of the 2FA, gets `coded: false` and nothing else, and an answer is
  `403 session_without_code`.
- `POST approvals/answer`: `id`, `answer` (`approve`, `deny`, `not_me`), `challenge` and `signature`.
  The action is `approval`, its object is the answer, a colon and the id, so a signature is good for
  one answer to one request. The refusals of a signed action are in «Session of the user page».
  `409 approval_gone` for a request that does not wait: answered in another tab, expired, unknown or of
  another person, all alike.
- With `approve_mode = "ahead"` (SPEC §36.5) `GET approvals` has `windows`: the applications whose sign-in
  the person opens (`app`, `title`, `open_for_s`, and `open_until` while it is open), and `sign_ins`: the
  sign-ins to them of the last 24 hours (`id`, `title`, `client_ip`, `at`, `count`, `refused`), newest
  first. A session without a code in force gets only the titles. `asks` tells whether another application
  sends requests; `GET account` has the titles as `approvals_ahead`.
- `POST approvals/window`: `app`, `open` (`true` opens, `false` closes) and a signature of the action
  `approval-window` over `open:` or `close:` and the application. `404 not_found` for an application that
  does not take it, `409 approvals_paused` during a pause, `409 approval_gone` when there is nothing to
  close.
- `POST approvals/not-me`: the `id` of a listed sign-in and a signature of the action `approval` over
  `not_me:` and the id, as an answer to a request. `409 approval_gone` for one that is not listed.
- `elsewhere: true` marks a request, and an application of `windows`, whose `approve_by` does not name
  `portal`; `systems` are the trusted systems where the person can answer. `POST approvals/answer` is
  `409 approval_gone` and `POST approvals/window` with `open: true` is `404 not_found` for it.
- No call extends the session, so a page left open and asking for the list does not keep it.
- The admin panel has `GET approvals` (role `viewer`) and `POST approvals/{id}/cancel` (role `operator`,
  `admin_action` with `approval_cancel`). It has no call that approves.

### Connected systems

SPEC §36.7. `GET account` has `systems` when an application of the person asks for a confirmation: the
trusted systems that can name the person and those the person may connect. `name`, `decides` (an
application of the person takes the answer from it), `fields` (what it is told besides the request:
`login`, `name`, `mail`), `pairs` (the person connects it with a code) and `since` while it is connected.

- `POST systems/code`: `system`, `code` (2FA) and a signature of the action `system` over the name of the
  system. `200` with `code`, which connects the system once within 10 minutes, and `expires`. `404
  not_found` for a system that is not connected with a code, `403 invalid_code` (counted like a wrong
  code), `403 no_totp`.
- `POST systems/disconnect`: `system`. `204`, `404 not_found` when it is not connected. No code and no
  signature: it only takes access away.

Sign-in:

- `POST login` answers with a session and its `step`: empty (signed in), `totp` (the password was
  right and 2FA is connected: the session opens only `login/code`), `connect_app`, `notice` or
  `set_password` (below).
- The password of the directory and a code (SPEC §35.4, §35.5): an account without an Insigno password
  in a profile with `auth = "upstream"` and a `second_factor` signs in with both in one call.
  The code is checked first: without a good one the directory gets nothing, a good one costs one
  bind, and the code is used up only after the directory accepted the password. Refused passwords
  count with the refused binds for the lock before the directory locks the account. The session is
  signed in, with `directory_password`: only `session`, `logout`, `account`, `notice` and
  `totp/merged` exist for it, and with `personal_data` (in `proxy`) also `requests`; any other call
  is `404 not_found`. It ends when 2FA is reset or connected again, or an Insigno
  password is set. In `vault` an account with a role in the admin panel does not sign in this way
  (`web_login_fail` with reason `console_role`).
- With `[web.portal] password = "directory"` (SPEC §35.7, `vault`) every account without an Insigno
  password and without a role in the admin panel signs in this way, whatever its profiles. The session has
  `whole_page` and `personal_data`: every call exists for it but `totp/start` and `totp/confirm`
  (`404`). No transition period leads to the step `set_password`: `GET account` has
  `create_password` when an application of the account takes Insigno passwords, and `password/change`
  then creates the first one. `password/change`, `app-passwords/*` and `requests/{id}/copy` are
  confirmed with the password of the directory and a code: the code first, then one bind;
  `503 directory_unavailable` when the directory does not answer. A new password equal to that
  password is `400 policy` with the rule `directory_password`. A change of the setting applies to
  open sessions at the next call.
- A code typed with an Insigno password is checked in the same call: a wrong one is the same
  `401 invalid_credentials`, a right one needs no `login/code`.
- `connect_app`: while the window of `[web.portal] self_enroll_until` is open, such an account
  without 2FA and without a role in the admin panel signs in from the networks of `self_enroll_cidrs` with
  the password of the directory and no code. Its session opens only `login/totp/start` and
  `login/totp/confirm`. Both check the window, the address and the account again and end the session
  with `401 session_required` when it is closed. Events `totp_enrolled` (`origin` `window`) and
  `totp_self_enrolled`. Outside the window the password is not sent to the directory.
- An account with a role in the admin panel signs in only with a code of the app connected with an
  admin panel link. Without one, a right password is answered `403 totp_required` with no session
  (`web_login_fail` with reason `totp_required`, not counted as a failure); a wrong password is
  the usual `401`. In the transition period such an account gives the code before it sets its Insigno
  password.
- `notice` (SPEC §27.2): a version of the notice is published that the person has not read. It
  comes after the 2FA code and before a password that must be set; the session opens only
  `GET notice`, `POST notice` and `POST logout`. `POST notice` answers the session with the
  step that follows. When the notice cannot be read the sign-in is refused with
  `503 unavailable`, never let through without it. In the password link flow `link/check`
  answers `"notice"` (the version to read, `0` for none), and `link/password` is
  `409 notice_required` until `link/notice` has recorded it; `link/notice/text` answers its text.
- `POST login/code` ends the session of the first step and answers with a new one, so an
  identifier issued before the code never opens the account. A code works once. Sessions that
  wait for the code are bounded per account apart from the signed-in ones: starting sign-ins
  does not end a signed-in session.
- Every refused sign-in is the same `401 invalid_credentials` after the time of one password
  check: an unknown name, a wrong password, a disabled, expired or blocked account, an account
  without an Insigno password, a locked name or address, a locked store. The reason is in
  `web_login_fail` only.
- A wrong code counts like a wrong password; once the account is locked its sessions of the page
  end.

A link for connecting 2FA (`POST users/{account}/totp-link` of the admin panel, `aldapctl user totp-link`):

- `totp-link/check`, then `totp-link/start`, then `totp-link/confirm`; each carries the name and the
  code of the link. Every wrong pair is the same `403 invalid_link`, counts as a failed sign-in and
  against the link, and is the answer of a locked name or address and of a locked store too.
- `totp-link/start` asks the directory only after the pair was right. A refused password and an account
  locked by the limits of Insigno are the same `403 invalid_credentials`; a directory that does not
  answer is `503 directory_unavailable` and counts for nothing. `409 notice_required` until
  `link/notice` with `purpose` `totp` has recorded the notice.
- After `totp-link/confirm` every web session of the account ends.
- `totp-link/confirm`: `403 invalid_code` for a wrong code (counted), `409 link_step` when no password
  was checked or the secret waited too long: the page starts again from the password.

First Insigno password:

- With a link an administrator created (`POST users/{account}/link` of the admin panel, `aldapctl user
  link`): `link/check`, then `link/password`. Every wrong pair of name and code is the same
  `403 invalid_link`, counts as a failed sign-in and against the link. With `[web.portal]
  base_url` in the configuration the answer that creates a password link has `url` as well: that
  address, `/set-password`, `#` and the code. A browser does not send the part after `#` to a
  server; the address is a secret like the code. Without the key the answer has no `url`.
- In the transition period of one of its profiles an account without an Insigno password signs in
  with the password of the directory (one bind there; the password is kept nowhere). Its session
  has the step `set_password` and opens only `password/set`. Event `self_enrolled`. `password/set`
  takes that password once more in `current` (one more bind, behind the same limits;
  `403 invalid_credentials` for a wrong one, counted as a failed sign-in) and refuses a new password
  equal to it: `400 policy` with the rule `directory_password`. When the
  step is not open any more (the account got a password, the period ended) `password/set` ends
  the session with `401 session_required`.
- An account whose password must be changed (a password kept from the server of `[migration]` or
  an imported hash that breaks `[vault.policy]`, docs/standalone.md «Passwords at sign-in») gets a
  session with the step `set_password` and `"required": true` after the right password (and after
  `login/code` when 2FA is connected). `password/set` (without `current`) then sets the new password
  like a change:
  the policy and the history apply. Its applications keep working with the old password until
  then. A user moved from that server without an Insigno password signs in with the password of the
  server until `migration.capture_until`; the password is kept (event `password_captured`).
- An Insigno password past its age (`[vault.policy] max_age`, SPEC §31.9) signs in the same way: the
  session has the step `set_password` with `"required": true` and `"expired": true`. The
  applications no longer accept that password. A password that must be changed (an administrator
  asked for a change, or `breached_on_sign_in = "must_change"` found it in the list of breached
  passwords, or it ends with `@`, the separator of the 2FA code) does the same; `cause` says why:
  `expired`, `admin`, `breached` or `separator`.
- `GET account` has `password_breached` while the Insigno password is in the list of breached
  passwords (`breached_on_sign_in = "warn"`), and each password of an application has `breached`
  and `required` (`admin`, `breached` or `separator`): the application no longer accepts a required
  one.
- A password the policy refuses is `400 policy` with `rules`: the names of the broken rules
  (`min_length`, `max_length`, `require_upper`, `require_lower`, `require_digit`,
  `require_symbol`, `ascii_only`, `encoding`, `deny_username`, `org_words`, `separator`,
  `breached`, `history`). With `org_words`, `words` names the words of the organization found in
  the password (docs/vault.md «Words of the organization»). The link and the step stay open.
- The page checks those words while the password is typed: `GET info` has `words` of the
  organization; those of the person come with a right pair of `link/check`, with the session in the
  step `set_password` and with `GET account`.

Signed-in user:

- `password/change`: a wrong current password or 2FA code is `403 invalid_credentials` (one
  answer for both) and counts as a failed sign-in. The new password is looked at only when both
  are right, so its refusal tells nothing to someone without the code. The code is used up only
  for a new password that is accepted.
- `totp/start` answers with a new secret (text and `otpauth://` URI); it waits in memory for 15
  minutes. The URI names the entry «Insigno» and the account name. `totp/confirm` connects it with
  the current password and a code of the secret. An account with 2FA gets `409 exists`: a connected secret is replaced only after an administrator
  resets it.

Own entry (`server.mode = "standalone"`, SPEC §25.5, §25.6):

- `GET account` of a user of the own directory has `directory`: the display name, the version of
  the entry, `keys` (`[directory.posix] self_service_keys`), the own SSH keys when `keys` is true,
  and the custom fields of users marked `self_service` with their values. Other modes and other
  accounts have no `directory`.
- `keys` adds one key line, `keys/remove` removes a key by its `SHA256:` fingerprint, `details`
  changes the fields marked `self_service` (an empty list clears one; `version` is the version
  the page showed). Each is confirmed as `password/change`: a wrong current password or 2FA code
  is the same `403 invalid_credentials` and counts as a failed sign-in.
- A value is looked at only after the password and the code: a key that is not accepted is
  `400 invalid` with `field`, a key the entry has or a value of a unique field another entry has
  is `409 exists`, a change of the entry after `version` is `409 changed`, another field is
  `400 invalid` with its name. None of them uses the code up.
- The calls are `404` in other modes, for an account that is no live user of the own directory,
  and, for `keys` and `keys/remove`, with `self_service_keys` off; then nothing is checked.
- The history of the entry and the event `dir_changed` name the account as the author.

Passwords of applications (SPEC §31.4):

- `GET account` has `app_passwords`: the applications of the person whose profile has
  `password` ≠ `"main"` and `auth = "local"`, in the order of the configuration, each with its
  title, `mode` (`generated` or `own`), `only` (`password = "per_profile"`, or the person has no Insigno
  password) and the times the
  password was set and last used. Never a password or a hash.
- `GET account` has `locks`: the active locks of the account, each with `scope` (`app` with
  `profile` and `title`, `all` or `directory`) and `until` (SPEC §38.3). Never the addresses, the
  number of attempts, the source or the reason.
- `app-passwords/generate` makes a password for an application with `app_password =
  "generated"` and returns it in the answer (`Cache-Control: no-store`); no other call returns
  it. `app-passwords/set` keeps the password the person chose for one with `app_password =
  "own"`, by the password policy; the Insigno password is refused with the rule `main_password`.
  `app-passwords/revoke` revokes one.
- Each is confirmed as `password/change`. A profile that is not one of the applications of the
  person is `404`, a profile of the other `app_password` is `400`; a revocation without a
  password is `404` and uses no code up.
- The card of an account (`GET users/{account}` of the admin panel) has `app_passwords`: application,
  how it was set, when it was set and last used, and `unused` for a profile that no longer takes
  it. `DELETE users/{account}/app-passwords/{profile}` revokes one, `DELETE
  users/{account}/app-passwords` every one (`{"revoked": N}`); the event `app_password_revoked`
  names the administrator.

End of sessions:

- After the Insigno password is set or changed every web session of the account ends, in the page and
  in the admin panel: the person signs in again. A sign-in with the previous password that was being
  checked at that moment opens no session.
- The access of the account is checked on every call: once it is disabled or expired in the
  directory copy, leaves the copy or is blocked here, its sessions end and no link or password
  of it is accepted.

## Sign-in limits

- Failed sign-ins are counted per browser address and per account, apart from the LDAP limits:
  they never create an LDAP lock, and LDAP failures do not count here.
- An IPv4 address is counted as itself; an IPv6 address is counted for its `/64` network, so a
  client that changes the rest of its address stays one target.
- A name that denotes an account of the directory is counted under that account, whatever its
  spelling (`user`, `user@realm`, `DOMAIN\user`): no spelling has a counter of its own, and a
  sign-in clears only the failures of the account that signed in. Two accounts with the same
  name in two directories are counted apart. A name that denotes no account is counted as it
  was typed.
- On the user page the failures of an account are counted apart for three places, each up to the same
  threshold: a trusted browser of the person (by the thumbprint of its key), a network the person
  completed a sign-in from in the last 30 days, and everywhere else. Wrong passwords typed elsewhere
  under the name of a person do not close the page for the person. The core keeps the known networks in
  memory only, at most 8 of an account.
- The thresholds are the values of `[ratelimit.ip]` and `[ratelimit.account]` (`max_failures`,
  `window`, `lock_duration`). They always apply: `ratelimit.enabled = false` and the
  `allow_cidrs` / `allow_accounts` exemptions of `[ratelimit]` do not turn them off.
- A successful sign-in clears the failures of the name, not of the address.
- A check in progress counts against the limits until its outcome is known: requests sent at
  once get at most as many checks as the remaining failures allow, the rest are refused like
  a locked sign-in. A request from a locked address is refused before the name is looked up.
- The calls of an admin panel link are counted the same way, and so are the calls
  of the user page that check a password, a 2FA code or the code of a link. The page and the
  admin panel count apart: a lock in one does not lock the other.
- A wrong password on the user page also counts in the core against the counters of the account
  in all applications (`account_total`) and, for a password checked in the directory, in the
  directory (`account_directory`, docs/security.md); while either locks the account, the page
  refuses the sign-in like a locked one. A wrong 2FA code of an account that signs in with the
  password of the directory counts in all applications too. The admin panel counts the passwords it
  checks in the directory the same way; its own passwords do not count there.
- An address is closed by `ratelimit.ip.web_max_failures` different accounts with a wrong
  password within `ratelimit.ip.window` (SPEC §42.6); repeated failures of one account do not
  close it.
- With `[store]` the counters and locks are kept in the store and survive a restart. A stored
  counter is named by a keyed MAC of the app, the target and the name or address; the name and
  the address are only in its encrypted value. Without `[store]`, or while the store is locked,
  they are kept in memory.
- The counters of the admin panel and of the page share one table of 100 000 entries. A full table
  never stops counting: it first drops the counters that can no longer lock, then about one
  percent of the rest — counts before locks, fewer failures and older first, locks that end
  first — and counts the new address or name.
- Events: `web_login_ok`, `web_login_fail`, `web_blocked` (docs/events.md).
