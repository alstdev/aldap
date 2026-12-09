# API of the core for the web containers

SPEC §19.2, §19.4, §20.2, §21.1, §23. The administrator panel and the user page run in separate
web containers that hold no key, no store and no directory connection: everything they do is a call
to this API. Sessions, sign-in limits and every permission check live in the core.

This document covers the listener, the client tokens, sessions, the sign-in of administrators and
the calls of the panel. Every call with its fields is in `docs/openapi.yaml` under `/v1/web/`.

## Listener

```toml
[web]
listen = "0.0.0.0:8637"

[web.tls]
builtin = true            # certificate from the built-in CA of [tls]; or cert + key

[[web.client]]
name = "panel"
role = "admin"            # admin: the panel; portal: the user page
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
  reload; `listen` and `[web.tls]` take effect after a restart (a warning is logged).

## Requests

| Header | Meaning |
|---|---|
| `Authorization: Bearer <token>` | token of the `[[web.client]]` |
| `X-Aldap-Client-Addr` | address of the person's browser, required on every call; limits and events use it |
| `X-Aldap-Client-Agent` | browser description for the session list, optional, cut to 256 bytes |
| `X-Aldap-Session` | session identifier, on calls that need a session |
| `X-Aldap-Csrf` | CSRF token of the session, on every call that is not `GET` or `HEAD` |

Bodies are one JSON object (`Content-Type: application/json`, at most 64 KiB, unknown fields
refused). Answers are JSON with `Cache-Control: no-store`; errors are `{"error", "code"}`.

A request is decided in this order; the first rule that fails answers:

| Check | Answer |
|---|---|
| token of a configured client (constant-time comparison with every token) | `401 unauthorized` |
| source address inside `allow_cidrs` of the client | `403 forbidden_source` |
| path under `/v1/web/admin/` or `/v1/web/portal/` | `404 not_found` |
| the role of the client matches the path (`admin` ↔ `/v1/web/admin/`, `portal` ↔ `/v1/web/portal/`) | `403 wrong_role` |
| the call exists | `404 not_found`, `405 method_not_allowed` |
| `X-Aldap-Client-Addr` is an IP address | `400 bad_request` |
| a live session of the same application | `401 session_required` |
| CSRF token of that session | `403 csrf_failed` |
| role of the administrator | `403 forbidden` |
| a sensitive action within `step_up_after` of the last 2FA check | `403 step_up_required` |

A token of one role opens no call of the other: the role is checked before the call is looked up.

## Sessions

- A sign-in answers with `session` and `csrf`: 32 random bytes each, from the system's
  cryptographic source. This answer is the only place they appear; the core keeps their SHA-256.
- `[web.admin] session_idle` (15 m; 1 m–1 h) ends a session without calls; `session_max` (8 h; up
  to 24 h) ends it regardless of activity. Every call with the session counts as activity.
- `step_up_after` (10 m; 1 m–1 h): a sensitive action later than this after the last 2FA check
  needs `POST /v1/web/admin/step-up` with a fresh code. A wrong code counts as a failed sign-in.
- Sessions live in memory: a restart of aldap ends all of them. At most 8 sessions per account
  (the oldest is replaced) and 10000 in total.
- The CSRF token belongs to one session. The web container checks its own token for the sign-in
  form, where no session exists yet.

## Sign-in of an administrator

`POST /v1/web/admin/login` takes `kind`, `username`, `password` and `code` at once.
`GET /v1/web/admin/info` tells the sign-in page the mode and which kinds of account can sign in.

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
  emergency administrator at the next reload.

### Administrators from the directory

```toml
[web.admin]
upstream = "ad"           # may be omitted with one upstream
admin_group = "CN=ALDAP Admins,OU=Groups,DC=example,DC=org"
operator_group = "CN=ALDAP Operators,OU=Groups,DC=example,DC=org"
viewer_group = "CN=ALDAP Viewers,OU=Groups,DC=example,DC=org"
```

- Needs `[store]`: the members of the groups (nested ones included) are kept there, so the list
  survives a restart and an unreachable directory. The highest role of an account wins.
- A sign-in (`kind = "directory"`) is checked in this order: the account has a role; the directory
  has not disabled or expired it and it is not blocked here; the 2FA of the panel is connected; the
  password; the code. Without connected 2FA the password is not looked at: membership in a group
  alone opens nothing.
- The password: in `proxy` mode one bind to the directory of `[web.admin]` (the password is used
  for this bind and kept nowhere); in `vault` mode the own password of the account. In `vault`
  mode the sign-in needs no directory.
- The 2FA of the panel is separate from the 2FA an account connects for the applications: neither
  secret is accepted in place of the other, and a link for a password connects no 2FA.
- The name is taken as `user`, `user@realm`, `DOMAIN\user` or the DN; all forms share one counter
  of failed sign-ins.
- An unreachable directory (in `proxy` mode) or a locked store refuses the sign-in like any other
  refusal and is not counted against the account (`web_login_fail` with reason `unavailable`).
- The role and the access are read again on every call: an account that lost its role, was
  disabled or expired in the directory, or was blocked here loses its sessions with the next call;
  a changed role applies from the next call.

Connecting the 2FA of the panel:

1. An administrator with the `admin` role (the emergency one, the first time) creates a link:
   `POST /v1/web/admin/admins/{account}/link`. The code is in this answer only; a new link
   replaces the previous one. The lifetime is that of every link (`[vault] link_ttl`, or the value
   stored in the panel).
2. `POST /v1/web/admin/enroll/start` with `username` and `link` answers with a new secret and its
   `otpauth` URI. The secret waits in memory for 15 minutes; the link stays valid.
3. `POST /v1/web/admin/enroll/confirm` with `username`, `link` and a `code` of that secret
   connects the 2FA and uses the link up. A wrong code is `403 invalid_code` and keeps the link.

Both calls need no session. Every wrong pair of name and link is the same `403 invalid_link`, and
every refusal counts as a failed sign-in of that name and address.

## Calls of the panel

All paths are under `/v1/web/admin/`. `{account}` is the account name, the UPN, `DOMAIN\user` or
the DN, percent-encoded. A sensitive action needs a 2FA check not older than `step_up_after`.

| Call | Role | Sensitive |
|---|---|---|
| `GET overview` | viewer | |
| `GET users` (`q`, `filter`, `page`, `per_page`), `GET users/{account}` | viewer | |
| `POST users/{account}/block`, `DELETE users/{account}/block` | operator | yes |
| `POST users/{account}/link`, `DELETE users/{account}/link` | operator | yes |
| `DELETE users/{account}/totp` | operator | yes |
| `GET locks` | viewer | |
| `DELETE locks/{target}/{key}` | operator | |
| `GET blocks` | viewer | |
| `GET events` (`since`, `limit`, `types`, `tail`) | viewer | |
| `GET apps` | viewer | |
| `PUT apps/{profile}/transition`, `DELETE apps/{profile}/transition` | admin | yes |
| `GET admins` | viewer | |
| `POST admins/{account}/link` | admin | yes |
| `GET settings` | viewer | |
| `PUT settings` | admin | yes |
| `GET sync/{profile}/held` | viewer | |
| `POST sync/{profile}/held` | admin | yes |

- The accounts come from the directory copies (`cache.mode = "replica"`), so the list and the card
  work without the directory. `filter` is `all`, `blocked`, `disabled` (the access state of the
  copy is not `ok`), `no_password` (profiles with own passwords) or `locked` (a temporary lock).
  A page holds 50 accounts unless `per_page` (at most 200) says otherwise.
- `last_login` of an account and the history of its card are read from the event buffer
  (`[events] buffer_size`): they reach as far back as the buffer does.
- `GET locks` and `DELETE locks/{target}/{key}` are the temporary locks of LDAP. The locks of the
  web sign-in are not listed and end by themselves.
- `GET events` returns records oldest first; `tail=true` returns the newest `limit` records.
- No answer carries a password hash or a 2FA secret. The code of a link is only in the answer of
  the call that creates it.
- Every change of state emits `admin_action` with the action, its target, the account and the
  role of the administrator and the address of the browser.

Refusals of these calls:

| Code | Status | Meaning |
|---|---|---|
| `not_found`, `not_held` | 404 | no such account, profile, lock, link or held snapshot |
| `no_store` | 409 | the action needs `[store]` |
| `not_vault` | 409 | the action needs `server.mode = "vault"` |
| `exists`, `ambiguous`, `held_changed`, `not_replica` | 409 | the state does not allow the action |
| `bad_request` | 400 | a value is missing or out of bounds |
| `store_locked`, `unavailable` | 503 | the store is locked or the directory does not answer |

### Settings

`GET settings` shows, for each value, what the configuration says, what is stored and what is in
force. `PUT settings` replaces the whole stored set: a value that is absent from the request goes
back to the configuration. Everything is checked before anything is written.

| Value | Request field | Mode |
|---|---|---|
| password policy (`min_length`, `max_length`, `require_upper`, `require_lower`, `require_digit`, `require_symbol`, `ascii_only`, `deny_username`, `history`) | `policy` | `vault` |
| lifetime of new links, seconds (5 minutes to 72 hours) | `link_ttl_s` | both, with `[store]` |
| end of the transition period of a profile | `PUT`/`DELETE apps/{profile}/transition` | `vault` |

- Stored values are kept in the store, survive a restart and take precedence over the
  configuration file.
- A change emits `settings_changed` with the names of the changed values (`vault.policy.<name>`,
  `vault.link.ttl`) and the administrator; the values themselves are not in the event.
- `policy.warnings` names the values in force that are weaker than recommended (`min_length`
  below 15, `breached_check = "off"`).

## Sign-in limits

- Failed sign-ins are counted per browser address and per name, apart from the LDAP limits: they
  never create an LDAP lock, and LDAP failures do not count here.
- The thresholds are the values of `[ratelimit.ip]` and `[ratelimit.account]` (`max_failures`,
  `window`, `lock_duration`). They always apply: `ratelimit.enabled = false` and the
  `allow_cidrs` / `allow_accounts` exemptions of `[ratelimit]` do not turn them off.
- A successful sign-in clears the failures of the name, not of the address.
- The two calls that connect the 2FA of the panel are counted the same way.
- With `[store]` the counters and locks are kept in the store and survive a restart. Without it,
  or while the store is locked, they are kept in memory.
- Events: `web_login_ok`, `web_login_fail`, `web_blocked` (docs/events.md).
