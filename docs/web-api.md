# API of the core for the web containers

SPEC §19.2, §19.4, §20.2, §21.1, §23. The administrator panel and the user page run in separate
web containers that hold no key, no store and no directory connection: everything they do is a call
to this API. Sessions, sign-in limits and every permission check live in the core.

This document covers the listener, the client tokens, sessions and the sign-in of the emergency
administrator. Calls are listed in `docs/openapi.yaml` under `/v1/web/`.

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

## Sign-in limits

- Failed sign-ins are counted per browser address and per name, apart from the LDAP limits: they
  never create an LDAP lock, and LDAP failures do not count here.
- The thresholds are the values of `[ratelimit.ip]` and `[ratelimit.account]` (`max_failures`,
  `window`, `lock_duration`). They always apply: `ratelimit.enabled = false` and the
  `allow_cidrs` / `allow_accounts` exemptions of `[ratelimit]` do not turn them off.
- A successful sign-in clears the failures of the name, not of the address.
- With `[store]` the counters and locks are kept in the store and survive a restart. Without it,
  or while the store is locked, they are kept in memory.
- Events: `web_login_ok`, `web_login_fail`, `web_blocked` (docs/events.md).
