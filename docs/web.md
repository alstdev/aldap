# Web container

SPEC §20, §21. `aldap-web` is a separate program and a separate image. One process serves one role:
the administrator panel (`aldap-web admin`) or the user page (`aldap-web portal`; not part of this
version, the command ends with an error). The process holds no store, no key and no connection to
the directory: every page is built from calls to the web API of the core (`docs/web-api.md`).
Sessions, sign-in limits, roles and every permission check stay in the core.

## Commands

| Command | Meaning |
|---|---|
| `aldap-web admin` | serves the administrator panel |
| `aldap-web portal` | serves the user page |
| `aldap-web healthcheck` | asks the server of the same container whether it answers; exit code 0 or 1 |
| `aldap-web version` | prints the build information |
| `aldap-web help` | prints the list of commands |

`admin`, `portal` and `healthcheck` take `--config FILE`; without it the file is named by the
variable `ALDAP_WEB_CONFIG`. A configuration without a file, from variables only, is valid.

## Configuration

A TOML file and `ALDAP_WEB_*` variables; a variable wins over the file. A list in a variable is
written with commas. An unknown key and an unknown `ALDAP_WEB_*` variable are errors: the process
does not start.

<!-- keys:begin (generated: go test ./internal/web -run TestWebConfigDocsInSync -update) -->
| Key | Variable | Type | Default | Meaning |
|---|---|---|---|---|
| `core_url` | `ALDAP_WEB_CORE_URL` | string | — | Address of the web API of the core: https://host:port. |
| `core_ca_file` | `ALDAP_WEB_CORE_CA_FILE` | string | — | PEM file of the CA that signed the certificate of the core; no other CA is trusted. |
| `token` | — | secret | — | Token of this web client, inline. Prefer token_file. |
| `token_file` | `ALDAP_WEB_TOKEN_FILE` | string | — | File with the token of this web client. |
| `listen` | `ALDAP_WEB_LISTEN` | string | `:8443` | Listen address, host:port. |
| `tls` | — | table | — | Certificate of the listener. Without it the listener speaks HTTP and serves only requests of trusted_proxies that carry X-Forwarded-Proto: https. |
| `tls.cert` | `ALDAP_WEB_TLS_CERT` | string | — | PEM file with the certificate chain. |
| `tls.key` | `ALDAP_WEB_TLS_KEY` | string | — | PEM file with the private key. |
| `trusted_proxies` | `ALDAP_WEB_TRUSTED_PROXIES` | []string | — | Addresses or networks of the reverse proxies. Only they may give the address of the browser (X-Forwarded-For, PROXY protocol). |
| `allowed_hosts` | `ALDAP_WEB_ALLOWED_HOSTS` | []string | — | Accepted values of the Host header, host or host:port. A request with another Host is answered 400. |
| `base_url` | `ALDAP_WEB_BASE_URL` | string | — | Address people open in the browser: https://host or https://host:port. Requests to another allowed host are redirected here. |
| `proxy_protocol` | `ALDAP_WEB_PROXY_PROTOCOL` | bool | `false` | Expect a PROXY protocol header on connections from trusted_proxies. |
<!-- keys:end -->

`core_url`, `core_ca_file`, a token, `allowed_hosts` and `base_url` are required.

The token is the one of a `[[web.client]]` of the core with `role = "admin"`. It is read from a
file (`token_file`, for example `/run/secrets/aldap_web_token`) or written inline in the file of the
configuration; it is never read from a variable: `ALDAP_WEB_TOKEN` is refused. The token is sent
only to `core_url`, and the client follows no redirect.

The certificate of the core is checked against `core_ca_file` only; the CA list of the system is
not used and the check cannot be switched off.

```toml
core_url        = "https://aldap.example.org:8637"
core_ca_file    = "/run/secrets/aldap_ca.pem"
token_file      = "/run/secrets/aldap_web_token"
listen          = ":8443"
base_url        = "https://admin.example.org"
allowed_hosts   = ["admin.example.org"]

[tls]
cert = "/run/secrets/web_cert.pem"
key  = "/run/secrets/web_key.pem"
```

## HTTPS

The pages are served over HTTPS only. There are two ways.

**Own certificate.** With `tls.cert` and `tls.key` the listener speaks TLS itself (TLS 1.2 and
later). `trusted_proxies` may stay empty.

**Behind a reverse proxy.** Without `tls.*` the listener speaks HTTP and `trusted_proxies` is
required. A request is served only when its connection comes from an address of `trusted_proxies`
and carries `X-Forwarded-Proto: https`. A connection from another address is answered 403; a page
request without `X-Forwarded-Proto: https` is redirected to `base_url`, a form is refused.

## Address of the browser

The core limits sign-ins per address of the browser, so the web container must know it.

- Without `trusted_proxies` the address of the browser is the address of the connection.
- From an address of `trusted_proxies` the header `X-Forwarded-For` is read: the browser is the
  rightmost address of the chain that is not a trusted proxy. An entry that is not an address makes
  the request invalid (400). From any other address the header is ignored.
- With `proxy_protocol = true` a connection from an address of `trusted_proxies` must start with a
  PROXY protocol header (version 1 or 2); a connection without it is closed. A connection from any
  other address is served without a header and cannot name another address.

## Host and address of the site

- `allowed_hosts` lists the accepted values of the `Host` header: names or addresses in lower case,
  with a port when it is not 443. A request with another `Host` is answered 400. A wildcard is not
  accepted.
- `base_url` is the one address the pages live at; its host must be in `allowed_hosts`. A page
  request to another allowed host is redirected to `base_url` (308). A form sent to another allowed
  host is refused.
- Links, redirects and the accepted `Origin` of a form are built from `base_url`, never from the
  headers of a request.

## What every answer carries

| Header | Value |
|---|---|
| `Strict-Transport-Security` | `max-age=31536000` |
| `Content-Security-Policy` | `default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'` |
| `Referrer-Policy` | `no-referrer` |
| `X-Content-Type-Options` | `nosniff` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cache-Control` | `no-store`; the stylesheet and the script: `public, max-age=31536000, immutable` |

The pages have one stylesheet and one script, both served by the container itself under
`/assets/<hash>/`; there is no inline script or style and no resource of another site.

## Cookies

| Cookie | Holds | Attributes |
|---|---|---|
| `__Host-aldap-admin-session` | identifier of the session the core created | `Secure`, `HttpOnly`, `SameSite=Strict`, ends with the browser session |
| `__Host-aldap-admin-csrf` | token of the session; the server puts it into a hidden field of every form | the same |
| `__Host-aldap-admin-form` | token of the forms that work without a session (sign-in, connecting 2FA) | the same |
| `__Host-aldap-lang` | chosen language | `Secure`, `HttpOnly`, `SameSite=Lax`, one year |
| `__Host-aldap-theme` | chosen theme | the same |

The web container keeps nothing between requests: the session lives in the core and ends there by
its own clock (`[web.admin]` `session_idle`, `session_max`), whatever the browser holds.

## Forms

Only `GET`, `HEAD` and `POST` are accepted. A form is accepted when all of this holds:

1. the browser shows that the form comes from a page of the same site: `Sec-Fetch-Site: same-origin`,
   or an `Origin` equal to `base_url`; an `Origin` that names another site always refuses the form;
2. the hidden token of the form equals the token of the session (checked by the core) or, without a
   session, the token of the `__Host-aldap-admin-form` cookie;
3. the cookies of the session are present: with `SameSite=Strict` a browser does not send them with
   a form of another site.

A browser that sends neither `Sec-Fetch-Site` nor a matching `Origin` cannot submit forms
(`docs/DECISIONS.md`, row «Origin of a form»).

## Limits

| Limit | Value |
|---|---|
| open connections | 256 |
| request line and headers | 16 KiB |
| body of a request | 64 KiB |
| reading the headers | 5 s |
| reading a request | 10 s |
| writing an answer | 30 s |
| idle connection | 60 s |

The limits are fixed. Sign-in limits and lockouts are those of the core (`docs/web-api.md`); the web
container adds none and removes none.

## Health check

`GET /healthz` is answered 204 only to the container itself: to a loopback address, or to the
address the listener is bound to when `listen` names one address. Every other address gets 404.
`aldap-web healthcheck` reads the same configuration as the server, makes this request and ends
with 0 or 1; it needs no shell and no other program, so it is the health check of the image. With
an own certificate it trusts only the certificate of `tls.cert`.

The answer says that the listener works. It does not say that the core answers: without the core
the panel starts, writes a warning to the log and shows «The service is not available right now» on its pages.

## Languages, themes, time

- Languages: English and Ukrainian. The first visit follows `Accept-Language`; a choice in the menu
  is kept in a cookie. Every text of a page comes from the catalogues
  `internal/web/ui/locales/en.toml` and `uk.toml`; a test fails when a key is missing in one of
  them, is not used by any page or when a template holds a text of its own.
- Themes: as in the system, light, dark. Without a choice the page follows the system setting.
- The pages work without the script; it only closes the menu with `Esc` and a click outside.
- Text sizes are set in `rem`: the pages follow the text size chosen in the browser.
- Times are shown in the time zone of the process: the variable `TZ` (for example
  `TZ=Europe/Kyiv`), UTC without it. The time zone database is built into the program.

## Administrator panel

The pages and the role each of them needs are in SPEC §21.3; the calls behind them are in
`docs/web-api.md`. In `server.mode = "proxy"` everything that concerns own passwords is absent
from the pages, not merely disabled.

| Page | Address | Shows |
|---|---|---|
| Sign-in | `/sign-in` | name, password and 2FA code in one form; the answer to a refused sign-in is the same whatever the cause |
| Connecting 2FA | `/connect` | the one-time link of an administrator, then the key for the authenticator application and the check of the first code |
| Overview | `/` | directory servers, directory copy and an update on hold, password storage, blocks, applications, the ten latest events, settings weaker than recommended |
| Users | `/users` | the accounts of the directory copies, 25 on a page: access, own password, authenticator app, last sign-in; search by name (`q`), filters (`filter`: `blocked`, `disabled`, `no_password`, `locked`) with the number of accounts behind each, pages (`page`) |
| Card of a user | `/users/card?account=<DN>` | access in the directory and here, who blocked the account and why, temporary locks, own password, authenticator app, the history the event buffer still holds |
| Held update | `/sync?app=<profile>` | an update of a directory copy that is on hold: the number of users now and after it, the accounts that would lose access (the first 200) |
| Locks | `/locks` | temporary locks of accounts and addresses; blocks set here with the reason, the author and the end |
| Events | `/events` | the 200 newest events of the buffer; `show` selects a group: `sign-ins`, `blocks`, `attacks`, `passwords`, `administrators`, `service` |
| Applications | `/apps` | name, port, protocol, directory, base, directory copy, sign-ins today; in `vault` also where passwords are checked, the 2FA code, the transition period and the accounts without a password |
| Administrators | `/admins` | the accounts with a role in the panel: role, access, whether the 2FA of the panel is connected or a link for it is valid |
| Settings | `/settings` | the values in force, for the role `admin` as a form: lifetime of one-time links; in `vault` also the password policy, the password generator and the texts of the password page |

An address the pages do not link (an unknown filter, a page number that is not a number, an account
the copies do not hold) answers «not found». Names and other values of the directory are shown as
text, never as markup.
An account is shown by its account name and its UPN: the directory copies hold no display names.
Without `[store]` the page of locks has no blocks, the page of administrators is empty and says
what administrators from the directory need, and the settings page shows the lifetime of links
from the configuration file.

An administrator without connected 2FA cannot sign in; the 2FA of the panel cannot be switched off.

### Actions

A page offers only the forms the role of the administrator allows (SPEC §21.1); the core checks the
role again with every call.

| Action | Where | Form | Role |
|---|---|---|---|
| Block here, with a reason and an optional last day | card of a user | `POST /users/block` | operator |
| Remove the block | card of a user | `POST /users/unblock` | operator |
| Remove a temporary lock | card of a user, page of locks | `POST /locks/remove` | operator |
| Create a password link | card of a user (`vault`) | `POST /users/link` | operator |
| Cancel the valid password link | card of a user (`vault`) | `POST /users/link/revoke` | operator |
| Disconnect the authenticator app of a user | card of a user (`vault`) | `POST /users/app/disconnect` | operator |
| Approve or reject a held update | page of the held update | `POST /sync` | admin |
| Set the end of the transition period, or return it to the configuration file | page of applications (`vault`) | `POST /apps/transition` | admin |
| Create the link that connects the 2FA of an administrator | page of administrators | `POST /admins/link` | admin |
| Change the settings | settings page | `POST /settings` | admin |

- Every form carries the token of the session in a hidden field; a form without it, with another
  token or without a session changes nothing (section «Forms»).
- A sensitive action (`docs/web-api.md`) whose last 2FA check is older than `[web.admin]`
  `step_up_after` leads to a page that asks for a 2FA code. The form of that page carries the
  values of the action; the code is checked first, then the action runs. A value that is not six
  digits is not sent to the core. A refused code shows the page again with the same values.
- The block form and the confirmation of disconnecting an authenticator app are opened by a link
  of the card (`open=block`, `open=app`); nothing is changed before the form is sent.
- The values of a form are checked before the core is asked: a reason of 1–512 characters, a day
  that has not passed, numbers within the bounds the field shows. A refused form is shown again
  with its values and a message next to the field. The core checks every value again.
- A day chosen in a form means the end of that day in the time zone of the pages.
- After an action the browser is sent back to the page (`303`), which says what was done. A form
  sent twice, or an action somebody else has done already, changes nothing: the page says that the
  state had changed and shows what is true now. An action that needs `[store]` says so when the
  configuration has none.
- The code of a created link is in the answer of the form only: no address shows it again, and it
  is not written to the log. The page shows the code, how long it works and a button that copies
  it (shown when the browser can copy). The panel does not know the address of the user page, so it
  shows the code and not an address (`docs/DECISIONS.md`).
- The settings form stores only what differs: a value left as it was keeps what the storage
  holds, a value equal to the configuration file is not stored. In `proxy` the form has the
  lifetime of links alone.
- In `server.mode = "proxy"` the forms about own passwords do not exist: their addresses answer
  «not found».

## Browsers

Supported browsers and the features the pages must not use are in SPEC §20.6.
`scripts/check-web-compat.sh` (`make web-compat`, a step of CI) fails when the stylesheet, the
script or a template uses a forbidden feature, an inline script or style, a resource of another
site, or when there is more than one stylesheet or script. `scripts/check-web-compat.sh --self-test`
checks the script itself against a sample of every forbidden feature.
