# Web container

SPEC §20, §21. `aldap-web` is a separate program and a separate image. One process serves one role:
the admin panel (`aldap-web admin`) or the user page (`aldap-web portal`). The process
holds no store, no key and no connection to
the directory: every page is built from calls to the web API of the core (`docs/web-api.md`).
Sessions, sign-in limits, roles and every permission check stay in the core.

## Commands

| Command | Meaning |
|---|---|
| `aldap-web admin` | serves the admin panel |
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
| `hsts_include_subdomains` | `ALDAP_WEB_HSTS_INCLUDE_SUBDOMAINS` | bool | `true` | Tell browsers to use only HTTPS for every name below that of the page too (includeSubDomains of Strict-Transport-Security). Turn it off only when systems without HTTPS stand below that name: for a page at intranet.example.org, a printer at http://printer.intranet.example.org. Names beside the page, such as mail.example.org, are not affected. |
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
later). `trusted_proxies` may stay empty. The certificate needs the name its clients connect to: the
host of `base_url` when browsers connect to the container directly, or the name of the container or
service when a reverse proxy connects to it. The name is in `subjectAltName`; a certificate with
neither a DNS name nor an IP address there fails the health check.

**Behind a reverse proxy.** Without `tls.*` the listener speaks HTTP and `trusted_proxies` is
required. A request is served only when its connection comes from an address of `trusted_proxies`
and carries `X-Forwarded-Proto: https`. A connection from another address is answered 403; a page
request without `X-Forwarded-Proto: https` is redirected to `base_url`, a form is refused.

### HTTPS for the names below the page

A browser that opened the page once keeps the rule of `Strict-Transport-Security` for a year: it uses
only HTTPS for the name of the page and for every name below it (`includeSubDomains`). A name below ends
with the whole name of the page. Names beside it are not affected:

| Page | HTTPS only | Not affected |
|---|---|---|
| `https://insigno.example.org` | `insigno.example.org`, `test.insigno.example.org` | `mail.example.org`, `example.org` |
| `https://intranet.example.org` | `intranet.example.org`, `printer.intranet.example.org` | `mail.example.org`, `example.org` |

The same holds for each name of `allowed_hosts` that leads to the page: with `example.org` in the list
every name of the organization is below it.

**Turn it off only when a system without HTTPS stands below the name of the page**: in the second row, a
printer at `http://printer.intranet.example.org`. Its page would no longer open in the browsers that
opened the page of Insigno, and a certificate those browsers do not trust could not be accepted by hand.
Then set, for the user page and for the admin panel each in its own file:

```toml
hsts_include_subdomains = false
```

or the variable `ALDAP_WEB_HSTS_INCLUDE_SUBDOMAINS=false`, and restart the container. The rule for the page
itself stays. The start warns in the log while the key is off. A browser that has the rule already takes
the new one from the next answer of the page, so the person has to open the page once more. A name with
nothing below it, as in the first row, needs no such setting.

The word `preload` is never sent: the lists built into browsers are for whole domains.

## Address of the browser

The core limits sign-ins per address of the browser, so the web container must know it.

- Without `trusted_proxies` the address of the browser is the address of the connection.
- From an address of `trusted_proxies` the header `X-Forwarded-For` is read: the browser is the
  rightmost address of the chain that is not a trusted proxy. An entry that is not an address makes
  the request invalid (400). From any other address the header is ignored.
- A form that such an address passes on without `X-Forwarded-For`, or with an empty one, is refused
  (403), and the log names the proxy. Most reverse proxies add the header themselves; nginx needs
  `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`.
- When every address of the chain is in `trusted_proxies`, the first of them counts as the browser and
  people sign in, but the address is the one of a proxy, see «The address of a proxy instead of
  people's addresses».
- `trusted_proxies` names the proxies only, one by one. Whoever has an address in the list may name any
  address as that of a browser, so the start warns in the log about each network in it. A network wider
  than `/8` (IPv6: `/7`) is refused.
- With `proxy_protocol = true` a connection from an address of `trusted_proxies` must start with a
  PROXY protocol header (version 1 or 2); a connection without it is closed. A connection from any
  other address is served without a header and cannot name another address.

### The address of a proxy instead of people's addresses

The overview of the admin panel and `aldapctl status` show this alert when the only address that arrives
is one of `trusted_proxies`. Usually two proxies stand one behind the other and the outer one does not
say who connected to it.

- People go on signing in. They share one limit of failed sign-ins (`ratelimit.ip.web_max_failures`), so
  a stranger can close the page for all of them until `ratelimit.ip.lock_duration` passes.
- Nothing opens to such an address: not the window of `[web.portal] self_enroll_cidrs`, and it does not
  become a network a person is known from.

What to do: let the proxy the alert names send `X-Forwarded-For`. If that address is not the one of a
proxy, take it out of `trusted_proxies` and restart the web container. The alert ends with the first
sign-in that brings the address of a person, a quarter of an hour after the last one that did not.

## Host and address of the site

- `allowed_hosts` lists the accepted values of the `Host` header: names or addresses in lower case,
  with a port when it is not 443. A request with another `Host` is answered 400. A wildcard is not
  accepted.
- `base_url` is the one address the pages live at; its host must be in `allowed_hosts`. A page
  request to another allowed host is redirected to `base_url` (308). A form sent to another allowed
  host is refused.
- Links, redirects and the accepted `Origin` of a form are built from `base_url`, never from the
  headers of a request.
- **The admin panel and the user page have different host names** (for example `console.example.org` and
  `account.example.org`), and no other application lives at either of them. A browser separates cookies
  by the host name but not by the port: two pages at one name with two ports send their cookies to each
  other, and a weakness in one page reaches the other. The admin panel is best at a name only the internal
  network knows.

## What every answer carries

| Header | Value |
|---|---|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains`; with `hsts_include_subdomains = false` `max-age=31536000` («HTTPS for the names below the page») |
| `Content-Security-Policy` | user page: `default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`; admin panel: the same with `connect-src 'self'` (the script keeps the session, see «Session of the admin panel»). With `[web.portal] install = true` the pages of the user page also have `manifest-src 'self'` |
| `Referrer-Policy` | `same-origin` |
| `X-Content-Type-Options` | `nosniff` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `X-Robots-Tag` | `noindex, nofollow`: search engines leave the pages out |
| `Cross-Origin-Resource-Policy` | `same-origin`: a page of another site loads no file and no answer of the container |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), midi=(), display-capture=()`: these functions of the browser are off |
| `Cache-Control` | `no-store`; the stylesheet, the script and the icons of the tab: `public, max-age=31536000, immutable` |

The pages have one stylesheet, one script and the icons of the tab, all served by the container
itself under `/assets/<hash>/` without a sign-in; there is no inline script or style and no resource
of another site. With `[web.portal] install = true` the user page also serves the description of the
application, `/manifest.webmanifest`, without a sign-in («Installing the user page»). The icon of the
user page is always blue and the one of the admin panel always black: the settings of the look and the
theme do not change them (`docs/brand.md`).

No answer has a header `Access-Control-*`, so a script of another site reads nothing. There is no
`robots.txt`: its address answers like any unknown one. A search engine that is told there not to fetch a page
never reads `noindex`, and lists the address when another site links to it. A reverse proxy should pass the
headers of this table on and add no `robots.txt` of its own.

A request that is none is refused by the HTTP server before any of this, with a status and no header of the
table (`docs/limitations.md`).

## Log of the container

The log goes to the error output of the container as JSON lines. A line that anybody can cause without signing in, such
as a request with another `Host`, is written **at most once a minute for its text**. The first one comes at
once; the next one after the minute has the field `suppressed`, the number of lines left out since. The interval
is not a setting. No line names the address of a browser.

| Line | What it means |
|---|---|
| `request with a Host outside allowed_hosts` | the name in the address of the browser is not in `allowed_hosts`: a scanner, or a name to add |
| `request without TLS from an address outside trusted_proxies` | there is no `[tls]` and the request did not come from the reverse proxy |
| `form from another origin refused` | a page of another site sent a form, or `base_url` is not the address people open |
| `form refused: the proxy of trusted_proxies sends no X-Forwarded-For` | the reverse proxy does not pass the address of the browser on («Address of the browser») |
| `the core did not serve a call`, `the core did not describe the user page`, `the core did not say who can sign in` | the core is stopped, busy or out of reach, or its store is locked; `err` says which |
| `request handler failed` | a fault of the program: `stack` belongs to the report about it |

## Cookies

| Cookie | Holds | Attributes |
|---|---|---|
| `__Host-aldap-admin-session` | identifier of the session the core created | `Secure`, `HttpOnly`, `SameSite=Strict`, ends with the browser session |
| `__Host-aldap-admin-csrf` | token of the session; the server puts it into a hidden field of every form | the same |
| `__Host-aldap-admin-form` | token of the forms that work without a session (sign-in, connecting 2FA) | the same |
| `__Host-aldap-lang` | chosen language | `Secure`, `HttpOnly`, `SameSite=Lax`, one year |
| `__Host-aldap-theme` | chosen theme | the same |

The user page has the same three cookies under its own names: `__Host-aldap-portal-session`,
`__Host-aldap-portal-csrf` and `__Host-aldap-portal-form`.

**Signing out** ends the session in the core and removes the cookies. The header `Clear-Site-Data` is not
sent: its value `"storage"` would also delete the key of a trusted browser, and the next sign-in would be
a new browser. The pages leave nothing else to delete: every answer with data is `no-store`, and no data
is kept in `localStorage` or `sessionStorage`.

The web container keeps nothing between requests: the session lives in the core and ends there by
its own clock (`session_idle` and `session_max` of `[web.admin]` or `[web.portal]`), whatever the
browser holds. The user page replaces `__Host-aldap-portal-session` with every page of a signed-in
person («Session of the user page»). The admin panel replaces `__Host-aldap-admin-session` at every signature of the key of the
browser (see «Session of the admin panel»); the token of the session does not change.

## Forms

Only `GET`, `HEAD` and `POST` are accepted. A form is accepted when all of this holds:

1. the browser shows that the form comes from a page of the same site: `Sec-Fetch-Site: same-origin`,
   or an `Origin` equal to `base_url`; an `Origin` that names another site always refuses the form;
2. the hidden token of the form equals the token of the session (checked by the core) or, without a
   session, the token of the form cookie (`__Host-aldap-admin-form`, `__Host-aldap-portal-form`);
3. the cookies of the session are present: with `SameSite=Strict` a browser does not send them with
   a form of another site.

The pages carry `Referrer-Policy: same-origin`, so a browser sends the origin of the site in
`Origin` with a form of the site itself. A browser that sends neither `Sec-Fetch-Site` nor a
matching `Origin` cannot submit forms (`docs/DECISIONS.md`, row «Origin of a form»).

## Limits

| Limit | Value |
|---|---|
| open connections | 256 |
| open connections of one address outside `trusted_proxies` | 64 |
| request line and headers | 16 KiB |
| body of a request | 64 KiB |
| reading the headers | 5 s |
| reading a request | 10 s |
| writing an answer | 30 s |
| idle connection | 60 s |

An IPv6 address counts for its /64 network. A connection over the limit of its address is closed at
once; the connections of a reverse proxy in `trusted_proxies` count only against the total, the
proxy limits its own clients.

The limits are fixed. Sign-in limits and lockouts are those of the core (`docs/web-api.md`); the web
container adds none and removes none.

## Health check

`GET /healthz` is answered 204 only to the container itself: to a loopback address, or to the
address the listener is bound to when `listen` names one address. Every other address gets 404.
`aldap-web healthcheck` reads the same configuration as the server, makes this request and ends
with 0 or 1; it needs no shell and no other program, so it is the health check of the image. With
an own certificate it accepts only a server that presents the certificate of `tls.cert`, byte for
byte. The name to check comes from that certificate (its first DNS name, else its first IP
address); `base_url` and `allowed_hosts` play no part. After the certificate file is replaced, the
check fails until the server is restarted with the new one.

The answer says that the listener works. It does not say that the core answers: without the core
the admin panel starts, writes a warning to the log and shows «The service is not available right now» on its pages.

## Outgoing connections

The web container connects to the core and to nothing else. Whoever takes it over must not be able to send
what people type to another host, so the way out is closed twice.

**The program closes it itself.** After it has opened its port and before the first request, `aldap-web`
tells the Linux kernel to refuse its new connections to any port but that of `core_url`. It uses Landlock and
a filter of system calls, which only take rights away, so the container needs none for it. The limit holds
for the whole process until it ends.

| Linux kernel of the server | New connections over TCP | UDP | «Overview» of the admin panel, `aldapctl status` |
|---|---|---|---|
| older than 6.7, or without Landlock | not limited | not limited | not limited; the log of the container has a warning |
| from 6.7 | the port of the core | not limited | the port of the core, except UDP |
| with Landlock version 10 or later | the port of the core | DNS (port 53), when `core_url` has a name | the port of the core |

- Sockets of other protocols (MPTCP, SCTP, SMC) and `io_uring` are refused as well.
- The rule knows the port, not the address: the same port of another host stays open. The network below
  closes that.
- A security profile of your own for the container has to allow the calls `landlock_create_ruleset`,
  `landlock_add_rule`, `landlock_restrict_self` and `seccomp`; the default one of Docker and Podman and
  `deploy/seccomp.json` do.

**The network of the examples closes it too.** In `deploy/compose` the pages are in networks without
address translation (`enable_ip_masquerade: "false"`): browsers come in through the published port, but a
connection the container starts gets no answer from outside, because other hosts do not know the network of
the container. `dns: ["127.0.0.1"]` keeps the names of the example and sends no other name to a DNS server,
for names can carry data as well.

**The firewall of the server closes the rest.** Such a network stops no packet on its way out, it only gets
no answer. Three things stay open: a single packet over UDP, a host that has a route to the network of the
container (a router you gave one), and the services of the server itself. Two rules for each network
close them. They are a must for a user page on the internet and advice everywhere else:

```sh
# Changes the firewall of the server. vault.yml and standalone.yml; proxy-admin.yml has no network "users".
for net in web panel users; do
  subnet="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "aldap-vault_$net")"
  sudo iptables -I DOCKER-USER -s "$subnet" ! -d "$subnet" -m conntrack --ctstate NEW -j DROP
  sudo iptables -I INPUT -s "$subnet" -m conntrack --ctstate NEW -j DROP
done
```

- `aldap-vault` is the `name:` of the example. Browsers still come in, the web containers reach the core, and
  the core reaches the directory. The same command with `-D` instead of `-I` takes a rule out.
- The rules last until the server restarts. Keep them in the firewall settings of the server, with a fixed
  `subnet` for `panel` and `users` like the one of `web`: without it Docker may choose another one when it
  makes the network anew.
- A reverse proxy that runs as a container in one of these networks has no way out either. Give it a
  network of its own as well, for example to renew its certificates.
- Rootless Podman needs `internal: true` instead: `docs/podman.md` «The pages under Podman».

`scripts/check-compose-egress.sh` starts the examples and checks both sides, without the firewall rules and
with them; CI runs it for every pull request.

## Languages, themes, time

- Languages: English and Ukrainian. The first visit follows `Accept-Language`; a choice in the menu
  is kept in a cookie. Every text of a page comes from the catalogues
  `internal/web/ui/locales/en.toml` and `uk.toml`; a test fails when a key is missing in one of
  them, is not used by any page or when a template holds a text of its own.
- Themes: as in the system, light, dark. Without a choice the page follows the system setting.
- The pages work without the script. The script closes the menu with `Esc` and a click outside and
  copies a shown code or password; what it adds on the user page is listed in «User page».
- Text sizes are set in `rem`: the pages follow the text size chosen in the browser.
- Times are shown in the time zone of the process: the variable `TZ` (for example
  `TZ=Europe/Kyiv`), UTC without it. The time zone database is built into the program.

## Admin panel

The pages and the role each of them needs are in SPEC §21.3; the calls behind them are in
`docs/web-api.md`. In `server.mode = "proxy"` everything that concerns Insigno passwords is absent
from the pages, not merely disabled.

### Session of the admin panel

A session of the admin panel is kept with a key of the browser (SPEC §33.7). The user page protects its
session in another way: «Session of the user page».

- The admin panel needs JavaScript. Without it the sign-in page says so, and the form does not sign in.
- When the sign-in form is sent, the script creates an ECDSA P-256 key whose private half cannot be
  exported, keeps it in IndexedDB (database `aldap-console`) and sends the public half with the
  form. A browser that cannot create or keep the key gets an explanation above the form and sends
  nothing; the core refuses a sign-in without a valid key (`web_login_fail` with the reason
  `no_session_key`, not counted as a failure). Keys older than the longest session (`session_max`
  is at most 24 hours) are removed at the next sign-in.
- The session keeps the address of the browser at sign-in, an IPv6 address as its `/64` network. A
  call from another address ends the session (`web_session_ended`, reason `address_changed`).
  Another network — a mobile network, a VPN, a NAT with several outside addresses — means signing
  in again.
- Every page after sign-in carries the time of the next signature on the sign-out form
  (`data-proof`). At half of `[web.admin] session_proof` the script asks the admin panel for a one-time
  challenge (`POST /session/challenge`), signs it and sends the signature
  (`POST /session/proof`); the admin panel passes both on and sets the new session cookie. Several tabs
  take turns (`navigator.locks`); the core tells a tab that the session is fresh. These calls do not
  count as activity, so an open page does not keep an idle session beyond `session_idle`.
- A session without a valid signature for `session_proof` ends (`proof_expired`, level `low`, no
  notification): a sleeping computer or a closed browser. A wrong signature or a signature of
  another key (`proof_failed`) and the use of a replaced cookie more than 30 seconds after the
  browser used the new one (`old_cookie`) end the session with an event of level `high` and a
  notification.
- When the session ended, the script leads to the sign-in page with «Your session has ended».

### Permission of the server

Level 3 of the admin panel opens with the permission of the server (SPEC §33.3, §33.4; docs/web-api.md
«Permission of the server»).

- A page of level 3 without the permission shows why it is needed and the button «Ask for
  permission». The form carries the signature of the key of the browser: the script asks for a
  challenge for the action `request` and signs it before the form is sent. Without the script the
  form is sent unsigned and the admin panel says that the browser could not sign the request.
- While the request waits, every page shows its code in groups of four (`ABCD-2345`), the command
  for the server (`aldapctl request approve ABCD2345`) with a button that copies it, until when the
  request waits, and the link «Check the answer». A rejected request is shown on the page of level 3.
- While the permission is in force, the top line shows how long it still lasts and «Extend»,
  which asks for a new permission without leaving the page.
- Without `[store]` the page says that the permission opens the views only.
- «Configuration of the service» (`/settings/config`, role `admin`, link on «Settings») shows the
  findings of the check of the configuration and every key by its table, set or not, with its
  value, where it comes from and a short hint of what it means; each table has its hint too. A
  secret shows «Set» or «Not set», an empty value «Not set».
- The page of an application lists every key of the application the same way. Without the
  permission a key of secrets, files of secrets and trap accounts shows its name and hint and
  «Shown with the server permission», whether it is set or not.
- «Settings» says under every value where it comes from: the configuration file, an environment
  variable, the admin panel or the default.
- The hints of the keys are in the catalogs (`[keyhint]`, by the key as docs/config.md names it);
  `TestKeyHints_Complete` checks that every key of the configuration has one in both languages.

### Draft of the admin panel

Everything typed for the configuration goes into the draft of the account, kept by the core
(SPEC §33.6; docs/web-api.md «Draft of the admin panel»).

- «Configuration of the service» has «Change» on each key the admin panel sets, and a field that opens
  any key by its name. A key of an array of tables opens the whole array.
- The page of a key shows a field for its type: a line, a number, «On»/«Off», one value per line
  for a list, `name = value` per line for a table of texts, and JSON for the other tables and
  arrays of tables. A secret has an empty password field and its value is never shown. Under the
  field the page says when the key is critical and when it applies after a restart of the core.
- A link of `events.webhook` and `notify.channel` shows its scheme and host only, `https://host/…`,
  on the page of the key, in the draft and in the list of the values of the admin panel: the rest may
  hold a token (SPEC §31.8). A table whose shortened link was not touched keeps the whole one, by
  its `name`. Another link is typed whole.
- The draft reads the files it names, the way the core does: a CA, a certificate and its key, the
  templates of a channel, the file of a mock application. A finding says what is wrong with the
  file and shows nothing of it.
- While the administrator types, the script sends the form a moment after the last change and
  when the page is left; the line under the field says whether the draft took it. «Save» does the
  same without the script and shows the page again with what was typed. After the permission
  ended «Save» still keeps the draft, says so and offers the request; nothing typed is lost.
- «Draft of changes» (`/settings/draft`) shows, without the permission, only the number of changes and when
  the draft changed, with «Ask to apply on the server» and «Delete the draft». With the permission it shows each key with the value
  typed and the value in force, the findings of the check, the keys that changed in force since
  they entered the draft (with «Keep the values of the draft»), and «Apply». Applying asks for a fresh
  2FA code, and the script signs the digest of the draft with the key of the browser; without the
  script the draft is not applied. A draft with a critical change has «Ask to apply on the server»
  instead of «Apply» (SPEC §33.5).
- «Ask to apply on the server» needs no permission: the script signs the digest of the draft, and
  the page shows the code of the request and the command `aldapctl request approve <code>` for the
  server administrator, who sees the exact difference with `request show`. Then the page says
  whether the draft was applied, the request was rejected, or the draft changed after the request
  and it is no longer valid; a changed draft is asked for again.
- A key set by the admin panel shows the origin «Admin panel» and «Return to the value of the file».

A role below `admin` sees the pages about people (SPEC §42.1): «Overview» with the counts about
people only, «Users» with the pages under it, the cards, «Locks» with the temporary locks, the
sign-in requests and the blocks, «Events» with the groups `sign-ins`, `blocks` and `passwords`,
and in `standalone` «Directory», «Groups» and «Fields». The pages about the server (the
applications, the administrators, the settings, the import, «Personal data») are not in its menu,
and their addresses answer that an administrator is needed. The role `viewer` does not see the weak
points of people: 2FA that is not connected and passwords found in the list of breached passwords.
On the card of a person with a role in the admin panel neither role sees the role, the 2FA and the
links.

An alert (SPEC §42.2) is a state in which the server cannot work as it should or is under attack: no
server of a directory can be used, the store is locked, the last scheduled copy of the store failed
or is late, the protection mode is on, an attack goes on, an update of the copy of the directory is on
hold, disk space is running out; for the role `admin` also: the log of actions with personal data
gets no seals or does not match them, the list of deleted and blocked people is not written, is
damaged or was gone; two people have one identifier, an account has none or has a name that belonged to
another entry; the groups of the roles were not read in full; the first copy of the directory after a
change of settings lacks many accounts. «Overview» shows a banner for each alert and the menu marks
«Overview» on every page; both end with the cause. The role `admin` sees what the alert is about and a
link to the page where its cause is removed. The other roles see its name, since when it lasts and
«Tell an administrator». There is no history of the alerts; the events keep what happened.

| Page | Address | Shows |
|---|---|---|
| Sign-in | `/sign-in` | name, password and 2FA code in one form; the answer to a refused sign-in is the same whatever the cause. An administrator from the directory types the admin panel password in `vault` and `standalone` and the work password in `proxy` |
| Admin panel link | `/connect` | the name and the code of the one-time link of an administrator; then, in `vault` and `standalone`, the new admin panel password and its repeat (with a code of the authenticator app when one is already connected with a link); then, when no app is connected with a link, the QR code and the key for the authenticator application and the check of the first code |
| Your admin panel sign-in | `/account` | for an administrator from the directory: when the admin panel password was set, how the authenticator app was connected, and in `vault` and `standalone` the change of the admin panel password (the current one, a code of the app, the new one and its repeat). «Where you are signed in» lists the open sessions of the admin panel of this person, each other one with «End», and «End all others»; both ask for a fresh 2FA code. The name in the top line leads here; the emergency administrator, whose password and app are in the configuration file, sees the sessions only. While the admin panel password is past its age (`console_max_age`) or must be changed (an administrator asked for it, or it was found in the list of breached passwords with `breached_on_sign_in = "must_change"`), the sign-in leads here, every other page and form of the admin panel leads back here, and the page shows only why, the change of the password and the sign-out |
| Overview | `/` | the alerts that hold now, directory servers with «Check now» for the role `admin`, a warning while the directory refuses the service account and what it stops, a warning while a list of breached passwords by link is out of date, directory copy and an update on hold, password storage, blocks, applications, the ten latest events, settings weaker than recommended, a line that cannot be closed when the core runs on Windows; in `vault` and `standalone`, while a limit of the age of passwords is set, the passwords whose age ends soon and those whose age ended, with a link to their list; while a password must be changed or is in the list of breached passwords, «Passwords to change» with both numbers, each leading to the list with its filter |
| Users | `/users` | the accounts of the directory copies, 25 on a page: the first two fields of `[web.admin] user_fields` under the name, the applications, access, Insigno password, authenticator app, last sign-in; search by name (`q`), filters (`filter`: `blocked`, `disabled`, `no_password`, `locked`, and `no_totp` while an application asks for a 2FA code; in `standalone` `moved_no_password`, the moved users without a password, while there are any) with the number of accounts behind each, pages (`page`); in `vault` and `standalone` the button «Password age»; for the role `operator`, «Update now» for each application with a copy of the directory (the role `admin` has it on the page of the applications) |
| Password age | `/users/password-age` | in `vault` and `standalone`, any role: the passwords whose age ends within `expire_warning` or ended, those that must be changed and those found in the list of breached passwords (whatever their age) — the account with a link to its card, the kind (main, console or of an application, with the application), the state, the mark «In the breached list» and the date; the kind (`kind`: `main`, `console`, `app`) and the state (`state`: `expiring`, `expired`, `must_change`, `breached`) filter the list, each state with its number of passwords. Without a limit and without marked passwords the page says so and leads the role `admin` to the settings |
| Card of a user | `/users/card?account=<DN>` | the fields of `[web.admin] user_fields`, the applications and how the account is included in each, access in the directory and here, who blocked the account and why, temporary locks, Insigno password (where a moved password came from, «Must be changed» for one that breaks the rules or that an administrator or the list of breached passwords asked to change, «In the breached list» for one found in the list of breached passwords, each with what it means, and for a moved user without one until when signing in with the password of the directory server keeps it), the same marks on the admin panel password and on each password of an application, authenticator app, «Sign-ins» — the 20 newest sign-ins of the sign-in history (or of the event buffer while the history is not kept, with a note) with the application, the address, the result, the reason of a refusal and where a lock applies, and a link to all of them on «Events», the history the event buffer still holds; for the role `admin` with `[store]` the log of actions with personal data, five entries on a page (`log=<page>`) |
| Held update | `/sync?app=<profile>` | an update of a directory copy that is on hold: the number of users now and after it, the accounts that would lose access (the first 200) |
| Locks | `/locks` | for the role `admin`, the protection mode with «Turn on» or «Turn off» for the role `admin`; temporary locks of accounts and addresses; the form to lock an address or an account by hand for a chosen time with a reason (`operator`; an account with a role in the admin panel — `admin`); for the role `admin`, suspicious addresses and accounts with their score, last time and a link that fills the form; blocks set here with the reason, the author and the end; while the detector of unusual activity is on, the usual activity and «Learn again» for 1, 3 or 7 days (`admin`) |
| Events | `/events` | the 200 newest events, from the store where one exists, so they are there after a restart too ([vault.md](vault.md) «Sign-in history»), else from the buffer in memory; `show` selects a group: `sign-ins`, `blocks`, `passwords`, and for the role `admin` `attacks`, `administrators`, `service`. A row links to the sign-ins of its person and of its address. `sign-ins` selects from the sign-in history by the person (`account`), the address or the network (`address`), the application (`app`), the result (`result`) and the dates (`from`, `to`), or from the buffer with a note while the history is not kept; for the role `admin` the selection is downloaded as a CSV file with a 2FA code |
| Applications | `/apps` | the application (its name for people and the profile), port, the number of people, the directory copy with «Update now»; in `vault` the end of the transition period of applications with Insigno passwords |
| Application | `/apps/app?name=<profile>` | the settings with where each value comes from (secrets and decoy accounts hidden), who the application includes, the fields it sees and their rules, the technical login, in `vault` the transition period with its form (`admin`, fresh code); the people of the copy, 25 on a page (`page`), with search (`q`), access and how each is included; with a 2FA code, a link to the people without 2FA and, for passwords of the directory, a card when the application signs in again with a used code; the test of a search (`admin`) |
| New application | `/apps/new` | with `[web.admin] console_apps = true`, for the role `admin`: the name, the title, the port from `console_listen`, who is included (subtree, group, filter), the fields it sees, the 2FA code after the password (in `proxy` while the configuration file has a client of the user page) and the DN of its technical login |
| Changes of an application | `/apps/edit?name=<profile>` | for the role `admin`: the form of an application of the admin panel; for an application of the file with `profile.<name>.console = "edit"` (without it these keys change through the draft), the title, the directory group and the 2FA code after the password, and for `auth = "local"` the passwords it accepts (`password`), how a person gets the password of the application (`app_password`) and its age in days (`app_password_max_age`, 0 for no limit), each with where its value comes from and a button that returns the value of the file |
| Technical logins | `/apps/logins` | the technical login of each application: DN, where it is set, the last login and the refusals of the last day with the addresses they came from (the 10 latest), recorded since the start of the service; the password is never shown |
| Administrators | `/admins` | the accounts with a role in the admin panel, one table per role: access, the admin panel password (in `vault` and `standalone`: set or not), whether an authenticator app is connected with a link or an admin panel link is valid, the last sign-in to the admin panel; «Lost access»: the accounts that lost their role and keep traces of activity, with what happened (removed from the role group, disabled, ended or deleted in the directory), when, and the day their data are deleted |
| Settings | `/settings` | the values in force, for the role `admin` as a form: lifetime of one-time links; in `vault` and `standalone` also the password policy, the password generator, the texts of the user page and the address of its rules of use (`https://` only), and the state of the NT hashes, read-only (`docs/vault.md` «NT hashes»); the policy has the words of the organization a password must not contain: the rule, the words the core collected with the setting each comes from, read-only, and the field of the own words, one per line (`docs/vault.md` «Words of the organization»); in `vault` and `standalone`, unless `breached_check = "off"`, the policy also has the links to the lists of breached passwords (one per line), the hours between downloads and the entries taken of each list, and under the form the state of each list by its number and site, never its link, with «Download now» for the role `admin` (`docs/vault.md`); the policy also has what a sign-in with a password from the list of breached passwords does (accept it and ask for a new password, or accept it without a warning; while the configuration file asks for a new password at once, the page shows that without a field), the age of the Insigno password and of the admin panel password and how long before the end the warning starts, in days (0 for no limit), and a limit that is on carries the warning of NIST SP 800-63B-4 against regular changes; in `vault` and `standalone` also «Personal data»: the name of the data controller, the contact for questions about personal data and the terms in days, each with its bounds |
| Configuration of the service | `/settings/config` | for the role `admin`, with the server permission only: the findings of the check of the configuration (errors and warnings), then every key by its table, set or not, with its hint, its value, its origin (file, environment, console, default when absent) and «Change» for a key the admin panel sets; a secret shows «Set» or «Not set». Without the permission the page explains it and asks for it |
| Change of a key | `/settings/config/edit?key=<key>` | for the role `admin`, with the server permission: the field of the value with its hint, whether the key is critical or applies after a restart, the value in force and its origin, «Save», «Take out of the draft» and, for a value of the admin panel, «Return to the value of the file». After «Save» without the permission: the field with what was typed and the request |
| Draft of changes | `/settings/draft` | for the role `admin`: without the permission the number of changes, when the draft changed, «Ask to apply on the server» and «Delete the draft»; with it each key with the value typed and in force, the findings of the check, the keys changed in force since, and «Apply» or, with a critical change, «Ask to apply on the server»; the code of a request and the command for the server while it waits, then its answer |
| Data processing notice | `/privacy/notice` | where the personal data section works (docs/privacy.md «Where it works»), for the role `admin`, under the menu item «Personal data»: the version in force and how many people read it, why it is out of date, the draft texts in Ukrainian and English, the parts that the service fills in itself, what is not set of the name, the registered address and the contact of the controller, the publication of the next version (disabled until they are set), the links to the version to print and to who has not read it, and the export of the records of who read which version |
| Current version to print | `/privacy/notice/print?lang=uk\|en` | the version in force as people see it, in the chosen language, for people who cannot sign in: «Print» and «Save the file» (`GET /privacy/notice/file`, one HTML file) |
| Who has not read the notice | `/privacy/notice/unread` | the people who can sign in to the user page and have not read the version in force, by pages; how many people have access but cannot sign in to it; the address of the user page to send to people; «Export CSV» with a 2FA code |
| Preview of the notice | `/privacy/notice/preview?lang=uk\|en` | the next version of the notice as people will see it, in the chosen language |
| Data requests | `/privacy/requests`, `?state=closed` | for the role `admin`, the first tab of «Personal data»: the requests waiting for an answer with the terms to consider and to fulfill (a term that is near or passed is marked), or the closed ones with the decision; the button to register a written request |
| Data request | `/privacy/requests/request?id=<id>` | who sent it, what is asked, how it came, the comment, the terms; while it is open, the answer and «Done» or «Refuse»; for a copy, what to check, how the person receives the copy and for how many days (`privacy.copy_available_days`), the language of the copy, the 2FA code, «Form the copy» and «Refuse: identity not confirmed»; once closed, the decision and the state of the copy, and for a written request while the term runs the 2FA code and «Download the copy» |
| Planned deletion | `/privacy/planned`, `?postpone=<key>` | for the role `admin`, the second tab of «Personal data»: the time of the next pass, what will be deleted or anonymised in the next 7 days, whose and why, steps not run yet marked, postponements with their reason; «Postpone» opens the form with the number of days (up to `privacy.postpone_max_days`) and the reason; a held pass is announced at the top |
| Held deletion | `/privacy/planned/held` | the pass held over `privacy.mass_guard` accounts: the list of steps still due, each with «Postpone», the 2FA code and «Confirm the deletion» |
| Written request | `/privacy/requests/new` | the user name (an account without access too), what the person asks for, how the request came, the date of receipt (not later than today) and the comment |
| Data breaches | `/privacy/breaches` | for the role `admin`, the third tab of «Personal data»: the journal of data breaches, the latest learned first, with when each was learned, how many people it touches and the state: the hours left of the 72-hour countdown, «countdown ended» or «closed»; the button to record a breach |
| Data breach | `/privacy/breaches/breach?id=<id>` | while it is open, the countdown to the notification of the supervisory authority and what to do when it has ended; the facts as a form (what happened, when it was learned, what data, whose, how many people, the effects, the measures, the decisions on notifying the authority and the people, and why) with «Save»; the summary and «Close the breach»; once closed, the date and the summary, the facts still correctable |
| New data breach | `/privacy/breaches/new` | the same form, with the time of learning set to now |
| Compliance | `/privacy/compliance` | the fifth tab of «Personal data»: eleven items (ten in `proxy`, without the check of passwords against known leaks) with their state and what is missing, each that needs an action linked to the page of its fix; «Mark» for the backup; the export of the register of processing in the language of the page, with a 2FA code. The page blocks nothing |
| Log of actions | `/privacy/log` | the sixth tab of «Personal data»; where the section does not work, it opens from the alert on «Overview»: the last seal, the last check and what it compared, a warning without a directory for the seals, the first record that does not match with its person, and «Check now». For the role `admin` |
| Licences | `/licenses` | the licence of the program and of every third-party component built into the container, each with its full text. Any role; no menu item, the bottom line leads here |

An address the pages do not link (an unknown filter, a page number that is not a number, an account
the copies do not hold) answers «not found». Names and other values of the directory are shown as
text, never as markup.
An account is shown by its account name and its UPN: the directory copies hold no display names.
Without `[store]` the page of locks has no blocks, the page of administrators is empty and says
what administrators from the directory need, and the settings page shows the lifetime of links
from the configuration file.

An administrator from the directory signs in with an authenticator app connected with an admin panel
link, and in `vault` and `standalone` with the admin panel password the same link set (SPEC §32.1,
§32.2). An app connected on the user page does not open the admin panel; an admin panel link replaces it, and
the user page then asks for the code of the new one. The admin panel password differs from the work
password: an administrator never learns it, and a new admin panel link sets a new one. An
administrator without them cannot sign in; the 2FA of the admin panel cannot be switched off.

The card of a user with a role in the admin panel has the block «Admin panel sign-in»: the admin panel password
(set or not, in `vault` and `standalone`), how the authenticator app was connected and the valid
admin panel link. Only the role `admin` creates an admin panel link there and resets the authenticator app of
an account with a role; the link is shown once as the full address of the page `/connect` with the
code after `#`.

In `server.mode = "standalone"` the menu has the items Directory, Groups, Fields and Import, and the pages
below manage the own directory (SPEC §25.8). The list of users then shows the accounts of the whole
own directory, and its card of a user is the card of the directory. In `proxy` and `vault` these
addresses answer «not found». `<id>` is the entryUUID of a unit, a user or a group; `<name>` is the
attribute name of a custom field.

| Page | Address | Shows |
|---|---|---|
| Directory | `/directory?unit=<id>` | the tree of units with the number of users of each; the users and groups of the chosen unit, 25 on a page (`page`), selected by `show`: `all`, `users`, `groups`, `marked` (marked for deletion); the forms of a new unit inside (`open=new`), of renaming or moving the unit (`open=rename`) and of deleting an empty unit; check boxes for mass actions |
| Card of a user | `/directory/user?id=<id>` | access in the directory and here, Insigno password, authenticator app, the details with the custom fields, the groups (direct and through other groups), SSH keys, Linux fields, deletion, «Sign-ins» as on the card of a user with an account, and the history of changes; a user marked for deletion shows when the deletion becomes final and the restore; for the role `admin` the log of actions with personal data, five entries on a page (`log=<page>`) |
| Changes of data | `/directory/user/changes?id=<id>` | for the role `admin`, from «History» of the card: every changed field of the user with the value before and after, who changed it and when, 50 on a page (`before`); a password, 2FA and a password of an application show only that they changed |
| New user | `/directory/user/new?unit=<id>` | the form of a user: account (with the date of birth), contacts, work, access, Linux fields (with `[directory.posix] enabled`), custom fields |
| Change a user | `/directory/user/edit?id=<id>` | the same form with the values of the user |
| Groups | `/groups` | the groups of the whole directory, 50 on a page (`page`), with the unit, the number of direct members and the group number; search by the name or the description (`q`), `show=marked` for the groups marked for deletion |
| Group | `/groups/group?id=<id>` | the details with the custom fields of groups, the groups it is a member of, its direct members five on a page (`page`) with their numbers, also through member groups, adding and removing members, deletion (`open=delete`) and the history of changes |
| New group | `/groups/new?unit=<id>` | the form of a group: unit (the unit `groups` when there is one at the top), name, group number, description, custom fields |
| Change a group | `/groups/edit?id=<id>` | the same form with the values of the group |
| Fields | `/fields` | the custom fields of users and of groups with their type, properties and the number of entries with a value; the deleted fields with the number of values kept |
| Field | `/fields/field?name=<name>` | the form of the field and its deletion (`open=delete`) |
| New field | `/fields/new?kind=user` | the form of a new field of users (`kind=group` for groups) |
| Import | `/import` | the server of `[migration]`, the forms that check it or a file (LDIF or CSV, up to 10 MB), the result of the last import, and the passwords of moved users: their numbers and the last day passwords are kept at sign-in (docs/standalone.md «Import page») |
| Report of a check | `/import/check?id=<check>` | what the import would create, update, leave as it is and skip, with the reasons, the fields that are not moved and the password hashes that are not; the form of the import with the confirmation of this check |

Every page after sign-in ends with a bottom line: «Insigno ALDAP» and the version of the core and the link to
the licences. When `aldap-web` has another version, the bottom line shows it too («Admin panel
<version>») and the overview warns: build both images from the same source archive
(`docs/install.md`). The core tells its version to a signed-in administrator only; the sign-in
pages have no bottom line.

### Actions

A page offers only the forms the role of the administrator allows (SPEC §21.1); the core checks the
role again with every call.

| Action | Where | Form | Role |
|---|---|---|---|
| Block here, with a reason and an optional last day | card of a user | `POST /users/block` | operator; admin for an account with a role in the admin panel |
| Remove the block | card of a user | `POST /users/unblock` | operator; admin for an account with a role in the admin panel and for a block an administrator set |
| Remove a temporary lock | card of a user, page of locks | `POST /locks/remove` | operator; admin for a lock an administrator set by hand |
| Create a password link | card of a user (`vault`) | `POST /users/link` | operator |
| Cancel the valid password link | card of a user (`vault`) | `POST /users/link/revoke` | operator |
| Disconnect the authenticator app of a user | card of a user | `POST /users/app/disconnect` | operator |
| Remove the Insigno password of a user, while the user page takes the password of the directory (SPEC §35.7); not offered for an account with a role in the admin panel | card of a user | `POST /users/password/remove` | admin |
| Create a link for connecting the authenticator app | card of a user who signs in with the work password and a 2FA code (SPEC §35.4) | `POST /users/app/link` | operator |
| Cancel the valid link for connecting the app | card of a user | `POST /users/app/link/revoke` | operator |
| Require a change of the Insigno password, the admin panel password or the password of an application, with a confirmation (the applications stop accepting the current password at once; on an account with a role in the admin panel, the role `admin` only) | card of a user (`vault`, `standalone`) | `POST /users/require-change` | operator |
| Approve or reject a held update | page of the held update | `POST /sync` | admin |
| Set the end of the transition period, or return it to the configuration file | page of applications (`vault`) | `POST /apps/transition` | admin |
| Create an application; its technical password is shown once | new application | `POST /apps/new` | admin |
| Change an application of the admin panel, or the values of the admin panel over an application of the file | changes of an application | `POST /apps/edit` | admin |
| Reissue the technical password of an application of the admin panel, with a confirmation box | page of an application | `POST /apps/password` | admin |
| Delete an application of the admin panel, with a confirmation box | page of an application | `POST /apps/delete` | admin |
| Download an application of the admin panel as a table of the configuration file | page of an application | `GET /apps/toml` | admin |
| Close the notice of the values that do not apply | every page | `POST /console/notice/close` | admin |
| Remove from the admin panel the values set in two places | every page | `POST /console/notice/reset` | admin |
| Create the link that connects the 2FA of an administrator | page of administrators | `POST /admins/link` | admin |
| Change the settings | settings page | `POST /settings` | admin |
| Download the lists of breached passwords by link now (`vault`, `standalone`) | settings page | `POST /settings/breached/update` | admin |
| Read the configuration file again | settings page | `POST /settings/reload` | admin |
| Download the diagnostic file, with the permission of the server and a 2FA code | settings page | `POST /settings/diagnostics` | admin |
| Make a copy of the store now (`[store.backup] dir`) | overview | `POST /store/backup` | admin |
| Ask for the second key half of the store once more, with the permission of the server | overview, while the store is locked | `POST /store/unlock` | admin |
| Cancel the admin panel link of an administrator that is not used yet | page of administrators | `POST /admins/link/revoke` | admin |
| Start or stop the recording of the requests of an application, with the permission of the server | recording of requests (`GET /apps/record?app=<profile>`, from the page of an application) | `POST /apps/record/state` | admin |
| Download a file of the recording, with the permission of the server and a 2FA code | recording of requests | `POST /apps/record/file` | admin |
| Replay a file of the recording against its application, with the permission of the server | recording of requests | `POST /apps/record/replay` | admin |
| Save the draft of the notice | data processing notice | `POST /privacy/notice/draft` | admin |
| Publish the next version of the notice, with a 2FA code | data processing notice | `POST /privacy/notice/publish` | admin |
| Download who read a version, or which versions a person read (CSV), with a 2FA code | data processing notice | `POST /privacy/notice/acknowledgements` | admin |
| Download who has not read the version in force (CSV), with a 2FA code | who has not read the notice | `POST /privacy/notice/unread` | admin |
| Register a written request | data requests | `POST /privacy/requests/new` | admin |
| Close a request as done or refused, with the answer | data request | `POST /privacy/requests/close` | admin |
| Form the copy of data of a request for a copy, with a 2FA code | data request | `POST /privacy/requests/copy` | admin |
| Download the copy of a written request, with a 2FA code | data request | `POST /privacy/requests/copy/file` | admin |
| Postpone the next step of the deletion of an account, with the reason | planned deletion | `POST /privacy/planned/postpone` | admin |
| Confirm a held deletion, with a 2FA code | held deletion | `POST /privacy/planned/held/confirm` | admin |
| Record a data breach | new data breach | `POST /privacy/breaches/new` | admin |
| Change the facts of a data breach | data breach | `POST /privacy/breaches/save` | admin |
| Close a data breach with a summary | data breach | `POST /privacy/breaches/close` | admin |
| Download the register of processing, with a 2FA code | compliance | `POST /privacy/compliance/register` | admin |
| Download the selected sign-ins as a CSV file, with a 2FA code | events, `sign-ins` | `POST /events/export` | admin |
| Mark the backup of the store as made | compliance | `POST /privacy/compliance/backup` | admin |
| Check the log of actions with personal data and its seals | log of actions | `POST /privacy/log/verify` | admin |
| Create a unit inside | directory (`standalone`) | `POST /directory/units` | admin |
| Rename or move a unit | directory (`standalone`) | `POST /directory/units/change` | admin |
| Delete an empty unit | directory (`standalone`) | `POST /directory/units/delete` | admin |
| Disable or delete the chosen users | directory (`standalone`) | `POST /directory/bulk`, then `POST /directory/bulk/run` | operator; admin to delete |
| Create a user | new user (`standalone`) | `POST /directory/user/new` | operator |
| Change a user | change a user (`standalone`) | `POST /directory/user/edit` | operator |
| Enable or disable a user | card of a user (`standalone`) | `POST /directory/user/access` | operator |
| Add a user to a group or remove it | card of a user (`standalone`) | `POST /directory/user/groups` | operator |
| Add an SSH key (`open=key`) or remove one | card of a user (`standalone`) | `POST /directory/user/keys`, `POST /directory/user/keys/remove` | operator |
| Delete a user (`open=delete`) | card of a user (`standalone`) | `POST /directory/user/delete` | admin |
| Restore a user | card of a marked user (`standalone`) | `POST /directory/user/restore` | admin |
| Create a group | new group (`standalone`) | `POST /groups/new` | admin |
| Change a group | change a group (`standalone`) | `POST /groups/edit` | admin |
| Add a member to a group or remove one | group (`standalone`) | `POST /groups/members` | operator |
| Delete a group (`open=delete`) | group (`standalone`) | `POST /groups/delete` | admin |
| Restore a group | marked group (`standalone`) | `POST /groups/restore` | admin |
| Add a field | new field (`standalone`) | `POST /fields/new` | admin |
| Change a field | field (`standalone`) | `POST /fields/field` | admin |
| Delete a field (`open=delete`) | field (`standalone`) | `POST /fields/delete` | admin |
| Restore a field | fields (`standalone`) | `POST /fields/restore` | admin |
| Check the server of `[migration]` | import (`standalone`) | `POST /import/server` | admin |
| Check a file | import (`standalone`) | `POST /import/file` (`multipart/form-data`: the token first, the file at most 10 MB) | admin |
| Import a check | report of a check (`standalone`) | `POST /import/run` | admin |
| Change the last day passwords of moved users are kept, or return it to the configuration file | import (`standalone`) | `POST /import/capture` | admin |

- Every form carries the token of the session in a hidden field; a form without it, with another
  token or without a session changes nothing (section «Forms»).
- A sensitive action (`docs/web-api.md`) whose last 2FA check is older than `[web.admin]`
  `step_up_after` leads to a page that asks for a 2FA code. The form of that page carries the
  values of the action; the code is checked first, then the action runs. A value that is not six
  digits is not sent to the core. A refused code shows the page again with the same values.
- «Settings» has the choice of the password people sign in to the user page with (`vault` only). The
  risk of the password of the directory (docs/vault.md) stands under the choice where it can be made
  and while that password is in force.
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
  it (shown when the browser can copy). When the core knows the address of the user page
  (`[web.portal] base_url` of the core, `docs/config.md`), a password link is shown and copied as
  a full address that ends with `#` and the code; without that key, as the code alone. A link for
  an administrator is always a code: it is entered in the admin panel itself.
- The settings form stores only what differs: a value left as it was keeps what the storage
  holds, a value equal to the configuration file is not stored. In `proxy` the form has the
  lifetime of links alone.
- A saved link to a list of breached passwords may carry a token: the core shows it as
  `https://<host>/…`, and the form keeps that line as it is to keep the link. Such a line keeps
  only the link in force on the same line; elsewhere the page asks for the full link. The
  shortened links of the configuration file, all of them in their order, return to the file.
  A message under the field names the line, never the link.
- In `server.mode = "proxy"` the forms about Insigno passwords do not exist: their addresses answer
  «not found».
- The recording of requests lists the files by their number (0 is the file being written) with
  the size and the time of the last change; no page shows a path. Without `record.file` the page
  says so and offers nothing to start. A replay shows how many searches were answered as
  recorded and, for each other one, the search and what differs.
- A file of the recording and the diagnostic file come as an attachment, not kept by the browser
  (`Cache-Control: no-store`), under `Content-Security-Policy: sandbox`. The people they name get an
  entry «Export to a file» in the log of actions with their data (docs/web-api.md «Service,
  recording and diagnostics»); the page of the recording says so under the list of files.
- A form of level 3 sent without the permission, from a page opened earlier, changes nothing: the
  page says that the action needs the permission of the server.

Permissions of the admin panel (SPEC §32.11, docs/web-api.md «Permissions of the admin panel»):

- What the configuration file gives, the file decides; what it does not give, the admin panel decides.
  On the settings page a key of the file has its value and «Set in the configuration file» in place of a
  field, unless its group is in `[web.admin] console_edit`; a key of the environment the same, always. A
  value saved in the admin panel earlier is named under the value in force («Saved here: … Does not
  apply.»). A group with no key the admin panel decides has «Read only», and with no such group the page
  has no form.
- A value kept in the store that does not apply is listed in a notice at the top of every page,
  with the setting of the configuration file that lets it apply, and, for a key set in two places, with
  what decides; for the end of a transition period it has both dates. An administrator closes the
  notice, or removes the values set in two places; a new such value opens it again. «Overview» names the keys the
  admin panel decides although the file gives them too.
- The list of applications says where each comes from and what the admin panel may change in it.
  «Create an application» is there with `console_apps = true`, for the role `admin`.
- The technical password of an application of the admin panel is shown once, on the page that
  follows the creation or the reissue; the page is not kept by the browser
  (`Cache-Control: no-store`), and no address shows the password again. A password set in the
  configuration file has no reissue.
- Reissuing a password and deleting an application need the confirmation box ticked; the form
  without it changes nothing.
- With `console_read_only = true` the texts of the data processing notice are shown, not changed; the
  next version is published with the default texts.

Own directory (`standalone`):

- Every change of the directory is a sensitive action. Deleting a user, a group, a unit or a
  custom field and a mass action
  ask instead for a 2FA code in the confirmation itself when the last 2FA check is older than
  five minutes, or than `step_up_after` when it is shorter. A right code starts these five minutes
  again; a wrong one counts as a failed sign-in.
- While no code is needed, the top line shows for how long («No 2FA code needed for 4:12»). The
  script counts it down every second and hides it at zero; without the script the page shows the
  time left when it was loaded.
- A mass action always shows the users it would change, then runs on exactly that list: when any
  of them changed in between, nothing runs and the page shows the new list. The confirmation holds
  15 minutes. The check boxes choose the users of the page shown.
- The form of renaming or moving a unit says how many entries change their DN. A change of a user
  that changes its DN (the account name or the unit) shows the old and the new DN, and nothing is
  stored until it is confirmed.
- A unit that is, or holds, the search base of a profile is not renamed, moved or deleted; the
  page names the profiles.
- A refused form of a user or a group is shown again with every value and the message next to the
  field. When another administrator changed the entry while the form was open, the form keeps the
  values and names the fields that changed; the next save stores them.
- A rename or a move of a group shows the old and the new DN first, like a change of a user. The
  group every user is in by `directory.posix.primary_group` is not renamed from the admin panel.
- A member is added by the account of a user or the name of a group; the field suggests the users
  and groups of the first pages that are not members yet and not groups this one is in. A name
  that is unknown, belongs to both a user and a group, is a member already or would put a group
  inside itself is named under the field.
- A new type of a field with values is confirmed on its own page with the number of entries with
  a value; when any value does not fit the new type, nothing changes and the form says how many do
  not. Turning on «Required» or «Unique» while entries break it is refused the same way. Deleting a
  field with values names their number; when it changed meanwhile, the page shows the new one.
- A field that is deleted keeps its values hidden; the restore brings it back with them, unless
  «Required» or «Unique» no longer holds for them.

## User page

SPEC §22. The user page works in `server.mode = "vault"` and `"standalone"`, and in `proxy` with a
profile that checks a 2FA code before the password of the directory (SPEC §35.5): there it has the
sign-in, the connection of the app and its state, and the pages of Insigno passwords, passwords of
applications and password links are «not found». The calls behind it are in
`docs/web-api.md`. The pages show the name of the organisation and the contacts of the IT support
from the settings of the admin panel, and the name of the product, Insigno.

The top line holds the lettering «Insigno» with the name of the organisation under it; both lead to
the account page. On the steps of the sign-in it holds the name of the organisation alone, which
leads to the sign-in page, and the card begins with the lettering and a line under it: «Sign-in for
work applications» in `vault`, «Work account» in `standalone`, or the text of `[web.portal] subtitle`
(`uk`, `en`; a language without a text takes the one of the mode).

### Look of the user page

`[web.portal] style`, `color` and `background` choose the look from ready values (SPEC §40,
`docs/portal-look.md`): 2 styles, 13 colours and 9 backgrounds, each with a light and a dark form.
The default is `plain`, `blue`, `soft`.

- `plain` («Plain») has flat cards on the chosen background. `glass` («Glass») has cards of frosted
  glass on a wall of the chosen colour, with the label of a field inside it. The pages, the texts and
  the order of the fields are the same.
- `background` has an effect with `plain` only. With `glass` it is kept and works again after the
  return to `plain`; `aldap check` says nothing about it.
- In `glass` a card is opaque when the browser cannot blur what is behind it, and when the system of
  the person asks for less transparency or more contrast; with more contrast the fields and the
  buttons also have a visible border.
- An administrator changes the style, the colour and the background in the settings of the admin panel
  (group `portal`), where each value has a sample, or with
  `aldapctl settings set`. The page follows within half a minute, without a restart. In `proxy`
  the group works when the mode has a user page.
- The core sends the names of the values, and the page writes them as attributes of `<body>`. A
  name the page does not know becomes the default one. Nothing the browser sends changes them, and
  there are no inline styles.
- Both steps of the sign-in have the name of the organisation in the middle and a card on a strap,
  which begins with the lettering «Insigno» and the line `subtitle`, both in the middle of the
  card. The other pages have the lettering on the left, the name of the organisation under it and
  no strap; after the sign-in the mark stands beside them, in the colours of the main button.
- Own colours, images, fonts, CSS and HTML are not settings.
- The rules of the look are in the style sheet of the site under classes the admin panel does not have.

### Installing the user page

`[web.portal] install = true` offers a signed-in person to install the user page as an application of
a phone or a computer (SPEC §41.5). It is `false` by default; an administrator changes it in the
settings of the admin panel («Offer installing as an application», group `portal`) or with `aldapctl settings set`. The page follows within half a minute,
without a restart.

- **What a person sees.** The account page has the row «Install Insigno on this device» at its end.
  The script shows it when the browser says that it is ready to install; the button «Install» opens
  the question of the browser itself. On an iPhone or an iPad the row says what to tap instead. There
  is no row without scripts, in a browser that cannot install a page and in the window of the
  application itself. No other page offers anything, and nothing pops up.
- **What the installed page is.** The same page in a window of its own, with its own icon. The
  sign-in, the sessions, 2FA and the trusted browsers are the same. A system may give the application
  a store of its own: then it is a separate sign-in and, for «Trusted browsers», a separate browser.
- **What it is not.** The page has no program that runs in the background (a service worker): it does
  not open without a network, keeps nothing more in the browser and tells nothing while it is closed.
- **The description of the application**, `/manifest.webmanifest`, is open without a sign-in, as the
  browser reads it. It holds the name «Insigno», the addresses, the look of the window and the icons,
  and nothing of the settings. With `install = false`, and while the core does not answer, it is
  «not found».
- The browser may offer the installation in its own menu on every page of the user page, before the
  sign-in too: that belongs to the browser.
- The admin panel cannot be installed: it has no description of an application.
- After `install = false` the applications people have installed go on working: each is a window with
  the same address. They are removed on the device.

### Pages of the user page

| Page | Address | Shows |
|---|---|---|
| Sign-in | `/sign-in` | name and password; the name a link to «Change password» carries after `#` (docs/vault.md, «The link to «Change password»») is in its field; the hint under the name (`[web.portal] username_hint`, below) and the one under the password, which says which password the page takes now. An account with a role in the admin panel and no authenticator app connected with an admin panel link gets, after a right password, the page «An authenticator app is needed», which asks to get a link from an administrator; it is not counted as a failed sign-in. Where people sign in with the work password and a 2FA code (SPEC §35.4) the code is on the same screen, with a hint when to leave it empty: in `vault`, when no app is connected; while the window of `self_enroll_until` is open, to connect the app in the next step; otherwise the field is required. Below is the link to «Connecting the authenticator app with a link»; in `proxy` there is no link to setting a password |
| 2FA code | `/sign-in/code` | the second step of the sign-in of an account with an authenticator app: the code, «Sign in with another account», the contacts of the IT support |
| Setting a password | `/set-password` | step 1: the name and the code of a password link; a password link leads here with its code after `#` |
| New password | `/set-password/new`, `/new-password` | the rules of the password policy in force with the full list of symbols and the words of the organization found while the password is typed, the new password and its repeat. The first address is step 2 of a password link; the second one is for an account that signed in with its work password during a transition period, or whose password must be changed (with the reason above the form) |
| Connecting the authenticator app with a link | `/connect-app` | three steps for a person who signs in to applications with the work password: the name and the code of the link (a link leads here with its code after `#`), the work password (`/connect-app/password`), the QR code, the key and the first code (`/connect-app/confirm`). The data processing notice the person has not read comes after the first step (`/connect-app/notice`). A repeated «Connect» says that the link is used up and what to do |
| Account | `/` | access to the work applications, when the password was changed, whether an authenticator app is connected, the ways to the two pages below, «Where you are signed in» (the open sessions of this page: browser and system, address and time of the last action, time of the sign-in; «End» at every other one and «End all others» lead to `/sessions/end`, which asks for the password and, when 2FA is connected, a code), sign-out; while a limit of the age of passwords is set (SPEC §31.9), until when the password is valid, and within `expire_warning` a banner with the date and the way to change it; for each password of an application, until when it is valid, a mark while its age ends soon, and once it ended a mark and the note that the application no longer accepts it; a banner while the Insigno password is in the list of breached passwords, with the way to change it; for a password of an application «In the breached list» with the advice to set or create a new one, and «Must be changed» with the note that the application no longer accepts it; where the personal data section works (docs/privacy.md «Where it works») also the banner «There is an answer to your request» until the answer is opened, «Data requests» (the requests of the person and «Send a request» while a type is free) and «Changes of your data» (one row per day and kind for the last `privacy.change_notice_days` days: changed, deleted, processing restricted; who made a change is not shown, and the actions of the person are not listed) |
| Changing the password | `/password` | the current password, the 2FA code of an account with an authenticator app, the rules, the new password and its repeat; without a session the sign-in comes first and leads back here |
| Connecting an authenticator app | `/app` | the QR code, the address for an application on the same device, the account name and the key to type; then the password and the first code of the application. After a sign-in without a code in the window of `self_enroll_until` the page is the next step of the sign-in: it says why, creates the key with «Connect» and asks for the first code alone; then the person signs in again |
| New SSH key | `/keys/new` | the public key (one line of a file ending in `.pub`), the accepted kinds, the current password and the 2FA code |
| Removing an SSH key | `/keys/remove?key=<fingerprint>` | the key, the question, the current password and the 2FA code |
| Changing the details | `/details` | the fields of the directory the person changes, with their values, the current password and the 2FA code |
| Data processing notice, step of the sign-in | `/sign-in/notice` | the version in force that the person has not read yet: who processes the data, what for, on which legal ground, which data, who receives it, how long it is kept, the rights of the person and whom to ask; «I have read it» and sign-out. It comes after the 2FA code and before a password that must be set; the account page opens only after it |
| Data processing notice | `/notice` | the version in force, after the sign-in; without it, and before the first version, the answer is that of a page that does not exist |
| New data request | `/requests/new` | the four types (a copy of the data, correcting, deleting or restricting, an objection); a type that waits for an answer is disabled; the comment, required for every type except a copy |
| Data request | `/request?id=<id>` | the type, when it was sent, the comment of the person; while it is open, the date by which the answer appears; then the date of the answer, the decision, the answer, where to write when the person disagrees and that a complaint can go to the personal data protection authority or a court. A ready copy of data: when the request was sent, when the copy became ready, until when it can be downloaded, that it is downloaded once, the current password, the 2FA code when connected and «Download the copy» (`POST /request/copy`); then whether it was downloaded or its term passed. A request of another person is «not found» |

In the password link flow the person who has not read the version in force reads it after the
name and the code of the link and before the new password (`POST /set-password/notice`). A
published version is read once by each person; a new version is read at the next sign-in.

The bottom line holds «Data processing notice» on the pages after the sign-in while a version is in
force, and on every page «Rules of use» when `[web.portal] terms_url` (or its value in the settings of the admin panel) is set.
The licences are in the admin panel only. The link to the rules leaves the site
with `rel="noopener noreferrer"`; only an `https://` address is accepted, by the configuration and
by the form of the admin panel. The user page shows no version.

- A refused sign-in reads the same whatever its cause: a wrong name or password, a lock, a block, a
  disabled account. A refused password link reads the same for a wrong code, another account, a
  used or expired link and an account without access. Neither page tells whether an account exists.
- A person who signed in with the work password sees the state of the authenticator app and no Insigno
  password; the pages of passwords and of passwords of applications are «not found». In `proxy` such
  a person has the data requests, the changes of the data and the notice like everybody in `vault`;
  the copy of data is downloaded with the work password and the 2FA code, and when the directory
  does not answer the page says so and the copy waits. In `vault` this session shows no requests.
- With `[web.portal] password = "directory"` (`vault`, docs/vault.md «The user page with the password
  of the directory») a person without an Insigno password sees the whole page: passwords of applications,
  requests, inactivity. The account page says that the person signs in with the work password and
  offers «Create a password» (`/password`); nothing waits for it. That page says that an Insigno
  password replaces the work password here and in the applications that take it, and that only the IT
  support undoes it. Every change is confirmed with the work password and the 2FA code; the work
  password itself is refused as a new one. `/app` stays «not found»: the app is connected with a link
  or in the window.
- **Names of passwords.** The password of the directory has one name on the user page and in the
  admin panel, `[web.portal] directory_password_name` («What to call the password of the directory» in the
  settings of the admin panel): `work` («work password», the default for every directory), `computer`,
  `mail`, `computer_mail`, `remote_desktop`, `vpn` or `wifi`. Choose the place where people already
  type that password. There is no own text: the name stands in many sentences, in two languages. The
  password Insigno keeps has one name too, on the user page and in the admin panel: the Insigno password
  (docs/vault.md, «Insigno passwords»); the name has no setting. In `standalone` the key has no
  effect, and the Insigno password is the password of the work account.
- **The hint under the password** follows the state of the service and has no setting: only the
  Insigno password, either of the two (a transition period, or the password of the directory
  with a 2FA code), or the password of the directory alone (`proxy`). It is the same for a name that
  exists and one that does not.
- **The hint under the user name** is `[web.portal] username_hint`: `computer` (the same one as for
  the work computer; the default when every directory has `kind = "ad"`), `support` (the name IT
  support gave; the default otherwise), `apps`, `none`, or `custom` with `username_hint_text = { uk =
  "…", en = "…" }`. The ready ones do not show what a user name looks like, and no page before the
  sign-in has an example of one: these pages are open to everybody, programs that guess names
  included. An own text with the name of an account of the directory copy is saved only after the
  administrator confirms that name; a text of the configuration file gets a warning on the overview.
- A password is never written back into a page: after a refusal both password fields are empty.
  The user name stays in its field.
- A password the policy refuses returns the «New password» page with every broken rule marked;
  the link stays valid.
- After a password is set the person signs in again with it; every earlier session of the account
  has ended.
- An account that signed in with its work password during a transition period sees the
  «New password» page alone until the password is set.
- An account whose password does not meet the password rules (kept from the directory it was
  moved from, docs/standalone.md «Passwords at sign-in») sees, after the sign-in and the 2FA code,
  only the «New password» page with the note that the password must be changed and that work
  applications accept the current one until then.
- An account whose password is past its age (`max_age`, SPEC §31.9) signs in with it and the 2FA
  code and sees only the «New password» page, with the note that work applications no longer
  accept the password. The same holds for a password an administrator asked to change or that was
  found in the list of breached passwords with `breached_on_sign_in = "must_change"`; the note
  says which.
- While the core does not answer, or runs in `server.mode = "proxy"` without a profile that checks a
  2FA code, the pages say that the
  service is not available and show no form.
- Every step but one works without the script: the code of a link can be typed by hand, and the
  core checks every password whatever the page showed. A password for an application needs the
  signature of the browser («Session of the user page»).

- An account with an authenticator app signs in in two steps. The session of the first step
  opens nothing but the page of the code; a right code replaces it with a new session. «Sign in
  with another account» ends it.
- A change of the password asks for the current password and, with an authenticator app, for its
  code. A wrong current password and a wrong code read the same. After the change every session
  of the account has ended, this one included: the person signs in again.
- The secret of an authenticator app is shown once, in the answer of the form that created it:
  as a QR code (an image inside the page), as an `otpauth://` address and as a key in groups of
  four characters. The address `/app` itself shows no key and leads to the account page, or, as a step
  of the sign-in, starts the connection. After a
  refused password or code the secret is not shown again; the person enters the next code of the
  application or starts again, which makes a new secret. The application is connected by the
  password and the first code together. An entry in the application is named «Insigno» and the
  account name. An entry connected under another name keeps that name and works on.
- An account with a connected authenticator app is not offered a second one; the app is
  disconnected by an administrator in the admin panel.
- An account with a role in the admin panel connects no app on this page: its app is the one connected
  with an admin panel link, and the account page says so. A password link of such an account asks for a
  code of that app. When the apps of the admin panel and of this page became one at an upgrade, the
  account page says so once; «Close» (`POST /totp/merged`) removes the notice.

In `server.mode = "standalone"` the account page of a user of the own directory also shows:

- the display name next to the account name;
- «SSH keys», with `[directory.posix] self_service_keys = true` only: each key with its kind,
  comment, fingerprint and the day it was added, «Remove» for each and «Add a key»;
- «Details you can change»: the custom fields of users marked «The user changes it» in the admin panel
  (`self_service`), with their values and «Change the details». Without such fields the section
  is absent.

Each change is confirmed with the current password and, with an authenticator app, its code; a
wrong password and a wrong code read the same and count as failed sign-ins. A key or a value that
is refused is named next to its field, the form keeps what was typed, and the code stays valid
for the next try. When the entry was changed in the admin panel while the person was editing, the
details form says so, keeps the typed values and shows the current version. The history of the
entry in the admin panel names the person. In `vault` these addresses answer «not found», and so do
they for a person whose account is not a user of the own directory.

### Session of the user page

SPEC §36.6: a cookie taken out of the browser stops working soon, and it is not enough for an action
that acts as a second factor. The core checks everything; the page only passes it on.

- Every page of a signed-in person extends the session and replaces its cookie. The previous cookie
  works for 30 seconds more and extends nothing; its use after that ends the session for everybody
  who has it (`web_session_ended`, reason `old_cookie`, level `high`, a notification). Several tabs,
  the button Back and a page whose answer was lost do not end the session. Nothing of this needs a
  script.
- The session is not bound to an address: a telephone changes it between networks.
- When the sign-in form is sent, the script creates an ECDSA P-256 key whose private half cannot be
  exported, keeps it in IndexedDB (database `aldap-page`) and sends the public half with the form. A
  browser without scripts, or one that cannot keep a key within three seconds, signs in without it.
- «Create the password» and «Save the password» for an application are signed with that key: the
  page carries a one-time challenge (10 minutes), the script signs it together with the action and
  the application, and the core takes the signature once and only from the address of the sign-in
  (IPv6: its `/64` network). A signature the key did not make ends the session (`proof_failed`,
  level `high`).
- Without the key, without scripts and after a change of the network the page says what to do and
  offers «Sign in again»; no password is lost and nothing is created. Revoking a password needs no
  signature.

### Trusted browsers

SPEC §39.2, `[trusted_browsers]` in [config.md](config.md); what is kept about a person is in
[privacy.md](privacy.md) «Trusted browsers». In the mode `learn` (the default) nothing changes for the
person: the name, the password and the 2FA code are asked as before.

- After a sign-in with the password and the code the core records the browser and tells the page that
  the key of this session is kept, and until when. The script notes this next to the key in IndexedDB
  (`aldap-page` for the user page, `aldap-console` for the admin panel), and the next sign-in sends the
  same key. Every other key belongs to its session and is removed a day after its last use.
- One browser has one key at each address; it serves all accounts that sign in from it, and each
  account has its own record.
- A sign-in without 2FA, without scripts, of the emergency administrator or, on the user page, before
  the person has read the notice records nothing; so does one over `max_per_account`. The sign-in
  itself goes on in every case.
- The sign-in page of the admin panel says under the form that the browser is kept; it does not for the
  emergency administrator and in the mode `off`.
- A private window, clearing the data of the site and a browser without IndexedDB lose the key: the
  next sign-in is a new browser. ⁉️ Safari may remove the data a script stored for a site that the
  person has not used for seven days; this could not be checked here.
- In the mode `off` no browser is recorded; a kept key goes a day after its last use, and the core
  forgets the browsers recorded before after `idle`.

Only Chromium is tested automatically (`make browser`). To check by hand in Firefox and Safari before a
release: sign in twice with a 2FA code; in the developer tools the store `keys` of the database has one
record with the same `id` after both sign-ins; the copy of data of the person lists one browser.

### Requests to confirm a sign-in

SPEC §36.3. The page «Sign-in requests» (`/approve`) exists for people with an application whose
`second_factor` is `approve` or `totp_or_approve`; the home page shows how many requests wait.

- Every request has the application, the address the sign-in came from, the time and the buttons
  «Confirm», «Decline» and «This was not me». Where people sign in on the server of the application, the
  address is that of the server, and the page says so.
- An answer is signed by the key of the browser and accepted only from the address of the sign-in to
  the page. A session without a 2FA code sees no requests; the page offers to sign in again.
- `<base_url>/approve#<id>` opens one request after the sign-in. The link confirms nothing by itself:
  a mailbox often opens with the very password the attacker has.
- **The list renews itself** while the page is open. The script loads the picture
  `/approve/changed?seen=…` every 3 seconds: `204` when nothing changed, a picture of one pixel when the
  list changed or the session ended, and then the page is opened again. The page has no `connect-src`,
  and the script makes no requests of its own. None of these requests extends the session, so a page
  left open is signed out after `session_idle`.
- For 700 ms after such a renewal a press on a button does nothing: it was meant for the request that
  stood there before.
- Without scripts the page shows the requests and the button «Refresh»; an answer needs the script.
- **Notifications of the browser** are shown only while the page is open and only after the person has
  allowed them with the button of the page. They name the application, not the address. No push service
  of a browser vendor is used. Browsers of phones do not show them (`new Notification()` needs a service
  worker there), and in a tab that has been in the background for long the timers of the browser are
  slow, so a notification may come late or after the request ended.

- A request of an application whose `approve_by` does not name `portal` has no buttons: the page names the
  systems that take the answer. The same holds for sign-in opened ahead; a sign-in that is open can be
  closed on the page always.
- **Sign-in opened ahead** (`approve_mode = "ahead"`, SPEC §36.5). The page has every such application
  with the button «Open sign-in» and for how long it opens, then until when it is open and the button
  «Close»; below them the sign-ins of the last 24 hours with «This was not me», also those refused because
  sign-in was not open («There was an attempt to sign in»). Opening, closing and «This was not me» are
  signed as an answer is. The home page names the applications and leads here.

`make browser` runs `TestBrowser_Approvals`, `TestBrowser_ApprovalsAhead`, `TestBrowser_ApprovalNotifications` and
`TestBrowser_ApprovalsWithoutScripts` in Chromium. To check by hand in Firefox and Safari before a
release: open the page, sign in to the application, see the request appear within a few seconds,
confirm it; then the same with «This was not me» and with a request that expires on the open page.

### Connected systems

SPEC §36.7. The home page of a person whose applications ask for a confirmation lists the systems of the
organization that show them the requests ([trusted-system.md](trusted-system.md)): the name of the API
token, whether the system also takes the answer, and what it is told about the person besides the
request.

- A system the administrator connected (`identify_by` is not `pairing`) is listed without buttons.
- «Connect» asks for a 2FA code, signs the name of the system with the key of the browser and shows an
  8-character code once, with a button that copies it. The person types the code in the system within 10
  minutes. A newer code for the same system replaces the older one.
- «Disconnect» asks to confirm and needs neither a code nor a signature: it only takes something away.
  From then on the system sees no requests of the person, and its answers are refused.
- Without 2FA the page says to connect the authenticator app first. A person whose account has no
  constant identifier is not offered to connect a system.

`make browser` runs `TestBrowser_Systems` in Chromium. To check by hand in Firefox and Safari before a
release: connect a system with a code, see the system listed with today's date, disconnect it.

### What the script adds

Each of these is in the page hidden and appears only when the script runs, so a page without the
script offers nothing that cannot work.

- **Installing the page** («Installing the user page»). The script keeps the browser from offering it
  on its own, on every page, and shows the row on the account page when the browser is ready.
- **Code of a password link.** The code after `#` in the address is put into its field, unless
  the person has typed one, and removed from the address and from the history of the browser. The
  page says «Code received from the link» until the field is changed. The part after `#` is never
  sent to the server with the address.
- **Showing a password.** A button in a password field shows what is typed and hides it again.
  Every shown password is hidden before its form is sent.
- **A form is sent once.** A second press while the answer is on its way does nothing.
- **Live check of the rules.** While the person types, the rules about the length, an uppercase
  and a lowercase letter, a digit, a symbol and the allowed characters are marked as met, and the
  current length is shown. The check uses the same classes of characters as the core. It is a
  hint: the core decides when the form is sent, and the rules a browser cannot check (known leaks,
  earlier passwords, the user name) are checked by the core only.
- **Password generator** (SPEC §18.6). It needs the random number source of the browser
  (`crypto.getRandomValues`, without modulo bias) and is not offered without it. A generated
  password is entered in both fields, shown, and can be copied; it reaches the server only with
  the form. Two kinds, the one from the settings first:
  - words: the number of words from the settings, each with a capital first letter, one separator
    out of `- . _ + =` for the whole password, two digits at the end. Words are added while the
    password is shorter than the minimum length. The kind is not offered when such a password
    cannot fit the maximum length;
  - random characters: the length from the settings, within the bounds of the policy, without
    `l I O 0 1`, always with an uppercase and a lowercase letter, a digit and a symbol out of
    `!#$%&*+-.=?@_`.

  A generated password meets the policy in force and does not contain the user name the page
  knows.

The words come from `internal/web/portal/words.txt`: 7 776 English words of three to nine
letters, written for the project and covered by its licence. `TestWordList_Properties` checks the
number, the alphabet, the length and that no word repeats. The list is part of the «New
password» page; the browser makes no extra request for it.

The script is tested as the pages use it: the tests load the HTML the server wrote into a
stand-in for a browser (`internal/web/webtest/dom.js`) and run the script in `node`, which
`make test` therefore needs. `TestStage25b_GeneratorMeetsPolicy` generates passwords of both
kinds for every combination of the rules and checks each with the policy code of the core.

`make browser` runs the link to «Change password» with the name after `#` in a real Chromium
(`TestBrowser_LoginLink`, build tag `browser`): the user page of a stand-in core over TLS, the
browser driven over the DevTools protocol on a pipe, with no library (`internal/web/webtest`). It
checks that the name reaches the field and leaves the address through the redirect to the sign-in,
that the password and the 2FA code lead to «Change password», that the server never sees what
follows `#`, and the cases of a wrong name, markup, a password in the link, no scripts and the
password link page. The same target runs the key of the admin panel session (`TestBrowser_Console*`)
against a stand-in core that checks the key as the core does: the key in IndexedDB is private and
cannot be exported, the pages sign and get a new cookie, a refused signature leads to the sign-in,
a cookie carried to another profile cannot extend the session, the sign-in without scripts and in a
browser without IndexedDB, and the request for the server permission signed by the page and, without
scripts, refused as unsigned. `TestBrowser_Page*` run the user page: every page replaces the cookie,
a password for an application is signed once by a key that cannot be exported, a cookie carried to
another profile cannot create one, and the sign-in works without scripts and without a store for
the key. `TestBrowser_Install` reads what Chromium says about the description of the application and
gives the page its readiness to install.
`ALDAP_CHROMIUM` names the browser when it is not on `PATH` as `chromium`, `chromium-browser` or
`google-chrome`. It is not a step of `make ci`; it runs before every change of the script or of the
sign-in pages.

## Running in containers

`build.sh --dhi` builds two images from one `Dockerfile` (`--plain` builds them from public
images, for local tests only):

| Image | Holds | Starts |
|---|---|---|
| `aldap/aldap` | the core: `aldap`, `aldapctl` | `aldap run` |
| `aldap/aldap-web` | the web container: `aldap-web` and nothing of the core | nothing by default: the role is named, `command: ["admin"]` |

The image of the web container has no shell, no volume and no state; it runs as user 65532 and
its health check is `aldap-web healthcheck`. Started without a role it prints the list of commands
and ends with an error.

Four examples in `deploy/compose` work with `docker compose` and `podman compose`:

| File | Mode | Services | For |
|---|---|---|---|
| `proxy.yml` | `proxy`, no store | the core | applications that read the directory through Insigno; nothing is kept but the CA of the core |
| `proxy-admin.yml` | `proxy` with a store | the core, the admin panel | the same, with Insigno blocks and the admin panel |
| `vault.yml` | `vault` | the core, the admin panel, the user page | applications that check Insigno passwords of the users, set on the user page |
| `standalone.yml` | `standalone` | the core, the admin panel, the user page | Insigno as the directory itself: users, groups and units are kept and changed here, with no other directory (docs/standalone.md) |

Each example is a separate Compose project with its own volume and networks; files marked `EDIT`
hold the addresses of the directory and of the pages. Secrets are files in the directory of the
example (`proxy/secrets`, `proxy-admin/secrets`, `vault/secrets`, `standalone/secrets`), owned by
user 65532, readable by it alone and never committed.

### Proxy

`deploy/compose/proxy.yml` runs the core alone: LDAPS for the applications on port 1636
(`ALDAP_LDAPS_PORT`), the built-in CA in the volume `aldap-state`, two secrets.

```sh
cd deploy/compose
$EDITOR proxy/aldap/aldap.toml
cp /path/to/your-ad-ca.pem proxy/aldap/ad-ca.pem
(
  umask 077                                     # secret files and their directory: owner only
  mkdir -m 0700 -p proxy/secrets
  printf '%s' 'the AD service account password' > proxy/secrets/ad_pass
  openssl rand -hex 24 | tr -d '\n' > proxy/secrets/app_bind
  chmod 0400 proxy/secrets/*
)
sudo chown -R 65532:65532 proxy/secrets
docker compose -f proxy.yml up -d --wait
docker compose -f proxy.yml cp aldap:/var/lib/aldap/ca/ca.crt ./aldap-ca.crt   # for the applications
```

### Proxy with the admin panel

`deploy/compose/proxy-admin.yml` runs the core in `proxy` mode with a store and the admin
panel.

| Service | Image | Networks | Holds |
|---|---|---|---|
| `aldap` | core | `apps`, `web` | the store (named volume), the key halves, the password of the directory account, the files of the emergency administrator, the token of the admin panel |
| `admin` | web container | `panel`, `web` | the token of the admin panel, its certificate and key, the CA certificate of the core |
| `aldapctl` | core | none | nothing of its own: one-time commands that create the store and the files of the emergency administrator; started by `compose run` only |

- A connection the containers start in the networks of the browsers gets no answer from outside; the firewall
  rules of «Outgoing connections» close the way out for good.
- The network `web` joins the admin panel and the core and has no route outside. The API of the core
  for the admin panel listens on the address of the core in this network alone (`web.listen`, the
  `ipv4_address` of the service `aldap`): the network `apps` does not reach it, and it is not
  published on the host. The core accepts the token of the admin panel from the address of the admin panel
  alone (`allow_cidrs`).
- The admin panel is published on `127.0.0.1:8443`: this host only. `ALDAP_ADMIN_ADDR` and
  `ALDAP_ADMIN_PORT` change the address and the port; give it an address of the internal network,
  never a public one. `base_url` and `allowed_hosts` in `proxy-admin/admin/web.toml` name the
  address people type in the browser: a request with another host is answered 400.
- LDAPS for the applications is published on port 1636 (`ALDAP_LDAPS_PORT`).
- Every service has a read-only root file system, no capabilities, no new privileges, limits of
  memory, processors, processes and the size of its log, and no core dumps. Secrets are files
  given by `secrets:`, each only to the service that needs it; none is passed in a variable.
- `TZ` sets the time zone of the times on the pages (UTC without it).

#### First start

The commands run in `deploy/compose`. Files marked `EDIT` hold the addresses of the directory and
of the admin panel.

```sh
cd deploy/compose
$EDITOR proxy-admin/aldap/aldap.toml proxy-admin/admin/web.toml
cp /path/to/your-ad-ca.pem proxy-admin/aldap/ad-ca.pem

# Secrets made by hand, readable by their owner only. The certificate of the
# admin panel comes from the CA of the organisation: the chain in admin_cert, the
# key in admin_key.
(
  umask 077
  mkdir -m 0700 -p proxy-admin/secrets
  printf '%s' 'the AD service account password' > proxy-admin/secrets/ad_pass
  openssl rand -hex 24 | tr -d '\n' > proxy-admin/secrets/app_bind
  openssl rand -hex 32 | tr -d '\n' > proxy-admin/secrets/web_admin_token
  cp /path/to/panel-chain.pem proxy-admin/secrets/admin_cert
  cp /path/to/panel-key.pem proxy-admin/secrets/admin_key
)
sudo chown -R 65532:65532 proxy-admin/secrets          # rootless podman: podman unshare chown -R 65532:65532 proxy-admin/secrets

# The store with its two key halves, then the password and the 2FA secret of
# the emergency administrator (the password is asked twice).
docker compose -f proxy-admin.yml --profile tools run --rm aldapctl store init --dir /run/secrets
docker compose -f proxy-admin.yml --profile tools run --rm aldapctl admin init --dir /run/secrets
sudo find proxy-admin/secrets -type f -exec chmod 0400 {} +   # rootless podman: podman unshare find proxy-admin/secrets -type f -exec chmod 0400 {} +

# The core alone first: it creates its CA. The admin panel trusts that CA only.
docker compose -f proxy-admin.yml up -d --wait aldap
docker compose -f proxy-admin.yml cp aldap:/var/lib/aldap/ca/ca.crt proxy-admin/admin/aldap-ca.crt
docker compose -f proxy-admin.yml up -d --wait

# The 2FA secret of the emergency administrator, for an authenticator
# application. The output is a secret: clear the screen afterwards.
docker compose -f proxy-admin.yml exec aldap /usr/local/bin/aldapctl admin totp-show
```

Then open the address of `base_url` and sign in with the name of `emergency_user`, the password
given to `admin init` and a 2FA code. Keep a copy of `store_half1` and `store_half2` in two
separate safe places: without both the store cannot be opened (`docs/vault.md`).

For a trial without a CA of the organisation, a certificate signed by itself takes the place of
the two `cp` lines; the browser then shows a warning that has to be accepted:

```sh
(umask 077 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout proxy-admin/secrets/admin_key -out proxy-admin/secrets/admin_cert)
```

The tools never overwrite a file: a second `store init` or `admin init` ends with an error and
changes nothing.

| What is seen | Cause |
|---|---|
| `compose up` stops with «bind source path does not exist» | a file of `proxy-admin/secrets` is missing |
| `aldap` does not become healthy, its log says «permission denied» | the secret files are not owned by user 65532 |
| `aldap` does not become healthy, its log says «web.listen» and «cannot assign requested address» | `web.listen` is not the `ipv4_address` of the service `aldap`; both change with the subnet of `web` |
| `admin` restarts, its log says «core_ca_file not read» | `aldap-ca.crt` was not copied out of the core; after the copy the admin panel starts by itself |
| the browser shows «400» | the address typed is not in `allowed_hosts` |
| the admin panel shows «The service is not available right now» | the core is stopped, or the token or the address of the admin panel differs from `[[web.client]]` |

### Vault with the user page

`deploy/compose/vault.yml` runs the core in `vault` mode, the admin panel and the user page.
The applications check the Insigno passwords of the users; the users set them on the user page with a
link from the admin panel.

| Service | Image | Networks | Holds |
|---|---|---|---|
| `aldap` | core | `apps`, `web` | the store with the Insigno passwords (named volume), the key halves, the password of the directory account, the files of the emergency administrator, the tokens of both web containers |
| `admin` | web container | `panel`, `web` | the token of the admin panel, its certificate and key, the CA certificate of the core |
| `portal` | web container | `users`, `web` | the token of the user page, its certificate and key, the CA certificate of the core |
| `aldapctl` | core | none | one-time commands, started by `compose run` only |

- The admin panel and the user page share no secret and no network of browsers; the core accepts each
  token from the address of its own container alone. The API of the core listens on the address
  of the core in the network `web` alone (`web.listen`) and is not published.
- The user page is published on `127.0.0.1:8444`. `ALDAP_PORTAL_ADDR` and `ALDAP_PORTAL_PORT`
  change the address and the port. The address people type names three settings that must agree:
  `base_url` and `allowed_hosts` in `vault/portal/web.toml`, and `web.portal.base_url` in
  `vault/aldap/aldap.toml`, from which the links of the admin panel are made.
- The profile `app` has `auth = "local"`: a user without an Insigno password cannot bind until a link
  sets one. A transition period (`transition_until`, `docs/vault.md`) lets the directory password
  through meanwhile; it is commented out.
- The list of breached passwords is off (`breached_check = "off"`): the example ships no list.
  `docs/vault.md`, «List of breached passwords», gives the format; mount the file read-only in
  `vault/aldap` and replace `breached_check` with `breached_file`.
- The core has a memory limit of 1 GiB: every password check takes `vault.hash.memory`.

#### First start

```sh
cd deploy/compose
$EDITOR vault/aldap/aldap.toml vault/admin/web.toml vault/portal/web.toml
cp /path/to/your-ad-ca.pem vault/aldap/ad-ca.pem

(
  umask 077                                            # secret files and their directory: owner only
  mkdir -m 0700 -p vault/secrets
  printf '%s' 'the AD service account password' > vault/secrets/ad_pass
  openssl rand -hex 24 | tr -d '\n' > vault/secrets/app_bind
  openssl rand -hex 32 | tr -d '\n' > vault/secrets/web_admin_token
  openssl rand -hex 32 | tr -d '\n' > vault/secrets/web_portal_token
  cp /path/to/panel-chain.pem vault/secrets/admin_cert
  cp /path/to/panel-key.pem vault/secrets/admin_key
  cp /path/to/page-chain.pem vault/secrets/portal_cert
  cp /path/to/page-key.pem vault/secrets/portal_key
)
sudo chown -R 65532:65532 vault/secrets                # rootless podman: podman unshare chown -R 65532:65532 vault/secrets

docker compose -f vault.yml --profile tools run --rm aldapctl store init --dir /run/secrets
docker compose -f vault.yml --profile tools run --rm aldapctl admin init --dir /run/secrets
sudo find vault/secrets -type f -exec chmod 0400 {} +   # rootless podman: podman unshare find vault/secrets -type f -exec chmod 0400 {} +

docker compose -f vault.yml up -d --wait aldap
docker compose -f vault.yml cp aldap:/var/lib/aldap/ca/ca.crt vault/admin/aldap-ca.crt
cp vault/admin/aldap-ca.crt vault/portal/aldap-ca.crt
docker compose -f vault.yml up -d --wait

docker compose -f vault.yml exec aldap /usr/local/bin/aldapctl admin totp-show
```

The admin panel opens at the `base_url` of `vault/admin/web.toml`, the user page at that of
`vault/portal/web.toml`. A certificate signed by itself, made as for the admin panel above with the files
`portal_key` and `portal_cert`, serves a trial of the user page.

#### Second key half from a Keyholder

The example keeps the second half of the store key in the file `store_half2`. To keep it on a
Keyholder of another host (`docs/vault.md`, «Moving the second half between a file and a
Keyholder»):

1. `docker compose -f vault.yml --profile tools run --rm aldapctl store keyholder-slot --dir /run/secrets --config /etc/aldap/aldap.toml`
   writes `vault/secrets/keyholder_key` and prints the settings of the slot.
2. In `vault/aldap/aldap.toml` replace `half2_file` with the commented `[store.key.keyholder]`
   block and fill in `url`, `id` and `fingerprint`.
3. In `vault.yml` give the service `aldap` the secret `keyholder_key` in place of `store_half2`
   (both places are commented), then `docker compose -f vault.yml up -d --wait`.

The Keyholder is reached over the network `apps`. Keep `store_half2` in a separate safe place, away
from this host.

### Standalone

`deploy/compose/standalone.yml` runs the core in `standalone` mode, the admin panel and the
user page. Insigno is the directory: units, users and groups are created in the admin panel, with
`aldapctl dir` or by an import (docs/standalone.md); there is no directory server and no account
of one.

| Service | Image | Networks | Holds |
|---|---|---|---|
| `aldap` | core | `apps`, `web` | the store with the directory and the Insigno passwords (named volume), the key halves, the files of the emergency administrator, the tokens of both web containers |
| `admin` | web container | `panel`, `web` | the token of the admin panel, its certificate and key, the CA certificate of the core |
| `portal` | web container | `users`, `web` | the token of the user page, its certificate and key, the CA certificate of the core |
| `aldapctl` | core | none | one-time commands, started by `compose run` only |

- The networks, ports, limits and the separation of the two web containers are those of
  `vault.yml`; the internal network `web` has the subnet `10.89.40.0/24`, so both examples run on
  one host with other ports.
- `directory.local.base_dn` in `standalone/aldap/aldap.toml` is the root of the directory; the
  first start creates `ou=people`, `ou=groups` and the group `users` under it. The profile `app`
  shows the users of `ou=people` to one application under `ou=users,ou=app,dc=aldap`.
- The store is the only copy of the directory. Take a backup and try its restore before the
  directory is used (docs/standalone.md, «Backup and restore»); keep the two key halves in separate
  safe places.
- The list of breached passwords is off, as in `vault.yml`.

#### First start

```sh
cd deploy/compose
$EDITOR standalone/aldap/aldap.toml standalone/admin/web.toml standalone/portal/web.toml

(
  umask 077                                            # secret files and their directory: owner only
  mkdir -m 0700 -p standalone/secrets
  openssl rand -hex 24 | tr -d '\n' > standalone/secrets/app_bind
  openssl rand -hex 32 | tr -d '\n' > standalone/secrets/web_admin_token
  openssl rand -hex 32 | tr -d '\n' > standalone/secrets/web_portal_token
  cp /path/to/panel-chain.pem standalone/secrets/admin_cert
  cp /path/to/panel-key.pem standalone/secrets/admin_key
  cp /path/to/page-chain.pem standalone/secrets/portal_cert
  cp /path/to/page-key.pem standalone/secrets/portal_key
)
sudo chown -R 65532:65532 standalone/secrets           # rootless podman: podman unshare chown -R 65532:65532 standalone/secrets

docker compose -f standalone.yml --profile tools run --rm aldapctl store init --dir /run/secrets
docker compose -f standalone.yml --profile tools run --rm aldapctl admin init --dir /run/secrets
sudo find standalone/secrets -type f -exec chmod 0400 {} +   # rootless podman: podman unshare find standalone/secrets -type f -exec chmod 0400 {} +

docker compose -f standalone.yml up -d --wait aldap
docker compose -f standalone.yml cp aldap:/var/lib/aldap/ca/ca.crt standalone/admin/aldap-ca.crt
cp standalone/admin/aldap-ca.crt standalone/portal/aldap-ca.crt
docker compose -f standalone.yml up -d --wait

docker compose -f standalone.yml exec aldap /usr/local/bin/aldapctl admin totp-show
```

Then, in the admin panel, signed in as the emergency administrator:

1. In «Groups», create the group of administrators (for example `aldap-admins` in `groups`), and in
   «Directory» the first users, or import them («Import», docs/standalone.md).
2. Add the administrators to the group, name it in `admin_group` of `[web.admin]` and reload the
   core: `docker compose -f standalone.yml exec aldap /usr/local/bin/aldapctl reload`. The
   sign-in page then opens on «Directory account»; the emergency administrator signs in on the
   tab «Emergency administrator».
3. Give each user a link for setting a password (the card of the user); a new account has no
   password and cannot sign in until it sets one.

### Rootless Podman

A published port of a Compose network does not keep the address of the browser
(`docs/podman.md`, «Network: keep the client IP»), so every sign-in arrives from one address and the limits by
address count all browsers together. The networks of the pages need one change before the first start:
`docs/podman.md` «The pages under Podman». A reverse proxy in front of the admin panel or the user page that
gives the address (`trusted_proxies`, PROXY protocol) restores it. Start after a reboot and the
ownership of files: `docs/podman.md`.

## Browsers

Supported browsers and the features the pages must not use are in SPEC §20.6.
`scripts/check-web-compat.sh` (`make web-compat`, a step of CI) fails when the stylesheet, the
script or a template uses a forbidden feature, an inline script or style, a resource of another
site, or when there is more than one stylesheet or script. A `backdrop-filter` needs the same value
in the `-webkit-` form in its rule, for Safari before 18, and no CSS variable in the value, which
Safari 18 ignores. `scripts/check-web-compat.sh --self-test`
checks the script itself against a sample of every forbidden feature.

### Checklist

The oldest supported versions, Chrome 109 and Firefox 115, are checked by hand before a release
that changes the stylesheet, the script or a template. The admin panel runs from
`deploy/compose/proxy-admin.yml` with a directory behind it; the person signs in as an
administrator. Every step is done in English and in Ukrainian, at a window width of 1280 and of
360; step 11 at 1280 only.

| № | Step | Expected |
|---|---|---|
| 1 | Open the address of the admin panel. | The sign-in page; the address bar shows HTTPS. |
| 2 | Sign in with a wrong 2FA code, then with the right one. | First a message above the form, and the name stays in its field; then «Overview». |
| 3 | Open the menu «Language and theme» (three dots). Switch the language. Switch the theme to dark and to light. | The menu opens by a click and by Enter, closes by Esc and by a click outside. Every text changes its language. The colours change. Both choices are kept after a reload. |
| 4 | Open every page of the side menu. | No horizontal scrolling of the page; a wide table scrolls inside its own block. At 360 the side menu is above the content. |
| 5 | Press Tab from the top of a page. | The first stop is «Skip to content», and Enter on it leads to the content. Then every link, button and field in order; the focus is always visible. |
| 6 | On a user card press «Block here», give the reason and confirm. Then unblock. | The form opens under the button. A 2FA code is asked when the last check is older than `step_up_after`. The card shows the block, then its removal, each with a message. |
| 7 | On «Administrators» create a link for connecting 2FA and press «Copy the code». | The link code is shown; the button says «Copied» and the clipboard holds the code. After the page is opened again the code is gone. |
| 8 | On «Settings» change a number and save. Then enter a number outside the bounds. | First the message that the settings are saved; then a message under that field, and the other fields keep what was typed. |
| 9 | After step 6 or 8 press Back, then reload. | Nothing is done twice; the browser does not ask to send the form again. |
| 10 | Switch scripts off in the browser, open the sign-in page and sign in. Switch scripts on again. | The page says that the admin panel needs JavaScript; the sign-in does not finish and says why the browser cannot sign in. |
| 11 | Set the text size of the browser to 200 %. Open every page. | No text is cut or covered; no horizontal scrolling of the page. |
| 12 | Open the developer console and repeat step 4. | No errors and no blocked resources. |
| 13 | Sign out, then press Back. | The sign-in page; no page of the admin panel is shown. |
| 14 | Sign in. In the developer tools open the storage of the site: IndexedDB, `aldap-console`, `keys`. | One key per sign-in, of the type `private`, not extractable. |
| 15 | Sign in in a private window. | Either the admin panel opens, or the sign-in page says that this browser cannot sign in securely; nothing in between. |
| 16 | Leave a page of the admin panel open for longer than `session_proof` (by default 5 minutes), then open another page. | The page opens; the session cookie has changed. |
| 17 | Put the computer to sleep for longer than `session_proof`, then wake it and open a page. | The sign-in page with «Your session has ended». |

The style `glass` of the user page (`[web.portal] style = "glass"`) is checked by hand in Safari on an
iPhone and on a Mac, Safari 18 among them, in Firefox, in Chrome 109 and on a slow computer, in both
themes:

| № | Step | Expected |
|---|---|---|
| G1 | Open the sign-in page and the account page. | The wall shows through the cards, blurred. In no browser is a card a clear pane without a blur. |
| G2 | On a phone scroll the account page to the end and back, with a pull past both ends. | The wall stands still; no white or black stripe shows under the bars of the browser when they fold and unfold. |
| G3 | Press the user name, type a letter, delete it, leave the field. | The label moves up and becomes small, stays there while there is a text or the focus, and returns to the middle. It never covers the text. |
| G4 | Let the password manager of the browser fill the name and the password. | Both labels are small and at the top as soon as the fields are filled, before any press. |
| G5 | On a phone press the lowest field of «Changing the password». | The field and its hint are above the keyboard. |
| G6 | Turn on «Reduce Transparency», then «Increase Contrast» in the system. | The cards become opaque; with more contrast the fields, the groups of rows and the secondary buttons have a border. |
| G7 | On a slow computer scroll the account page and open the menu. | No jerks; the open menu is opaque. |
| G8 | Repeat G1 and G3 with the style `plain`. | Flat cards on the chosen background; the labels stand above the fields. |

Installing the user page (`[web.portal] install = true`) is checked by hand on an iPhone and an iPad in
Safari, on an Android phone in Chrome and on a computer in Chrome or Edge, in English and in
Ukrainian:

| № | Step | Expected |
|---|---|---|
| I1 | Open the sign-in page. | The page offers nothing. |
| I2 | Sign in and open the account page to its end. | The row «Install Insigno on this device»: on a computer and on Android with the button «Install», on an iPhone and an iPad with the text about «Share». |
| I3 | On an iPhone compare the words of the row with the ones of the system: «Share» and «Add to Home Screen», in Ukrainian «Поділитися» and «На початковий екран». | The words are the same. Other words are a mistake of the text `portal.install.share`: it is corrected. |
| I4 | Press «Install» and refuse, then once more and agree; on an iPhone do what the row says. | The question of the browser each time. After the installation the row is gone. |
| I5 | Look at the icon and the name on the home screen, in the list of applications and in the switcher. | The name «Insigno» and the blue icon; on Android the figure is not cut by the shape of the icon. |
| I6 | Open the application from its icon. | A window without an address bar; the page is the same, and the account page has no row. |
| I7 | Write down whether a sign-in was needed in I6 though the browser was signed in. | The answer for each system: whether the application has a store of its own. |
| I8 | With «Trusted browsers» on, sign in in the application and look at the list of browsers. | The application is the same browser or one more, as I7 says; the page explains the next step in both cases. |
| I9 | Set a password for an application with a 2FA code in the installed application. | The password is shown: the key of the page works there. |
| I10 | Set `install = false`, wait half a minute, open the account page in the browser and the application. | No row in the browser; the application opens as before. |

State of the checks:

| Browser | How | Result |
|---|---|---|
| current Chromium | every step by a script, both languages, widths 1280, 360 and 320 | passed |
| current Chromium, user page | sign-in, a refused sign-in, a password link, a refused and an accepted password, the account page, the menu, sign-out; both languages, both themes, widths 1280, 360 and 320 | passed |
| current Chromium, script of the user page | showing a password, the code of a link taken from the address, the live check of the rules, both kinds of generated password and the copy button, a double click on «Save the password», the page of the licences with its texts open; both languages, both themes, widths 1280, 360 and 320 | passed |
| current Chromium, pages of a signed-in person | connecting an authenticator app (the QR code is read back by a decoder and holds the address of the key), a refused code, «Start again», a double click on «Connect», Back after connecting, the sign-in with the 2FA code and a refused code, the change of the password with a refused code and a generated password, «Sign in with another account»; the QR code on the page of the admin panel; both languages, both themes, widths 1280, 360 and 320 | passed |
| current Chromium, Import (`standalone`) | a refused kind of file next to the field, choosing «All entries into one unit» through its list, the check of a file, the report, a double click on «Import» (one import), Back after the import; both languages, both themes, widths 1280, 360 and 320 | passed |
| current Chromium, passwords of moved users (`standalone`) | the section of the Import page, a refused and a saved last day, a double click on «Save the date» (one change), the return to the configuration file, «Show» to the filtered list of users, the card of a moved user without a password and of a password that must be changed, the NT hashes in Settings; both languages, both themes, widths 1280, 360 and 320 | passed |
| current Chromium, own entry (`standalone`) | the account page with the SSH keys and the details, adding a key with a refused code, a key that is not accepted and a key that is already added, the removal of a key, the change of the details, Back after a change, the same without the script; the check «The user changes it» in the forms of a field; both languages, both themes, widths 1280, 360 and 320 | passed |
| current Chromium, session of the admin panel | `make browser`: steps 10, 14 and 16 by a script, a refused signature, a cookie carried to another profile, a browser without IndexedDB | passed |
| current Chromium, session of the user page | `make browser`: the cookie of every page, the signed password of an application, a double click, a cookie carried to another profile, no scripts, a browser without IndexedDB, with a faulty and with a silent one | passed |
| current Chromium, look of the user page | `make browser`: the contrast of every text inside a card and on a button, the size of the buttons and fields and no horizontal scrolling on every page; five looks, both themes, widths 1440 and 390; names of the organisation of 128 characters at 320; the strap on both steps of the sign-in only; the dark theme of the system and of the person are the same; with forced colours the borders stay. The contrast of every colour with every background is counted from the style sheet in every test run | passed |
| current Chromium, style `glass` of the user page | `make browser`: the place of the label in an empty, focused, filled and autofilled field and after a refused sign-in; the opaque card with less transparency, more contrast, forced colours and without `backdrop-filter`; the wall under a scrolled page with ten applications at 390; the open menu; the same order of Tab, names and hints as in `plain`; a focused field in sight with its hint in a low window. The contrast of every colour is counted layer by layer from the style sheet in every test run | passed |
| current Chromium, mark and lettering of the user page | `make browser`: the mark has the colours of the main button in every colour, both styles and both themes; with forced colours the mark and the lettering are visible; the lettering, the name of the organisation of up to 128 characters and the menu do not overlap at 320, 390 and 1440; on both steps of the sign-in the lettering and every line of the text under it are in the middle of the card, in both styles | passed |
| current Chromium, installing the user page | `make browser`: Chromium takes the description of the application and says that it is ready to install; no page offers it on its own; the row after that and not before, two presses ask once, the words for an iPhone by the name the browser gives, no scripts, widths 320, 390 and 1440 | passed |
| current Chromium, requests to confirm a sign-in | `make browser`: a request that appears on the open page, the three answers, a second tab, a press right after a renewal, an expired request, the link with the identifier, notifications, no scripts | passed |
| Chrome 109 | by hand | not checked: this version is not available where the project is built |
| Firefox 115 | by hand | not checked: this version is not available where the project is built |
| Safari 16 | by hand | not checked |
| style `glass`, steps G1–G8: Safari on an iPhone and on a Mac, Firefox, Chrome 109, a slow computer | by hand | not checked: none of them is available where the project is built |
| installing the user page, steps I1–I10: an iPhone, an iPad, an Android phone, a computer | by hand | not checked: none of them is available where the project is built |

Chrome 109, Firefox 115 and Safari 16 keep a key that cannot be exported in IndexedDB according
to the bug trackers of the browsers, without a check by hand (`docs/DECISIONS.md`,
«Non-extractable key in IndexedDB on the supported browsers», DECIDED). Private windows and
Safari 16 are not checked: steps 14 and 15 stay for the check by hand. A browser that cannot
keep the key cannot sign in to the admin panel; the page says so.
