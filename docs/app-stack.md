# An application and Insigno in one stack

An application (in the examples: profile `app`) reads its users from Insigno over LDAPS: a service
bind (`client_bind`), searches below the virtual base, and one bind per user login. This page
covers the setup where **the application and Insigno run in one container stack** and the client
checklist of SPEC §12.

## The stack

Ready to use: `deploy/app-stack/` (`compose.yml`, `config/aldap.toml`, and
`compose.bench.yml` for the Samba test bench), steps in README «An application and Insigno in one
stack». `APP_IMAGE` names the image of the application and is required; `APP_PORT` and
`APP_CONTAINER_PORT` publish its own port (default 8443).
Checked with a stand-in LDAP client at the application's address `10.89.10.20` against the
Samba bench: service bind and search over `ldaps://aldap:636` with the Insigno CA, user binds,
`bind_ok.client_ip = 10.89.10.20`, 25 failed binds from that address lock no IP, three wrong
passwords lock that one account, spray/enumeration are detected, the LDAP port is not
published.

```
                    internal network "stack" (10.89.10.0/24), no published LDAP port
  ┌──────────────────────┐   ldaps://aldap:636   ┌──────────────────────┐   ldaps   ┌────┐
  │ app    10.89.10.20   │ ────────────────────▶ │ aldap  10.89.10.10   │ ────────▶ │ AD │
  └──────────────────────┘                       └──────────────────────┘           └────┘
```

- The application connects to `ldaps://aldap:636` — the service name on the internal network.
  The LDAP port of the profile is **not published** on the host: nothing outside the stack
  reaches it.
- Container-to-container traffic on one network is not translated: Insigno sees the application's
  own address. (The masking described in `docs/podman.md` concerns *published* ports of custom
  networks; it does not apply here.)
- The application gets a **fixed address**, and that address is the profile's
  `ratelimit.allow_cidrs`.
- The Insigno certificate carries `aldap` (`tls.san`), and the application trusts the Insigno CA.

### Why `allow_cidrs`, and what it does not lift

Every bind comes from the application's one address: users log in to the application, and the
application binds to Insigno on their behalf. Per-IP limits would lock all users at once after a
few typos of different people. `allow_cidrs` lifts exactly the limits keyed by the address and
nothing else (`docs/DECISIONS.md`):

| Mechanism | For the `allow_cidrs` address |
|---|---|
| IP lock (`ip.max_failures`, manual, honeytoken), `ip.*` token buckets, progressive delay, tarpit | **lifted** |
| account locks (`account.*`, `account_total.*`, `account_directory.*`), negative cache | **apply**: guessing one user's password through the application locks that account in this application; the next bind with the right password does not reach AD until `account.lock_duration` ends; other users keep working, and the same person keeps signing in to other applications until the counters of all applications or of the directory lock the account everywhere |
| wrong passwords of the technical login (`client_bind`) from this address | **lifted**: elsewhere they close the address in the application, never the login (SPEC §42.7), except an address the login signs in from, see «The technical login typed into the form» |
| detectors (spray, stuffing, slow brute force, enumeration, recon, anomaly), honeytoken events | **apply**: a spray through the application's login page starts `attack_start{kind=spray}` |
| lockdown | **applies** unless the address is also in `ratelimit.lockdown.allow_cidrs` (see below) |
| `[ids.client_ip_masked]` | the address is **not counted**: one private address carrying many accounts is expected here |

Without `allow_cidrs` the address counter still spares the application server: `ip.max_failures`
(default 100 in `ip.window`) counts the **different accounts** with a wrong password from one
address in one profile, so repeated typos of one person never lock the address, and a lock closes
that profile only (SPEC §38.2). The server is locked as a whole only by a mass guess across many
accounts. An application server that checks the passwords of its users through Insigno goes into
`ratelimit.allow_cidrs`, or its profile raises `[profile.<name>.ratelimit.ip] max_failures`; the
lock by the real address of an attacker is the job of the application itself, which sees it.

Lockdown: with `lockdown.auto = true` a high-level attack switches lockdown on, and the
application's address is refused like everyone else — all logins through the application stop
until lockdown is switched off. Put the address into `lockdown.allow_cidrs` only if the
application must keep working during lockdown; account locks then remain the only brake on
attacks through it.

### The technical login typed into the form

Insigno cannot tell a request of the application itself from the name of its technical login typed
into its sign-in form: both come from the address of the application. So, with a password of
`client_bind` of 20 characters or more, wrong passwords from an address the login has signed in from do
not close that address: each is refused, and one alert of the overview counts them (SPEC §43.7). The
event `technical_login_failed` goes out at most once in `ratelimit.account.window`.

- The addresses are remembered for the application with the first right sign-in, sealed in the store,
  or in memory without one, and forgotten after 90 days without a right sign-in. Another DN or another
  password in `client_bind` empties the list.
- With a shorter password, or from any other address, `account.max_failures` wrong passwords close the
  address in the application, as SPEC §42.7 says.
- In every other application, on the user page and in the admin panel the name is unknown, and guesses
  there do not touch the technical login.

What to do in the application: limit the attempts in its sign-in form, and give the technical login a
name nobody types by chance. The alert with a right password in the settings of the application means
that somebody tries the name in the form.

### Only part of a container (`sources`)

When the application needs everyone in one container but only some users of another — for
example all of `OU=Office` and, from `CN=Users`, only the Helpdesk staff — give the second
container as a source with its own filter instead of a `bases` entry:

```toml
[profile.app]
bases = ["OU=Office,DC=corp,DC=example"]
[[profile.app.sources]]
base   = "CN=Users,DC=corp,DC=example"
filter = "(memberOf:1.2.840.113556.1.4.1941:=CN=Helpdesk,CN=Users,DC=corp,DC=example)"
[profile.app.user_bind]
require_membership = true
```

The users of `CN=Users` must pass the profile `filter`, this filter and NOT `exclude_filter`;
`OU=Office` keeps the profile `filter` alone. Everyone else in `CN=Users` does not exist for
the application: not in searches, not readable by DN, not a member of any virtual group
(`ad_groups` and `include` included), not in the replica or the cache, and refused at bind
(`bind_fail{reason=not_member}`; without `require_membership` a bind by UPN or
`DOMAIN\user` would still reach AD, and `aldap check` warns about it). The filter is in upstream
attribute names; `1.2.840.113556.1.4.1941` (`LDAP_MATCHING_RULE_IN_CHAIN`) also takes members of
nested groups. A filtered source must not lie inside a `bases` entry or another source (nor
contain one): `aldap check` refuses it, because the wider subtree would select the same users
without the filter. `POST /v1/profiles/app/test` lists the request sent for every subtree
(`upstream_requests`); `aldapctl profiles` marks filtered sources, the filter itself is shown
only by `aldapctl config get`.

### Compose

The relevant part (Docker Compose; with Podman use a `.network` Quadlet with `Subnet=` and
`IP=` in the `.container` files):

```yaml
services:
  aldap:
    image: localhost/aldap/aldap:latest
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    # no "ports:" for the app profile: reachable only inside the stack
    networks:
      stack:
        ipv4_address: 10.89.10.10
    volumes:
      - ./config:/etc/aldap:ro          # the directory, not the file (docs/podman.md)
      - aldap-state:/var/lib/aldap      # tls.ca_dir = /var/lib/aldap/ca
    secrets: [ad_pass, app_bind]

  app:
    image: ${APP_IMAGE}                 # the application that reads its users over LDAP
    networks:
      stack:
        ipv4_address: 10.89.10.20       # = allow_cidrs below
    # + the Insigno CA certificate in its trust store, see "Trust the Insigno CA"

networks:
  stack:
    ipam:
      config:
        - subnet: 10.89.10.0/24
```

`aldap.toml`:

```toml
[tls]
mode = "builtin-ca"
auto_init = true
san = ["aldap"]                      # the name the application connects to

[profile.app]
listen = [":636"]
transport = "ldaps"
upstream = "ad-main"
virtual_base = "ou=app,dc=aldap"
# … bases, filter, attrs as in aldap.toml.example …

[profile.app.client_bind]
dn = "cn=app,ou=services,dc=aldap"
password_file = "/run/secrets/app_bind"

[profile.app.ratelimit]
allow_cidrs = ["10.89.10.20/32"]     # the application only, never the whole subnet
```

Use a single address (`/32`), not the stack subnet: every other container of the stack would
otherwise escape the IP limits too.

### Trust the Insigno CA

With `tls.mode = "builtin-ca"` the CA certificate is `tls.ca_dir/ca.crt` (default
`/var/lib/aldap/ca/ca.crt`, the key stays `0600` next to it and must not leave Insigno's volume).
Give the application **only `ca.crt`**: copy it out once, or after a CA rotation, e.g.

```sh
docker compose cp aldap:/var/lib/aldap/ca/ca.crt ./trust/aldap-ca.crt
```

and add it to the trust store the application uses for LDAPS — its own CA setting if it has
one, otherwise the operating system trust store of its container (for example
`/usr/local/share/ca-certificates/` + `update-ca-certificates` on Debian-based images).
Never disable certificate verification in the application instead.

### Checks

```sh
aldapctl events --types bind_ok,bind_fail --limit 5   # client_ip = 10.89.10.20
aldapctl events --types insecure_config --limit 5     # no client_ip_masked for 10.89.10.20
```

A wrong password typed three times for one user locks that user (`lock{target=account}`) and
nobody else; `aldapctl unlock <name>` releases it early.

## Client checklist (SPEC §12)

Manual, on the real application:

- [ ] Server `aldap` (in the stack) or the Insigno host name, port 636, LDAPS; the Insigno CA trusted.
- [ ] Base DN `ou=users,<virtual_base>` (users only) or `<virtual_base>` (users and groups).
- [ ] Authentication attribute `userPrincipalName`.
- [ ] Service account = `client_bind.dn` with its password.
- [ ] A user login works; a wrong password is refused; three wrong passwords lock only that user.
- [ ] `memberOf` / the virtual groups appear as expected.
- [ ] Paged results: the application accepts the standard opaque cookie between pages.
