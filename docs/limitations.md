# Known limitations

Every point here is a decision (`LIMITATION` in `docs/DECISIONS.md`), not an open question:
the behaviour is defined and documented, what is missing is a verification that the build
environment cannot do, or a feature deliberately left out. Status as of Stage 29 (2026-12-13).

## Not verified on real systems

| Topic | State | What would verify it |
|---|---|---|
| **An application in one stack** (SPEC §12, §14) | `docs/app-stack.md`, `deploy/app-stack/` checked with a stand-in client at the application's fixed address (service bind, user binds, `allow_cidrs`, CA trust, no published port). Not run with a real application. Unverified: whether the application has its own CA setting for LDAPS (otherwise the OS trust store of the application container), and the paged-results cookie it expects (standard opaque cookie assumed) | The checklist in `docs/app-stack.md` on a real installation |
| **Rootless Podman / Quadlet** | `deploy/podman/*.container` generate units with `quadlet -dryrun` of Podman 4.9.3 (Ubuntu 24.04); `build.sh --podman` checked by a stub. Not run under systemd: no systemd user manager in the build environment | `docs/podman.md`: `systemctl --user start aldap`, health, source IP in events, `Notify=true` |
| **systemd socket activation on a host** | descriptor handling tested with descriptors duplicated by the tests | `systemctl --user enable --now aldap-app.socket` (`docs/podman.md`) |
| **Windows** (SPEC §10.5) | experimental and not recommended for production (SPEC §42.10): cross-compiled and vetted in CI; the ACL of the pipe and of the store and the service code reviewed, not run (no Windows runner). Windows Server 2012 R2 with `kardianos/service` not tested | `docs/windows.md` checklist |
| **`vault` mode under Podman Compose with a real Keyholder** (SPEC §16, §20) | `deploy/compose/vault.yml` checked by tests of its files and by `docker compose config`; the Keyholder is a stand-in in the tests. Not started under Podman | The manual checklist in `docs/AUDIT.md`, «Stage 25e» |
| **Linux servers other than Ubuntu 24.04 LTS** (SPEC §29.6) | `make integration-linux` signs in to a server with the SSSD and OpenSSH packages of Ubuntu 24.04 LTS set up by docs/standalone.md «Connecting a Linux server». Debian has the same PAM layout but was not run; the RHEL family sets up PAM with `authselect`, which the guide does not cover | The steps and checks of the guide on that system |
| **Memory of `standalone` under load in a container** | `make integration-load` measures one process (Insigno and its test client) with the `GOMEMLIMIT` of `deploy/compose/standalone.yml` set by the test and compares its peak resident memory with `mem_limit`; the limit of a cgroup is not applied (docs/standalone.md «Load») | `docker stats` of the `aldap` container during an import and a burst of binds |
| **`podman compose` on a host** | CI runs the core of `deploy/quickstart/compose.yml` with Podman 4.9.3 (`ubuntu-24.04`, rootless, Docker Compose as the provider of `podman compose`) and with Docker on every pull request and nightly: the socket directory and `aldapctl status` (`scripts/check-socket-dir.sh`). Other providers (`podman-compose`) are not run | `podman compose -f <file> up -d`, then `podman compose exec aldap aldapctl status` |
| **`standalone` under Podman Compose** | `deploy/compose/standalone.yml` started by hand in the build environment with rootless Podman 4.9.3 and `podman-compose` 1.6.0, with the change of `docs/podman.md` «The pages under Podman»; health checks run by hand, because there is no systemd | `podman compose -f standalone.yml` by docs/web.md «Standalone» |
| **DHI image build** | tags pinned from the public DHI build log (`docs/DECISIONS.md` «DHI tags»); the agent environment cannot reach `dhi.io`. CI builds it nightly and in the release dry run when `DHI_USERNAME`/`DHI_TOKEN` exist | `make docker-dhi` after `docker login dhi.io` |

## By design

- **No `aldapctl stop`.** Stopping goes through the service manager or a signal (`SIGTERM`
  starts the graceful drain). A stop through the API would let a leaked admin token take the
  proxy down.
- **Container HEALTHCHECK is `aldap check --quick`**: it validates the configuration offline and
  needs no shell; it does not probe the running process. Liveness comes from the restart policy;
  readiness from `/readyz` when the API is enabled, or `aldapctl status` over the IPC socket.
- **Paged results is the only supported LDAP control**, and only on a search. A request with
  another control marked critical is refused with `unavailableCriticalExtension` (12) and not
  performed (RFC 4511 §4.1.11); a control without the criticality is ignored (`docs/listener.md`).
- **Samba bench DCs are independent**, not replicas (`docs/samba.md`).
- **Lists from `ALDAP_*` variables are comma separated**, so DNs (which contain commas) cannot be
  given there, e.g. `profile.*.bases`; use the configuration file (`docs/config.md`).
- **Compose file secrets keep their host owner and mode** (uid/gid/mode apply in Swarm only):
  secret files for the containers must be owned by uid 65532 (README).
- **The limit of outgoing connections of the web containers names a port, not an address**, and over UDP it
  holds only where the Linux kernel has Landlock version 10 or later (`docs/web.md` «Outgoing
  connections»). A web container that was taken over can still reach the port of the core at another host
  its network leads to, and services of the server itself at that port. The networks of the examples stop no
  packet: a connection fails because other hosts have no route back to the container. The firewall rules of
  the same section close a host with such a route, single UDP packets and the server itself.
- **The headers that keep search engines and other sites out stop no scanner and no guessing:** those are held by the
  limits, the locks and 2FA. `X-Robots-Tag` is a request that search engines honor and others need not.
- **`Permissions-Policy` is read by Chrome and Edge;** Firefox and Safari do not read it. There the pages ask for none
  of these functions either, and the browser asks the person before it gives a page the camera, the microphone or the
  position. Bluetooth is not in the header: Chromium does not know the name `bluetooth` and would report an error on
  every page.
- **An answer that the HTTP server gives before the code of a web container has none of the headers of
  `docs/web.md`:** `400` to what is no HTTP request and to HTTP sent to the port of TLS, `417`, `431`, `501` and
  `505`. It carries the name of the refusal and nothing of a page.
- **A flood from thousands of addresses is not stopped by Insigno.** The limits of connections, sizes and time keep a
  web container alive, and its log does not grow with the flood, but people may not get through. The network in front
  of the server stops such a flood: the provider, a firewall or a filtering service.
- **Client addresses behind Docker's userland proxy** (connections to a published port from the
  host itself) arrive as the bridge gateway; external clients keep their address. Behind proxies
  use PROXY protocol (`docs/proxy-protocol.md`); for Podman see `docs/podman.md`.

- **An Insigno block applies to the next bind.** A connection that bound before the block keeps its
  bind until it binds again or closes; applications that keep user connections open should be
  restarted or wait for their connections to end (docs/vault.md).
- **A locked store keeps every block,** also one whose end has passed: it is removed once the store
  opens. Blocks cannot be listed, set or removed while the store is locked.
- **The mail domain of a person counts in a password only where the core has the address:** in
  `standalone`, in a directory of `type = "generic"` and where the copy of an application keeps
  `mail`. Elsewhere only the domain of the UPN is looked for: the core reads no further personal
  data for this check. A mail domain that differs is added to `vault.policy.deny_words`
  (docs/vault.md «Words of the organization»).
- **A Keyholder slot has a daily release limit.** Every start, `aldapctl store unlock` and every
  reload that moves the second key half to the Keyholder uses one release.
- **Store checks on Windows:** the `0700`/`0600` modes and the network file system check apply on
  Linux (the mode check on every Unix); on Windows the access control list is checked instead: only
  SYSTEM, Administrators and the account of a service may be in it. Not run on Windows.
- **No copy without the directory and the store:** a restart while the store is locked and the
  upstream is down leaves replica profiles without a copy (`unavailable`) until either returns.
- **A copy on disk is tied to its configuration:** after a change of the profile or upstream section,
  or an upgrade that encodes the copy differently, it is not read and the profile waits for a sync.
- **`kind = "generic"` has no expired state, and a disabled one only with `disabled_filter`:** the
  filter names the attribute the directory marks a disabled account with; an end date of such an
  account is not read.
- **`lockoutTime` stays set in AD after a lockout ends** until the next successful logon or an
  administrator clears it; with `directory.respect_lockout = true` such an account is refused until
  the next sync that sees it cleared.
- **2FA of people stays in the store after the last code in `proxy`.** When no profile checks a 2FA
  code any more, the section of personal data closes and its terms stop: the 2FA secrets, the
  notice and the requests are kept (the log of actions and the sign-in history keep their terms),
  and the core writes a warning at the reload. Whoever gives
  the codes up for good resets the 2FA of the accounts first (`aldapctl user totp-reset`), while the
  profile still checks them.
- **Losses of access while the core is stopped (`proxy`).** The copies of `proxy` stay in memory. An
  account that left the directory in that time is found by its records after the start, its terms run
  from then, and the page of planned deletion shows it without a name.
- **The seals of the logs prove nothing on their own server.** Whoever controls the server can change
  a log and the file of the seals together, and the records after the last seal have none yet. Only a copy of the file outside the server
  shows it, and making that copy is up to the operator. A volume of its own for `privacy.seal_dir` is
  not checked either: `aldap check` refuses the directories of the store and of its copies only.
- **A note of a log is not compared with the log of actions.** An anonymisation, a deletion with a
  person and a move of the account keys leave a note in the log, and the records it names match by it.
  Whoever has the store and both key halves can write one for a person who was never anonymised. The
  check shows how many records match by a note and since when; whether that happened, the
  administrator sees in the log of actions (`docs/privacy.md`, «Records changed later»).
- **Records older than the first seal of a file of the seals** can be deleted before their term without a
  mismatch: the check knows only from the log itself what was deleted before that seal. This concerns
  the sign-in history and the logs of values on a new server, and after a new file of the seals was begun,
  as after a restore. Events sent to another server show them.
- **A restore keeps out only those the list names.** Deleted, disabled and blocked people stay out
  after a restore from an older backup while `aldap-ended-access.list` of `privacy.seal_dir` is there.
  Groups, roles, passwords, 2FA and browsers taken away after the backup come back with it and are
  taken away again by hand (docs/privacy.md). A change of the last moment before the server broke
  down may not be in the list.
- **An Insigno block outlives the terms in `proxy`:** a block of an account that lost its access is
  deleted with the rest only once the account is not in the directory: until then the person may use
  a profile that checks no 2FA code. A block of an account that was in no copy of the directory starts no
  term: it stays until it is lifted.
- **A held snapshot is lost on restart:** the next sync is checked again.
- **A profile named `review`, `approve` or `reject`** cannot use the short form `aldapctl sync
  <profile>`; use the API (`POST /v1/profiles/{name}/sync`) or the admin panel.
- **A link created in the admin panel is shown as its code alone:** the admin panel does not know the
  address of the user page, so the administrator passes the code on and the user types it
  (docs/web.md, «Actions»).
- **A day chosen in a form of the admin panel ends in the time zone of the web container** (`TZ`, UTC
  without it), whatever the time zone of the browser.
- **Without `[store]` the card of a user still offers «Block here»:** the action is refused and
  the page says that the storage is missing.
- **The transition period may show which accounts have no Insigno password yet:** the directory checks them.
  The answer comes at the time of every other refusal, unless the directory takes longer than usual at that
  moment or `ratelimit.constant_time_bind_fail` is off. Keep the period short.
- **No Unicode normalization with `ascii_only = false`:** a password typed in another normalization
  form is a different password.
- **`totp_reuse_window` is kept in memory:** after a restart every application needs a fresh code.
- **The list of breached passwords is held in memory** (20 bytes per entry, at most 256 MiB of
  file) and compared offline; no service is asked.
- **`kind = "generic"` copies made before Insigno passwords carry no account names:** sign-ins to an
  `auth = "local"` profile work after the next sync.
- **Sessions of the web API live in memory:** a restart of aldap signs every administrator out.
- **The emergency administrator can be locked by failed sign-ins** like any other name (for
  `ratelimit.account.lock_duration`); the lock ends by itself, and with `[store]` it survives a
  restart.
- **The last used 2FA code of the emergency administrator is kept in memory:** after a restart a
  code of the current 30 seconds is accepted once more.
- **Without `[store]`, or while the store is locked, the web sign-in counters are kept in
  memory** and start from zero after a restart.
- **`aldapctl admin totp-show` prints the 2FA secret on the terminal:** it stays in the scrollback
  until the screen is cleared.
- **Administrators from the directory need `[store]`** in both modes: the members of the role
  groups and the 2FA of the admin panel are kept there. Without it only the emergency administrator
  signs in.
- **A 2FA secret shown for connecting the 2FA of the admin panel waits in memory for 15 minutes:** after
  a restart the page is opened again with the same link.
- **`last_login` and the history of an account in the admin panel come from the event buffer**
  (`events.buffer_size`): older events are not shown, and a restart empties them. The buffer takes at
  most 2 KiB for each event of that number, so with longer ones it reaches less far back.
- **The store keeps a bounded number of events an hour:** anyone who reaches an address of the server
  can be refused as often as they like. Above the bound of its class (`docs/vault.md`, «Sign-in
  history») an event is only counted; the receivers of events still get each of them. Somebody without an
  account can cause at most 60 000 records an hour in all classes together: the refusals, the wrong
  passwords, the locks and the kinds that tell of an attack. With the default limits of an application a
  record takes at most about 2.6 KiB on the disk, one of a search about 38 KiB. An attack that fills every
  class for the whole term of 365 days takes at most about 1.6 TiB, about 4.5 GiB a day. The event
  `disk_low` tells in time (`server.disk_free_warn_percent`); `privacy.signin_history_days` shortens the
  term.
- **The list of users of the admin panel holds the accounts of the directory copies** (`cache.mode =
  "replica"`): an account outside every copy is not listed and can be blocked by name only while
  the directory answers.
- **The pages are checked in a current Chromium only:** the checklist of `docs/web.md` has not been
  walked through in Chrome 109, Firefox 115 and Safari 16; `scripts/check-web-compat.sh` keeps the
  features these versions lack out of the stylesheet and the script.
- **Text enlarged to 200 % is checked at a window width of 1280:** in a window of 360 with such
  text some pages of the admin panel scroll sideways.
- **Under rootless Podman with a Compose network the admin panel sees one address for every browser**
  (`docs/podman.md`, «Network: keep the client IP»): the sign-in limits by address then count all
  browsers together; a reverse proxy of `trusted_proxies` in front of the admin panel gives the address
  back.
- **People behind a proxy that does not pass their addresses share one limit of failed sign-ins:** when
  only an address of `trusted_proxies` arrives, the pages go on working, and
  `ratelimit.ip.web_max_failures` counts everybody behind the proxy together, so a stranger can close
  the page for all of them for `ratelimit.ip.lock_duration`. The admin panel shows an alert with the address
  of the proxy; such an address opens nothing (`docs/web.md`, «The address of a proxy instead of
  people's addresses»). Accepted until 2027-12-25 (SPEC §43.10).
- **An application and somebody who types into its sign-in form are one address for Insigno:** the
  technical login tried in the form raises the same alert as a wrong password in the settings of the
  application (`docs/app-stack.md`, «The technical login typed into the form»).
- **Web sign-in locks are not listed in the admin panel and cannot be lifted there:** they end after
  `ratelimit.*.lock_duration`.
- **The answer time of the user page in the transition period depends on the directory:** an
  account without an Insigno password is checked by a bind to the directory beside one hash
  computation. When the directory answers slower than a hash is computed, the answer takes
  longer than that of an unknown name.
- **A name of the sign-in form of the user page is the account name, `DOMAIN\name` or the UPN:**
  a DN is not accepted. Two accounts under one name cannot sign in.
- **A user cannot replace connected 2FA on the page:** an administrator resets it, then the user
  connects it again.
- **A lock of the web sign-in of an account also refuses the change of its password and the
  connection of 2FA in a session that exists,** until the lock ends.
- **The session of the user page is checked against the directory copy:** an account disabled in
  the directory keeps its session until the next sync of the copy.
- **Store backups follow the key in force when they were taken:** after `aldapctl store rekey` an
  older backup needs the previous halves.

### Recipients of data, the notice and the logs (Stage 38h)

- **The place of a recipient is a statement of the administrator.** Insigno shows it in the notice, in the
  register and in the log of values, and does not check where the recipient really is or where it sends the
  data on.
- **The list of countries that need no ground was put together from a web search**, not from the chart of
  signatures of the Council of Europe (`docs/legal.md` «Data sent abroad»). A country that joined Convention No. 108
  later asks for a ground.
- **An application created in the admin panel before 0.117.0 is closed after the update until its place is set:** the old
  version has no field for the place, so it cannot be set ahead (`docs/operations.md` «The order of an update»).
- **`aldap check` reads the recipients of the admin panel from the running core only.** Without its socket, or with
  the store locked, it warns that they were not checked. The Quadlet units of Podman keep the socket in the memory
  of the container, where another container does not reach it.
- **In `proxy` where the personal data section does not work, a recipient without a place works as before;**
  `aldap check` warns.
- **Searches and connections of applications are not kept in the store**, nor are the lists of DNs of a comparison
  (`shadow_diff`): after a restart they are gone. A receiver of events gets them.
- **Above its bound for an hour a class of events keeps the count only** (`docs/vault.md` «Sign-in history»): the
  names and the addresses of the rest are not in the store. A receiver of events gets each event.
- **In `proxy` without `[store]` the log of the process has names and addresses, as before:** there is no other
  place for them.
- **A name in a foreign error text may stay in the log of the process** when nothing marks it as a name: DNs, logins
  with a domain, names in quotes and the other end of a connection are taken out.
- **People who cannot sign in to the user page are counted, not listed,** among those who have not read the
  notice: nobody can record in Insigno that such a person read the printed version.

### Found by the audit of Stage 25e

The findings behind these points are in `docs/AUDIT.md`, «Stage 25e».

- **A form already open in another tab may have to be sent twice.** The forms that work without a
  session (sign-in, connecting 2FA, the page of a one-time link) carry a token that the browser
  also keeps in a `SameSite=Strict` cookie. A browser leaves that cookie out when a page of the
  site is opened from another site, such as a link in a mail or a chat; that page gets a new token,
  which replaces the cookie. A form opened earlier in another tab is then refused once with «The
  page was open for too long» and works when sent again. Nothing is changed by the refused form.
  `SameSite=Lax` would avoid this but weakens the protection of these forms against other sites.
- **Secrets in the memory of the core are zeroed only where aldap holds them:** aldap and aldapctl
  zero their buffers of the key halves, the Keyholder slot key and the released secret after use;
  the data key stays in memory while the store is open. Copies made while a secret file or
  variable is read and decoded, a key given inline in the configuration, and the state of HMAC,
  AES and TLS inside the Go runtime and standard library are not zeroed. Whoever can read the
  memory of the core process (root on the host, a core dump, swap) can find them.
- **Browsers behind one address share 64 connections of a web container:** without a reverse proxy
  of `trusted_proxies`, the connections of one address (IPv6: of one /64) count against one cap of
  64. About ten browsers behind one NAT address that open pages at the same moment can wait for a
  free connection. A reverse proxy in front of the container counts against the total of 256 only.
- **The admin panel and the user page share a network in `deploy/compose/vault.yml`:** the API of the
  core for the web containers listens on one address (`web.listen`), so both web containers reach
  the core over the one internal network `web`, and the container of the user page also reaches
  the sign-in of the admin panel over it. Such a request still needs the password, the 2FA code and the
  sign-in limits of the admin panel, and the core accepts each token only from the address of its own
  container. Separate networks need a core that listens on several addresses.
- **All containers run as user 65532:** after an escape from a container, its process has the host
  user (or the mapped user of rootless Podman) that owns the secret files and the store of the core.
- **Where a password of the directory is checked, anybody who knows a name can use up the directory
  budget of that person:** the pages and the applications share one counter (`account_directory`), so
  the directory does not lock the account, but Insigno closes the sign-ins of that person with the
  password of the directory everywhere until the lock ends. This holds for applications with
  `auth = "upstream"`, for the transition period, and in `standalone` for moved people until
  `[migration] capture_until`. Where a code is checked first, a wrong code never
  reaches the directory and does not use up this counter. Keep these periods short, and
  every way of `docs/AUDIT.md`, «Висновок», 1 closed while the user page faces the internet.
- **A directory with an unusual lockout policy needs its own limits:** the defaults of
  `account_directory` fit a threshold of 5 or more and a counter that resets after at most 35
  minutes. With a lower threshold or a longer reset, lower `max_failures` or raise `window` and
  `lock_duration`; Insigno does not read the policy of the directory. Wrong passwords typed outside
  Insigno (Windows sign-in, mail) are not seen by its counter.
- **The sessions of the admin panel and of the user page share one table of 10 000:** when it is full,
  new sign-ins of both are refused until sessions end. Filling it takes the passwords of hundreds of
  accounts: one account holds at most 16 sessions of an app.
- **LDAP bind limits count an IPv6 client per address, the web limits per /64:** in the `vault` mode
  every bind to an unknown name costs one hash, so a host with a /64 can keep the hash queue full;
  local binds then wait and are answered `busy`. Counting LDAP binds per /64 would change the
  limits of the `proxy` mode (SPEC §9); a firewall or a proxy that limits by prefix closes it.
- **Without a copy of the directory, people of one name are told apart within one answer only**
  (`cache.mode` other than `replica`, `rdn_attr` that repeats, such as the default `cn`): a search that
  finds one of them gives a DN without the identifier, which the groups may give to the other. Set
  `rdn_attr` to an attribute that does not repeat (`docs/vdir.md`, «People of one name»).
- **A directory has to give every person an identifier:** where Insigno keeps records, a person whose
  entry has no `objectGUID` (AD) or `entryUUID` (`kind = "generic"`) the service account can read does not
  sign in. A directory that has no `entryUUID` at all cannot be connected with `[store]`
  (`docs/vault.md`, «Record keys»; `docs/upstream.md`).
- **Whoever is not in a connected directory does not sign in:** with `[store]` a name such as
  `user@domain` finds people only under `base_dn` of the directory and in `bases` of the application. A
  person of another domain of the forest or of a trusted domain needs an `[[upstream]]` of that domain.
- **An entry deleted and created again is a new person until an administrator decides:** the directory
  gives it another identifier. When the former entry had an Insigno password, 2FA, an Insigno block or a
  lock for inactivity, the new one signs in nowhere until the decision (`docs/vault.md`, «A name of another
  account»); the person gets a link to set a password and connects 2FA again.
- **A second account of the same person under another name is another person to Insigno.** A block of one
  account does not stop the other: block both.
- **Insigno takes the decision of an administrator as it is.** With «Another person» for somebody who is
  the same one, a block does not pass and the password of the directory is enough in a transition period;
  with «The same person» for somebody else, a block of another person applies. The log of actions keeps who
  decided; the block can be set or lifted afterwards.
- **While the store is locked, a new account with a name of another one is not recognized.** Accounts that
  waited before still wait, and blocks and 2FA hold for their accounts. New names are looked at as soon as
  the store is open.
- **A damaged record in the store stops the check for its own account:** when the names of an account cannot
  be read, somebody who gets one of them does not wait; the names of all the others are in force. An account
  whose wait cannot be read still waits and is not in the list of decisions. The log tells at the start that
  there are such records; restore the store from a backup.
- **The names of people who left before the update from 0.19.3 are not known,** except those an Insigno
  block holds: 0.19.3 kept no names. Somebody who gets the login of such a person does not wait. The records
  of the person who left go to nobody all the same.
- **The identifiers of a connected directory are trusted.** Insigno notices an identifier that stands in
  two places only among the people it reads. Whoever runs a connected directory can give an entry the
  identifier of a person of another one: of somebody who is in no copy, who left, is disabled or is
  outside the selection of the applications, and the entry gets the records of that person; or of
  somebody who is in a copy, and then neither signs in. Connect only directories whose administrators are
  trusted with the access of the people of all the others, and never a restored or a test copy of a
  directory next to the real one.
- **The planned deletion waits where the directory does not tell who is gone:** while the entry of a person
  has no readable identifier, or the identifier stands in two places, or the directory does not answer
  about a blocked person, nothing of that person is deleted, however long it lasts (`docs/privacy.md`). The
  overview names the directory; give the service account the right to read the identifier.
- **Without a copy of the directory an identifier in two places is found by sign-ins only:** the core
  compares the people an application without a copy (`cache.mode` other than `replica`) asked about in the
  last 24 hours. When the second entry has left the directory, the other person is let in again within
  24 hours.
- **A store of 0.19.3 or earlier with records of a directory of `kind = "generic"` does not open with such
  a directory:** set up a new one (`docs/vault.md`, «A store of an earlier version»).
- **The copy of data leaves out sign-ins it cannot tie to the account:** a record of the sign-in
  history made before version 0.89.0, and one of a name no copy of the directory knew, has a name
  only, and the login may have been another person's. The admin panel shows such records by the name;
  they go after `privacy.signin_history_days`. When a person asks for them, an administrator checks
  whose they are and answers in the request.
- **A wrong password for a cheaper hash waits instead of computing** (E-7): after the hash costs
  change, the stored hashes have different costs until their owners sign in. A wrong password for
  a hash cheaper than the placeholder is answered after the time of the placeholder, so the answer
  time does not tell it from an unknown name, but it uses less processor time. Only a process that
  watches the load of the same host can see the difference.
- **A slow moved hash makes every refusal wait** (`standalone`): while a moved `{CRYPT}` hash takes
  longer to check than the placeholder, a refused sign-in waits as long as the slowest of them, also
  for an unknown name. The core only waits, so the load does not grow, and a process that watches the
  load of the same host can tell waiting from computing. The wait ends when the users of these hashes
  have signed in.
- **The place of an attempt on the user page is a network, not a person**: whoever shares the network
  of a person (one office, one mobile operator) can use up the limit of that network and close the page
  for the person for `lock_duration`. A trusted browser has a limit of its own. After a restart of the
  core the networks are unknown until the next sign-in, and a person without a trusted browser shares
  the limit with everybody.
- **A password link does not know the password of the directory**: a person who sets the first
  Insigno password with a link can type the password of the directory. The core never saw it there and
  cannot refuse it.
- **A re-key does not change the data key:** `aldapctl store rekey` writes `vault.db` anew with
  the data key wrapped by the new halves, so the live file keeps no older wrapping. A copy of
  `vault.db` or a backup taken before the re-key, together with the retired halves, still gives the
  data key, which also opens later copies; file system snapshots and freed disk blocks are not
  touched. Keep the retired halves as secret as the current ones, or destroy those copies.
- **Only a store file cut short is detected at start:** a page reference that points past the end of
  a file of the right length (a bad copy, damaged media) can still stop the process. Restore
  `vault.db` from a backup.
- **A backup that fails after its answer started ends as a cut archive:** `aldapctl store backup`
  refuses an archive without its end marker; another client of `GET /v1/store/backup` has to check
  for the two zero blocks of 512 bytes at its end.
- **Network file systems are recognized on Linux only,** by the list in docs/vault.md; every FUSE
  file system is refused, a local one too. GFS2, OCFS2 and some other cluster file systems are not
  on the list.
- **After a change of the settings of an application or of its directory a copy is applied whatever it
  lacks:** the former copy is served to nobody, so there is nothing to keep. The alert «Many accounts
  disappeared after a change of settings» tells the number (`docs/vault.md`, «Sync guard»).
- **The sync guard compares each sync with the copy in force only:** a directory that removes or
  disables accounts over several syncs, each under `directory.guard_percent`, is never held,
  because every applied sync becomes the base of the next. Watch the size of the copy
  (`aldap_cache_entries{profile}`, `replica_synced.entries`) or lower `guard_percent`.
- **The copy has no maximum age:** while the directory cannot be reached, the last copy keeps
  deciding access (SPEC §17.2), however old, also after a restart from `replica.db`. An account
  disabled or removed in the directory meanwhile keeps signing in with its Insigno password until a
  sync succeeds; `aldap_replica_age_seconds{profile}` and `replica_sync_failed` show the age. Block
  such an account here (SPEC §17.4) to take its access away at once.
- **The store has no protection against a rollback:** whoever can write the store files can put back
  an older copy (an older password, a lifted block). The copy needs the same key halves, and only
  the core can write the store directory (`0700`).

### Own directory (`standalone`)

- **The store is the only copy of the own directory:** Insigno does not replicate it, and two
  instances never share one store. Backups are the only protection against its loss; a restore
  brings back the moment of the backup, and the changes made after it are lost.
- **A Linux server cut off from Insigno signs nobody in with a password** (it keeps no password) and
  decides on a key by the last answer of Insigno: someone disabled meanwhile keeps access by key until
  the server reaches Insigno again (sssd-ldap(5), `ldap_access_filter`). Local accounts are not
  affected.
- **All sign-ins of a Linux server count against the limits of its one address:** wrong passwords
  of its users add up, and a lock of the address refuses all of them for
  `ratelimit.ip.lock_duration`. A profile may set its own values (`[profile.<name>.ratelimit.ip]`).
- **Changes run one after another, and each rebuilds the copies of the profiles before it
  returns:** at 10,000 users a change takes under a second (docs/standalone.md «Load»). Many
  entries move with an import in one transaction, not with one change each.
- **An import from a server holds one page of its answer in memory:** the limit of 256 MiB counts
  what is kept, and pictures and certificates are dropped after a page (`[upstream.<name>] page_size`,
  500 entries) has come. A directory with large pictures needs memory for one such page.
- **Binds with Insigno passwords are bound by the processor:** each computes one hash of `vault.hash`
  (64 MiB, at most `max_parallel` at once); on 4 CPUs about 12 per second. Further binds wait up to
  5 s and are then answered busy.
- **Lists of breached passwords through `HTTPS_PROXY`:** the proxy, not the core, connects to the
  server of a link. The core resolves the name of the link and of every redirect itself and
  refuses an internal address, but a proxy whose name lookup answers differently (another DNS
  server, a changed record) can still reach an internal address. Where the proxy may reach the
  internal network, its own rules have to refuse it (docs/vault.md, «Lists of breached passwords
  by link»).

## Accepted deviations from the standard

Insigno is checked against OWASP ASVS 5.0.0, level 2. The owner accepted these deviations (SPEC §43.10)
until **2027-12-25** or until the yearly audit, whichever comes first; each is looked at again then.

| Requirements | What remains | Why |
|---|---|---|
| 6.2.4, 6.2.12 | no list of breached passwords comes with Insigno, and the comparison can be switched off | the administrator chooses the source; without a list the admin panel shows an alert, and while the comparison is off `aldap check` warns |
| 6.3.3 | 2FA is optional for people | a decision of the organisation; the admin panel always asks for it |
| 6.5.2, 11.5.1 | the code of a link has 60 random bits and is kept as an HMAC | it is valid for 72 hours at most and for five attempts |
| 11.2.2 | the data key of the store is replaced only by a new store | the halves of the key above it are replaced on their own |
| 11.2.3 | an RSA key of 2048 bits is allowed | ECDSA P-256 is the default |
| 11.4.1, 11.4.2 | the NT hash, only when switched on | MS-CHAPv2 does not work without it |
| 12.1.2 | AES-CBC cipher suites in connections to the directory | a domain controller on Windows Server 2012 R2 may offer nothing newer |
| 12.2.2 | the built-in certificate authority | for the internal network; a certificate of the organisation is a setting |
| 12.3.1 | connections without encryption, only with a warning or a permission | some servers of an organisation offer nothing else |
| 13.2.1 | a change of tokens once a year is advice | a token has scopes, networks and, where needed, a client certificate |
| 6.3.1 | people behind a proxy that does not pass their addresses share one limit of wrong attempts: a stranger can close the page for everybody for a while | a mistake in the settings of the proxy does not stop the sign-in; the admin panel shows an alert |
| 14.3.1 | a page that lost its connection to the server stays on the screen until it is closed | a sign-out ends the session and replaces the page |

Until the same date:

- **Windows** stays experimental (SPEC §42.10): Insigno has not been tested there.
- **The answer time of the user page in the transition period** depends on the directory (above, «By design»).

The nightly checks of the branch `develop` start when their files reach `main` with version 1.0. Until then
every pull request looks for known vulnerabilities of the dependencies.

## Agent build environment only

`make licenses` (licence URLs not resolvable offline; with an auto-downloaded toolchain
`go-licenses` also needs `GOROOT` set to it) does not run unchanged in the environment that
implemented the project, and `make vuln` runs there only with another database address (the proxy
denies `vuln.go.dev`); both run unchanged in CI on every push.
