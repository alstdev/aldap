# Known limitations

Every point here is a decision (`LIMITATION` in `docs/DECISIONS.md`), not an open question:
the behaviour is defined and documented, what is missing is a verification that the build
environment cannot do, or a feature deliberately left out. Status as of Stage 13 (2026-10-26).

## Not verified on real systems

| Topic | State | What would verify it |
|---|---|---|
| **An application in one stack** (SPEC §12, §14) | `docs/app-stack.md`, `deploy/app-stack/` checked with a stand-in client at the application's fixed address (service bind, user binds, `allow_cidrs`, CA trust, no published port). Not run with a real application. Unverified: whether the application has its own CA setting for LDAPS (otherwise the OS trust store of the application container), and the paged-results cookie it expects (standard opaque cookie assumed) | The checklist in `docs/app-stack.md` on a real installation |
| **Rootless Podman / Quadlet** | `deploy/podman/*.container` generate units with `quadlet -dryrun` of Podman 4.9.3 (Ubuntu 24.04); `build.sh --podman` checked by a stub. Not run under systemd: no systemd user manager in the build environment | `docs/podman.md`: `systemctl --user start aldap`, health, source IP in events, `Notify=true` |
| **systemd socket activation on a host** | descriptor handling tested with descriptors duplicated by the tests | `systemctl --user enable --now aldap-app.socket` (`docs/podman.md`) |
| **Windows** (SPEC §10.5) | cross-compiled and vetted in CI; named pipe ACL and service code reviewed, not run (no Windows runner). Windows Server 2012 R2 with `kardianos/service` not tested | `docs/windows.md` checklist |
| **DHI image build** | tags pinned from the public DHI build log (`docs/DECISIONS.md` «DHI tags»); the agent environment cannot reach `dhi.io`. CI builds it nightly and in the release dry run when `DHI_USERNAME`/`DHI_TOKEN` exist | `make docker-dhi` after `docker login dhi.io` |

## By design

- **No `aldapctl stop`.** Stopping goes through the service manager or a signal (`SIGTERM`
  starts the graceful drain). A stop through the API would let a leaked admin token take the
  proxy down.
- **Container HEALTHCHECK is `aldap check --quick`**: it validates the configuration offline and
  needs no shell; it does not probe the running process. Liveness comes from the restart policy;
  readiness from `/readyz` when the API is enabled, or `aldapctl status` over the IPC socket.
- **Samba bench DCs are independent**, not replicas (`docs/samba.md`).
- **Lists from `ALDAP_*` variables are comma separated**, so DNs (which contain commas) cannot be
  given there, e.g. `profile.*.bases`; use the configuration file (`docs/config.md`).
- **Compose file secrets keep their host owner and mode** (uid/gid/mode apply in Swarm only):
  secret files for the containers must be owned by uid 65532 (README).
- **Client addresses behind Docker's userland proxy** (connections to a published port from the
  host itself) arrive as the bridge gateway; external clients keep their address. Behind proxies
  use PROXY protocol (`docs/proxy-protocol.md`); for Podman see `docs/podman.md`.

- **An ALDAP block applies to the next bind.** A connection that bound before the block keeps its
  bind until it binds again or closes; applications that keep user connections open should be
  restarted or wait for their connections to end (docs/vault.md).
- **A locked store keeps every block,** also one whose end has passed: it is removed once the store
  opens. Blocks cannot be listed, set or removed while the store is locked.
- **A Keyholder slot has a daily release limit.** Every start, `aldapctl store unlock` and every
  reload that moves the second key half to the Keyholder uses one release.
- **Store checks on Windows:** the `0700`/`0600` modes and the network file system check apply on
  Linux (the mode check on every Unix); on Windows the store directory is protected with its ACL.
- **No copy without the directory and the store:** a restart while the store is locked and the
  upstream is down leaves replica profiles without a copy (`unavailable`) until either returns.
- **A copy on disk is tied to its configuration:** after a change of the profile or upstream section,
  or an upgrade that encodes the copy differently, it is not read and the profile waits for a sync.
- **`kind = "generic"` has no disabled or expired state:** only the selection is checked (OPEN in
  docs/DECISIONS.md).
- **`lockoutTime` stays set in AD after a lockout ends** until the next successful logon or an
  administrator clears it; with `directory.respect_lockout = true` such an account is refused until
  the next sync that sees it cleared.
- **A held snapshot is lost on restart:** the next sync is checked again.
- **A profile named `review`, `approve` or `reject`** cannot use the short form `aldapctl sync
  <profile>`; use the API (`POST /v1/profiles/{name}/sync`) or the TUI.
- **A link created in the panel is shown as its code alone:** the panel does not know the
  address of the user page, so the administrator passes the code on and the user types it
  (docs/web.md, «Actions»).
- **A day chosen in a form of the panel ends in the time zone of the web container** (`TZ`, UTC
  without it), whatever the time zone of the browser.
- **Without `[store]` the card of a user still offers «Block here»:** the action is refused and
  the page says that the storage is missing.
- **Own passwords are set through the user page**, whose calls are part of the core
  (docs/web-api.md); the web container that shows the page is not part of this release. Until
  then the transition period keeps directory passwords working.
- **The transition period shows which accounts have no own password yet:** for them the answer time
  is that of the directory instead of the hash. Keep the period short.
- **No Unicode normalization with `ascii_only = false`:** a password typed in another normalization
  form is a different password.
- **`totp_reuse_window` is kept in memory:** after a restart every application needs a fresh code.
- **The list of breached passwords is held in memory** (20 bytes per entry, at most 256 MiB of
  file) and compared offline; no service is asked.
- **`kind = "generic"` copies made before own passwords carry no account names:** sign-ins to an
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
  groups and the 2FA of the panel are kept there. Without it only the emergency administrator
  signs in.
- **A 2FA secret shown for connecting the 2FA of the panel waits in memory for 15 minutes:** after
  a restart the page is opened again with the same link.
- **`last_login` and the history of an account in the panel come from the event buffer**
  (`events.buffer_size`): older events are not shown, and a restart empties them.
- **The list of users of the panel holds the accounts of the directory copies** (`cache.mode =
  "replica"`): an account outside every copy is not listed and can be blocked by name only while
  the directory answers.
- **The pages are checked in a current Chromium only:** the checklist of `docs/web.md` has not been
  walked through in Chrome 109, Firefox 115 and Safari 16; `scripts/check-web-compat.sh` keeps the
  features these versions lack out of the stylesheet and the script.
- **Text enlarged to 200 % is checked at a window width of 1280:** in a window of 360 with such
  text some pages of the panel scroll sideways.
- **Under rootless Podman with a Compose network the panel sees one address for every browser**
  (`docs/podman.md`, «Network: keep the client IP»): the sign-in limits by address then count all
  browsers together; a reverse proxy of `trusted_proxies` in front of the panel gives the address
  back.
- **Web sign-in locks are not listed in the panel and cannot be lifted there:** they end after
  `ratelimit.*.lock_duration`.
- **The user page is an API of the core so far:** the calls under `/v1/web/portal/` work; the
  web container that shows the page comes with the web interface.
- **The answer time of the user page in the transition period depends on the directory:** an
  account without an own password is checked by a bind to the directory beside one hash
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

## Agent build environment only

`make vuln` (the proxy denies `vuln.go.dev`) and `make licenses` (licence URLs not resolvable
offline; with an auto-downloaded toolchain `go-licenses` also needs `GOROOT` set to it) do not run
in the environment that implemented the project; both run in CI on every push.
