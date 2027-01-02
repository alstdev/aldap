# Store, key, directory copy, Insigno blocks and Insigno passwords

SPEC §15–§19, §23. Packages: `internal/store` (encrypted files), `internal/keyholder`
(second key half from a Keyholder service), `internal/dirstate` (Insigno blocks, access state, sync
guard, administrator selection), `internal/vault` (Insigno passwords, policy, links, 2FA records),
`internal/totp` (codes); the daemon side is `cmd/aldap/vault.go`, `cmd/aldap/blocks.go`,
`cmd/aldap/replicadisk.go`, `cmd/aldap/admins.go` and `cmd/aldap/users.go`.

## Modes

| `server.mode` | Store | What changes |
|---|---|---|
| `proxy` (default) | only with `[store]` | Nothing without `[store]`: no file is created or opened, upstream requests are byte for byte those of earlier versions (`TestProxyModeNoStore`, `TestUpstreamRequestsGolden`). With `[store]` the Insigno blocks work, and the log of actions with personal data records the views of the card of a user. |
| `vault` | required (`store.dir`) | Profiles may set `auth = "local"` (Insigno passwords, below). The replica copy is kept on disk and decides the access state of user binds. A list of breached passwords is required (`vault.policy.breached_file`) or refused explicitly (`breached_check = "off"`). The personal data section works: the data processing notice, the data requests of people, the log of actions with personal data, the copy of data, the planned deletion (the secrets of an account without access after `privacy.grace_days`, anonymisation after `privacy.anonymise_after_days`, decided only on copies of every profile synced within a day), the journal of data breaches with the 72-hour countdown, the register of processing, the compliance page and `[privacy]` (docs/privacy.md, docs/api.md «Privacy», docs/web.md). |

`ALDAP_SERVER_MODE` overrides the file like every other key. `server.mode` and `store.dir` change
only with a restart: a reload that changes them, adds `[store]` or removes it is refused and the
running configuration stays in force.

`profile.<name>.auth`: `upstream` (default) checks the password with the directory; `local` checks
Insigno's Insigno password of the account and never sends a password to the directory outside the
transition period ([Insigno passwords](#insigno-passwords)). `auth = "local"` needs `server.mode = "vault"`,
`mode = "proxy"` and `cache.mode = "replica"`; in `server.mode = "standalone"` every profile uses it
over the own directory (docs/standalone.md).

## Store

`store.dir` holds two bbolt files owned by one process: `vault.db` (blocks, administrator
selection, Insigno passwords, links, 2FA records, settings) and `replica.db` (the directory copies,
created on the first start). A second process (or
`aldapctl store rekey` while aldap runs) fails with "store is in use by another process". Start
checks:

- the directory exists, has mode `0700` and lies on a local disk (NFS, SMB/CIFS, 9P, FUSE such as
  sshfs, AFS, Coda, Ceph, Lustre, GPFS, BeeGFS and other network or cluster file systems are
  refused: their locks are not reliable; so is a directory whose file system cannot be read);
- `vault.db` and `replica.db` are regular files with mode `0600` (a symbolic link is refused);
- the schema version is not newer than the binary knows (no downgrade); an older schema is
  migrated on open (schema 2 adds the administrator selection, schema 3 the buckets of Insigno
  passwords, schema 10 the marks of activity and the records of lost access, schema 11 the
  applications of the admin panel, schema 12 the passwords of applications, schema 13 the drafts and the
  values of the admin panel in the bucket `console_config`, schema 14 the lock for inactivity in
  the bucket `inactivity`, schema 15 the sign-in history in the bucket `signin_history`, schema 16 the
  links for connecting 2FA in the bucket `totp_links`, schema 17 the trusted browsers in the bucket
  `browsers`, schema 18 the systems people connected to their accounts in the bucket `systems`, schema 19 the
  log of values in the bucket `change_values`, schema 20 the chain of the log of actions with personal
  data in the bucket `privacy_chain`, schema 21 the chains of the sign-in history and of the log of
  values in the buckets `signin_chain` and `values_chain`, schema 22 the names accounts signed in with
  in the bucket `logins`, schema 23 the accounts that wait for a decision in the bucket `name_held` and
  those that start with a link in the bucket `link_only`); a migration only adds.

A damaged `replica.db` is never replaced: aldap does not start and names the file. Move it aside;
the copies are rebuilt from the directory by the next syncs.

A file shorter than its own pages say (an interrupted copy or restore, a full disk) is damaged the
same way: aldap does not start and names the file. Restore `vault.db` from a backup; move
`replica.db` aside.

The open header of `vault.db` holds the store identifier, the schema version, the data key wrapped by
the key-encryption key and a key check value. Every record is sealed with AES-256-GCM under the data
key (also in `replica.db`, which has no header of its own); the additional data binds it to its
bucket and record key, so a record moved to another place does not open. Record keys stay readable:
the set of blocked accounts is known while the store is locked (below), and so are the names of the
attributes the records are keyed by, without any value.

## Key

The key-encryption key is derived from two halves (HKDF-SHA256, salt = store identifier); neither
half alone opens the store, and the key check value tells a wrong half from a damaged file.

| Half | Where |
|---|---|
| First | `store.key.half1_file`, always a file on the Insigno host |
| Second | `store.key.half2_file`, or `[store.key.keyholder]`: a Keyholder service on another host |

A half file holds base64 of at least 32 random bytes. The halves, the slot key and the secret a
Keyholder releases are never written to a log, an event, an API answer, the support bundle or a
backup (`TestNoSecretsInOutput_Store`). aldap and aldapctl zero the buffers that hold them after
each use: the halves after each attempt to open, create or re-key the store, the slot key after
each Keyholder request or probe, the released secret once the half is decoded from it. Copies made
while a secret is read and decoded, or inside the Go runtime and the standard library (for example
TLS, HMAC and cipher state), are not zeroed and cannot be ruled out.

### Creating the store

1. Set `[store] dir` (an absolute path) in the configuration; `[store.key]` may still be empty.
2. Create the directory: `install -d -m 0700 -o <aldap user> /var/lib/aldap/store`.
3. Run `aldapctl store init --dir /run/secrets --config /etc/aldap/aldap.toml` as the aldap user.
   It writes `store_half1` and `store_half2` (mode `0600`) to `--dir` and creates `vault.db`. An
   existing store or an existing half file is never overwritten.
4. Copy the `[store.key]` lines it prints into the configuration and start aldap.
5. Keep a copy of each half in a separate safe place: without both halves the store cannot be
   opened, and there is no recovery.

### Second half from a Keyholder

```toml
[store.key]
half1_file = "/run/secrets/store_half1"

[store.key.keyholder]
url = "https://keyholder.example.org:8443/k"
id = "Hc7pQm2rT9xKa4Vn"
key_file = "/run/secrets/keyholder_key"
fingerprint = "<SHA-256 of the Keyholder certificate, 64 hex digits>"
timeout = "10s"
```

The request is signed with the slot key (it never leaves the host); the Keyholder certificate is
checked against `fingerprint` only, no CA is used. The Keyholder answers every refusal the same way,
so Insigno cannot tell an unknown slot from a wrong signature: the reason is `keyholder_refused`, or
`keyholder_clock_skew` when the clocks of the two hosts differ by more than 60 seconds.
`aldap check --online` makes a probe request that does not count as a release and reports the
certificate and the clock difference.

At start the store stays locked until the second half arrives:

- no connection or a failed TLS handshake: retried after 5 seconds, the pause doubling up to
  5 minutes; when the request was already sent, at most two retries (a release may have been
  counted);
- any other answer (refused, wrong certificate, an answer that does not open): no retry; the store
  stays locked until `aldapctl store unlock` (one more request).

While the store is locked, the values the admin panel set over the configuration file cannot be
read, only their names. The file then applies without them, with one exception: the API gives nobody
more than the admin panel may have left.

- When the admin panel holds a value of `api.token`, the API accepts no token over the network.
- When it holds a value for the addresses or the protection of the API (`api.enabled`,
  `api.listen`, `api.metrics.listen`, `api.tls.*`, `api.client_auth`, `api.client_ca`), the API is not
  open on the network at all.

`aldapctl` on the server works in both cases, `aldapctl store unlock` included. The event
`config_reload` with `ok = false` and a notice in the admin panel name what waits. Once the store opens,
Insigno reads the configuration again by itself, and the API opens with the values of the admin panel; no
restart is needed.

A Keyholder slot has a daily release limit: every start, every `store unlock` and every reload that
moves the second half to the Keyholder uses one release.

### Moving the second half between a file and a Keyholder

From a file to a Keyholder:

1. `aldapctl store keyholder-slot --dir /run/secrets --config /etc/aldap/aldap.toml` writes the slot
   key `keyholder_key` (`0600`, never overwritten) and prints a random slot id, the settings of the
   Keyholder slot (`KH_ID_n`, `KH_KEY_n_FILE`, `KH_SECRET_n_FILE` = the current `half2_file`) and
   the `[store.key.keyholder]` lines.
2. Add the slot to the Keyholder with those files (`n` is the number of a free slot there).
3. Replace `half2_file` with the `[store.key.keyholder]` lines, fill in `url` and `fingerprint`,
   and run `aldapctl reload`. The reload asks the Keyholder once and opens the store with the half
   it releases; a half that does not open the store, or no answer, refuses the reload and the file
   stays in use.
4. Once the reload has succeeded, remove the second half file from the Insigno host (keep a copy in a
   separate safe place): while it stays there, the Keyholder protects nothing.

Back to a file: put the second half into a file (`0600`), replace `[store.key.keyholder]` with
`half2_file` and run `aldapctl reload`; the same check applies.

### Re-keying

`aldapctl store rekey --dir /run/secrets --config /etc/aldap/aldap.toml` works on a stopped store:

1. Stop aldap.
2. Run the command: it reads the current halves (a Keyholder half costs one release), writes a new
   first half `store_half1-<UTC time>` and, when the second half is a file, a new second half
   `store_half2-<UTC time>`, then wraps the data key under the new halves. Existing files are never
   overwritten; on a failure before `vault.db` is replaced the new files are removed and the store
   keeps its key. A failure after that keeps them and says so: keep the previous halves as well
   until aldap starts with the new ones.
3. Put the printed paths into `[store.key]` and start aldap. A second half in a Keyholder stays the
   same.

The data is not re-encrypted: only the wrapping of the data key changes. `vault.db` is written anew
(as `vault.db.rekey`, then renamed), so it keeps no copy of the previous wrapping. A
`vault.db.rekey` left by an interrupted re-key stops the next one: remove it.

### Backup and restore

`aldapctl store backup --out /var/backups/aldap-store.tar` (an `admin` token or the IPC socket)
copies `vault.db`, `replica.db` and, in `standalone`, `directory.db` (docs/standalone.md) while
aldap runs (`GET /v1/store/backup`); the copies of all files are taken at one moment, between two
writes. The file is written as `<out>.partial` (`0600`), checked to be a complete
archive with `vault.db` (in `standalone` also `directory.db`) and the end of the archive (aldap
writes it only once every file is in), then renamed; an existing file is replaced only with `--force`. A copy cut short is refused.
The copy is collected in `store.dir` first and sent from there, so sign-ins and changes never wait
for a slow client; the disk of `store.dir` needs room for one more copy of the files. One copy is
downloaded at a time, and within an hour.
Every copy taken this way is the event `store_backup_downloaded` (`medium`): who took it, from which
address, how many bytes and whether to the end.

A backup is useless without both halves of the key **in force when it was taken**: a backup taken
before a re-key needs the previous halves, and with them it still opens. Keep the halves of each
period as long as its backups.

Restore: stop aldap, extract `vault.db` and `replica.db` (in `standalone` also `directory.db`) into
`store.dir` (owner the aldap user, mode `0600`), start aldap with the halves of the backup. Without
`replica.db` the copies are rebuilt from the directory. `directory.db` is the own directory itself:
nothing rebuilds it. In `privacy.seal_dir` two files matter: `aldap-privacy-log.seals` is moved away
first, because the seals made after the backup do not match the restored logs (docs/privacy.md «Seals
and the check»); `aldap-ended-access.list` stays, and on a new host is copied there before the first
start, so that people blocked or deleted after the backup do not get in again (docs/privacy.md
«Deleted and blocked people after a restore»).

### Scheduled copies

With `[store.backup] dir` set, the core writes the same archive on a schedule (SPEC §16.1):

```toml
[store.backup]
dir   = "/var/backups/aldap"   # a directory of its own, best on another disk
every = "24h"                  # at least "1h"
keep  = 14                     # 1–365
```

- The name of a copy is `aldap-store-<UTC time>.tar`, for example
  `aldap-store-20261215T030500Z.tar`. It is written as `<name>.partial` (`0600`), checked like the
  archive of `aldapctl store backup`, then renamed. A copy that fails leaves no file; a `.partial`
  of a stopped core is removed at the next start and never counts as a copy.
- The first copy is taken 5 minutes after the start when the newest copy in `dir` is older than
  `every` (or there is none), else `every` after the newest one; then one every `every`.
- After each copy the copies beyond the `keep` newest are removed. Only regular files whose whole
  name is a copy name are touched; other files, directories and links in `dir` stay. A failed copy
  removes nothing, so the last successful copy always stays.
- `dir` must be absolute and must not be the store directory, inside it or hold it. The root file
  system of the container stays read-only; the core writes only into `dir`.
- Each copy sends `store_backup_done{file, bytes}`; a failure sends `store_backup_failed{reason}`
  (`dir`, `write`, `rotate`, docs/events.md), which is in the default events of a notification
  channel.
- `aldapctl store status` and `GET /v1/store` (`backup`) show the
  interval, the number kept, the last successful copy and the reason of a failure after it. When
  the last successful copy is older than twice `every` (with none, twice `every` after the start),
  they warn, and the item «The store is backed up» of the compliance page asks for an action
  (docs/privacy.md); while copies succeed the item is marked by itself.
- A copy named with a time after the clock of the server (more than a minute ahead) is left by a run
  with a wrong clock. It does not count: the schedule, `backup-now`, `keep` and the warning about late
  copies look at the others only, and it is not removed. `aldapctl store status`, `GET /v1/store`
  (`ahead`), the log and the alarm of the admin panel name it until the next copy after it is gone:
  check the clock, then delete the file.
- Data of a deleted person stays in the copies for up to `keep` × `every` (14 days by default);
  the data processing notice and the register of processing name this term while copies are on.
- A change of `[store.backup]` needs a restart; a reload with a change is refused.
- In `standalone`, `aldap check` warns while scheduled copies are off.
- Restore from a scheduled copy as from any backup (above). The copy is encrypted with the key in
  force when it was taken; keep the key halves apart from the copies.

`deploy/compose/vault.yml` and `standalone.yml` write the copies into the volume `aldap-backups`,
mounted at `/var/backups/aldap`. A copy on the disk of the store is lost with it: put the volume
on another disk or copy its files elsewhere.

## Locked store

| | Store unlocked | Store locked |
|---|---|---|
| `auth = "upstream"` profiles | normal | normal |
| `auth = "local"` profiles | normal | bind → `unavailable`, before any directory lookup (`bind_fail{reason=store_locked}`, not counted by the rate limiter) |
| Insigno blocks in force | yes | yes: every blocked account stays blocked, also one whose block has passed its end (removed once the store opens) |
| Block list, block, unblock | yes | `503 store_locked` |
| Users, links, 2FA reset (`/v1/users`) | yes | `503 store_locked` |
| Directory copy on disk | written after every applied sync, read at start | not read; a copy applied meanwhile is written once the store opens |
| `/readyz` | — | unchanged (proxy profiles serve) |

The state and its reason are in `aldapctl store status`, `GET /v1/store` and `store` in
`GET /v1/status`; changes are the events `store_locked` (high, once per reason) and
`store_unlocked` (low).

| `store_locked` reason | Meaning |
|---|---|
| `pending` | (status only) the first Keyholder request is under way |
| `keyholder_connect`, `keyholder_tls` | no connection or TLS handshake; retried |
| `keyholder_fingerprint` | the certificate is not the pinned one; nothing was sent |
| `keyholder_refused`, `keyholder_clock_skew` | the Keyholder refused |
| `keyholder_response`, `keyholder_url` | the answer does not open / the address is invalid |
| `invalid_half` | the released secret is not a key half |
| `half1_unreadable` | the first half file cannot be read |
| `wrong_key` | the halves do not open this store |

## Insigno blocks

An Insigno block closes an account in every profile while the directory keeps it enabled. Stored in
the store under the key of the account («Record keys»), so it stays with a person whose entry the
directory renames or moves («Renamed entries»).

- bind: refused with `invalidCredentials` (`bind_fail{reason=blocked_local}`) before the password is
  checked with the directory; a UPN bind is pinned to the DN its lookup found, so another entry with
  the same UPN cannot pass; while blocks exist, a UPN that cannot be looked up is refused;
- search and virtual groups: the account is left out of results, `member` and `memberUid`, also from
  the replica;
- `until` (optional): the block ends at that time; the expired block is removed within 30 seconds
  (`local_block_removed{source=expiry}`).

| | API (`/v1/blocks`: scope `locks:read` to list, `locks:write` to change) | CLI |
|---|---|---|
| List | `GET /v1/blocks` | `aldapctl blocks` |
| Block | `POST /v1/blocks {"account", "reason", "until"}` | `aldapctl user block <account> --reason TEXT [--for 24h]` |
| Unblock | `DELETE /v1/blocks/{account}` | `aldapctl user unblock <account>` or `<key>` |

An account with a role in the admin panel is blocked and unblocked by the role `admin`, a token with the
scope `admin` or `aldapctl` only, and so is the block an administrator set lifted (SPEC §43.11). A
block set before version 0.102.0 counts as an administrator's.

`account` is `sAMAccountName` (`uid`), a UPN (`mail`), `DOMAIN\user` or a DN; it must name exactly
one entry under the subtrees of the profiles of an upstream (`404` none, `409` several). To lift a block,
name the person by the name or the DN they have now, or give the key of the block. The name a block shows
is the one of the day it was set, and somebody else may have it by now: when nobody who has the name now is
blocked, the answer is `409 by_key` with the keys of the blocks that show it, and `aldapctl blocks` lists
them all. While the directory does not answer, only the key lifts a block. `reason` is
required (at most 500 characters). Events: `local_block_set`, `local_block_removed` (`by`, `reason`,
`until`, `source` = `api`, `cli`, `expiry`; the account in the envelope, hashed with
`events.hash_accounts`).

A block outlives a restore of the store from an older backup (docs/privacy.md «Deleted and blocked
people after a restore»): it is then listed with the origin `restore` and without a reason, by its
key until a copy of the directory knows the account; `aldapctl user unblock <key>` removes it too.

## Directory copy on disk

In `server.mode = "vault"` every profile with `cache.mode = "replica"` keeps its copy in
`replica.db` (SPEC §17.1):

- every applied copy is written (one record per profile); a failed write is logged, the copy in
  memory keeps serving;
- at start, or once the store is unlocked, a replica without a copy takes the one on disk and serves
  it at once, also without the upstream; the next sync replaces it as usual;
- after a start with the store locked, a copy synced before the unlock replaces the one on disk only
  through the sync guard: a change over its limit keeps the copy from disk in force and is held for
  review (`sync_held`);
- a copy is tied to the profile and upstream sections it was built with (the cache fingerprint of
  docs/cache.md): after a change of either, or a binary that encodes the copy differently, it is not
  read and the profile waits for its first sync.

`GET /v1/status` (`replicas`) and `aldapctl status` show for each replica profile whether it has a
copy, its number of accounts, its age and its source (`upstream`, or `disk` until the first sync
after start). `aldap_replica_age_seconds{profile}` counts the age of a copy read from disk from the
time it was synced.

In `proxy` mode nothing is written, also with `[store]`.

## Access state

The copy keeps service fields of each AD account that clients never see unless the profile returns
them by its own rules: `objectGUID`, `sAMAccountName`, `userPrincipalName`, `userAccountControl`,
`accountExpires` and, with `directory.respect_lockout = true`, `lockoutTime`.

In vault mode, once a profile has a copy, a user bind is checked against it before the password
leaves Insigno (SPEC §17.2); the client sees `invalidCredentials`, the event says why:

| State in the copy | `bind_fail` reason |
|---|---|
| not in the copy (removed from the selection, or the bind name does not resolve to one account) | `unknown_account` |
| disabled (`userAccountControl` bit `0x2`; `kind = "generic"`: matches `[[upstream]] disabled_filter`) | `disabled` |
| `accountExpires` passed on Insigno's clock (also between two syncs) | `expired` |
| left the copy with traces of activity, and the directory says it is disabled or past its end (below) | `disabled`, `expired` |
| `lockoutTime` set, only with `directory.respect_lockout = true` | `locked_in_ad` |

A temporary lockout in the directory is not taken over by default. Before the first sync (or the
first copy read from disk) the state is unknown and the directory decides. A UPN bind is pinned to
the account its lookup found, as with Insigno blocks.

`kind = "generic"` directories have no standard attribute for a disabled account: `disabled_filter`
of the upstream names the one the directory uses, for example `(nsAccountLock=TRUE)` (389 Directory
Server, FreeIPA) or `(pwdAccountLockedTime=*)` (OpenLDAP with the password policy overlay). The
directory evaluates it: with every sync for the accounts of the copy and of the administrator groups,
and, for a profile without a copy, at each bind on the one account the name resolved to, before the
password goes to the directory. A matching account is refused with `disabled`. Without the filter a
store-backed configuration warns in `aldap check`: an account disabled in such a directory keeps
signing in with its Insigno password. There is no end date for such accounts. For `kind = "ad"` the key
is an error.

## Disabled accounts and lost access

SPEC §32.3. A copy reads and keeps only the accounts that can sign in: the accounts disabled in
the directory or past their end (`accountExpires`) are left out, and the applications do not see
them. The default filter of a `kind = "ad"` profile adds the condition of an enabled account; a
generic directory leaves out the accounts that match `disabled_filter`. `include_disabled = true`
of a profile (`server.mode = vault`) keeps them in its copy, where the binds refuse them as in the
table above; the register of processing names such profiles. The selection of administrators
follows `[web.admin] include_disabled` the same way, in every mode.

The store keeps a mark of activity of each account (bucket `activity`): the first and the last
action and the last sign-in to the admin panel. A bind with the Insigno password, a sign-in and a change
on the user page or in the admin panel mark it; reads do not. The time of the last action is written
at most once an hour.

An account has traces of activity when the store keeps any record of it: an Insigno password, 2FA, a
link or an admin panel password, an Insigno block, a lock for inactivity, an acknowledgement of the
notice, a mark of activity, a request about personal data, or an entry of the log of actions with
personal data other than the automatic collection.

After every sync of a copy and of the selection of administrators the core compares the accounts
of every copy and of the selection with the previous ones. It waits while a copy is missing: then no
absence is known. An account is known by its record key alone, so one whose entry has no identifier
counts as absent («Record keys»).

- An account that left every copy and the selection without traces leaves the store with the
  same sync: its entries of the automatic collection are deleted (`data_deleted`, kind
  `accounts`, rule `left_selection`).
- An account with traces gets a record of lost access (bucket `access_lost`) with the
  applications or the role it lost. The core looks up its state in the directory at once and
  again once a day: disabled, past its end, or absent. Its binds are refused with `disabled` or
  `expired`, or with `unknown_account` while the state is not known or the account is absent. The admin panel lists it on «Users» and, when it lost a
  role, on «Administrators» («Lost access»).
- An account that returns to a copy or to the selection loses the record. A record of a lost
  role alone leaves after `privacy.grace_days`; the planned deletion counts the lost access of
  the applications from the loss (or from the end of the account) and removes the record and the
  mark when it anonymises the account.
- An emptied list of role groups clears the selection without records: no account lost its role
  in the directory.

`server.mode = standalone` keeps its own accounts: nothing leaves its store this way.

## Lock for inactivity

SPEC §34. `server.mode = vault` and `standalone`; off by default. Nothing is written to the
directory: the lock is Insigno's, for `auth = "upstream"` profiles too.

```toml
[vault.policy]
inactive_lock_after = "2160h"   # the account: no action anywhere for 90 days
app_inactive_after  = "720h"    # an application: no sign-in to it for 30 days
inactive_warning    = "336h"    # empty = 336h; "off" = no warning, only the event

[profile.wiki]
inactive_after   = "off"        # empty = app_inactive_after; a duration = its own limit
inactive_restore = "self"       # self (default) or admin
```

| level | activity | what is locked |
|---|---|---|
| account | any action of the mark of activity, and a successful bind in any application | every application and the user page |
| application | a successful bind in that application | binds in that profile and its own password; the other applications work |

- Limits are 24h–87600h; `inactive_warning` is 24h–2160h and shorter than every limit in force.
  The value of an application overrides only `app_inactive_after`: an application with `"off"`
  still refuses an account locked whole.
- An application under a rule needs `cache.mode = "replica"`: the copy lists who has access.
  `aldap check` refuses a profile with `mode = proxy` without a copy under a limit in force; set
  `inactive_after = "off"` there. Profiles with `mode = honeypot` or `mock` have no rule.
- Not counted and never locked: the technical logins of the applications (`client_bind`), the
  service account of an upstream (`bind_dn`, when a copy holds it) and the emergency
  administrator (not an account of the directory; the admin panel is not locked).
- The counting starts no earlier than the account got access: an account present when a limit is
  turned on counts from its last action, or from the change without one; an account that enters a
  selection later, or comes back to it, counts from then. A limit turned on or shortened locks
  nobody earlier than `inactive_warning` after the change (as the age of passwords); a longer limit
  keeps the time of the earlier change.
- The core looks at the accounts of every copy every 15 minutes, while every copy is in force. A
  lock sends `account_inactive_locked{after}` or `app_access_inactive{after}` (envelope `account`,
  `profile`).
- A bind of a locked account is refused before the password goes to the directory:
  `invalidCredentials` and `bind_blocked{reason=account_inactive|app_inactive}`. It counts against
  the address like an Insigno block, not against the account. In an `auth = "local"` profile the
  refusal costs the time of an unknown name, as the other states of an account (SPEC §18.1). The
  user page refuses an account locked whole.
- The locks stay when a rule is turned off; the records of the last binds and of the start of the
  counting are deleted with the rule that needed them. The last bind of an account in an
  application is written at most once an hour, only while a rule is in force.
- A lock refuses the account in every application, with a copy or without one, by every form of its
  name: the directory is asked first which account a name is of (a UPN too) and for its identifier.
- A lock is a trace of activity: an account that left the copies with a lock gets a record of lost
  access, and the planned deletion removes its records when it anonymises the account.

### Warning, list and giving access back

SPEC §34.3–§34.5.

- **Warning.** For `inactive_warning` before the lock the account or its access to an application
  is in the state `inactive_soon`: the user page shows a banner and the date on the account screen;
  the admin panel lists it on «Users → Lock for inactivity», counts it on the tile of the overview and
  shows it on the card. The value of an application (`profile.<name>.inactive_warning`: a duration,
  `"off"`, or empty for the general value) overrides the general one for that application. With
  `"off"` nobody is listed before the lock, and the lock comes at the next pass with its event only.
- **List.** `GET /v1/inactivity` (scope `admin`, or `inactivity:read` with `allow_cidrs` for an
  external notification system), `aldapctl inactivity`, the admin panel list: the account, its
  identifier in the directory, the kind (`account`, `app` with the profile), the state
  (`inactive_soon`, `inactive_locked`), the date and who gives the access to the application back.
  Without a filter, the coming locks within the warning period of each rule and the locks set;
  `within` sets the horizon; `account` lists every coming lock of one account. The counts `soon`
  and `locked` are of every account, whatever the filter. Each account in an answer to a token is
  an entry of the log of actions with personal data (`export`, `inactivity`); the answer holds no
  password. While a copy of the directory is not in
  force the list answers `503`; the card, the user page and the copy of data then show the locks
  set only.
- **Giving access back.** The time of inactivity counts again from the moment of the return.

  | what | who |
  |---|---|
  | the whole account | an operator or an administrator in the admin panel (a fresh 2FA code), `aldapctl user restore-access`, `POST /v1/users/{account}/restore-access`; an account with a role in the admin panel — only the role `admin` in the admin panel |
  | access to an application, `inactive_restore = "self"` | the person on the user page with a code of a 2FA connected before the access was taken away (no password), and an operator or an administrator |
  | access to an application, `inactive_restore = "admin"` | an operator or an administrator only |

  The user page offers the return only to a person whose 2FA was connected before the access was
  taken away (an account with a role in the admin panel: connected with a link); otherwise it says to
  contact IT support. A wrong code counts as a failed attempt of the user page. Each return sends
  `account_inactive_restored{by,source}` or `app_access_restored{by,source}` (`source`: `panel`,
  `api`, `cli`, `portal`) and an entry of the log of actions with personal data.
- **Admin panel.** The keys `inactive_lock_after`, `app_inactive_after` and `inactive_warning` are in
  the group `policy` of the Settings page (in days, `0` = off) while the admin panel may change it.
  An application of the file with `console = "edit"` and `mode = "proxy"` has its own days without a
  sign-in, its warning (an empty field takes the general value, `0` turns it off) and who gives the
  access back on its change form; `aldapctl app set --inactive-after`, `--inactive-warning`,
  `--inactive-restore` set the same. An application created in the admin panel follows the general
  rule. The users list has the filter «Locked for inactivity» while it counts someone; the people
  of an application show an access taken away, and its page links to the users list with that
  filter and the application while it counts someone.
- **Personal data.** The copy of data holds each lock and coming lock with its date. The register
  of processing names the purpose while a rule is in force; the notice and the register name each
  token with `inactivity:read` as a recipient.

Store: bucket `inactivity` (schema 14).

## Sign-in history

SPEC §38.5.

- With `[store]`, in every mode, the core keeps the events for `privacy.signin_history_days` days
  (default `365`, `1`–`365`): attacks, actions of administrators, changes of passwords, 2FA and
  settings, events of the server. The sign-in history is the part of them about sign-ins and their
  refusals through LDAP, the user page and the admin panel, the locks and their removal (`bind_ok`,
  `bind_fail`, `bind_blocked`, `web_login_ok`, `web_login_fail`, `web_blocked`, `lock`, `unlock`).
  Three kinds are not kept: `search` and `session_summary`, one for every request and every connection
  of an application, and `shadow_diff`, the lists of DNs of a comparison. The history reads the event bus
  outside the path of a bind: `[events] include`, `exclude` and `hash_accounts` apply to it as to
  every receiver. Without `[store]` only the buffer of events in memory exists
  (`[events] buffer_size`); `proxy` without `[store]` does not change.
- The successful sign-ins of one name, application and address within one clock hour are one
  record with `data.count` and `data.last` (the time of the last one). The binds the limits refuse
  before the password is checked (`ip_locked`, `account_locked`, `negative_cache`, `lockdown`,
  `rate_limited`) are joined the same way, by the reason and where the lock acts as well. In one
  application, from one address and for one reason 100 names an hour have records of their own; the
  refusals of the others are one record without a name and with `data.others` = `true`. The sign-ins to
  the user page and the admin panel refused before the password or the code was looked at (`blocked`,
  `no_session_key`, `service_refused`, `unavailable`, `no_access` and the like) are joined in the same
  way. Every wrong password, every other refusal, a lock and its removal are a record each. The records of the history
  have no sequence number (`seq` = `0`).
- Of any other events that are equal but for the time, the first of a clock hour is a record of its own,
  and those after it are one more record with `data.count` and `data.last`.
- Every class of events has a bound of its own for an hour, so a flood of one hides nothing of the
  others:

  | Class | Records an hour | Of one |
  |---|---|---|
  | refusals before the password or the code is checked: LDAP, the user page, the admin panel | 5000 | address: 1000 |
  | wrong passwords for names that no copy of a directory has | 10 000 | address: 2000 |
  | wrong passwords of the accounts there are | 20 000 | account: 200 |
  | locks and their removal | 5000 | — |
  | locks of the web sign-in (`web_blocked`) | 5000 for the admin panel and 5000 for the user page | — |
  | successful sign-ins, joined | 100 000 | — |
  | any other kind that anyone who reaches an address of the server can cause (attacks, `rate_limited`, `op_denied`, `api_denied` and the like) | 1000 each | — |
  | any other kind that names who acted (actions of administrators, changes of the directory) | 20 000 each | person and action: 5000 |
  | every other kind | 5000 each | — |

  The hour is that of the clock of the server; when the clock is put back, the counts begin anew.
  What is above a bound is one record of the hour without a name and an address, with `data.others` =
  `true` and the count, and a warning in the log of the core. A name takes at most 512 bytes of a
  record and ends with `…` when it was cut.
- The pass of deletion (03:00 local time) deletes the records past the term, with
  `data_deleted{kind = signin_history, rule = signin_history_days}` and a rewrite of the files of the
  store. `0` keeps nothing: new records are not written and the next pass deletes the kept ones. In
  `proxy` with `[store]` and no profile that checks a 2FA code `privacy.signin_history_days` and
  `privacy.change_values_days` are the only keys of `[privacy]`, and the pass runs for the history,
  the log of values and the log of actions with personal data alone; `privacy.seal_dir` works there
  too.
- While the store is locked the records wait in memory (at most 10 000; the rest are lost: the event
  `log_records_lost`) and a selection answers from the buffer.
- **After a restart** the page of events of the admin panel, `aldapctl events` and `GET /v1/events` without
  `after` show the same events as before it.
- **Selection.** `GET /v1/events` with `account`, `address` (an IP address or a network),
  `app` (the profile), `result` (`ok`, `fail`, `blocked`, `lock`, `unlock`), `since` and `until`
  (RFC 3339, or a duration back from now: `30m`, `24h`, `7d`), with `types` and `limit`;
  `aldapctl events` with the same flags (`docs/api.md`, `docs/aldapctl.md`). The answer holds the
  newest `limit` records, oldest first; the header `ALDAP-Events-Source` says `history` or
  `buffer` (no history kept). A sign-in to the user page or the admin panel has no application: it is
  found by the person, the address, the result or `types`.
- **Whose a record is.** A sign-in of an account of the copies of the directory carries the key of
  the account, so its records stay with the person when the login changes or is given to somebody
  else. In `vault` and `standalone` the store also remembers the names each account had (the login,
  UPN, DN and the value of its first RDN; at most 50): a refused sign-in under a former name is of the
  account that had it last, and of the one that has it now when it was given away. Names changed before
  version 0.105.0 are not known. The names are encrypted, go with the account when it is anonymised or
  leaves the copies without traces, and are deleted when the history is not kept. The sign-ins of the
  emergency administrator are of no account, whoever has the same login. A name nobody has or had
  has no key; neither have the records made before version 0.89.0.
  Such a record is found by its name. Of the data of an event the history keeps a fixed list of
  fields, none of which names a person.
- **Personal data.** A selection by a person takes the key of the account, every name of it found in
  the copies of the directory (the login, sAMAccountName, UPN, DN) and their hashes, and is an entry of the
  log of actions with personal data of the account (`view`, `signin_history`), also of one that left
  the copies; without that entry there is no answer (`503`). In `proxy`, without copies,
  it compares the given name only. Anonymisation of an account removes its names, their hashes and
  its key from the history, former logins included; the rest of each record stays. The register of processing names the history,
  its purpose and its term while it is kept. The notice to people does not change: logs outside
  its page follow the rules of the organisation. The copy of data holds the records with the key of the
  account only (`docs/limitations.md`).

Store: bucket `signin_history` (schema 15); a key is the time and a random suffix and names nobody.

## Refusal of the service account

When the directory answers the bind of the service account of an upstream with anything but success
(a wrong or expired password, a disabled or locked account, a demand for signing or TLS), the source
of truth refuses Insigno, and by default nobody signs in through that upstream (SPEC §32.4,
docs/upstream.md):

- binds of people by any form of the name, Insigno passwords included, and searches answer
  `unavailable` with `bind_fail{reason = service_refused}`; nothing is counted against the account
  or the address;
- the user page refuses every sign-in, and the admin panel lets in the emergency administrator only;
- a refusal of the credentials (`52e`, `525`, `532`, `533`, `701`, `773`, `775`) also stops every
  bind of the service account, so the directory does not lock it: binds start again after a reload
  (a changed secret or configuration) or a new check; other refusals clear with the first bind that
  succeeds.

A directory that cannot be reached (DNS, connection, timeout, TLS) is not a refusal: the copy keeps
people signing in as described above.

`[directory] on_service_refusal = "use_copy"` keeps every profile with `auth = "local"`, the user
page and the admin panel working from the copy during a refusal, as if the directory could not be
reached: Insigno passwords sign in, an account without one does not. `profile.<name>.on_service_refusal`
(`stop` or `use_copy`) overrides it for one application in both directions. `use_copy` is valid
only in `server.mode = "vault"` and in profiles with `auth = "local"`; `aldap check` warns while it
is set, because the directory no longer decides who signs in. The key does not change the copy:
switching it keeps the copy on disk and in memory.

## Sync guard

A sync that removes or disables more than `directory.guard_percent` (default 20) of the accounts of
the copy in force is held when that copy has at least `directory.guard_min_users` (default 20)
accounts (SPEC §17.3). The copy in force keeps serving. `guard_percent = 0` holds any loss. Only an
account that had access in the copy in force can be lost: the new copy does not have its record key any
more, or refuses it for any reason of the access state above (disabled, `accountExpires` passed, or
`lockoutTime` set with `directory.respect_lockout = true`). An entry with the same DN and another
identifier is one account lost and one added.

The first sync of a profile has nothing to compare with and is never held. Nor is the first one after a
change of the settings of the application or of its directory: the copy made for the former settings is
served to nobody, so without the new one nobody would sign in. The new copy is compared with it all the
same, and when more than `guard_percent` of the accounts are missing, the alert «Many accounts disappeared
after a change of settings» names the application and their number, for a day or until they are back.
People with new record keys wait where a name of theirs has records («A name of another account»).

| | API (scope `admin`) | CLI |
|---|---|---|
| Review | `GET /v1/sync/{profile}/held` | `aldapctl sync review <profile> [--json]` |
| Approve | `POST /v1/sync/{profile}/held {"decision": "approve", "id"}` | `aldapctl sync approve <profile>` |
| Reject | `POST /v1/sync/{profile}/held {"decision": "reject", "id"}` | `aldapctl sync reject <profile>` |

The review lists the accounts the snapshot removes or disables (`before`, `after`, `lost`,
`percent`, `changes` with `change` = `removed`, `disabled`, `expired` or `locked_in_ad`). A held
snapshot has an `id`; a decision that carries it applies only to that snapshot (`409 held_changed`
when a newer one replaced it), and aldapctl always sends the one it showed. Approve applies the
snapshot; reject drops it and the copy stays. A held snapshot lives in memory only: a newer held
sync replaces it, a sync within the limit applies and clears it, a restart drops it.

Events: `sync_held` (high, once per held change), `sync_approved`, `sync_rejected` (medium, `by`).

End dates are watched apart from the guard: a sync that sets an end date (`accountExpires`), or
moves one earlier, for more than `guard_percent` of at least `guard_min_users` accounts of the
copy in force is applied, not held, and emits `sync_expiry_warning` (high; `before`, `changed`,
`percent`, `earliest`, the nearest new date), which the default notification channels send. The
accounts are refused by the clock of Insigno when their dates come; until then nothing changes. Dates
moved later are not counted.

## Record keys

The records of an account in the store (Insigno password with its history, 2FA, password link, Insigno
block, lock for inactivity, browsers and systems, personal data actions and requests, admin panel draft)
are kept under a key made of the identifier the directory gives the entry when it is created. The
directory does not change it when the entry is renamed or moved, and gives it to no other entry:

| Directory | Identifier | Key |
|---|---|---|
| `kind = "ad"` | `objectGUID` | the 16 bytes in hexadecimal |
| `kind = "generic"`, and the own directory of `standalone` | `entryUUID` (RFC 4530) | SHA-256 of the value in lower case |

A name, a DN, a login or a mail address never gives a person records or access: it only finds the entry.
The name of an `[[upstream]]`, its servers and its `base_dn` have no effect on the records either. A
directory may get another name or move to another server, and it may leave the configuration and come
back: its people have their records as before. While it is out, nobody has them, and the terms of the
records of people without access run (docs/privacy.md).

### Accounts without an identifier

Where Insigno keeps records, in `vault` and in `proxy` with `[store]`, an entry without exactly one valid
identifier does not exist for the applications: the person does not sign in, is not found by a search, is
no member of a group and has no user page and no role in the admin panel. The client gets the answer for
an unknown name; the event gives the reason `no_id`. A valid `objectGUID` has 16 bytes; a valid
`entryUUID` has 32 hexadecimal digits in the form 8-4-4-4-12; neither is zero.

The usual cause is the service account, which has no right to read the attribute ([upstream.md](upstream.md)).
`aldap check --online` tells it before the start (the row `identifier`); while the service runs, the alert
«Account records without an owner» names the directory and the number of accounts, and `aldapctl status`
shows the same. The records stay in the store: once the identifier can be read, the person signs in as
before.

### One identifier in two places

Two entries with the same identifier are two people Insigno cannot tell apart: in the copies of two
directories, or twice in one. None of them signs in, and none has records, for as long as it lasts; an
Insigno block under this key holds for all of them. The alert «Account records without an owner» names the
directories and the number of identifiers, and the server log names the people. Nothing is deleted: once
the identifier stands in one place, the person of that entry has the records.

- **One directory in two `[[upstream]]` entries** is no such case when both name a server in common in
  `servers`: a person is one person there. `aldap check` warns about two entries with the same `base_dn`
  and no server in common. Two domain controllers of one domain in two entries need a common server too.
- **A restored or a test copy of a directory** next to the real one has the same identifiers: disconnect
  it.
- Only what the core reads can be compared: the copies of the directories, the administrators of the
  admin panel and the people an application without a copy asked about in the last 24 hours. So when the
  second entry leaves such a directory, the other person is let in again within 24 hours.

### Whose password the directory checks

A password of the directory is checked with the entry of the person, and with no other. Before it is sent,
Insigno reads the entry on the same server: at the DN it knows from the copy, and, when another entry or
none is there, by the identifier. The password goes to the DN the entry has now, once. So a person who was
renamed or moved a minute ago signs in with the password as before, and somebody who got the former DN
does not sign in as that person. When the directory has no such entry any more, nothing is sent, and the
event gives the reason `entry_gone`; when the entry cannot be read, the answer is that the directory is
unavailable. Blocks are checked with the entry that was read.

This holds wherever Insigno knows the person from a copy or from the list of administrators: in an
application and on the user page in a transition period, in an application with 2FA over the directory,
for a link that connects 2FA, and for the sign-in to the admin panel in `proxy`. An application without a
copy asks the directory for the name at every sign-in.

Whoever has no entry under `base_dn` of a connected directory or in `bases` of the application does not sign
in, by any form of the name: a person of another domain of the forest or of a trusted domain needs an
`[[upstream]]` of that domain.

### Renamed entries

Everything stays with a person whose entry the directory renames or moves, blocks included. Somebody who
gets the former login or DN gets none of the records, and an Insigno block of the former holder of a name
does not apply to the new one. An entry deleted and created again has a new identifier, so it has none of
the records either: what happens then is the next section.

### A name of another account

An entry that was deleted and created again, and an entry that got the name of somebody who left, look
the same to Insigno: a name it knows, with another identifier. If it simply let the account in, a block
or 2FA would be gone by deleting and creating an entry. So the account **waits for a decision** (SPEC
§50.3) when all of this is so:

- its login, its `userPrincipalName` or its DN is or was the name of another record key;
- under that key there is, or was until its term ended, an Insigno password, 2FA, an Insigno block or a
  lock for inactivity;
- the directory of the account, asked for the entry with that other key, answers that there is none. A
  disabled entry is one, and so is an entry only another application reads. When the directory does not
  answer, a new copy makes the account wait until the next one, which asks again; a bind is answered
  `unavailable`. An earlier entry whose identifier is not kept (`kind = "generic"` and a block older than
  0.124.0) cannot be asked about: the account waits.

Nobody waits whose namesake is in the same directory: they are two people. Nobody waits whom Insigno
knows by this name already: a directory that is taken out, added or given another name stops nobody it had
before. An account that is looked at once and has no such namesake is known from then on. The names are
looked at with every copy of a directory and, in an application without a copy, before the password goes
to the directory. In `standalone` nobody waits: a name of the own directory changes no identifier.

While an account waits, every sign-in to an application, to the user page and to the admin panel is refused
like one with an unknown name (`name_held`), its password is not sent to the directory, and the searches do
not show it. The state is kept in the store under the new key. It does not end by itself: not with the
term of the former records, not when they are deleted, not with a restart. It is in force while the store is
locked too; new names are not looked at then. Once the waiting account itself is gone from the directory, the
state is deleted with its other data, when their term ends.

An administrator with the role `admin` decides in the admin panel («Waiting for a decision», from the alert
or from the list of users) or with the CLI; a fresh 2FA code is needed in the admin panel. Both show what is
kept of the earlier account: a block with its reason and its end, a lock for inactivity, an Insigno
password, 2FA, a role. **The name does not tell who it is:** ask the person, or look at the history of the
entry in the directory.

| Decision | What happens |
|---|---|
| `same`: the same person | the block and the locks for inactivity apply to the new account too, with the same reason and end; when it has a block already, the one that ends later applies, and only the role `admin` lifts it when that role set either of the two. They come back after the restore of an older copy of the store ([privacy.md](privacy.md) «Deleted and blocked people after a restore»). An Insigno password and 2FA do not pass: create a link on the card of the account. Until the person uses it, the password of the directory opens no application with `auth = "local"` in a transition period, sets no Insigno password and connects no 2FA. In `proxy` this ends with the term of planned deletion only when the directory does not have the account any more |
| `other`: another person | the account signs in as a new one. What is kept of the earlier account stays under its own key and is deleted when its term ends |

🟢

```sh
aldapctl user held
```

🟠 The decision applies at once. `--former KEY` decides about one earlier account only.

```sh
aldapctl user admit ACCOUNT --as same
```

The decision holds for this pair of record keys as long as anything is kept of the earlier account, also when
the other data of the new one are deleted by their term meanwhile. Events: `account_held`, `account_admitted`
([events.md](events.md)).

- **A rebuilt directory gives everybody a new identifier.** After a change of the settings its copy is
  applied, and everybody with records waits. Decide about many accounts at once: 200 rows at a time on the
  page, any number of accounts in one command.
- **Whoever lost 2FA or an Insigno password with the term of planned deletion** starts with a link too when
  the access comes back: the password of the directory alone does not replace what was there.
- **At the first start of a version with this rule** the people of the kept copies are known and do not
  wait. Only an account whose name stands in an Insigno block of another key waits.

### A store of an earlier version

A store made by version 0.19.3 or earlier with Active Directory opens as before: the keys are the same. A
store of an earlier version that holds records of people of a directory of `kind = "generic"` keeps them
under keys made of the DN or of an attribute of choice, and for some of them nobody can tell whose they
are. Insigno does not guess: with such a directory in the configuration the core does not start with this
store and refuses a reload, also while the store is locked. Nothing in it is changed. Set up a new store
(«Creating the store») and send the people links to set a password. Without such a directory in the
configuration the store opens.

## Administrator selection

The members of the `[web.admin]` groups (`admin_group`, `operator_group`, `viewer_group`) are read
from the upstream (`web.admin.upstream`, required with more than one upstream) at start, every
5 minutes and right after the store is unlocked, and kept in the store; a failed read (also a
member search the directory cut at its size limit) keeps the stored selection and is retried after
30 seconds. Nested groups count (AD: the in-chain matching
rule; other directories: `member`/`uniqueMember` up to 10 levels). An account in several groups has
the highest role. In `standalone` the groups are groups of the own directory, and only the role
`admin` changes them, the groups nested in them and the entries of their members (SPEC §21.1).
Each account is stored with its service fields (the access state above).

**A reading that is not complete takes roles and deletes nothing** (SPEC §50.2). It is one where a role
group is not found, a member has no identifier the service account can read, or a group is empty
while somebody had its role. Whoever it does not show has no role from then on and does not sign in to the
admin panel. The admin panel password and the admin panel link stay, and so do the limits of an account with
a role on the user page. The alert «The groups of the administrators were not read completely» names the
groups. Once the groups are read in full, whoever is in them signs in as before, and whoever is not loses
the role for good. When the loss is right already, confirm it on «Administrators» («Lost access») or with
`aldapctl admins confirm-loss`: the admin panel password and the link are deleted then. An AD group all of
whose members are disabled is not empty.

Without role groups the stored selection is emptied. `aldapctl store status` shows the number of selected accounts.

The selection decides who signs in to the admin panel and with which role; the sign-in
and the admin panel link are described in `docs/web-api.md`.

### Admin panel sign-in

SPEC §32.1, §32.2.

- An account has one 2FA record with its origin: `link` (connected with an admin panel link), `self`
  (connected on the user page), `user_link` (connected with a link for connecting 2FA) or `window` (connected by the person while `[web.portal] self_enroll_until` was open). The admin
  panel accepts only `link`. The user page, the
  applications with `second_factor = "totp"` and the admin panel take the codes of the same app.
- An account with a role in the admin panel gets its app with an admin panel link only: the user page
  connects none for it, refuses its sign-in without one (`totp_required`) and asks for its code
  in a password link. Only the role `admin` resets that app.
- In `vault` and `standalone` the admin panel is opened by the admin panel password: an argon2id hash in
  its own bucket, with its own history, set by the person with an admin panel link or on the page
  «Your admin panel sign-in», never by an administrator. It has at least 16 characters, follows the
  rest of the password policy and differs from the Insigno password of the account (both ways: a new
  Insigno password equal to the admin panel password is refused too). Event `console_password_set`.
- An account that leaves the role groups loses its admin panel password and its admin panel link at the
  sync of the selection that no longer has it (`console_password_removed`, `password_link_revoked`
  with reason `role`), once the groups were read in full or an administrator confirmed the loss; a role
  given again needs a new admin panel link. Without role groups every
  admin panel password goes.
  Erasing the secrets of a person (SPEC §27) removes it with the 2FA secret, the Insigno password and
  both kinds of links.
- Before this version the store kept the 2FA of the admin panel apart from the 2FA of the user page.
  At the first unlock after the upgrade the record of the admin panel becomes the one record of the
  account, with origin `link`; a record of the user page next to it is dropped and the user page
  says once that the codes come from the app of the admin panel now (`totp_merged`).
- After the upgrade the administrators from the directory have no admin panel password yet and cannot
  sign in (`no_console_password`): the emergency administrator, or another administrator with the
  role `admin` who already has one, creates an admin panel link for each of them in the admin panel (card
  of the user, «Admin panel sign-in»), or `aldapctl admin link <account>` on the host of aldap over the
  IPC socket (docs/aldapctl.md). An admin panel link of an account that has an app connected with a
  link asks for a code of it and sets only the password.

## Insigno passwords

A profile with `auth = "local"` checks the password a user set in Insigno, the **Insigno password**:
the user page, the admin panel and `aldapctl` call it so too. The directory is the
source of accounts and of their state, not of passwords: **the password of the directory is never
stored, neither in the clear nor as a hash, also not in the transition period**
(`TestDirectoryPasswordNeverStored`).

```toml
[server]
mode = "vault"

[vault.policy]
breached_file = "/etc/aldap/breached.txt"

[profile.app]
auth = "local"
transition_until = "2027-03-01T00:00:00Z"
[profile.app.cache]
mode = "replica"
```

### Bind

The name is looked up in the directory copy of the profile, without a request to the upstream. All
forms denote the same account and share one failure budget of the rate limiter: the virtual DN,
`user@domain` (the stored `userPrincipalName`, or `sAMAccountName@<domain of the base DN>` on AD),
`DOMAIN\user` and the bare account name. In a `kind = "generic"` directory the names are `uid` and
`mail`.

Checks run in this order; the client sees `invalidCredentials` for every refusal, the event names
the reason:

| Step | `bind_fail` reason | Counted by the rate limiter |
|---|---|---|
| limits and locks of the address and the account | as before | — |
| the store is locked → `unavailable` | `store_locked` | no |
| the profile has no copy yet → `unavailable` | `upstream_error` | no |
| the name denotes no account of the copy | `unknown_account` | address and account |
| the account has a name of another one and waits for a decision | `name_held` | address and account |
| Insigno block | `blocked_local` | address |
| access state (disabled, expired, locked out with `respect_lockout`) | `disabled`, `expired`, `locked_in_ad` | address and account |
| `second_factor = "totp"`: no 2FA connected | `totp_not_enrolled` | address |
| `second_factor = "totp"`: the password does not end with six digits | `totp_invalid` | address and account |
| no Insigno password (outside the transition period) | `no_local_password` | address |
| `password = "per_profile"`: no password of the application | `no_app_password` | address |
| wrong password | `invalid_password` | address and account |
| `second_factor = "totp"`: wrong or used code | `totp_invalid` | address and account |
| no free hash slot within 5 s → `busy` | `busy` | no |
| a record of the store cannot be read → `unavailable` | `store_error` | no |

Every refusal after the lookup costs one hash computation, also for an unknown, blocked or
disabled account and for one without a password: a placeholder hash with the costs in force is
computed, so the answer time does not tell these cases from a wrong password. There is one
exception: in the transition period an account without an Insigno password is checked by the
directory and no hash is computed; the usual time of a refusal holds that request too, so the
answer comes with the others while the directory answers as usual (docs/limitations.md). When a stored hash
still has higher costs than those in force (the costs were lowered and its owner has not signed
in since), the placeholder uses the costs of the slowest stored hash: an Insigno password, an admin panel
password or an imported `{ARGON2}` hash; the stored hashes are read
after the start, after every reload and, while hashes are written, at most once a minute, so the
placeholder comes down once the slower hashes were computed anew. A wrong password for a hash
cheaper than the placeholder (after the costs are raised, a hash not yet computed anew; after they
are lowered, one already computed anew) is answered no sooner than the placeholder: the core
waits the average time of the placeholder and computes nothing more. The same holds for a wrong
admin panel password and for a wrong password of an imported hash (docs/standalone.md «Password
hashes»): after the imported hash is checked, the core waits the rest of the time of the
placeholder. While a stored moved hash (`{CRYPT}`) takes longer than the placeholder, every refusal
waits the time of the slowest one, so it does not stand out either. The password is
checked before the code, so a wrong password does not use up a code. A successful bind is
`bind_ok` with `data.via = "local"`; the directory was not asked.

A stopped upstream does not stop sign-ins with Insigno passwords: the copy is read from disk at start
(above), and the hash is in the store.

### Hash

`[vault.hash]`: argon2id with a 16-byte random salt and a 32-byte key, stored in PHC form
(`$argon2id$v=19$m=…,t=…,p=…$salt$hash`) together with the hashes of the password history.

| Key | Default | Range |
|---|---|---|
| `memory` | `64MiB` | `19MiB`–`1GiB`, whole KiB |
| `time` | 3 | 2–16 |
| `threads` | 1 | 1–16 |
| `max_parallel` | 4 | 1–64 |

At most `max_parallel` computations run at once, so the memory in use stays below
`max_parallel × memory`; the others wait in a queue for at most 5 s and are then refused with LDAP
`busy` (51), which counts against nobody. The checks of the user page take at most half of the
computations (at least one), so a flood of sign-ins on the page leaves room for the binds of
applications. After a change of the costs a hash is recomputed on the
next successful sign-in of its account. A reload applies the section; computations in progress
finish with the costs they started with.

The Go runtime does not take the memory limit of a container by itself: in
`deploy/compose/vault.yml` the variable `GOMEMLIMIT` of the core keeps it below `mem_limit` and at
least twice `max_parallel × memory`. Keep the three in step when changing any of them
(`TestComposeExample_Vault_MemoryLimit`).

### Transition period

`profile.<name>.transition_until` (RFC 3339) lets a deployment move from directory passwords to Insigno
passwords. Until that time an account **without** an Insigno password is checked in the directory, as
in an `auth = "upstream"` profile (`bind_ok` with `data.via = "directory"`); the password goes to
the directory and nowhere else. An account **with** an Insigno password signs in with it only: its
directory password is refused without asking the directory. After the time, and without the key,
an account without an Insigno password is refused (`no_local_password`).

A value set in the admin panel (`internal/vault`: `SetTransition`, `ResetTransition`) applies while the
configuration file has no `transition_until`, or permits the admin panel to change the application
([web.md](web.md)). While the settings of the store cannot be read there is no
transition period. With `second_factor = "totp"` the transition period does not apply: a bind
without a code is never accepted (`aldap check` warns). With `[web.portal] password = "directory"` it
applies with a code, and to a profile with `password = "per_profile"` too
([below](#the-user-page-with-the-password-of-the-directory)).

### Passwords of applications

A person can have a separate password for one application (SPEC §31): a password that leaks from
one application opens no other and can be revoked alone. Two keys of an `auth = "local"` profile
decide it:

| Key | Values |
|---|---|
| `password` | `"main"` (default): only the Insigno password of the account; `"per_profile"`: only the password of this application, the Insigno password is refused; `"main_or_per_profile"`: either of the two |
| `app_password` | `"generated"` (default): Insigno makes a random password of 24 characters (capital and small letters, digits, symbols) and shows it once; `"own"`: the person chooses it under the password policy, with a history of its own for each application, and it must differ from the Insigno password |

```toml
[profile.mail]
auth = "local"
password = "per_profile"
app_password = "generated"
title = "Mail"
[profile.mail.cache]
mode = "replica"
```

The transition period applies to the Insigno password only: `transition_until` in a `per_profile`
profile is an error of `aldap check`. 2FA (`second_factor = "totp"`) applies to every password of
the profile; the account has one 2FA secret.

A bind follows the steps of «Bind» above. `per_profile` checks the hash of the password of the
application; without one the bind is refused with `no_app_password`, counted like
`no_local_password`. `main_or_per_profile` always computes two hashes, the missing one as a
placeholder, so the answer time does not tell which password the account has; every refusal of
such a profile (an unknown name, a blocked account, an account without a password) costs two
placeholders as well: **such a profile takes half as many binds per second** for the same
`[vault.hash]`. `bind_ok` and `bind_fail` carry
`data.password` (`main` or `app`, docs/events.md). Changing a password over LDAP applies to the
Insigno password only; in a `per_profile` profile it is refused (`op_denied`, reason `app_password`).
No NT hash is computed for a password of an application.

The passwords are stored like the Insigno password («Hash» below): argon2id with the costs in force,
recomputed after a change of the costs on the next successful sign-in. A record is kept under the
key of the account and the name of the profile; a renamed profile is a new one. The time of the
last sign-in is written at most once an hour. The core has no call that returns a password or its
hash; the copy of the person's data lists each password of an application with the dates it was
set and last used, and the data processing notice and the register name them. Erasing the data of
an account erases its passwords of applications with its Insigno password.

The person manages the passwords of applications on the account screen of the user page: an
application with `app_password = "generated"` gets a new password that is shown once with a
button to copy it; one with `"own"` takes the password the person types, checked by the policy
(rule `main_password` for the Insigno password; a new Insigno password that is the password of an
application is refused the same way, rule `app_password`). A revocation asks for confirmation. Each change is
confirmed with the Insigno password and, when 2FA is connected, a code, behind the limits of
sign-in.

An administrator with the role `operator` or `admin` sees the passwords of applications on the
card of the account (application, how set, when set and last used; «Not used» for a profile that
no longer takes them) and revokes one or all of them, with a fresh 2FA code; the same from the
CLI (`aldapctl user app-passwords`, `aldapctl user app-password-revoke <account> <profile>` or
`--all`). A reset of the Insigno password with a link from an
administrator revokes every password of applications of the account when the link is used; a
change of the Insigno password by the person keeps them. A block, a disabled entry and the state of
access apply to every password of the account.

With `[web.portal] password = "directory"` a person without an Insigno password confirms each change with
the password of the directory and a code, and the password of the application must differ from it (rule
`directory_password`); an application of any `password` but `"main"` then works without an Insigno
password ([below](#the-user-page-with-the-password-of-the-directory)).

Events: `app_password_set` (`kind`: `generated` or `own`) and `app_password_revoked` (`by`), each
with the profile; neither carries a password or a hash.

### Password policy

`[vault.policy]` applies to every new Insigno password; all rules are checked and the refusal lists
every broken one.

| Key | Default | Rule name |
|---|---|---|
| `min_length` | 15 (8–128; below 15 is warned in vault mode) | `min_length` |
| `max_length` | 128 (`min_length`–1024) | `max_length` |
| `require_upper`, `require_lower`, `require_digit`, `require_symbol` | `false`: a long password that is in no list of leaked ones is stronger than one with a character of every kind | same as the key |
| `ascii_only` | `true`: printable ASCII only. `false`: any valid UTF-8 (`encoding` for invalid bytes) | `ascii_only` |
| `deny_username` | `true`: the password must not contain the account name or the part of the UPN (mail) before `@`, ignoring case; names shorter than three characters are not looked for | `deny_username` |
| `deny_org_words` | `true`: the password must not contain a word of the organization (below), ignoring case. `false` is warned by the admin panel and by `aldap check` | `org_words` |
| `deny_words` | `[]`: more words the password must not contain, at most 200 | `org_words` |
| — | always: the password does not end with `@`, the separator of the 2FA code | `separator` |
| `history` | 5 (0–24): the new password differs from the last `history` passwords, the one in force included | `history` |
| `breached_file` | — : a file with one password or one SHA-1 (40 hex digits, optionally `:count`) per line, at most 256 MiB, kept in memory as sorted digests | `breached` |
| `breached_check` | `""`; `"off"` refuses the list explicitly (warned) | — |
| `breached_urls` | `[]`: links to lists of breached passwords the core downloads itself (below) | `breached` |

Lengths count characters. Symbols are the ASCII punctuation characters; a space is none. In vault
and standalone mode `breached_file`, `breached_urls` (one of them or both) or
`breached_check = "off"` is set; the file must exist at start (the offline check warns), and it
is read again by a reload only when its size or time changed.

#### Words of the organization

A password with the name of the organization or of an application is among the first that are
guessed. The core collects the words from the settings in force; nothing is typed for it:

| Taken from | Example | Words |
|---|---|---|
| the product | | `insigno`, `aldap` |
| `[web.portal] org_name`, `[privacy] controller_name` | Example Trading | `example`, `trading` |
| the host of `[web.portal] base_url` | `login.example.org` | `login`, `example` |
| the root of the directory: `dc=` parts of `base_dn` | `dc=example,dc=org` | `example` |
| the name and the `title` of every profile | `wiki`, «Team chat» | `wiki`, `team`, `chat` |
| the domains of the UPN and the mail of the person whose password is checked | `ann@staff.example.org` | `staff`, `example` |

- A word is a run of letters and digits, 4 to 64 characters; a shorter one is not taken. The last
  part of a host, of a domain and of the root (`org`, `com`, `local`) is not taken; a name of one
  part is taken as it is. A word is looked for anywhere in the password.
- The mail of the person is known to the core in `standalone`, in a directory of `type =
  "generic"` and where the copy of an application keeps the attribute `mail`; elsewhere only the
  UPN counts. A mail domain that differs from the UPN is added to `deny_words`.
- `deny_words` is for what no setting names: a city, products, projects, abbreviations. With
  `ascii_only` passwords have Latin letters only, so the words are written in them.
- The refusal names the words found to the person who typed the password, on the user page and in
  the admin panel. Events, logs and the answer over LDAP name the rule `org_words` only.
- Passwords in use are not checked again. A password moved from another server that contains a word
  signs in to the applications, and the user page asks to change it.
- The settings page and `aldapctl settings` show the words collected and the setting each comes
  from. The generator of the user page gives no password with a word.
- A password for an application that the core generates is random characters and is not checked.

#### List of breached passwords

`breached_file` names a list of passwords known from leaks; a new Insigno password found in it is
refused with the rule `breached`. Insigno ships no such list and the repository holds none: the
organisation supplies it, from its own records or from a published list whose terms of use it
accepts, and keeps it up to date.

- Text, one entry per line: a password as it is, or its SHA-1 as 40 hexadecimal digits in either
  case, optionally followed by `:` and a count. A line of exactly 40 hexadecimal digits is always
  read as a digest. Empty lines are skipped; there are no comments: every other line is a password.
- A list that cannot serve the check is refused: a file without entries, a line with a zero byte
  (not plain text, for example UTF-16 or a compressed file), a line of hexadecimal digits as long
  as a digest followed by a separator and a count in another form than `<SHA-1>:<count>` (for
  example NTLM digests with counts, or a space before the count), or a list whose lines are mostly
  hexadecimal digits as long as digests of another kind (MD5, NTLM, SHA-2). The message names the
  line by its number, never its content.
- A line is at most 4096 bytes, the file at most 256 MiB. A longer line, a larger file, a refused
  list or a missing file stops the start; a reload with it is refused and the settings in force
  stay.
- The list is kept in memory as sorted digests, 20 bytes per line; the memory limit of the
  container has to allow for it.
- Reading the list is part of the start and of every reload; a reload reads it again only when its
  size or modification time changed.
- The file is mounted read-only next to the configuration, for example `/etc/aldap/breached.txt`
  in `deploy/compose/vault.yml`.

#### Lists of breached passwords by link

`breached_urls` names lists the core downloads and refreshes itself (SPEC §31.8), with
`breached_file` or instead of it. Every list has the format of `breached_file`; the entries of all
lists and of the file are merged into one, without repeats.

```toml
[vault.policy]
breached_urls = ["https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt"]
breached_refresh = "168h"      # 1h-8760h
breached_max_entries = 0       # 0: every entry; N: the first N entries of each list
# breached_ca_file = "/etc/aldap/breached-ca.pem"   # instead of the system roots
# breached_allow_private = false                     # only in this file
```

- Only `https://` with a verified certificate: the system roots, or `breached_ca_file` instead of
  them. No key turns the verification off. A redirect is followed only to `https://`, at most three
  times, and each target is checked again. A download is given 15 minutes.
- The internal network is refused: loopback, private, link-local, shared (`100.64.0.0/10`) and
  reserved addresses, cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`,
  `192.0.0.192`) and the IPv6 forms that carry such an IPv4 address (mapped, NAT64, 6to4). The
  check applies to an address in the link, to every redirect and to every address the name
  resolves to; the connection goes to the address checked, the name is not resolved again.
  `breached_allow_private = true` allows the internal network, and `aldap check` warns; only the
  file sets it and `breached_ca_file`, never the admin panel.
- `HTTPS_PROXY` (the standard variable) sends the downloads through a proxy. The core then cannot
  see the address the proxy connects to: it resolves the name of the link and of each redirect
  itself and refuses the download when any address is internal. A proxy that resolves the name to
  another address is outside this check (`docs/limitations.md`). The proxy itself may have an
  internal address.
- The request is conditional (`If-None-Match`, `If-Modified-Since`): a list the server confirms
  unchanged is not downloaded again.
- Each list is written to `<store.dir>/breached/<digest>.txt.partial`, checked like `breached_file`
  and only then renamed over the previous copy; a failure leaves the previous copy in force. The
  file names are digests of the links. The copies of links no longer named are removed.
- The start needs no network: the stored copies are read; a link without a copy is downloaded at
  once. Afterwards every list is downloaded again each `breached_refresh`; a failed download is
  tried again after an hour.
- An answer replaces the stored copy only when it is a list: a web page (`format`) and a list with
  less than half of the entries of the copy (`shrunk`) leave the copy in force. When the shorter
  list is right, delete the link, save, and add it again: a new link has no copy to compare with.
- A stored copy that cannot be read, or whose content is not what was downloaded (`damaged`; the
  SHA-256 of each copy is kept and compared), counts as never downloaded: the whole list is
  downloaded again, at the latest an hour after the last download.
- While the check is on and no list is here yet, new passwords are accepted without it. The admin panel
  shows an alert until the first list arrives, and the event `breached_list_missing{sources}` is
  sent once.
- Limits: 256 MiB for each list and for all lists together with `breached_file`. A list that
  would go over the total is left out (`too_large` in its state) until the others shrink;
  `breached_max_entries` keeps the first N entries of each list by link (lists usually begin with
  the most frequent passwords). `breached_file` is always read whole.
- A link may carry a token. It never appears in the log, the events or the errors: they name the
  host only. The admin panel and `GET /v1/settings` show a link as `https://<host>/…`; a line left in
  that form keeps the link in force at its position, so a list is changed without pasting the
  tokens again.
- Events: `breached_list_updated{source_host, entries}` for a new copy and
  `breached_list_failed{source_host, reason}` for a failure (in the default `events` of
  `[[notify.channel]]`). `aldap check` and the admin panel overview warn when a list is older than
  twice `breached_refresh`, or did not arrive in that time.
- The admin panel (group `policy`) changes `breached_urls`,
  `breached_refresh` and `breached_max_entries`, shows the state of every link (last successful
  download, entries, size, error) and downloads them at once; `aldapctl breached status|update`
  and `GET /v1/breached`, `POST /v1/breached/update` do the same.

Examples of sources (the organisation accepts their terms; Insigno ships no list):

| Link (under `https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/`) | Size | Entries | 15 characters or more | Terms |
|---|---|---|---|---|
| `xato-net-10-million-passwords.txt` | about 46 MB | 5,189,454 | 141,033 | SecLists: MIT; the data set released to the public domain by its author |
| `100k-most-used-passwords-NCSC.txt` | about 0.8 MB | 99,840 | 359 | the passwords most frequent in leaks published by the NCSC (United Kingdom): Open Government Licence v3.0 with attribution |

The full Pwned Passwords set is larger than the 256 MiB limit: only a selected part of it fits.

The policy already refuses passwords shorter than `min_length` (15 by default), so only the long
entries of a list take part in the check: in the examples above 141,033 and 359 entries. They are
the long passwords people actually reuse (phrases, keyboard runs, names with digits), which the
length rule alone lets through.

Without a list the check is refused explicitly with `breached_check = "off"`; the start and every
offline check then warn. `deploy/compose/vault.yml` starts that way, so that the example runs
without third-party data.

Each value can be overridden in the store (`internal/vault`: `SetPolicyOverride`, `ResetPolicy`; the
admin panel sets it): a stored value applies where the file has no such key, or permits the admin panel to
change the policy ([web.md](web.md)); the others follow the file, and a reset returns to the
configuration. An override that would make the policy invalid is refused, and so
is a reload whose `[vault.policy]` would make it invalid together with the stored values; the
settings in force stay.

### Password age

By default a password has no age. NIST SP 800-63B-4, section 3.1.1.2 «Password Verifiers»: «Verifiers
and CSPs SHALL NOT require subscribers to change passwords periodically. However, verifiers SHALL
force a change if there is evidence that the authenticator has been compromised.» A sign-in with a
password of the list of breached passwords is such evidence (below, «Passwords that must be
changed»). A limit is a setting per kind of password, in `vault` and `standalone` mode only:

```toml
[vault.policy]
max_age = "0s"            # the Insigno password; 24h-87600h, 0s = no limit
console_max_age = "0s"    # the password of the admin panel
expire_warning = "336h"   # how long before the end people are warned; 24h-2160h

[profile.wiki]
app_password_max_age = "0s"   # the passwords of this application
```

- Every limit turned on is a warning of `aldap check` and of the admin panel Settings page, with a
  reference to NIST. A limit outside `vault` and `standalone`, or `app_password_max_age` of a
  profile without `password = "per_profile"` or `"main_or_per_profile"`, is an error.
- The age counts from the time the password was set. The store records, for each kind, the limit
  in force and since when; a limit turned on or shortened ends no password earlier than
  `expire_warning` after that record. A longer limit keeps the earlier record.
- The admin panel (group `policy`, `aldapctl settings set
  vault.policy.max_age=…`) changes `max_age`, `console_max_age` and `expire_warning`; the page of
  an application with `console = "edit"` changes `password`, `app_password` and
  `app_password_max_age`.
- Within `expire_warning` of the end: a banner on the user page and the date beside each password
  of an application; in the admin panel the list «Password age» under Users (`/users/password-age`,
  filters by kind and state; `aldapctl passwords expiry`) and the tile of the overview; in profiles `auth = "local"`
  that name them in `attrs.allow`, the attributes `shadowLastChange`, `shadowMax` and
  `shadowWarning` (days, shadow(5)) of the password the profile accepts, so SSSD with
  `ldap_pwd_policy = shadow` warns the person at sign-in. With `main_or_per_profile` they follow
  the password that stays valid longer. Insigno sends no mail to people.
- After the end: an application refuses the password (`invalidCredentials`,
  `bind_fail{reason=password_expired}` with `data.password`); the user page lets the person in
  with the password and the 2FA code, but only to change the password; the admin panel lets an
  administrator in only to change the password of the admin panel. A password of an application past
  its age is set or generated anew on the user page.
- `GET /v1/passwords/expiry` (scope `passwords:read`, which needs `allow_cidrs`; `admin` includes
  it) lists the end of every password of the accounts of the directory copy for an external
  notification system: `account=<name>` for one account, `within=<duration>` (default
  `expire_warning`) for those that end within it, have ended or must be changed,
  `kind=main|console|app`. Each password carries the login name, the identifier of the account
  (`objectGUID` for `ad`, else `entryUUID`), the kind,
  the state `date` (with its date), `never`, `must_change` or `expired`; the answer holds no
  password and no hash. Each account in an answer to a token is an entry of the log of actions
  with personal data (`export`, `password_age`); a token with `passwords:read` is a recipient in
  the processing notice and the register.

### The link to «Change password»

An external notification system (for example one that reads `GET /v1/passwords/expiry`) can give a
person a link with the login name already in place; the person types only the password and the 2FA
code. The format is stable:

```text
<base_url>/password#login=<name>
```

- `<base_url>` is `[web.portal] base_url`. `<name>` is any form the sign-in accepts (the UPN,
  `sAMAccountName`, `DOMAIN\user`; in `standalone` `uid` or `mail`), percent-encoded as
  `encodeURIComponent` does: `@` becomes `%40`, `\` becomes `%5C`, `+` becomes `%2B`.
- What follows `#` never reaches the server or a `Referer`. The script of the page reads only the
  key `login`: a name of at most 256 bytes (UTF-8) without control characters goes into the name
  field of the sign-in as its value, never as markup, and what follows `#` leaves the address bar.
  Other keys are ignored; a password or a code is never taken from a link; a name the person typed
  is kept. The field stays visible and editable; without scripts it is empty and the name is typed.
- Without a session `/password` leads to the sign-in, and after the password (and the 2FA code) to
  «Change password»; a signed-in person gets the page at once.
- The fields carry `autocomplete="username"`, `current-password` and `new-password`: a password
  manager fills the password in only on the real address.
- The limits, delays and events are those of every sign-in; failed attempts count by the name sent.
- `/set-password#<code>` of a password link takes no name: the person types it.
- Give the link only through a trusted channel of the organisation, such as its own mail or
  messenger. Following a link and typing a password is the habit phishing relies on; the link
  itself carries no secret.

### Passwords that must be changed

A password in the state «must change» acts as one past its age (above): applications refuse it
(`bind_fail{reason=must_change}`, the account is not locked), the user page and the admin panel let the
person in only to change it, and a new password clears the state. Two things put a password in it:

- «Require a change» on the card of a user in the admin panel (roles `operator` and `admin`; for an
  account with a role in the admin panel only `admin`), `aldapctl user require-change <account>
  <main|console|app> [<profile>]` or `POST /v1/users/{account}/require-change`: event
  `password_must_change{kind, cause: admin, by}`; a repeated request changes nothing.
- A sign-in with a password of the list of breached passwords. After each accepted sign-in (a bind
  of an application, the user page after the password, the admin panel after the 2FA code) the core
  compares the password with the list in force; a generated password of an application is not
  compared. A match marks the password once (`password_breached{kind}`, no password or hash), and
  `[vault.policy] breached_on_sign_in` decides what follows:
  - `"warn"` (default): nothing is refused. The person sees a banner on the user page; the admin panel
    shows the mark on the card, the filter «In the breached list» of the list of passwords and a
    tile on the overview; «Require a change» then puts the password in the state «must change». The
    default warns because a person may not open the user page while the applications work.
  - `"must_change"`: the password is put in the state «must change» at once
    (`password_must_change{cause: breached}`); the sign-in of the user page or the admin panel that
    found it opens only the change, a bind is refused from the next one. Only from the
    configuration file: the admin panel cannot set it, and cannot change it while the file sets it.
  - `"off"`: no comparison.

  The channels of `[notify]` get only `breached_passwords_found{count}` (first match at once, the
  rest of the hour at its end); `password_breached` and `password_must_change` name a person and
  are an error of `aldap check` in the `events` of a channel.
- The admin panel changes `breached_on_sign_in` (`warn` or `off`) in the group `policy`.

### Links for setting a password

An administrator creates a link for an account; the user sets the Insigno password with the account
name and the code of the link. `[vault.link]`: `ttl` (30 minutes; 5 minutes–72 hours) and
`max_attempts` (5; 1–20).

- The code has 60 random bits, shown once as `XXXX-XXXX-XXXX` (Crockford Base32; case, hyphens
  and spaces do not count, `O` reads as `0`, `I` and `L` as `1`). Only an HMAC-SHA256 of the code
  is stored, under a key derived from the data key of the store and bound to the account and the
  purpose: the code cannot be read back, also not with the store open.
- A link works once. A password the policy refuses does not use it up.
- A new link for the account revokes the previous one. `max_attempts` wrong codes revoke the link.
  Expired links are removed.
- A wrong account name, a wrong code, an expired, used or revoked link and a link of another
  purpose give the same answer; a wrong name costs the same work as a wrong code.
- A link has a purpose: `password` (set an Insigno password) or `console` (sign in to the admin
  panel: set the admin panel password and connect the authenticator app, SPEC §32.1); a link of one
  purpose does not work for the other. Admin panel links are kept apart from password links.
- The lifetime of new links can be changed in the admin panel; the stored value takes precedence over
  `[vault.link] ttl`, and links that exist keep their time.
- A link is created only for an account that a profile with `auth = "local"` serves.
- A link for an account that holds a role in the admin panel is created only by an administrator with the
  role `admin`: the admin panel offers an operator no link for it, and `POST /v1/users/{account}/link`
  (an API token, `aldapctl user link`) answers `403` for it. The link sets the password the
  account also signs in to the admin panel with.

### 2FA for applications

`profile.<name>.second_factor = "totp"`: the client sends the password
followed by the six digits of the code as the bind password, with or without the sign `@` between
them: `password@123456` and `password123456` are the same sign-in. The sign is fixed in the code. A
password that itself ends with `@` is no longer accepted as a new one; an older one signs in once
and must then be changed (event `password_must_change`, cause `separator`). Both readings are one
attempt for the limits, and a refusal costs the hashes of both. Codes follow RFC 6238 (HMAC-SHA1, six
digits, 30-second steps); the steps before and after the current one are accepted, and a step is
accepted once (the last used step is kept in the store, so a restart does not bring a code back).

`totp_reuse_window` (default `0s`, at most 24 hours) is for applications that reconnect with the
string the user typed: the same string of password and code, sent again from the same client
address to the same profile within the window after it was accepted, is accepted without a fresh
code. A shortened window applies at once, also to strings accepted before. Only an HMAC of the string is kept, in memory; a restart, a 2FA reset or another address ask
for a fresh code. With `0s` a repeated string is refused.

#### Passwords of the directory

`second_factor = "totp"` also works in a profile with `auth = "upstream"`, in `vault` and in `proxy`
with `[store]` (SPEC §35.1–§35.3). The code is checked first; the rest of the string goes to the
directory in one bind:

- without a good code the directory gets nothing: its count of wrong passwords does not grow, and
  nobody can try the passwords of the directory through Insigno;
- the step of a code is used only after the directory accepted the password: after a mistyped
  password the same code still works;
- the sign `@` before the code is always the separator. A password of the directory that itself ends
  with `@` is typed with it: `password@@123456`;
- nothing of the password is kept, not even a hash in memory. `totp_reuse_window` must be `"0s"`,
  and the limits know a refused attempt by its code, not by its password.

`aldap check` requires `cache.mode = "replica"` for such a profile (the account, its 2FA and the list
of people come from the copy), `totp_reuse_window = "0s"` and a `[[web.client]]` with
`role = "portal"`: people connect 2FA on the user page. It warns that an application that signs in
again by itself with a saved password, such as a mail client, does not work with a code, and that the
notice about the processing of data comes before 2FA is turned on for people. In `proxy` such a
profile opens the section of personal data ([privacy.md](privacy.md) «In `proxy`») and reads the
state of accounts into its copy, so `[directory] respect_lockout` applies to it.

| Step | `bind_fail` reason | Counted by the rate limiter |
|---|---|---|
| no store or no copy yet → `unavailable` | `store_locked`, `upstream_error` | no |
| the name denotes no account of the copy; its entry has no identifier; it waits for a decision | `unknown_account`; `no_id`; `name_held` | address and account |
| no 2FA connected | `totp_not_enrolled` | address |
| the string has no code or no password, or the code is wrong | `totp_invalid` | address and account |
| the right code of the 30 seconds before or after (`[totp] tolerance = 0`) | `totp_neighbor` | no |
| the code was used already | `totp_replayed` | address |
| the directory has no entry with the identifier of the person any more | `entry_gone` | address and account |
| the answer of the directory | as without a code | as without a code |

The admin panel and the CLI show who still has no 2FA: the filter «Without 2FA» on «Users»
(`no_totp`), a link with the number of people on the page of the application and the column
`WITHOUT 2FA` of `aldapctl profile users`. When an application repeats a sign-in with a used code
within 10 minutes after a successful one of the same person from the same address, the page of the
application and `aldapctl profile show` say so: give it a profile without `second_factor` or, in
`vault`, separate passwords of the application. The count reaches as far back as the event buffer.

#### Confirmation of sign-ins by the person

SPEC §36. `second_factor = "approve"`: after the right password Insigno does not answer the application
until the person confirms the sign-in on the user page or in a trusted system, declines it or the term
ends.
`"totp_or_approve"`: a password with a code is accepted at once, a password without one makes a request.
It is for applications where a code cannot be typed after the password. It works with `auth = "local"`
and `auth = "upstream"`, in `vault`, `standalone` and `proxy` with `[store]`; with
`auth = "upstream"` the profile needs `cache.mode = "replica"`, and always a `[[web.client]]` with
`role = "portal"`.

```toml
[profile.chat]
second_factor = "approve"
approve_timeout = "30s"     # 10s-5m; without it [approve] timeout
approve_by = ["portal"]     # where the answer is taken from; also "api:<name of a token>"
# approve_mode = "ahead"    # instead of approve_timeout: the person opens sign-in first
# approve_ahead = "2m"      # 30s-15m

[approve]
timeout = "30s"             # how long a sign-in waits
unanswered_limit = 5        # requests in a row without an answer ...
denied_limit = 3            # ... or denied, after which requests stop
pause = "15m"
```

- **The term must be shorter than the application waits for an answer.** An application that gives up
  after 10 seconds needs a shorter term or a code; a closed connection ends its request.
- **Who confirms**: only the person, on the user page, in a session with a 2FA code, or in a trusted
  system that passes the answer on. Nobody else can: the admin panel, `aldapctl` and the scope `admin` see
  the requests and cancel them, which refuses the sign-in.
- **Where the answer is taken from** is `approve_by`: `portal` is the user page, `api:<name>` the system
  with the API token of that name and the scope `approvals:decide` ([trusted-system.md](trusted-system.md)).
  An answer from anywhere else is refused. Without `portal` the user page shows the request without
  buttons and names the systems.
- **People learn of a request** from the open user page, or from a system with the scope `approvals:read`.
  Insigno sends them nothing itself.
- **One sign-in, one request.** For 30 seconds after an approval the same password from the same address
  to the same application is accepted without a request: applications often check a sign-in twice.
  Behind an application whose server is the client address this holds for everyone who knows the
  password. An application that signs in again with a saved password, such as a mail client, asks the
  person every time after that.
- **Against tiring the person out**: at most three requests of an account wait at a time; five without
  an answer or three denied in a row stop the requests of the account for `pause`, and its sign-ins are
  refused at once. A request whose connection the application closed is one without an answer; one ended by an
  administrator or by the stop of the service counts for neither.
- **«This was not me»** refuses the sign-in, is an event of level `high` with a notification and counts as
  a failed sign-in of the address. The event in the admin panel leads to the card of the person, where a new
  password can be required: the password is known to somebody else.
- **`totp_or_approve` with the password of the directory** takes a code only after the sign `@`:
  `password@123456`. Six digits without the sign are part of the password. A wrong code after the sign is
  a refusal and never a request, so the directory gets at most one bind for a sign-in.
- After the answer the state of the account is checked again: an account blocked, disabled or left
  without the password meanwhile is refused.
- The requests are kept in memory only. A restart refuses the sign-ins that wait.

| Step | `bind_fail` reason | Counted by the rate limiter |
|---|---|---|
| nowhere to answer: no 2FA connected and no system of `approve_by` that knows the person | `approve_not_enrolled` | address |
| three requests of the account, or 128 in all, wait | `approve_busy` | no |
| the requests of the account are stopped | `approve_paused` | no |
| nobody answered in time | `approve_timeout` | no |
| the person declined | `approve_denied` | no |
| the person said «This was not me» | `approve_denied` | address |
| canceled: by an administrator, by the application or by the stop of the service | `approve_canceled` | no |
| `approve_mode = "ahead"`: the person has not opened sign-in | `approve_window_closed` | no, but the answer is delayed as after a wrong password |

##### Sign-in opened ahead

SPEC §36.5. `approve_mode = "after"` (the default) is what the section above describes: a request for
every sign-in. `approve_mode = "ahead"` is for applications that wait for an answer only a few seconds,
such as the sign-in of administrators to network equipment: the person opens sign-in to this one
application on the user page and then signs in.

- While sign-in is open (`approve_ahead`), **the password alone lets in, without a question about each
  sign-in**: anyone who knows the password gets in too, from any address. Choose `after` wherever the
  application can wait.
- Without an open sign-in the right password is refused with `approve_window_closed`, after the delay of a wrong one; nothing
  waits, so `approve_timeout` cannot be set together with `ahead`.
- Sign-in is opened by the person only: on the user page, in a session with a 2FA code, with the signature
  of the browser, or in a trusted system named in `approve_by`. The page closes a sign-in opened anywhere.
  It is open for one application, ends after `approve_ahead`, when the person closes it, after «This was
  not me» and with a restart of the service. A sign-in opened before the 2FA in force was connected lets
  nobody in.
- The user page lists the sign-ins of the last 24 hours to such applications, at most ten, both those
  that got in and those refused because sign-in was not open; repeats from one address are one line. A
  refused one is listed only after the right password. The list is in memory only.
- «This was not me» about a listed sign-in closes sign-in to the application, is the event
  `approval_decided` with `not_me` of level `high` with a notification and counts as a failed sign-in of
  the address. It counts as a denied request too: `denied_limit` of them in a row pause the confirmations
  of the account, and sign-in cannot be opened during a pause.
- With `totp_or_approve` a password with a code is accepted whether sign-in is open or not.

The right password shows in the delay of the answer. This is a property of any confirmation; the request
the person sees and «This was not me» make up for it. In the admin panel the switch «second factor» of an
application turns on what the file names; the kind is set in the file only.

#### The secret

A 2FA secret is 20 random bytes, sealed in the store like every record. It is connected once a code
confirms it and removed by a reset (`DELETE /v1/users/{account}/totp`,
`aldapctl user totp-reset`), in `proxy` too while a profile checks a code.

#### Connecting 2FA without an Insigno password

An account of a profile with `auth = "upstream"` and `second_factor = "totp"` that has no Insigno
password connects 2FA with a link of the purpose `totp` (SPEC §35.4): the card of the user in the
admin panel, `aldapctl user totp-link <account>` or `POST /v1/users/{account}/totp-link`. The link lives
as long as a password link (`[vault.link] ttl`), works once and does nothing where a link of another
purpose is asked for. The page `/connect-app` of the user page takes four steps:

1. the name and the code of the link; every wrong pair, an unknown name and an account without access
   get the same answer;
2. the data processing notice, when a version is published that the person has not read
   (`vault` and `standalone`);
3. the password of the directory. Only a right pair gets this far, so nobody tries passwords without a
   link. One attempt is one bind; a refused password counts for the limits of the page and, together
   with the refused binds, for the lock before the directory locks the account
   (`[ratelimit.account_directory]`). While that lock is in force the directory is not asked and the
   answer is the one of a wrong password. A directory that does not answer is told apart and counts
   for nothing;
4. the secret as a QR code and as text, once, and the first code of the app. A right code connects 2FA
   and uses the link up. The secret waits in memory for that code, sealed nowhere and shown in no other
   answer; after a restart, or when it waited too long, the person types the password again.

The password is used for that one bind and kept nowhere. An account with a role in the admin panel gets no
such link (`403`): its app is connected with an admin panel link. An account with an Insigno password gets none
either (`400`): it connects 2FA on the user page. While 2FA is connected the link is refused (`409`):
reset 2FA first. The new secret has the origin `user_link`, which the admin panel does not accept.

#### The window in which people connect 2FA themselves

Links for hundreds of people take time. For a short time people may connect 2FA themselves after a
sign-in to the user page with the password of the directory alone (SPEC §35.4). It is off by default:

```toml
[web.portal]
self_enroll_until = "2027-03-01T00:00:00Z"     # the end, required
self_enroll_cidrs = ["192.0.2.0/24"]           # the networks of the browsers, required
```

While the window is open, whoever knows the password of an account without 2FA and is in one of
these networks connects their own app to it. Keep the window short and the networks narrow, and send
`totp_self_enrolled` to a channel of `[notify]`.

- `aldap check` refuses a window without networks, with a network of every address (`0.0.0.0/0`,
  `::/0`) or without a profile that checks a code before the password of the directory, unless
  `[web.portal] password = "directory"`. While the
  window is open it warns, and so does «Overview» of the admin panel; it warns too when no channel
  delivers `totp_self_enrolled`.
- The person leaves the field of the code empty, connects the app and signs in again with a code. The
  session of the first sign-in does nothing else. The window and the address are checked at every step.
- An account with a role in the admin panel connects its app with an admin panel link only, in the window too.
- Every app connected this way is the events `totp_enrolled` (`origin` `window`) and
  `totp_self_enrolled` with the address of the browser. After the window, and after a reset of 2FA,
  the link is the only way again.
- Outside the window the password of an account without 2FA is not sent to the directory.

#### Signing in to the user page with the password of the directory

An account without an Insigno password that has connected 2FA signs in to the user page with the name, the
password of the directory and a code, typed on one screen; nothing waits for a second step, so the
password is kept nowhere. The rules are those of the bind: the code first, one bind, then the code is
used up, and the same limits. The page then shows the state of 2FA, and in `proxy` also the data
requests and the changes of the data of the person ([privacy.md](privacy.md)). In `vault` an Insigno
password is still set with a link or in the transition period; from then on the account signs in with
it only. People with a role in the admin panel sign in to the page this way in `proxy` only, with the app
of their admin panel link.

#### The user page with the password of the directory

`[web.portal] password` (SPEC §35.7) decides which password opens the user page in `vault`:

| Value | A person without an Insigno password |
|---|---|
| `"aldap"` (default) | sets one with a link or in the transition period; the password of the directory opens the page only for the people of a profile that checks a code before it (above) |
| `"directory"` | signs in with the password of the directory and a code, whatever profile the account is in; the page offers an Insigno password and never asks for one |

The key is a setting of the admin panel (group `portal`) and of `aldapctl settings set --set
web.portal.password=…`; the value kept there applies while the file has no such key, or permits the admin
panel to change the group. `aldap check` refuses `"directory"`
outside `vault`.

With `"directory"`:

- a person without 2FA connects it with a link or in the window of `self_enroll_until`. Outside the
  window the password is not sent to the directory. This 2FA has no switch;
- the person uses the whole page: passwords of applications, the state of access, the data requests.
  Changes are confirmed with the password of the directory and a code: the code first, then one bind;
- an Insigno password, once created, is the only one the page takes, and the only one of the applications
  with `password = "main"`. It must differ from the password of the directory;
- people with a role in the admin panel sign in with their Insigno password and a code only
  (`web_login_fail`, reason `console_role`);
- the transition periods of the profiles do not concern the page. They concern the applications: until
  `transition_until` an account without the password an application takes signs in there with the
  password of the directory. This holds for `password = "per_profile"` too, and for
  `second_factor = "totp"`, where the code goes with the password, is checked first and is used up;
  `totp_reuse_window` does not apply to such a sign-in, because it would keep a value derived from
  the password.

Removing an Insigno password returns the person to the password of the directory:
`aldapctl user password-remove <account>` or «Remove the password» on the card of the user (role
`admin`), while `"directory"` is in force. The web sessions of the account end, the passwords of
applications stay, and the event is `password_removed`. A removed password cannot be restored. The
person cannot do it, and an account with a role in the admin panel keeps its password (`403`).

Changing the value deletes nothing. Back at `"aldap"` Insigno passwords open the page as before, and people
without one need a link or a transition period again.

**The risk.** Whoever knows the password of the directory of a person without an Insigno password and has
the 2FA of that person can create a password for an application in that person's name, and it works
until it is revoked, also after the password of the directory is changed. `aldap check`, the admin panel
and `aldapctl` say so when the value is chosen. After a leak revoke the passwords of applications of
the account as well.

### NT hash

`[vault.nt_hash]` (`vault` and `standalone`, off by default) keeps the NT hash of the Insigno password
(MD4 of the password in UTF-16LE) for the members of one group, nested groups included. It is meant
for a future RADIUS module; nothing reads it yet, and `aldap check` warns while it is on.

```toml
[vault.nt_hash]
enabled = true
group = "cn=radius,ou=groups,dc=example,dc=org"
```

- The group lies under the `base_dn` of exactly one upstream (`vault`) or under
  `directory.local.base_dn` (`standalone`).
- The members are read at the start, every five minutes, after the store is unlocked and, in
  `standalone`, after every change of the directory. Until the first read nothing is computed.
- An NT hash is computed only when a member's password is set (a link, the user page, a change over
  LDAP), kept at sign-in from the server it was moved from, or replaces an imported hash. An
  imported hash has no password to compute it from; a member gets one with the next password.
- It is kept in the sealed record of the password and goes with it. An account that left the group
  loses it at the next read of the members; turned off, every NT hash is removed once the store is
  unlocked. The log line `NT hashes removed` gives how many.
- The settings page of the admin panel shows the state, the group and the number of accounts with an NT
  hash, read-only: it is set in the configuration file only.

The NT hash is equivalent to the password: no API answer, event, log line or backup in the clear
holds it (`TestStage28c_NTHash`).

### Users

`GET /v1/users` and `GET /v1/users/{account}` list the accounts of the directory copies with their
profiles, access state (`ok`, `disabled`, `expired`, `locked_in_ad`), Insigno block, whether an Insigno
password and 2FA exist, and the valid link without its code. `{account}` is the account name, the
UPN, the upstream DN or the account key. `POST /v1/users/{account}/link` creates a link and returns
its code once (`Cache-Control: no-store`); with `[web.portal] base_url` the answer also has the
link as a full address of the user page (`url`), which `aldapctl user link` prints.
`POST /v1/users/{account}/totp-link` does the same for a link for connecting 2FA (`totp_link` of the
account while one is valid). The calls need the scope `admin`, a mode with Insigno passwords
(`404 not_vault` otherwise) and the open store (`503 store_locked`); they read the copies, so they
work without the upstream. In `proxy` with a profile that checks a 2FA code the lists, the links for
connecting 2FA and the reset of 2FA work too, for the accounts of the copies; the calls about Insigno
passwords stay `404 not_vault`. `aldapctl user list|show|link|totp-link|totp-reset` call them
(docs/aldapctl.md).

### User page

The user page faces the internet only under the conditions of `docs/AUDIT.md`, «Stage 25e»,
«Висновок»: no way for a password of the directory to the page while it is exposed — no transition
period, `[web.portal] password = "aldap"`, no window of `self_enroll_until`, no people of a profile
that checks a code before the password of the directory, and in `standalone` no moved people who sign in
with the password of the old directory (`[migration] capture_until`) — or the terms given there for each of these
ways; the real address of each browser (the page
with its own certificate, or behind a reverse proxy of `trusted_proxies`); the container of the
page apart from the network of LDAP clients and without a way out ([web.md](web.md) «Outgoing connections»);
the breached list connected, the password policy and the hash costs not below the defaults; the
sign-in limits not raised; the events `web_blocked`, `web_login_fail` and `store_locked` watched;
password links sent apart from the account name, with a short `[vault.link] ttl`; and the manual
checklist of that section done on the host.

The ways of a password of the directory to the page; the conclusion of the audit numbers them in the
order of the rows:

| Way | Setting | To close it |
|---|---|---|
| the transition period | `transition_until` of an application | the term is over, or the key is absent |
| sign-in to the page with the password of the directory | `[web.portal] password = "directory"` | `"aldap"` |
| sign-in of the people of an application that checks a code before the password of the directory | `auth = "upstream"` with `second_factor` | the page is only in the internal network for these people |
| connecting 2FA by oneself with the password alone | `[web.portal] self_enroll_until` | the window is closed |
| sign-in of moved people with the password of the former directory (`standalone`) | `[migration] capture_until`, or the day set in the admin panel | the day is over, or `[migration]` is removed |

**Not recommended:** opening the user page to the internet through a third-party proxy or CDN that
decrypts the traffic, for example Cloudflare Tunnel or Cloudflare Access on a public hostname.
Passwords, 2FA codes, the session cookie, personal data and generated passwords of applications
pass through it in clear. Encrypting the password in the browser does not help, because the same
proxy serves the page and its script. The intermediary becomes one more party that can change the
page, and a processor of personal data with a transfer abroad (docs/privacy.md). The variants
without decryption (a client of the proxy on every device, a TCP relay that does not end TLS) bring
nothing over the VPN of the organisation. Recommended: the page in the internal network or behind
the VPN of the organisation; from the internet only with TLS that ends at Insigno or at a reverse
proxy in the network of the organisation, under the conditions above. Insigno neither detects nor
blocks such proxies.

The calls a user sets and changes the Insigno password with, and connects 2FA with, are under
`/v1/web/portal/` (docs/web-api.md, «User page»). The starting values of the password generator
(`[vault.generator]`: `kind`, `words`, `length`) and the texts of the page (`[web.portal]`:
`org_name`, `support_contacts`, `terms_url`, the name of the password of the directory, the hint
under the user name and the offer to install the page, docs/web.md) can be changed in the admin panel; the
stored values take precedence over the configuration. The generator itself runs in the browser. The length of a password of
random characters the page offers is never outside `min_length`–`max_length` of the policy in
force.

Password Modify and every other write operation over LDAP stay refused with `unwillingToPerform`
in vault mode too.

