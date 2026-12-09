# Store, key and ALDAP blocks

SPEC §15, §16, §17.4, §23. Packages: `internal/store` (encrypted files), `internal/keyholder`
(second key half from a Keyholder service), `internal/dirstate` (ALDAP blocks); the daemon side is
`cmd/aldap/vault.go` and `cmd/aldap/blocks.go`.

## Modes

| `server.mode` | Store | What changes |
|---|---|---|
| `proxy` (default) | only with `[store]` | Nothing without `[store]`: no file is created or opened, upstream requests are byte for byte those of earlier versions (`TestProxyModeNoStore`, `TestUpstreamRequestsGolden`). With `[store]` the ALDAP blocks work. |
| `vault` | required (`store.dir`) | Profiles may set `auth = "local"`. |

`ALDAP_SERVER_MODE` overrides the file like every other key. `server.mode` and `store.dir` change
only with a restart: a reload that changes them, adds `[store]` or removes it is refused and the
running configuration stays in force.

`profile.<name>.auth`: `upstream` (default) checks the password with the directory; `local` is for
ALDAP's own passwords. Own passwords come with a later stage: until then a bind to an
`auth = "local"` profile is refused with `invalidCredentials` (`bind_fail{reason=no_local_password}`),
and with `unavailable` (`bind_fail{reason=store_locked}`) while the store is locked. `auth = "local"`
needs `server.mode = "vault"`, `mode = "proxy"` and `cache.mode = "replica"`.

## Store

`store.dir` holds `vault.db`, a bbolt file owned by one process: a second process (or `aldapctl
store rekey` while aldap runs) fails with "store is in use by another process". Start checks:

- the directory exists, has mode `0700` and lies on a local disk (NFS, SMB/CIFS and other network
  file systems are refused: their locks are not reliable);
- `vault.db` is a regular file with mode `0600` (a symbolic link is refused);
- the schema version is not newer than the binary knows (no downgrade).

The open header of `vault.db` holds the store identifier, the schema version, the data key wrapped by
the key-encryption key and a key check value. Every record is sealed with AES-256-GCM under the data
key; the additional data binds it to its bucket and record key, so a record moved to another place
does not open. Record keys stay readable: the set of blocked accounts is known while the store is
locked (below).

## Key

The key-encryption key is derived from two halves (HKDF-SHA256, salt = store identifier); neither
half alone opens the store, and the key check value tells a wrong half from a damaged file.

| Half | Where |
|---|---|
| First | `store.key.half1_file`, always a file on the ALDAP host |
| Second | `store.key.half2_file`, or `[store.key.keyholder]`: a Keyholder service on another host |

A half file holds base64 of at least 32 random bytes. The halves, the slot key and the secret a
Keyholder releases are never written to a log, an event, an API answer, the support bundle or a
backup (`TestNoSecretsInOutput_Store`); they are wiped from memory after use.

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
so ALDAP cannot tell an unknown slot from a wrong signature: the reason is `keyholder_refused`, or
`keyholder_clock_skew` when the clocks of the two hosts differ by more than 60 seconds.
`aldap check --online` makes a probe request that does not count as a release and reports the
certificate and the clock difference.

At start the store stays locked until the second half arrives:

- no connection or a failed TLS handshake: retried after 5 seconds, the pause doubling up to
  5 minutes; when the request was already sent, at most two retries (a release may have been
  counted);
- any other answer (refused, wrong certificate, an answer that does not open): no retry; the store
  stays locked until `aldapctl store unlock` (one more request).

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
4. Once the reload has succeeded, remove the second half file from the ALDAP host (keep a copy in a
   separate safe place): while it stays there, the Keyholder protects nothing.

Back to a file: put the second half into a file (`0600`), replace `[store.key.keyholder]` with
`half2_file` and run `aldapctl reload`; the same check applies.

### Re-keying

`aldapctl store rekey --dir /run/secrets --config /etc/aldap/aldap.toml` works on a stopped store:

1. Stop aldap.
2. Run the command: it reads the current halves (a Keyholder half costs one release), writes a new
   first half `store_half1-<UTC time>` and, when the second half is a file, a new second half
   `store_half2-<UTC time>`, then wraps the data key under the new halves. Existing files are never
   overwritten; on failure the new files are removed and the store keeps its key.
3. Put the printed paths into `[store.key]` and start aldap. A second half in a Keyholder stays the
   same.

The data is not re-encrypted: only the wrapping of the data key changes.

### Backup and restore

`aldapctl store backup --out /var/backups/aldap-store.tar` (an `admin` token or the IPC socket)
copies `vault.db` in one consistent read while aldap runs (`GET /v1/store/backup`). The file is
written as `<out>.partial` (`0600`), checked to be a complete archive with `vault.db`, then renamed;
an existing file is replaced only with `--force`.

A backup is useless without both halves of the key **in force when it was taken**: a backup taken
before a re-key needs the previous halves. Keep the halves of each period as long as its backups.

Restore: stop aldap, extract `vault.db` into `store.dir` (owner the aldap user, mode `0600`), start
aldap with the halves of the backup.

## Locked store

| | Store unlocked | Store locked |
|---|---|---|
| `auth = "upstream"` profiles | normal | normal |
| `auth = "local"` profiles | normal | bind → `unavailable`, before any directory lookup (`bind_fail{reason=store_locked}`, not counted by the rate limiter) |
| ALDAP blocks in force | yes | yes: every blocked account stays blocked, also one whose block has passed its end (removed once the store opens) |
| Block list, block, unblock | yes | `503 store_locked` |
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

## ALDAP blocks

An ALDAP block closes an account in every profile while the directory keeps it enabled. Stored in
the store; the record key is `hex(objectGUID)` on AD, otherwise the SHA-256 of the canonical DN in
lower case.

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
| Unblock | `DELETE /v1/blocks/{account}` | `aldapctl user unblock <account>` |

`account` is `sAMAccountName` (`uid`), a UPN (`mail`), `DOMAIN\user` or a DN; it must name exactly
one entry under the subtrees of the profiles of an upstream (`404` none, `409` several). `reason` is
required (at most 500 characters). Events: `local_block_set`, `local_block_removed` (`by`, `reason`,
`until`, `source` = `api`, `cli`, `expiry`; the account in the envelope, hashed with
`events.hash_accounts`).
