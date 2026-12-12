# Own directory (`server.mode = standalone`)

SPEC §25. Packages: `internal/directory` (organizational units, users, groups, history),
`internal/store` (`directory.db`); the daemon side is `cmd/aldap/vault.go`; the API is
`internal/api/dir.go`; the CLI is `aldapctl dir` (`cmd/aldapctl/dir.go`).

In `standalone` ALDAP is the directory itself: organizational units, users and groups live in the
encrypted store, and there is no upstream. One instance has one mode: a directory copied from
another directory (`vault`) and an own directory (`standalone`) are two instances with separate
stores, keys and panels.

## What works now

| Works | Not yet available |
|---|---|
| organizational units, users and groups through the API (`/v1/dir`) and `aldapctl dir`; the history of every entry; the event `dir_changed`; the encrypted `directory.db`, its backup and restore | profiles (LDAP search and bind of applications), `memberOf`, own passwords, links for setting a password, the user page, 2FA, ALDAP blocks, the panel sign-in from the groups of the own directory, custom fields, Linux fields and SSH keys, marking for deletion, mass actions, the TUI tab |

A configuration with a `[profile.*]` is refused in `standalone` for now: applications cannot read the
own directory yet. Without profiles the daemon starts with no LDAP listener; the API and the IPC
socket work.

## Configuration

```toml
[server]
mode = "standalone"

[store]
dir = "/var/lib/aldap/store"

[store.key]
half1_file = "/run/secrets/store_half1"
half2_file = "/run/secrets/store_half2"

[directory.local]
base_dn = "dc=example,dc=org"
unique_mail = true
```

| Key | Default | Meaning |
|---|---|---|
| `server.mode` | `proxy` | `standalone` only when set explicitly; it changes only with a restart |
| `[store]` | — | required (docs/vault.md: the store and its key) |
| `directory.local.base_dn` | — | required; the root of the directory. Entries are kept relative to it, so a reload with another `base_dn` moves the whole tree |
| `directory.local.unique_mail` | `true` | two users cannot have the same mail address (case is ignored). A reload that turns it on while addresses are shared is refused with their number; a start with shared addresses logs a warning |

Refused in `standalone`: `[upstream.*]` (the own directory has no upstream) and `[profile.*]` (above).
`directory.local` outside `standalone` is refused too.

## Files

`directory.db` lies in `store.dir` next to `vault.db` and `replica.db`. It has the format of the
other store files: bbolt, every value sealed with AES-256-GCM under the data key of the store, the
additional data «bucket ‖ record key», so a value moved to another bucket or under another key does
not open; mode `0600`. The open header of the file holds the store identifier and its format: a
`directory.db` of another store, or of a newer format, is refused.

- The file is created on the first start in `standalone` and opened only there. `proxy` and `vault`
  never create or open it; a start in those modes with a `directory.db` in `store.dir` is refused,
  so a store of one mode is not used by another by mistake (`TestNoDirectoryOutsideStandalone`).
- `standalone` refuses a store whose `vault.db` or `replica.db` already holds the records of accounts
  of another directory: one instance, one mode.
- Record keys are the `entryUUID`s of the entries. Logins, names and mail addresses are inside the
  sealed values only; the file holds no readable value of a person
  (`TestRaw_NoValuesInFile`).
- While the store is locked, the own directory is unavailable: the API answers `503 unavailable`.
  It is read once the store is unlocked.
- Re-keying (`aldapctl store rekey`) changes only the wrapping of the data key, so `directory.db`
  opens with the new halves without being rewritten.

## Tree

The first start creates `ou=people`, `ou=groups` and the group `cn=users,ou=groups` under
`base_dn`. Later starts create nothing, even when those entries were renamed or deleted.

| Entry | DN | Rules |
|---|---|---|
| Organizational unit | `ou=<name>,<parent>` | any depth; the name is unique among its siblings; deleted only when empty; it holds no data of people, so it is deleted at once together with its history |
| User | `uid=<login>,<unit>` | in any unit |
| Group | `cn=<name>,<unit>` | in any unit; the name is unique in the whole directory |

The name of a unit or a group: 1–64 letters, digits, spaces and `- _ . ' ( ) &`, starting with a
letter or a digit, without two spaces in a row or a space at the end. No character that a DN
escapes, so every application reads the DN the same way.

Every entry has a fixed `entryUUID`, a creation and a change time and a version. Moving and
renaming change the DN, never the `entryUUID`.

### Users

| Field | Rules |
|---|---|
| `uid` | required; `[a-z_][a-z0-9_.-]{0,31}`; unique in the whole directory, case ignored |
| `sn`, `cn` | required; `cn` is made of `givenName` and `sn` when not given, and follows them while it equals that combination |
| `givenName`, `displayName` | up to 128 characters |
| `mail` | an address like `name@example.org`; unique when `unique_mail = true` |
| `telephoneNumber`, `mobile` | up to 10 numbers each: digits, spaces, `+ ( ) - . /` |
| `title`, `departmentNumber`, `o`, `employeeNumber` | up to 256 characters |
| `description` | up to 1024 characters |
| `preferredLanguage` | a language tag such as `uk` or `en-GB` |
| `disabled`, `expires` | the state of the account; `expires` in RFC 3339 form, empty for never |

Texts are one line without control characters; spaces around values are removed. A new account has
no password.

### Groups

`member` holds direct members: users and other groups. A cycle is refused; an empty group is
allowed. A user and a group show the groups that name them directly (`groups`).

## Changes and history

- A change sends only the fields it changes; an empty value clears an optional field. With
  `version` the change is refused (`409 changed`) when the entry was changed in between.
- Every change that changes something writes to the history of the entry (who, when, which
  fields; never values) and sends the event `dir_changed`: a rename, a move, enabling or disabling
  and a change of the other fields are separate records. A change that changes nothing writes
  nothing.
- `by` is the name of the API token, `ipc` for the IPC socket, or `aldap` for the default tree.
- The history is kept with the entry; the last 100 records are shown.

## API

The routes are in docs/api.md and docs/openapi.yaml. Scopes: `dir:read` reads, `dir:write` changes
(it does not include reading), `admin` does both. Every call to `/v1/dir`, reads included, is
written to the audit log (`api_call`). Outside `standalone` every route answers
`404 not_standalone`.

A refused change names the field: `{"error": …, "code": "invalid"|"exists", "field": "mail"}`.

## aldapctl

```
aldapctl dir ou list
aldapctl dir ou add Sales --parent people
aldapctl dir user add jdoe --parent people --attr givenName=Jane --attr sn=Doe --attr mail=jdoe@example.org
aldapctl dir user set jdoe --attr title=Engineer --attr mobile=
aldapctl dir group add staff --parent groups --member jdoe
aldapctl dir group set staff --remove-member jdoe
```

The full list of commands is in docs/aldapctl.md.

## Backup and restore

`aldapctl store backup` copies `directory.db` together with `vault.db` and `replica.db`; the copies
of all files are taken at one moment. In `standalone` a backup without `directory.db` is refused.
The copy stays encrypted: without both halves of the key in force when it was taken it does not
open.

Restore: stop aldap, extract all three files into `store.dir` (owner the aldap user, mode `0600`),
start aldap with the halves of the backup. The directory comes back whole, with the history of
every entry.
