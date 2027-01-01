# Own directory (`server.mode = standalone`)

SPEC §25. Packages: `internal/directory` (organizational units, users, groups, history, the
snapshot for profiles), `internal/store` (`directory.db`), `internal/vdir` (`Own`, the source of
the profiles); the daemon side is `cmd/aldap/vault.go` and `cmd/aldap/own.go`; the API is
`internal/api/dir.go`; the CLI is `aldapctl dir` (`cmd/aldapctl/dir.go`).

In `standalone` Insigno is the directory itself: organizational units, users and groups live in the
encrypted store, and there is no upstream. One instance has one mode: a directory copied from
another directory (`vault`) and an own directory (`standalone`) are two instances with separate
stores, keys and admin panels.

## What works now

| Works | Not yet available |
|---|---|
| organizational units, users and groups through the API (`/v1/dir`) and `aldapctl dir`; the history of every entry; the event `dir_changed`; the encrypted `directory.db`, its backup and restore; profiles (LDAP search and bind of applications), `memberOf`, Insigno passwords, links for setting a password, the user page, 2FA, Insigno blocks, the admin panel sign-in from the groups of the own directory; Linux fields and SSH keys; custom fields; marking users and groups for deletion and restoring them; mass actions with a confirmation; the pages Directory, Groups and Fields of the admin panel; own SSH keys and details on the user page; the import of LDIF and CSV files with the password hashes they hold; the import from an LDAP or AD server (`[migration]`) and keeping its passwords at sign-in; changing the Insigno password over LDAP; NT hashes for the members of one group (docs/vault.md); the Import page of the admin panel with the passwords of moved users; the states of moved passwords on the card of a user; the state of the NT hashes in the settings of the admin panel; the personal data section: the data processing notice, the data requests of people and the log of actions with personal data, which reads the history of the own directory (docs/api.md «Privacy»); the planned deletion: the secrets of a disabled user after `privacy.grace_days`, a user or group marked for deletion deleted for good after `privacy.grace_days`, a disabled user anonymised after `privacy.anonymise_after_days`, with «Postpone» and the hold of a mass deletion; the journal of data breaches, the register of processing and the compliance page (docs/privacy.md) | — |

Without profiles the daemon starts with no LDAP listener; the API and the IPC socket work.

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
member_of = "nested"

[vault.policy]
breached_file = "/etc/aldap/breached.txt"

[profile.app]
listen = [":636"]
virtual_base = "ou=app,dc=aldap"
data_location = "own"          # where the application keeps the data: own servers or the code of a country
bases = ["ou=people,dc=example,dc=org"]
[profile.app.attrs]
allow = ["uid", "cn", "mail", "memberOf"]
```

| Key | Default | Meaning |
|---|---|---|
| `server.mode` | `proxy` | `standalone` only when set explicitly; it changes only with a restart |
| `[store]` | — | required (docs/vault.md: the store and its key) |
| `directory.local.base_dn` | — | required; the root of the directory. Entries are kept relative to it, so a reload with another `base_dn` moves the whole tree |
| `directory.local.unique_mail` | `true` | two users cannot have the same mail address (case is ignored). A reload that turns it on while addresses are shared is refused with their number; a start with shared addresses logs a warning |
| `directory.local.member_of` | `nested` | `memberOf` of a user: `nested` lists the groups that hold its groups too, through any depth; `direct` only the groups that name it |
| `directory.posix.enabled` | `true` | users get `posixAccount` (and `ldapPublicKey` with keys), groups `posixGroup` ([below](#linux-fields-and-ssh-keys)) |
| `directory.posix.uid_min`, `gid_min` | `10000` | the first number given automatically (1000–2147483647) |
| `directory.posix.primary_group` | `users` | the group (`cn`) whose `gidNumber` every user gets |
| `directory.posix.home`, `shell` | `/home/{uid}`, `/bin/bash` | `homeDirectory` and `loginShell` of a user unless set for the account; `{uid}` stands for the login |
| `vault.policy.breached_file` | — | required, or `breached_check = "off"`: Insigno passwords are checked against the list as in `vault` (docs/vault.md) |
| `privacy.grace_days` | `30` | 7–90: how long a user or group marked for deletion is kept ([below](#deletion-and-restore)) |
| `privacy.mass_guard` | `20` | 1–1000: a mass action that changes more users than this needs a confirmation of the list |

Refused in `standalone`: `[upstream.*]` (the own directory has no upstream). `directory.local`
and `directory.posix` other than the defaults outside `standalone` are refused too, and so is
`privacy` other than the defaults outside `vault` and `standalone`. The other keys of `[privacy]`
are in docs/config.md.

## Profiles

A profile in `standalone` is a view of the own directory for one application (SPEC §25.7). Filters,
`attrs`, mapping, computed attributes, virtual groups, masking, honeytokens, limits and IDS work as
in the other modes (docs/vdir.md).

| Key | In `standalone` |
|---|---|
| `bases`, `sources[].base` | DNs under `directory.local.base_dn` |
| `filter` | `(objectClass=inetOrgPerson)` when not set |
| `rdn_attr` | `uid` when not set: the login is unique in the directory, `cn` is not |
| `virtual_base` | required (below) |
| `auth`, `cache.mode` | `local` and `replica`, set without saying so; another explicit value is refused |
| `upstream`, `transition_until` | refused: there is no other directory |
| `[web.admin] *_group` | DNs of groups under `directory.local.base_dn`; `[web.admin] upstream` is refused |

How it works:

- The directory gives the profiles a snapshot in the form of a directory copy (`cache.mode =
  replica`, docs/cache.md), so search and bind with an Insigno password take the path of `vault`
  (docs/vault.md). A change of the directory reaches the copies of all profiles before the call
  that made it returns: the next request of an application sees it. A restart builds the copies from
  `directory.db` again. There is no sync guard: the confirmations of mass actions take its place
  (SPEC §25.9).
- Users carry `objectClass` (`inetOrgPerson` and its superclasses), `uid`, `cn`, `sn`,
  `givenName`, `displayName`, `mail`, `telephoneNumber`, `mobile`, `title`, `departmentNumber`,
  `o`, `employeeNumber`, `description`, `preferredLanguage`, `entryUUID`, `createTimestamp`,
  `modifyTimestamp` and `memberOf` (DNs of the groups of the own directory, by `member_of`); a
  profile shows only what its `attrs.allow` lets through. Groups are `groupOfNames` with `cn`,
  `description` and `member`. A virtual group takes the members of a group of the own directory
  with `members.ad_groups`, nested groups included; with virtual groups `memberOf` lists them, as
  in the other modes.
- Bind: by the virtual DN, by `uid` or by `mail` (with `unique_mail = true`; a shared address
  denotes no account). Only Insigno passwords exist: a new account has none until it gets one by a
  link (docs/vault.md «Password links»). A wrong password, an unknown name and an account without
  a password get the same answer. `password` and `app_password` give a profile passwords of
  applications as in `vault` (docs/vault.md «Passwords of applications»).
- Password age: `max_age`, `console_max_age`, `expire_warning` and
  `profile.<name>.app_password_max_age` as in `vault` (docs/vault.md «Password age»); off by
  default. A password past its age is refused with `password_expired`, which is not the end of the
  account (`expired`).
- Access: a disabled account, an account past its `expires` and an account with an Insigno block are
  not in any search answer and not in the members of any group, and their binds are refused
  (`bind_fail` with the reasons `disabled`, `expired`, `blocked_local`). The end of an account takes
  effect at its time without any change of the directory.
- Writes through LDAP (add, modify, delete, modDN, password modify) are refused with
  `unwillingToPerform` and `op_denied`.
- `virtual_base` is required: the application sees the virtual tree of the profile
  (`ou=users,<virtual_base>`, `ou=groups,<virtual_base>`), never the DNs of the directory. SPEC
  §25.7 allows a profile without it that shows the real DNs; this is an open question
  (docs/DECISIONS.md «`virtual_base` in `standalone`»).

## Passwords, the user page and the admin panel

The functions of `vault` work in `standalone` on the accounts of the whole own directory, not only
on those a profile serves: password links (`aldapctl user link`, the admin panel), the user page, 2FA,
Insigno blocks (`aldapctl block`), the list of users of the admin panel and the API (`/v1/users`), the
admin panel sign-in of administrators. Accounts are named by `uid`, `mail` or the DN of the directory;
records are keyed by `entryUUID`, so a renamed or moved account keeps its password, 2FA and block.
The administrator selection is the users with access in the `[web.admin]` role groups, through
nested groups; it follows every change of the directory. There is no transition period: the own
directory has no directory passwords, so the admin panel does not offer one and the API refuses it.
`[web.portal] directory_password_name` has no effect here for the same reason, and `aldap check` warns.

The lock for inactivity works as in `vault` (docs/vault.md, «Lock for inactivity») on the accounts
of the profiles: every profile has a copy of the own directory.

The link to «Change password» with the login name after `#` (`<base_url>/password#login=<name>`,
`<name>` being `uid` or `mail`, percent-encoded) works as in `vault` (docs/vault.md, «The link to
«Change password»»): the name goes into the field of the sign-in and leaves the address, nothing
else is taken from the link, and after the sign-in the person is on «Change password». Give it only
through a trusted channel of the organisation.

**Not recommended:** opening the user page to the internet through a third-party proxy or CDN that
decrypts the traffic, for example Cloudflare Tunnel or Cloudflare Access on a public hostname.
Passwords, 2FA codes, the session cookie, personal data and generated passwords of applications
pass through it in clear. Encrypting the password in the browser does not help, because the same
proxy serves the page and its script. The intermediary becomes one more party that can change the
page, and a processor of personal data with a transfer abroad (docs/privacy.md). The variants
without decryption (a client of the proxy on every device, a TCP relay that does not end TLS) bring
nothing over the VPN of the organisation. Recommended: the page in the internal network or behind
the VPN of the organisation; from the internet only with TLS that ends at Insigno or at a reverse
proxy in the network of the organisation, under the conditions of docs/vault.md, «User page».
Insigno neither detects nor blocks such proxies.

### Password change over LDAP

With `directory.local.ldap_password_change = true` an account changes its own password through an
application: by the extended operation Password Modify (RFC 3062) or by a Modify of its own entry
that replaces `userPassword` with one value.

```toml
[directory.local]
base_dn = "dc=example,dc=org"
ldap_password_change = true
```

| Condition | Answer when it fails |
|---|---|
| the connection uses TLS (LDAPS or after StartTLS) | `confidentialityRequired` |
| the connection is bound as the account itself; Password Modify may name it by any of its names. A connection belongs to the account that opened it, also after its login or mail address came to another person | `insufficientAccessRights` |
| the password that opened the connection is in force: after another one was set in any other way the client binds again | `insufficientAccessRights` |
| the password is not past its age and no change of it is required: applications refuse it then, and the person sets a new one on the user page | `unwillingToPerform` |
| the account has no role in the admin panel and no 2FA connected: such an account changes its password on the user page, with a code | `unwillingToPerform` |
| not the service account of the application (`client_bind`) | `insufficientAccessRights` |
| the account has access and an Insigno password | `insufficientAccessRights`, `unwillingToPerform` |
| the old password of Password Modify, when sent, is right; a wrong one counts as a failed bind of the account | `invalidCredentials` |
| the new password meets the policy, the breached list and the history; the message names the broken rules | `constraintViolation` |
| the connection was opened with the Insigno password, not with the password of an application (`password = "per_profile"` or `"main_or_per_profile"`) | `unwillingToPerform` |
| the profile has no `second_factor = "totp"`: there the password is changed on the user page | `unwillingToPerform` |

A changed password ends every web session of the account (the user page and the admin panel) and sends
`password_changed` with `via: ldap`; a refused change sends `op_denied` with its reason
(docs/events.md). The setting is off by default; then, and for every other write, the answer is
`unwillingToPerform` as before. Password Modify never generates a password: a request without a
new one is refused.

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
| Organizational unit | `ou=<name>,<parent>` | any depth; the name is unique among its siblings; deleted only when empty; it holds no data of people, so it is deleted at once; its history stays until its term |
| User | `uid=<login>,<unit>` | in any unit |
| Group | `cn=<name>,<unit>` | in any unit; the name is unique in the whole directory |

The name of a unit or a group: 1–64 letters, digits, spaces and `- _ . ' ( ) &`, starting with a
letter or a digit, without two spaces in a row or a space at the end. No character that a DN
escapes, so every application reads the DN the same way.

LDAP reads some letters as others: full-width letters and digits as the ordinary ones, `ſ` as `s`, and
`µ`, `ς` and `İ` as letters that look like them. Two names LDAP reads alike are one name, so a new name
of a unit or a group and a new mail address with such a letter are refused (`invalid`), in an import
too. Entries made before this rule stay as they are: «Overview», `aldapctl status` and
`aldap check --online` name them, and so they do a role group of `[web.admin]` the directory does not
have. Rename them; of two groups with one DN to LDAP only the one written in ordinary letters gives a
role.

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
| `dateOfBirth` | a date from 1900-01-01 to today, given as `1990-05-14` or `19900514`; LDAP returns `19900514`; only an administrator changes it |
| `disabled`, `expires` | the state of the account; `expires` in RFC 3339 form, empty for never |

Texts are one line without control characters; spaces around values are removed. A new account has
no password.

#### Date of birth

`dateOfBirth` is a built-in field (SPEC §25.3). A custom field of that name, described before the
field became built-in, stops the start of `aldap` with the message to run
`aldapctl dir field adopt dateOfBirth` (with `aldap` stopped; it opens the store itself). The
command moves each single valid date into the built-in field; the values it cannot move — several
values, not a date, out of range, a value of a group — stay in the custom field, renamed
`dateOfBirth-old` (or `dateOfBirth-old-2` and so on when the name is taken), and the command lists
them. The definition is removed when nothing is left in it. Every change is in the history of the
entry. A second run finds nothing to do. When the store opens later with Keyholder, the directory
stays unavailable with the same message until the command is run.

### Groups

`member` holds direct members: users and other groups. A cycle is refused; an empty group is
allowed. A user and a group show the groups that name them directly (`groups`).

## Linux fields and SSH keys

SPEC §25.6. Every user gets a `uidNumber` and every group a `gidNumber` when created, also with
`directory.posix.enabled = false`: turning it on later shows the numbers they already have.
`enabled` only decides what the profiles see.

| Attribute | Value |
|---|---|
| `uidNumber`, `gidNumber` (group) | given automatically from `uid_min` / `gid_min` upwards |
| `gidNumber` (user) | the `gidNumber` of the group `primary_group` |
| `homeDirectory`, `loginShell` | set for the account, else the templates `home` and `shell` |
| `gecos` | `cn`, when it is printable ASCII; otherwise not shown |
| `sshPublicKey` | the keys of the user; with keys the user also gets the class `ldapPublicKey` |
| `memberUid` (group) | the `uid`s of the members with access; with `member_of = "nested"` through nested groups too |

Numbers:

- An automatic number is the next free one from the larger of `uid_min` / `gid_min` and 1000;
  `65534` and `65535` (`nobody`) are skipped.
- A number is never given twice: neither a number in use nor one that an entry had before (the
  entry was renumbered by hand). This holds across restarts. A user or group marked for deletion
  keeps its number.
- A number set by hand: 1000–2147483647, not `65534`/`65535`, not in use and not given before;
  otherwise `409 exists`. The old number of the entry is never given again. A number below
  `uid_min` or `gid_min` is set only by the role `admin` (in the API a token with the scope
  `admin`); others get `400 low_number`, because servers give such numbers to their local accounts.
- Entries made before Linux fields existed get their numbers on the first start, oldest first;
  each such change has a history record by `aldap`.

The primary group:

- Without the group `primary_group` users have no `posixAccount` (their keys are still shown);
  the start logs a warning. A reload that names a missing group is refused.
- The group is not renamed while `primary_group` names it: change the configuration first.

`homeDirectory` and `loginShell` set for an account: an absolute path of at most 255 characters
without spaces, colons or `..`. An empty value returns the account to the template.

SSH keys (`sshPublicKey`, up to 32 per user) are checked in the form of a line of
`authorized_keys`: type, key, an optional comment of at most 256 characters, at most 8192 bytes.

| Accepted | Refused |
|---|---|
| `ssh-ed25519`, `ecdsa-sha2-nistp256`/`384`/`521`, their security-key forms (`sk-ssh-ed25519`, `sk-ecdsa-sha2-nistp256` with the OpenSSH suffix), `ssh-rsa` of 3072 bits or more | RSA shorter than 3072 bits, DSA, certificates, options before the key (`from=`, `command=`), two keys on one line, a damaged key, any other type |

A key is kept as `type key comment`; the same key twice is refused. Keys are added and removed by
administrators (API, the admin panel, `aldapctl dir user set --attr sshPublicKey=…`). With
`self_service_keys = true` a user also adds and removes the own keys on the user page, confirming
each change with the password and, with an authenticator app, its code (docs/web.md «User page»).

Profiles show users and virtual groups (docs/vdir.md), not the groups of the own directory. A
virtual group with `objectclass = "posixGroup"` whose `members.ad_groups` names exactly one group
of the own directory takes the `gidNumber` of that group: no number is typed, and `gid_number` in
such a group is an error of `aldap check`. A new number of the group is in the answers of the
profile as soon as the change is saved. Every other virtual `posixGroup` sets `gid_number`. A group
that is missing or has no number leaves the virtual group without `gidNumber` (a warning in the
log): a Linux server then ignores the group instead of taking a wrong number.

## Custom fields

SPEC §25.5. An administrator describes extra fields of users or of groups; a value is set like any
other field (`"fields": {"room": ["B-17"]}` in the API, `--attr room=B-17` in `aldapctl`).

| Property | Rules |
|---|---|
| `name` | `[a-zA-Z][a-zA-Z0-9-]{0,63}`; not a built-in or a usual LDAP attribute, not starting with `aldap`; case ignored; does not change |
| `kind` | `user` or `group`; does not change |
| `labels` | `en` and `uk`, both required, up to 64 characters |
| `type` | `string`, `text`, `integer`, `boolean`, `date` (`2027-03-01`), `email`, `phone`, `url` (`https://` or `http://`) |
| `multi` | several values (up to 32); not for `boolean` |
| `required` | every entry of the kind must have a value |
| `unique` | no two entries share a value (case ignored) |
| `max_length` | for `string` (default 256, at most 1024), `text` (8192), `email` (254), `phone` (32), `url` (2048) |
| `personal` | data of people (SPEC §27.5); `true` by default |
| `self_service` | fields of users only: the user changes the value on the user page, confirming with the password and, with an authenticator app, its code; `false` by default |

Up to 64 fields per kind. Profiles show a value only when `attrs.allow` of the profile names the
field; a field outside it is neither returned nor matched by a filter. A date is shown as
`20270301000000Z`, a boolean as `TRUE`/`FALSE`.

Changes of a definition are checked against the values in the directory:

| Change | Result |
|---|---|
| a new `required` field while entries of its kind exist | refused (`409 conflict`): create it optional, fill it in, then make it required |
| `required`, `unique`, `multi` off, a shorter `max_length`, while values break it | refused with the number of entries (`409 conflict`) |
| another `type` while values exist | needs `confirm` = the number of entries with values; every value must convert, otherwise refused with their number |
| delete a field without values | removed |
| delete a field with values | needs `confirm` = the number of entries; the field is marked deleted: its values are kept but hidden from applications and the API and cannot be set; the name cannot be taken by a new field |
| restore a deleted field | refused while `required` or `unique` would be broken |

A call without the confirmation changes nothing and answers `409 confirm` with `count`; the same
call with `confirm` set to that number runs the change. Each change of a definition sends
`dir_changed` with `kind = "field"` and the names of the changed properties, never values.

## Deletion and restore

SPEC §25.9. Deleting a user or a group marks it for deletion: nothing of it is removed, and one
step brings it back.

| A marked entry | |
|---|---|
| applications (profiles) | do not see it: not in searches, groups, `member`, `memberOf` or `memberUid`; a marked group gives its members nothing, nested groups included |
| sign-in | refused: LDAP bind, the user page and the admin panel |
| changes | refused (`409 deleted`), and it is not added to a group |
| kept | every field, its groups and its members, the history, `uid`, `cn` and `mail` (no new entry takes them), the numbers, the Insigno password and 2FA |
| its unit | is not empty: a unit that holds only marked entries is not deleted |

- The group `directory.posix.primary_group` is not marked.
- A restore returns the entry whole, with its groups, members, Insigno password and 2FA. A sign-in
  refused while the user was marked is refused again with the same password for
  `ratelimit.negative_cache_ttl` after the restore.
- A marked entry is kept whole for `privacy.grace_days` from the marking; then the daily pass of
  the planned deletion removes it for good (docs/api.md «Privacy»): the entry leaves the
  directory, and its `entryUUID`, the year it closed and its `uidNumber` stay, so the numbers are
  not given again and the user name is free. The admin panel page «Planned deletion» and
  `aldapctl privacy planned` show what the next seven days remove; «Postpone» puts a step off
  with a reason.
- Lists show entries not marked for deletion; `?deleted=true` (`aldapctl dir user list
  --deleted`) shows the marked ones.

Mass actions disable or mark up to 1000 users in one call (`POST /v1/dir/users/bulk`,
`aldapctl dir user disable|delete <user>...`). When the action would change more users than
`privacy.mass_guard`, nothing changes: the answer lists those users, and the same call runs only
with the confirmation of that list, within 15 minutes. A change of any of those users in between,
or a restart of aldap, asks for a new confirmation. `aldapctl` shows the list and asks on a
terminal; `--yes` does not confirm the list.

Marking, restoring and disabling each send `dir_changed` (`action` = `delete`, `restore`,
`disable`) and write to the history of the entry.

## Import from files

SPEC §26.1. A file of LDIF (RFC 2849) or CSV brings units, users and groups with their members,
custom fields and password hashes into the own directory. Files up to 10 MiB with at most
100,000 entries. More than 10,000 new units, or 10,000 groups in the column `groups`, refuse the
whole import (`422 too_many`). Units go down to 20 levels: a deeper one is skipped with its entries
(`depth`).

- Every import is first a check: the report says what would be created, updated, left as it is
  and skipped, and why; nothing changes. The import itself runs only with the confirmation of that
  check, for the same file and options, within 15 minutes. When the directory changed meanwhile so
  that the report would differ, nothing changes and the answer is the new check.
- The import is one transaction: either every entry of the report is stored, or none. The
  directory answers and takes changes while an import is checked. Imports run one at a time, and an
  import ends when the call that asked for it is broken off.
- An entry that is already here is changed only with `--update` (`update=true`); without it, an
  entry that differs is skipped with the reason `differs`. An import deletes nothing.
- The same holds for a password hash: an account that is already here and has no own password gets
  the hash of the file only with `--update`. The report names every such account, with `--update`
  and without it: whoever wrote the file could sign in as that person.
- A repeat of the same file changes nothing: an entry is found again by the identifier of the
  other directory (`entryUUID`, `objectGUID` or `nsUniqueId`), else by its login (users), its
  name in the same unit (units) or its name (groups). A login here that belongs to another entry
  of the other directory is another person: the entry is skipped with `exists`.
- A login, or a name of a group or a unit, does not tell that an entry made here is the one of
  the file. Without `--update` such an entry stays as it is: it gets neither the identifier of the
  other directory nor the password hash. With `--update` it gets both. The report names these
  accounts either way; make sure that each is the same person before `--update`.
- **A file is read as data only.** It is parsed in memory and never run, unpacked or stored; the name of
  the file is not used. Values given by address (`attribute:< file:///…`), controls, changes of
  other kinds than an addition, text that is not UTF-8, a value of more than 1 MiB, an entry of more than
  1,000 attributes and an attribute of more than 100,000 values refuse the whole file. The error names the
  line and never a value. No scan for malware is made: nobody downloads the file from Insigno. Values that
  look like formulas are stored as text, and the exports of Insigno mark them for spreadsheets as text.
- The report names what the import grants: the members each group gets, the state of every account
  it makes or changes (active, disabled, expired), and the people who get or lose a role of the
  admin panel through the groups of `[web.admin]`.
- `dir_import` is sent once per import with the counts (docs/events.md); every created or changed
  entry also sends `dir_changed` and writes its history.

### What is moved

| In the file | Here |
|---|---|
| `organizationalUnit` | a unit; the units of a DN follow its path without the root of the tree (the leading `dc`, `o`, `c`, `l`, `st`), so a container such as `cn=Users` becomes a unit of that name |
| `inetOrgPerson`, `person`, `organizationalPerson`, `posixAccount`, `user`, `account`, `shadowAccount` | a user: `uid` (or `sAMAccountName`), names, `mail`, phones, `title`, `departmentNumber` (or `department`), `o` (or `company`), `employeeNumber` (or `employeeID`), `description`, `preferredLanguage`, `uidNumber`, `homeDirectory`, `loginShell`, `sshPublicKey`, `dateOfBirth` (or `schacDateOfBirth`, `birthDate`) |
| `groupOfNames`, `groupOfUniqueNames`, `posixGroup`, `group`, `groupOfMembers` | a group: `cn`, `description`, `gidNumber`; members from `member`, `uniqueMember` and `memberUid`, nested groups included |
| an attribute named like a custom field of the same kind | the custom field |
| `nsAccountLock: true`, `userAccountControl` with the flag «disabled», `pwdAccountLockedTime: 000001010000Z` | the user is disabled |
| `accountExpires`; of the others the earliest: `shadowExpire`, `krbPrincipalExpiration` (`19700101000000Z` is never), `pwdEndTime` | the end of access |
| `userPassword` | a password hash, see below |

- The report counts the state: users read, users with an attribute that says whether they are disabled,
  the disabled ones, and those with an end of access. When none has such an attribute, the source has no
  disabled account or did not give the state: compare with the disabled accounts there before the
  import. An LDIF file has the state only when the export names `nsAccountLock` and
  `pwdAccountLockedTime` or asks for the operational attributes (`+`).
- A lock after wrong passwords (`pwdAccountLockedTime` with a time) is not moved and is counted under
  «Fields that are not moved».
- Not moved: computer accounts (skipped with `computer`), the system entries of AD
  (`isCriticalSystemObject`), containers and the root of the tree (counted as ignored), and the
  attributes of the other directory itself (`objectClass`, identifiers, times, counters,
  `memberOf`, the AD and Samba password attributes and the like), without a word.
- Any other attribute is listed under «Fields that are not moved» with the number of entries and
  the reason: no such field, a picture or certificate, a second value of a field that holds one,
  or a value the field does not take. The entry itself is imported without it.
- A required field missing or a value of a required field the directory refuses skips the entry
  (`required`, `invalid`, `exists`). Groups that hold each other are skipped (`cycle`). A member
  that is neither in the file nor here, or that is skipped, is a note of its group.
- With `--unit` every user and group goes into that unit and the units of the file are ignored.
  Without it, entries of a CSV file without `unit` and new groups go into the top-level unit
  `people` (users) or `groups` (groups) when there is one, else into the root.

### CSV

The first line names the columns: the names of the fields of a user (as in `aldapctl dir user
--attr`, custom fields included) and `unit`, `groups`, `disabled`, `expires`, `userPassword`.
Columns are separated by `,`, or by `;` when the first line has `;` and no `,`.

- One row is one user; an empty cell leaves the field out.
- `unit` is a path of units from the root separated by `/` (`people/sales`); missing units are
  created.
- `groups` lists group names separated by `;`; a missing group is created. Nested groups come only
  from LDIF.
- `disabled` takes `true` or `false`; `expires` a date (`2027-01-31`) or a time (RFC 3339).
- A field with several values takes them separated by `;`.

### Password hashes

A hash moves with its user and stays as it is until the first sign-in. At the first sign-in with
the right password it is replaced with an argon2id hash of the Insigno passwords. A password that
breaks `[vault.policy]` or is in the list of breached passwords is kept as well and marked as one to
change (see «Passwords at sign-in» below). A user who already has an Insigno password here keeps it,
whatever the file has for the user: the hash of the file is not moved («kept»).

| Moved | Not moved |
|---|---|
| `{SSHA}`, `{SSHA256}`, `{SSHA512}` with a salt of 4 bytes or more; `{ARGON2}` (argon2id, argon2i) up to four times the memory and the work of `[vault.hash]`; `{CRYPT}` with `$5$`, `$6$` (up to 1,000,000 rounds) and `$2a$`, `$2b$`, `$2y$` (cost 4 to 14) | plain text, `{CLEARTEXT}`, `{MD5}`, `{SMD5}`, `{SHA}`, unsalted `{SHA256}`/`{SHA384}`/`{SHA512}`, other `{CRYPT}` (weak); higher costs (`cost`); any other scheme (`unknown`) |

The report lists the accounts whose hash is not moved by scheme; they sign in after a link for
setting a password. A hash is never in an answer, an event, a log or the backup in clear.

A wrong password for a moved hash is answered after the time of the placeholder hash of an unknown
name (docs/vault.md «Hash»). While a moved `{CRYPT}` hash takes longer than the placeholder (bcrypt
with a high cost, SHA-crypt with many rounds), every refusal waits as long as the slowest of them:
sign-ins with a wrong password take that long until the users of such hashes have signed in. A
password longer than 512 bytes is wrong for a SHA-crypt hash.

### aldapctl

```
aldapctl dir import --file people.ldif
aldapctl dir import --file people.ldif --apply
aldapctl dir import --file staff.csv --unit sales --update --apply
aldapctl dir apply --file directory.ldif --yes
```

`dir import` prints the check; with `--apply` it prints the check, asks to confirm what it does
and imports exactly that. `dir apply` is `dir import --update --apply`: the file describes the
wanted state, new entries are created and differing ones updated, nothing is deleted. The format
follows the extension (`.ldif`, `.ldf`, `.csv`) or `--file-format`.

## Import from a server

SPEC §26.2. `[migration]` names the LDAP or AD server the own directory is moved from
(docs/config.md). The server is only read: Insigno sends it binds and searches, never a change, and
the account of `bind_dn` needs no right to change anything. An AD server runs Windows Server 2012 R2 or
newer.

```toml
[migration]
url = "ldaps://dc1.example.org:636"
kind = "ad"                       # or "generic"
tls_ca_file = "/run/secrets/old-dc-ca.pem"
bind_dn = "CN=svc-read,CN=Users,DC=example,DC=org"
bind_password_file = "/run/secrets/old-dc-password"
base_dn = "DC=example,DC=org"
keep_tree = true                  # false: everything goes into target_ou
capture_until = "2027-03-31T18:00:00Z"

[migration.map]
extensionAttribute1 = "badgeRoom" # an attribute of the server → a field here
```

- The import works like the import of a file (check, confirmation, one transaction, `--update`,
  the report and `dir_import` with `format` = `ldap`); it takes no file and no `--unit`. The
  confirmation of a check holds for the same settings of `[migration]`.
- Read: the units under `base_dn` (with `keep_tree`), the users of `user_filter` and the groups of
  `group_filter`. Without a filter: `(&(objectCategory=person)(objectClass=user))` and
  `(objectClass=group)` for `ad`; `inetOrgPerson` or `posixAccount` users and `groupOfNames`,
  `groupOfUniqueNames` or `posixGroup` groups for `generic`. Large AD groups whose members come in
  parts (`member;range=…`) are read whole.
- `keep_tree = false` puts every user and group into the unit `target_ou`; it must exist when the
  import runs.
- `[migration.map]` moves an attribute of the server into a field of the own directory, built-in
  or custom, before the rest of the mapping («What is moved» above). An attribute that says whether an
  account is disabled keeps this meaning as well.
- The state of the accounts is often kept in operational attributes, which a server gives only to those
  who may see them: let the read account read `nsAccountLock` (389 Directory Server, FreeIPA),
  `pwdAccountLockedTime` and `pwdEndTime` (OpenLDAP with the password policy overlay) and
  `krbPrincipalExpiration` (FreeIPA). A directory moved by a version before 0.113.0 came without this
  state: `aldapctl dir import --source --update` without `--apply` names the accounts whose state differs.
  With `--apply` it also returns every other field to the value of the server; when entries were changed
  here since, disable the named accounts by hand instead.
- Every entry keeps the identifier it has on the server (`objectGUID` of AD, `entryUUID` or
  `nsUniqueId`): a repeated import finds the same entries, and the sign-in finds the user on the
  server by it.
- At most 100,000 entries and 256 MiB of values; pictures and certificates are not kept and do not
  count. More, a result the server cuts at its size limit, or a server that does not answer:
  nothing changes and the answer is `502 source_unavailable` (`aldapctl` exit code 1)
  with the reason.

```
aldapctl dir import --source
aldapctl dir import --source --apply
aldapctl dir apply --source --yes
```

### In containers

In `deploy/compose/standalone.yml` the core reads the server from its container, through the
network `apps`: the name of the server must resolve there, and the firewall must let the container
reach its port. The CA of the server and the password of the read account are secrets of the
service `aldap`.

1. Put the two files next to the other secrets, owned by user `65532` and readable by it alone:

   ```bash
   ( umask 077; cp old-dc-ca.pem standalone/secrets/old-dc-ca.pem )
   ( umask 077; read -rsp 'Password of the read account: ' p && printf '%s' "$p" > standalone/secrets/old-dc-password )
   sudo chown 65532:65532 standalone/secrets/old-dc-ca.pem standalone/secrets/old-dc-password    # rootless podman: podman unshare chown …
   sudo chmod 0400 standalone/secrets/old-dc-ca.pem standalone/secrets/old-dc-password
   ```

2. In `standalone.yml`, service `aldap`: add `- old-dc-ca.pem` and `- old-dc-password` to
   `secrets:`; in the list `secrets:` at the end add
   `old-dc-ca.pem: { file: ./standalone/secrets/old-dc-ca.pem }` and
   `old-dc-password: { file: ./standalone/secrets/old-dc-password }`.
3. Add `[migration]` (above) to `standalone/aldap/aldap.toml` and start the core with it:

   ```sh
   docker compose -f standalone.yml up -d --wait aldap
   ```

4. Check, confirm and import inside the container:

   ```sh
   docker compose -f standalone.yml exec aldap aldapctl dir import --source
   docker compose -f standalone.yml exec aldap aldapctl dir import --source --apply
   docker compose -f standalone.yml exec aldap aldapctl dir apply --source --yes
   ```

5. Take a backup right after the import («Backup and restore» below).

Once `capture_until` has passed, remove `[migration]`, the two secrets from `standalone.yml` and
their files, and start the core again: the password of the read account is not needed any more.

### Passwords at sign-in

SPEC §26.3. Until `capture_until` a moved user without an Insigno password signs in with the password
of the server: in the bind of an application (profiles without 2FA) and on the user page.

- Insigno finds the user on the server by the identifier it kept and binds there as that user, once.
  A password the server accepts becomes the Insigno password: an argon2id hash, the same as a password
  set here. The next sign-in does not ask the server. The event `password_captured` names the
  account and `via` (`ldap` or `web`).
- A password the server refuses is a failed sign-in and keeps nothing. The limits, the account
  and address locks, lockdown and the access state apply before the server is asked; a disabled,
  expired or blocked account is refused without asking it.
- A password that breaks `[vault.policy]` or is in the list of breached passwords is kept marked
  as one to change. Applications keep working with it. On the user page the sign-in opens only the
  step that sets a new password, with the reason; the new password follows the policy and the
  history.
- Profiles with 2FA (`second_factor = "totp"`) do not keep passwords: an account there needs an
  Insigno password and 2FA first.
- After `capture_until`, or while the server does not answer, an account without an Insigno password
  does not sign in; it gets a password with a link (`aldapctl user link`).
- Until that day passwords of the old directory are typed on the user page. Keep the page in the
  internal network or behind the VPN of the organisation until then: a page that faces the internet
  must have no way for a password of the directory (docs/vault.md, «User page»).
- A user who already has an Insigno password, or an entry created here, is never checked on the
  server. The password of the server exists only in memory for the check.

## Import page

SPEC §26.1, §26.2, §25.8. The admin panel page «Import» does what `aldapctl dir import` does, for a file
or for the server of `[migration]`. Only the role `admin` has the page; it shows the server (address,
kind, base DN, filters, where units go, until when passwords are kept) and never the password of the
reader.

1. «Check the file» takes an LDIF (`.ldif`, `.ldi`) or CSV (`.csv`) file of up to 10 MB, with the
   units of the file or all entries in one unit, and with or without updating the entries that
   are already here. «Check the server» reads the server of `[migration]`. Nothing changes.
2. The report shows the numbers of units, users and groups to create, update, leave as they are
   and skip, who gets or loses a role of the admin panel, the accounts already here with a login of the
   file, every skipped entry with its reason, the fields that are not moved, the members that
   are not added, the password hashes and the accounts whose hashes are not moved, the entries to
   update with their fields, the entries to create, and for both the new members of a group and the
   state of a user. Each list shows 500 entries, a group 100 new members, and the number of the
   others.
3. «Import» imports exactly that check, within 15 minutes of it, with the 2FA code when the last
   one is older than five minutes. When the directory changed meanwhile so that the report differs,
   nothing changes and the page shows the new report to look through. A check that changes nothing
   has no «Import».

The file stays in the core, in memory, with the check of the session that made it: the report has
its own address, and Back or a refresh does not send the file again. A new check of the session
replaces the earlier one; the check is forgotten after the import, after 15 minutes, at sign-out
and at a restart of the core. The core keeps the checks of four sessions at once: a fifth is
asked to try again in a few minutes. The import emits `admin_action` (`dir_import`) and
`dir_import` (docs/events.md).

### Passwords of moved users

SPEC §26.3. The Import page counts the users moved from another directory: all of them, those
with an Insigno password, those without one (with a link to the list of users with the filter
«Moved, no password») and those that must change the password. With a server in `[migration]` it
also shows the last day passwords are kept at sign-in: until then a moved user without an Insigno
password signs in with the password of the server, which then becomes the Insigno password.

- `admin` changes the last day on the page; it is kept in the store and takes precedence over
  `migration.capture_until`. «Return to the configuration file» removes it. A past day ends the
  keeping at once. Both are sensitive actions and emit `admin_action` (`dir_capture_set`,
  `dir_capture_reset`).
- A day later than the one in force is a critical change (SPEC §42.8): the page puts
  `migration.capture_until` in the draft, and `aldapctl request approve` on the server applies it.
- The other roles see the day without the form. Without a server the page shows only the numbers.
- The card of a moved user says where its password came from (kept at sign-in or moved with the
  import), marks one that breaks the rules «Must be changed», and for a user without one, until
  when signing in with the password of the server keeps it.

## Changes and history

- A change sends only the fields it changes; an empty value clears an optional field. With
  `version` the change is refused (`409 changed`) when the entry was changed in between.
- Every change that changes something writes to the history of the entry (who, when, which
  fields; never values) and sends the event `dir_changed`: a rename, a move, enabling or disabling
  and a change of the other fields are separate records. A change that changes nothing writes
  nothing.
- `by` is the name of the API token, `ipc` for the IPC socket, or `aldap` for the default tree.
- The history is kept with the entry; the last 100 records are shown.
- The values before and after a change of a user are kept apart, in the bucket `dir_values` of
  `directory.db` (format 4, with their chain in `dir_values_chain`), for `privacy.change_values_days` days: the fields and the custom fields,
  the login, the unit, the state, the mark for deletion, the group the user was added to or taken
  out of. They are written in the transaction of the change. An SSH key is its fingerprint; a
  password, 2FA, a password of an application or of the admin panel is only named. A new user has no
  such records of its fields: the card shows them; renaming a group or a unit is no change of its
  members. Only the role `admin` reads them («Changes of data» on the card, `aldapctl dir user
  changes`). They go with the term, and at once when the user is anonymised or removed.

## API

The routes are in docs/api.md and docs/openapi.yaml. Scopes: `dir:read` reads, `dir:write` changes
(it does not include reading: a change answers only `id`, `dn` and `version`), `admin` does both. Every call to `/v1/dir`, reads included, is
written to the audit log (`api_call`; a refused one is `api_denied`). The date of birth and whatever
concerns the roles of the admin panel change with the scope `admin` only. Outside `standalone` every route answers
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
aldapctl dir user set jdoe --attr sshPublicKey="ssh-ed25519 AAAA… jdoe@example.org" --attr loginShell=/bin/zsh
aldapctl dir field add room --attr kind=user --attr type=string --attr label_en=Room --attr label_uk=Кімната
aldapctl dir user set jdoe --attr room=B-17
aldapctl dir field delete room
aldapctl dir user delete jdoe
aldapctl dir user list --deleted
aldapctl dir user restore jdoe
aldapctl dir user disable jdoe asmith bking
aldapctl dir group delete staff
aldapctl dir group restore staff
```

The full list of commands is in docs/aldapctl.md.

## Running in containers

`deploy/compose/standalone.yml` runs the core in `standalone`, the admin panel and the user
page; the first start and the first steps in the admin panel are in docs/web.md, «Running in containers»,
«Standalone». The configuration of the core is `deploy/compose/standalone/aldap/aldap.toml`: the
root of the directory, one profile for an application and the API for the web containers.

## Connecting an application

Each application gets its own profile: its own port, service account, attributes and virtual tree.
The example has one, `app` (`deploy/compose/standalone/aldap/aldap.toml`). The application needs:

| Setting | Value in the example |
|---|---|
| server | `ldaps://<host>:1636` (host port `ALDAP_LDAPS_PORT`; the profile listens on 636 in the container) |
| CA certificate | the built-in CA of Insigno, copied out of the core (below) |
| service account | `cn=app,ou=services,dc=aldap`, the password from `standalone/secrets/app_bind` |
| users | base `ou=users,ou=app,dc=aldap`, filter `(objectClass=inetOrgPerson)`, login attribute `uid` (or `mail`) |
| groups | base `ou=groups,ou=app,dc=aldap`, `groupOfNames` with `member`; the user carries `memberOf` |

```sh
cd deploy/compose
docker compose -f standalone.yml cp aldap:/var/lib/aldap/ca/ca.crt ./aldap-ca.crt
LDAPTLS_CACERT=./aldap-ca.crt ldapsearch -LLL -H ldaps://127.0.0.1:1636 -x \
  -D cn=app,ou=services,dc=aldap -y <(sudo cat standalone/secrets/app_bind) \
  -b ou=users,ou=app,dc=aldap '(uid=*)' uid cn mail memberOf
```

- The application sees only what `attrs.allow` of its profile lets through, only the users of its
  `bases` and `filter`, and never the DNs of the directory.
- A user signs in after setting a password by a link (the card of the user in the admin panel).
- The certificate names the host by `tls.san` (`aldap`, `localhost` and `127.0.0.1` in the
  example): add the name the application uses.
- Another application: another `[profile.<name>]` with its own `listen` port, `client_bind` and
  `virtual_base`, the port published in `standalone.yml` (`ports:` of `aldap`) and its own secret file
  (`secrets:` of `aldap` and the list `secrets:` at the end).

## Connecting a Linux server

A Linux server reads users, groups and SSH keys from its own profile through SSSD; the users sign
in over SSH with a key or a password. `make integration-linux` checks this setup with the SSSD and
OpenSSH packages of Ubuntu 24.04 LTS (`deploy/linux-client`, `cmd/aldap/linux_test.go`).

### In Insigno

1. Create the group of the people allowed on the servers, `linux-users` in `groups` (the admin panel,
   «Groups», or `aldapctl dir group add linux-users --parent groups --member alice`). Nested groups
   count (`member_of = "nested"` in the example).
2. Add the profile to `standalone/aldap/aldap.toml`. Its groups take the `gidNumber` of the groups
   of the own directory they name, so no number is typed:

   ```toml
   [profile.linux]
   # The servers are those of the organization; the code of the country otherwise.
   data_location = "own"
   listen       = [":637"]
   transport    = "ldaps"
   virtual_base = "ou=linux,dc=aldap"
   bases        = ["ou=people,dc=example,dc=org"]
   # Only the members of this group of the own directory, nested groups included.
   filter       = "(&(objectClass=inetOrgPerson)(memberOf=cn=linux-users,ou=groups,dc=example,dc=org))"

   [profile.linux.client_bind]
   dn            = "cn=linux,ou=services,dc=aldap"
   password_file = "/run/secrets/linux_bind"

   [profile.linux.user_bind]
   require_membership = true

   [profile.linux.attrs]
   allow = ["uid", "cn", "gecos", "uidNumber", "gidNumber", "homeDirectory", "loginShell", "sshPublicKey", "objectClass", "memberUid"]

   # The primary group of the users: it takes the gidNumber of the group "users"
   # of the own directory (directory.posix.primary_group).
   [profile.linux.groups.aldap-users]
   description       = "Users of the Linux servers"
   objectclass       = "posixGroup"
   members.ad_groups = ["cn=users,ou=groups,dc=example,dc=org"]

   # The people allowed on the servers, as a group with the gidNumber of
   # linux-users of the own directory.
   [profile.linux.groups.linux-users]
   description       = "People allowed on the Linux servers"
   objectclass       = "posixGroup"
   members.ad_groups = ["cn=linux-users,ou=groups,dc=example,dc=org"]
   ```

3. Create the password of the profile and publish its port. In `standalone.yml`, service `aldap`:
   add `- "${ALDAP_LINUX_PORT:-1637}:637"` to `ports:` and `- linux_bind` to `secrets:`; in the list
   `secrets:` at the end add `linux_bind: { file: ./standalone/secrets/linux_bind }`.

   ```sh
   ( umask 077; openssl rand -hex 24 | tr -d '\n' > standalone/secrets/linux_bind )
   sudo chown 65532:65532 standalone/secrets/linux_bind      # rootless podman: podman unshare chown 65532:65532 standalone/secrets/linux_bind
   sudo chmod 0400 standalone/secrets/linux_bind
   docker compose -f standalone.yml up -d --wait aldap
   ```

What the profile does:

- Only the people of `linux-users` exist on the server, and only they can sign in
  (`require_membership`). Someone removed from the group is unknown to the server.
- The server gets the Linux fields and the keys, nothing more: no mail, phones or other fields.
- Each virtual group takes the `gidNumber` of its group of the own directory: `aldap-users` gives
  the primary group (`users`, the `gidNumber` of every user) a name on the server, `linux-users`
  lists the people of the servers in `memberUid`. Another group the server needs is another
  virtual group with one group of the own directory in `members.ad_groups`.
- `uidNumber` starts at `directory.posix.uid_min` (10000). Local accounts of a server get numbers
  from 1000 (`UID_MIN` in `/etc/login.defs`): keep the two ranges apart. Only an administrator
  gives a person a number below `uid_min`.

### On the server (Debian, Ubuntu)

```sh
sudo apt-get install sssd-ldap libnss-sss libpam-sss
sudo install -m 0644 aldap-ca.crt /etc/sssd/aldap-ca.crt          # the CA of Insigno (above)
```

`/etc/sssd/sssd.conf`, a file of `root` with mode `0600` (sssd.conf(5) requires it), with
the address of Insigno in `ldap_uri` (the name must be in `tls.san`) and the password from
`standalone/secrets/linux_bind`:

```ini
[sssd]
services = nss, pam, ssh
domains = aldap

[domain/aldap]
id_provider = ldap
auth_provider = ldap
access_provider = ldap
ldap_uri = ldaps://aldap.example.org:1637
ldap_tls_cacert = /etc/sssd/aldap-ca.crt
ldap_tls_reqcert = demand
ldap_schema = rfc2307
ldap_search_base = ou=linux,dc=aldap
ldap_default_bind_dn = cn=linux,ou=services,dc=aldap
ldap_default_authtok = THE-PASSWORD-OF-THE-PROFILE
ldap_access_filter = (objectClass=posixAccount)
```

`/etc/ssh/sshd_config.d/aldap.conf` (read when `/etc/ssh/sshd_config` has `Include
/etc/ssh/sshd_config.d/*.conf`, as on Ubuntu):

```
# SSH keys of the users come from Insigno through SSSD (sss_ssh_authorizedkeys(1)).
AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys
AuthorizedKeysCommandUser nobody
```

In `/etc/pam.d/sshd`, right after the line `@include common-account`:

```
account    [success=1 default=ignore]  pam_localuser.so
account    required                    pam_sss.so
```

The line of `pam_sss` in `common-account` ignores a user that SSSD does not know, so that local
accounts work. A person disabled or removed in Insigno becomes such a user, while the key can still
come from the cache of SSSD: without these two lines sshd accepts that key. With them every user
who is not in `/etc/passwd` needs the approval of SSSD; local accounts skip it.

```sh
sudo pam-auth-update --enable mkhomedir      # the home directory is created at the first sign-in
sudo systemctl restart sssd ssh
getent passwd alice                          # alice:*:10000:10000:Alice Example:/home/alice:/bin/bash
id alice                                     # groups: aldap-users, linux-users
sss_ssh_authorizedkeys alice                 # the keys of alice
```

Behaviour:

- A person disabled, past the end of access, blocked in Insigno, marked for deletion or removed from
  `linux-users` cannot sign in from the next attempt, with a password or a key: SSSD asks Insigno at
  every sign-in.
- A password is checked by Insigno at every sign-in; the server keeps none (`cache_credentials` is
  off by default).
- When the server cannot reach Insigno, nobody signs in with a password, and SSSD decides on a key by
  the last answer of Insigno (sssd-ldap(5), `ldap_access_filter`): someone disabled while the server
  is cut off keeps access by key until the server reaches Insigno again. Local accounts are not
  affected: keep one for administration.
- All sign-ins of a server reach Insigno from its address: the limits by address
  (`ratelimit.ip`, 20 failed sign-ins in 5 minutes) count the wrong passwords of all its users
  together. A profile may set its own values (`[profile.linux.ratelimit.ip]`); the limit by account
  stays.

## Backup and restore

The store is the only copy of the own directory: Insigno does not replicate it, and nothing rebuilds
`directory.db`. Back it up regularly, keep the copies away from the host of the core, keep the two
key halves apart from the copies and from each other, and try a restore on another instance before
the directory is used.

`aldapctl store backup` copies `directory.db` together with `vault.db` and `replica.db`; the copies
of all files are taken at one moment, while Insigno keeps working. In `standalone` a backup without
`directory.db` is refused. The copy stays encrypted: without both halves of the key in force when
it was taken it does not open. `TestStage29_RestoreUnderLoad` takes a backup while users are
created, added to a group and given passwords and an application searches, and starts a new
instance from it: the directory, the groups, the custom fields and the Insigno passwords are in place.

In containers (`deploy/compose/standalone.yml`), from the folder of the example:

```sh
docker compose -f standalone.yml exec aldap aldapctl store backup --out /var/lib/aldap/backup.tar --force
docker compose -f standalone.yml cp aldap:/var/lib/aldap/backup.tar ./backup-$(date -u +%Y%m%d).tar
```

The example also writes a copy every day into the volume `aldap-backups` and keeps the last 14
(docs/vault.md «Scheduled copies»). To take one out, or to restore from it:

```sh
docker compose -f standalone.yml exec aldap aldapctl store status
docker compose -f standalone.yml cp aldap:/var/backups/aldap/aldap-store-20270101T030500Z.tar ./backup-20270101.tar
```

The built-in CA (`/var/lib/aldap/ca`) is not in the backup. A new instance creates a new CA, and
every application and Linux server must then trust its certificate. To keep the CA, copy it out
once and keep it as safe as the key halves: `ca.key` signs the certificates the applications trust.

```sh
docker compose -f standalone.yml cp aldap:/var/lib/aldap/ca ./ca-copy
```

Two files of the volume `aldap-seals` matter for a restore:

- `aldap-ended-access.list` **stays, and on a new host is copied there before the first start.** By it
  the people deleted, disabled or blocked after the backup do not get their access back
  (docs/privacy.md «Deleted and blocked people after a restore»).
- `aldap-privacy-log.seals` is moved away: the check of the log of actions with personal data would
  speak of missing records (docs/privacy.md «Seals and the check»).

```sh
docker compose -f standalone.yml cp aldap:/var/lib/aldap-seals ./seals-copy   # regularly, kept outside the server
```

Restore, on the same host or a new one: the folder of the example with its configuration and
secrets, the key halves in force when the backup was taken in `standalone/secrets/store_half1` and
`store_half2`.

```sh
docker compose -f standalone.yml down                      # if it runs; the volume stays
mkdir -m 0700 restore && tar -xf backup-20270101.tar -C restore
sudo chown -R 65532:65532 restore ca-copy seals-copy && sudo chmod 0600 restore/*.db
docker compose -f standalone.yml create aldap              # the container and its volume, not started
docker compose -f standalone.yml cp -a restore/. aldap:/var/lib/aldap/store/
docker compose -f standalone.yml cp -a ca-copy/. aldap:/var/lib/aldap/ca/    # only with a copy of the CA
docker compose -f standalone.yml cp -a seals-copy/aldap-ended-access.list aldap:/var/lib/aldap-seals/   # only on a new host
docker compose -f standalone.yml up -d --wait
docker compose -f standalone.yml exec aldap aldapctl dir user list
docker compose -f standalone.yml exec aldap aldapctl user list
```

- `docker compose cp` writes the files out with the owner of the command; `chown` gives them back
  to user `65532`, and `cp -a` keeps that owner and the mode inside the volume. The files of the
  backup replace those of the volume.
- The last two commands show the users and their access, Insigno passwords and 2FA as they were at
  the moment of the backup, without the access of those deleted, disabled or blocked since then.
- Without the copy of the CA, copy the new CA certificate to the web containers, the applications
  and the Linux servers, as at the first start (docs/web.md «Standalone»).
- The directory comes back whole, with the history of every entry, the Insigno passwords, 2FA and the
  blocks of the moment of the backup; changes made after it are lost, except the deletions, the
  disabled accounts and the blocks of the list. docs/privacy.md says what to repeat by hand.

Without containers: stop aldap, extract the three files into `store.dir` (owner the aldap user,
mode `0600`), start aldap with the halves of the backup.

## Load

`make integration-load` (`TestLoad_TenThousand`; weekly in CI and on pull requests that change the
copies of the profiles) fills the own directory with 10,000 users in ten units and 1,000 groups of
10 to 40 users; every tenth group also holds two other groups. One profile in `cache.mode =
replica` has 21 virtual groups: one of all users and 20 with the members of one group of the
directory each. The memory limits are those of `deploy/compose/standalone.yml`: `GOMEMLIMIT` for
the Go runtime, `mem_limit` for the whole process.

Measured on 4 CPUs, Insigno and the test client in one process:

| What | Result |
|---|---|
| Fill in one transaction | 1.4 s |
| One change (a new user), the copies of the profiles included | p50 0.72 s, p95 0.93 s |
| Insigno password set with a link code | 0.15 s per account |
| Restart until the copy of the profile is in force | 0.9 s |
| Search by `uid`, 2,000 on one connection | p50 4.8 ms, p95 8.4 ms, at most 31 ms |
| All 10,020 users with `memberOf`, pages of 500 | 0.18 s |
| Users of one virtual group by `memberOf` | p50 7 ms, p95 25 ms |
| The group of all users with its 10,020 members | 13 ms |
| Bind with an Insigno password, a new connection each | p50 129 ms, p95 160 ms |
| Binds 8 at once | 12 per second, p50 0.61 s, p95 1.05 s |
| Peak resident memory | 846 MiB (`mem_limit` 1 GiB, `GOMEMLIMIT` 768 MiB) |

What follows from it:

- Every change rebuilds the copies of the profiles before it returns, and changes run one after
  another: at 10,000 users a change takes under a second. Move many entries with an import (one
  transaction), not with one change each.
- A bind with an Insigno password computes one hash of `vault.hash` (64 MiB, at most 4 at once): the
  processor, not the directory, bounds the rate of binds. Binds above `vault.hash.max_parallel`
  wait up to 5 s and are then answered busy.
- `GOMEMLIMIT` keeps the garbage of the hash computations under the limit of the container: without
  it the peak was 1,183 MiB, above `mem_limit`, and the container would be stopped. Keep
  `GOMEMLIMIT` below `mem_limit` when changing either (`TestComposeExample_Standalone_MemoryLimit`).
- `profile.<name>.limits.max_result_size` (5,000 by default) also bounds paged searches: an
  application that lists every user of a larger directory needs it raised.
- `memberOf` of a profile lists its virtual groups only; a group of the own directory reaches a
  profile as a virtual group with `members.ad_groups`.
