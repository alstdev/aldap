# aldapctl — CLI

`aldapctl` controls a running `aldap` through the management API only (SPEC §7, §8). It never reads
the daemon's configuration file, state or secrets on disk; the only thing it knows about the daemon
is the platform default of `[server].ipc_socket` (`config.DefaultIPCSocket`).

## Connection

| Transport | Flags | Authentication |
|---|---|---|
| IPC (default) | `--socket PATH` (default `/run/aldap/aldap.sock`; Windows `\\.\pipe\aldap`) | none: the socket is `0600` (pipe ACL SYSTEM + Administrators), the API grants scope `admin` |
| TCP | `--url https://host:8636 --token-file FILE` | `Authorization: Bearer` from the file |

- `--url` takes `https://`; plain `http://` only for a loopback host (the API itself serves plain HTTP on
  loopback only). Paths, queries and `user:pass@` in the URL are refused.
- The token is read from `--token-file` (one line, trimmed; ≤ 4 KiB; a file more permissive than
  `0640` is warned about, as for the daemon's `*_file` secrets). There is no flag or environment variable that takes the token itself, so it never
  appears in `ps`, shell history or error messages. Redirects are not followed (the token stays with
  the host named in `--url`).
- `--ca-file` adds the CA of the API certificate (e.g. the built-in CA, `[api].tls.builtin`);
  `--client-cert`/`--client-key` for `[api].client_auth`. TLS ≥ 1.2, verification is always on.
- `--timeout` bounds every API call (default 30 s); `events --follow` has no timeout and reconnects
  with `Last-Event-ID` (backoff 1 s … 30 s).
- `--socket` together with `--url`, or TCP-only flags without `--url`, are usage errors.

## CLI

`aldapctl help` lists every command and flag; `aldapctl` without a command prints the same help;
`aldapctl <command> --help` shows one. Flags may come
before or after the command (`--` ends the flags). A flag that does not belong to the command is a
usage error.

| Command | API |
|---|---|
| `status`, `upstreams`, `profiles`, `locks` (`--json`) | `GET /v1/status`, `/v1/upstreams`, `/v1/profiles`, `/v1/locks` |
| `upstreams check [upstream]` * | `POST /v1/upstreams/{name}/check` for the upstream or for every upstream: the servers are checked at once with the service account, also after the directory refused it (SPEC §32.4) |
| `approval list [--json]` | `GET /v1/approvals`: the requests of people to confirm their own sign-ins that wait |
| `approval cancel <id>` * | `POST /v1/approvals/{id}/cancel`: refuses the sign-in. There is no command that approves one: only the person does (SPEC §36.3) |
| `unlock <ip\|account> [--account] [--profile NAME \| --scope all\|directory]` * | `DELETE /v1/locks/{target}/{key}` (`?scope=app&profile=NAME`, `?scope=all`, `?scope=directory`) |
| `lock <ip\|account> --for 1h [--reason TEXT] [--account]` * | `POST /v1/locks` |
| `lockdown on\|off` * | `POST /v1/lockdown` |
| `events [--follow] [--types a,b] [--after SEQ] [--limit N] [--json]` | `GET /v1/events?after=SEQ`, then `/v1/events/stream` |
| `events [--account NAME] [--address IP\|CIDR] [--app NAME] [--result ok\|fail\|blocked\|lock\|unlock] [--since TIME] [--until TIME] [--types a,b] [--limit N] [--json]` | `GET /v1/events` with the same parameters: a selection of sign-ins from the history in the store (`docs/vault.md`, «Sign-in history»); without a kept history the selection covers the buffer, and a note on stderr says so. `TIME` is RFC 3339 or a duration back from now (`30m`, `24h`, `7d`); a number in `--since` is a usage error that names `--after`. A selection goes with neither `--after` nor `--follow`. In `events`, `--account` takes a name; in `lock` and `unlock` it marks the key as an account |
| `indicators [--format table\|json\|stix-lite\|plain] [--min-score N]` | `GET /v1/indicators` |
| `reload` * | `POST /v1/reload` |
| `config get [--out FILE [--force]]` | `GET /v1/config` (secrets `***`) |
| `config set <file>` * | `PUT /v1/config` (validate, backup, atomic write, reload) |
| `config validate <file>` | `PUT /v1/config?dry_run=true` |
| `profile show <profile> [--json]` | `GET /v1/profiles/{name}`: the name for people, every key with where its value comes from (`file`, `environment`, `default`, `console`; secrets `***`), who the application includes, the rules of the fields it sees, its technical login and the number of people in its copy; `used 2FA codes` when the application signs in again with a used code (docs/vault.md, «2FA for applications») |
| `profile users <profile> [--search TEXT] [--page N] [--json]` | `GET /v1/profiles/{name}/users`: a page of 50 people of the copy with the access, the block, `WITHOUT 2FA` for a person an application with a 2FA code refuses for that, how each is included and the fields of `[web.admin] user_fields`; `409 not_replica` without a copy |
| `app logins [--json]` | `GET /v1/apps/logins`: the technical logins of the applications with the DN, where it is set, the last login and the refusals of the last day, in total and per address, recorded since the start of the service; the password is never shown |
| `app transition <profile> <day>\|reset` | `PUT`/`DELETE /v1/profiles/{name}/transition`: ends the transition period of an application with Insigno passwords at the end of the day (local time), in place of `transition_until`; `reset` returns to it. Asks for confirmation; `403 not_allowed` while the file gives `transition_until`, and for a day later than the end in force, unless `profile.<name>.console = "edit"` (SPEC §32.11) |
| `app add <name> --title TEXT --listen ADDR --base DN --attrs a,b --bind-dn DN [--group DN] [--filter F] [--second-factor on\|off] [--data-location PLACE] [--transfer-basis TEXT]` * | `POST /v1/profiles`: creates an application of the admin panel (SPEC §32.11); prints its technical login and password once. `--data-location` is where the application keeps the data of people: `own` for the servers of the organization or the code of a country (`DE`); `--transfer-basis` is the ground of the transfer to a country that needs one. Where the personal data section works an application without a place is not created |
| `app set <name> [--title TEXT] [--listen ADDR] [--base DN] [--group DN] [--filter F] [--attrs a,b] [--second-factor on\|off] [--bind-dn DN] [--data-location PLACE] [--transfer-basis TEXT]` * | `PATCH /v1/profiles/{name}`: changes only the values given of an application of the admin panel; an empty `--group` or `--filter` removes it |
| `app set <name> [--title TEXT] [--group DN] [--second-factor on\|off] [--password-mode MODE] [--app-password-mode MODE] [--app-password-max-age DURATION] [--inactive-after DURATION\|off] [--inactive-warning DURATION\|off] [--inactive-restore self\|admin] [--data-location PLACE] [--transfer-basis TEXT] [--reset]` * | `PATCH /v1/profiles/{name}`: the values of the admin panel over an application of the file with `profile.<name>.console = "edit"`; the passwords only with `auth = "local"`; the lock for inactivity (SPEC §34) only with `mode = "proxy"` in `server.mode` `vault` or `standalone`, as the keys `inactive_after`, `inactive_warning` and `inactive_restore` of the file: a duration, `off`, or an empty value for the general value of `[vault.policy]`; `--data-location` and `--transfer-basis` say where the application keeps the data of people; `--reset` returns every value to the file first, then applies the values given |
| `app password <name>` * | `POST /v1/profiles/{name}/password`: a new technical password of an application of the admin panel, printed once; the old one stops at once |
| `app delete <name>` * | `DELETE /v1/profiles/{name}`: an application of the admin panel with its technical password |
| `app export <name> [--out FILE [--force]]` | `GET /v1/profiles/{name}/toml`: the table `[profile.<name>]` to move into the configuration file, without the password |
| `test <profile> --filter F [--base DN] [--scope base\|one\|sub] [--attrs a,b] [--size-limit N]` | `POST /v1/profiles/{name}/test` |
| `sync <profile>` * | `POST /v1/profiles/{name}/sync` |
| `sync review <profile> [--json]` | `GET /v1/sync/{profile}/held` |
| `sync approve <profile>` *, `sync reject <profile>` * | shows the held snapshot, asks, then `POST /v1/sync/{profile}/held` with its `id` |
| `baseline learn <profile> [--for 24h]` * | `POST /v1/baseline/{profile}/learn` |
| `record start\|stop <profile>` * | `POST /v1/profiles/{name}/record` (`409 no_record_file` without `record.file`; docs/record.md) |
| `replay <file> --profile P [--json]` | `POST /v1/profiles/{name}/test` per recorded search |
| `blocks [--json]` | `GET /v1/blocks` |
| `user block <account> --reason TEXT [--for 24h]` * | `POST /v1/blocks` |
| `user restore-access <account> [<profile>]` * | `POST /v1/users/{account}/restore-access`: gives back an account locked for inactivity or, with a profile, its access to that application (SPEC §34.4); the time of inactivity counts again from now; `404` when it is not locked for inactivity, `403` for an account with a role in the admin panel and the role `operator` |
| `user unblock <account\|key>` * | `DELETE /v1/blocks/{account}`: the account is named by the name or the DN it has now, or the block by its key (`blocks`); `409 by_key` lists the keys when only a block shows the name |
| `user held [--json]` | `GET /v1/held-names`: accounts with a name that belonged to another entry of the directory, with the key of each and what is kept of the earlier account (SPEC §50.3); scope `admin` |
| `user admit <account\|key>... --as same\|other [--former KEY]` * | shows the accounts, asks, then `POST /v1/held-names`: `same` — the same person: a block and a lock for inactivity of the earlier account apply to the new one, an Insigno password and 2FA do not pass, and the person starts with a link; `other` — another person: nothing passes. Without `--former` the decision is about every earlier account; `404 not_held` when nobody named waits any more |
| `user list [--json]` | `GET /v1/users` |
| `user show <account> [--json]` | `GET /v1/users/{account}` |
| `user link <account>` * | `POST /v1/users/{account}/link`; prints the code once, and the link as a full address when the daemon knows the address of the user page (`[web.portal] base_url`) |
| `user link-revoke <account>` * | `DELETE /v1/users/{account}/link`: the link code stops working |
| `user totp-link <account>` * | `POST /v1/users/{account}/totp-link`; prints the code of a link for connecting 2FA once, and the link as a full address (`[web.portal] base_url`); for an account that signs in with the password of the directory and a 2FA code, in `proxy` too |
| `user totp-link-revoke <account>` * | `DELETE /v1/users/{account}/totp-link`: the code stops working |
| `user password-remove <account>` * | `DELETE /v1/users/{account}/password`: removes the Insigno password while `web.portal.password` is `directory` (docs/vault.md); the person signs in to the user page with the password of the directory and a 2FA code again. `403` for an account with a role in the admin panel |
| `user totp-reset <account>` * | `DELETE /v1/users/{account}/totp`; `403` for an account with a role in the admin panel: only an administrator with the role `admin` resets it in the admin panel |
| `user app-passwords <account> [--json]` | `GET /v1/users/{account}/app-passwords`: the passwords of applications of the account (SPEC §31.5) with the profile, the name of the application, how each was set (`generated`, `own`), when, the last sign-in with it (`-` before the first) and `UNUSED` (the application no longer takes a password of its own; the record stays until it is revoked); never a password or a hash |
| `user require-change <account> main\|console\|app [<profile>]` * | `POST /v1/users/{account}/require-change`: asks for a new password before its next use (SPEC §31.9); applications, the user page and the admin panel accept the current password only to change it. `app` needs the profile of the application, and a profile with `main` or `console` is a usage error; `404` when the account has no such password |
| `user app-password-revoke <account> <profile>\|--all` * | `DELETE /v1/users/{account}/app-passwords/{profile}`, with `--all` `DELETE /v1/users/{account}/app-passwords` (prints how many were revoked); sign-in with a revoked password stops at once. Exactly one of the profile and `--all` is required: neither or both is a usage error, so a forgotten profile never revokes every password; `404` when the account has no password for the profile |
| `admins [--json]` | `GET /v1/admins`: the administrators of the admin panel from the directory with role, access, block, when the admin panel password was set (`vault`, `standalone`), the authenticator app and how it was connected (`link`, `self`), and the valid admin panel link |
| `admins lost [--json]` | `GET /v1/admins/lost`: the accounts that lost their role and keep data here, with the role, the state in the directory, since when and when their data are deleted |
| `admins confirm-loss <account\|key>...` * | `POST /v1/admins/lost`: the accounts that `admins lost` shows as waiting for a confirmation lost their role: their admin panel password and link are deleted |
| `admin link <account>` * | `POST /v1/admins/{account}/link`, IPC socket only: the code to sign in to the admin panel the first time, printed once with how to use it |
| `admin link-revoke <account>` * | `DELETE /v1/admins/{account}/link`, IPC socket only: the code stops working |
| `store status [--json]` | `GET /v1/store` |
| `store unlock` * | `POST /v1/store/unlock` (one Keyholder release) |
| `store backup --out FILE [--force]` | `GET /v1/store/backup`; in `standalone` the archive must hold `directory.db` |
| `store backup-now` * | `POST /v1/store/backup`: a copy into `[store.backup] dir` on the server at once, `keep` applies; prints the name of the copy |
| `store init --dir DIR [--config FILE]` * | offline: creates the store and the two key half files |
| `store rekey --dir DIR [--config FILE]` * | offline, aldap stopped: new key half files |
| `store keyholder-slot --dir DIR [--config FILE]` | offline: slot key file and Keyholder settings |
| `dir ou list [--json]`, `dir ou show <unit> [--json]` | `GET /v1/dir/ous`, `GET /v1/dir/ous/{id}` |
| `dir ou add <name> --parent UNIT` *, `dir ou set <unit> --attr ou=NAME` *, `dir ou move <unit> --parent UNIT` * | `POST /v1/dir/ous`, `PATCH /v1/dir/ous/{id}` |
| `dir ou delete <unit>` * | `DELETE /v1/dir/ous/{id}?version=` (an empty unit only) |
| `dir user list [--search TEXT] [--parent UNIT] [--deleted] [--json]`, `dir user show <user> [--json]` | `GET /v1/dir/users` (`--deleted`: `?deleted=true`), `GET /v1/dir/users/{id}`; `show` finds marked users too |
| `dir user changes <user> [--limit N] [--before ID] [--json]` | `GET /v1/dir/users/{id}/changes`, scope `admin`: the data of the user before and after its changes, the newest first, with when and who; a password or 2FA shows `(secret)`; the view is recorded in the log of actions with personal data |
| `dir user add <uid> --parent UNIT --attr sn=SURNAME [--attr NAME=VALUE …]` * | `POST /v1/dir/users` (no password) |
| `dir user set <user> --attr NAME=VALUE …` *, `dir user move <user> --parent UNIT` * | `PATCH /v1/dir/users/{id}` |
| `dir user delete <user>` * | `DELETE /v1/dir/users/{id}?version=`: marks the user for deletion |
| `dir user delete <user> <user>…` *, `dir user disable <user>…` * | `POST /v1/dir/users/bulk`; above `privacy.mass_guard` users it prints the list and asks once more on a terminal, also with `--yes`, and sends the confirmation |
| `dir user restore <user>` * | `POST /v1/dir/users/{id}/restore` (a marked user) |
| `dir group list [--search TEXT] [--parent UNIT] [--deleted] [--json]`, `dir group show <group> [--json]` | `GET /v1/dir/groups` (`--deleted`: `?deleted=true`), `GET /v1/dir/groups/{id}`; `show` finds marked groups too |
| `dir group add <cn> --parent UNIT [--attr description=TEXT] [--member M …]` * | `POST /v1/dir/groups` |
| `dir group set <group> [--attr NAME=VALUE …] [--member M …] [--remove-member M …]` *, `dir group move <group> --parent UNIT` * | `PATCH /v1/dir/groups/{id}` |
| `dir group delete <group>` *, `dir group restore <group>` * | `DELETE /v1/dir/groups/{id}?version=`, `POST /v1/dir/groups/{id}/restore` |
| `dir field list [--json]`, `dir field show <name> [--json]` | `GET /v1/dir/fields`, `GET /v1/dir/fields/{name}` |
| `dir field add <name> --attr kind=user\|group --attr type=TYPE --attr label_en=TEXT --attr label_uk=TEXT [--attr NAME=VALUE …]` * | `POST /v1/dir/fields` |
| `dir field set <name> --attr NAME=VALUE …` * | `PATCH /v1/dir/fields/{name}`; a new type of a field with values asks once more with the number of entries and sends it as `confirm` |
| `dir field delete <name>` * | `DELETE /v1/dir/fields/{name}`; a field with values asks once more with the number of entries and is marked deleted |
| `dir field restore <name>` * | `POST /v1/dir/fields/{name}/restore` |
| `dir field adopt dateOfBirth [--config FILE] [--json]` * | offline, aldap stopped: moves the values of a custom field named `dateOfBirth` into the built-in field (docs/standalone.md «Date of birth») |
| `dir import --file FILE [--file-format ldif\|csv] [--unit UNIT] [--update] [--apply] [--json]` * | `POST /v1/dir/import`: prints the check; with `--apply` asks to confirm what it does and sends the confirmation of the check |
| `dir import --source [--update] [--apply] [--json]` * | the same for the server of `[migration]` |
| `dir apply --file FILE [--file-format ldif\|csv] [--unit UNIT] [--json]`, `dir apply --source [--json]` * | `dir import --update --apply` |
| `dir capture <YYYY-MM-DD>\|reset` * | `PUT /v1/dir/import/capture` with the end of that day in local time: passwords are kept at sign-in until then instead of `migration.capture_until`; `reset` (`DELETE`) returns to the configuration. A day later than the one in force is refused with `409 change_required`: it is a critical change of `migration.capture_until` (SPEC §42.8) |
| `privacy notice [--json]` | `GET /v1/privacy/notice`: the version in force, how many people read it, whether it is out of date and why, the draft and the versions. This and the commands of `privacy` below, but the log, answer `not_vault` where the section does not work (docs/privacy.md «Where it works») |
| `privacy notice draft --texts FILE` * | `PUT /v1/privacy/notice`; `FILE` is JSON with `intro`, `where`, `abroad`, each with `uk` and `en`; an unknown key is refused |
| `privacy notice publish` * | `POST /v1/privacy/notice/publish` with the number of the next version that `privacy notice` shows; without the name, the registered address or the contact of the data controller it is refused, and the answer names what is missing |
| `privacy notice unread [--out FILE] [--force]` | `GET /v1/privacy/notice/unread`: CSV with the people who can sign in to the user page and have not read the version in force; the export is recorded in the log of actions with personal data |
| `privacy notice file --lang en\|uk [--out FILE] [--force]` | `GET /v1/privacy/notice/file`: the version in force as a page to print, for people who cannot sign in to the user page |
| `privacy acknowledgements --version N \| --user NAME [--out FILE] [--force]` | `GET /v1/privacy/acknowledgements`: CSV to standard output or `FILE` |
| `privacy settings [--json]` | `GET /v1/privacy/settings`: each value of `[privacy]` from the configuration, the store and in force, with its bounds |
| `privacy settings set --set KEY=VALUE …` * | `PUT /v1/privacy/settings`: the stored values with the given keys changed; an empty value removes the stored one, and the configuration applies again |
| `settings [--json]` | `GET /v1/settings`: each value of the Settings page of the admin panel — `vault.policy.*` (with the words of the organization a password must not contain: `deny_org_words`, `deny_words`, and below the table the words the core collected and the setting each comes from; the lists of breached passwords by link: `breached_urls`, `breached_refresh`, `breached_max_entries`; what a sign-in with a breached password does: `breached_on_sign_in`, whose range says when the configuration file sets `must_change`; the age of passwords: `max_age`, `console_max_age`, `expire_warning`; and the lock for inactivity: `inactive_lock_after`, `app_inactive_after`, `inactive_warning`), `vault.link.ttl`, `vault.generator.*`, `web.portal.*`, `privacy.*` — in force, whether it comes from the configuration or the store, and its bounds; a limit of the age that is on is printed with the warning of NIST SP 800-63B-4 against regular changes |
| `settings set --set KEY=VALUE …` * | `PUT /v1/settings`: the stored values with the given keys changed, checked as in the admin panel; the keys are those `settings` prints and `settings_changed` names; an own hint under the user name (`web.portal.username_hint=custom` with `web.portal.username_hint_text.uk` and `.en`) prints a warning, and one with the name of an account shows it and asks on a terminal, `--yes` or not; another `username_hint` drops the own text; `vault.link.ttl` and `vault.policy.breached_refresh` take a duration (`12h`, `168h`); an empty value removes the stored one, and the configuration applies again. `vault.policy.breached_urls` takes one link per `--set`, in their order (`none`: no link, only `breached_file`); `settings` shows a saved link as `https://<host>/…`, and that value given at the same position keeps the link; the shown links of the configuration file, all of them in their order, go back to the file. `vault.policy.deny_words` takes words apart by commas or one per `--set` (`-`: no word; `none` is a word like any other). `vault.policy.max_age`, `vault.policy.console_max_age` and `vault.policy.expire_warning` take a duration (`2160h`); `0` turns a limit off over the configuration. `vault.policy.inactive_lock_after`, `vault.policy.app_inactive_after` and `vault.policy.inactive_warning` take a duration (`2160h`); `0` turns the lock or the warning off; the warning is shorter than each limit in force. `vault.policy.breached_on_sign_in` takes `warn` or `off`; `must_change` is set only in the configuration file, and while the file sets it the API refuses a change. `web.portal.password` takes `aldap` or `directory` (`vault` only); before the confirmation of `directory` its risk is printed to standard error. `web.portal.style`, `web.portal.color` and `web.portal.background` take the values of docs/config.md; in `proxy` the keys `web.portal.*` are there when it has a user page |
| `breached status [--json]` | `GET /v1/breached`: each list of breached passwords by link by its number and host, never the link — last successful download (UTC), entries, size, reason of the last failure; the list of `breached_file`; the entries in force; a warning when a list is older than twice the refresh interval |
| `breached update` * | `POST /v1/breached/update`: download every list by link now (exit 1 without a link); then prints `breached status` |
| `passwords expiry [<account>] [--kind main\|console\|app] [--within DURATION] [--json]` | `GET /v1/passwords/expiry`: the passwords whose age ends within `expire_warning` (or `--within`) or ended and those that must be changed — account, its identifier in the directory (`-` without one), kind, application of a password of an application, state (`date`, `never`, `must_change`, `expired`) and date (UTC), the earliest end first; with an account, every password of it; the first lines count every account and say when no limit is set. Never a password or a hash |
| `inactivity [<account>] [--kind account\|app] [--state inactive_soon\|inactive_locked] [--profile NAME] [--within DURATION] [--json]` | `GET /v1/inactivity`: the accounts and the accesses to applications locked for inactivity (SPEC §34) and those that lose access within `inactive_warning` (or `--within`) — account, its identifier in the directory (`-` without one), kind, application, state, date (UTC) and who gives access to the application back (`self`, `admin`); the locks first, then the earliest coming lock; with an account, every coming lock of it; the first lines count every account and say when no rule is set. `server.mode` `vault` or `standalone` |
| `privacy requests [--closed] [--json]` | `GET /v1/privacy/requests`: the requests waiting for an answer with the terms to consider and to fulfill, or the closed ones; the last line counts both |
| `privacy request <id> [--json]` | `GET /v1/privacy/requests/{id}` |
| `privacy request add --user NAME --type copy\|rectify\|erase\|object --note TEXT [--received YYYY-MM-DD] [--comment TEXT] [--json]` * | `POST /v1/privacy/requests`: registers a request that came in writing; `--received` is today when absent |
| `privacy request close <id> --outcome done\|refused [--answer TEXT] [--json]` * | `POST /v1/privacy/requests/{id}`: reads the request, asks to confirm the decision and records it |
| `privacy request copy <id> --lang en\|uk [--json]` * | `POST /v1/privacy/requests/{id}/copy`: forms the copy of data of an open request for a copy in the language and closes the request; the person downloads a copy of a request sent on the user page there, once |
| `privacy request download <id> [--out FILE] [--force]` | `GET /v1/privacy/requests/{id}/copy`: the copy of data of a written request as an HTML file, to standard output or `FILE`, until the term of the copy ends; every download is an entry of the log of the person |
| `privacy log <user> [--json]` | `GET /v1/privacy/log`: every entry of the log of actions with personal data of the person, the newest first: when, who (`system` for the service), the role, the action and the purpose |
| `log verify [--json]` | `POST /v1/privacy/log/verify`: checks every log and the seals now (docs/privacy.md «Seals and the check»): how many records each log has, how many still count and how many were lost, how many match only by a note of an anonymisation, a deletion or a change of keys and when the last of them was written (`changed later`), and the first record of each log that does not match with its person; exit code 1 when something does not match or a log could not be read. Waits up to 10 minutes unless `--timeout` says otherwise |
| `log verify --file FILE [--file FILE ...] [--seals FILE] [--json]` | needs no server: checks files of events taken from one, rotated and compressed (`.gz`) ones too, in any order, and compares them with a copy of `aldap-privacy-log.seals`; exit code 1 when a line does not match |
| `privacy log verify [--json]` | the same as `log verify`, without `--file`. A person whose login is `verify` is asked for by the UPN or the DN |
| `privacy planned [--json]` | `GET /v1/privacy/planned`: what is deleted or anonymised in the next 7 days, steps already due included: when, whose, what and why; a held deletion comes first with its number of accounts |
| `privacy postpone <user> --days N --reason TEXT [--json]` * | `POST /v1/privacy/planned/{id}/postpone`: puts off the next step of a user of the planned deletion, named by user name or by the `id` of `--json`, by 1 to `privacy.postpone_max_days` days from its term; it can be postponed again |
| `privacy confirm [--json]` * | `POST /v1/privacy/planned/held/confirm`: shows the list of a deletion held over `privacy.mass_guard` accounts and runs exactly that list after a confirmation on a terminal; `--yes` does not answer it, like any mass action |
| `privacy breaches [--json]` | `GET /v1/privacy/breaches`: the journal of data breaches, the latest learned first: when each was learned, how many people, the state (the hours left of the 72-hour countdown, «countdown ended» or the day it was closed) and what happened |
| `privacy breach <id> [--json]` | `GET /v1/privacy/breaches/{id}`: every fact of a breach, the countdown or the summary |
| `privacy breach add --what TEXT [--found "YYYY-MM-DD HH:MM"] [--data TEXT] [--whose TEXT] [--people N] [--effects TEXT] [--measures TEXT] [--authority D] [--subjects D] [--why TEXT] [--json]` * | `POST /v1/privacy/breaches`: records a breach, also one that needs no notification; `--found` is local time and now when absent, `--people` is an estimate when unknown, a decision `D` is `undecided` (default), `notified` or `not_notified`; prints when the countdown ends |
| `privacy breach set <id> [--what TEXT] [--found "YYYY-MM-DD HH:MM"] [--data TEXT] [--whose TEXT] [--people N] [--effects TEXT] [--measures TEXT] [--authority D] [--subjects D] [--why TEXT] [--json]` * | `PATCH /v1/privacy/breaches/{id}`: changes the facts given, also of a closed breach; at least one is required |
| `privacy breach close <id> --summary TEXT [--json]` * | `PATCH /v1/privacy/breaches/{id}` with `summary`: closes an open breach; a closed one answers «closed already» |
| `privacy register --lang en\|uk [--out FILE] [--force]` | `GET /v1/privacy/register`: the register of processing as Markdown, to standard output or `FILE`; the export is recorded for the compliance page |
| `privacy recipients [--json]` | `GET /v1/privacy/recipients`: who gets data of people and in which country. The recipients that get no data come first, each with the cause, the number of refusals since it is closed or since the start, and what to set |
| `privacy compliance [--json]` | `GET /v1/privacy/compliance`: the items with their state and what is missing or due; nothing is blocked by them |
| `privacy compliance mark-backup` * | `POST /v1/privacy/compliance/backup`: records that the store is backed up and encrypted; the application cannot see it |
| `admin init --dir DIR` | offline: creates the password hash and 2FA secret files of the emergency administrator of the admin panel |
| `admin totp-show` | `GET /v1/admin/totp`, IPC socket only; prints the 2FA secret after a warning |
| `request list [--json]` | `GET /v1/requests`, IPC socket only: the requests of the admin panel without an answer and the permissions in force, with the first two characters of the code, the account, the address and the kind |
| `request show <code> [--json]` | `GET /v1/requests/{code}`, IPC socket only: who asks, from which address, when the session signed in and what the request opens; for the kind `change`, the exact difference it applies |
| `request approve <code> [--for 30m]` * | `POST /v1/requests/{code}/approve`, IPC socket only: shows the request, asks to confirm and gives the session the permission of the server for `--for` (at least `1m`), up to `[web.admin] permit_max`; for the kind `change`, applies the draft (without `--for`) and names the keys changed |
| `request reject <code>` * | `POST /v1/requests/{code}/reject`, IPC socket only |
| `request revoke <code>\|--all` * | `POST /v1/requests/{code}/revoke` or `/v1/requests/revoke-all`, IPC socket only: ends a permission; `--all` ends every permission and every request without an answer |
| `draft list [--json]` | `GET /v1/drafts`, IPC socket only: the drafts of the admin panel with the account, the number of changes and when each started and changed |
| `draft show <account> [--json]` | `GET /v1/drafts/{account}`, IPC socket only: each key of the draft with the value in force and the value typed, the findings of the check; a secret shows `(secret)` and `(replaced)` |
| `draft delete <account>` * | `DELETE /v1/drafts/{account}`, IPC socket only: shows the account and the number of changes, asks to confirm and removes the draft |
| `config changes [key] [--limit N] [--before ID] [--json]` | `GET /v1/config/changes`, IPC socket only: the values of settings before and after the changes made in the admin panel, the newest first, with when, who and from which address; `key` is one key or a section; a secret shows `(secret)`; kept for `privacy.change_values_days` days |
| `console values [--json]` | `GET /v1/console/values`, IPC socket only: the values the admin panel set over keys of the configuration file, when, by whom and whether each applies; a secret shows `(secret)` |
| `console reset <key>...\|--all` * | `POST /v1/console/values/reset`, IPC socket only: returns the keys, or with `--all` every key the admin panel set, to the value of the configuration file and applies the configuration again. When recipients of data of people get none after it (SPEC §47.5), the confirmation names each with the key to set first |
| `bundle [--out aldap-bundle.tgz] [--force] [--events N]` | read-only endpoints, see below; everybody its events are about gets an `export` entry of the log of actions with personal data |
| `version` | — |
| `licenses [--text]` | — (offline): the licence of Insigno, the third-party parts of `aldapctl` and of the admin panel with their licences; `--text` prints every text and `NOTICE` in full |

`--attr` of `dir user` takes the built-in attributes (`uid`, names, `mail`, phones, `uidNumber`,
`homeDirectory`, `loginShell`, `sshPublicKey`, `disabled`, `expires` and the others of SPEC §25.3) and
the custom fields of users by name, case ignored; `dir group` takes `cn`, `description`, `gidNumber`
and the custom fields of groups. A repeated attribute with several values collects them
(`telephoneNumber`, `mobile`, `sshPublicKey`, a custom field with several values); an empty value
clears the attribute. `--attr` of `dir field` takes `kind`, `type`, `label_en`, `label_uk`, `multi`,
`required`, `unique`, `max_length`, `personal` and `self_service` (the user changes the value on the
user page; fields of users only).

`unlock`/`lock` decide the target from the key: an IP address (v4/v6) is `ip`, anything else an
`account`; `--account` forces `account`. `unlock` without `--profile` and `--scope` removes every
lock of the key; `--profile NAME` removes the lock in that application, `--scope all` the lock in
all applications, `--scope directory` the lock in the directory (SPEC §38.3). Both flags at once
are a usage error.

The offline `store` commands read the configuration (`--config`, `$ALDAP_CONFIG` or the default
path) and the files themselves; they never overwrite a file and print the paths to put into
`[store.key]`. Steps and warnings: docs/vault.md.

The `dir` commands manage the own directory of `server.mode = standalone` (docs/standalone.md); in
other modes the API answers `404 not_standalone`. A unit is named by its `entryUUID`, its DN or its
name when only one unit has it; `--parent ""` is the root. The `add` and `move` commands require
`--parent`. A user is
named by its `entryUUID`, DN or `uid`, a group by its `entryUUID`, DN or `cn`; a member of a group
may be either. A name that matches several entries is refused with their DNs. `--attr NAME=VALUE`
repeats: an empty value clears the field, `telephoneNumber` and `mobile` take several values,
`disabled` takes `true` or `false`, and `uid=`/`cn=`/`ou=` rename the entry. `dir ou delete` sends the
version it read, so a unit changed in between is not deleted.

`dir import` reads `--file` (at most 10 MiB) and takes the format from its extension (`.ldif`,
`.ldf`, `.csv`) or `--file-format`. Without `--apply` it prints the check and changes nothing.
With `--apply` it prints the check, asks `Import create … users, …? [y/N]` (`--yes` answers it) and
imports exactly the checked entries; when the directory changed in between it prints the new check
and stops with exit code 1. `--unit` names a unit like `--parent`, but cannot be empty. `dir apply`
is `dir import --update --apply`: run again with the same file it changes nothing
(docs/standalone.md «Import from files»). `--source` reads the server of `[migration]` instead of
a file and takes no `--file`, `--file-format` or `--unit` (docs/standalone.md «Import from a
server»).

`admin init` asks for the new password twice on a terminal, which shows neither the text nor a mask
of its length; Ctrl+C, or Ctrl+D on an empty line, stops the command with exit code 3 and restores
the terminal. Without a terminal it reads one line from standard input. The password has at least 12 characters. The command writes
`web_admin_password_hash` and `web_admin_totp_secret` into `--dir` (`0600`, never overwritten) and
prints their paths and the `[web.admin]` keys, never the password, the hash or the secret.
`admin totp-show` is refused with `--url`: the secret leaves aldap only over the IPC socket of
its host (docs/web-api.md).

The `app` commands for applications of the admin panel make the same checks as the admin panel, and the
configuration file gives the same permissions (docs/web.md «Permissions of the admin panel»): without
`[web.admin] console_apps = true` creating, changing, reissuing, deleting and exporting are
refused with `403 not_allowed` naming the key; `console_read_only = true` refuses them the same
way; a change of an application of the file needs `profile.<name>.console = "edit"`. The values
are checked together with the configuration file, as `aldap check` does, before anything is
stored. The technical password is printed once and is in no event or log; `app password` makes a
new one. They need the IPC socket or a token of scope `admin`.

To move an application of the admin panel into the configuration file:

1. `aldapctl app export <name> --out <name>.toml`;
2. `aldapctl app delete <name>`;
3. in the configuration file, remove the address of the application from `[web.admin]
   console_listen`, add the exported table and set `client_bind.password_file` to a file with a
   new password: the password of the admin panel is kept only as a hash and is not exported;
4. `aldapctl config validate <file>`, then `aldapctl config set <file>` (or `aldap check` and
   `aldapctl reload`); give the new password to the application.

`admin link` and `admin link-revoke` are refused with `--url`, and the core answers a token with
`403 ipc_only`, also a token of scope `admin`: a token never creates a sign-in to the admin panel. The
code of `admin link` is printed once: the administrator opens `/connect` of the admin panel and
enters the user name and the code, or opens `<address of the console>/connect#<code>`. A new link
replaces the valid one. `link-revoke` answers `404` when the account has no valid link. The
events name the caller `ipc`.

`request` answers the requests of the admin panel for the permission of the server (SPEC §33.4)
and is refused with `--url`; the core answers a token with `403 ipc_only`. `show`, `approve`,
`reject` and `revoke` take the full code of 8 characters as the admin panel shows it (case, spaces and
hyphens do not matter); there is no «approve all». An unknown code means the request was answered,
expired, its session ended or the code is mistyped. The events name the caller `ipc`.

A request of the kind `session` opens level 3 for the session; `request show` and `request approve`
list what that lets it see and do.

A request of the kind `change` asks to apply the draft of the account of the session (SPEC §33.5).
`request show` starts with how many of the changes are critical and prints each key as `[marks]
key: value in force (origin) -> value after`, with the marks `critical` and `applies after a
restart`; a secret is printed as `secret, set` or `secret, replaced`, never its value. A list is
compared item by item: under the key stand the items added, removed and changed, with the keys that
differ, and every secret set, replaced or removed is named. `request approve` applies exactly
the difference shown, once; the core refuses it when the draft changed since (the request becomes
`invalid`), when its keys diverged or the checks find errors with the draft, when the session that
asked ended, its browser no longer proves the key of the session or the account lost the role
`admin` (`409 session_ended`), and with `console_read_only = true`. `request show` names such a reason, and `approve` then asks nothing.

`draft` and `console` show and remove what the admin panel keeps for the configuration (SPEC
§33.6, §33.9) and are refused with `--url`; the core answers a token with `403 ipc_only`. `draft
show` and `draft delete` take the account as the list shows it, its key or its name; a name that
several drafts share asks for the key. The value of a secret is never printed, `--json` included.
`console reset` works also with `console_read_only = true`: it is the way back when a value of the
admin panel broke the service. `console values` lists every value of the admin panel: those set with the
permission of the server, those of «Settings» and of the pages of applications. Its column `APPLIES`
says whether the value is in force, and `ALSO SET IN` names the configuration file or the environment
when it gives the key too: then the file decides, unless it permits the admin panel to
(docs/web-api.md «Permissions of the admin panel»). `config set` names the keys whose new value does not
apply because the admin panel decides them. A value of the admin panel does not keep the core from starting: values that
fail the checks together with the file are left out, and so are the values of `[api]` whose address
cannot be opened; the event `config_reload` with `ok = false` and a notice in the admin panel say so.
`console reset` first asks the core which recipients of data it would close: an application, a receiver of
events or a token whose place only the admin panel set. It names them in the confirmation, and `--yes` does not
answer for them: without a terminal the command stops with the code of a declined confirmation and changes
nothing. When the list changes meanwhile, the core refuses and names the new one.
While the store is locked none applies (`docs/vault.md`, «Second half from a Keyholder»); `console values`
says `no` for a value that is not in force.
When the core does not run for another reason, set `[web.admin] console_read_only = true` in the
file, start it and run `console reset`. `draft delete` is `admin_action` `draft_delete` and `console reset` is
`config_changed` with the caller `ipc`.

### Confirmation

Commands marked * change the daemon state. On a terminal (stdin and stdout are terminals) aldapctl
asks `…? [y/N]` on stderr and sends nothing unless the answer is `y`/`yes`. Without a terminal
(scripts, pipes, CI) the command runs only with `--yes` (`-y`); otherwise it stops with exit code 3
before any request.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | API error (the message is the API's `{error, code}` and the HTTP status), connection error, or `replay` found differences |
| 2 | usage error (unknown command or flag, missing argument) |
| 3 | not confirmed (no `--yes` without a terminal, or answered `n`), or interrupted |

Output for scripts: `--json` prints the API answer; `events --json` prints one event per line
(`aldap.event.v1`), also while following. Tables go to stdout, prompts, warnings and errors to stderr.

## Support bundle

`aldapctl bundle` writes a gzip tar (`0600`, an existing file only with `--force`) with:

| Member | Content |
|---|---|
| `manifest.json` | format `aldap-bundle.v1`, creation time, aldapctl version, transport, members, parts that failed |
| `version.json` | aldapctl version and Go version, aldap version and Go version (`/v1/status.go_version`) |
| `status.json`, `upstreams.json`, `profiles.json` | as the API answers |
| `health.json` | status code and body of `/healthz` and `/readyz` |
| `config.toml` | `GET /v1/config`, masked again by aldapctl |
| `events.jsonl` | the last `--events` (default 10000) buffered events |
| `metrics.txt` | `/metrics` |

No secret leaves through the bundle, even if the daemon's rendering missed one (`TestNoSecretsInOutput_Bundle`):

1. the daemon masks inline secrets (`***`) and the event bus redacts password terms in filters;
2. aldapctl parses the configuration and every event and replaces the value of every key that is an
   inline secret of the configuration types (found by reflection over `secret.Inline` fields), contains
   `password` (hashes included) or ends in `_secret`/`_token` — `*_file` and `*_env` keys stay, they
   name where a secret lives; every value of a `headers` table is masked;
3. a configuration that does not parse is left out instead of being copied;
4. the API token aldapctl used is replaced by `***` in every member.

A part that fails (e.g. metrics disabled) is listed under `errors` in the manifest; an unreachable daemon
fails the bundle.

The admin panel downloads the same bundle with the permission of the server and a fresh 2FA
code (`GET /v1/web/admin/diagnostics`, docs/web-api.md «Service, recording and diagnostics»): the
core reads the parts in the process and masks them by the same rules; `manifest.json` has the
transport `console` and the aldap version instead of the aldapctl version, and `version.json` has
no aldapctl version. Every account the events of that bundle name gets an export entry of the log
of actions with personal data.

## Replay

`aldapctl replay <file> --profile P` sends every recorded search to `POST /v1/profiles/P/test` and
compares it with the recording: the LDAP result code, the number of entries and the DN set
(case-insensitive). The report lists the differences (missing / extra DNs, at most five each) and the
command exits with 1 when there is any. The file is what the recorder writes
(`aldapctl record start|stop`, `[profile.<name>.record]`, docs/record.md): JSON lines, `#` comments
and blank lines skipped, one line at most 1 MiB:

```json
{"ts":"2026-10-25T09:00:00.123Z","profile":"app","base":"ou=users,dc=aldap","scope":"sub","filter":"(uid=jdoe)","attrs":["mail"],"size_limit":10,"result_code":0,"entries":1,"dns":["uid=jdoe,ou=users,dc=aldap"]}
```

Only `filter` is required; `ts` is informational, `size_limit` (client size limit, omitted when 0) is
sent with the test request; without `dns` only the count is compared, without `entries`/`dns` only the
result code. Reader and comparison are `internal/record` (`Read`, `Compare`), shared with the recorder,
so both sides keep one format. `replay` searches go to the upstream like client searches, so replaying a
large file loads the directory. Rotated files (`app.jsonl.1` …) are replayed one by one.
