# Parity of the admin console, the CLI and the TUI

SPEC §29.9. Every administrator action goes through the API of the core; the admin console
(`aldap-web`, role `admin`), `aldapctl` and its TUI are clients of that API and can do the same
actions. This matrix is built from the code: `TestParityMatrix` (`cmd/aldapctl`) reads it and
compares it with the routes of the API (`internal/api`, `internal/webapi`), the routes of the
console (`internal/web/admin`), the commands of `aldapctl` and the keys of the TUI.

How to read a row:

- **API** — routes of the core: `/v1/...` for `aldapctl` and API clients, `/v1/web/admin/...` for
  the console, `/v1/web/portal/...` for the user page.
- **Console** — routes of the console (`aldap-web`), as its router registers them.
- **CLI** — commands of `aldapctl`.
- **TUI** — `Tab` is a tab that shows the data; `Tab:key` is a key on that tab; a key without a
  tab works on every tab.
- **Exception** — why a client has no such action (SPEC §29.9). «Gap» is an action that a client
  still lacks and the part of Stage 31 or the decision that closes it.
- `—` — the client has no such action.

The rules the test enforces:

- every route of the API and of the console, every command of the CLI and every key of a tab of
  the TUI is named in some row;
- every name in the matrix exists in the code;
- a row where the console or the CLI has `—` has a reason in **Exception**;
- the TUI is reported, not required, until Stage 36 (SPEC §29.9); from Stage 36 it is held to
  the same rule.

A pull request that adds an action to one client adds it to the others in the same pull
request or adds a row with the reason.

## Status and directory servers

| Action | API | Console | CLI | TUI | Exception |
|---|---|---|---|---|---|
| Overview: version, mode, lockdown, profiles, directory servers, store | `GET /v1/status`, `GET /v1/upstreams`, `GET /v1/profiles`, `GET /v1/web/admin/overview` | `GET /{$}` | `status`, `upstreams`, `profiles` | `Status`, `Upstreams`, `Profiles` | — |
| State of the store | `GET /v1/store` | `GET /{$}` | `store status` | — | — |
| Check the directory servers again at once, also after the directory refused the service account (SPEC §32.4) | `POST /v1/upstreams/{name}/check`, `POST /v1/web/admin/upstreams/check` | `POST /upstreams/check` | `upstreams check` | — | — |
| Probes of liveness and readiness, metrics | `GET /healthz`, `GET /readyz`, `GET /metrics` | — | — | — | For the container runtime and monitoring; not an administrator action |

## Locks, blocks and attacks

| Action | API | Console | CLI | TUI | Exception |
|---|---|---|---|---|---|
| List the locks of addresses and accounts | `GET /v1/locks`, `GET /v1/web/admin/locks` | `GET /locks` | `locks` | `Locks` | — |
| Remove a lock | `DELETE /v1/locks/{target}/{key}`, `DELETE /v1/web/admin/locks/{target}/{key}` | `POST /locks/remove` | `unlock` | `Locks:u` | — |
| Lock an address or an account by hand | `POST /v1/locks`, `POST /v1/web/admin/locks` | `POST /locks/add` | `lock` | `Locks:l`, `Indicators:l` | — |
| Lockdown on and off | `POST /v1/lockdown`, `GET /v1/web/admin/guard`, `POST /v1/web/admin/lockdown` | `GET /locks`, `POST /locks/mode` | `lockdown`, `status` | `Status:d` | — |
| Suspicious addresses and accounts (indicators) | `GET /v1/indicators`, `GET /v1/web/admin/indicators` | `GET /locks` | `indicators` | `Indicators` | — |
| List the ALDAP blocks | `GET /v1/blocks`, `GET /v1/web/admin/blocks` | `GET /users` | `blocks` | `Users` | — |
| Block an account here | `POST /v1/blocks`, `POST /v1/web/admin/users/{account}/block` | `POST /users/block` | `user block` | `Users:b u` | — |
| Remove an ALDAP block | `DELETE /v1/blocks/{account}`, `DELETE /v1/web/admin/users/{account}/block` | `POST /users/unblock` | `user unblock` | `Users:b u` | — |

## Accounts, own passwords and 2FA

| Action | API | Console | CLI | TUI | Exception |
|---|---|---|---|---|---|
| List the accounts of the directory copies | `GET /v1/users`, `GET /v1/web/admin/users` | `GET /users` | `user list` | `Users` | — |
| Show one account | `GET /v1/users/{account}`, `GET /v1/web/admin/users/{account}` | `GET /users/card` | `user show` | `Users:enter` | — |
| Log of actions with the personal data of a person | `GET /v1/privacy/log`, `GET /v1/web/admin/users/{account}/log` | `GET /users/card` | `privacy log` | — | — |
| Create the link for setting an own password | `POST /v1/users/{account}/link`, `POST /v1/web/admin/users/{account}/link` | `POST /users/link` | `user link` | `Users:l L` | — |
| Revoke the link | `DELETE /v1/users/{account}/link`, `DELETE /v1/web/admin/users/{account}/link` | `POST /users/link/revoke` | `user link-revoke` | `Users:l L` | — |
| Disconnect the 2FA of an account (of an account with a role in the console: in the console by the role `admin` only, SPEC §32.1) | `DELETE /v1/users/{account}/totp`, `DELETE /v1/web/admin/users/{account}/totp` | `POST /users/app/disconnect` | `user totp-reset` | `Users:t` | — |
| Passwords of the applications of an account: application, how set, when set and last used (SPEC §31.5) | `GET /v1/users/{account}/app-passwords`, `GET /v1/web/admin/users/{account}` | `GET /users/card` | `user app-passwords` | `Users:enter` | — |
| Revoke the password of one application of an account, or of all (SPEC §31.5) | `DELETE /v1/users/{account}/app-passwords/{profile}`, `DELETE /v1/users/{account}/app-passwords`, `DELETE /v1/web/admin/users/{account}/app-passwords/{profile}`, `DELETE /v1/web/admin/users/{account}/app-passwords` | `POST /users/app-passwords/revoke` | `user app-password-revoke` | `Users:a` | — |
| Require a new password before its next use: the main password, the console password or the password of one application (of an account with a role in the console: in the console by the role `admin` only; SPEC §31.9) | `POST /v1/users/{account}/require-change`, `POST /v1/web/admin/users/{account}/require-change` | `POST /users/require-change` | `user require-change` | — | — |
| Passwords whose age ends soon or ended and those that must be changed, by kind and state; every password of one account (SPEC §31.9) | `GET /v1/passwords/expiry`, `GET /v1/web/admin/passwords/expiry` | `GET /users/password-age` | `passwords expiry` | — | — |

## Applications, administrators and settings

| Action | API | Console | CLI | TUI | Exception |
|---|---|---|---|---|---|
| List the applications (profiles) | `GET /v1/profiles`, `GET /v1/web/admin/apps` | `GET /apps` | `profiles` | `Profiles` | — |
| Page of an application: who it includes, the fields it gets, its technical login, every key and where it comes from (SPEC §32.9) | `GET /v1/profiles/{name}`, `GET /v1/web/admin/apps/{profile}` | `GET /apps/app` | `profile show` | — | — |
| People of an application and how each is included | `GET /v1/profiles/{name}/users`, `GET /v1/web/admin/apps/{profile}` | `GET /apps/app` | `profile users` | — | — |
| Technical logins of the applications: last sign-in, refused sign-ins; never a password | `GET /v1/apps/logins`, `GET /v1/web/admin/logins` | `GET /apps/logins` | `app logins` | — | — |
| Set or reset the end of the transition period of an application (`profile.<name>.console = "edit"`, SPEC §32.11) | `PUT /v1/profiles/{name}/transition`, `DELETE /v1/profiles/{name}/transition`, `PUT /v1/web/admin/apps/{profile}/transition`, `DELETE /v1/web/admin/apps/{profile}/transition` | `POST /apps/transition` | `app transition` | — | — |
| Create an application in the console (`[web.admin] console_apps = true`, SPEC §32.11); the technical password is shown once | `GET /v1/web/admin/console/app-form`, `POST /v1/web/admin/apps` | `GET /apps/new`, `POST /apps/new` | — | — | The console only (SPEC §32.11): the CLI works with the configuration file, where the same application is written as `[profile.<name>]`; applications of the console are for administrators without access to the file, and their technical password is shown once in the console |
| Change an application of the console, or the title, group, 2FA and passwords (`password`, `app_password`, `app_password_max_age`) of an application of the file (`profile.<name>.console = "edit"`) | `PUT /v1/web/admin/apps/{profile}`, `PUT /v1/web/admin/apps/{profile}/console` | `GET /apps/edit`, `POST /apps/edit` | — | — | The console only (SPEC §32.11): the CLI changes an application in the configuration file; the values the console sets over the file are listed by `profile show` and returned to the file in the console |
| Reissue the technical password of an application of the console; the old one stops at once | `POST /v1/web/admin/apps/{profile}/password` | `POST /apps/password` | — | — | The console only (SPEC §32.11): the CLI works with the configuration file, where the same application is written as `[profile.<name>]`; applications of the console are for administrators without access to the file, and their technical password is shown once in the console; a password set in the file is never reissued |
| Delete an application of the console | `DELETE /v1/web/admin/apps/{profile}` | `POST /apps/delete` | — | — | The console only (SPEC §32.11): the CLI works with the configuration file, where the same application is written as `[profile.<name>]`; applications of the console are for administrators without access to the file, and their technical password is shown once in the console |
| Export an application of the console as TOML, to move it into the configuration file | `GET /v1/web/admin/apps/{profile}/toml` | `GET /apps/toml` | — | — | The console only (SPEC §32.11): the export moves an application of the console into the file the CLI works with |
| Close the notice of the values saved in the console that do not apply | `POST /v1/web/admin/console/notice/close` | `POST /console/notice/close` | — | — | The console only (SPEC §32.11): the notice is pinned on the pages of the console; the CLI shows the same values with `settings` and `profile show` |
| List the administrators of the console: role, access, console password, authenticator app, valid link, last sign-in | `GET /v1/admins`, `GET /v1/web/admin/admins` | `GET /admins` | `admins` | — | — |
| List the accounts that lost their role and keep data here (SPEC §32.3) | `GET /v1/admins/lost`, `GET /v1/web/admin/admins/lost` | `GET /admins` | `admins lost` | — | — |
| Create a link to sign in to the console (console password and authenticator app) | `POST /v1/web/admin/admins/{account}/link` | `POST /admins/link` | — | — | The console only (SPEC §32.1): the link is created by an administrator with the role `admin` signed in with 2FA, and is given as the address of the link page of the console; the emergency administrator, who needs no link, is set up with `admin init` |
| Settings of the console: password policy, age of passwords, sign-in with a breached password, generator, link lifetime, user page | `GET /v1/settings`, `PUT /v1/settings`, `GET /v1/web/admin/settings`, `PUT /v1/web/admin/settings` | `GET /settings`, `POST /settings` | `settings`, `settings set` | — | — |
| Settings of personal data | `GET /v1/privacy/settings`, `PUT /v1/privacy/settings`, `GET /v1/settings`, `PUT /v1/settings` | `GET /settings`, `POST /settings` | `privacy settings`, `privacy settings set`, `settings`, `settings set` | — | — |
| Lists of breached passwords: state and download now (SPEC §31.8) | `GET /v1/breached`, `POST /v1/breached/update`, `GET /v1/web/admin/breached`, `POST /v1/web/admin/breached/update` | `GET /settings`, `POST /settings/breached/update` | `breached status`, `breached update` | — | — |
| Licences of the components of the console | — | `GET /licenses` | — | — | A page about the console itself, not an administrator action; the licences of the core are in `THIRD_PARTY_LICENSES.md` of the release |

## Events, configuration and diagnostics

| Action | API | Console | CLI | TUI | Exception |
|---|---|---|---|---|---|
| Events: list, filter, follow | `GET /v1/events`, `GET /v1/events/stream`, `GET /v1/web/admin/events` | `GET /events` | `events` | `Events`, `Events:space p`, `Events:f`, `Events:/`, `Events:c` | — |
| View, check and apply the configuration | `GET /v1/config`, `PUT /v1/config`, `POST /v1/reload` | — | `config get`, `config set`, `config validate`, `reload` | `Config`, `Config:e`, `Config:v`, `Config:a`, `Config:x`, `R` | The configuration is not edited in the console (SPEC §29.9, §32.11): a web session has no way to change the address of the directory, TLS, the network or the permissions of the console |
| What a client of a profile would see, with diagnostics | `POST /v1/profiles/{name}/test`, `POST /v1/web/admin/apps/{profile}/test` | `POST /apps/test` | `test` | — | — |
| Force a sync of a directory copy | `POST /v1/profiles/{name}/sync`, `POST /v1/web/admin/apps/{profile}/sync` | `POST /apps/sync` | `sync` | `Profiles:s` | — |
| Review a held sync and approve or reject it | `GET /v1/sync/{profile}/held`, `POST /v1/sync/{profile}/held`, `GET /v1/web/admin/sync/{profile}/held`, `POST /v1/web/admin/sync/{profile}/held` | `GET /sync`, `POST /sync` | `sync review`, `sync approve`, `sync reject` | — | — |
| Learn the baseline again (one baseline window for the process) | `POST /v1/baseline/{profile}/learn`, `POST /v1/web/admin/baseline/learn` | `POST /locks/learn` | `baseline learn` | `Profiles:b` | — |
| Record and replay the requests of a profile | `POST /v1/profiles/{name}/record` | — | `record start`, `record stop`, `replay` | — | The CLI and the TUI only (SPEC §29.9): diagnostics on the server |
| Diagnostic bundle | — | — | `bundle` | — | The CLI and the TUI only (SPEC §29.9): diagnostics on the server |

## Store and the emergency administrator

| Action | API | Console | CLI | TUI | Exception |
|---|---|---|---|---|---|
| Create, open and re-key the store; its backup; the second key half | `POST /v1/store/unlock`, `GET /v1/store/backup` | — | `store init`, `store unlock`, `store backup`, `store rekey`, `store keyholder-slot` | — | The CLI only (SPEC §29.9): it needs access to the server |
| The emergency administrator | `GET /v1/admin/totp` | — | `admin init`, `admin totp-show` | — | The CLI only (SPEC §29.9): it needs access to the server |

## Own directory (standalone)

| Action | API | Console | CLI | TUI | Exception |
|---|---|---|---|---|---|
| Units: list and show | `GET /v1/dir/ous`, `GET /v1/dir/ous/{id}`, `GET /v1/web/admin/dir/info`, `GET /v1/web/admin/dir/ous`, `GET /v1/web/admin/dir/entries` | `GET /directory` | `dir ou list`, `dir ou show` | — | — |
| Create a unit | `POST /v1/dir/ous`, `POST /v1/web/admin/dir/ous` | `POST /directory/units` | `dir ou add` | — | — |
| Rename or move a unit | `PATCH /v1/dir/ous/{id}`, `PATCH /v1/web/admin/dir/ous/{id}` | `POST /directory/units/change` | `dir ou set`, `dir ou move` | — | — |
| Delete a unit | `DELETE /v1/dir/ous/{id}`, `POST /v1/web/admin/dir/ous/{id}/delete` | `POST /directory/units/delete` | `dir ou delete` | — | — |
| Users: list and show | `GET /v1/dir/users`, `GET /v1/dir/users/{id}`, `GET /v1/web/admin/dir/entries`, `GET /v1/web/admin/dir/users/{id}` | `GET /directory`, `GET /directory/user` | `dir user list`, `dir user show` | — | — |
| Create a user | `POST /v1/dir/users`, `POST /v1/web/admin/dir/users` | `GET /directory/user/new`, `POST /directory/user/new` | `dir user add` | `Users:n e` | — |
| Change or move a user, their keys and access | `PATCH /v1/dir/users/{id}`, `PATCH /v1/web/admin/dir/users/{id}` | `GET /directory/user/edit`, `POST /directory/user/edit`, `POST /directory/user/keys`, `POST /directory/user/keys/remove`, `POST /directory/user/access` | `dir user set`, `dir user move`, `dir user disable` | `Users:n e` | — |
| Groups of a user | `PATCH /v1/dir/groups/{id}`, `POST /v1/web/admin/dir/users/{id}/groups` | `POST /directory/user/groups` | `dir group set` | — | — |
| Delete a user | `DELETE /v1/dir/users/{id}`, `POST /v1/web/admin/dir/users/{id}/delete` | `POST /directory/user/delete` | `dir user delete` | — | — |
| Restore a deleted user | `POST /v1/dir/users/{id}/restore`, `POST /v1/web/admin/dir/users/{id}/restore` | `POST /directory/user/restore` | `dir user restore` | — | — |
| Mass action over users, with confirmation of a long list | `POST /v1/dir/users/bulk`, `POST /v1/web/admin/dir/bulk/check`, `POST /v1/web/admin/dir/bulk` | `POST /directory/bulk`, `POST /directory/bulk/run` | `dir user disable`, `dir user delete` | — | — |
| Groups: list and show | `GET /v1/dir/groups`, `GET /v1/dir/groups/{id}`, `GET /v1/web/admin/dir/groups`, `GET /v1/web/admin/dir/groups/{id}` | `GET /groups`, `GET /groups/group` | `dir group list`, `dir group show` | — | — |
| Create a group | `POST /v1/dir/groups`, `POST /v1/web/admin/dir/groups` | `GET /groups/new`, `POST /groups/new` | `dir group add` | — | — |
| Change or move a group, its members | `PATCH /v1/dir/groups/{id}`, `PATCH /v1/web/admin/dir/groups/{id}`, `POST /v1/web/admin/dir/groups/{id}/members` | `GET /groups/edit`, `POST /groups/edit`, `POST /groups/members` | `dir group set`, `dir group move` | — | — |
| Delete a group | `DELETE /v1/dir/groups/{id}`, `POST /v1/web/admin/dir/groups/{id}/delete` | `POST /groups/delete` | `dir group delete` | — | — |
| Restore a deleted group | `POST /v1/dir/groups/{id}/restore`, `POST /v1/web/admin/dir/groups/{id}/restore` | `POST /groups/restore` | `dir group restore` | — | — |
| Own fields: list and show | `GET /v1/dir/fields`, `GET /v1/dir/fields/{name}`, `GET /v1/web/admin/dir/fields`, `GET /v1/web/admin/dir/fields/{name}` | `GET /fields`, `GET /fields/field` | `dir field list`, `dir field show` | — | — |
| Create a field | `POST /v1/dir/fields`, `POST /v1/web/admin/dir/fields` | `GET /fields/new`, `POST /fields/new` | `dir field add` | — | — |
| Change a field | `PATCH /v1/dir/fields/{name}`, `PATCH /v1/web/admin/dir/fields/{name}` | `POST /fields/field` | `dir field set` | — | — |
| Delete a field | `DELETE /v1/dir/fields/{name}`, `POST /v1/web/admin/dir/fields/{name}/delete` | `POST /fields/delete` | `dir field delete` | — | — |
| Restore a deleted field | `POST /v1/dir/fields/{name}/restore`, `POST /v1/web/admin/dir/fields/{name}/restore` | `POST /fields/restore` | `dir field restore` | — | — |
| Move a custom field named `dateOfBirth` into the built-in field (SPEC §25.3) | — | — | `dir field adopt` | — | The CLI only: the core does not start with such a field, so the command works on the store while aldap is stopped |
| Import from a file or a directory server: check, then import | `POST /v1/dir/import`, `GET /v1/web/admin/dir/import`, `POST /v1/web/admin/dir/import/check`, `GET /v1/web/admin/dir/import/check/{id}`, `POST /v1/web/admin/dir/import` | `GET /import`, `POST /import/server`, `POST /import/file`, `GET /import/check`, `POST /import/run` | `dir import`, `dir apply` | — | — |
| Set or reset the end of keeping passwords at sign-in | `PUT /v1/dir/import/capture`, `DELETE /v1/dir/import/capture`, `PUT /v1/web/admin/dir/import/capture`, `DELETE /v1/web/admin/dir/import/capture` | `POST /import/capture` | `dir capture` | — | — |

## Personal data

| Action | API | Console | CLI | TUI | Exception |
|---|---|---|---|---|---|
| Pages of the section | — | `GET /privacy` | — | — | A page of links to the pages of the section, each of which is a row here; the CLI lists its commands in `help` |
| The notice: state and preview | `GET /v1/privacy/notice`, `GET /v1/web/admin/privacy/notice` | `GET /privacy/notice`, `GET /privacy/notice/preview` | `privacy notice` | — | — |
| The notice: keep the draft | `PUT /v1/privacy/notice`, `PUT /v1/web/admin/privacy/notice` | `POST /privacy/notice/draft` | `privacy notice draft` | — | — |
| The notice: publish | `POST /v1/privacy/notice/publish`, `POST /v1/web/admin/privacy/notice/publish` | `POST /privacy/notice/publish` | `privacy notice publish` | — | — |
| Export the acknowledgements | `GET /v1/privacy/acknowledgements`, `POST /v1/web/admin/privacy/acknowledgements` | `POST /privacy/notice/acknowledgements` | `privacy acknowledgements` | — | — |
| Data requests: list and show | `GET /v1/privacy/requests`, `GET /v1/privacy/requests/{id}`, `GET /v1/web/admin/privacy/requests`, `GET /v1/web/admin/privacy/requests/{id}` | `GET /privacy/requests`, `GET /privacy/requests/request` | `privacy requests`, `privacy request` | — | — |
| Register a written request | `POST /v1/privacy/requests`, `POST /v1/web/admin/privacy/requests` | `GET /privacy/requests/new`, `POST /privacy/requests/new` | `privacy request add` | — | — |
| Close a request with a decision | `POST /v1/privacy/requests/{id}`, `POST /v1/web/admin/privacy/requests/{id}/close` | `POST /privacy/requests/close` | `privacy request close` | — | — |
| Form the copy of data and download it | `POST /v1/privacy/requests/{id}/copy`, `GET /v1/privacy/requests/{id}/copy`, `POST /v1/web/admin/privacy/requests/{id}/copy`, `POST /v1/web/admin/privacy/requests/{id}/copy/file` | `POST /privacy/requests/copy`, `POST /privacy/requests/copy/file` | `privacy request copy`, `privacy request download` | — | — |
| Planned deletion: list and postpone | `GET /v1/privacy/planned`, `POST /v1/privacy/planned/{id}/postpone`, `GET /v1/web/admin/privacy/planned`, `POST /v1/web/admin/privacy/planned/{id}/postpone` | `GET /privacy/planned`, `POST /privacy/planned/postpone` | `privacy planned`, `privacy postpone` | — | — |
| Confirm a held deletion | `POST /v1/privacy/planned/held/confirm`, `POST /v1/web/admin/privacy/planned/held/confirm` | `GET /privacy/planned/held`, `POST /privacy/planned/held/confirm` | `privacy confirm` | — | — |
| Data breaches: list and show | `GET /v1/privacy/breaches`, `GET /v1/privacy/breaches/{id}`, `GET /v1/web/admin/privacy/breaches`, `GET /v1/web/admin/privacy/breaches/{id}` | `GET /privacy/breaches`, `GET /privacy/breaches/breach` | `privacy breaches`, `privacy breach` | — | — |
| Record a breach | `POST /v1/privacy/breaches`, `POST /v1/web/admin/privacy/breaches` | `GET /privacy/breaches/new`, `POST /privacy/breaches/new` | `privacy breach add` | — | — |
| Change and close a breach | `PATCH /v1/privacy/breaches/{id}`, `PATCH /v1/web/admin/privacy/breaches/{id}`, `POST /v1/web/admin/privacy/breaches/{id}/close` | `POST /privacy/breaches/save`, `POST /privacy/breaches/close` | `privacy breach set`, `privacy breach close` | — | — |
| The register of processing | `GET /v1/privacy/register`, `POST /v1/web/admin/privacy/register` | `POST /privacy/compliance/register` | `privacy register` | — | — |
| Compliance and the mark of the store backup | `GET /v1/privacy/compliance`, `POST /v1/privacy/compliance/backup`, `GET /v1/web/admin/privacy/compliance`, `POST /v1/web/admin/privacy/compliance/backup` | `GET /privacy/compliance`, `POST /privacy/compliance/backup` | `privacy compliance`, `privacy compliance mark-backup` | — | — |

## Sessions and the clients themselves

| Action | API | Console | CLI | TUI | Exception |
|---|---|---|---|---|---|
| Sign-in, 2FA and session of the console | `GET /v1/web/admin/info`, `POST /v1/web/admin/login`, `GET /v1/web/admin/session`, `POST /v1/web/admin/logout`, `POST /v1/web/admin/step-up` | `GET /sign-in`, `POST /sign-in`, `POST /sign-out` | — | — | The CLI and the TUI are authorised by the IPC socket on the server or by an API token, not by a session |
| Sign in with a link: the console password and the authenticator app | `POST /v1/web/admin/link/check`, `POST /v1/web/admin/link/password`, `POST /v1/web/admin/link/app/start`, `POST /v1/web/admin/link/app/confirm` | `GET /connect`, `POST /connect`, `POST /connect/password`, `POST /connect/confirm` | — | — | One's own console sign-in, set by the person with a link (SPEC §32.1); an administrator never learns the console password |
| One's own console sign-in: the console password and the app | `GET /v1/web/admin/account`, `POST /v1/web/admin/account/password` | `GET /account`, `POST /account/password` | — | — | One's own console sign-in (SPEC §32.2); the CLI and the TUI sign in by the IPC socket or an API token |
| Language of the console and its static files | — | `POST /preferences`, `GET /assets/` | — | — | The interface of the console itself, not an administrator action |
| Help, version and the start of the TUI | — | — | `help`, `version`, `tui` | — | The CLI itself, not an administrator action |

## User page

A person acts on their own account on the user page only (SPEC §29.9); the console, the CLI and
the TUI have no such actions.

| Action | API | Console | CLI | TUI | Exception |
|---|---|---|---|---|---|
| Sign-in and session of a person | `GET /v1/web/portal/info`, `POST /v1/web/portal/login`, `POST /v1/web/portal/login/code`, `GET /v1/web/portal/session`, `POST /v1/web/portal/logout` | — | — | — | One's own account: the user page only |
| Set a password by a link | `POST /v1/web/portal/link/check`, `POST /v1/web/portal/link/notice`, `POST /v1/web/portal/link/password` | — | — | — | One's own account: the user page only |
| The notice: read and acknowledge | `GET /v1/web/portal/notice`, `POST /v1/web/portal/notice` | — | — | — | One's own account: the user page only |
| One's own account, password, 2FA, keys and details | `GET /v1/web/portal/account`, `POST /v1/web/portal/password/set`, `POST /v1/web/portal/password/change`, `POST /v1/web/portal/totp/start`, `POST /v1/web/portal/totp/confirm`, `POST /v1/web/portal/totp/merged`, `POST /v1/web/portal/keys`, `POST /v1/web/portal/keys/remove`, `POST /v1/web/portal/details` | — | — | — | One's own account: the user page only |
| One's own passwords of applications: create, set, revoke (SPEC §31.4) | `POST /v1/web/portal/app-passwords/generate`, `POST /v1/web/portal/app-passwords/set`, `POST /v1/web/portal/app-passwords/revoke` | — | — | — | One's own account: the user page only |
| One's own data requests and the copy of data | `POST /v1/web/portal/requests`, `GET /v1/web/portal/requests/{id}`, `POST /v1/web/portal/requests/{id}/copy` | — | — | — | One's own account: the user page only |
