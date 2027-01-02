# Parity of the admin panel and the CLI

SPEC §29.9, §33. Every administrator action goes through the API of the core; the admin panel
(`aldap-web`, role `admin`) and `aldapctl` are clients of that API and can do the same actions.
This matrix is built from the code: `TestParityMatrix` (`cmd/aldapctl`) reads it and compares it
with the routes of the API (`internal/api`, `internal/webapi`), the routes of the admin panel
(`internal/web/admin`) and the commands of `aldapctl`.

How to read a row:

- **Level** — the level of protection of the action in the admin panel (SPEC §33.3): `0` — no
  session (the sign-in itself); `1` — the admin panel session; `2` — a fresh 2FA code and, where the
  configuration file has one, its permission (SPEC §32.11); `3` — the server permission (SPEC
  §33.4) and the role `admin`. The level is the highest one among the calls of the admin panel in
  the row (`/v1/web/admin/...`); `—` — the row has no such call.
- **API** — routes of the core: `/v1/...` for `aldapctl` and API clients, `/v1/web/admin/...` for
  the admin panel, `/v1/web/portal/...` for the user page.
- **Admin panel** — routes of the admin panel (`aldap-web`), as its router registers them.
- **CLI** — commands of `aldapctl`.
- **Exception** — why a client has no such action (SPEC §29.9). «Gap» is an action that a client
  still lacks and the stage or the decision that closes it.
- `—` — the client has no such action.

The rules the test enforces:

- every route of the API and of the admin panel and every command of the CLI is named in some row;
- every name in the matrix exists in the code;
- a row where the admin panel or the CLI has `—` has a reason in **Exception**;
- **Level** equals the level the code gives the calls of the admin panel in the row.

A pull request that adds an action to one client adds it to the other in the same pull request
or adds a row with the reason.

## Status and directory servers

| Action | Level | API | Admin panel | CLI | Exception |
|---|---|---|---|---|---|
| Overview: version, mode, lockdown, profiles, directory servers, store | 1 | `GET /v1/status`, `GET /v1/upstreams`, `GET /v1/profiles`, `GET /v1/web/admin/overview` | `GET /{$}` | `status`, `upstreams`, `profiles` | — |
| State of the store | — | `GET /v1/store` | `GET /{$}` | `store status` | — |
| Check the directory servers again at once, also after the directory refused the service account (SPEC §32.4) | 1 | `POST /v1/upstreams/{name}/check`, `POST /v1/web/admin/upstreams/check` | `POST /upstreams/check` | `upstreams check` | — |
| Probes of liveness and readiness, metrics | — | `GET /healthz`, `GET /readyz`, `GET /metrics` | — | — | For the container runtime and monitoring; not an administrator action |

## Locks, blocks and attacks

| Action | Level | API | Admin panel | CLI | Exception |
|---|---|---|---|---|---|
| List the locks of addresses and accounts | 1 | `GET /v1/locks`, `GET /v1/web/admin/locks` | `GET /locks` | `locks` | — |
| Remove a lock (all of a key, or one by scope and application) | 1 | `DELETE /v1/locks/{target}/{key}`, `DELETE /v1/web/admin/locks/{target}/{key}` | `POST /locks/remove` | `unlock` | — |
| Lock an address or an account by hand | 2 | `POST /v1/locks`, `POST /v1/web/admin/locks` | `POST /locks/add` | `lock` | — |
| Lockdown on and off | 2 | `POST /v1/lockdown`, `GET /v1/web/admin/guard`, `POST /v1/web/admin/lockdown` | `GET /locks`, `POST /locks/mode` | `lockdown`, `status` | — |
| List the requests of people to confirm their own sign-ins that wait (SPEC §36.3) | 1 | `GET /v1/approvals`, `GET /v1/web/admin/approvals` | `GET /locks` | `approval list` | — |
| Cancel such a request, so the sign-in is refused; no client approves one, only the person does (SPEC §36.3) | 1 | `POST /v1/approvals/{id}/cancel`, `POST /v1/web/admin/approvals/{id}/cancel` | `POST /locks/requests/cancel` | `approval cancel` | — |
| Pass the answer of a person on from a trusted system: confirm, decline, open sign-in ahead (SPEC §36.3, §36.7) | — | `POST /v1/approvals/{id}/approve`, `POST /v1/approvals/{id}/deny`, `POST /v1/approval-windows` | — | — | Not an action of an administrator: only the person decides, and only a token with `approvals:decide` passes the answer on. The scope `admin` and the IPC socket are refused |
| Connect a trusted system to a person with the code of the user page (SPEC §36.7) | — | `POST /v1/pairings` | — | — | The system itself enters the code the person got; an administrator has no code to enter |
| Suspicious addresses and accounts (indicators) | 1 | `GET /v1/indicators`, `GET /v1/web/admin/indicators` | `GET /locks` | `indicators` | — |
| List the Insigno blocks | 1 | `GET /v1/blocks`, `GET /v1/web/admin/blocks` | `GET /users` | `blocks` | — |
| Block an account here | 2 | `POST /v1/blocks`, `POST /v1/web/admin/users/{account}/block` | `POST /users/block` | `user block` | — |
| Remove an Insigno block | 2 | `DELETE /v1/blocks/{account}`, `DELETE /v1/web/admin/users/{account}/block` | `POST /users/unblock` | `user unblock` | — |
| Accounts with a name that belonged to another entry of the directory, with what is kept of that entry: they wait for a decision (SPEC §50.3) | 1 | `GET /v1/held-names`, `GET /v1/web/admin/held-names` | `GET /users/held` | `user held` | — |
| Decide about such accounts: the same person or another one (SPEC §50.3) | 2 | `POST /v1/held-names`, `POST /v1/web/admin/held-names` | `POST /users/held` | `user admit` | — |
| Accounts and accesses to applications locked for inactivity or that lose access soon, by kind and state; every coming lock of one account (SPEC §34.3) | 1 | `GET /v1/inactivity`, `GET /v1/web/admin/inactivity` | `GET /users/inactivity` | `inactivity` | — |
| Give back an account locked for inactivity or its access to one application (of an account with a role in the admin panel: in the admin panel by the role `admin` only; SPEC §34.4) | 2 | `POST /v1/users/{account}/restore-access`, `POST /v1/web/admin/users/{account}/restore-access` | `POST /users/restore-access` | `user restore-access` | — |

## Accounts, Insigno passwords and 2FA

| Action | Level | API | Admin panel | CLI | Exception |
|---|---|---|---|---|---|
| List the accounts of the directory copies | 1 | `GET /v1/users`, `GET /v1/web/admin/users` | `GET /users` | `user list` | — |
| Show one account | 1 | `GET /v1/users/{account}`, `GET /v1/web/admin/users/{account}` | `GET /users/card` | `user show` | — |
| Log of actions with the personal data of a person | 1 | `GET /v1/privacy/log`, `GET /v1/web/admin/users/{account}/log` | `GET /users/card` | `privacy log` | — |
| Check of the logs and of their seals | 1 | `GET /v1/privacy/log/seals`, `POST /v1/privacy/log/verify`, `GET /v1/web/admin/log-check`, `POST /v1/web/admin/log-check` | `GET /privacy/log`, `POST /privacy/log/verify` | `log verify`, `privacy log verify` | The CLI also checks files of events taken from a server (`log verify --file`): the admin panel has no files to choose, and an investigation happens away from the server |
| Create the link for setting an Insigno password | 2 | `POST /v1/users/{account}/link`, `POST /v1/web/admin/users/{account}/link` | `POST /users/link` | `user link` | — |
| Revoke the link | 2 | `DELETE /v1/users/{account}/link`, `DELETE /v1/web/admin/users/{account}/link` | `POST /users/link/revoke` | `user link-revoke` | — |
| Create the link for connecting 2FA to an account that signs in with the password of the directory | 2 | `POST /v1/users/{account}/totp-link`, `POST /v1/web/admin/users/{account}/totp-link` | `POST /users/app/link` | `user totp-link` | — |
| Revoke the link for connecting 2FA | 2 | `DELETE /v1/users/{account}/totp-link`, `DELETE /v1/web/admin/users/{account}/totp-link` | `POST /users/app/link/revoke` | `user totp-link-revoke` | — |
| Remove the Insigno password of an account while the user page takes the password of the directory: the person signs in to the page with that password and a 2FA code again (SPEC §35.7) | 2 | `DELETE /v1/users/{account}/password`, `DELETE /v1/web/admin/users/{account}/password` | `POST /users/password/remove` | `user password-remove` | — |
| Disconnect the 2FA of an account (of an account with a role in the admin panel: in the admin panel by the role `admin` only, SPEC §32.1) | 2 | `DELETE /v1/users/{account}/totp`, `DELETE /v1/web/admin/users/{account}/totp` | `POST /users/app/disconnect` | `user totp-reset` | — |
| Passwords of the applications of an account: application, how set, when set and last used (SPEC §31.5) | 1 | `GET /v1/users/{account}/app-passwords`, `GET /v1/web/admin/users/{account}` | `GET /users/card` | `user app-passwords` | — |
| Revoke the password of one application of an account, or of all (SPEC §31.5) | 2 | `DELETE /v1/users/{account}/app-passwords/{profile}`, `DELETE /v1/users/{account}/app-passwords`, `DELETE /v1/web/admin/users/{account}/app-passwords/{profile}`, `DELETE /v1/web/admin/users/{account}/app-passwords` | `POST /users/app-passwords/revoke` | `user app-password-revoke` | — |
| Require a new password before its next use: the Insigno password, the admin panel password or the password of one application (of an account with a role in the admin panel: in the admin panel by the role `admin` only; SPEC §31.9) | 2 | `POST /v1/users/{account}/require-change`, `POST /v1/web/admin/users/{account}/require-change` | `POST /users/require-change` | `user require-change` | — |
| Passwords whose age ends soon or ended and those that must be changed, by kind and state; every password of one account (SPEC §31.9) | 1 | `GET /v1/passwords/expiry`, `GET /v1/web/admin/passwords/expiry` | `GET /users/password-age` | `passwords expiry` | — |

## Applications, administrators and settings

| Action | Level | API | Admin panel | CLI | Exception |
|---|---|---|---|---|---|
| List the applications (profiles); their names for the filters of the pages about people (SPEC §42.1) | 1 | `GET /v1/profiles`, `GET /v1/web/admin/apps`, `GET /v1/web/admin/app-names` | `GET /apps` | `profiles` | — |
| Page of an application: who it includes, the fields it gets, its technical login, every key and where it comes from (SPEC §32.9) | 1 | `GET /v1/profiles/{name}`, `GET /v1/web/admin/apps/{profile}` | `GET /apps/app` | `profile show` | — |
| People of an application and how each is included | 1 | `GET /v1/profiles/{name}/users`, `GET /v1/web/admin/apps/{profile}` | `GET /apps/app` | `profile users` | — |
| Technical logins of the applications: last sign-in, refused sign-ins and their addresses; never a password | 1 | `GET /v1/apps/logins`, `GET /v1/web/admin/logins` | `GET /apps/logins` | `app logins` | — |
| Set or reset the end of the transition period of an application (a later end with `profile.<name>.console = "edit"`, SPEC §32.11) | 2 | `PUT /v1/profiles/{name}/transition`, `DELETE /v1/profiles/{name}/transition`, `PUT /v1/web/admin/apps/{profile}/transition`, `DELETE /v1/web/admin/apps/{profile}/transition` | `POST /apps/transition` | `app transition` | — |
| Create an application of the admin panel (`[web.admin] console_apps = true`, SPEC §32.11, §33.2); the technical password is shown once | 2 | `POST /v1/profiles`, `GET /v1/web/admin/console/app-form`, `POST /v1/web/admin/apps` | `GET /apps/new`, `POST /apps/new` | `app add` | — |
| Change an application of the admin panel, or the title, group, 2FA, passwords (`password`, `app_password`, `app_password_max_age`), lock for inactivity (`inactive_after`, `inactive_warning`, `inactive_restore`) and place of the data (`data_location`, `transfer_basis`) of an application of the file (`profile.<name>.console = "edit"`); return them to the file | 2 | `PATCH /v1/profiles/{name}`, `PUT /v1/web/admin/apps/{profile}`, `PUT /v1/web/admin/apps/{profile}/console` | `GET /apps/edit`, `POST /apps/edit` | `app set` | — |
| Reissue the technical password of an application of the admin panel; the old one stops at once | 2 | `POST /v1/profiles/{name}/password`, `POST /v1/web/admin/apps/{profile}/password` | `POST /apps/password` | `app password` | — |
| Delete an application of the admin panel | 2 | `DELETE /v1/profiles/{name}`, `DELETE /v1/web/admin/apps/{profile}` | `POST /apps/delete` | `app delete` | — |
| Export an application of the admin panel as TOML, to move it into the configuration file | 1 | `GET /v1/profiles/{name}/toml`, `GET /v1/web/admin/apps/{profile}/toml` | `GET /apps/toml` | `app export` | — |
| Remove from the admin panel the values set in two places, which the configuration file or the environment decides | 1 | `POST /v1/web/admin/console/notice/reset`, `POST /v1/console/values/reset` | `POST /console/notice/reset` | `console reset` | — |
| Close the notice of the values saved in the admin panel that do not apply | 1 | `POST /v1/web/admin/console/notice/close` | `POST /console/notice/close` | — | The admin panel only (SPEC §32.11): the notice is pinned on the pages of the admin panel; the CLI shows the same values with `settings` and `profile show` |
| List the administrators of the admin panel: role, access, admin panel password, authenticator app, valid link, last sign-in | 1 | `GET /v1/admins`, `GET /v1/web/admin/admins` | `GET /admins` | `admins` | — |
| List the accounts that lost their role and keep data here (SPEC §32.3) | 1 | `GET /v1/admins/lost`, `GET /v1/web/admin/admins/lost` | `GET /admins` | `admins lost` | — |
| Confirm that an account lost its role after the role groups were not read in full (SPEC §50.2) | 2 | `POST /v1/admins/lost`, `POST /v1/web/admin/admins/lost` | `POST /admins/lost` | `admins confirm-loss` | — |
| Create a link to sign in to the admin panel (admin panel password and authenticator app) | 2 | `POST /v1/admins/{account}/link`, `POST /v1/web/admin/admins/{account}/link` | `POST /admins/link` | `admin link` | — |
| Revoke the link to sign in to the admin panel | 2 | `DELETE /v1/admins/{account}/link`, `DELETE /v1/web/admin/admins/{account}/link` | `POST /admins/link/revoke` | `admin link-revoke` | — |
| Settings of the admin panel: password policy, age of passwords, lock for inactivity, sign-in with a breached password, generator, link lifetime, user page with its look, the name of the password of the directory, the hint under the user name and the offer to install it | 2 | `GET /v1/settings`, `PUT /v1/settings`, `GET /v1/web/admin/settings`, `PUT /v1/web/admin/settings` | `GET /settings`, `POST /settings` | `settings`, `settings set` | — |
| Settings of personal data | — | `GET /v1/privacy/settings`, `PUT /v1/privacy/settings`, `GET /v1/settings`, `PUT /v1/settings` | `GET /settings`, `POST /settings` | `privacy settings`, `privacy settings set`, `settings`, `settings set` | — |
| Lists of breached passwords: state and download now (SPEC §31.8) | 1 | `GET /v1/breached`, `POST /v1/breached/update`, `GET /v1/web/admin/breached`, `POST /v1/web/admin/breached/update` | `GET /settings`, `POST /settings/breached/update` | `breached status`, `breached update` | — |
| Licences of the components of the admin panel | — | — | `GET /licenses` | `licenses` | — |

## Events, configuration and diagnostics

| Action | Level | API | Admin panel | CLI | Exception |
|---|---|---|---|---|---|
| Events: list, filter, follow; the sign-ins of a person, an address, an application, a result and a period (SPEC §38.5) | 1 | `GET /v1/events`, `GET /v1/events/stream`, `GET /v1/web/admin/events`, `GET /v1/web/admin/sign-ins` | `GET /events` | `events` | — |
| Download the selected sign-ins as a file, with a fresh 2FA code for every file (SPEC §38.5); the role `admin`. The admin panel gives a CSV file, the CLI the same selection with `--json` | 1 | `POST /v1/web/admin/sign-ins/export` | `POST /events/export` | `events` | — |
| View the configuration in force with the origin of every key and the result of its check (SPEC §33.3) | 3 | `GET /v1/config`, `GET /v1/web/admin/config` | `GET /settings/config` | `config get`, `config validate` | — |
| Values of settings before and after their changes: who, when, from where; a secret has no value (SPEC §42.3) | 3 | `GET /v1/config/changes`, `GET /v1/web/admin/config/changes` | `GET /settings/config/changes` | `config changes` | — |
| Change the configuration: in the admin panel, keys in the draft of the own account, applied with the server permission (SPEC §33.6) or, with critical keys, by a confirmed request of the kind change (SPEC §33.5); in the CLI, the whole file | 3 | `PUT /v1/config`, `GET /v1/web/admin/config/key`, `GET /v1/web/admin/draft`, `PUT /v1/web/admin/draft`, `POST /v1/web/admin/draft/review`, `POST /v1/web/admin/draft/apply` | `GET /settings/config/edit`, `POST /settings/draft/save`, `GET /settings/draft`, `POST /settings/draft/review`, `POST /settings/draft/apply` | `config set` | — |
| Delete the own draft | 2 | `DELETE /v1/web/admin/draft` | `POST /settings/draft/delete` | — | The admin panel only (SPEC §33.6): the draft belongs to the account of the session; on the server `draft delete` deletes the draft of any account |
| See and delete the drafts of every account | — | `GET /v1/drafts`, `GET /v1/drafts/{account}`, `DELETE /v1/drafts/{account}` | — | `draft list`, `draft show`, `draft delete` | The server only (SPEC §33.6, §33.9): the admin panel sees the own draft only |
| List the values of the admin panel and return a key to the value of the file | 3 | `GET /v1/console/values`, `POST /v1/console/values/reset`, `POST /v1/web/admin/config/reset` | `GET /settings/config`, `POST /settings/config/reset` | `console values`, `console reset` | — |
| Reload the configuration file | 2 | `POST /v1/reload`, `POST /v1/web/admin/reload` | `POST /settings/reload` | `reload` | — |
| What a client of a profile would see, with diagnostics | 1 | `POST /v1/profiles/{name}/test`, `POST /v1/web/admin/apps/{profile}/test` | `POST /apps/test` | `test` | — |
| Force a sync of a directory copy | 1 | `POST /v1/profiles/{name}/sync`, `POST /v1/web/admin/apps/{profile}/sync` | `POST /apps/sync` | `sync` | — |
| Review a held sync and approve or reject it | 2 | `GET /v1/sync/{profile}/held`, `POST /v1/sync/{profile}/held`, `GET /v1/web/admin/sync/{profile}/held`, `POST /v1/web/admin/sync/{profile}/held` | `GET /sync`, `POST /sync` | `sync review`, `sync approve`, `sync reject` | — |
| Learn the baseline again (one baseline window for the process) | 2 | `POST /v1/baseline/{profile}/learn`, `POST /v1/web/admin/baseline/learn` | `POST /locks/learn` | `baseline learn` | — |
| Start and stop the recording of the requests of an application | 3 | `POST /v1/profiles/{name}/record`, `GET /v1/web/admin/apps/{profile}/record`, `POST /v1/web/admin/apps/{profile}/record` | `GET /apps/record`, `POST /apps/record/state` | `record start`, `record stop` | — |
| Download a file of the recording of an application | 3 | `GET /v1/web/admin/apps/{profile}/record/{index}` | `POST /apps/record/file` | — | The CLI runs on the server and reads the file of `record.file` there |
| Replay a recording against an application | 3 | `POST /v1/web/admin/apps/{profile}/replay` | `POST /apps/record/replay` | `replay` | — |
| Diagnostic bundle: the configuration without secrets, the last events, the versions, the health, the upstream servers, the profiles and the metrics | 3 | `GET /v1/web/admin/diagnostics` | `POST /settings/diagnostics` | `bundle` | — |

## Store and the emergency administrator

| Action | Level | API | Admin panel | CLI | Exception |
|---|---|---|---|---|---|
| Create and re-key the store; download a copy of the store | — | `GET /v1/store/backup` | — | `store init`, `store backup`, `store rekey`, `store keyholder-slot` | The CLI only (SPEC §29.9): it needs access to the server; the admin panel makes a copy that stays on the server (the next row) |
| Make a copy of the store into the directory of the scheduled copies now | 2 | `POST /v1/store/backup`, `POST /v1/web/admin/store/backup` | `POST /store/backup` | `store backup-now` | — |
| Ask for the second key half of the store once more | 3 | `POST /v1/store/unlock`, `POST /v1/web/admin/store/unlock` | `POST /store/unlock` | `store unlock` | — |
| The emergency administrator | — | `GET /v1/admin/totp` | — | `admin init`, `admin totp-show` | The CLI only (SPEC §29.9): it needs access to the server |

## Own directory (standalone)

| Action | Level | API | Admin panel | CLI | Exception |
|---|---|---|---|---|---|
| Units: list and show | 1 | `GET /v1/dir/ous`, `GET /v1/dir/ous/{id}`, `GET /v1/web/admin/dir/info`, `GET /v1/web/admin/dir/ous`, `GET /v1/web/admin/dir/entries` | `GET /directory` | `dir ou list`, `dir ou show` | — |
| Create a unit | 2 | `POST /v1/dir/ous`, `POST /v1/web/admin/dir/ous` | `POST /directory/units` | `dir ou add` | — |
| Rename or move a unit | 2 | `PATCH /v1/dir/ous/{id}`, `PATCH /v1/web/admin/dir/ous/{id}` | `POST /directory/units/change` | `dir ou set`, `dir ou move` | — |
| Delete a unit | 2 | `DELETE /v1/dir/ous/{id}`, `POST /v1/web/admin/dir/ous/{id}/delete` | `POST /directory/units/delete` | `dir ou delete` | — |
| Users: list and show | 1 | `GET /v1/dir/users`, `GET /v1/dir/users/{id}`, `GET /v1/web/admin/dir/entries`, `GET /v1/web/admin/dir/users/{id}` | `GET /directory`, `GET /directory/user` | `dir user list`, `dir user show` | — |
| Data of a user before and after its changes: who and when; a secret has no value (SPEC §42.3) | 1 | `GET /v1/dir/users/{id}/changes`, `GET /v1/web/admin/dir/users/{id}/changes` | `GET /directory/user/changes` | `dir user changes` | — |
| Create a user | 2 | `POST /v1/dir/users`, `POST /v1/web/admin/dir/users` | `GET /directory/user/new`, `POST /directory/user/new` | `dir user add` | — |
| Change or move a user, their keys and access | 2 | `PATCH /v1/dir/users/{id}`, `PATCH /v1/web/admin/dir/users/{id}` | `GET /directory/user/edit`, `POST /directory/user/edit`, `POST /directory/user/keys`, `POST /directory/user/keys/remove`, `POST /directory/user/access` | `dir user set`, `dir user move`, `dir user disable` | — |
| Groups of a user | 2 | `PATCH /v1/dir/groups/{id}`, `POST /v1/web/admin/dir/users/{id}/groups` | `POST /directory/user/groups` | `dir group set` | — |
| Delete a user | 2 | `DELETE /v1/dir/users/{id}`, `POST /v1/web/admin/dir/users/{id}/delete` | `POST /directory/user/delete` | `dir user delete` | — |
| Restore a deleted user | 2 | `POST /v1/dir/users/{id}/restore`, `POST /v1/web/admin/dir/users/{id}/restore` | `POST /directory/user/restore` | `dir user restore` | — |
| Mass action over users, with confirmation of a long list | 2 | `POST /v1/dir/users/bulk`, `POST /v1/web/admin/dir/bulk/check`, `POST /v1/web/admin/dir/bulk` | `POST /directory/bulk`, `POST /directory/bulk/run` | `dir user disable`, `dir user delete` | — |
| Groups: list and show | 1 | `GET /v1/dir/groups`, `GET /v1/dir/groups/{id}`, `GET /v1/web/admin/dir/groups`, `GET /v1/web/admin/dir/groups/{id}` | `GET /groups`, `GET /groups/group` | `dir group list`, `dir group show` | — |
| Create a group | 2 | `POST /v1/dir/groups`, `POST /v1/web/admin/dir/groups` | `GET /groups/new`, `POST /groups/new` | `dir group add` | — |
| Change or move a group, its members | 2 | `PATCH /v1/dir/groups/{id}`, `PATCH /v1/web/admin/dir/groups/{id}`, `POST /v1/web/admin/dir/groups/{id}/members` | `GET /groups/edit`, `POST /groups/edit`, `POST /groups/members` | `dir group set`, `dir group move` | — |
| Delete a group | 2 | `DELETE /v1/dir/groups/{id}`, `POST /v1/web/admin/dir/groups/{id}/delete` | `POST /groups/delete` | `dir group delete` | — |
| Restore a deleted group | 2 | `POST /v1/dir/groups/{id}/restore`, `POST /v1/web/admin/dir/groups/{id}/restore` | `POST /groups/restore` | `dir group restore` | — |
| Own fields: list and show | 1 | `GET /v1/dir/fields`, `GET /v1/dir/fields/{name}`, `GET /v1/web/admin/dir/fields`, `GET /v1/web/admin/dir/fields/{name}` | `GET /fields`, `GET /fields/field` | `dir field list`, `dir field show` | — |
| Create a field | 2 | `POST /v1/dir/fields`, `POST /v1/web/admin/dir/fields` | `GET /fields/new`, `POST /fields/new` | `dir field add` | — |
| Change a field | 2 | `PATCH /v1/dir/fields/{name}`, `PATCH /v1/web/admin/dir/fields/{name}` | `POST /fields/field` | `dir field set` | — |
| Delete a field | 2 | `DELETE /v1/dir/fields/{name}`, `POST /v1/web/admin/dir/fields/{name}/delete` | `POST /fields/delete` | `dir field delete` | — |
| Restore a deleted field | 2 | `POST /v1/dir/fields/{name}/restore`, `POST /v1/web/admin/dir/fields/{name}/restore` | `POST /fields/restore` | `dir field restore` | — |
| Move a custom field named `dateOfBirth` into the built-in field (SPEC §25.3) | — | — | — | `dir field adopt` | The CLI only: the core does not start with such a field, so the command works on the store while aldap is stopped |
| Import from a file or a directory server: check, then import | 2 | `POST /v1/dir/import`, `GET /v1/web/admin/dir/import`, `POST /v1/web/admin/dir/import/check`, `GET /v1/web/admin/dir/import/check/{id}`, `POST /v1/web/admin/dir/import` | `GET /import`, `POST /import/server`, `POST /import/file`, `GET /import/check`, `POST /import/run` | `dir import`, `dir apply` | — |
| Set or reset the end of keeping passwords at sign-in | 2 | `PUT /v1/dir/import/capture`, `DELETE /v1/dir/import/capture`, `PUT /v1/web/admin/dir/import/capture`, `DELETE /v1/web/admin/dir/import/capture` | `POST /import/capture` | `dir capture` | — |

## Personal data

| Action | Level | API | Admin panel | CLI | Exception |
|---|---|---|---|---|---|
| Pages of the section | — | — | `GET /privacy` | — | A page of links to the pages of the section, each of which is a row here; the CLI lists its commands in `help` |
| The notice: state and preview | 1 | `GET /v1/privacy/notice`, `GET /v1/web/admin/privacy/notice` | `GET /privacy/notice`, `GET /privacy/notice/preview` | `privacy notice` | — |
| The notice: print or save the version in force | 1 | `GET /v1/privacy/notice/file`, `GET /v1/web/admin/privacy/notice/current`, `GET /v1/web/admin/privacy/notice/file` | `GET /privacy/notice/print`, `GET /privacy/notice/file` | `privacy notice file` | — |
| Who has not read the notice | 1 | `GET /v1/privacy/notice/unread`, `GET /v1/web/admin/privacy/notice/unread`, `POST /v1/web/admin/privacy/notice/unread` | `GET /privacy/notice/unread`, `POST /privacy/notice/unread` | `privacy notice unread` | — |
| The notice: keep the draft | 1 | `PUT /v1/privacy/notice`, `PUT /v1/web/admin/privacy/notice` | `POST /privacy/notice/draft` | `privacy notice draft` | — |
| The notice: publish | 1 | `POST /v1/privacy/notice/publish`, `POST /v1/web/admin/privacy/notice/publish` | `POST /privacy/notice/publish` | `privacy notice publish` | — |
| Export the acknowledgements | 1 | `GET /v1/privacy/acknowledgements`, `POST /v1/web/admin/privacy/acknowledgements` | `POST /privacy/notice/acknowledgements` | `privacy acknowledgements` | — |
| Data requests: list and show | 1 | `GET /v1/privacy/requests`, `GET /v1/privacy/requests/{id}`, `GET /v1/web/admin/privacy/requests`, `GET /v1/web/admin/privacy/requests/{id}` | `GET /privacy/requests`, `GET /privacy/requests/request` | `privacy requests`, `privacy request` | — |
| Register a written request | 1 | `POST /v1/privacy/requests`, `POST /v1/web/admin/privacy/requests` | `GET /privacy/requests/new`, `POST /privacy/requests/new` | `privacy request add` | — |
| Close a request with a decision | 1 | `POST /v1/privacy/requests/{id}`, `POST /v1/web/admin/privacy/requests/{id}/close` | `POST /privacy/requests/close` | `privacy request close` | — |
| Form the copy of data and download it | 1 | `POST /v1/privacy/requests/{id}/copy`, `GET /v1/privacy/requests/{id}/copy`, `POST /v1/web/admin/privacy/requests/{id}/copy`, `POST /v1/web/admin/privacy/requests/{id}/copy/file` | `POST /privacy/requests/copy`, `POST /privacy/requests/copy/file` | `privacy request copy`, `privacy request download` | — |
| Planned deletion: list and postpone | 1 | `GET /v1/privacy/planned`, `POST /v1/privacy/planned/{id}/postpone`, `GET /v1/web/admin/privacy/planned`, `POST /v1/web/admin/privacy/planned/{id}/postpone` | `GET /privacy/planned`, `POST /privacy/planned/postpone` | `privacy planned`, `privacy postpone` | — |
| Confirm a held deletion | 1 | `POST /v1/privacy/planned/held/confirm`, `POST /v1/web/admin/privacy/planned/held/confirm` | `GET /privacy/planned/held`, `POST /privacy/planned/held/confirm` | `privacy confirm` | — |
| Data breaches: list and show | 1 | `GET /v1/privacy/breaches`, `GET /v1/privacy/breaches/{id}`, `GET /v1/web/admin/privacy/breaches`, `GET /v1/web/admin/privacy/breaches/{id}` | `GET /privacy/breaches`, `GET /privacy/breaches/breach` | `privacy breaches`, `privacy breach` | — |
| Record a breach | 1 | `POST /v1/privacy/breaches`, `POST /v1/web/admin/privacy/breaches` | `GET /privacy/breaches/new`, `POST /privacy/breaches/new` | `privacy breach add` | — |
| Change and close a breach | 1 | `PATCH /v1/privacy/breaches/{id}`, `PATCH /v1/web/admin/privacy/breaches/{id}`, `POST /v1/web/admin/privacy/breaches/{id}/close` | `POST /privacy/breaches/save`, `POST /privacy/breaches/close` | `privacy breach set`, `privacy breach close` | — |
| Recipients of data of people: who gets data and in which country, those that get none and why (SPEC §47.5) | 1 | `GET /v1/privacy/recipients`, `GET /v1/web/admin/privacy/recipients` | `GET /privacy/recipients` | `privacy recipients` | — |
| The register of processing | 1 | `GET /v1/privacy/register`, `POST /v1/web/admin/privacy/register` | `POST /privacy/compliance/register` | `privacy register` | — |
| Compliance and the mark of the store backup | 1 | `GET /v1/privacy/compliance`, `POST /v1/privacy/compliance/backup`, `GET /v1/web/admin/privacy/compliance`, `POST /v1/web/admin/privacy/compliance/backup` | `GET /privacy/compliance`, `POST /privacy/compliance/backup` | `privacy compliance`, `privacy compliance mark-backup` | — |

## Sessions and the clients themselves

| Action | Level | API | Admin panel | CLI | Exception |
|---|---|---|---|---|---|
| Sign-in, 2FA and session of the admin panel; the key of the browser that keeps the session (SPEC §33.7) | 1 | `GET /v1/web/admin/info`, `POST /v1/web/admin/login`, `GET /v1/web/admin/session`, `POST /v1/web/admin/logout`, `POST /v1/web/admin/step-up`, `POST /v1/web/admin/session/challenge`, `POST /v1/web/admin/session/proof` | `GET /sign-in`, `POST /sign-in`, `POST /sign-out`, `POST /session/challenge`, `POST /session/proof` | — | The CLI is authorised by the IPC socket on the server or by an API token, not by a session |
| Sign in with a link: the admin panel password and the authenticator app | 0 | `POST /v1/web/admin/link/check`, `POST /v1/web/admin/link/password`, `POST /v1/web/admin/link/app/start`, `POST /v1/web/admin/link/app/confirm` | `GET /connect`, `POST /connect`, `POST /connect/password`, `POST /connect/confirm` | — | One's own admin panel sign-in, set by the person with a link (SPEC §32.1); an administrator never learns the admin panel password |
| One's own admin panel sign-in: the admin panel password and the app | 1 | `GET /v1/web/admin/account`, `POST /v1/web/admin/account/password` | `GET /account`, `POST /account/password` | — | One's own admin panel sign-in (SPEC §32.2); the CLI signs in by the IPC socket or an API token |
| One's own open sessions of the admin panel: see them, end one or all the others (SPEC §42.14) | 2 | `GET /v1/web/admin/account`, `POST /v1/web/admin/account/sessions/end` | `GET /account`, `POST /account/sessions/end` | — | One's own sessions in browsers: only the person ends them, from a browser; the CLI has no session. An administrator ends the sessions of an account with `user block` |
| Ask for the server permission for the admin panel session (SPEC §33.4) or to apply the own draft (SPEC §33.5) | 1 | `POST /v1/web/admin/requests` | `POST /permit`, `POST /settings/draft/change` | — | The admin panel session asks; the server answers with the commands of the next row |
| Answer the requests of the admin panel: list, show, approve, reject, revoke (SPEC §33.4) | — | `GET /v1/requests`, `GET /v1/requests/{code}`, `POST /v1/requests/{code}/approve`, `POST /v1/requests/{code}/reject`, `POST /v1/requests/{code}/revoke`, `POST /v1/requests/revoke-all` | — | `request list`, `request show`, `request approve`, `request reject`, `request revoke` | On the server only, by the IPC socket (SPEC §33.4, §33.9): no session and no token of the admin panel gives the permission |
| Close an explanation of the admin panel: `approve_mode` (SPEC §33.10) | 1 | `GET /v1/web/admin/guides`, `POST /v1/web/admin/guides/{name}/seen` | `POST /apps/guide` | — | The interface of the admin panel itself, not an administrator action |
| Language of the admin panel and its static files | — | — | `POST /preferences`, `GET /assets/` | — | The interface of the admin panel itself, not an administrator action |
| Help and version | — | — | — | `help`, `version` | The CLI itself, not an administrator action |

## User page

A person acts on their own account on the user page only (SPEC §29.9); the admin panel and the CLI
have no such actions.

| Action | Level | API | Admin panel | CLI | Exception |
|---|---|---|---|---|---|
| Sign-in and session of a person | — | `GET /v1/web/portal/info`, `POST /v1/web/portal/login`, `POST /v1/web/portal/login/code`, `GET /v1/web/portal/session`, `POST /v1/web/portal/session/challenge`, `POST /v1/web/portal/logout` | — | — | One's own account: the user page only |
| Connect 2FA after a sign-in with the password of the directory in the window of `[web.portal] self_enroll_until` | — | `POST /v1/web/portal/login/totp/start`, `POST /v1/web/portal/login/totp/confirm` | — | — | One's own account: the user page only |
| Connect 2FA by a link with the password of the directory | — | `POST /v1/web/portal/totp-link/check`, `POST /v1/web/portal/totp-link/start`, `POST /v1/web/portal/totp-link/confirm` | — | — | One's own account: the user page only |
| Set a password by a link | — | `POST /v1/web/portal/link/check`, `POST /v1/web/portal/link/notice/text`, `POST /v1/web/portal/link/notice`, `POST /v1/web/portal/link/password` | — | — | One's own account: the user page only |
| The notice: read and acknowledge | — | `GET /v1/web/portal/notice`, `POST /v1/web/portal/notice` | — | — | One's own account: the user page only |
| One's own account, password, 2FA, keys and details | — | `GET /v1/web/portal/account`, `POST /v1/web/portal/password/set`, `POST /v1/web/portal/password/change`, `POST /v1/web/portal/totp/start`, `POST /v1/web/portal/totp/confirm`, `POST /v1/web/portal/totp/merged`, `POST /v1/web/portal/keys`, `POST /v1/web/portal/keys/remove`, `POST /v1/web/portal/details` | — | — | One's own account: the user page only |
| One's own open sessions of the user page: see them, end one or all the others (SPEC §42.14) | — | `GET /v1/web/portal/account`, `POST /v1/web/portal/sessions/end` | — | — | One's own account: the user page only |
| One's own passwords of applications: create, set, revoke (SPEC §31.4) | — | `POST /v1/web/portal/app-passwords/generate`, `POST /v1/web/portal/app-passwords/set`, `POST /v1/web/portal/app-passwords/revoke` | — | — | One's own account: the user page only |
| One's own sign-ins to applications that wait for a confirmation: confirm, decline, «This was not me» (SPEC §36.3) | — | `GET /v1/web/portal/approvals`, `POST /v1/web/portal/approvals/answer` | — | — | One's own account: the user page only |
| Sign-in to an application opened ahead by the person: open, close, «This was not me» (SPEC §36.5) | — | `POST /v1/web/portal/approvals/window`, `POST /v1/web/portal/approvals/not-me` | — | — | One's own account: the user page only |
| The systems that show the person the requests: a code that connects one, the end of a connection (SPEC §36.7) | — | `POST /v1/web/portal/systems/code`, `POST /v1/web/portal/systems/disconnect` | — | — | One's own account: the user page only. An administrator does not connect a system for a person, which would be a way to answer in their place; a reset of the 2FA ends the connections |
| One's own access to an application locked for inactivity: give it back with a 2FA code (SPEC §34.4) | — | `POST /v1/web/portal/restore-access` | — | — | One's own account: the user page only |
| One's own data requests and the copy of data | — | `POST /v1/web/portal/requests`, `GET /v1/web/portal/requests/{id}`, `POST /v1/web/portal/requests/{id}/copy` | — | — | One's own account: the user page only |
