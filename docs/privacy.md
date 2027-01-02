# Personal data

The personal data section of Insigno (`SPEC.md` §27) gives people and administrators what the law
requires and nothing beyond it. The rules it follows and what stays the responsibility of the
company are in [legal.md](legal.md). This file describes how the section works.

## Where it works

| Mode | The section |
|---|---|
| `proxy` without `[store]` | nothing of the section; with `[events.file]` only the check of the file of events and its seals (`seal_dir`) |
| `proxy` with `[store]` | only the log of actions with personal data, which records the views of the card and of the sign-ins of a user, with the seals and the check of every log (`seal_dir`), and the terms of the events in the store with the sign-in history (`signin_history_days`) and of the log of values (`change_values_days`), the only other keys of `[privacy]` there |
| `proxy` with `[store]` and a profile that checks a 2FA code before the password of the directory (`auth = "upstream"`, `second_factor = "totp"`) | everything below, with the differences of «In `proxy`» |
| `vault`, `standalone` | everything below |

Every page and call of the section is for the role `admin` only. In the admin panel it is the menu
item «Personal data» with seven tabs: «Requests», «Planned deletion», «Data breaches», «Notice»,
«Data recipients», «Compliance» and «Check of the logs». Every action of the admin panel is also a command of `aldapctl privacy`
([aldapctl.md](aldapctl.md)) and a call of the API ([api.md](api.md) «Privacy»). Every download
from the admin panel asks for a 2FA code each time.

### In `proxy`

The store of such a deployment keeps something about people — the 2FA secret, the links for
connecting 2FA, the sign-in history — and the user page works, so the whole section works too
(SPEC §27.1, §35.5):

- the people of the section are those of the profiles that check a 2FA code and the
  administrators of the admin panel; about the others the core keeps only the sign-in history and
  the blocks;
- nobody has an Insigno password: the notice, the register and the terms name the authenticator
  app instead, and «Compliance» has no item about the check of passwords against known leaks;
- a person signs in to the user page with the password of the directory and a 2FA code, and
  downloads the copy of data with the same two;
- an account that left the copies of these profiles, or was disabled in the directory, has lost
  its access: after `grace_days` its 2FA goes, after `anonymise_after_days` the rest. The
  deletion waits while one of these copies is older than a day. The copies stay in memory: an
  account that left the directory while the core was stopped is found by its records and has no
  name on the list of planned deletion;
- when no profile checks a 2FA code any more, the section closes with the reload of the
  configuration and nothing is deleted: the core writes a warning, and the section with its
  records is back when a profile checks a code again ([limitations.md](limitations.md)).

## Settings

The keys of `[privacy]` are listed in [config.md](config.md). `controller_name`, `controller_address`,
`contact` and the terms can also be changed in the admin panel (Settings) or with `aldapctl privacy settings set`,
except those the configuration file gives: the file decides them, unless it permits the admin panel to
([web-api.md](web-api.md) «Permissions of the admin panel»). The terms in force are those of
the published notice; a change of a setting marks the notice out of date until the next
version is published.

## Data processing notice

There is one notice for everything Insigno does with data of people: the user page, the applications,
the sign-in history, the locks, the trusted browsers. There are no pages that ask for consent: the
ground is the legitimate interest of the controller. The notice is built from the settings: the
controller, its registered address and the contact, the data (the sign-in history and the events about
the person with their fields and term among them), the source, the purpose and the ground, the
recipients (the applications with their fields; each API token with
the scope `passwords:read` as an external notification system that receives the login name, the
identifier of the account and the age of its passwords, and each token with `inactivity:read` that
receives when access ends for inactivity, `docs/vault.md`; the notification channels
receive no personal data, see `docs/notify.md`), the countries of the recipients outside the servers of the
organization, the terms (with scheduled copies of the store, also how long data stays in them:
`keep` × `every` of `[store.backup]`), the automated decisions (the locks after wrong attempts and for
inactivity, the pause of the requests to approve a sign-in, and the closing of the sign-in to applications
during an attack, each only where it is on: what is taken for it and how it is lifted) and the rights. The administrator writes the
introduction, «Where the data are kept» and «Transfer abroad» in Ukrainian and English.

**A version is published only with the name of the controller, its registered address and the contact.**
The admin panel, the CLI and the API name what is missing. After an update of Insigno the version published before
stays in force and people sign in as before; «Compliance» shows the gap until the values are set.
Insigno does not ask where the server and the backup copies are and does not publish it: «Where the data
are kept» is optional. A company that hosts them in another country is a recipient (below).

Each publication is a new version. A person reads the version in force once, after the sign-in to the
user page or in the flow of a link (for a password or for connecting 2FA), and presses «I have read it»;
the record of it is kept until the account is anonymised. `/notice` shows the version in force after the
sign-in only: without it the answer is that of a page that does not exist.

- **For people who cannot sign in**: «Print or save the current version» in the admin panel, in both
  languages, or `aldapctl privacy notice file --lang en|uk --out FILE`.
- **Who has not read it**: the list in the admin panel with the address of the user page to send to people,
  and the export as CSV with a 2FA code, or `aldapctl privacy notice unread`. The list holds the people
  who have access and can sign in to the user page; the number of those who cannot is next to it. The
  export is an entry of the log of actions with personal data of each of them.
- Applications do not depend on it: a person who has not read the notice signs in to them as before.

## Recipients and countries

A recipient is whoever Insigno gives data of people to (SPEC §47.5):

| Recipient | Where its place is set |
|---|---|
| an application: a profile with `mode = "proxy"` | `[profile.<name>]`, or the form of the application in the admin panel |
| a receiver of events: `[events.stdout]`, `[events.syslog]`, `[[events.webhook]]` | the table of the receiver |
| a token of the API, unless `status:read` is its only scope | `[[api.token]]` |
| the company that hosts the server or its backup copies in another country | `[privacy.hosting]` |

The channels of `[notify]` get no personal data and `[events.file]` is a file on the same server: they are
not recipients.

- `data_location` is `"own"` (the servers of the organization, in its own country) or the code of a country
  of ISO 3166-1, two capital letters, such as `"DE"`. The country of the law the notice refers to is Ukraine:
  a recipient with `"UA"` is named among the recipients like one with `"own"` and is no transfer abroad.
- A State of the European Economic Area and a party to Convention No. 108 of the Council of Europe need
  nothing else. Every other country needs `transfer_basis`, the ground of the transfer, such as the
  number of the contract. The list is in the code (`internal/country`).
- Data never goes to the Russian Federation or the Republic of Belarus, whatever the ground.

**A recipient without a place, or without the ground its country needs, gets nothing**, and no setting
changes that:

| Recipient | What happens |
|---|---|
| an application | a sign-in and a search get the answer of a person without access, after the same time, and the directory is not asked. It does not count as a wrong password; the sign-in history and the event name the reason `recipient_closed` |
| a receiver of events | no event is sent and no connection is opened |
| a token | every call answers `403` |

The core starts with such a recipient; only that recipient is closed. After an update this applies to an
installation in use too, so run `aldap check` of the new version on the settings in force first. The
administrator sees a closed recipient:

- in the admin panel: an alert, a card of «Overview» with the number, a mark at the application, and the tab «Data
  recipients» with the cause, the number of refusals and the action «Set»;
- in `aldap check`: an error with the key, exit code 1. The check asks the running core about the
  recipients set in the admin panel; when the store is locked or the core does not answer, it says that they were
  not checked. `aldap check --quick`, the health check of the containers, only warns: a closed
  recipient is no reason to restart the core;
- in `aldapctl privacy recipients` and in `alerts` of `GET /v1/status`;
- in the log of the server: an error at the start and after a reload, then once an hour with the number of
  refusals;
- as the event `recipient_blocked`.

A new recipient without a place is not saved by the admin panel, the CLI or the API, and the place of an
application of the admin panel cannot be taken away. When the place is set, the recipient works after
the reload, without a restart. A change of a place is the event `recipient_changed` and a record of the
log of values, and it marks the notice out of date.

The notice names the recipients and the countries. It says that a transfer has a ground, not which one:
the ground may name a contract, so a person gets it on request. The register has it.

In `proxy` where the section does not work a recipient without a place works as before; `aldap check` warns.

## Requests of people

A person sends a request on the user page: a copy of data, a correction, a deletion or a
restriction, an objection. An administrator registers a written request for any account, one
without access included. One request of each type can be open for a person. The terms come
from the law and have no setting: to consider and to fulfill. A request changes nothing by
itself: an administrator decides and closes it as done or refused with an answer. The user page
shows the date of the answer and, once closed, the banner «There is an answer to your request»;
no letter is sent to the person.

A person marked for deletion in `standalone`, and one who left the directory while the store keeps
records (`vault`), is entered with a letter like any other. The copy of the first holds everything that
is still kept and says that the record is marked for deletion; the copy of the second holds the names
and the records the store has. While the directory cannot be read, no copy is formed (`unavailable`):
it would say that nothing is kept.

The copy holds what Insigno keeps about the person: the fields of the record, the unit and the groups, the
state of access and the locks with their reason, when the password was changed and whether 2FA is
connected, when the account and each application were last used, the role in the admin panel, when
the password of the admin panel was set and that the actions there are recorded and given by the contact, SSH keys,
the passwords of applications without their values, trusted browsers, requests, the versions of the notice that were read. Passwords, their hashes and the
secrets of 2FA are never in it. `TestPeopleData_Named` fails when the store gets a kind of records with
data of people that the notice, the register and the copy do not name.

A copy of data is formed only for a request and only by an administrator, with a 2FA code. It
is one HTML file without scripts, styles or external resources, kept encrypted in the store for
`copy_available_days`. The person downloads it once with the password and the 2FA code; when the
directory that checks the password does not answer, the copy waits. The copy of a written request
is downloaded by the administrator.

The section «Your sign-ins» of the copy lists the sign-in history of this person within
`privacy.signin_history_days`: the time, the application, the address, the result, the reason of a
refusal and where a lock applied. Equal records of one day are one line with their count. The section
also names the logins of the account, former ones included, by which its records are found; Insigno
keeps them until the account is anonymised, and the register of processing says so. With `0`
the section says that the history is not kept. A copy holds at most 5000 lines, the newest ones;
the others are found with `aldapctl events --account <name>`.

The section «Events of your account» lists the other events about this person in the store within the same
term: the date, the kind, the application and the count of equal ones of one day. It names neither the
administrator who acted nor an address. Without such events the copy has no such section.

In `standalone` the section «Your data before and after changes» lists every change of the data of
this person within `privacy.change_values_days`: the time, the field, the value before and after,
never the employee; of a password only that it changed. It holds the newest 5000 changes.

The section «Your browsers» lists the browsers kept for this person: the page (user page or admin
panel), the kind of the browser and of its system, the dates it was added and used last, and the
days of sign-ins within the last 30 days.

## Log of actions with personal data

The core records:

- collecting, changes, blocks and other restrictions, deletion and anonymisation;
- views of the card of a user, of its data before and after changes (`change_values`), of the
  sign-in history of a person (`signin_history`), of this log (`log`) and of a request (`request`;
  the list of requests holds none of their texts and is no entry);
- exports: the sign-in history (an entry of every person in the file), the lists of password age
  and of inactivity, a recording of requests, a diagnostic file (`aldapctl bundle` included);
- forming and downloading a copy of data;
- links for setting a password, for connecting 2FA and for the admin panel (`link`);
- registering and closing a request (`request`), putting off a deletion (`postpone`).

Every record says when, who, the role, the purpose and the ground. Views of the same data by the
same employee within ten minutes are one record; a view of the card hides no other view.

**No record, no data.** Data of a person is shown and handed out only when the record of it is
written: otherwise the call is refused with `503 unavailable`. A change and a sign-in go on, and
the log of the server names the record that is missing.

A person no copy of the directory has any more is recorded under the account that left the copies.
A name that belongs to no known account is recorded under a keyed hash of the name: the log holds
no such name, and `aldapctl privacy log <name>` finds the record.

Only an administrator sees the full record, on the card of a user; the person sees the date, the
action and the purpose in the copy of their data. The log is kept until the end of the year after
the year of the record.

### Seals and the check

A record is never changed or deleted before its term. Every record has a number and is tied to
the one before by a hash (SHA-256): whoever changes a record, takes one out or adds one behind the
server leaves a trace the check finds. Each of these logs has a chain of its own:

| Log | Where | Name in the seals and in the check |
|---|---|---|
| actions with personal data | store | `actions` |
| history of the own directory (`standalone`) | store | `directory` |
| events in the store, the sign-in history among them | store | `signin_history` |
| values of the settings before and after a change | store | `values` |
| values of the cards of people (`standalone`) | store | `card_values` |
| file of events (`[events.file]`) | the file itself, rotated files included | `events`, with a hash of its path in the seals |

A hash alone does not stop somebody who writes a whole log anew. For that there is a seal: once an
hour, and when the core stops, it adds a line to the file `aldap-privacy-log.seals` in
`privacy.seal_dir`: the time and, for each log, the number of its last record, its hash and the term
of the log. An hour without a new record adds no line. No name and no data of people is in it, and
the core never deletes or changes a line. Lines of a former version, one a day with the log of actions
alone, stay valid.

- Set `privacy.seal_dir` to a directory of its own on another volume than the store; the examples of
  `deploy/compose/` have the volume `aldap-seals`. The core does not create the directory.
- **Copy the file to a place outside the server regularly**, and send the events to another server
  as they happen (`[events.syslog]`, `[events.webhook]`). Whoever controls the server can change a
  log and the file together; the earlier seals in your copy prove what the log was.
- A seal shows a change, it does not prevent one, and it says nothing of the records after it: the
  check proves the records up to the last seal you hold a copy of.
- Without a store (`proxy`) the file of events is the only log: `privacy.seal_dir` works there with
  `[events.file]`, the check and the alerts too.
- Without the directory, or when it cannot be written, the role `admin` has an alert on the
  «Overview» page and in `aldapctl status`, and the event `privacy_seal_failed` is sent once a day.
  Sign-ins go on.

The core checks the logs once a day and at every start. An administrator checks them at once in the
admin panel («Personal data», «Check of the logs») or with `aldapctl log verify`, which ends with the exit
code 1 when something does not match (`aldapctl privacy log verify` is the same command). The first
record of each log that does not match is named, with its person; the alert stays until a check finds
nothing. The event `log_mismatch` names nobody; `privacy_log_mismatch` is sent beside it for the log of
actions, the history of the own directory and the file of the seals.

- **A log that cannot be read.** The check goes on with the other logs, and the seals are written all
  the same. The page and `aldapctl log verify` (exit code 1) name the log, the role `admin` has an alert
  until a check reads it, and the event `log_unchecked` is sent; the log of the program says why.
- **Sign-ins of the current hour.** The successful sign-ins of an account from one address are one
  record with a number that grows, and so are the refusals of the limits before the password is checked;
  such a record is tied when its hour is over. The check counts such
  records as «still counted»: until then it proves nothing about them.
- **Records changed later.** An anonymisation takes the names out of records, or deletes them with their
  person; a note of the log says from which records, and the log still matches. The check shows for every log how many records match only by such
  a note and when the last of them was written («Changed later»; `noted`, `noted_at` in the API). Whoever
  has the store and both key halves can write such a note too: compare the number and the date with the
  deletions in the log of actions and with the changes of the settings. A note the core never writes is a
  mismatch, `changed`.
- **Lost records.** A log never holds up a sign-in. A record that could not be written (a full queue, a
  full disk) is lost, and that is said: the next record of the log names how many, the check shows
  them, the role `admin` has an alert for a day, and the event `log_records_lost` is sent at most once an
  hour for each log.
- **Files of events taken from the server** are checked anywhere: `aldapctl log verify --file FILE`, for
  every file, compressed ones too, with `--seals FILE` and a copy of the seals. Without the seals the
  check finds a line changed, taken out or added, but not lines cut off at the end or files written
  anew whole.
- **Only the core rotates its file of events** (`events.file.max_size_mb`, `events.file.max_files`).
  A file that `logrotate` or another program moves or cuts short is a mismatch, and so is a rotated
  file, compressed or not, that is damaged or cannot be read; the log of the program names the file. Such
  a mismatch stays until the file ages out: keep the file and find out what damaged it.

| `reason` | What it means |
|---|---|
| `changed` | the record is not the one that was written |
| `missing` | a record is gone |
| `extra` | a record the core did not write |
| `seal` | the records are not those a seal was made of: the log was written anew |
| `short` | the log ends before a seal does: records are gone, or an older copy of the store was restored |
| `early` | records were deleted before their term |
| `damaged` | the file of the seals has a line that is not a seal |
| `ahead` | the time of a seal is later than it can be: the clock of the server was ahead, or somebody added the line. The seals go on after it |
| `gone` | the last seal the core wrote is not in the file: it was replaced or put back from an older copy |
| `unreadable` | the end of the chain cannot be read: the store was changed or damaged. In the log `events`: a file is damaged or cannot be read. In the log `seals`: the record of the last seal in the store cannot be read; the next seal writes it anew |

When a check finds something: copy the store and the file of the seals before anything else, compare
the file with your copy outside the server, and find out who had access to the server since the
seal the check names. The deletion at the end of the term and an anonymisation do not break the
check.

**After the store is restored from an older copy** the file holds seals of records that copy does
not have, and the check says `short` or `seal`. Move `aldap-privacy-log.seals` away and keep it
together with the date of the restore; the core begins a new file. Leave
`aldap-ended-access.list` in place ([below](#deleted-and-blocked-people-after-a-restore)). The check
says `gone` until the seal of that day is
written and the log is checked again.

The records made before a log had its chain are tied at the first start of the version that brought
it: 0.90.0 for the log of actions and the history of the own directory, 0.104.0 for the other logs of
the store. The check covers them from then on, and says nothing about what happened to them before.
The lines the file of events already has stay as they are, without a number: the chain begins with the
first line after them.

### Deleted and blocked people after a restore

A backup of the store does not know who was deleted, disabled or blocked after it was taken. The
core keeps that outside the store and its backups, in the file `aldap-ended-access.list` of
`privacy.seal_dir`. A line has a number, the time, what happened, the key of the record of the
account, the end of a block and a code made with the key of the store. No name, login or reason is
in it. Lines are only added.

When the store in place is older than the file, the core repeats what came after it before it
serves the first sign-in:

| After the backup the person was | After the restore |
|---|---|
| marked for deletion | marked again with the date of the first time; the term goes on from there |
| deleted for good | marked with the date the access ended; the next pass of deletion erases the data again, with its rules (`mass_guard` included) |
| disabled | disabled, also when the person is marked for deletion |
| given an end date of the access, or an earlier one | has that end date; a later date than in the backup is not repeated |
| blocked | blocked until the same time, or until the end the block in the backup has when that is later; while the store is locked too |
| restored, enabled or unblocked | as in the backup: give the access back again if it is still right |

The event `ended_access_repeated` says how many people there were. A repeated block shows «restore
from a backup» as its origin and has no reason. What an administrator decides afterwards counts: the
same line is never repeated twice.

The mark for deletion and the state are those of the own directory (`standalone`). With `vault` and
`proxy` the directory itself says who is there, and the planned deletion runs again by itself; the
list has the blocks.

- **Take the file along.** For a restore on another host copy `aldap-ended-access.list` into the new
  `privacy.seal_dir` before the first start, from the volume or from your copy of it outside the
  server. Without it the alert «the list was gone» stays for 7 days, and whoever lost the access
  after the backup has to be deleted, disabled or blocked again by hand, or the file is put in place
  later.
- **A file put in place later counts, too,** at work or before the next start. The core knows a list by
  the code of its last line. In a file without that line everything is new: the core closes the access of
  everybody the file names as deleted, disabled or blocked, a deletion with its whole term to undo it,
  and only then adds what the store says. The alert «the list was replaced» stays for 7 days: give the
  access back to whoever should have it, and make sure that the file is the latest copy.
- **Repeat by hand what the list does not have:** groups and roles taken away, passwords and
  application passwords removed or changed, 2FA reset, browsers blocked or removed, applications
  closed. The event log of that time shows them.
- **To bring a deleted person back on purpose** from a backup, move the file away before the first
  start and block the others again by hand.
- A line the server did not write does not count; the alert says so. Compare the file with your copy
  and find out who had access to the volume.

The list keeps the key of a deleted account for good: it is an identifier without data, and without
it a restore would bring the person back.

## Terms and planned deletion

Nothing is deleted at the moment an account loses access. For `grace_days` everything is kept
and access can be given back. Then the secrets of the account go: the Insigno password with its
history, the 2FA secret, the NT hash, the links, the trusted browsers. After `anonymise_after_days` everything that
identifies the person goes; the `entryUUID` and the numbers stay. The tab «Planned deletion»
shows the next seven days; «Postpone» puts a step off with a reason. A pass that touches more
than `mass_guard` accounts waits for a confirmation with a 2FA code. Every deletion emits
`data_deleted` or `data_anonymised`, and the store files are rewritten after it.

In `vault` and `proxy` the directory decides who is gone:

- While an entry of a copy without an identifier has the login, the UPN or the DN of a person, or the
  identifier of the person stands in two directories, it is not known whether the person is gone. No
  term starts, and the steps already planned wait. The tab says so, and the overview names the
  directory. Everybody else's data go on time.
- A block of Insigno does not end with the term: before the block goes, the core asks every directory
  for the entry with the key of the person, and the block stays as long as one has it. With it stay the
  name and the DN the block shows and the identifier of the entry. The term then starts again, and at its
  end the directories are asked once more: when the entry is gone, all of this is deleted. A directory
  that does not answer leaves the whole step for the next pass.
- An account that waits for a decision about its name ([vault.md](vault.md) «A name of another account»)
  is asked about in the same way: as long as its entry is in the directory, the wait stays, with the login,
  the `userPrincipalName`, the DN and the identifier. In `proxy` so does the mark that the account starts
  with a link; it holds the record key alone.
- What an administrator decided about a name stays as long as anything is kept of the earlier account: two
  record keys, without a name.

The events in the store, the sign-in history among them, are kept for `signin_history_days` (default
`365`; `0`: none); the same pass deletes the records past the term, and anonymisation removes the names
of the account from them ([vault.md](vault.md) «Sign-in history»). In an event about somebody or
something else the name of the administrator who acted (`by`) stays until the term. With `[events.file]` its files go
after the same term. A term below 365 days, and events that no syslog server or webhook receives, are in
«Weaker settings», in «Compliance» and in `aldap check`.

The values of settings before and after a change are kept for `change_values_days` (`0`: none, at
most `anonymise_after_days`) with the administrator who changed them, the time and the address.
Only the role `admin` reads them, with the permission of the server («Changes of settings») or on
the server (`aldapctl config changes`); the same pass deletes the records past the term
(`data_deleted`, kind `change_values`, rule `change_values_days`).

In `standalone` the same term holds for the data of a user before and after every change
([standalone.md](standalone.md) «Changes and history»): the role `admin` reads it on the card of the
user («Changes of data») or with `aldapctl dir user changes`, and every view is in the log of
actions with personal data (`change_values`). The notice names this data with its term, so another
`change_values_days` asks for a new version of the notice, and the register of processing names the
purpose. In `vault` and `proxy` Insigno changes no data of people in the directory, so there are no
such records. **After the update to this version** the published notice of a `standalone` server is
out of date for this reason: publish the next one on the page «Personal data».

A trusted browser without sign-ins for `[trusted_browsers] idle` is forgotten by the same pass
(`data_deleted`, kind `browsers`, rule `browser_idle`, and `browser_removed` for each); the others go
with the secrets of the account after `grace_days` and at the anonymisation.

## Trusted browsers

SPEC §39.2, §39.10. A sign-in with the password and a 2FA code records the browser: its public key,
the kind of the browser and of its system, when it was added and used last, the days of sign-ins of
the last 30 days. The purpose is the protection of sign-ins, the ground is the legitimate interest
([legal.md](legal.md)).

- **The person is told first.** The notice always has the line «To protect sign-ins, Insigno may keep a
  key in your browser …» with the term of `idle`, whatever `portal` and `console` say. On the user page
  a browser is recorded only for a person who has read a version with this line, and with a term not
  shorter than the one in force. The version read during a sign-in counts from the next sign-in.
- **After the update to this version** the published notice is out of date for the reason «how long
  unused browsers are kept»: publish the next one on the page «Personal data». Until then people sign
  in as before, and no browser of the user page is recorded.
- Turning the mode on or off does not put the notice out of date; another `idle` does.
- **The admin panel** tells about it in a line under its sign-in form. The emergency administrator is
  not a person of the directory and is not recorded.
- Where the section does not work (`proxy` without a profile that checks a 2FA code, no `[store]`) no
  browser is recorded and the line is not shown.

## Confirmation of sign-ins

SPEC §36.4. While an application has `second_factor = "approve"` or `"totp_or_approve"`, the notice, the
register of processing and its terms name the confirmation: the account, the application, the address
and the time of the sign-in, the decision and where it was made. The purpose is the protection of
sign-ins. A request is kept only in memory until it ends; its result stays in the events and, as the
reason of a refused sign-in, in the sign-in history, for their terms. With `approve_mode = "ahead"` the
last ten sign-ins of a person to such applications (application, address, time) are kept in memory for
24 hours, only for the user page of that person.

The networks a person completed a sign-in to the user page from (at most 8, an IPv6 address by its
`/64`) are kept in memory for 30 days and end with a restart: wrong passwords typed elsewhere then do
not close the page for that person (`docs/web-api.md` «Sign-in limits»). The purpose is the protection
of sign-ins; nobody is shown them, and they are deleted with the data of the account.

The open sessions of the admin panel and of the user page are kept in memory with the address of the last
action, the name of the browser and of its system, the time of the sign-in and of the last action. They
end with the session, at the latest after `session_max`, or with a restart. The purpose is the protection
of the account: the person sees where it is open and ends a session (SPEC §42.14). Nobody else is shown
them; the `User-Agent` header is kept nowhere: the web container passes on two codes only.

The systems of the organization that show people the requests (tokens with `approvals:read` or
`approvals:decide`, [trusted-system.md](trusted-system.md)) are recipients of personal data. The notice and
the register name each of them with what it gets: what it knows the person by, the `fields` of its token,
the application, the address and the time of the sign-in. The copy of data lists those that show the
requests of that person, and since when a system the person connected is connected. The connections are
kept in the store until the person ends them, the 2FA is reset, the system leaves the configuration or the
data of the account are deleted. Requests handed to a system are not written to the journal of actions
with personal data, as sign-ins to applications are not: the system is a recipient of the notice.

**Turning the confirmation on for the first application, or off for the last one, a new system, a system
that is gone and other data for one put the published notice out of date**: publish the next one on the
page «Personal data».

## Data breaches

Every breach of the security of personal data is recorded in the journal, also one that needs
no notification. A record holds what happened, when the controller learned of it, what data and
whose, how many people (an estimate when unknown), the effects, the measures, the decisions on
notifying the supervisory authority and the people, and why.

- The 72-hour countdown runs from the time of learning: it is the term of the notification of
  the supervisory authority under the GDPR, for the cases the GDPR covers. The law of Ukraine
  sets no duty to notify the Commissioner of a breach.
- When a breach is recorded, the notification channels get `breach_created`; when less than 24
  hours of the countdown of an open breach are left, `breach_reminder` once. Both are in the
  default events of a channel. No event carries the content of a record. From the time of the
  reminder until the breach is closed the admin panel and `aldapctl status` show an alert.
- Once the countdown has ended, the page of an open breach asks to notify the authority
  without further delay and to record the reasons for the delay in «Reason for the decision».
- A breach is closed with a summary: what was done and changed so that it does not happen
  again. A closed breach can still be corrected and cannot be closed again.
- The records are kept for `breach_log_days` after a breach is closed.

## Register of processing

The register of processing activities is a Markdown document built from the settings: the
controller with its registered address and the contact, the purposes and the ground, the categories of people and data, the
recipients, the transfer abroad with the countries and the grounds, the terms (the scheduled copies of the store, the sign-in history while it is kept and the trusted browsers included), the log of actions with personal data and how it is
kept, the administrators of the admin panel with their roles (the emergency administrator
included), the security measures. It is exported in the admin panel (in the language of the page,
with a 2FA code) or with `aldapctl privacy register --lang en|uk`. Every export is recorded;
the compliance page asks for a new one once the settings change.

## Compliance

The tab «Compliance» lists what the administrator fills in or confirms. Each item is «Done»,
«Action needed» or, for the backup, «Not marked», with what is missing and a link to the
place of the fix. The page only shows the state.

1. The name of the controller, its registered address and the contact for personal data questions are set.
2. The notice is published and not out of date.
3. The terms are set (always: the defaults apply).
4. The check of passwords against known leaks is on (not in `proxy`).
5. The register was exported after the last change of the settings.
6. There are requests whose term is near or has ended.
7. The store is backed up: with scheduled copies (`[store.backup]`, docs/vault.md «Scheduled
   copies») the item is marked by itself and asks for an action when the last successful copy is
   older than twice the interval; without them the application cannot see this, so the
   administrator marks it once.
8. No open data breach has an ended 72-hour countdown.
9. Every recipient of data has a place («Recipients and countries»).
10. Everyone who can sign in to the user page has read the version of the notice in force.
11. The events are kept for at least 365 days, and a copy of them goes to another system
    (`[events.syslog]` or `[[events.webhook]]`).

## What the section does not do

Insigno does not decide on the legal ground, does not send letters to people, does not notify the
supervisory authority, does not clean backup copies of the store or logs kept outside it, and
does not record each LDAP read of an application. What the company does itself is listed in
[legal.md](legal.md) «What the company does outside the application».
