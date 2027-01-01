# Web interface mockups

Static pages that show how the admin panel and the user page look (`SPEC.md` §20–§22).
Every page exists in English (`mockups/en/`) and Ukrainian (`mockups/uk/`). Open a file in a browser;
it follows the system theme. Add `data-theme="light"` or `data-theme="dark"` to `<html>` to pin a theme.

## What is the reference and what is not

| Reference | Not a reference |
|---|---|
| Colours, sizes, spacing, order of elements, states | The markup structure of the `admin-*` files |
| Every text, in both languages | Inline `style` attributes of the `admin-*` files: the product uses one stylesheet with classes and no inline styles |
| Which hints, warnings and actions a page has | The open state of the menu: in the product it is a `<details>` element |
| Behaviour at phone width and at desktop width | Sample data: names, addresses, numbers, dates and the link are examples |

The mockups use only features that work in the supported browsers (`SPEC.md` §20.6).

The files `portal-*.html` have the markup of the product and use its style sheet
(`internal/web/ui/static/aldap.css`), so they always have its look; what a page keeps hidden, its scripts and the
addresses of its forms are left out. The values of the look are in `docs/portal-look.md`. The attributes
`data-color` and `data-background` of `<body>` take every value of that document.

## Pages

| File | What it shows |
|---|---|
| `portal-sign-in.html` | User page: sign-in |
| `portal-sign-in-error.html` | Sign-in after a failed attempt: one message for every cause |
| `portal-sign-in-unavailable.html` | Sign-in while the directory refuses the service account: the same message for every name |
| `portal-sign-in-transition.html` | Sign-in during the transition period (hint about the current work password) |
| `portal-set-password.html` | Set a password: user name and the code from the link, typed by hand |
| `portal-set-password-from-link.html` | The same page opened from a password link: the code is filled in |
| `portal-new-password.html` | New password: rules, generator, repeat |
| `portal-new-password-words.html` | Generator result, kind «words» |
| `portal-new-password-chars.html` | Generator result, kind «random characters» |
| `portal-account.html` | Account page after sign-in |
| `portal-account-menu.html` | The language and theme menu, open |
| `portal-account-install.html` | Account page with `[web.portal] install`, in a browser that is ready to install it |
| `portal-sign-in-code.html` | Sign-in, second step: the 2FA code of an account with a connected authenticator app |
| `portal-change-password.html` | Change of the password: the current password, the 2FA code, the new password |
| `portal-connect-app.html` | Connecting an authenticator app: QR code, key, confirmation with the password and a 2FA code |
| `portal-sign-in-no-code.html` | Sign-in of an account with a role in the admin panel and no authenticator app connected with a link |
| `portal-account-admin.html` | Account of an administrator: the app connected with a link, no own connection |
| `portal-account-merged.html` | The same after the two 2FA records became one: the notice |
| `admin-sign-in.html` | Admin panel sign-in, directory account in `vault` and `standalone`: the admin panel password, no mode |
| `admin-sign-in-proxy.html` | Admin panel sign-in, directory account in `proxy`: the work password |
| `admin-sign-in-emergency.html` | Admin panel sign-in, emergency administrator |
| `admin-sign-in-stopped.html` | Admin panel sign-in while the directory refuses the service account, after a right admin panel password and 2FA code |
| `admin-link.html` | Admin panel link: user name and the code from the link |
| `admin-link-password.html` | Admin panel link, the admin panel password; with an app connected with a link also a 2FA code |
| `admin-link-app.html` | Admin panel link, the authenticator app |
| `admin-account.html` | «Your admin panel sign-in»: change of the admin panel password, the authenticator app |
| `admin-admins.html` | Administrators: a table per role with the admin panel password, the app and the last sign-in; «Lost access» |
| `admin-overview.html` | Overview with a held directory snapshot |
| `admin-overview-menu.html` | Overview with the language and theme menu open |
| `admin-overview-servers.html` | Overview with the cause of each server state and «Check now», backups and the TLS key exchange of the last day |
| `admin-overview-refused.html` | Overview of the emergency administrator while the directory refuses the service account |
| `admin-users.html` | Users list with the link to the list of the age of passwords |
| `admin-user.html` | User card |
| `admin-user-actions.html` | User card with the block form open and a created password link |
| `admin-licenses.html` | Licences of the admin panel, opened from the bottom line; no menu item is current |
| `admin-users-standalone.html` | Users list in mode `standalone`: the link to the list of the age of passwords and the button to create a user |
| `admin-directory.html` | Directory (`standalone`): the tree of units, the entries of the chosen unit, actions on the selected users |
| `admin-directory-unit.html` | The same page with the form to rename or move a unit and the warning about the change of the DN |
| `admin-user-new.html` | New user of the own directory |
| `admin-user-new-error.html` | The same form after a refused save: the input is kept, the error is named next to the field |
| `admin-user-edit.html` | Change of the details of a user |
| `admin-user-dn.html` | Check of a change of the DN before saving: a new user name or another unit |
| `admin-user-standalone.html` | User card in `standalone`: access, details, groups, SSH keys, Linux, deletion |
| `admin-user-standalone-actions.html` | The same card with the form for a new SSH key and the confirmation of the deletion open, within 5 minutes of the last 2FA check |
| `admin-user-deleted.html` | Card of a user marked for deletion, with the restore |
| `admin-bulk-confirm.html` | Confirmation of an action on the selected users, with the list and, after 5 minutes from the last 2FA check, a 2FA code |
| `admin-groups.html` | Groups of the own directory |
| `admin-group.html` | A group: details, the groups it is a member of, members, deletion, history |
| `admin-group-new.html` | New group |
| `admin-fields.html` | Custom fields of users and groups; deleted fields with the restore |
| `admin-field-new.html` | New custom field |
| `admin-field.html` | Change of a custom field; its deletion |
| `admin-field-confirm.html` | Confirmation of a new type of a field that has values |
| `portal-account-standalone.html` | Account page in `standalone`: SSH keys and the details the user changes |
| `portal-add-key.html` | New SSH key, confirmed with the password and the 2FA code |
| `portal-remove-key.html` | Removal of an SSH key, confirmed the same way |
| `portal-details.html` | Change of the details the user changes, confirmed the same way |
| `admin-import.html` | Import (`standalone`) after an import: from the directory server of the configuration, from a file, the last day of keeping passwords at sign-in and the counts of moved users |
| `admin-import-report.html` | Report of the check of an import from a file: counts, skipped entries with the reason, fields that are not moved, passwords, updated and created entries; the confirmation with a 2FA code |
| `admin-user-moved.html` | Card of a moved user whose password was kept at sign-in and does not meet the password rules |
| `admin-settings-nt-hash.html` | Settings with the section of NT hashes (`vault`, `standalone`); of the editable sections only the first is shown |
| `portal-new-password-required.html` | New password right after signing in, for a password that does not meet the password rules |
| `portal-notice.html` | Data processing notice right after signing in: until «I have read it» the user page offers only the notice and «Sign out» |
| `portal-notice-read.html` | The notice in force after it was read, at the address `/notice`: no buttons |
| `portal-set-password-notice.html` | The notice in the password link flow, before «New password» |
| `portal-account-privacy.html` | Account page with the banner of an answer, the blocks «Data requests» and «Changes of your data», and the link to the notice in the bottom line |
| `portal-request-new.html` | New data request: four kinds, one of them already waiting for an answer; the comment |
| `portal-request.html` | A request just sent: the date by which the answer appears |
| `portal-request-answer.html` | An answered request: a refusal with the answer of the administrator, the contact and the right to complain |
| `portal-request-copy-refused.html` | A request for a copy refused because the identity could not be confirmed |
| `portal-copy-download.html` | The copy of data is ready: one download with the password and the 2FA code |
| `copy-of-data.html` | The downloaded copy of data itself: one HTML file without styles, scripts and external resources |
| `admin-privacy-requests.html` | Personal data, «Requests»: requests waiting for an answer with both terms |
| `admin-privacy-request.html` | A request to correct data: the answer and the decision «Done» or «Refused» |
| `admin-privacy-request-copy.html` | A written request for a copy: the language of the copy, the 2FA code, «Form the copy» or the refusal |
| `admin-privacy-request-copy-ready.html` | The copy of a written request is formed: until when it can be downloaded, each download with the 2FA code |
| `admin-privacy-request-letter.html` | Registering a written request |
| `admin-privacy-planned.html` | Personal data, «Planned deletion»: a held deletion, the next 7 days, the form to postpone |
| `admin-privacy-planned-held.html` | A held deletion: the list of the pass, the 2FA code and the confirmation |
| `admin-privacy-breaches.html` | Personal data, «Data breaches»: the list with the 72-hour countdown |
| `admin-privacy-breach.html` | A data breach: facts, decisions on notifying, closing with a summary |
| `admin-privacy-breach-new.html` | Recording a data breach: the form of the facts with the time of learning set to now (derived from `admin-privacy-breach.html`) |
| `admin-privacy-breach-closed.html` | A closed data breach: the date and the summary, the facts still correctable (derived from `admin-privacy-breach.html`) |
| `admin-privacy-compliance.html` | Personal data, «Compliance»: the checklist and the export of the register of processing |
| `admin-privacy-notice.html` | Personal data, «Notice»: an out-of-date notice, the text of the administrator in two languages, the sections built automatically, publishing, the export of acknowledgements |
| `admin-privacy-notice-preview.html` | Personal data, preview of the next version of the notice as people will see it, with the choice of language (composed of `portal-notice-read.html` in the frame of the admin panel) |
| `admin-settings-privacy.html` | Settings with the section of personal data; of the editable sections only this one is shown |
| `admin-user-log.html` | User card with the section «Log of actions with personal data»; of the card only the heading and this section are shown |
| `portal-account-apps.html` | Account page with the section «Passwords of applications»: an application with a generated password that takes only it, and one with a password the user chooses, not set yet |
| `portal-app-password-new.html` | A new generated password of an application that already has one: the current one stops working; confirmed with the password and the 2FA code |
| `portal-app-password-shown.html` | The generated password, shown once, with «Copy» and «Done» |
| `portal-app-password-own.html` | A password of an application the user chooses: the password and the 2FA code, the password rules, the generator, the new password and the repeat |
| `portal-app-password-revoke.html` | Revocation of the password of an application, confirmed with the password and the 2FA code |
| `admin-user-app-passwords.html` | User card with the section «Passwords of applications» as the role `operator` sees it: how each password was set, when it was set and last used, a password the application no longer takes, the revocation of one confirmed open |

In `standalone` the menu of the admin panel has «Directory», «Groups», «Fields» and «Import» after «Users»; in `proxy` and
`vault` these pages do not exist. The mockups show the role `admin`: an `operator` sees no actions on units, groups and
fields and cannot delete or restore a user; a `viewer` sees no actions. An action on the selected users (deleting or
disabling) and a deletion of a user, a group, a unit or a field ask for a 2FA code when the last 2FA check was more
than 5 minutes ago; the field of the code is on the confirmation itself, with no separate page before it. Until then
the header counts down the time left («No 2FA code needed for 4:12»). `admin-user-standalone-actions.html` shows a
confirmation within the 5 minutes, `admin-bulk-confirm.html` one after them. On the user page the 2FA code field is shown
only when an authenticator app is connected; the SSH keys only with `[directory.posix] self_service_keys = true`,
the details only when a field has the property «The user changes it». The format of a date field follows the
language of the browser.

In `vault` and `standalone` the menu of the role `admin` has «Personal data» before «Settings»; the page has its own
row of sections: «Requests», «Planned deletion», «Data breaches», «Notice», «Compliance». The roles `operator` and
`viewer` have neither the menu item nor the section «Log of actions with personal data» of the user card. The mockups of
these pages show the menu with the item; the other mockups show it without. Forming a copy, exporting the register of
processing and exporting acknowledgements ask for a 2FA code every time. «Settings» and «Notice» show the editable
fields of the permission group `privacy` (SPEC §32.11); without it the same pages show the values only. On the user page the link «Data processing
notice» is the first link of the bottom line of every page; the other mockups of the user page show the bottom line
without it. The bottom line of the user page has no «Licences» (SPEC §32.7).

The lettering, the mark and their places follow SPEC §41.2 and `docs/brand.md`; the mockups in `stage-31/` keep the
header they were drawn with.

## Stage 31: pages not built yet

`mockups/stage-31/en/` and `mockups/stage-31/uk/` hold the new and changed pages of Stage 31 (`SPEC.md` §32) under the same rules as the other mockups.
The part that builds a page copies its file into `mockups/en/` and `mockups/uk/`, in place of the file of the same name where there is one, and the tests compare the page with it; the files of 31d, 31e, 31f and 31g are there. The pages of 31f are drawn into the existing mockups with their sample data (`admin-users.html`, `admin-users-standalone.html`, `admin-user.html`, `admin-user-actions.html`), and the date of birth is in every mockup of the form and of the card of a user of `standalone`. The overview of 31e is drawn there as `admin-overview-servers.html`, next to the overview with a held snapshot. The list of applications of 31g is drawn from `admin-apps.html` with the same sample data; its forms have the path at the top, as the page of an application has.
In the Ukrainian texts the web interface of administrators is «адмінпанель» (§32.8).

| File | Part | What it shows |
|---|---|---|
| `admin-sign-in.html` | 31d | Admin panel sign-in with a directory account in `vault` and `standalone`: no mode before sign-in, the admin panel password (§32.2, §32.6); in place of `admin-sign-in-vault.html` |
| `admin-sign-in-proxy.html` | 31d | The same in `proxy`: the work password |
| `admin-sign-in-emergency.html` | 31d | Sign-in of the emergency administrator without the mode |
| `admin-sign-in-stopped.html` | 31e | Sign-in while the directory refuses the service account, after a correct admin panel password and 2FA code (`vault`, `standalone`); `proxy` keeps the common refusal |
| `admin-link.html` | 31d | Sign-in with a link from an administrator: user name and the code from the link |
| `admin-link-password.html` | 31d | Step 1: the admin panel password; when the authenticator app is already connected, the step also asks for a 2FA code |
| `admin-link-app.html` | 31d | Step 2: the authenticator app, one for everything; skipped when an app is connected with a link |
| `admin-account.html` | 31d | «Your admin panel sign-in», opened from the name in the header: change of the admin panel password, the authenticator app |
| `admin-overview.html` | 31e | Overview: the cause of each server state and «Check now», backups, TLS key exchange, the weaker settings of §32.3, §32.4 and `disabled_filter` |
| `admin-overview-refused.html` | 31e | Overview of the emergency administrator while the directory refuses the service account |
| `admin-users.html` | 31e–31f | Users: the column and the filter of applications, the first two fields of `user_fields` under the user name |
| `admin-user.html` | 31f | User card: data from the directory, applications and how the user is included, the origin of 2FA |
| `admin-user-admin.html` | 31d–31e | Card of an account with a role and no applications: admin panel sign-in, the link, the reset of the app |
| `admin-admins.html` | 31d–31e | Administrators: a table per role with the admin panel password and the app, «Lost access» |
| `admin-apps.html` | 31f | Applications: names lead to the page of an application; the tab of technical logins |
| `admin-app.html` | 31f | Page of an application: who is included, people, fields, the transition period, the technical login, every key and where it comes from. The explanation of `approve_mode` (0.72.0), shown until the administrator closes it, is not drawn |
| `admin-tech-accounts.html` | 31f | Technical logins of all applications |
| `admin-user-edit.html` | 31f | `standalone`: the date of birth in the form of a user |
| `admin-user-standalone.html` | 31f | `standalone`: the date of birth on the card |
| `admin-apps-console.html` | 31g | Applications with `console_apps = true`: creation, where each comes from, what the admin panel may change |
| `admin-app-new.html` | 31g | New application; a stale 2FA check asks for the code on its own page, as every sensitive action does |
| `admin-app-edit.html` | 31g | Changes of an application of the file with `console = "edit"`: values over the file, the return to the file |
| `admin-app-password.html` | 31g | The technical password, shown once |
| `admin-settings.html` | 31g | Settings: groups the admin panel may change and groups read only, a value that does not apply, the pinned notice, the subtitle of the user page. Not copied: the page keeps the layout of `mockups/*/admin-settings*.html` and marks a group the admin panel may not change with «Read only» and the value saved earlier under the value in force |
| `portal-sign-in.html` | 31d | User page: the organisation and the subtitle as one link, the subtitle of `vault`, no «Licences» |
| `portal-sign-in-unavailable.html` | 31e | Sign-in while the directory refuses the service account (`vault`, `on_service_refusal = "stop"`): the same message for every name, before the name is looked up |
| `portal-sign-in-no-code.html` | 31d | Sign-in of an account with a role and no authenticator app |
| `portal-account.html` | 31d | Account page with the new header and bottom line |
| `portal-account-admin.html` | 31d | Account of the selection of administrators: the app connected with a link, no own connection |
| `portal-account-merged.html` | 31d | The same after two 2FA secrets became one: the banner |

In `standalone` the subtitle of the user page is «Робочий обліковий запис» / "Work account". The user page has no licences page (§32.7).

## Colours

The colours of the admin panel; those of the user page are in `docs/portal-look.md`. One set of CSS variables; the
dark values apply when the system theme is dark or the dark theme is chosen.

| Variable | Light | Dark | Used for |
|---|---|---|---|
| `--bg` | `#f4f5f7` | `#0e1116` | page background |
| `--surface` | `#ffffff` | `#171b22` | cards, fields, top bar |
| `--fill` | `#eef0f3` | `#1f242d` | quiet blocks, selected menu item, neutral chips |
| `--line` | `#c9ced6` | `#343c49` | decorative borders and dividers |
| `--field` | `#7a8594` | `#6b7686` | borders of fields and buttons (3:1 against the background) |
| `--text` | `#15181d` | `#e8ebf0` | text |
| `--muted` | `#57606c` | `#a3adba` | secondary text, hints |
| `--accent` | `#1d4ed8` | `#8ab4ff` | primary buttons, links |
| `--on-accent` | `#ffffff` | `#0b1220` | text on the accent colour |
| `--ok` | `#0b6b3a` | `#6fd3a0` | success text and icons |
| `--ok-bg` | `#e3f4ea` | `#12301f` | success chip background |
| `--warn` | `#8a4b00` | `#f5b55c` | warning text and icons |
| `--warn-bg` | `#fff1dc` | `#33260f` | warning background |
| `--bad` | `#a3211a` | `#ff9d94` | error and block text and icons |
| `--bad-bg` | `#fde8e6` | `#3a1614` | error background |

## Layout rules

- Top bar on every page: the name on the left (the organisation on the user page, the product and the mode in the admin panel), one menu button with three dots on the right. The menu holds the language and the theme and nothing else.
- User page: one column. A form is a card at most 440 px wide; the account is a column of at most 620 px with groups of rows. The sizes are in `docs/portal-look.md`.
- Admin panel: navigation on the left, content on the right; on a narrow screen the navigation moves above the content; wide tables scroll inside their own block.
- Bottom line of the admin panel on every page after sign-in: the version of the service and the «Licences» link, across the whole width under the navigation and the content, 14 px, colour `--muted`, a `--line` border on top. When the admin panel has another version, it is shown too. The sign-in pages have no bottom line.
- Bottom line of the user page: the data processing notice when there is one and «Rules of use» when an address is set. No version and no «Licences».
- A field has a label, an optional hint between the label and the field and a height of 52 px (44 px in the admin panel). Buttons and links are at least 44 px high.
- A state is never shown by colour alone: every chip has an icon and a text.
- The password field has an eye button inside it; the eye is crossed out while the password is visible.
- Fonts: the system font stack; a monospace stack for user names, addresses, links and generated passwords.

## Terms

| English | Ukrainian |
|---|---|
| password link | посилання для встановлення пароля |
| code from the link | код із посилання |
| 2FA code | 2FA-код |
| authenticator app | застосунок-автентифікатор |
| directory | каталог |
| blocked here | заблоковано тут |
| temporary lock | тимчасове блокування |
| directory copy | копія каталогу |
| password storage | сховище паролів |
| licences | ліцензії |
| rules of use | правила користування |
| unit | підрозділ |
| user name | імʼя користувача |
| marked for deletion | позначено на видалення |
| custom field | власне поле |
| SSH key | ключ SSH |
| public key | відкритий ключ |
| security key | апаратний ключ безпеки |
| home folder | домашня тека |
| login shell | командна оболонка |
| remove (a key, a member, a group of a user) | прибрати |
| delete (a user, a group, a unit, a field) | видалити |
| import | імпорт |
| check (of an import) | перевірка |
| directory server (the source of an import) | сервер каталогу |
| moved user | перенесений користувач |
| must change the password | мусить змінити пароль; потрібно змінити |
| NT hash | NT-хеш |
| data processing notice | повідомлення про обробку даних |
| I have read it | прочитано |
| data request | запит щодо даних |
| copy of data | копія даних |
| changes of your data | зміни ваших даних |
| log of actions with personal data | журнал дій з персональними даними |
| grace period | строк на помилку |
| anonymise | знеособити |
| planned deletion | заплановане видалення |
| data breach | інцидент з даними |
| controller (of personal data) | володілець (персональних даних) |
| written request | письмовий запит |
| password of an application | пароль застосунку |
| revoke (a password of an application) | відкликати |
| password age | строк дії пароля |
| expires soon (the age of a password) | строк дії спливає |
| expired (the age of a password) | строк дії сплив |
| server permission | дозвіл сервера |
| request code (of the server permission) | код запиту |
| extend (the server permission) | продовжити |
| configuration of the service | конфігурація сервісу |
| set (a secret, without its value) | задано |
| draft (of changes of the configuration) | чернетка |
| apply (a draft) | застосувати |
| value of the admin panel | значення адмінпанелі |
| value of the file | значення файлу |
| return to the value of the file | повернути значення файлу |
| diverged (a key of a draft) | розійшовся |
| works after a restart | діє після перезапуску |

The bare word «code» is not used: it is always a 2FA code, the code from a password link or the
request code.
«Remove» takes away a key or a membership; «Delete» marks an entry for deletion or deletes it.
