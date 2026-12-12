# Web interface mockups

Static pages that show how the admin panel and the user page look (`SPEC.md` §20–§22).
Every page exists in English (`mockups/en/`) and Ukrainian (`mockups/uk/`). Open a file in a browser;
it follows the system theme. Add `data-theme="light"` or `data-theme="dark"` to `<html>` to pin a theme.

## What is the reference and what is not

| Reference | Not a reference |
|---|---|
| Colours, sizes, spacing, order of elements, states | The markup structure of the mockup files |
| Every text, in both languages | Inline `style` attributes: the product uses one stylesheet with classes and no inline styles |
| Which hints, warnings and actions a page has | The open state of the menu: in the product it is a `<details>` element |
| Behaviour at phone width and at desktop width | Sample data: names, addresses, numbers, dates and the link are examples |

The mockups use only features that work in the supported browsers (`SPEC.md` §20.6).

## Pages

| File | What it shows |
|---|---|
| `portal-sign-in.html` | User page: sign-in |
| `portal-sign-in-error.html` | Sign-in after a failed attempt: one message for every cause |
| `portal-sign-in-transition.html` | Sign-in during the transition period (hint about the current work password) |
| `portal-set-password.html` | Set a password: user name and the code from the link, typed by hand |
| `portal-set-password-from-link.html` | The same page opened from a password link: the code is filled in |
| `portal-new-password.html` | New password: rules, generator, repeat |
| `portal-new-password-words.html` | Generator result, kind «words» |
| `portal-new-password-chars.html` | Generator result, kind «random characters» |
| `portal-account.html` | Account page after sign-in |
| `portal-account-menu.html` | The language and theme menu, open |
| `portal-sign-in-code.html` | Sign-in, second step: the 2FA code of an account with a connected authenticator app |
| `portal-change-password.html` | Change of the password: the current password, the 2FA code, the new password |
| `portal-connect-app.html` | Connecting an authenticator app: QR code, key, confirmation with the password and a 2FA code |
| `portal-licenses.html` | Licences of the program and of its third-party components |
| `admin-sign-in-vault.html` | Admin panel sign-in, mode `vault`, directory account |
| `admin-sign-in-proxy.html` | Admin panel sign-in, mode `proxy`, directory account |
| `admin-sign-in-emergency.html` | Admin panel sign-in, emergency administrator |
| `admin-overview.html` | Overview with a held directory snapshot |
| `admin-overview-menu.html` | Overview with the language and theme menu open |
| `admin-users.html` | Users list |
| `admin-user.html` | User card |
| `admin-user-actions.html` | User card with the block form open and a created password link |
| `admin-licenses.html` | Licences of the panel: the same list as on the user page, opened from the bottom line; no menu item is current |

## Colours

One set of CSS variables; the dark values apply when the system theme is dark or the dark theme is chosen.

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
- User page: one column, at most 440 px wide; from 640 px of page width the column sits in a card.
- Admin panel: navigation on the left, content on the right; on a narrow screen the navigation moves above the content; wide tables scroll inside their own block.
- Bottom line of the admin panel on every page after sign-in: the version of the service and the «Licences» link, across the whole width under the navigation and the content, 14 px, colour `--muted`, a `--line` border on top. When the panel has another version, it is shown too. The sign-in pages have no bottom line.
- Bottom line of the user page: «Terms of use» when an address is set, and «Licences». No version.
- A field has a label, an optional hint above the field and a height of 48 px (44 px in the admin panel). Buttons and links are at least 44 px high.
- A state is never shown by colour alone: every chip has an icon and a text.
- The password field has an eye button inside it; the eye is crossed out while the password is visible.
- Fonts: the system font stack; a monospace stack for user names, addresses, links and generated passwords.

## Terms

| English | Ukrainian |
|---|---|
| password link | посилання для встановлення пароля |
| code from the link | код із посилання |
| 2FA code | код 2FA |
| authenticator app | застосунок-автентифікатор |
| directory | каталог |
| blocked here | заблоковано тут |
| temporary lock | тимчасове блокування |
| directory copy | копія каталогу |
| password storage | сховище паролів |
| licences | ліцензії |
| terms of use | умови користування |

The bare word «code» is not used: it is always a 2FA code or the code from a password link.
