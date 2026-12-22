# Look of the user page

SPEC §40. This document holds the values of the look: sizes, colours, backgrounds. What may be set and what
may not is in SPEC §40.1; the texts are in SPEC §40.4 and §40.5. The console keeps its own look.

The mockups `docs/ui/mockups/*/portal-*.html` and the style sheet follow these values. Where a mockup and this
document differ, this document is right.

## Principles

- Flat cards without borders and shadows on a soft background; one accent colour, used for the main button,
  links and the strap only.
- One main action on a page. Secondary buttons are grey with the colour of the text.
- The colour and the background are attributes the server writes on the page from a closed list of values.
  Nothing of them comes from the browser, and there are no inline styles or scripts (SPEC §20.3).
- The rules apply under a class of the user page only, because the style sheet is shared with the console.
- A person's choice of the system, light or dark theme (SPEC §20.5) works with every colour and background, both
  through `data-theme` and through `prefers-color-scheme`.
- Allowed CSS is in SPEC §20.6: no `color-mix()`, so the computed colours are listed below as values.
  `mask-image` needs the `-webkit-` form next to it for Chrome 109.
- With `forced-colors: active` the background and the strap are not drawn, and buttons and fields keep a visible
  border.

## Sizes

| Element | Value |
|---|---|
| Font | `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`, 16px/1.5, letter spacing `-0.011em` |
| Header | name 17px/600, line under it 13px; padding 14px 20px; the menu button 44 × 44px at the right |
| Header of the sign-in | name and line in the middle, padding 14px 72px, so a long name wraps and never reaches the menu |
| Card with a form | width up to 440px, 20px from the edges of a phone, radius 28px, padding 32px 24px 28px, gap 20px |
| Column of the account | width up to 620px, gap 28px between sections |
| Group of rows | radius 22px, padding 0 20px; a row has 16px above and below; rows are divided by a 1px line |
| Title of the sign-in and of the account | 34px/700, letter spacing `-0.028em` |
| Title of the other pages | 28px/700, letter spacing `-0.025em` |
| Title of a section | 22px/700; of a row 17px/600 |
| Field | height 52px, radius 14px, border 1px; the hint stands between the label and the field, 14px |
| Main button | height at least 52px, radius 26px, 17px/600, the accent colour |
| Secondary button | height at least 44px, radius 22px, the colour of the fill, weight 500 |
| Block with a password or with rules | radius 18px, the colour of the fill |
| Lower line | 14px, links at least 44px high |

## The strap

On the sign-in only, on both of its steps (the password and the 2FA code): the card hangs on a strap, like a badge.

- Strap: 26px wide, 95px long, bottom corners 4px, in the middle; the upper 55% fades out; it goes 25px into the card.
- Slot in the card: 64 × 12px, radius 6px, 18px below the edge of the card.
- Both are decoration: hidden from screen readers, without text, sizes fixed in the style sheet.

## Base colours

| Name | Light | Dark |
|---|---|---|
| Page | `#f5f5f7` | `#000000` |
| Card | `#ffffff` | `#1c1c1e` |
| Fill | `#f0f0f3` | `#2c2c2f` |
| Line | `#e2e2e7` | `#38383c` |
| Border of a field | `#86868b` | `#85858b` |
| Text | `#1d1d1f` | `#f5f5f7` |
| Muted text | `#55555c` | `#a6a6ad` |
| Slot of the strap | `#d8d8de` | `#000000` |
| Success | `#0b6b3a` | `#6fd3a0` |

Warnings and errors keep the colours of the style sheet.

## Colours (`web.portal.color`)

| Value | Name | Light: accent | text on it | Dark: accent | text on it |
|---|---|---|---|---|---|
| `blue` | Blue / Синій | `#2457d6` | `#ffffff` | `#8fb2ff` | `#0a1530` |
| `pine` | Pine / Хвоя | `#0c6b50` | `#ffffff` | `#74d1ae` | `#04231a` |
| `grass` | Grass / Трава | `#107e03` | `#ffffff` | `#3fcf2c` | `#052400` |
| `graphite` | Graphite / Графіт | `#1d1d1f` | `#ffffff` | `#f5f5f7` | `#1d1d1f` |
| `ocean` | Ocean / Океан | `#0a6577` | `#ffffff` | `#74cbdc` | `#03222a` |
| `violet` | Violet / Фіалка | `#5b3cc4` | `#ffffff` | `#b9a6ff` | `#1a0f45` |
| `plum` | Plum / Слива | `#8c2a68` | `#ffffff` | `#f0a0cf` | `#3a0a29` |
| `copper` | Copper / Мідь | `#a3450f` | `#ffffff` | `#ffb088` | `#3b1500` |
| `amber` | Amber / Бурштин | `#805300` | `#ffffff` | `#f3c55c` | `#2e1d00` |
| `olive` | Olive / Олива | `#55650f` | `#ffffff` | `#c4d66e` | `#1d2400` |
| `night` | Night / Ніч | `#22345f` | `#ffffff` | `#a9bdf0` | `#0d1838` |
| `azure` | Azure / Лазур | `#0769a5` | `#ffffff` | `#7cc6f5` | `#00233a` |
| `coffee` | Coffee / Кава | `#6d4631` | `#ffffff` | `#dcb59d` | `#2c1508` |

Tints of the background, by theme:

| Value | Light 1 | Light 2 | Light 3 | Dark 1 | Dark 2 | Dark 3 |
|---|---|---|---|---|---|---|
| `blue` | `#c5d8ff` | `#ffe3cf` | `#e4d3ff` | `#1f3672` | `#4a2c33` | `#35205f` |
| `pine` | `#c2e8d6` | `#ffe6cf` | `#cfe0ff` | `#0f3d30` | `#3a2a1c` | `#15294f` |
| `grass` | `#c8f3c0` | `#fff0c4` | `#c3edf5` | `#0e430a` | `#3b3410` | `#0b3a46` |
| `graphite` | `#d6dae4` | `#f4e6da` | `#dce7df` | `#2b2e36` | `#33291f` | `#242c28` |
| `ocean` | `#bfe6ef` | `#ffe6cf` | `#d8d6ff` | `#0d3a46` | `#3a2a1c` | `#25225c` |
| `violet` | `#d9cdff` | `#ffdfe0` | `#c8dfff` | `#34266f` | `#452438` | `#16305c` |
| `plum` | `#f5cde4` | `#ffe8cc` | `#dad4ff` | `#4f1c3d` | `#45301b` | `#2c2460` |
| `copper` | `#ffd9c2` | `#fff0c9` | `#ffcfd4` | `#4a2410` | `#3d3212` | `#4a1c28` |
| `amber` | `#ffe7ad` | `#ffe0d0` | `#ffd4b8` | `#453205` | `#43261a` | `#4a2410` |
| `olive` | `#e2ebb8` | `#ffe9cb` | `#c4e8d2` | `#333d0c` | `#3d2c16` | `#103d2c` |
| `night` | `#cdd7ef` | `#f6e3da` | `#dfd2f6` | `#1d2b54` | `#3a2a2c` | `#2f2257` |
| `azure` | `#c2e2fb` | `#ffe8d2` | `#c4f0e4` | `#0c3a58` | `#3f2c1d` | `#0d4038` |
| `coffee` | `#ecd9cc` | `#fbeecb` | `#f3d2c8` | `#40291c` | `#3b321a` | `#45221a` |

Tones of the background `deep`, by theme:

| Value | Light A | Light B | Light C | Dark A | Dark B | Dark C |
|---|---|---|---|---|---|---|
| `blue` | `#204dbc` | `#6a35c2` | `#122c6b` | `#102760` | `#2a154e` | `#07112b` |
| `pine` | `#0b5e46` | `#0a5a7a` | `#063628` | `#053024` | `#042431` | `#021510` |
| `grass` | `#0e6f03` | `#0a6f6a` | `#083f02` | `#073901` | `#042c2a` | `#031901` |
| `graphite` | `#1a1a1b` | `#3c4658` | `#0f0f10` | `#0d0d0e` | `#181c23` | `#060606` |
| `ocean` | `#095969` | `#2c4aa6` | `#05333c` | `#052d36` | `#121e42` | `#021418` |
| `violet` | `#5035ac` | `#a02f8f` | `#2e1e62` | `#291b58` | `#401339` | `#120c27` |
| `plum` | `#7b255c` | `#6a3bb0` | `#461534` | `#3f132f` | `#2a1846` | `#1c0815` |
| `copper` | `#8f3d0d` | `#8a2c50` | `#522308` | `#491f07` | `#371220` | `#210e03` |
| `amber` | `#714900` | `#9a3d12` | `#402a00` | `#3a2500` | `#3e1807` | `#1a1100` |
| `olive` | `#4b590d` | `#1c6b4a` | `#2b3308` | `#262d07` | `#0b2b1e` | `#111403` |
| `night` | `#1e2e54` | `#4a3a8c` | `#111a30` | `#0f172b` | `#1e1738` | `#070a13` |
| `azure` | `#065c91` | `#0b6f73` | `#043553` | `#032f4a` | `#042c2e` | `#011521` |
| `coffee` | `#603e2b` | `#8a3f3a` | `#372319` | `#311f16` | `#371917` | `#160e0a` |

## Backgrounds (`web.portal.background`)

`1`, `2`, `3` are the tints and `A`, `B`, `C` the tones of the chosen colour in the theme in force; `page` is the
colour of the page.

| Value | Name | Background |
|---|---|---|
| `soft` | Soft / Лагідний | `radial-gradient(95% 460px at 10% -40px, 1, transparent 100%) no-repeat, radial-gradient(85% 460px at 100% -10px, 2, transparent 100%) no-repeat, page` |
| `dawn` | Dawn / Світанок | `radial-gradient(75% 300px at 50% 100%, 2, transparent 100%) no-repeat, radial-gradient(130% 620px at 50% 100%, 1, transparent 100%) no-repeat, page` |
| `halo` | Halo / Сяйво | `radial-gradient(460px 440px at 50% 200px, 1 25%, transparent 100%) no-repeat, page` |
| `aurora` | Aurora / Полярний | `radial-gradient(70% 420px at 0% 120px, 1, transparent 100%) no-repeat, radial-gradient(75% 480px at 100% 40px, 3, transparent 100%) no-repeat, radial-gradient(90% 520px at 75% 100%, 2, transparent 100%) no-repeat, radial-gradient(80% 460px at 0% 100%, 3, transparent 100%) no-repeat, page` |
| `sunset` | Sunset / Захід | `linear-gradient(180deg, 2, 1 45%, 3)` |
| `diagonal` | Diagonal / Діагональ | `linear-gradient(135deg, 1 5%, page 50%, 2 95%)` |
| `pearl` | Pearl / Перламутр | `conic-gradient(from 200deg at 50% 45%, 1, page, 3, 2, page, 1)` |
| `deep` | Deep / Насичений | `radial-gradient(90% 520px at 100% 0%, B, transparent 100%) no-repeat, linear-gradient(200deg, A, C)` |
| `flat` | Flat / Рівний | `page` |

On `deep`, everything outside the cards (header, titles, text, lower line) is `#ffffff`, muted text `#e6e6ec`, and
the strap has the accent of the dark theme. Inside the cards nothing changes.

## Contrast

A test reads the values from the style sheet and checks every colour with every background in both themes:

- text and links at least 4.5:1, on the card and outside it; outside it, against each colour the background is
  made of;
- the border of a field at least 3:1.

A value that fails is changed; the limit is not.
