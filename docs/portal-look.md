# Look of the user page

SPEC §40. This document holds the values of the look: styles, sizes, colours, backgrounds. What may be set and
what may not is in SPEC §40.1; the texts are in SPEC §40.4 and §40.5. The admin panel keeps its own look.

The mockups `docs/ui/mockups/*/portal-*.html` and the style sheet follow these values. Where a mockup and this
document differ, this document is right.

## Styles (`web.portal.style`)

| Value | Name | What it is |
|---|---|---|
| `plain` | Plain / Звичайний | The default. Flat cards on a soft background |
| `glass` | Glass / Скло | Cards of frosted glass on a wall of the chosen colour |

The markup, the order of the elements, the texts and the scripts are the same in both: a style is a set of rules
under an attribute of the page, so a style can be added or taken away without touching the pages. The sections
from «Sizes» to «Backgrounds» describe `plain`; `glass` takes from them the strap and the accents of the colours,
and has the rest in «Glass».

## Principles

- One accent colour. In `plain` it is used for the main button, links inside a card, the strap and the ring of a
  focused element inside a card; in `glass` also for the labels of secondary buttons in the light theme, and the
  ring of an element on the wall has the colour of the text.
- A link outside a card or inside a warning has the colour of the text around it and is underlined, in both
  styles: the accent on a coloured background can be hard to read.
- One main action on a page.
- `plain`: cards without borders and shadows; secondary buttons are grey with the colour of the text, and outside
  a card they have the colour of the card.
- The style, the colour and the background are attributes the server writes on the page from a closed list of
  values. Nothing of them comes from the browser, and there are no inline styles or scripts (SPEC §20.3).
- The rules apply under a class of the user page only, because the style sheet is shared with the admin panel.
- A person's choice of the system, light or dark theme (SPEC §20.5) works with every style, colour and background, both
  through `data-theme` and through `prefers-color-scheme`.
- Allowed CSS is in SPEC §20.6: no `color-mix()`, so the computed colours are listed below as values.
  `mask-image` needs the `-webkit-` form next to it for Chrome 109.
- With `forced-colors: active` the background and the strap are not drawn, and buttons and fields keep a visible
  border.

## Sizes

| Element | Value |
|---|---|
| Font | `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`, 16px/1.5, letter spacing `-0.011em` |
| Header | the lettering and, 4px under it, the name of the organization, 13px; after the sign-in the mark 12px to the left of both; padding 14px 20px; the menu button 44 × 44px at the right |
| Header of the sign-in | name of the organization in the middle, 17px/600; at least 72px high, padding 14px 72px, so a long name wraps and never reaches the menu |
| First lines of the card of the sign-in | in the middle of the card, in both styles: the lettering and, 10px under it, the line `subtitle`, 16px, muted; every line of a long text is in the middle too |
| Card with a form | width up to 440px, 20px from the edges of a phone, radius 28px, padding 32px 24px 28px, gap 20px; on the sign-in 50px above, for the slot of the strap |
| Column of the account | width up to 620px, gap 28px between sections |
| Group of rows | radius 22px, padding 0 20px; a row has 16px above and below; rows are divided by a 1px line |
| Title of the sign-in and of the account | 34px/700, letter spacing `-0.028em` |
| Title of the other pages | 28px/700, letter spacing `-0.025em` |
| Title of a section | 22px/700; of a row 17px/600; of a part of the data processing notice 18px/700 |
| Field | height 52px, radius 14px, border 1px; the hint stands between the label and the field, 14px |
| Main button | height at least 52px, radius 26px, 17px/600, the accent colour |
| Secondary button | height at least 44px, radius 22px, the colour of the fill, weight 500 |
| Block with a password or with rules | radius 18px, the colour of the fill |
| Lower line | 14px, links at least 44px high |

## The strap

On the sign-in only, on both of its steps (the password and the 2FA code): the card hangs on a strap, like a badge.

- Strap: 26px wide, 95px long, bottom corners 4px, in the middle; the upper 55% fades out; it goes 25px into the card.
  The card is 74px below the header.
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
| `grass` | Grass / Трава | `#107e03` | `#ffffff` | `#78cf69` | `#052400` |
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

## Glass (`web.portal.style = "glass"`)

`web.portal.background` has no effect here: every colour has one wall of its own. The accents and the text on
them are those of the table of colours above.

### Layers

1. The wall: the background of the page, four soft spots of the colour over a base.
2. A surface of glass: the card with a form, or a group of rows. It lets the wall through, blurred.
3. On the surface: fields, rows, plates and buttons, filled with white of some opacity, without a blur.

Rules:

- The blur is on the cards and the groups of rows only, never on an element inside another blurred one. The menu
  button, the fields, the buttons and «Sign out» have a fill without a blur. The open menu is opaque.
- The wall is a layer fixed to the window behind the page (`position: fixed`, not `background-attachment: fixed`);
  the page itself has the colour of the base, so no edge shows when the bars of a phone move.
- `backdrop-filter: blur(28px) saturate(115%)`, with the `-webkit-` form next to it for Safari before 18. The
  values are written in the rule itself, not through a CSS variable: with a variable Safari 18 does not blur.
- Only a blur: no refraction by an SVG filter, which Safari and Firefox do not draw.
- No motion except the label of a field, 0.15s, and none with `prefers-reduced-motion: reduce`.

The surface is opaque, in its colour from the tables below, in each of these cases; the page stays whole and legible:

- the browser has no `backdrop-filter`: the glass is written inside `@supports`, the opaque surface outside it;
- `prefers-reduced-transparency: reduce`;
- `prefers-contrast: more`; fields, rows and secondary buttons then also get a border, the last line of «Fills and lines»;
- `forced-colors: active`: as in `plain`, no wall and no strap.

### Sizes

What is not listed is as in `plain`.

| Element | Value |
|---|---|
| Card with a form | radius 34px, padding 28px 16px 16px, on the sign-in 18px 16px 16px; gap 16px |
| Group of rows | radius 26px, padding 0 16px; rows are divided by a 1px line |
| Field | height 60px, radius 18px, padding 20px 16px 0, text 17px |
| Label of a field | inside the field at the left, 16px from the edge: in an empty field 17px in the middle, in a filled or focused one 13px at 9px from the top |
| Hint | under the field: 7px below it, 16px from the edges, 13px/1.38 |
| Main button | height 54px, radius 18px, 17px/600, the accent colour |
| Secondary button | height 44px, radius 14px, 15px/600 |
| «Sign out» | height 54px, radius 18px, 17px/600, the fill of a field |
| Link to setting a password | a row: height at least 60px, radius 18px, 15px/600 with a line of 13px under it, an arrow at the right |
| Block with a password or with rules | radius 18px, padding 16px, the fill of a field |
| Choice of two | radius 18px, inner buttons 44px high with radius 15px |

### Fields

- The order in the markup is one for both styles, so the label can move by CSS alone; `plain` puts the label and
  the hint above the field with a grid. The label stays a `<label>`, the hint stays tied by `aria-describedby`.
- An empty field is found by `:placeholder-shown` with a placeholder of one space: it is never a text of help.
- A field filled by a password manager counts as filled: `:autofill` and `:-webkit-autofill`, each in a rule of
  its own, because a browser drops a rule with a selector it does not know.
- A list, a date and a field of several lines always have the small label.
- The focused field: the fill of focus and a 2px ring of the accent inside. A field in focus scrolls into view
  together with its hint (`scroll-margin`), so the keyboard of a phone does not cover it.
- Warnings and errors keep their opaque colours of the style sheet.

### Fills and lines

`L` is the column «Lines and slot», `D` the column «Shadow» of the colour.

| Name | Light | Dark |
|---|---|---|
| Surface, `S` its colour | `radial-gradient(115% 80% at 50% 52%, rgba(S, .80) 35%, rgba(S, .50) 100%)` | the same with `.78` and `.48` |
| Edge of a surface | `inset 0 1px 0 rgba(255, 255, 255, .95), inset 0 0 0 1px rgba(255, 255, 255, .55)` | the same with `.38` and `.14` |
| Shadow of a surface | `0 24px 60px -16px rgba(D, .38)` | `0 24px 60px -16px rgba(0, 0, 0, .60)` |
| Fill of a field, a plate, a secondary button | `rgba(255, 255, 255, .78)` | `rgba(255, 255, 255, .11)` |
| Fill of a focused field and of the chosen of two | `#ffffff` | `rgba(255, 255, 255, .18)` |
| Fill of a row and of a button on a plate | `rgba(255, 255, 255, .42)` | `rgba(255, 255, 255, .07)` |
| Line around a field, a plate, a button | `rgba(L, .10)` | `rgba(255, 255, 255, .10)` |
| Line between rows | `rgba(L, .13)` | `rgba(255, 255, 255, .13)` |
| Slot of the strap | `rgba(L, .28)` | `rgba(0, 0, 0, .55)` |
| Success | `#07592f` | `#7fe0ae` |
| Error | `#a3211a` | `#ffbdb7` |
| Border with `prefers-contrast: more` | `#86868b` | `#94949b` |
| Label of a secondary button | the accent | the text |

The accent is never a text right on the surface: only on a fill. A link inside a text on the surface or on the
wall has the colour of that text and is underlined.

### Wall

`radial-gradient(75% 33% at 7% 20%, W1, transparent 100%), radial-gradient(75% 35% at 100% 35%, W2, transparent 100%),
radial-gradient(80% 35% at 0% 77%, W3, transparent 100%), radial-gradient(80% 33% at 97% 90%, W4, transparent 100%), base`;
from 640px wide the sizes of the spots are `44% 62%`, `40% 64%`, `42% 60%`, `44% 58%`. The base is
`linear-gradient(180deg, top, bottom)` in the light theme and one colour in the dark one.

Light:

| Value | W1 | W2 | W3 | W4 | Base, top | Base, bottom |
|---|---|---|---|---|---|---|
| `blue` | `#c3d1ee` | `#d7d6ec` | `#d3e3f0` | `#d8ddf1` | `#eff4fd` | `#e8effc` |
| `pine` | `#bfd8cc` | `#c9dddb` | `#dae4d9` | `#d1e3dd` | `#eef6f2` | `#e6f2ec` |
| `grass` | `#c5d7c3` | `#caded5` | `#dee3d4` | `#d4e2d7` | `#f0f5ef` | `#e9f1e8` |
| `graphite` | `#cfd1d5` | `#d8d8db` | `#dfe1e2` | `#dddee0` | `#f3f3f4` | `#edeef0` |
| `ocean` | `#b9d7de` | `#cadbe6` | `#d3e5e3` | `#d0e2e8` | `#ecf5f7` | `#e4f1f4` |
| `violet` | `#d0cdea` | `#dfd3e6` | `#dae0f0` | `#e0dbed` | `#f3f2fb` | `#eeedfa` |
| `plum` | `#e2c9d6` | `#e7d2d5` | `#e7dce8` | `#ead9df` | `#f9f1f5` | `#f7ebf1` |
| `copper` | `#e5cbbe` | `#e3d6c7` | `#eedcd9` | `#eadbd0` | `#faf1ed` | `#f8ece5` |
| `amber` | `#ddcfb8` | `#dbd9c7` | `#ecddd3` | `#e4dece` | `#f7f3ec` | `#f4eee3` |
| `olive` | `#d0d4be` | `#d1dccf` | `#e4e0d4` | `#dbe0d3` | `#f3f4ee` | `#eef0e6` |
| `night` | `#c9d1e4` | `#d8d6e5` | `#d8e2eb` | `#dbddea` | `#f1f3f9` | `#ebeef7` |
| `azure` | `#bcd5e7` | `#cfd9eb` | `#d1e4ea` | `#d3e0ee` | `#edf5fb` | `#e5f0f9` |
| `coffee` | `#dccec5` | `#ddd7ce` | `#e8dedc` | `#e4dcd6` | `#f7f2f0` | `#f4ede9` |

Dark:

| Value | W1 | W2 | W3 | W4 | Base |
|---|---|---|---|---|---|
| `blue` | `#2e3a53` | `#2e2c42` | `#22313c` | `#262a3b` | `#090e19` |
| `pine` | `#294036` | `#1e3432` | `#293228` | `#202f2b` | `#07110c` |
| `grass` | `#303f2e` | `#20342c` | `#2d3124` | `#232f26` | `#0a1009` |
| `graphite` | `#393a3e` | `#2f2f31` | `#2d2f31` | `#2b2b2d` | `#0e0e10` |
| `ocean` | `#234045` | `#20323c` | `#223331` | `#1e2e34` | `#051013` |
| `violet` | `#3a374f` | `#362a3c` | `#292f3c` | `#2d2837` | `#0e0d17` |
| `plum` | `#48333f` | `#3d292c` | `#352b36` | `#35272c` | `#140b10` |
| `copper` | `#4b3529` | `#392d1d` | `#3a2b29` | `#35281f` | `#150c07` |
| `amber` | `#453823` | `#32301d` | `#382c23` | `#302b1d` | `#130d05` |
| `olive` | `#393d2a` | `#283226` | `#322f24` | `#292d22` | `#0e0f07` |
| `night` | `#343a4a` | `#2f2d3b` | `#283038` | `#292b35` | `#0b0e15` |
| `azure` | `#263d4e` | `#262f40` | `#213237` | `#212c38` | `#061016` |
| `coffee` | `#443830` | `#342e25` | `#352d2b` | `#302a24` | `#120d0a` |

### Texts and surfaces

«Text on the wall» is the muted text outside the cards: the line of the header, the name of the account, notes
and the lower line. Titles there have the colour of the text. Three numbers are a colour for `rgba()`.

Light:

| Value | Text | Muted text | Text on the wall | Surface | Shadow | Lines and slot |
|---|---|---|---|---|---|---|
| `blue` | `#10182e` | `#3a4560` | `#1e2943` | `247, 249, 255` | `37, 62, 126` | `28, 47, 95` |
| `pine` | `#122b24` | `#39564e` | `#1e4338` | `247, 255, 252` | `37, 126, 101` | `28, 95, 76` |
| `grass` | `#142b12` | `#3c5639` | `#22431e` | `248, 255, 247` | `46, 126, 37` | `35, 95, 28` |
| `graphite` | `#1b1d22` | `#43464c` | `#2b2e36` | `250, 250, 251` | `74, 79, 89` | `56, 59, 67` |
| `ocean` | `#12272b` | `#395156` | `#1e3d43` | `247, 253, 255` | `37, 112, 126` | `28, 84, 95` |
| `violet` | `#18122b` | `#403956` | `#261e43` | `249, 247, 255` | `57, 37, 126` | `43, 28, 95` |
| `plum` | `#2b1222` | `#56394b` | `#431e35` | `255, 247, 252` | `126, 37, 94` | `95, 28, 70` |
| `copper` | `#2b1b12` | `#564439` | `#432b1e` | `255, 250, 247` | `126, 69, 37` | `95, 52, 28` |
| `amber` | `#2b2212` | `#564c39` | `#43361e` | `255, 252, 247` | `126, 95, 37` | `95, 71, 28` |
| `olive` | `#272b12` | `#505639` | `#3c431e` | `253, 255, 247` | `110, 126, 37` | `82, 95, 28` |
| `night` | `#12192b` | `#394256` | `#1e2943` | `247, 249, 255` | `37, 63, 126` | `28, 47, 95` |
| `azure` | `#12222b` | `#394b56` | `#1e3543` | `247, 252, 255` | `37, 92, 126` | `28, 69, 95` |
| `coffee` | `#2b1b12` | `#564339` | `#432b1e` | `255, 249, 247` | `126, 68, 37` | `95, 51, 28` |

Dark:

| Value | Text | Muted text | Text on the wall | Surface |
|---|---|---|---|---|
| `blue` | `#f5f7ff` | `#c3cce4` | `#e1e7f6` | `17, 23, 46` |
| `pine` | `#f5fefc` | `#cae2db` | `#e1f6f0` | `18, 48, 40` |
| `grass` | `#f6fef5` | `#cde2ca` | `#e4f6e1` | `21, 48, 18` |
| `graphite` | `#f9fafb` | `#d4d5d8` | `#e9ebef` | `31, 32, 36` |
| `ocean` | `#f5fdfe` | `#cadee2` | `#e1f3f6` | `18, 43, 48` |
| `violet` | `#f7f5fe` | `#d0cae2` | `#e6e1f6` | `25, 18, 48` |
| `plum` | `#fef5fb` | `#e2cad9` | `#f6e1ef` | `48, 18, 37` |
| `copper` | `#fef9f5` | `#e2d3ca` | `#f6e9e1` | `48, 29, 18` |
| `amber` | `#fefbf5` | `#e2daca` | `#f6efe1` | `48, 38, 18` |
| `olive` | `#fdfef5` | `#dee2ca` | `#f2f6e1` | `43, 48, 18` |
| `night` | `#f5f8fe` | `#cad1e2` | `#e1e8f6` | `18, 27, 48` |
| `azure` | `#f5fbfe` | `#cad9e2` | `#e1eef6` | `18, 37, 48` |
| `coffee` | `#fef9f5` | `#e2d3ca` | `#f6e9e1` | `48, 29, 18` |

## Contrast

A test reads the values from the style sheet. For `plain` it checks every colour with every background in both
themes:

- text and links at least 4.5:1, on the card and outside it; outside it, against each colour the background is
  made of and against their blends, because a gradient shows both;
- the labels of the buttons and the texts of the warnings at least 4.5:1;
- the border of a field and the ring of a focused element at least 3:1;
- the dark theme chosen by the person and the one of the system have the same values;
- the colours of the style sheet are those of the tables above.

For `glass` it checks every colour in both themes, in the worst place and not in the middle of the card:

- the colour under a text is counted layer by layer: each colour of the wall, W1 to W4 and the base, with the
  saturation of the filter; over it the surface at its lowest, highest and full opacity; over it each fill;
- text on the wall is counted also over the shadow of a card, at half of its opacity: that is what is left of it 8px
  below the card, and nothing stands nearer;
- text, muted text, text on the wall, success, error and labels of buttons on each layer they stand on: at least 4.5:1;
- the ring of a focused element at least 3:1 to the surface, to the field and to the wall;
- the line around a field is not checked: it is decoration. A field is found by its label inside it, which has the
  contrast of a text (WCAG 2.2, 1.4.11), and `prefers-contrast: more` gives a border of at least 3:1.

A value that fails is changed; the limit is not.
