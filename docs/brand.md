# Name, mark and lettering

SPEC §41. This document holds the drawings and their sizes: the mark, the lettering and the icons of the tab.
Where they stand and what the texts say is in SPEC §41; the colours of the user page are in `portal-look.md`.

## Name

| Where | Name |
|---|---|
| user page, notifications, documents | Insigno |
| admin panel | Insigno ALDAP |
| commands, containers, settings keys, variables, the module, the repository | `aldap` (unchanged) |

The name is the same in both languages and is not translated. In running text it is written «Insigno» in the
font of the text; the lettering below is used only in the places SPEC §41.2 lists.

## Mark

A person in a doorway: a head and shoulders inside an arch, which also reads as the letter «i». The square is
64 × 64; `C` is the colour of the tile and `W` the colour of the figure.

Full drawing, for 40 px and larger:

```
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<rect width="64" height="64" rx="15" fill="C"/>
<path d="M13 64V31a19 19 0 0 1 38 0v33z" fill="W"/>
<circle cx="32" cy="31" r="7.5" fill="C"/>
<path d="M19.5 64v-6.5a12.5 12.5 0 0 1 25 0V64z" fill="C"/>
</svg>
```

Simplified drawing, for 16 to 48 px (thicker arch, larger head):

```
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<rect width="64" height="64" rx="15" fill="C"/>
<path d="M12 64V28a20 20 0 0 1 40 0v36z" fill="W"/>
<circle cx="32" cy="28" r="8" fill="C"/>
<path d="M20 64v-8a12 12 0 0 1 24 0v8z" fill="C"/>
</svg>
```

| Place | Drawing | Size | `C` | `W` |
|---|---|---|---|---|
| header of the user page after sign-in | full | 40 px | fill of the main button of the page | text of the main button |
| header of the admin panel after sign-in | full | 40 px | colour of the text | colour of the surface |
| tab icon of the user page | simplified | see «Icons» | `#2457d6` | `#ffffff` |
| tab icon of the admin panel | simplified | see «Icons» | `#1d1d1f` | `#ffffff` |

- In a header the mark follows the style, the colour and the theme in force, like the main button next to it.
- The icons of the tab are fixed: they do not follow `web.portal.color`, the style or the theme.
- In a page the mark is decoration: hidden from screen readers, the name is given by the lettering next to it.
- The mark never stands on a page before sign-in.

## Lettering

Outlines of the word set in Unbounded, weight 500. The font itself is not part of the product: only these
outlines are, inside the pages. The height of a capital letter is 750 units; the path is filled with the colour
of the text (`currentColor`).

«Insigno» (letter spacing −0.02 em), `viewBox="77 -807 4210 987"`, `role="img"`, `aria-label="Insigno"`:

```
M77 -750H247V0H77ZM339 -569H506L542 -352V0H375V-377ZM759 -584Q840 -584 897 -551.5Q954 -519 984 -459Q1014 -399 1014 -316V0H847V-291Q847 -368 810 -407.5Q773 -447 702 -447Q654 -447 617.5 -425.5Q581 -404 561.5 -366Q542 -328 542 -275L487 -304Q497 -394 535 -456Q573 -518 631 -551Q689 -584 759 -584ZM1735 -179Q1735 -118 1699.5 -74Q1664 -30 1594 -7.5Q1524 15 1423 15Q1319 15 1242 -10.5Q1165 -36 1122 -83Q1079 -130 1076 -192H1246Q1252 -164 1276 -143.5Q1300 -123 1338.5 -112Q1377 -101 1428 -101Q1499 -101 1535.5 -117Q1572 -133 1572 -165Q1572 -188 1546.5 -200Q1521 -212 1453 -218L1347 -226Q1252 -234 1196 -258Q1140 -282 1116.5 -318.5Q1093 -355 1093 -399Q1093 -460 1131 -501Q1169 -542 1237.5 -563Q1306 -584 1396 -584Q1488 -584 1560 -559Q1632 -534 1675.5 -490Q1719 -446 1725 -388H1555Q1551 -409 1532.5 -427.5Q1514 -446 1479 -458Q1444 -470 1388 -470Q1325 -470 1291 -455.5Q1257 -441 1257 -412Q1257 -392 1278 -379.5Q1299 -367 1356 -362L1494 -351Q1586 -343 1639 -320.5Q1692 -298 1713.5 -262Q1735 -226 1735 -179ZM1811 -575 1894 -559 1978 -575V0H1811ZM1894 -634Q1849 -634 1820.5 -657.5Q1792 -681 1792 -720Q1792 -760 1820.5 -783.5Q1849 -807 1894 -807Q1940 -807 1968 -783.5Q1996 -760 1996 -720Q1996 -681 1968 -657.5Q1940 -634 1894 -634ZM2590 -141V-240L2596 -261V-385L2590 -406V-569H2757V-152Q2757 -44 2709.5 30Q2662 104 2578 142Q2494 180 2383 180Q2305 180 2239.5 160Q2174 140 2111 99V-32Q2172 15 2238.5 35Q2305 55 2373 55Q2478 55 2534 6Q2590 -43 2590 -141ZM2331 -52Q2252 -52 2189.5 -85Q2127 -118 2091 -178Q2055 -238 2055 -318Q2055 -398 2091 -457.5Q2127 -517 2189.5 -550.5Q2252 -584 2331 -584Q2391 -584 2440.5 -565.5Q2490 -547 2529.5 -517Q2569 -487 2596 -451.5Q2623 -416 2637.5 -380.5Q2652 -345 2652 -316Q2652 -279 2629.5 -233Q2607 -187 2565 -146Q2523 -105 2464 -78.5Q2405 -52 2331 -52ZM2386 -170Q2451 -170 2503.5 -205.5Q2556 -241 2596 -318Q2556 -396 2503 -431.5Q2450 -467 2386 -467Q2335 -467 2298.5 -448.5Q2262 -430 2242.5 -396.5Q2223 -363 2223 -318Q2223 -274 2242 -240.5Q2261 -207 2298 -188.5Q2335 -170 2386 -170ZM2833 -569H3000L3036 -352V0H2869V-377ZM3253 -584Q3334 -584 3391 -551.5Q3448 -519 3478 -459Q3508 -399 3508 -316V0H3341V-291Q3341 -368 3304 -407.5Q3267 -447 3196 -447Q3148 -447 3111.5 -425.5Q3075 -404 3055.5 -366Q3036 -328 3036 -275L2981 -304Q2991 -394 3029 -456Q3067 -518 3125 -551Q3183 -584 3253 -584ZM3932 15Q3826 15 3746 -22.5Q3666 -60 3621 -127.5Q3576 -195 3576 -284Q3576 -374 3621 -441.5Q3666 -509 3746 -546.5Q3826 -584 3932 -584Q4038 -584 4118 -546.5Q4198 -509 4242.5 -441.5Q4287 -374 4287 -284Q4287 -195 4242.5 -127.5Q4198 -60 4118 -22.5Q4038 15 3932 15ZM3932 -112Q3990 -112 4031.5 -133Q4073 -154 4095.5 -192.5Q4118 -231 4118 -284Q4118 -338 4095.5 -376.5Q4073 -415 4031.5 -436Q3990 -457 3932 -457Q3875 -457 3833 -436Q3791 -415 3768.5 -376.5Q3746 -338 3746 -284Q3746 -231 3768.5 -192.5Q3791 -154 3833 -133Q3875 -112 3932 -112Z
```

`ALDAP` (no change of the letter spacing), own box `4 -750 4288 750`:

```
M200 -158V-296H720V-158ZM573 -750 924 0H743L436 -681H492L185 0H4L355 -750ZM1175 -750V-75L1098 -150H1661V0H1005V-750ZM2112 -750Q2243 -750 2341.5 -703Q2440 -656 2495 -572Q2550 -488 2550 -375Q2550 -263 2495 -178.5Q2440 -94 2341.5 -47Q2243 0 2112 0H1756V-750ZM1925 -67 1839 -150H2125Q2201 -150 2258.5 -178Q2316 -206 2347 -257Q2378 -308 2378 -375Q2378 -443 2347 -493.5Q2316 -544 2258.5 -572Q2201 -600 2125 -600H1839L1925 -683ZM2790 -158V-296H3310V-158ZM3163 -750 3514 0H3333L3026 -681H3082L2775 0H2594L2945 -750ZM4004 -750Q4093 -750 4158 -719Q4223 -688 4257.5 -632Q4292 -576 4292 -502Q4292 -428 4257.5 -372.5Q4223 -317 4158 -285.5Q4093 -254 4004 -254H3673V-394H3995Q4054 -394 4087.5 -423Q4121 -452 4121 -502Q4121 -553 4087.5 -581.5Q4054 -610 3995 -610H3688L3765 -691V0H3595V-750Z
```

The logo of the admin panel is one drawing of two lines, «Insigno» and under it `ALDAP`, of the same width:
`viewBox="77 -807 4210 1973.4"`, `role="img"`, `aria-label="Insigno ALDAP"`; the first path as it is, the
second with `transform="translate(73.1 1166.4) scale(0.9818)"`.

| Place | Drawing | Height of a capital letter | Size of the drawing |
|---|---|---|---|
| user page, both steps of sign-in: first line of the card | «Insigno» | 28 px | 157.2 × 36.8 px |
| user page, header of every other page | «Insigno» | 13.5 px | 75.8 × 17.8 px |
| admin panel: sign-in page and header after sign-in | two lines | 13 px | 73.0 × 34.2 px |

## Icons

Files of the web container, embedded like the style sheet. The user page and the admin panel have their own sets;
the drawings differ only in the colour of the tile.

| File | Size | Drawing | For |
|---|---|---|---|
| SVG | any | simplified, tile with round corners | tab icon in current browsers |
| PNG | 32 × 32 | the same | tab icon where an SVG icon is not supported |
| PNG | 180 × 180 | simplified, the tile fills the whole square, no round corners, no transparency | icon on the home screen of a phone |
| PNG | 192 × 192 and 512 × 512 | simplified, tile with round corners | installed application (user page only, SPEC §41.5) |
| PNG | 512 × 512, `maskable` | the tile fills the whole square; the figure is scaled to the middle 80 % | installed application on Android (user page only) |

- The PNG files are drawn from the SVG above and kept in the repository; a test checks their size and the
  colours of the tile and the figure.
- An icon has to stay readable on a light and on a dark tab bar: the figure is white on a filled tile in both
  sets, so no media query is needed.

## Licence of the font

Unbounded is under the SIL Open Font License 1.1, Copyright 2022 The Unbounded Project Authors
(`github.com/googlefonts/unbounded`). The licence covers the font; a logo or a drawing made with it is not
covered, so the outlines above need no attribution (OFL FAQ, questions 1.1 to 1.1.2,
`openfontlicense.org/ofl-faq`). No font file is shipped, so the list of third-party licences does not change.
