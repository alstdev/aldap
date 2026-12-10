package ui

import (
	"sort"
	"strconv"
	"strings"
)

// Themes of the interface (SPEC §20.5). The system theme follows the
// browser and sets no attribute.
const (
	ThemeSystem = "system"
	ThemeLight  = "light"
	ThemeDark   = "dark"
)

// Themes lists the themes in the order of the menu.
var Themes = []string{ThemeSystem, ThemeLight, ThemeDark}

// KnownLang reports whether the interface has the language.
func KnownLang(lang string) bool {
	for _, l := range Langs {
		if l == lang {
			return true
		}
	}
	return false
}

// PickLang chooses the language: the cookie, then Accept-Language, where
// Ukrainian and Russian mean Ukrainian and anything else means English
// (SPEC §20.4).
func PickLang(cookie, accept string) string {
	if KnownLang(cookie) {
		return cookie
	}
	type pref struct {
		tag string
		q   float64
	}
	var prefs []pref
	for _, part := range strings.Split(accept, ",") {
		tag, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" || len(prefs) >= 32 {
			continue
		}
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil || f < 0 || f > 1 {
				continue
			}
			q = f
		}
		if q > 0 {
			prefs = append(prefs, pref{tag, q})
		}
	}
	sort.SliceStable(prefs, func(i, j int) bool { return prefs[i].q > prefs[j].q })
	for _, p := range prefs {
		primary, _, _ := strings.Cut(p.tag, "-")
		switch primary {
		case "uk", "ru":
			return LangUK
		case "en":
			return LangEN
		}
	}
	return LangEN
}

// PickTheme returns the theme a cookie names; the system theme for any
// other value.
func PickTheme(cookie string) string {
	if cookie == ThemeLight || cookie == ThemeDark {
		return cookie
	}
	return ThemeSystem
}
