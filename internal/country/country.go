// Package country names the countries of ISO 3166-1 and says which of them
// data of people may go to without a further ground (SPEC §47.5): the one
// place where that list lives.
package country

import (
	_ "embed"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

//go:embed names.toml
var namesText string

// names holds the English and the Ukrainian name of every code; errNames
// is a defect of the embedded file, which a test refuses.
var names, errNames = parseNames(namesText)

func parseNames(text string) (map[string][2]string, error) {
	var m map[string][]string
	if err := toml.Unmarshal([]byte(text), &m); err != nil {
		return nil, fmt.Errorf("country: names.toml: %w", err)
	}
	out := make(map[string][2]string, len(m))
	for code, n := range m {
		if len(n) != 2 {
			return nil, fmt.Errorf("country: names.toml: %s has %d names, want 2", code, len(n))
		}
		out[code] = [2]string{n[0], n[1]}
	}
	return out, nil
}

// AsOf is the date the lists below were checked against their sources.
const AsOf = "2026-12-27"

// eea are the States of the European Economic Area.
//
// Source: https://www.consilium.europa.eu/en/policies/eu-eea-relations/ (30
// countries: the 27 member States of the European Union, Iceland,
// Liechtenstein and Norway).
const eea = "AT BE BG CY CZ DE DK EE ES FI FR GR HR HU IE IS IT LI LT LU LV MT NL NO PL PT RO SE SI SK"

// convention108 are the other parties to the Convention of the Council of
// Europe for the protection of individuals with regard to automatic
// processing of personal data (ETS No. 108): the member States of the
// Council outside the European Economic Area, then the States that are not
// its members. The Russian Federation is a party too and is refused.
//
// Sources: https://rm.coe.int/leaflet-data-protection-final-26-april-2019/1680943556
// and https://www.coe.int/en/web/data-protection/-/welcome-to-morocco-55th-state-party-to-convention-108-
const convention108 = "AD AL AM AZ BA CH GB GE MC MD ME MK RS SM TR UA " +
	"AR CV MA MU MX SN TN UY"

// refused are the countries data does not go to on any ground (SPEC §47.5).
const refused = "BY RU"

var (
	adequate = setOf(eea + " " + convention108)
	barred   = setOf(refused)
)

func setOf(codes string) map[string]bool {
	out := map[string]bool{}
	for _, c := range strings.Fields(codes) {
		out[c] = true
	}
	return out
}

// Known reports a code of ISO 3166-1 alpha-2, in capital letters.
func Known(code string) bool {
	_, ok := names[code]
	return ok
}

// Adequate reports a country that needs no ground: a State of the European
// Economic Area or a party to Convention No. 108 (Law of Ukraine on Personal
// Data Protection, Article 29).
func Adequate(code string) bool { return adequate[code] }

// Refused reports a country data does not go to on any ground.
func Refused(code string) bool { return barred[code] }

// Name is the short name of the country in Ukrainian (lang "uk") or in
// English; the code itself when it is not a country.
func Name(lang, code string) string {
	n, ok := names[code]
	switch {
	case !ok:
		return code
	case lang == "uk":
		return n[1]
	}
	return n[0]
}

// Codes lists the countries data may go to, by name in the language: those
// that need no ground and the others.
func Codes(lang string) (adequateCodes, others []string) {
	for code := range names {
		switch {
		case barred[code]:
		case adequate[code]:
			adequateCodes = append(adequateCodes, code)
		default:
			others = append(others, code)
		}
	}
	for _, list := range [][]string{adequateCodes, others} {
		sort.Slice(list, func(i, j int) bool {
			return slices.Compare(sortKey(Name(lang, list[i])), sortKey(Name(lang, list[j]))) < 0
		})
	}
	return adequateCodes, others
}

// ukrainian is the alphabet: its letters are not in this order in Unicode.
const ukrainian = "абвгґдеєжзиіїйклмнопрстуфхцчшщьюя"

// latin are the letters with marks the names have, as they are sorted.
var latin = strings.NewReplacer("å", "a", "ç", "c", "é", "e", "ô", "o", "ü", "u")

// sortKey orders a name by the letters of its alphabet.
func sortKey(name string) []int {
	name = latin.Replace(strings.ToLower(name))
	out := make([]int, 0, len(name))
	for _, r := range name {
		if i := strings.IndexRune(ukrainian, r); i >= 0 {
			out = append(out, 0x10000+i)
			continue
		}
		out = append(out, int(r))
	}
	return out
}
